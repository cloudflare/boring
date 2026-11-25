use foreign_types::{ForeignType, ForeignTypeRef};
use std::io;
use std::io::prelude::*;
use std::mem;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use self::server::Server;
use boring::asn1::Asn1StringRef;
use boring::error::ErrorStack;
use boring::hash::MessageDigest;
use boring::pkey::{Id, PKey};
use boring::srtp::SrtpProfileId;
use boring::ssl::{
    self, CompliancePolicy, ExtensionType, ShutdownResult, ShutdownState, SniError, Ssl,
    SslAcceptor, SslAcceptorBuilder, SslAlert, SslConnector, SslContext, SslFiletype,
    SslInfoCallbackMode, SslMethod, SslOptions, SslRef, SslSignatureAlgorithm, SslStream,
    SslVerifyMode,
};
use boring::ssl::{HandshakeError, SslVersion};
use boring::stack::StackRef;
use boring::x509::store::{X509StoreBuilder, X509StoreBuilderRef, X509StoreRef};
use boring::x509::verify::X509CheckFlags;
use boring::x509::{X509Name, X509Object, X509};

#[path = "ssl/cert_compressor.rs"]
mod cert_compressor;
#[path = "ssl/cert_fixture.rs"]
#[allow(dead_code)]
pub(crate) mod cert_fixture;
#[path = "ssl/ech.rs"]
mod ech;
#[path = "ssl/private_key_method.rs"]
mod private_key_method;
#[path = "ssl/server.rs"]
mod server;
#[path = "ssl/session.rs"]
mod session;
#[path = "ssl/session_resumption.rs"]
mod session_resumption;
#[path = "ssl/verify.rs"]
mod verify;
#[path = "ssl/verify_callbacks/mod.rs"]
mod verify_callbacks;

static ROOT_CERT: &[u8] = include_bytes!("../test/root-ca.pem");
static CERT: &[u8] = include_bytes!("ssl/cert.pem");
static KEY: &[u8] = include_bytes!("../test/key.pem");
const TEST_CERT_DIGEST: &str = cert_fixture::CERT_SHA1;

fn fixture_verify_time() -> libc::time_t {
    cert_fixture::VERIFY_TIME
}

fn fixture_verify_store() -> X509StoreBuilder {
    let mut store = X509StoreBuilder::new().unwrap();
    store.add_cert(X509::from_pem(ROOT_CERT).unwrap()).unwrap();
    store.verify_param_mut().set_time(fixture_verify_time());
    store
}

trait StoreRef {
    fn as_store_ptr(&self) -> *mut boring_sys::X509_STORE;
}

impl StoreRef for X509StoreBuilderRef {
    fn as_store_ptr(&self) -> *mut boring_sys::X509_STORE {
        self.as_ptr()
    }
}

impl StoreRef for X509StoreRef {
    fn as_store_ptr(&self) -> *mut boring_sys::X509_STORE {
        self.as_ptr()
    }
}

fn store_objects_len(store: &(impl StoreRef + ?Sized)) -> usize {
    unsafe {
        StackRef::<X509Object>::from_ptr(boring_sys::X509_STORE_get0_objects(store.as_store_ptr()))
            .len()
    }
}

fn malformed_certificate_der() -> Vec<u8> {
    const MALFORMED_TIME: &[u8] = b"250231000000Z";

    let cert = X509::from_pem(CERT).unwrap();
    let time: &Asn1StringRef = cert.not_before().as_ref();
    let original = time.as_slice();
    assert_eq!(original.len(), MALFORMED_TIME.len());

    let mut der = cert.to_der().unwrap();
    let offset = der
        .windows(original.len())
        .position(|window| window == original)
        .unwrap();
    der[offset..offset + MALFORMED_TIME.len()].copy_from_slice(MALFORMED_TIME);
    assert!(X509::from_der(&der).is_err());

    der
}

#[test]
fn set_context_certificate_der_unchecked() {
    let mut context = SslContext::builder(SslMethod::tls()).unwrap();
    context
        .set_certificate_der_unchecked(&malformed_certificate_der())
        .unwrap();
}

#[test]
fn set_certificate_der_unchecked() {
    let context = SslContext::builder(SslMethod::tls()).unwrap().build();
    let mut ssl = Ssl::new(&context).unwrap();
    ssl.set_certificate_der_unchecked(&malformed_certificate_der())
        .unwrap();
}

#[test]
fn get_ctx_options() {
    let ctx = SslContext::builder(SslMethod::tls()).unwrap();
    let _ = ctx.options();
}

#[test]
fn set_ctx_options() {
    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    let opts = ctx.set_options(SslOptions::NO_TICKET);
    assert!(opts.contains(SslOptions::NO_TICKET));
}

#[test]
fn clear_ctx_options() {
    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    ctx.set_options(SslOptions::NO_TICKET);
    let opts = ctx.clear_options(SslOptions::NO_TICKET);
    assert!(!opts.contains(SslOptions::NO_TICKET));
}

#[test]
fn zero_length_buffers() {
    let server = Server::builder().build();

    let mut s = server.client().connect();
    assert_eq!(s.write(&[]).unwrap(), 0);
    assert_eq!(s.read(&mut []).unwrap(), 0);
}

#[test]
fn peer_certificate() {
    let server = Server::builder().build();

    let s = server.client().connect();
    let cert = s.ssl().peer_certificate().unwrap();
    let fingerprint = cert.digest(MessageDigest::sha1()).unwrap();
    assert_eq!(hex::encode(fingerprint), TEST_CERT_DIGEST);
}

#[test]
fn pending() {
    let mut server = Server::builder();
    server.io_cb(|mut s| s.write_all(&[0; 10]).unwrap());
    let server = server.build();

    let mut s = server.client().connect();
    s.read_exact(&mut [0]).unwrap();

    assert_eq!(s.ssl().pending(), 9);
    assert_eq!(s.read(&mut [0; 10]).unwrap(), 9);
}

#[test]
fn state() {
    let server = Server::builder().build();

    let s = server.client().connect();
    // NOTE: Boring returs a placeholder string for state_string
    assert_eq!(s.ssl().state_string(), "!!!!!!");
    assert_eq!(
        s.ssl().state_string_long(),
        "SSL negotiation finished successfully"
    );
}

#[test]
#[allow(deprecated)]
fn deprecated_dtls_mtu_disables_bio_queries() {
    let context = SslContext::builder(SslMethod::dtls()).unwrap().build();
    let ssl = Ssl::new(&context).unwrap();
    let mut stream = ssl::SslStreamBuilder::new(ssl, io::Cursor::new(Vec::new()));

    stream.set_dtls_mtu_size(1500);

    assert!(stream
        .ssl_mut()
        .set_options(SslOptions::empty())
        .contains(SslOptions::NO_QUERY_MTU));
}

/// Tests that when both the client as well as the server use SRTP and their
/// lists of supported protocols have an overlap -- with only ONE protocol
/// being valid for both.
#[test]
fn test_connect_with_srtp_ctx() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let guard = thread::spawn(move || {
        let stream = listener.accept().unwrap().0;
        let mut ctx = SslContext::builder(SslMethod::dtls()).unwrap();
        ctx.set_tlsext_use_srtp("SRTP_AES128_CM_SHA1_80:SRTP_AES128_CM_SHA1_32")
            .unwrap();
        ctx.set_certificate_file(Path::new("tests/ssl/cert.pem"), SslFiletype::PEM)
            .unwrap();
        ctx.set_private_key_file(Path::new("test/key.pem"), SslFiletype::PEM)
            .unwrap();
        let mut ssl = Ssl::new(&ctx.build()).unwrap();
        ssl.set_mtu(1500).unwrap();
        let mut stream = ssl.accept(stream).unwrap();

        let mut buf = [0; 60];
        stream
            .ssl()
            .export_keying_material(&mut buf, "EXTRACTOR-dtls_srtp", None)
            .unwrap();

        stream.write_all(&[0]).unwrap();

        buf
    });

    let stream = TcpStream::connect(addr).unwrap();
    let mut ctx = SslContext::builder(SslMethod::dtls()).unwrap();
    ctx.set_tlsext_use_srtp("SRTP_AES128_CM_SHA1_80:SRTP_AES128_CM_SHA1_32")
        .unwrap();
    let mut ssl = Ssl::new(&ctx.build()).unwrap();
    ssl.set_mtu(1500).unwrap();
    let mut stream = ssl.connect(stream).unwrap();

    let mut buf = [1; 60];
    {
        let srtp_profile = stream.ssl().selected_srtp_profile().unwrap();
        assert_eq!("SRTP_AES128_CM_SHA1_80", srtp_profile.name());
        assert_eq!(SrtpProfileId::SRTP_AES128_CM_SHA1_80, srtp_profile.id());
    }
    stream
        .ssl()
        .export_keying_material(&mut buf, "EXTRACTOR-dtls_srtp", None)
        .expect("extract");

    stream.read_exact(&mut [0]).unwrap();

    let buf2 = guard.join().unwrap();

    assert_eq!(buf[..], buf2[..]);
}

/// Tests that when both the client as well as the server use SRTP and their
/// lists of supported protocols have an overlap -- with only ONE protocol
/// being valid for both.
#[test]
fn test_connect_with_srtp_ssl() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let guard = thread::spawn(move || {
        let stream = listener.accept().unwrap().0;
        let mut ctx = SslContext::builder(SslMethod::dtls()).unwrap();
        ctx.set_certificate_file(Path::new("tests/ssl/cert.pem"), SslFiletype::PEM)
            .unwrap();
        ctx.set_private_key_file(Path::new("test/key.pem"), SslFiletype::PEM)
            .unwrap();
        let mut ssl = Ssl::new(&ctx.build()).unwrap();
        ssl.set_tlsext_use_srtp("SRTP_AES128_CM_SHA1_80:SRTP_AES128_CM_SHA1_32")
            .unwrap();
        let mut profilenames = String::new();
        for profile in ssl.srtp_profiles().unwrap() {
            if !profilenames.is_empty() {
                profilenames.push(':');
            }
            profilenames += profile.name();
        }
        assert_eq!(
            "SRTP_AES128_CM_SHA1_80:SRTP_AES128_CM_SHA1_32",
            profilenames
        );
        ssl.set_mtu(1500).unwrap();
        let mut stream = ssl.accept(stream).unwrap();

        let mut buf = [0; 60];
        stream
            .ssl()
            .export_keying_material(&mut buf, "EXTRACTOR-dtls_srtp", None)
            .unwrap();

        stream.write_all(&[0]).unwrap();

        buf
    });

    let stream = TcpStream::connect(addr).unwrap();
    let ctx = SslContext::builder(SslMethod::dtls()).unwrap();
    let mut ssl = Ssl::new(&ctx.build()).unwrap();
    ssl.set_tlsext_use_srtp("SRTP_AES128_CM_SHA1_80:SRTP_AES128_CM_SHA1_32")
        .unwrap();
    ssl.set_mtu(1500).unwrap();
    let mut stream = ssl.connect(stream).unwrap();

    let mut buf = [1; 60];
    {
        let srtp_profile = stream.ssl().selected_srtp_profile().unwrap();
        assert_eq!("SRTP_AES128_CM_SHA1_80", srtp_profile.name());
        assert_eq!(SrtpProfileId::SRTP_AES128_CM_SHA1_80, srtp_profile.id());
    }
    stream
        .ssl()
        .export_keying_material(&mut buf, "EXTRACTOR-dtls_srtp", None)
        .expect("extract");

    stream.read_exact(&mut [0]).unwrap();

    let buf2 = guard.join().unwrap();

    assert_eq!(buf[..], buf2[..]);
}

/// Tests that DTLS 1.3 can be enabled and negotiated successfully.
#[test]
fn test_dtls_1_3_version() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let guard = thread::spawn(move || {
        let stream = listener.accept().unwrap().0;
        let mut ctx = SslContext::builder(SslMethod::dtls()).unwrap();
        ctx.set_certificate_file(Path::new("tests/ssl/cert.pem"), SslFiletype::PEM)
            .unwrap();
        ctx.set_private_key_file(Path::new("test/key.pem"), SslFiletype::PEM)
            .unwrap();
        // Enable DTLS 1.3
        ctx.set_max_proto_version(Some(SslVersion::DTLS1_3))
            .unwrap();
        let mut ssl = Ssl::new(&ctx.build()).unwrap();
        ssl.set_mtu(1500).unwrap();
        let stream = ssl.accept(stream).unwrap();

        // Verify DTLS 1.3 was negotiated
        let version = stream.ssl().version2().unwrap();
        assert_eq!(version, SslVersion::DTLS1_3);

        stream
    });

    let stream = TcpStream::connect(addr).unwrap();
    let mut ctx = SslContext::builder(SslMethod::dtls()).unwrap();
    // Enable DTLS 1.3 on client
    ctx.set_max_proto_version(Some(SslVersion::DTLS1_3))
        .unwrap();
    let mut ssl = Ssl::new(&ctx.build()).unwrap();
    ssl.set_mtu(1500).unwrap();
    let stream = ssl.connect(stream).unwrap();

    // Verify DTLS 1.3 was negotiated on client side
    let version = stream.ssl().version2().unwrap();
    assert_eq!(version, SslVersion::DTLS1_3);

    // Also check version string
    let version_str = stream.ssl().version_str();
    assert_eq!(version_str, "DTLSv1.3");

    guard.join().unwrap();
}

/// Tests that when the `SslStream` is created as a server stream, the protocols
/// are correctly advertised to the client.
#[test]
fn test_alpn_server_advertise_multiple() {
    let mut server = Server::builder();
    server.ctx().set_alpn_select_callback(|_, client| {
        ssl::select_next_proto(b"\x08http/1.1\x08spdy/3.1", client).ok_or(ssl::AlpnError::NOACK)
    });
    let server = server.build();

    let mut client = server.client();
    client.ctx().set_alpn_protos(b"\x08spdy/3.1").unwrap();
    let s = client.connect();
    assert_eq!(s.ssl().selected_alpn_protocol(), Some(&b"spdy/3.1"[..]));
}

#[test]
fn test_alpn_server_select_none_fatal() {
    let mut server = Server::builder();
    server.ctx().set_alpn_select_callback(|_, client| {
        ssl::select_next_proto(b"\x08http/1.1\x08spdy/3.1", client)
            .ok_or(ssl::AlpnError::ALERT_FATAL)
    });
    server.should_error();
    let server = server.build();

    let mut client = server.client();
    client.ctx().set_alpn_protos(b"\x06http/2").unwrap();
    client.connect_err();
}

#[test]
fn test_alpn_server_select_none() {
    let mut server = Server::builder();
    server.ctx().set_alpn_select_callback(|_, client| {
        ssl::select_next_proto(b"\x08http/1.1\x08spdy/3.1", client).ok_or(ssl::AlpnError::NOACK)
    });
    let server = server.build();

    let mut client = server.client();
    client.ctx().set_alpn_protos(b"\x06http/2").unwrap();
    let s = client.connect();
    assert_eq!(None, s.ssl().selected_alpn_protocol());
}

#[test]
fn test_empty_alpn() {
    assert_eq!(ssl::select_next_proto(b"", b""), None);
    assert_eq!(ssl::select_next_proto(b"", b"\x08http/1.1"), None);
    assert_eq!(ssl::select_next_proto(b"\x08http/1.1", b""), None);
}

#[test]
fn test_alpn_server_unilateral() {
    let server = Server::builder().build();

    let mut client = server.client();
    client.ctx().set_alpn_protos(b"\x06http/2").unwrap();
    let s = client.connect();
    assert_eq!(None, s.ssl().selected_alpn_protocol());
}

#[test]
fn test_select_cert_ok() {
    let mut server = Server::builder();
    server
        .ctx()
        .set_select_certificate_callback(|_client_hello| Ok(()));
    let server = server.build();

    let client = server.client();
    client.connect();
}

#[test]
fn test_select_cert_last_setter_wins() {
    let old_calls = Arc::new(AtomicUsize::new(0));
    let action_calls = Arc::new(AtomicUsize::new(0));
    let mut server = Server::builder();

    let old_calls_clone = old_calls.clone();
    server
        .ctx()
        .set_select_certificate_callback(move |_client_hello| {
            old_calls_clone.fetch_add(1, Ordering::Relaxed);
            Ok(())
        });

    let action_calls_clone = action_calls.clone();
    server
        .ctx()
        .set_select_certificate_callback_with_action(move |_client_hello| {
            action_calls_clone.fetch_add(1, Ordering::Relaxed);
            Ok(ssl::SelectCertAction::Success)
        });

    let server = server.build();
    server.client().connect();

    assert_eq!(old_calls.load(Ordering::Relaxed), 0);
    assert_eq!(action_calls.load(Ordering::Relaxed), 1);
}

#[test]
fn test_mutable_store() {
    #![allow(deprecated)]

    let cert = include_bytes!("ssl/cert.pem");
    let cert = X509::from_pem(cert).unwrap();
    let cert2 = include_bytes!("../test/root-ca.pem");
    let cert2 = X509::from_pem(cert2).unwrap();

    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    ctx.cert_store_mut().add_cert(cert.clone()).unwrap();
    assert_eq!(1, store_objects_len(ctx.cert_store()));

    ctx.set_cert_store_builder(X509StoreBuilder::new().unwrap());
    assert_eq!(0, store_objects_len(ctx.cert_store()));

    ctx.cert_store_mut().add_cert(cert.clone()).unwrap();
    assert_eq!(1, store_objects_len(ctx.cert_store()));

    let mut new_store = X509StoreBuilder::new().unwrap();
    new_store.add_cert(&cert).unwrap();
    new_store.add_cert(&cert2).unwrap();
    let new_store = new_store.build();
    assert_eq!(2, store_objects_len(&*new_store));

    ctx.set_cert_store_ref(&new_store);
    assert_eq!(2, store_objects_len(ctx.cert_store()));
    assert!(std::ptr::eq(new_store.as_ptr(), ctx.cert_store().as_ptr()));

    let ctx = ctx.build();
    assert!(std::ptr::eq(new_store.as_ptr(), ctx.cert_store().as_ptr()));

    drop(new_store);
    assert_eq!(2, store_objects_len(ctx.cert_store()));
}

#[test]
#[should_panic(expected = "mutated")]
fn shared_store_must_not_be_mutated() {
    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();

    let shared = X509StoreBuilder::new().unwrap().build();
    ctx.set_cert_store_ref(&shared);
    ctx.cert_store_mut();
}

#[test]
fn test_select_cert_error() {
    let mut server = Server::builder();
    server.should_error();
    server
        .ctx()
        .set_select_certificate_callback(|_client_hello| Err(ssl::SelectCertError::ERROR));
    let server = server.build();

    let client = server.client();
    client.connect_err();
}

#[test]
fn test_select_cert_disable_ech_without_ech_fails() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut server = Server::builder();
    server.should_error();
    let callback_calls = calls.clone();
    server
        .ctx()
        .set_select_certificate_callback_with_action(move |_client_hello| {
            if callback_calls.fetch_add(1, Ordering::Relaxed) == 0 {
                Ok(ssl::SelectCertAction::DisableEch)
            } else {
                Err(ssl::SelectCertError::ERROR)
            }
        });
    let server = server.build();

    let client = server.client();
    client.connect_err();
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn test_select_cert_unknown_extension() {
    let mut server = Server::builder();
    let unknown_extension = Arc::new(std::sync::Mutex::new(Some(vec![])));

    server.ctx().set_select_certificate_callback({
        let unknown = unknown_extension.clone();
        move |client_hello| {
            let ext = client_hello
                .get_extension(ExtensionType::SERVER_NAME)
                .map(ToOwned::to_owned);
            assert!(ext.is_none());
            *unknown.lock().unwrap() = ext;
            Ok(())
        }
    });

    let server = server.build();
    let client = server.client();

    client.connect();
    assert_eq!(unknown_extension.lock().unwrap().as_deref(), None);
}

#[test]
fn test_select_cert_alpn_extension() {
    let mut server = Server::builder();
    let alpn_extension = Arc::new(std::sync::Mutex::new(None));
    server.ctx().set_select_certificate_callback({
        let alpn = alpn_extension.clone();
        move |client_hello| {
            *alpn.lock().unwrap() = Some(
                client_hello
                    .get_extension(ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION)
                    .unwrap()
                    .to_owned(),
            );
            Ok(())
        }
    });
    let server = server.build();

    let mut client = server.client();
    client.ctx().set_alpn_protos(b"\x06http/2").unwrap();
    client.connect();
    assert_eq!(
        alpn_extension.lock().unwrap().as_deref(),
        Some(&b"\x00\x07\x06http/2"[..]),
    );
}

#[test]
fn test_io_retry() {
    #[derive(Debug)]
    struct RetryStream {
        inner: TcpStream,
        first_read: bool,
        first_write: bool,
        first_flush: bool,
    }

    impl Read for RetryStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if mem::replace(&mut self.first_read, false) {
                Err(io::Error::new(io::ErrorKind::WouldBlock, "first read"))
            } else {
                self.inner.read(buf)
            }
        }
    }

    impl Write for RetryStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if mem::replace(&mut self.first_write, false) {
                Err(io::Error::new(io::ErrorKind::WouldBlock, "first write"))
            } else {
                self.inner.write(buf)
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            if mem::replace(&mut self.first_flush, false) {
                Err(io::Error::new(io::ErrorKind::WouldBlock, "first flush"))
            } else {
                self.inner.flush()
            }
        }
    }

    let server = Server::builder().build();

    let stream = RetryStream {
        inner: server.connect_tcp(),
        first_read: true,
        first_write: true,
        first_flush: true,
    };

    let ctx = SslContext::builder(SslMethod::tls()).unwrap();
    let mut s = match Ssl::new(&ctx.build()).unwrap().connect(stream) {
        Ok(mut s) => return s.read_exact(&mut [0]).unwrap(),
        Err(HandshakeError::WouldBlock(s)) => s,
        Err(_) => panic!("should not fail on setup"),
    };
    loop {
        match s.handshake() {
            Ok(mut s) => return s.read_exact(&mut [0]).unwrap(),
            Err(HandshakeError::WouldBlock(mid_s)) => s = mid_s,
            Err(_) => panic!("should not fail on handshake"),
        }
    }
}

#[test]
#[should_panic(expected = "blammo")]
fn write_panic() {
    struct ExplodingStream(TcpStream);

    impl Read for ExplodingStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for ExplodingStream {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            panic!("blammo");
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    let mut server = Server::builder();
    server.should_error();
    let server = server.build();

    let stream = ExplodingStream(server.connect_tcp());

    let ctx = SslContext::builder(SslMethod::tls()).unwrap();
    let _ = Ssl::new(&ctx.build()).unwrap().connect(stream);
}

#[test]
#[should_panic(expected = "blammo")]
fn read_panic() {
    struct ExplodingStream(TcpStream);

    impl Read for ExplodingStream {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("blammo");
        }
    }

    impl Write for ExplodingStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    let mut server = Server::builder();
    server.should_error();
    let server = server.build();

    let stream = ExplodingStream(server.connect_tcp());

    let ctx = SslContext::builder(SslMethod::tls()).unwrap();
    let _ = Ssl::new(&ctx.build()).unwrap().connect(stream);
}

#[test]
#[should_panic(expected = "blammo")]
fn flush_panic() {
    struct ExplodingStream(TcpStream);

    impl Read for ExplodingStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for ExplodingStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            panic!("blammo");
        }
    }

    let mut server = Server::builder();
    server.should_error();
    let server = server.build();

    let stream = ExplodingStream(server.connect_tcp());

    let ctx = SslContext::builder(SslMethod::tls()).unwrap();
    let _ = Ssl::new(&ctx.build()).unwrap().connect(stream);
}

#[test]
fn refcount_ssl_context() {
    let mut ssl = {
        let ctx = SslContext::builder(SslMethod::tls()).unwrap();
        Ssl::new(&ctx.build()).unwrap()
    };

    {
        let new_ctx_a = SslContext::builder(SslMethod::tls()).unwrap().build();
        let _new_ctx_b = ssl.set_ssl_context(&new_ctx_a);
    }
}

#[test]
#[cfg_attr(target_os = "windows", ignore)]
#[cfg_attr(all(target_os = "macos"), ignore)]
fn default_verify_paths() {
    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    ctx.set_default_verify_paths().unwrap();
    ctx.set_verify(SslVerifyMode::PEER);
    let ctx = ctx.build();
    let s = match TcpStream::connect("google.com:443") {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut ssl = Ssl::new(&ctx).unwrap();
    ssl.set_hostname("google.com").unwrap();
    let mut socket = ssl.connect(s).unwrap();

    socket.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
    let mut result = vec![];
    socket.read_to_end(&mut result).unwrap();

    println!("{}", String::from_utf8_lossy(&result));
    assert!(result.starts_with(b"HTTP/1.0"));
    assert!(result.ends_with(b"</HTML>\r\n") || result.ends_with(b"</html>"));
}

#[test]
fn add_extra_chain_cert() {
    let cert = X509::from_pem(CERT).unwrap();
    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    ctx.add_extra_chain_cert(cert).unwrap();
}

#[test]
fn verify_valid_hostname() {
    let server = Server::builder().build();
    let mut client = server.client_with_root_ca();

    client.ctx().set_verify(SslVerifyMode::PEER);

    let mut client = client.build().builder();

    client.ssl().param_mut().set_host("foobar.com").unwrap();
    client.connect();
}

#[test]
fn verify_valid_hostname_with_wildcard() {
    let mut server = Server::builder();

    server
        .ctx()
        .set_certificate_chain_file("test/cert-wildcard.pem")
        .unwrap();

    let server = server.build();
    let mut client = server.client_with_root_ca();

    client.ctx().set_verify(SslVerifyMode::PEER);

    let mut client = client.build().builder();
    client.ssl().param_mut().set_host("yes.foobar.com").unwrap();
    client.connect();
}

#[test]
fn verify_reject_underscore_hostname_with_wildcard() {
    let mut server = Server::builder();

    server.should_error();
    server
        .ctx()
        .set_certificate_chain_file("test/cert-wildcard.pem")
        .unwrap();

    let server = server.build();
    let mut client = server.client_with_root_ca();

    client.ctx().set_verify(SslVerifyMode::PEER);

    let mut client = client.build().builder();
    client
        .ssl()
        .param_mut()
        .set_host("not_allowed.foobar.com")
        .unwrap();
    client.connect_err();
}

#[cfg(feature = "underscore-wildcards")]
#[test]
fn verify_allow_underscore_hostname_with_wildcard() {
    let mut server = Server::builder();

    server
        .ctx()
        .set_certificate_chain_file("test/cert-wildcard.pem")
        .unwrap();

    let server = server.build();
    let mut client = server.client_with_root_ca();

    client.ctx().set_verify(SslVerifyMode::PEER);

    let mut client = client.build().builder();

    client
        .ssl()
        .param_mut()
        .set_hostflags(X509CheckFlags::UNDERSCORE_WILDCARDS);
    client
        .ssl()
        .param_mut()
        .set_host("now_allowed.foobar.com")
        .unwrap();
    client.connect();
}

#[test]
fn verify_invalid_hostname() {
    let mut server = Server::builder();

    server.should_error();

    let server = server.build();
    let mut client = server.client_with_root_ca();

    client.ctx().set_verify(SslVerifyMode::PEER);

    let mut client = client.build().builder();
    client
        .ssl()
        .param_mut()
        .set_hostflags(X509CheckFlags::NO_PARTIAL_WILDCARDS);
    client.ssl().param_mut().set_host("bogus.com").unwrap();
    client.connect_err();
}

#[test]
fn connector_valid_hostname() {
    let server = Server::builder().build();

    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector.set_ca_file("test/root-ca.pem").unwrap();
    connector
        .cert_store_mut()
        .verify_param_mut()
        .set_time(fixture_verify_time());

    let s = server.connect_tcp();
    let mut s = connector.build().connect("foobar.com", s).unwrap();
    s.read_exact(&mut [0]).unwrap();
}

#[test]
fn connector_invalid_hostname() {
    let mut server = Server::builder();
    server.should_error();
    let server = server.build();

    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector.set_ca_file("test/root-ca.pem").unwrap();
    connector
        .cert_store_mut()
        .verify_param_mut()
        .set_time(fixture_verify_time());

    let s = server.connect_tcp();
    connector.build().connect("bogus.com", s).unwrap_err();
}

#[test]
fn connector_invalid_no_hostname_verification() {
    let server = Server::builder().build();

    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector.set_ca_file("test/root-ca.pem").unwrap();
    connector
        .cert_store_mut()
        .verify_param_mut()
        .set_time(fixture_verify_time());

    let s = server.connect_tcp();
    let mut s = connector
        .build()
        .configure()
        .unwrap()
        .verify_hostname(false)
        .connect("bogus.com", s)
        .unwrap();
    s.read_exact(&mut [0]).unwrap();
}

#[test]
fn connector_no_hostname_still_verifies() {
    let mut server = Server::builder();
    server.should_error();
    let server = server.build();

    let connector = SslConnector::builder(SslMethod::tls()).unwrap().build();

    let s = server.connect_tcp();
    assert!(connector
        .configure()
        .unwrap()
        .verify_hostname(false)
        .connect("fizzbuzz.com", s)
        .is_err());
}

#[test]
fn connector_no_hostname_can_disable_verify() {
    let server = Server::builder().build();

    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    let connector = connector.build();

    let s = server.connect_tcp();
    let mut s = connector
        .configure()
        .unwrap()
        .verify_hostname(false)
        .connect("foobar.com", s)
        .unwrap();
    s.read_exact(&mut [0]).unwrap();
}

fn test_mozilla_server(new: fn(SslMethod) -> Result<SslAcceptorBuilder, ErrorStack>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let t = thread::spawn(move || {
        let key = PKey::private_key_from_pem(KEY).unwrap();
        let cert = X509::from_pem(CERT).unwrap();
        let mut acceptor = new(SslMethod::tls()).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        let acceptor = acceptor.build();
        let stream = listener.accept().unwrap().0;
        let mut stream = acceptor.accept(stream).unwrap();

        stream.write_all(b"hello").unwrap();
    });

    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector.set_ca_file("test/root-ca.pem").unwrap();
    connector
        .cert_store_mut()
        .verify_param_mut()
        .set_time(fixture_verify_time());
    let connector = connector.build();

    let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut stream = connector.connect("foobar.com", stream).unwrap();

    let mut buf = [0; 5];
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(b"hello", &buf);

    t.join().unwrap();
}

#[test]
fn connector_client_server_mozilla_intermediate() {
    test_mozilla_server(SslAcceptor::mozilla_intermediate);
}

#[test]
fn connector_client_server_mozilla_modern() {
    test_mozilla_server(SslAcceptor::mozilla_modern);
}

#[test]
fn connector_client_server_mozilla_intermediate_v5() {
    test_mozilla_server(SslAcceptor::mozilla_intermediate_v5);
}

#[test]
fn shutdown() {
    let mut server = Server::builder();
    server.io_cb(|mut s| {
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
        assert_eq!(s.shutdown().unwrap(), ShutdownResult::Received);
    });
    let server = server.build();

    let mut s = server.client().connect();

    assert_eq!(s.get_shutdown(), ShutdownState::empty());
    assert_eq!(s.shutdown().unwrap(), ShutdownResult::Sent);
    assert_eq!(s.get_shutdown(), ShutdownState::SENT);
    assert_eq!(s.shutdown().unwrap(), ShutdownResult::Received);
    assert_eq!(
        s.get_shutdown(),
        ShutdownState::SENT | ShutdownState::RECEIVED
    );
}

#[test]
fn client_ca_list() {
    let names = X509Name::load_client_ca_file("test/root-ca.pem").unwrap();
    assert_eq!(names.len(), 1);

    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    ctx.set_client_ca_list(names);
}

#[test]
fn keying_export() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let label = "EXPERIMENTAL test";
    let context = b"my context";

    let guard = thread::spawn(move || {
        let stream = listener.accept().unwrap().0;
        let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
        ctx.set_certificate_file(Path::new("tests/ssl/cert.pem"), SslFiletype::PEM)
            .unwrap();
        ctx.set_private_key_file(Path::new("test/key.pem"), SslFiletype::PEM)
            .unwrap();
        let ssl = Ssl::new(&ctx.build()).unwrap();
        let mut stream = ssl.accept(stream).unwrap();

        let mut buf = [0; 32];
        stream
            .ssl()
            .export_keying_material(&mut buf, label, Some(context))
            .unwrap();

        stream.write_all(&[0]).unwrap();

        buf
    });

    let stream = TcpStream::connect(addr).unwrap();
    let ctx = SslContext::builder(SslMethod::tls()).unwrap();
    let ssl = Ssl::new(&ctx.build()).unwrap();
    let mut stream = ssl.connect(stream).unwrap();

    let mut buf = [1; 32];
    stream
        .ssl()
        .export_keying_material(&mut buf, label, Some(context))
        .unwrap();

    stream.read_exact(&mut [0]).unwrap();

    let buf2 = guard.join().unwrap();

    assert_eq!(buf, buf2);
}

#[test]
fn no_version_overlap() {
    let mut server = Server::builder();
    server.ctx().set_min_proto_version(None).unwrap();
    server
        .ctx()
        .set_max_proto_version(Some(SslVersion::TLS1_1))
        .unwrap();
    assert_eq!(server.ctx().max_proto_version(), Some(SslVersion::TLS1_1));
    server.should_error();
    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    assert_eq!(client.ctx().min_proto_version(), Some(SslVersion::TLS1_2));
    client.ctx().set_max_proto_version(None).unwrap();

    client.connect_err();
}

fn _check_kinds() {
    fn is_send<T: Send>() {}
    fn is_sync<T: Sync>() {}

    is_send::<SslStream<TcpStream>>();
    is_sync::<SslStream<TcpStream>>();
}

#[test]
fn psk_ciphers() {
    const CIPHER: &str = "PSK-AES128-CBC-SHA";
    const PSK: &[u8] = b"thisisaverysecurekey";
    const CLIENT_IDENT: &[u8] = b"thisisaclient";
    static CLIENT_CALLED: AtomicBool = AtomicBool::new(false);
    static SERVER_CALLED: AtomicBool = AtomicBool::new(false);

    let mut server = Server::builder();
    server.ctx().set_cipher_list(CIPHER).unwrap();
    server.ctx().set_psk_server_callback(|_, identity, psk| {
        assert_eq!(identity.unwrap_or(&[]), CLIENT_IDENT);
        psk[..PSK.len()].copy_from_slice(PSK);
        SERVER_CALLED.store(true, Ordering::SeqCst);
        Ok(PSK.len())
    });

    let server = server.build();

    let mut client = server.client();
    // This test relies on TLS 1.2 suites
    client.ctx().set_options(SslOptions::NO_TLSV1_3);
    client.ctx().set_cipher_list(CIPHER).unwrap();
    client
        .ctx()
        .set_psk_client_callback(move |_, _, identity, psk| {
            identity[..CLIENT_IDENT.len()].copy_from_slice(CLIENT_IDENT);
            identity[CLIENT_IDENT.len()] = 0;
            psk[..PSK.len()].copy_from_slice(PSK);
            CLIENT_CALLED.store(true, Ordering::SeqCst);
            Ok(PSK.len())
        });

    client.connect();

    assert!(CLIENT_CALLED.load(Ordering::SeqCst) && SERVER_CALLED.load(Ordering::SeqCst));
}

#[test]
fn psk_callbacks_use_initial_context_after_context_swap() {
    const CIPHER: &str = "PSK-AES128-CBC-SHA";
    const PSK: &[u8] = b"thisisaverysecurekey";
    const CLIENT_IDENT: &[u8] = b"thisisaclient";
    let initial_client_called = Arc::new(AtomicBool::new(false));
    let initial_client_called_result = initial_client_called.clone();
    let initial_server_called = Arc::new(AtomicBool::new(false));
    let initial_server_called_result = initial_server_called.clone();
    let replacement_client_called = Arc::new(AtomicBool::new(false));
    let replacement_client_called_result = replacement_client_called.clone();
    let replacement_server_called = Arc::new(AtomicBool::new(false));
    let replacement_server_called_result = replacement_server_called.clone();

    let mut server = Server::builder();
    server.ctx().set_cipher_list(CIPHER).unwrap();
    server.ctx().set_psk_server_callback(Box::new(
        move |_: &mut SslRef, identity: Option<&[u8]>, psk: &mut [u8]| {
            assert_eq!(identity.unwrap_or(&[]), CLIENT_IDENT);
            psk[..PSK.len()].copy_from_slice(PSK);
            initial_server_called.store(true, Ordering::SeqCst);
            Ok(PSK.len())
        },
    )
        as Box<
            dyn Fn(&mut SslRef, Option<&[u8]>, &mut [u8]) -> Result<usize, ErrorStack>
                + Send
                + Sync,
        >);

    let mut replacement_context = SslContext::builder(SslMethod::tls()).unwrap();
    replacement_context.set_psk_server_callback(Box::new(
        move |_: &mut SslRef, identity: Option<&[u8]>, psk: &mut [u8]| {
            assert_eq!(identity.unwrap_or(&[]), CLIENT_IDENT);
            psk[..PSK.len()].copy_from_slice(PSK);
            replacement_server_called.store(true, Ordering::SeqCst);
            Ok(PSK.len())
        },
    )
        as Box<
            dyn Fn(&mut SslRef, Option<&[u8]>, &mut [u8]) -> Result<usize, ErrorStack>
                + Send
                + Sync,
        >);
    let replacement_context = replacement_context.build();
    server.ssl_cb(move |ssl| ssl.set_ssl_context(&replacement_context).unwrap());

    let server = server.build();
    let mut client = server.client();
    client.ctx().set_options(SslOptions::NO_TLSV1_3);
    client.ctx().set_cipher_list(CIPHER).unwrap();
    client.ctx().set_psk_client_callback(Box::new(
        move |_: &mut SslRef, _: Option<&[u8]>, identity: &mut [u8], psk: &mut [u8]| {
            identity[..CLIENT_IDENT.len()].copy_from_slice(CLIENT_IDENT);
            identity[CLIENT_IDENT.len()] = 0;
            psk[..PSK.len()].copy_from_slice(PSK);
            initial_client_called.store(true, Ordering::SeqCst);
            Ok(PSK.len())
        },
    )
        as Box<
            dyn Fn(&mut SslRef, Option<&[u8]>, &mut [u8], &mut [u8]) -> Result<usize, ErrorStack>
                + Send
                + Sync,
        >);
    let mut client = client.build().builder();

    let mut replacement_context = SslContext::builder(SslMethod::tls()).unwrap();
    replacement_context.set_psk_client_callback(Box::new(
        move |_: &mut SslRef, _: Option<&[u8]>, identity: &mut [u8], psk: &mut [u8]| {
            identity[..CLIENT_IDENT.len()].copy_from_slice(CLIENT_IDENT);
            identity[CLIENT_IDENT.len()] = 0;
            psk[..PSK.len()].copy_from_slice(PSK);
            replacement_client_called.store(true, Ordering::SeqCst);
            Ok(PSK.len())
        },
    )
        as Box<
            dyn Fn(&mut SslRef, Option<&[u8]>, &mut [u8], &mut [u8]) -> Result<usize, ErrorStack>
                + Send
                + Sync,
        >);
    let replacement_context = replacement_context.build();
    client.ssl().set_ssl_context(&replacement_context).unwrap();

    client.connect();

    assert!(initial_client_called_result.load(Ordering::SeqCst));
    assert!(initial_server_called_result.load(Ordering::SeqCst));
    assert!(!replacement_client_called_result.load(Ordering::SeqCst));
    assert!(!replacement_server_called_result.load(Ordering::SeqCst));
}

#[test]
fn sni_callback_uses_replacement_context_after_context_swap() {
    type Callback = Box<dyn Fn(&mut SslRef, &mut SslAlert) -> Result<(), SniError> + Send + Sync>;

    let initial_called = Arc::new(AtomicBool::new(false));
    let initial_called_result = initial_called.clone();
    let replacement_called = Arc::new(AtomicBool::new(false));
    let replacement_called_result = replacement_called.clone();

    let mut server = Server::builder();
    server
        .ctx()
        .set_servername_callback(Box::new(move |_: &mut SslRef, _: &mut SslAlert| {
            replacement_called.store(true, Ordering::SeqCst);
            Ok(())
        }) as Callback);

    let mut session_ctx = SslContext::builder(SslMethod::tls()).unwrap();
    session_ctx.set_servername_callback(Box::new(move |_: &mut SslRef, _: &mut SslAlert| {
        initial_called.store(true, Ordering::SeqCst);
        Ok(())
    }) as Callback);

    let replacement_ctx = mem::replace(server.ctx(), session_ctx).build();
    server.ssl_cb(move |ssl| ssl.set_ssl_context(&replacement_ctx).unwrap());

    let server = server.build();
    server.client().connect();

    assert!(!initial_called_result.load(Ordering::SeqCst));
    assert!(replacement_called_result.load(Ordering::SeqCst));
}

#[test]
fn sni_callback_falls_back_to_session_ctx_after_context_swap() {
    type Callback = Box<dyn Fn(&mut SslRef, &mut SslAlert) -> Result<(), SniError> + Send + Sync>;

    let initial_called = Arc::new(AtomicBool::new(false));
    let initial_called_result = initial_called.clone();

    let mut server = Server::builder();

    let mut session_ctx = SslContext::builder(SslMethod::tls()).unwrap();
    session_ctx.set_servername_callback(Box::new(move |_: &mut SslRef, _: &mut SslAlert| {
        initial_called.store(true, Ordering::SeqCst);
        Ok(())
    }) as Callback);

    let replacement_ctx = mem::replace(server.ctx(), session_ctx).build();
    server.ssl_cb(move |ssl| ssl.set_ssl_context(&replacement_ctx).unwrap());

    let server = server.build();
    server.client().connect();

    assert!(initial_called_result.load(Ordering::SeqCst));
}

struct SniContextDropSentinel(Arc<AtomicBool>);

impl Drop for SniContextDropSentinel {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[test]
fn sni_callback_retains_selected_context_during_invocation() {
    let context_dropped = Arc::new(AtomicBool::new(false));
    let context_dropped_result = context_dropped.clone();
    let callback_called = Arc::new(AtomicBool::new(false));
    let callback_called_result = callback_called.clone();
    let dropped_during_callback = Arc::new(AtomicBool::new(false));
    let dropped_during_callback_result = dropped_during_callback.clone();
    let sentinel_index = SslContext::new_ex_index::<SniContextDropSentinel>().unwrap();

    let mut server = Server::builder();
    server.ssl_cb(move |ssl| {
        let session_ctx = ssl.ssl_context().to_owned();
        let mut replacement_ctx = SslContext::builder(SslMethod::tls()).unwrap();
        replacement_ctx
            .set_certificate_chain_file("tests/ssl/cert.pem")
            .unwrap();
        replacement_ctx
            .set_private_key_file("test/key.pem", SslFiletype::PEM)
            .unwrap();
        replacement_ctx.set_ex_data(
            sentinel_index,
            SniContextDropSentinel(context_dropped.clone()),
        );
        let context_dropped = context_dropped.clone();
        let callback_called = callback_called.clone();
        let dropped_during_callback = dropped_during_callback.clone();
        replacement_ctx.set_servername_callback(move |ssl, _| {
            ssl.set_ssl_context(&session_ctx).unwrap();
            dropped_during_callback.store(context_dropped.load(Ordering::SeqCst), Ordering::SeqCst);
            callback_called.store(true, Ordering::SeqCst);
            Ok(())
        });
        let replacement_ctx = replacement_ctx.build();
        ssl.set_ssl_context(&replacement_ctx).unwrap();
    });

    let server = server.build();
    server.client().connect();

    assert!(callback_called_result.load(Ordering::SeqCst));
    assert!(!dropped_during_callback_result.load(Ordering::SeqCst));
    assert!(context_dropped_result.load(Ordering::SeqCst));
}

#[test]
fn get_curve() {
    let server = Server::builder().build();
    let client = server.client_with_root_ca();
    let client_stream = client.connect();
    let curve = client_stream.ssl().curve();
    assert!(curve.is_some());
    let curve_name = client_stream.ssl().curve_name();
    assert!(curve_name.is_some());
}

#[test]
fn used_hello_retry_request_true() {
    let mut server_builder = Server::builder();
    // Configures the server to prefer it's options over the client
    server_builder
        .ctx()
        .set_options(SslOptions::CIPHER_SERVER_PREFERENCE);
    server_builder
        .ctx()
        .set_curves_list("P-256:X25519")
        .unwrap();
    let server = server_builder.build();
    let mut client_builder = server.client_with_root_ca();
    // configures the client to send this supported groups
    client_builder
        .ctx()
        .set_curves_list("X25519:P-256")
        .unwrap();

    let client_stream = client_builder.connect();
    let ssl = client_stream.ssl();
    assert!(ssl.used_hello_retry_request());
}

#[test]
fn used_hello_retry_request_false() {
    let mut server_builder = Server::builder();
    // Server doesn't configure CIPHER_SERVER_PREFERENCE, so it will use the preference of the client
    server_builder
        .ctx()
        .set_curves_list("P-256:X25519")
        .unwrap();
    let server = server_builder.build();
    let mut client_builder = server.client_with_root_ca();
    // configures the client to send this supported groups
    client_builder
        .ctx()
        .set_curves_list("X25519:P-256")
        .unwrap();

    let client_stream = client_builder.connect();
    let ssl = client_stream.ssl();
    assert!(!ssl.used_hello_retry_request());
}

#[test]
fn test_get_ciphers() {
    let ctx_builder = SslContext::builder(SslMethod::tls()).unwrap();
    let ctx_builder_ciphers: Vec<&str> = ctx_builder
        .ciphers()
        .unwrap()
        .into_iter()
        .map(|v| v.name())
        .collect();
    assert!(!(ctx_builder_ciphers.is_empty()));

    let ctx = ctx_builder.build();
    let ctx_ciphers: Vec<&str> = ctx
        .ciphers()
        .unwrap()
        .into_iter()
        .map(|v| v.name())
        .collect();
    assert!(!(ctx_ciphers.is_empty()));

    assert_eq!(ctx_builder_ciphers.len(), ctx_ciphers.len());

    for (ctx_builder_cipher, ctx_cipher) in ctx_builder_ciphers.into_iter().zip(ctx_ciphers) {
        assert_eq!(ctx_builder_cipher, ctx_cipher);
    }
}

#[test]
fn test_set_compliance() {
    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    ctx.set_compliance_policy(CompliancePolicy::FIPS_202205)
        .unwrap();

    assert_eq!(ctx.max_proto_version().unwrap(), SslVersion::TLS1_3);
    assert_eq!(ctx.min_proto_version().unwrap(), SslVersion::TLS1_2);

    const FIPS_CIPHERS: [&str; 4] = [
        "ECDHE-ECDSA-AES128-GCM-SHA256",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES256-GCM-SHA384",
    ];

    let ciphers = ctx.ciphers().unwrap();
    assert_eq!(ciphers.len(), FIPS_CIPHERS.len());

    for cipher in ciphers.into_iter().zip(FIPS_CIPHERS) {
        assert_eq!(cipher.0.name(), cipher.1);
    }

    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    ctx.set_compliance_policy(CompliancePolicy::WPA3_192_202304)
        .unwrap();

    assert_eq!(ctx.max_proto_version().unwrap(), SslVersion::TLS1_3);
    assert_eq!(ctx.min_proto_version().unwrap(), SslVersion::TLS1_2);

    const WPA3_192_CIPHERS: [&str; 2] = [
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES256-GCM-SHA384",
    ];

    let ciphers = ctx.ciphers().unwrap();
    assert_eq!(ciphers.len(), WPA3_192_CIPHERS.len());

    for cipher in ciphers.into_iter().zip(WPA3_192_CIPHERS) {
        assert_eq!(cipher.0.name(), cipher.1);
    }

    ctx.set_compliance_policy(CompliancePolicy::NONE)
        .expect_err("Testing expect err if set compliance policy to NONE");
}

#[test]
fn drop_ex_data_in_context() {
    let index = SslContext::new_ex_index::<&'static str>().unwrap();
    let mut ctx = SslContext::builder(SslMethod::dtls()).unwrap();

    assert_eq!(ctx.replace_ex_data(index, "comté"), None);
    assert_eq!(ctx.replace_ex_data(index, "camembert"), Some("comté"));
    assert_eq!(ctx.replace_ex_data(index, "raclette"), Some("camembert"));
    assert_eq!(ctx.remove_ex_data(index), Some("raclette"));
    assert_eq!(ctx.remove_ex_data(index), None);
}

#[test]
fn drop_ex_data_in_ssl() {
    let index = Ssl::new_ex_index::<&'static str>().unwrap();
    let ctx = SslContext::builder(SslMethod::dtls()).unwrap().build();
    let mut ssl = Ssl::new(&ctx).unwrap();

    assert_eq!(ssl.replace_ex_data(index, "comté"), None);
    assert_eq!(ssl.replace_ex_data(index, "camembert"), Some("comté"));
    assert_eq!(ssl.replace_ex_data(index, "raclette"), Some("camembert"));
    assert_eq!(ssl.remove_ex_data(index), Some("raclette"));
    assert_eq!(ssl.remove_ex_data(index), None);
}

#[test]
fn remove_ex_data_returns_ownership() {
    struct TrackDrop(Arc<AtomicUsize>);

    impl Drop for TrackDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let context_index = SslContext::new_ex_index().unwrap();
    let mut context = SslContext::builder(SslMethod::tls()).unwrap();
    let context_drops = Arc::new(AtomicUsize::new(0));
    context.set_ex_data(context_index, TrackDrop(context_drops.clone()));
    let context_data = context.remove_ex_data(context_index).unwrap();
    drop(context);
    assert_eq!(context_drops.load(Ordering::SeqCst), 0);
    drop(context_data);
    assert_eq!(context_drops.load(Ordering::SeqCst), 1);

    let ssl_index = Ssl::new_ex_index().unwrap();
    let context = SslContext::builder(SslMethod::tls()).unwrap().build();
    let mut ssl = Ssl::new(&context).unwrap();
    let ssl_drops = Arc::new(AtomicUsize::new(0));
    ssl.set_ex_data(ssl_index, TrackDrop(ssl_drops.clone()));
    let ssl_data = ssl.remove_ex_data(ssl_index).unwrap();
    drop(ssl);
    assert_eq!(ssl_drops.load(Ordering::SeqCst), 0);
    drop(ssl_data);
    assert_eq!(ssl_drops.load(Ordering::SeqCst), 1);
}

#[test]
fn test_info_callback() {
    static CALLED_BACK: AtomicBool = AtomicBool::new(false);

    let server = Server::builder().build();
    let mut client = server.client();
    client.ctx().set_info_callback(move |_, _, _| {
        CALLED_BACK.store(true, Ordering::Relaxed);
    });

    client.connect();
    assert!(CALLED_BACK.load(Ordering::Relaxed));
}

#[test]
fn test_ssl_set_compliance() {
    let ctx = SslContext::builder(SslMethod::tls()).unwrap().build();
    let mut ssl = Ssl::new(&ctx).unwrap();
    ssl.set_compliance_policy(CompliancePolicy::FIPS_202205)
        .unwrap();

    assert_eq!(ssl.max_proto_version().unwrap(), SslVersion::TLS1_3);
    assert_eq!(ssl.min_proto_version().unwrap(), SslVersion::TLS1_2);

    const FIPS_CIPHERS: [&str; 4] = [
        "ECDHE-ECDSA-AES128-GCM-SHA256",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES256-GCM-SHA384",
    ];

    let ciphers = ssl.ciphers();
    assert_eq!(ciphers.len(), FIPS_CIPHERS.len());

    for cipher in ciphers.into_iter().zip(FIPS_CIPHERS) {
        assert_eq!(cipher.0.name(), cipher.1);
    }

    let ctx = SslContext::builder(SslMethod::tls()).unwrap().build();
    let mut ssl = Ssl::new(&ctx).unwrap();
    ssl.set_compliance_policy(CompliancePolicy::WPA3_192_202304)
        .unwrap();

    assert_eq!(ssl.max_proto_version().unwrap(), SslVersion::TLS1_3);
    assert_eq!(ssl.min_proto_version().unwrap(), SslVersion::TLS1_2);

    const WPA3_192_CIPHERS: [&str; 2] = [
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES256-GCM-SHA384",
    ];

    let ciphers = ssl.ciphers();
    assert_eq!(ciphers.len(), WPA3_192_CIPHERS.len());

    for cipher in ciphers.into_iter().zip(WPA3_192_CIPHERS) {
        assert_eq!(cipher.0.name(), cipher.1);
    }

    ssl.set_compliance_policy(CompliancePolicy::NONE)
        .expect_err("Testing expect err if set compliance policy to NONE");
}

#[test]
fn ex_data_drop() {
    use boring::ssl::SslContextBuilder;
    use std::sync::atomic::AtomicU32;
    use std::sync::atomic::Ordering::Relaxed;
    use std::sync::Arc;

    struct TrackDrop(Arc<AtomicU32>);
    impl Drop for TrackDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, Relaxed);
        }
    }

    let mut ctx = SslContextBuilder::new(SslMethod::tls()).unwrap();
    let index = SslContext::new_ex_index().unwrap();
    let d1 = Arc::new(AtomicU32::new(100));
    let d2 = Arc::new(AtomicU32::new(200));
    let d3 = Arc::new(AtomicU32::new(300));
    ctx.set_ex_data(index, TrackDrop(d1.clone()));
    assert_eq!(100, d1.load(Relaxed));
    assert_eq!(200, d2.load(Relaxed));
    ctx.replace_ex_data(index, TrackDrop(d2.clone()));
    assert_eq!(101, d1.load(Relaxed));
    assert_eq!(200, d2.load(Relaxed));
    ctx.replace_ex_data(index, TrackDrop(d3.clone()));
    assert_eq!(101, d1.load(Relaxed));
    assert_eq!(201, d2.load(Relaxed));
    assert_eq!(300, d3.load(Relaxed));
    drop(ctx);
    assert_eq!(101, d1.load(Relaxed));
    assert_eq!(201, d2.load(Relaxed));
    assert_eq!(301, d3.load(Relaxed));

    let mut ctx2 = SslContextBuilder::new(SslMethod::tls()).unwrap();

    ctx2.set_ex_data(index, TrackDrop(d1.clone()));
    ctx2.set_ex_data(index, TrackDrop(d2.clone()));
    drop(ctx2);
    assert_eq!(102, d1.load(Relaxed));
    assert_eq!(202, d2.load(Relaxed));
}

#[test]
fn signature_algorithm_key_type() {
    assert_eq!(
        SslSignatureAlgorithm::ML_DSA_44.key_type(),
        Some(Id::ML_DSA_44)
    );
    assert_eq!(
        SslSignatureAlgorithm::ML_DSA_65.key_type(),
        Some(Id::ML_DSA_65)
    );
    assert_eq!(
        SslSignatureAlgorithm::ML_DSA_87.key_type(),
        Some(Id::ML_DSA_87)
    );
    assert_eq!(SslSignatureAlgorithm::from(u16::MAX).key_type(), None);
}

#[test]
fn peer_signature_algorithm() {
    // Default handshake: client should observe the server's CertificateVerify signature.
    let server = Server::builder().build();
    let s = server.client().connect();
    let sigalg = s.ssl().peer_signature_algorithm();
    assert!(
        sigalg.is_some(),
        "client should see peer (server) signature algorithm after handshake",
    );
    assert!(
        sigalg.unwrap().name().is_some(),
        "peer signature algorithm should have a resolvable name",
    );
}

#[test]
fn peer_signature_algorithm_mtls_server_sees_client() {
    // Server requires a client certificate; verify that the server-side SslRef
    // surfaces the client's CertificateVerify signature scheme as its peer sig alg.
    // Observe from a server-side HANDSHAKE_DONE info callback so the capture
    // happens synchronously during the server's accept, before the client's
    // connect() returns.
    let captured = Arc::new(AtomicBool::new(false));

    let mut server_builder = Server::builder();
    {
        let store = fixture_verify_store();
        server_builder
            .ctx()
            .set_verify_cert_store(store.build())
            .unwrap();
        server_builder.ctx().set_verify(SslVerifyMode::PEER);
        let captured_cb = Arc::clone(&captured);
        server_builder
            .ctx()
            .set_info_callback(move |ssl, mode, _value| {
                if mode == SslInfoCallbackMode::HANDSHAKE_DONE {
                    if let Some(sa) = ssl.peer_signature_algorithm() {
                        assert!(sa.name().is_some(), "client sig scheme should have a name");
                        captured_cb.store(true, Ordering::SeqCst);
                    }
                }
            });
    }
    let server = server_builder.build();

    let mut client_builder = server.client_with_root_ca();
    client_builder
        .ctx()
        .set_certificate_chain_file("tests/ssl/cert.pem")
        .unwrap();
    client_builder
        .ctx()
        .set_private_key_file("test/key.pem", SslFiletype::PEM)
        .unwrap();
    let _ = client_builder.connect();

    assert!(
        captured.load(Ordering::SeqCst),
        "server should observe client signature scheme during mTLS",
    );
}

#[test]
fn signature_algorithm_used_server_default() {
    // BoringSSL only retains signature_algorithm_used during the handshake, so we
    // capture it from a HANDSHAKE_DONE info callback.
    let captured = Arc::new(AtomicBool::new(false));

    let mut server_builder = Server::builder();
    {
        let captured_cb = Arc::clone(&captured);
        server_builder
            .ctx()
            .set_info_callback(move |ssl, mode, _value| {
                if mode == SslInfoCallbackMode::HANDSHAKE_DONE {
                    if let Some(sa) = ssl.signature_algorithm_used() {
                        assert!(sa.name().is_some());
                        captured_cb.store(true, Ordering::SeqCst);
                    }
                }
            });
    }
    let server = server_builder.build();
    let _ = server.client_with_root_ca().connect();

    assert!(
        captured.load(Ordering::SeqCst),
        "server should observe signature_algorithm_used at HANDSHAKE_DONE",
    );
}

#[test]
fn signature_algorithm_used_post_handshake_returns_none() {
    // BoringSSL drops the value after the handshake. Confirm the binding
    // surfaces that contract: calling on the client SslStream post-handshake
    // returns None.
    let server = Server::builder().build();
    let s = server.client_with_root_ca().connect();
    assert!(
        s.ssl().signature_algorithm_used().is_none(),
        "BoringSSL discards signature_algorithm_used after handshake",
    );
}

#[test]
fn signature_algorithm_used_mtls_client() {
    // Client side mTLS: capture the sig scheme the client used in CertificateVerify.
    let mut server_builder = Server::builder();
    {
        let store = fixture_verify_store();
        server_builder
            .ctx()
            .set_verify_cert_store(store.build())
            .unwrap();
        server_builder.ctx().set_verify(SslVerifyMode::PEER);
    }
    let server = server_builder.build();

    let captured = Arc::new(AtomicBool::new(false));
    let captured_cb = Arc::clone(&captured);

    let mut client_builder = server.client_with_root_ca();
    client_builder
        .ctx()
        .set_certificate_chain_file("tests/ssl/cert.pem")
        .unwrap();
    client_builder
        .ctx()
        .set_private_key_file("test/key.pem", SslFiletype::PEM)
        .unwrap();
    client_builder
        .ctx()
        .set_info_callback(move |ssl, mode, _value| {
            if mode == SslInfoCallbackMode::HANDSHAKE_DONE {
                if let Some(sa) = ssl.signature_algorithm_used() {
                    assert!(sa.name().is_some());
                    captured_cb.store(true, Ordering::SeqCst);
                }
            }
        });
    let _ = client_builder.connect();

    assert!(
        captured.load(Ordering::SeqCst),
        "client should observe signature_algorithm_used at HANDSHAKE_DONE in mTLS",
    );
}

// ===========================================================================
// per-connection verify algorithm prefs
// ===========================================================================

#[test]
fn set_verify_algorithm_prefs_ssl_accepts_matching() {
    // Client restricts verify prefs to a scheme the server can satisfy.
    let server = Server::builder().build();

    let client_builder = server.client();
    let mut ssl_builder = client_builder.build().builder();
    ssl_builder
        .ssl()
        .set_verify_algorithm_prefs(&[SslSignatureAlgorithm::RSA_PSS_RSAE_SHA256])
        .expect("verify prefs should be accepted");
    let s = ssl_builder.connect();
    let sa = s.ssl().peer_signature_algorithm().unwrap();
    assert_eq!(sa, SslSignatureAlgorithm::RSA_PSS_RSAE_SHA256);
}

#[test]
fn set_verify_algorithm_prefs_ssl_rejects_unsatisfiable() {
    // Client restricts verify prefs to a scheme the server's RSA cert cannot
    // satisfy. The handshake must fail.
    let mut server_builder = Server::builder();
    server_builder.should_error();
    let server = server_builder.build();

    let client_builder = server.client();
    let mut ssl_builder = client_builder.build().builder();
    ssl_builder
        .ssl()
        .set_verify_algorithm_prefs(&[SslSignatureAlgorithm::ED25519])
        .expect("verify prefs should be accepted by setter");
    let _err = ssl_builder.connect_err();
}
