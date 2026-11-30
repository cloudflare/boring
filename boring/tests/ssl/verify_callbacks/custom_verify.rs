use crate::server::Server;
use boring::ssl::{
    ErrorCode, HandshakeError, Ssl, SslAlert, SslContextBuilder, SslMethod, SslRef, SslVerifyMode,
};
use boring::x509::X509StoreContext;
use boring::{hash::MessageDigest, ssl::SslVerifyError};
use boring_sys as ffi;
use foreign_types::ForeignType;
use std::io::Read;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[test]
fn untrusted_callback_override_bad() {
    let mut server = Server::builder();

    server.err_cb(|err| {
        let HandshakeError::Failure(handshake) = err else {
            panic!("expected failure error");
        };

        assert_eq!(
            handshake.error().to_string(),
            "[SSLV3_ALERT_CERTIFICATE_REVOKED]"
        );
    });

    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, |_| {
            Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_REVOKED))
        });

    client.connect_err();
}

#[test]
fn untrusted_callback_override_ok() {
    let server = Server::builder().build();
    let mut client = server.client();

    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, |ssl| {
            assert!(ssl.peer_cert_chain().is_some());

            Ok(())
        });

    client.connect();
}

#[test]
fn untrusted_with_set_cert() {
    let mut server = Server::builder();

    server.should_error();

    let server = server.build();
    let mut client = server.client();

    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            let store = ssl.ssl_context().cert_store();
            let cert = ssl.peer_certificate().unwrap();
            let cert_chain = ssl.peer_cert_chain().unwrap();

            assert_eq!(crate::store_objects_len(store), 0);

            X509StoreContext::new()
                .unwrap()
                .init(store, &cert, cert_chain, |store_ctx| {
                    assert!(!store_ctx.verify_cert().unwrap());
                    assert!(store_ctx.verify_result().is_err());

                    Ok(())
                })
                .unwrap();

            Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_UNKNOWN))
        });

    client.connect_err();
}

#[test]
fn trusted_with_set_cert() {
    let server = Server::builder().build();
    let mut client = server.client_with_root_ca();

    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            let store = ssl.ssl_context().cert_store();
            let cert = ssl.peer_certificate().unwrap();
            let cert_chain = ssl.peer_cert_chain().unwrap();

            assert_eq!(crate::store_objects_len(store), 1);

            X509StoreContext::new()
                .unwrap()
                .init(store, &cert, cert_chain, |store_ctx| {
                    assert!(store_ctx.verify_cert().unwrap());
                    assert_eq!(store_ctx.verify_result(), Ok(()));

                    Ok(())
                })
                .unwrap();

            Ok(())
        });

    client.connect();
}

#[test]
fn trusted_callback_override_ok() {
    let server = Server::builder().build();
    let mut client = server.client_with_root_ca();

    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, |ssl| {
            assert!(ssl.peer_certificate().is_some());

            Ok(())
        });

    client.connect();
}

#[test]
fn trusted_callback_override_bad() {
    let mut server = Server::builder();

    server.should_error();

    let server = server.build();
    let mut client = server.client_with_root_ca();

    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, |_| {
            Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_UNKNOWN))
        });

    client.connect_err();
}

#[test]
fn callback() {
    static CALLED_BACK: AtomicBool = AtomicBool::new(false);
    let server = Server::builder().build();
    let mut client = server.client();
    let expected = crate::TEST_CERT_DIGEST;

    client
        .ctx()
        .set_verify_callback(SslVerifyMode::PEER, |_, _| {
            panic!("verify callback should not be called");
        });

    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            CALLED_BACK.store(true, Ordering::SeqCst);

            let cert = ssl.peer_certificate().unwrap();
            let digest = cert.digest(MessageDigest::sha1()).unwrap();

            assert_eq!(hex::encode(digest), expected);

            Ok(())
        });

    client.connect();
    assert!(CALLED_BACK.load(Ordering::SeqCst));
}

#[test]
fn callback_uses_initial_context_after_context_swap() {
    let initial_called = Arc::new(AtomicBool::new(false));
    let initial_called_result = initial_called.clone();
    let replacement_called = Arc::new(AtomicBool::new(false));
    let replacement_called_result = replacement_called.clone();

    let server = Server::builder().build();
    let mut client = server.client();
    client.ctx().set_custom_verify_callback(
        SslVerifyMode::PEER,
        Box::new(move |_: &mut SslRef| {
            initial_called.store(true, Ordering::SeqCst);
            Ok(())
        }) as Box<dyn for<'a> Fn(&'a mut _) -> _ + Send + Sync>,
    );
    let mut client = client.build().builder();

    let mut replacement_context = SslContextBuilder::new(SslMethod::tls()).unwrap();
    replacement_context.set_custom_verify_callback(
        SslVerifyMode::PEER,
        Box::new(move |_: &mut SslRef| {
            replacement_called.store(true, Ordering::SeqCst);
            Ok(())
        }) as Box<dyn for<'a> Fn(&'a mut _) -> _ + Send + Sync>,
    );
    let replacement_context = replacement_context.build();
    client.ssl().set_ssl_context(&replacement_context).unwrap();

    client.connect();

    assert!(initial_called_result.load(Ordering::SeqCst));
    assert!(!replacement_called_result.load(Ordering::SeqCst));
}

#[test]
fn raw_ssl_new_custom_verify() {
    let server = Server::builder().build();
    let mut context = SslContextBuilder::new(SslMethod::tls()).unwrap();
    context.set_custom_verify_callback(SslVerifyMode::PEER, |_| Ok(()));
    let context = context.build();
    let ptr = NonNull::new(unsafe { ffi::SSL_new(context.as_ptr()) }).expect("SSL_new failed");
    let ssl = unsafe { Ssl::from_ptr(ptr.as_ptr()) };
    let mut stream = ssl.connect(server.connect_tcp()).unwrap();

    stream.read_exact(&mut [0]).unwrap();
}

#[test]
fn raw_ssl_callback_uses_initial_context_after_context_swap() {
    let initial_called = Arc::new(AtomicBool::new(false));
    let initial_called_result = initial_called.clone();
    let replacement_called = Arc::new(AtomicBool::new(false));
    let replacement_called_result = replacement_called.clone();

    let server = Server::builder().build();
    let mut initial_context = SslContextBuilder::new(SslMethod::tls()).unwrap();
    initial_context.set_custom_verify_callback(
        SslVerifyMode::PEER,
        Box::new(move |_: &mut SslRef| {
            initial_called.store(true, Ordering::SeqCst);
            Ok(())
        }) as Box<dyn for<'a> Fn(&'a mut _) -> _ + Send + Sync>,
    );
    let initial_context = initial_context.build();
    let ptr =
        NonNull::new(unsafe { ffi::SSL_new(initial_context.as_ptr()) }).expect("SSL_new failed");
    let mut ssl = unsafe { Ssl::from_ptr(ptr.as_ptr()) };

    let mut replacement_context = SslContextBuilder::new(SslMethod::tls()).unwrap();
    replacement_context.set_custom_verify_callback(
        SslVerifyMode::PEER,
        Box::new(move |_: &mut SslRef| {
            replacement_called.store(true, Ordering::SeqCst);
            Ok(())
        }) as Box<dyn for<'a> Fn(&'a mut _) -> _ + Send + Sync>,
    );
    ssl.set_ssl_context(&replacement_context.build()).unwrap();

    ssl.connect(server.connect_tcp()).unwrap();

    assert!(initial_called_result.load(Ordering::SeqCst));
    assert!(!replacement_called_result.load(Ordering::SeqCst));
}

#[test]
fn ssl_callback() {
    static CALLED_BACK: AtomicBool = AtomicBool::new(false);
    let server = Server::builder().build();
    let mut client = server.client().build().builder();
    let expected = crate::TEST_CERT_DIGEST;

    client
        .ssl()
        .set_verify_callback(SslVerifyMode::PEER, |_, _| {
            panic!("verify callback should not be called");
        });

    client
        .ssl()
        .set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            CALLED_BACK.store(true, Ordering::SeqCst);

            let cert = ssl.peer_certificate().unwrap();
            let digest = cert.digest(MessageDigest::sha1()).unwrap();

            assert_eq!(hex::encode(digest), expected);

            Ok(())
        });

    client.connect();
    assert!(CALLED_BACK.load(Ordering::SeqCst));
}

#[test]
fn both_callback() {
    static CALLED_BACK: AtomicBool = AtomicBool::new(false);
    let server = Server::builder().build();
    let mut client = server.client();

    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, |_| {
            panic!("verify callback should not be called");
        });

    let mut client = client.build().builder();
    let expected = crate::TEST_CERT_DIGEST;

    client
        .ssl()
        .set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            CALLED_BACK.store(true, Ordering::SeqCst);

            let cert = ssl.peer_certificate().unwrap();
            let digest = cert.digest(MessageDigest::sha1()).unwrap();

            assert_eq!(hex::encode(digest), expected);

            Ok(())
        });

    client.connect();
    assert!(CALLED_BACK.load(Ordering::SeqCst));
}

#[test]
fn retry() {
    let mut server = Server::builder();

    server.err_cb(|err| {
        let HandshakeError::Failure(handshake) = err else {
            panic!("expected failure error");
        };

        assert_eq!(
            handshake.error().to_string(),
            "[SSLV3_ALERT_CERTIFICATE_REVOKED]"
        );
    });

    let server = server.build();
    let mut client = server.client();
    static CALLED_BACK: AtomicBool = AtomicBool::new(false);

    client
        .ctx()
        .set_custom_verify_callback(SslVerifyMode::PEER, move |_| {
            if !CALLED_BACK.swap(true, Ordering::SeqCst) {
                return Err(SslVerifyError::Retry);
            }

            Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_REVOKED))
        });

    let HandshakeError::WouldBlock(handshake) = client.connect_err() else {
        panic!("should be WouldBlock");
    };

    assert!(CALLED_BACK.load(Ordering::SeqCst));
    assert!(handshake.error().would_block());
    assert_eq!(handshake.error().code(), ErrorCode::WANT_CERTIFICATE_VERIFY);
    handshake.handshake().unwrap_err();
}
