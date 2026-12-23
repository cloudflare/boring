use foreign_types::ForeignTypeRef;
use std::ffi::{c_int, c_long, c_void};
use std::io::{Read, Write};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::server::Server;
use crate::ffi;
use crate::ssl::{
    Ssl, SslContext, SslMethod, SslRef, SslSessionCacheMode, SslSessionRef, SslVersion,
};

/// A server for `connections` connections that sends back the four bytes it reads.
fn echo_server(version: SslVersion, connections: usize) -> Server {
    let mut server = Server::builder_full_chain();
    server.ctx().set_max_proto_version(Some(version)).unwrap();
    server.expected_connections_count(connections);
    server.io_cb(|mut stream| {
        let mut buf = [0; 4];
        stream.read_exact(&mut buf).unwrap();
        stream.write_all(&buf).unwrap();
    });
    server.build()
}

fn echo(stream: &mut (impl Read + Write)) {
    stream.write_all(b"ping").unwrap();
    let mut buf = [0; 4];
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");
}

fn session_has_peer(session: &SslSessionRef) -> bool {
    unsafe { !ffi::SSL_SESSION_get0_peer(session.as_ptr()).is_null() }
}

fn assert_released(ssl: &SslRef) {
    assert!(ssl.peer_certificate().is_none());
    assert!(ssl.peer_cert_chain().is_none());
}

fn connection_works_after_release(version: SslVersion) {
    let server = echo_server(version, 1);
    let mut stream = server.client_with_root_ca().connect();

    assert!(stream.ssl().peer_certificate().is_some());
    assert!(!stream.ssl().peer_cert_chain().unwrap().is_empty());
    let verify_result = stream.ssl().verify_result();
    assert_eq!(verify_result, Ok(()));
    let shared = stream.ssl().session().unwrap().to_owned();

    stream.ssl_mut().release_peer_x509().unwrap();

    assert_released(stream.ssl());
    assert_eq!(stream.ssl().verify_result(), verify_result);
    // A session someone else holds is left as it was.
    assert!(session_has_peer(&shared));
    let session = stream.ssl().session().unwrap();
    assert_eq!(session.id(), shared.id());
    assert_eq!(session.master_key_len(), shared.master_key_len());
    unsafe {
        assert_eq!(
            ffi::SSL_SESSION_is_resumable(session.as_ptr()),
            ffi::SSL_SESSION_is_resumable(shared.as_ptr()),
        );
    }

    // Releasing again is harmless.
    stream.ssl_mut().release_peer_x509().unwrap();
    echo(&mut stream);
}

#[test]
fn tls12_connection_works_after_release() {
    connection_works_after_release(SslVersion::TLS1_2);
}

#[test]
fn tls13_connection_works_after_release() {
    connection_works_after_release(SslVersion::TLS1_3);
}

#[test]
fn fails_before_the_handshake() {
    let server = echo_server(SslVersion::TLS1_3, 0);
    let ctx = server.client().build();
    let mut builder = ctx.builder();
    assert!(builder.ssl().release_peer_x509().is_err());
}

#[test]
fn tls12_session_resumes_after_release() {
    let server = echo_server(SslVersion::TLS1_2, 2);
    let client = server.client_with_root_ca().build();

    let mut stream = client.builder().connect();
    stream.ssl_mut().release_peer_x509().unwrap();
    let session = stream.ssl().session().unwrap().to_owned();
    echo(&mut stream);

    let mut builder = client.builder();
    unsafe { builder.ssl().set_session(&session).unwrap() };
    let mut stream = builder.connect();
    assert!(stream.ssl().session_reused());
    assert_eq!(stream.ssl().verify_result(), Ok(()));
    assert_released(stream.ssl());
    echo(&mut stream);
}

unsafe extern "C" fn on_x509_free(
    _parent: *mut c_void,
    freed: *mut c_void,
    _ad: *mut ffi::CRYPTO_EX_DATA,
    _index: c_int,
    _argl: c_long,
    _argp: *mut c_void,
) {
    if let Some(freed) = unsafe { freed.cast::<AtomicBool>().as_ref() } {
        freed.store(true, Ordering::SeqCst);
    }
}

#[test]
fn release_frees_the_certificates_of_a_resumed_tls12_session() {
    let server = echo_server(SslVersion::TLS1_2, 2);
    let client = server.client_with_root_ca().build();

    let mut stream = client.builder().connect();
    let session = stream.ssl().session().unwrap().to_owned();
    echo(&mut stream);
    drop(stream);

    let mut builder = client.builder();
    unsafe { builder.ssl().set_session(&session).unwrap() };
    let mut stream = builder.connect();
    assert!(stream.ssl().session_reused());
    drop(session);

    let freed = AtomicBool::new(false);
    unsafe {
        let index = ffi::X509_get_ex_new_index(
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            None,
            Some(on_x509_free),
        );
        let leaf = ffi::SSL_SESSION_get0_peer(stream.ssl().session().unwrap().as_ptr());
        assert!(!leaf.is_null());
        assert_eq!(
            ffi::X509_set_ex_data(leaf, index, ptr::from_ref(&freed).cast_mut().cast()),
            1
        );
    }
    stream.ssl_mut().release_peer_x509().unwrap();
    assert!(freed.load(Ordering::SeqCst));
    assert_released(stream.ssl());
    assert!(stream.ssl().session_reused());
    echo(&mut stream);
}

#[test]
fn tls13_ticket_received_after_release_resumes() {
    let server = echo_server(SslVersion::TLS1_3, 2);
    let tickets = Arc::new(Mutex::new(Vec::new()));

    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    ctx.cert_store_mut()
        .verify_param_mut()
        .set_time(super::fixture_verify_time());
    ctx.set_ca_file("test/root-ca.pem").unwrap();
    ctx.set_session_cache_mode(SslSessionCacheMode::CLIENT);
    ctx.set_new_session_callback({
        let tickets = tickets.clone();
        move |_, session| tickets.lock().unwrap().push(session)
    });
    let ctx = ctx.build();

    // The tickets arrive with the first read, so release before it.
    let ssl = Ssl::new(&ctx).unwrap();
    let mut stream = ssl.connect(server.connect_tcp()).unwrap();
    assert!(tickets.lock().unwrap().is_empty());
    stream.ssl_mut().release_peer_x509().unwrap();
    stream.read_exact(&mut [0]).unwrap();
    echo(&mut stream);
    let ticket = tickets.lock().unwrap().pop().unwrap();
    assert!(!session_has_peer(&ticket));

    let mut ssl = Ssl::new(&ctx).unwrap();
    unsafe { ssl.set_session(&ticket).unwrap() };
    let mut stream = ssl.connect(server.connect_tcp()).unwrap();
    assert!(stream.ssl().session_reused());
    assert_eq!(stream.ssl().verify_result(), Ok(()));
    assert_released(stream.ssl());
    stream.read_exact(&mut [0]).unwrap();
    echo(&mut stream);
}
