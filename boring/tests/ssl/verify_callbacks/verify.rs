use crate::server::Server;
use boring::hash::MessageDigest;
use boring::ssl::{SslContextBuilder, SslMethod, SslVerifyMode};
use boring::x509::X509StoreContextRef;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[test]
fn untrusted_callback_override_ok() {
    let server = Server::builder().build();

    let mut client = server.client();
    client
        .ctx()
        .set_verify_callback(SslVerifyMode::PEER, |_, x509| {
            assert!(x509.current_cert().is_some());
            assert!(x509.verify_result().is_err());

            true
        });

    client.connect();
}

#[test]
fn untrusted_callback_override_bad() {
    let mut server = Server::builder();
    server.should_error();
    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_verify_callback(SslVerifyMode::PEER, |_, _| false);

    client.connect_err();
}

#[test]
fn trusted_callback_override_ok() {
    let server = Server::builder().build();
    let mut client = server.client_with_root_ca();

    client
        .ctx()
        .set_verify_callback(SslVerifyMode::PEER, |_, x509| {
            assert!(x509.current_cert().is_some());
            assert_eq!(x509.verify_result(), Ok(()));

            true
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
        .set_verify_callback(SslVerifyMode::PEER, |_, _| false);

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
        .set_verify_callback(SslVerifyMode::PEER, move |_, x509| {
            CALLED_BACK.store(true, Ordering::SeqCst);
            let cert = x509.current_cert().unwrap();
            let digest = cert.digest(MessageDigest::sha1()).unwrap();
            assert_eq!(hex::encode(digest), expected);
            true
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
    client.ctx().set_verify_callback(
        SslVerifyMode::PEER,
        Box::new(move |_: bool, _: &mut X509StoreContextRef| {
            initial_called.store(true, Ordering::SeqCst);
            true
        }) as Box<dyn for<'a> Fn(_, &'a mut _) -> _ + Send + Sync>,
    );
    let mut client = client.build().builder();

    let mut replacement_context = SslContextBuilder::new(SslMethod::tls()).unwrap();
    replacement_context.set_verify_callback(
        SslVerifyMode::PEER,
        Box::new(move |_: bool, _: &mut X509StoreContextRef| {
            replacement_called.store(true, Ordering::SeqCst);
            true
        }) as Box<dyn for<'a> Fn(_, &'a mut _) -> _ + Send + Sync>,
    );
    let replacement_context = replacement_context.build();
    client.ssl().set_ssl_context(&replacement_context).unwrap();

    client.connect();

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
        .set_verify_callback(SslVerifyMode::PEER, move |_, x509| {
            CALLED_BACK.store(true, Ordering::SeqCst);
            let cert = x509.current_cert().unwrap();
            let digest = cert.digest(MessageDigest::sha1()).unwrap();
            assert_eq!(hex::encode(digest), expected);
            true
        });

    client.connect();
    assert!(CALLED_BACK.load(Ordering::SeqCst));
}
