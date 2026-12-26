use super::server::Server;
use crate::hash::MessageDigest;
use crate::ssl::{
    SslContextBuilder, SslFiletype, SslMethod, SslOptions, SslVerifyMode, SslVersion,
};
use crate::x509::X509StoreContextRef;
use hex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[test]
fn untrusted() {
    let mut server = Server::builder();
    server.should_error();
    let server = server.build();

    let mut client = server.client();
    client.ctx().set_verify(SslVerifyMode::PEER);

    client.connect_err();
}

#[test]
fn trusted() {
    let server = Server::builder().build();
    let client = server.client_with_root_ca();

    client.connect();
}

#[test]
fn trusted_with_set_cert() {
    let server = Server::builder().build();

    let store = super::fixture_verify_store();

    let mut client = server.client();
    client.ctx().set_verify(SslVerifyMode::PEER);
    client.ctx().set_verify_cert_store(store.build()).unwrap();

    client.connect();
}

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
    let expected = super::TEST_CERT_DIGEST;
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
    let expected = super::TEST_CERT_DIGEST;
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

/// Verifies that an RSA leaf certificate whose keyUsage extension lacks the
/// bit required by the negotiated cipher suite is rejected when BoringSSL
/// enforces RSA keyUsage and accepted when enforcement is relaxed.
///
/// The test certificates live in `boring/test/rsa-key-usage-relaxed*.pem` and
/// were generated by `boring/test/generate-rsa-key-usage-relaxed-certs.sh`.
/// That script creates a leaf cert with `keyUsage = keyEncipherment` only (no
/// `digitalSignature`). Pinning the handshake to TLS 1.2 +
/// `ECDHE-RSA-AES128-GCM-SHA256` makes the required bit `digitalSignature`, so
/// the connection fails with `KEY_USAGE_BIT_INCORRECT` unless the
/// `relax-cert-validation` feature is enabled.
#[test]
fn rsa_key_usage_mismatch() {
    const CIPHER: &str = "ECDHE-RSA-AES128-GCM-SHA256";

    let mut server = Server::builder();
    server
        .ctx()
        .set_certificate_chain_file("test/rsa-key-usage-relaxed.pem")
        .unwrap();
    server
        .ctx()
        .set_private_key_file("test/rsa-key-usage-relaxed-key.pem", SslFiletype::PEM)
        .unwrap();
    server.ctx().set_options(SslOptions::NO_TLSV1_3);
    server.ctx().set_cipher_list(CIPHER).unwrap();
    server
        .ctx()
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    server
        .ctx()
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();

    let configure_client = |server: &Server| {
        let mut client = server.client();
        // These certificates are not valid at the shared fixture time, so
        // verify at a fixed time inside their validity period
        // (2026-06-26 to 2027-06-26): 2027-01-01T00:00:00Z.
        client
            .ctx()
            .cert_store_mut()
            .verify_param_mut()
            .set_time(1798761600);
        client.ctx().set_verify(SslVerifyMode::PEER);
        client
            .ctx()
            .set_ca_file("test/rsa-key-usage-relaxed-ca.pem")
            .unwrap();
        client.ctx().set_options(SslOptions::NO_TLSV1_3);
        client.ctx().set_cipher_list(CIPHER).unwrap();
        client
            .ctx()
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        client
            .ctx()
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        client
    };

    if cfg!(feature = "relax-cert-validation") {
        let server = server.build();
        configure_client(&server).connect();
    } else {
        server.should_error();
        let server = server.build();
        configure_client(&server).connect_err();
    }
}
