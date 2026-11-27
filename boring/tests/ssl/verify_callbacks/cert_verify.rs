use boring::hash::MessageDigest;
use boring::ssl::{SslContextBuilder, SslMethod, SslVerifyMode};
use boring::x509::{X509StoreContext, X509StoreContextRef};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use crate::server::Server;

struct TrackDrop(Arc<AtomicUsize>);

impl Drop for TrackDrop {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn defers_store_context_ex_data_until_ssl_drop() {
    let index = X509StoreContext::new_ex_index().unwrap();
    let drops = Arc::new(AtomicUsize::new(0));
    let server = Server::builder().build();
    let mut client = server.client_with_root_ca();
    client.ctx().set_verify(SslVerifyMode::PEER);
    client.ctx().set_cert_verify_callback({
        let drops = drops.clone();
        move |context| {
            context.set_ex_data(index, TrackDrop(drops.clone()));
            context.verify_cert().unwrap()
        }
    });

    let stream = client.connect();
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    drop(stream);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

#[test]
fn error_when_trusted_but_callback_returns_false() {
    let mut server = Server::builder();
    server.should_error();
    let server = server.build();
    let mut client = server.client_with_root_ca();
    client.ctx().set_verify(SslVerifyMode::PEER);
    client.ctx().set_cert_verify_callback(|x509| {
        // The cert is OK
        assert!(x509.verify_cert().unwrap());
        assert!(x509.current_cert().is_some());
        assert!(x509.verify_result().is_ok());
        // But we return false
        false
    });

    client.connect_err();
}

#[test]
fn no_error_when_untrusted_but_callback_returns_true() {
    let server = Server::builder().build();
    let mut client = server.client();
    client.ctx().set_verify(SslVerifyMode::PEER);
    client.ctx().set_cert_verify_callback(|x509| {
        // The cert is not OK
        assert!(!x509.verify_cert().unwrap());
        assert!(x509.current_cert().is_some());
        assert!(x509.verify_result().is_err());
        // But we return true
        true
    });

    client.connect();
}

#[test]
fn callback_uses_current_context_after_context_swap() {
    let initial_called = Arc::new(AtomicBool::new(false));
    let initial_called_result = initial_called.clone();
    let replacement_called = Arc::new(AtomicBool::new(false));
    let replacement_called_result = replacement_called.clone();

    let server = Server::builder().build();
    let mut client = server.client();
    client.ctx().set_verify(SslVerifyMode::PEER);
    client
        .ctx()
        .set_cert_verify_callback(Box::new(move |_: &mut X509StoreContextRef| {
            initial_called.store(true, Ordering::SeqCst);
            true
        })
            as Box<dyn for<'a> Fn(&'a mut _) -> _ + Send + Sync>);
    let mut client = client.build().builder();

    let mut replacement_context = SslContextBuilder::new(SslMethod::tls()).unwrap();
    replacement_context.set_verify(SslVerifyMode::PEER);
    replacement_context.set_cert_verify_callback(Box::new(move |_: &mut X509StoreContextRef| {
        replacement_called.store(true, Ordering::SeqCst);
        true
    })
        as Box<dyn for<'a> Fn(&'a mut _) -> _ + Send + Sync>);
    let replacement_context = replacement_context.build();
    client.ssl().set_ssl_context(&replacement_context).unwrap();

    client.connect();

    assert!(!initial_called_result.load(Ordering::SeqCst));
    assert!(replacement_called_result.load(Ordering::SeqCst));
}

#[test]
fn no_error_when_trusted_and_callback_returns_true() {
    let server = Server::builder().build();
    let mut client = server.client_with_root_ca();
    client.ctx().set_verify(SslVerifyMode::PEER);
    client.ctx().set_cert_verify_callback(|x509| {
        // The cert is OK
        assert!(x509.verify_cert().unwrap());
        assert!(x509.current_cert().is_some());
        assert!(x509.verify_result().is_ok());
        // And we return true
        true
    });
    client.connect();
}

#[test]
fn callback_receives_correct_certificate() {
    // Server sends the full chain (leaf + root)...
    let server = Server::builder_full_chain().build();
    // but client doesn't load the root as trusted.
    // So we expect an error.
    let mut client = server.client();
    let leaf_sha1 = crate::cert_fixture::CERT_SHA1;
    let root_sha1 = crate::cert_fixture::ROOT_CA_SHA1;
    client.ctx().set_verify(SslVerifyMode::PEER);
    client.ctx().set_cert_verify_callback(move |x509| {
        assert!(!x509.verify_cert().unwrap());
        // This is set to the root, since that's the problematic cert.
        assert!(x509.current_cert().is_some());
        // This is set to the leaf, since that's the cert we're verifying.
        assert!(x509.cert().is_some());
        assert!(x509.verify_result().is_err());

        let root = x509
            .current_cert()
            .unwrap()
            .digest(MessageDigest::sha1())
            .unwrap();
        assert_eq!(hex::encode(root), root_sha1);

        let leaf = x509.cert().unwrap().digest(MessageDigest::sha1()).unwrap();
        assert_eq!(hex::encode(leaf), leaf_sha1);

        // Test that `untrusted` is set to the original chain.
        assert_eq!(x509.untrusted().unwrap().len(), 2);
        let leaf = x509
            .untrusted()
            .unwrap()
            .get(0)
            .unwrap()
            .digest(MessageDigest::sha1())
            .unwrap();
        assert_eq!(hex::encode(leaf), leaf_sha1);
        let root = x509
            .untrusted()
            .unwrap()
            .get(1)
            .unwrap()
            .digest(MessageDigest::sha1())
            .unwrap();
        assert_eq!(hex::encode(root), root_sha1);
        true
    });

    client.connect();
}

#[test]
fn callback_receives_correct_chain() {
    let server = Server::builder().build();
    let mut client = server.client_with_root_ca();
    let leaf_sha1 = crate::cert_fixture::CERT_SHA1;
    let root_sha1 = crate::cert_fixture::ROOT_CA_SHA1;
    client.ctx().set_verify(SslVerifyMode::PEER);
    client.ctx().set_cert_verify_callback(move |x509| {
        assert!(x509.verify_cert().unwrap());
        assert!(x509.current_cert().is_some());
        assert!(x509.verify_result().is_ok());
        let chain = x509.chain().unwrap();
        assert_eq!(chain.len(), 2);
        let leaf_cert = chain.get(0).unwrap();
        let leaf_digest = leaf_cert.digest(MessageDigest::sha1()).unwrap();
        assert_eq!(hex::encode(leaf_digest), leaf_sha1);
        let root_cert = chain.get(1).unwrap();
        let root_digest = root_cert.digest(MessageDigest::sha1()).unwrap();
        assert_eq!(hex::encode(root_digest), root_sha1);
        true
    });

    client.connect();
}
