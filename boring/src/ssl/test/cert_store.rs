use foreign_types::{ForeignType, ForeignTypeRef};
use std::path::Path;

use crate::ssl::{SslContext, SslMethod};
use crate::x509::store::X509StoreBuilder;
use crate::x509::X509;

#[test]
fn test_mutable_store() {
    #![allow(deprecated)]

    let cert = include_bytes!("cert.pem");
    let cert = X509::from_pem(cert).unwrap();
    let cert2 = include_bytes!("../../../test/root-ca.pem");
    let cert2 = X509::from_pem(cert2).unwrap();

    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    ctx.cert_store_mut().add_cert(cert.clone()).unwrap();
    assert_eq!(1, ctx.cert_store().objects_len());

    ctx.set_cert_store_builder(X509StoreBuilder::new().unwrap());
    assert_eq!(0, ctx.cert_store().objects_len());

    ctx.cert_store_mut().add_cert(cert.clone()).unwrap();
    assert_eq!(1, ctx.cert_store().objects_len());

    let mut new_store = X509StoreBuilder::new().unwrap();
    new_store.add_cert(&cert).unwrap();
    new_store.add_cert(&cert2).unwrap();
    let new_store = new_store.build();
    assert_eq!(2, new_store.objects_len());

    ctx.set_cert_store_ref(&new_store);
    assert_eq!(2, ctx.cert_store().objects_len());
    assert!(std::ptr::eq(new_store.as_ptr(), ctx.cert_store().as_ptr()));

    let ctx = ctx.build();
    assert!(std::ptr::eq(new_store.as_ptr(), ctx.cert_store().as_ptr()));

    drop(new_store);
    assert_eq!(2, ctx.cert_store().objects_len());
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
fn shared_store_mutation_returns_error() {
    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    let shared = X509StoreBuilder::new().unwrap().build();
    ctx.set_cert_store_ref(&shared);

    assert!(ctx.try_cert_store_mut().is_err());
}

#[test]
fn shared_store_loading_returns_errors() {
    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    let shared = X509StoreBuilder::new().unwrap().build();
    ctx.set_cert_store_ref(&shared);

    assert!(!ctx
        .set_default_verify_paths()
        .unwrap_err()
        .errors()
        .is_empty());
    assert!(!ctx
        .set_ca_file(Path::new("unused"))
        .unwrap_err()
        .errors()
        .is_empty());
    assert!(!ctx
        .load_verify_locations(Some(Path::new("unused")), None)
        .unwrap_err()
        .errors()
        .is_empty());
}
