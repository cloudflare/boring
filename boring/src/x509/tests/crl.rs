use foreign_types::{ForeignType, ForeignTypeRef};
use std::mem;
use std::ptr;

use crate::asn1::{Asn1Integer, Asn1Time};
use crate::bn::BigNum;
use crate::hash::MessageDigest;
use crate::nid::Nid;
use crate::pkey::{PKey, PKeyRef, Private};
use crate::stack::Stack;
use crate::x509::crl::{X509Crl, X509CrlBuilder, X509Revoked, X509RevokedBuilder};
use crate::x509::store::{X509Store, X509StoreBuilder};
use crate::x509::verify::X509VerifyFlags;
use crate::x509::X509Name;
use crate::x509::{
    X509Extension, X509ExtensionRef, X509NameRef, X509StoreContext, X509VerifyError, X509,
};
use crate::{cvt, cvt_nz, cvt_p, ffi};

const ROOT_CA: &[u8] = include_bytes!("../../../test/root-ca.pem");
const ROOT_KEY: &[u8] = include_bytes!("../../../test/root-ca.key");

fn root_ca() -> (X509, PKey<Private>) {
    (
        X509::from_pem(ROOT_CA).unwrap(),
        PKey::private_key_from_pem(ROOT_KEY).unwrap(),
    )
}

fn crl_time(offset: ffi::time_t) -> Asn1Time {
    Asn1Time::from_unix(super::fixture_verify_time() + offset).unwrap()
}

fn build_crl(
    issuer: &X509NameRef,
    signer: &PKeyRef<Private>,
    revoked: Option<X509Revoked>,
) -> X509Crl {
    build_crl_at(issuer, signer, -86_400, revoked, None)
}

fn build_crl_at(
    issuer: &X509NameRef,
    signer: &PKeyRef<Private>,
    last_update: ffi::time_t,
    revoked: Option<X509Revoked>,
    extension: Option<&X509ExtensionRef>,
) -> X509Crl {
    let mut builder = X509CrlBuilder::new().unwrap();
    builder.set_version(1).unwrap();
    builder.set_issuer_name(issuer).unwrap();
    builder.set_last_update(&crl_time(last_update)).unwrap();
    builder.set_next_update(&crl_time(86_400)).unwrap();
    if let Some(extension) = extension {
        builder.append_extension2(extension).unwrap();
    }
    if let Some(revoked) = revoked {
        builder.add_revoked(revoked).unwrap();
    }
    builder.signed(signer, MessageDigest::sha256()).unwrap()
}

fn build_unsorted_crl_der(issuer: &X509NameRef, signer: &PKeyRef<Private>) -> Vec<u8> {
    unsafe {
        let crl = X509Crl::from_ptr(cvt_p(ffi::X509_CRL_new()).unwrap());
        cvt(ffi::X509_CRL_set_version(crl.as_ptr(), 1)).unwrap();
        cvt(ffi::X509_CRL_set_issuer_name(crl.as_ptr(), issuer.as_ptr())).unwrap();
        cvt(ffi::X509_CRL_set1_lastUpdate(
            crl.as_ptr(),
            crl_time(-86_400).as_ptr(),
        ))
        .unwrap();
        cvt(ffi::X509_CRL_set1_nextUpdate(
            crl.as_ptr(),
            crl_time(86_400).as_ptr(),
        ))
        .unwrap();

        let revocation_date = crl_time(-43_200);
        for serial in (1..=8).rev() {
            let serial = Asn1Integer::from_bn(&BigNum::from_u32(serial).unwrap()).unwrap();
            let revoked = X509Revoked::new(&serial, &revocation_date).unwrap();
            cvt(ffi::X509_CRL_add0_revoked(crl.as_ptr(), revoked.as_ptr())).unwrap();
            mem::forget(revoked);
        }

        cvt(ffi::X509_CRL_sign(
            crl.as_ptr(),
            signer.as_ptr(),
            MessageDigest::sha256().as_ptr(),
        ))
        .unwrap();

        let len = cvt_nz(ffi::i2d_X509_CRL(crl.as_ptr(), ptr::null_mut())).unwrap();
        let mut der = vec![0; len.get()];
        cvt(ffi::i2d_X509_CRL(crl.as_ptr(), &mut der.as_mut_ptr())).unwrap();
        der
    }
}

fn crl_checking_store(root: &X509, crl: Option<&X509Crl>) -> X509Store {
    let mut builder = X509StoreBuilder::new().unwrap();
    builder.add_cert(root).unwrap();
    if let Some(crl) = crl {
        builder.add_crl(crl).unwrap();
    }
    builder
        .verify_param_mut()
        .set_flags(X509VerifyFlags::CRL_CHECK | X509VerifyFlags::CRL_CHECK_ALL);
    builder
        .verify_param_mut()
        .set_time(super::fixture_verify_time());
    builder.build()
}

#[test]
fn revoked_builder_and_crl_round_trip() {
    let cert = X509::from_pem(super::TEST_CERT).unwrap();
    let (root, root_key) = root_ca();
    let revocation_date = crl_time(-43_200);
    let extension = X509Extension::new(None, None, "1.2.3.4", "DER:01:01:FF").unwrap();

    let mut revoked =
        X509RevokedBuilder::new_with_serial_number(cert.serial_number(), &revocation_date).unwrap();
    revoked.append_extension(&extension).unwrap();
    let revoked = revoked.build();
    let revoked_clone = revoked.to_owned().unwrap();
    assert_eq!(revoked_clone.extensions().unwrap().len(), 1);

    let crl = build_crl_at(
        root.subject_name(),
        &root_key,
        -86_400,
        Some(revoked_clone),
        Some(&extension),
    );

    assert_eq!(crl.version(), 1);
    assert_eq!(crl.extensions().unwrap().len(), 1);
    let revoked = crl.revoked().unwrap().unwrap();
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].extensions().unwrap().len(), 1);
    assert_eq!(
        revoked[0].serial_number().to_bn().unwrap(),
        cert.serial_number().to_bn().unwrap()
    );
    assert!(crl.verify(&root.public_key().unwrap()).unwrap());

    let digest = crl.digest(MessageDigest::sha256()).unwrap();
    let from_der = X509Crl::from_der(&crl.to_der().unwrap()).unwrap();
    let from_pem = X509Crl::from_pem(&crl.to_pem().unwrap()).unwrap();
    assert_eq!(
        &*digest,
        &*from_der.digest(MessageDigest::sha256()).unwrap()
    );
    assert_eq!(
        &*digest,
        &*from_pem.digest(MessageDigest::sha256()).unwrap()
    );
    assert!(format!("{crl:#?}").contains("X509Revoked"));
    drop(crl.clone());
}

#[test]
fn revoked_builder_new_and_setters_round_trip() {
    let cert = X509::from_pem(super::TEST_CERT).unwrap();
    let (root, root_key) = root_ca();
    let revocation_date = crl_time(-43_200);
    let extension = X509Extension::new(None, None, "1.2.3.4", "DER:01:01:FF").unwrap();

    let mut revoked = X509RevokedBuilder::new().unwrap();
    revoked.set_serial_number(cert.serial_number()).unwrap();
    revoked.set_revocation_date(&revocation_date).unwrap();
    revoked.append_extension(&extension).unwrap();
    let revoked = revoked.build();
    assert_eq!(
        revoked.serial_number().to_bn().unwrap(),
        cert.serial_number().to_bn().unwrap()
    );
    assert!(revoked.revocation_date() == revocation_date);
    assert_eq!(revoked.extensions().unwrap().len(), 1);

    let crl = build_crl_at(
        root.subject_name(),
        &root_key,
        -86_400,
        Some(revoked),
        Some(&extension),
    );

    assert_eq!(crl.extensions().unwrap().len(), 1);
    let revoked = crl.get_revoked().unwrap();
    assert_eq!(revoked.len(), 1);
    assert_eq!(
        revoked[0].serial_number().to_bn().unwrap(),
        cert.serial_number().to_bn().unwrap()
    );
    assert!(revoked[0].revocation_date() == revocation_date);
    assert_eq!(revoked[0].extensions().unwrap().len(), 1);
}

#[test]
fn crl_builder_accepts_unsorted_revoked_entries() {
    let (root, root_key) = root_ca();
    let revocation_date = crl_time(-43_200);
    let mut builder = X509CrlBuilder::new().unwrap();
    builder.set_version(1).unwrap();
    builder.set_issuer_name(root.subject_name()).unwrap();
    builder.set_last_update(&crl_time(-86_400)).unwrap();
    builder.set_next_update(&crl_time(86_400)).unwrap();
    for serial in (1..=8).rev() {
        let serial = Asn1Integer::from_bn(&BigNum::from_u32(serial).unwrap()).unwrap();
        builder
            .add_revoked(X509Revoked::new(&serial, &revocation_date).unwrap())
            .unwrap();
    }

    let crl = builder.signed(&root_key, MessageDigest::sha256()).unwrap();
    let public_key = root.public_key().unwrap();
    assert!(crl.verify(&public_key).unwrap());
    let crl = X509Crl::from_der(&crl.to_der().unwrap()).unwrap();
    assert!(crl.verify(&public_key).unwrap());
}

#[test]
fn verifies_certificates_with_store_crls() {
    let cert = X509::from_pem(super::TEST_CERT).unwrap();
    let (root, root_key) = root_ca();
    let revoked = X509Revoked::new(cert.serial_number(), &crl_time(-43_200)).unwrap();
    let crl = build_crl(root.subject_name(), &root_key, Some(revoked));
    let store = crl_checking_store(&root, Some(&crl));
    let chain = Stack::new().unwrap();
    let mut context = X509StoreContext::new().unwrap();

    let (valid, result) = context
        .init(&store, &cert, &chain, |context| {
            let valid = context.verify_cert()?;
            Ok((valid, context.verify_result()))
        })
        .unwrap();
    assert!(!valid);
    assert_eq!(result, Err(X509VerifyError::CERT_REVOKED));
}

#[test]
fn store_uses_newest_builder_crl() {
    let cert = X509::from_pem(super::TEST_CERT).unwrap();
    let (root, root_key) = root_ca();
    let older_crl = build_crl_at(root.subject_name(), &root_key, -86_400, None, None);
    let revoked = X509Revoked::new(cert.serial_number(), &crl_time(-43_200)).unwrap();
    let newer_crl = build_crl_at(root.subject_name(), &root_key, -43_200, Some(revoked), None);

    let mut builder = X509StoreBuilder::new().unwrap();
    builder.add_cert(&root).unwrap();
    builder.add_crl(&older_crl).unwrap();
    builder.add_crl(&newer_crl).unwrap();
    builder
        .verify_param_mut()
        .set_flags(X509VerifyFlags::CRL_CHECK | X509VerifyFlags::CRL_CHECK_ALL);
    builder
        .verify_param_mut()
        .set_time(super::fixture_verify_time());
    let store = builder.build();
    let chain = Stack::new().unwrap();
    let mut context = X509StoreContext::new().unwrap();

    let (valid, result) = context
        .init(&store, &cert, &chain, |context| {
            let valid = context.verify_cert()?;
            Ok((valid, context.verify_result()))
        })
        .unwrap();
    assert!(!valid);
    assert_eq!(result, Err(X509VerifyError::CERT_REVOKED));
}

#[test]
fn revoked_entries_are_stable_during_verification() {
    let cert = X509::from_pem(super::TEST_CERT).unwrap();
    let (root, root_key) = root_ca();
    let crl = X509Crl::from_der(&build_unsorted_crl_der(root.subject_name(), &root_key)).unwrap();
    let revoked = crl.revoked().unwrap().unwrap();
    let before: Vec<_> = revoked
        .iter()
        .map(|entry| entry.serial_number().to_bn().unwrap())
        .collect();
    assert!(before.windows(2).all(|serials| serials[0] < serials[1]));
    assert!(crl.verify(&root.public_key().unwrap()).unwrap());

    let store = crl_checking_store(&root, Some(&crl));
    let chain = Stack::new().unwrap();
    let mut context = X509StoreContext::new().unwrap();
    let _ = context
        .init(&store, &cert, &chain, |context| context.verify_cert())
        .unwrap();

    let after: Vec<_> = revoked
        .iter()
        .map(|entry| entry.serial_number().to_bn().unwrap())
        .collect();
    assert_eq!(before, after);
}

#[test]
fn verifies_certificates_with_untrusted_crls() {
    let cert = X509::from_pem(super::TEST_CERT).unwrap();
    let (root, root_key) = root_ca();
    let store = crl_checking_store(&root, None);
    let chain = Stack::new().unwrap();

    let empty_crl = build_crl(root.subject_name(), &root_key, None);
    let mut crls = Stack::new().unwrap();
    crls.push(empty_crl).unwrap();
    let mut context = X509StoreContext::new().unwrap();
    assert!(context
        .init(&store, &cert, &chain, |context| {
            context.verify_cert_with_crls(crls)
        })
        .unwrap());

    let revoked = X509Revoked::new(cert.serial_number(), &crl_time(-43_200)).unwrap();
    let revoked_crl = build_crl(root.subject_name(), &root_key, Some(revoked));
    let mut crls = Stack::new().unwrap();
    crls.push(revoked_crl).unwrap();
    let (valid, result) = context
        .init(&store, &cert, &chain, |context| {
            let valid = context.verify_cert_with_crls(crls)?;
            Ok((valid, context.verify_result()))
        })
        .unwrap();
    assert!(!valid);
    assert_eq!(result, Err(X509VerifyError::CERT_REVOKED));
}

#[test]
fn rejects_crls_with_invalid_signatures() {
    let cert = X509::from_pem(super::TEST_CERT).unwrap();
    let (root, _) = root_ca();
    let wrong_key = super::pkey();
    let crl = build_crl(root.subject_name(), &wrong_key, None);
    assert!(!crl.verify(&root.public_key().unwrap()).unwrap());

    let store = crl_checking_store(&root, None);
    let chain = Stack::new().unwrap();
    let mut crls = Stack::new().unwrap();
    crls.push(crl).unwrap();
    let mut context = X509StoreContext::new().unwrap();
    let (valid, result) = context
        .init(&store, &cert, &chain, |context| {
            let valid = context.verify_cert_with_crls(crls)?;
            Ok((valid, context.verify_result()))
        })
        .unwrap();
    assert!(!valid);
    assert_eq!(result, Err(X509VerifyError::CRL_SIGNATURE_FAILURE));
}

#[test]
fn rejects_crls_with_wrong_ca() {
    let cert = X509::from_pem(super::TEST_CERT).unwrap();
    let (root, _) = root_ca();

    let mut wrong_root = X509Name::builder().unwrap();
    wrong_root
        .append_entry_by_nid(Nid::COMMONNAME, "foobar.com")
        .unwrap();
    let wrong_name = wrong_root.build();
    let wrong_key = super::pkey();
    let crl = build_crl(&wrong_name, &wrong_key, None);

    let store = crl_checking_store(&root, None);
    let chain = Stack::new().unwrap();
    let mut crls = Stack::new().unwrap();
    crls.push(crl).unwrap();
    let mut context = X509StoreContext::new().unwrap();
    let (valid, result) = context
        .init(&store, &cert, &chain, |context| {
            let valid = context.verify_cert_with_crls(crls)?;
            Ok((valid, context.verify_result()))
        })
        .unwrap();
    assert!(!valid);
    assert_eq!(result, Err(X509VerifyError::UNABLE_TO_GET_CRL));
}

#[test]
fn test_custom_time_crl() {
    let cert = X509::from_pem(super::TEST_CERT).unwrap();
    let (root, root_key) = root_ca();

    let revoked = X509Revoked::new(cert.serial_number(), &crl_time(-43_200)).unwrap();
    let crl = build_crl_at(
        root.subject_name(),
        &root_key,
        43_200, // not valid yet!
        Some(revoked),
        None,
    );

    let store = crl_checking_store(&root, None);
    let chain = Stack::new().unwrap();
    let mut crls = Stack::new().unwrap();
    crls.push(crl).unwrap();
    let mut context = X509StoreContext::new().unwrap();
    let (valid, result) = context
        .init(&store, &cert, &chain, |context| {
            let valid = context.verify_cert_with_crls(crls)?;
            Ok((valid, context.verify_result()))
        })
        .unwrap();
    assert!(!valid);
    assert_eq!(result, Err(X509VerifyError::CRL_NOT_YET_VALID));
}
