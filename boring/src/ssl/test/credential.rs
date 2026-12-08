use std::sync::{Arc, Mutex};

use super::server::Server;
use crate::asn1::Asn1Time;
use crate::ec::{EcGroup, EcKey};
use crate::hash::MessageDigest;
use crate::nid::Nid;
use crate::pkey::{PKey, PKeyRef, Private};
use crate::rsa::Rsa;
use crate::ssl::{
    OwnedSctList, SslContext, SslCredential, SslInfoCallbackMode, SslMethod, SslOptions,
    SslVerifyMode, SslVersion,
};
use crate::x509::{X509NameBuilder, X509};

fn generate_ec_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec_key = EcKey::generate(&group).unwrap();
    PKey::from_ec_key(ec_key).unwrap()
}

fn generate_rsa_key() -> PKey<Private> {
    let rsa_key = Rsa::generate(2048).unwrap();
    PKey::from_rsa(rsa_key).unwrap()
}

fn generate_self_signed_cert(key: &PKeyRef<Private>, common_name: &str) -> X509 {
    let mut name_builder = X509NameBuilder::new().unwrap();
    name_builder
        .append_entry_by_text("CN", common_name)
        .unwrap();
    let name = name_builder.build();

    let mut cert_builder = X509::builder().unwrap();
    cert_builder.set_version(2).unwrap();
    cert_builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert_builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    cert_builder.set_subject_name(&name).unwrap();
    cert_builder.set_issuer_name(&name).unwrap();
    cert_builder.set_pubkey(key).unwrap();
    cert_builder.sign(key, MessageDigest::sha256()).unwrap();
    cert_builder.build()
}

fn build_x509_credential(
    key: &PKeyRef<Private>,
    cert: &X509,
    ocsp: &[u8],
    scts: &OwnedSctList,
    label_index: crate::ex_data::Index<SslCredential, &'static str>,
    label: &'static str,
) -> SslCredential {
    let cert_der = cert.to_der().unwrap();
    let mut cred = SslCredential::new_x509().unwrap();
    cred.set_cert_chain_der(&[cert_der]).unwrap();
    cred.set_private_key(key).unwrap();
    cred.set_ocsp_response(Some(ocsp)).unwrap();
    cred.set_signed_cert_timestamp_list(scts).unwrap();
    cred.replace_ex_data(label_index, label);
    assert!(cred.is_complete());
    cred.build()
}

#[test]
fn selects_between_ecdsa_and_rsa_credentials_by_cipher_compatibility() {
    let ec_key = generate_ec_key();
    let ec_cert = generate_self_signed_cert(&ec_key, "ecdsa.example");
    let ec_ocsp = b"ecdsa-ocsp-response";
    let ec_scts = OwnedSctList::new(&[vec![1, 2, 3]]).unwrap();

    let rsa_key = generate_rsa_key();
    let rsa_cert = generate_self_signed_cert(&rsa_key, "rsa.example");
    let rsa_ocsp = b"rsa-ocsp-response";
    let rsa_scts = OwnedSctList::new(&[vec![4, 5, 6]]).unwrap();

    let label_index = SslCredential::new_ex_index::<&'static str>().unwrap();
    let ec_cred = build_x509_credential(&ec_key, &ec_cert, ec_ocsp, &ec_scts, label_index, "ecdsa");
    let rsa_cred =
        build_x509_credential(&rsa_key, &rsa_cert, rsa_ocsp, &rsa_scts, label_index, "rsa");

    let selected_labels = Arc::new(Mutex::new(Vec::new()));
    let selected_labels_cb = Arc::clone(&selected_labels);

    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    ctx.set_min_proto_version(Some(SslVersion::TLS1_2)).unwrap();
    ctx.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
    ctx.set_cipher_list("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256")
        .unwrap();
    ctx.set_options(SslOptions::CIPHER_SERVER_PREFERENCE);
    ctx.add_credential(&ec_cred).unwrap();
    ctx.add_credential(&rsa_cred).unwrap();
    ctx.set_info_callback(move |ssl, mode, _value| {
        if mode == SslInfoCallbackMode::HANDSHAKE_DONE {
            let label = ssl
                .selected_credential()
                .and_then(|cred| cred.ex_data(label_index))
                .copied();
            selected_labels_cb.lock().unwrap().push(label);
        }
    });

    let mut server = Server::builder();
    *server.ctx() = ctx;
    server.expected_connections_count(2);
    let server = server.build();

    let mut ec_client_ctx = server.client();
    ec_client_ctx
        .ctx()
        .set_cipher_list("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256")
        .unwrap();
    ec_client_ctx.ctx().enable_ocsp_stapling();
    let ec_client = ec_client_ctx.build();
    let mut ec_conn = ec_client.builder();
    ec_conn.ssl().enable_signed_cert_timestamps();
    let ec_stream = ec_conn.connect();
    assert_eq!(
        ec_stream
            .ssl()
            .peer_certificate()
            .unwrap()
            .to_der()
            .unwrap(),
        ec_cert.to_der().unwrap()
    );
    assert_eq!(ec_stream.ssl().ocsp_status(), Some(ec_ocsp.as_slice()));
    assert_eq!(
        ec_stream.ssl().signed_cert_timestamp_list_bytes(),
        Some(ec_scts.as_bytes())
    );

    let mut rsa_client_ctx = server.client();
    rsa_client_ctx
        .ctx()
        .set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256")
        .unwrap();
    rsa_client_ctx.ctx().enable_ocsp_stapling();
    let rsa_client = rsa_client_ctx.build();
    let mut rsa_conn = rsa_client.builder();
    rsa_conn.ssl().enable_signed_cert_timestamps();
    let rsa_stream = rsa_conn.connect();
    assert_eq!(
        rsa_stream
            .ssl()
            .peer_certificate()
            .unwrap()
            .to_der()
            .unwrap(),
        rsa_cert.to_der().unwrap()
    );
    assert_eq!(rsa_stream.ssl().ocsp_status(), Some(rsa_ocsp.as_slice()));
    assert_eq!(
        rsa_stream.ssl().signed_cert_timestamp_list_bytes(),
        Some(rsa_scts.as_bytes())
    );

    drop(ec_stream);
    drop(rsa_stream);
    drop(server);

    assert_eq!(
        *selected_labels.lock().unwrap(),
        vec![Some("ecdsa"), Some("rsa")]
    );
}

#[test]
fn sends_leaf_and_intermediate_in_order() {
    let leaf = X509::from_pem(include_bytes!("../../../test/cert-with-intermediate.pem")).unwrap();
    let intermediate = X509::from_pem(include_bytes!("../../../test/intermediate-ca.pem")).unwrap();
    let expected_chain = [leaf.to_der().unwrap(), intermediate.to_der().unwrap()];
    let key = PKey::private_key_from_pem(super::KEY).unwrap();

    let mut cred = SslCredential::new_x509().unwrap();
    cred.set_cert_chain_der(&expected_chain).unwrap();
    cred.set_private_key(&key).unwrap();
    let mut server = Server::builder();
    server.ctx().add_credential(&cred.build()).unwrap();
    let server = server.build();

    let mut client = server.client_with_root_ca();
    client.ctx().set_verify(SslVerifyMode::PEER);
    let stream = client.connect();
    let chain = stream.ssl().peer_cert_chain().unwrap();
    assert_eq!(chain.len(), expected_chain.len());
    for (cert, expected) in chain.iter().zip(expected_chain) {
        assert_eq!(cert.to_der().unwrap(), expected);
    }
}

#[test]
fn select_certificate_callback_clears_and_adds_credentials() {
    let default_key = generate_ec_key();
    let default_cert = generate_self_signed_cert(&default_key, "default.example");

    let override_key = generate_ec_key();
    let override_cert = generate_self_signed_cert(&override_key, "override.example");
    let override_der = override_cert.to_der().unwrap();

    let mut override_cred = SslCredential::new_x509().unwrap();
    override_cred.set_cert_chain_der(&[override_der]).unwrap();
    override_cred.set_private_key(&override_key).unwrap();
    let override_cred = override_cred.build();

    let mut default_cred = SslCredential::new_x509().unwrap();
    default_cred
        .set_cert_chain_der(&[default_cert.to_der().unwrap()])
        .unwrap();
    default_cred.set_private_key(&default_key).unwrap();
    let default_cred = default_cred.build();

    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    ctx.add_credential(&default_cred).unwrap();
    ctx.set_select_certificate_callback(move |mut client_hello| {
        client_hello.ssl_mut().clear_certs();
        client_hello
            .ssl_mut()
            .add_credential(&override_cred)
            .unwrap();
        Ok(())
    });

    let mut server = Server::builder();
    *server.ctx() = ctx;
    let server = server.build();

    let stream = server.client().connect();
    assert_eq!(
        stream.ssl().peer_certificate().unwrap().to_der().unwrap(),
        override_cert.to_der().unwrap()
    );
}

#[test]
fn set_ocsp_response_none_clears_stapled_response() {
    let key = generate_ec_key();
    let cert = generate_self_signed_cert(&key, "ocsp-clear.example");

    let mut cred = SslCredential::new_x509().unwrap();
    cred.set_cert_chain_der(&[cert.to_der().unwrap()]).unwrap();
    cred.set_private_key(&key).unwrap();
    cred.set_ocsp_response(Some(b"initial-ocsp")).unwrap();
    cred.set_ocsp_response(None).unwrap();
    let cred = cred.build();

    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    ctx.add_credential(&cred).unwrap();

    let mut server = Server::builder();
    *server.ctx() = ctx;
    let server = server.build();

    let mut client = server.client();
    client.ctx().enable_ocsp_stapling();
    let stream = client.connect();
    assert_eq!(stream.ssl().ocsp_status(), None);
}
