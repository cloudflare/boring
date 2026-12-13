use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use super::server::Server;
use crate::asn1::Asn1Time;
use crate::crypto_buffer::CryptoBuffer;
use crate::ec::{EcGroup, EcKey};
use crate::hash::MessageDigest;
use crate::nid::Nid;
use crate::pkey::{PKey, Private};
use crate::ssl::{
    BufferedSctList, SslCredential, SslCredentialBuilder, SslInfoCallbackMode, SslSession,
    SslSessionCacheMode, SslSignatureAlgorithm, SslVerifyMode,
};
use crate::x509::{X509NameBuilder, X509};

static LEAF_WITH_INTERMEDIATE_PEM: &[u8] =
    include_bytes!("../../../test/cert-with-intermediate.pem");
static INTERMEDIATE_CA_PEM: &[u8] = include_bytes!("../../../test/intermediate-ca.pem");
static KEY_PEM: &[u8] = include_bytes!("../../../test/key.pem");

fn cert_pem_to_crypto_buffer(pem: &[u8]) -> CryptoBuffer {
    let cert = X509::from_pem(pem).unwrap();
    CryptoBuffer::copy_from_slice(&cert.to_der().unwrap()).unwrap()
}

fn rsa_credential_builder() -> SslCredentialBuilder {
    let leaf = cert_pem_to_crypto_buffer(super::CERT);
    let key = PKey::private_key_from_pem(KEY_PEM).unwrap();

    let mut builder = SslCredential::new_x509().unwrap();
    builder.set_cert_chain(&[leaf]).unwrap();
    builder.set_private_key(&key).unwrap();
    builder
}

fn ecdsa_credential_builder() -> SslCredentialBuilder {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec_key = EcKey::generate(&group).unwrap();
    let key: PKey<Private> = PKey::from_ec_key(ec_key).unwrap();

    let mut name_builder = X509NameBuilder::new().unwrap();
    name_builder
        .append_entry_by_text("CN", "ecdsa.example")
        .unwrap();
    let name = name_builder.build();

    let not_before = Asn1Time::from_unix(super::fixture_verify_time() - 3600).unwrap();
    let not_after = Asn1Time::from_unix(super::fixture_verify_time() + 3600).unwrap();

    let mut cert_builder = X509::builder().unwrap();
    cert_builder.set_version(2).unwrap();
    cert_builder.set_subject_name(&name).unwrap();
    cert_builder.set_issuer_name(&name).unwrap();
    cert_builder.set_pubkey(&key).unwrap();
    cert_builder.set_not_before(&not_before).unwrap();
    cert_builder.set_not_after(&not_after).unwrap();
    cert_builder.sign(&key, MessageDigest::sha256()).unwrap();
    let cert = cert_builder.build();

    let leaf = CryptoBuffer::copy_from_slice(&cert.to_der().unwrap()).unwrap();
    let mut cred_builder = SslCredential::new_x509().unwrap();
    cred_builder.set_cert_chain(&[leaf]).unwrap();
    cred_builder.set_private_key(&key).unwrap();
    cred_builder
}

#[test]
fn x509_credential_handshake_with_chain_ocsp_and_scts() {
    let leaf = cert_pem_to_crypto_buffer(LEAF_WITH_INTERMEDIATE_PEM);
    let intermediate = cert_pem_to_crypto_buffer(INTERMEDIATE_CA_PEM);
    let key = PKey::private_key_from_pem(KEY_PEM).unwrap();
    let ocsp = CryptoBuffer::copy_from_slice(b"mock-ocsp-response").unwrap();
    let raw_scts =
        BufferedSctList::new(&[b"sct-alpha".as_slice(), b"sct-beta".as_slice()]).unwrap();
    let scts_buffer = CryptoBuffer::copy_from_slice(raw_scts.as_bytes()).unwrap();
    let scts = BufferedSctList::from_crypto_buffer(scts_buffer).unwrap();
    let expected_scts = scts.as_bytes().to_vec();

    let mut builder = SslCredential::new_x509().unwrap();
    builder.set_cert_chain(&[leaf, intermediate]).unwrap();
    builder.set_private_key(&key).unwrap();
    builder.set_ocsp_response(Some(&ocsp)).unwrap();
    builder.set_signed_cert_timestamp_list(&scts).unwrap();
    let credential = builder.build();
    assert!(credential.is_complete());

    let mut server = Server::builder_empty();
    server.ctx().add_credential(&credential).unwrap();
    let server = server.build();

    let mut client = server.client_with_root_ca();
    client.ctx().set_verify(SslVerifyMode::PEER);
    client.ctx().enable_ocsp_stapling();
    client.ctx().enable_signed_cert_timestamps();
    let stream = client.connect();

    assert_eq!(
        stream.ssl().ocsp_status(),
        Some(b"mock-ocsp-response".as_slice())
    );
    assert_eq!(
        stream.ssl().signed_cert_timestamp_list_bytes(),
        Some(expected_scts.as_slice())
    );
    let peer_chain = stream.ssl().peer_cert_chain().unwrap();
    assert_eq!(peer_chain.len(), 2);
}

#[test]
fn x509_credential_clear_ocsp_response() {
    let leaf = cert_pem_to_crypto_buffer(super::CERT);
    let key = PKey::private_key_from_pem(KEY_PEM).unwrap();
    let ocsp = CryptoBuffer::copy_from_slice(b"mock-ocsp-response").unwrap();

    let mut builder = SslCredential::new_x509().unwrap();
    builder.set_cert_chain(&[leaf]).unwrap();
    builder.set_private_key(&key).unwrap();
    builder.set_ocsp_response(Some(&ocsp)).unwrap();
    builder.set_ocsp_response(None).unwrap();
    let credential = builder.build();

    let mut server = Server::builder_empty();
    server.ctx().add_credential(&credential).unwrap();
    let server = server.build();

    let mut client = server.client_with_root_ca();
    client.ctx().set_verify(SslVerifyMode::PEER);
    client.ctx().enable_ocsp_stapling();
    let stream = client.connect();

    assert!(stream.ssl().ocsp_status().is_none());
}

#[test]
fn x509_multi_credential_selection_prefers_first_matching_slot() {
    let tag_index = SslCredential::new_ex_index::<&'static str>().unwrap();
    let selected = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let selected_clone = Arc::clone(&selected);

    let mut ecdsa_builder = ecdsa_credential_builder();
    ecdsa_builder.replace_ex_data(tag_index, "ecdsa");
    let ecdsa_cred = ecdsa_builder.build();

    let mut rsa_builder = rsa_credential_builder();
    rsa_builder.replace_ex_data(tag_index, "rsa");
    let rsa_cred = rsa_builder.build();

    let mut server = Server::builder_empty();
    server.expected_connections_count(2);
    server.ctx().add_credential(&ecdsa_cred).unwrap();
    server.ctx().add_credential(&rsa_cred).unwrap();
    server.ctx().set_info_callback(move |ssl, mode, _| {
        if mode == SslInfoCallbackMode::HANDSHAKE_DONE {
            let tag = *ssl
                .selected_credential()
                .unwrap()
                .ex_data(tag_index)
                .unwrap();
            selected_clone.lock().unwrap().push(tag);
        }
    });
    let server = server.build();

    let _ecdsa_stream = server.client().connect();

    let mut rsa_client = server.client();
    rsa_client
        .ctx()
        .set_verify_algorithm_prefs(&[
            SslSignatureAlgorithm::RSA_PSS_RSAE_SHA256,
            SslSignatureAlgorithm::RSA_PKCS1_SHA256,
        ])
        .unwrap();
    let _rsa_stream = rsa_client.connect();

    assert_eq!(*selected.lock().unwrap(), vec!["ecdsa", "rsa"]);
}

#[test]
fn clear_credentials_removes_and_replaces_inherited_credentials() {
    let tag_index = SslCredential::new_ex_index::<&'static str>().unwrap();

    let mut first_builder = rsa_credential_builder();
    first_builder.replace_ex_data(tag_index, "first");
    let first_cred = first_builder.build();

    let mut clear_server = Server::builder_empty();
    clear_server.ctx().add_credential(&first_cred).unwrap();
    clear_server.ssl_cb(|ssl| {
        ssl.clear_credentials();
    });
    clear_server.should_error();
    let clear_server = clear_server.build();
    let _ = clear_server.client().connect_err();

    let mut second_builder = rsa_credential_builder();
    second_builder.replace_ex_data(tag_index, "second");
    let second_cred = second_builder.build();

    let selected = Arc::new(Mutex::new(None::<&'static str>));
    let selected_clone = Arc::clone(&selected);

    let mut replace_server = Server::builder_empty();
    replace_server.ctx().add_credential(&first_cred).unwrap();
    replace_server.ssl_cb(move |ssl| {
        ssl.clear_credentials();
        ssl.add_credential(&second_cred).unwrap();
    });
    replace_server.ctx().set_info_callback(move |ssl, mode, _| {
        if mode == SslInfoCallbackMode::HANDSHAKE_DONE {
            let tag = *ssl
                .selected_credential()
                .unwrap()
                .ex_data(tag_index)
                .unwrap();
            *selected_clone.lock().unwrap() = Some(tag);
        }
    });
    let replace_server = replace_server.build();
    let _stream = replace_server.client().connect();

    assert_eq!(*selected.lock().unwrap(), Some("second"));
}

#[test]
fn credential_session_id_context_partitions_resumption() {
    let leaf = cert_pem_to_crypto_buffer(super::CERT);
    let key = PKey::private_key_from_pem(KEY_PEM).unwrap();

    let mut cred_a_builder = SslCredential::new_x509().unwrap();
    cred_a_builder
        .set_cert_chain(std::slice::from_ref(&leaf))
        .unwrap();
    cred_a_builder.set_private_key(&key).unwrap();
    cred_a_builder
        .set_session_id_context(b"partition-a")
        .unwrap();
    let cred_a = cred_a_builder.build();

    let mut cred_b_builder = SslCredential::new_x509().unwrap();
    cred_b_builder.set_cert_chain(&[leaf]).unwrap();
    cred_b_builder.set_private_key(&key).unwrap();
    cred_b_builder
        .set_session_id_context(b"partition-b")
        .unwrap();
    let cred_b = cred_b_builder.build();

    let connection_count = Arc::new(AtomicUsize::new(0));
    let mut server = Server::builder_empty();
    server.expected_connections_count(3);
    server.ssl_cb(move |ssl| {
        let current = connection_count.fetch_add(1, Ordering::SeqCst);
        if current < 2 {
            ssl.add_credential(&cred_a).unwrap();
        } else {
            ssl.add_credential(&cred_b).unwrap();
        }
    });
    let server = server.build();

    let saved_session = Arc::new(Mutex::new(None::<SslSession>));
    let saved_session_clone = Arc::clone(&saved_session);

    let mut first_client = server.client();
    first_client
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::CLIENT);
    first_client
        .ctx()
        .set_new_session_callback(move |_, session| {
            let mut guard = saved_session_clone.lock().unwrap();
            if guard.is_none() {
                *guard = Some(session);
            }
        });
    let first_stream = first_client.connect();
    assert!(!first_stream.ssl().session_reused());

    let ticket = saved_session.lock().unwrap().clone().unwrap();

    let second_client = server.client().build();
    let mut second_ssl = second_client.builder();
    unsafe { second_ssl.ssl().set_session(&ticket).unwrap() };
    let second_stream = second_ssl.connect();
    assert!(second_stream.ssl().session_reused());

    let third_client = server.client().build();
    let mut third_ssl = third_client.builder();
    unsafe { third_ssl.ssl().set_session(&ticket).unwrap() };
    let third_stream = third_ssl.connect();
    assert!(!third_stream.ssl().session_reused());
}
