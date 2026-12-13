use super::server::Server;
use crate::crypto_buffer::CryptoBuffer;
use crate::ssl::{BorrowedSctList, BufferedSctList, Ssl, SslContext, SslMethod};

#[test]
fn set_signed_cert_timestamp_list() {
    let list = BufferedSctList::new(&[vec![0]]).unwrap();
    let borrowed = BorrowedSctList::from_bytes(list.as_bytes()).unwrap();
    let mut context = SslContext::builder(SslMethod::tls()).unwrap();
    context.set_signed_cert_timestamp_list(&list).unwrap();
    context.set_signed_cert_timestamp_list(&borrowed).unwrap();
    context
        .set_signed_cert_timestamp_list_bytes(list.as_bytes())
        .unwrap();
    assert!(context
        .set_signed_cert_timestamp_list_bytes(&[0, 0])
        .is_err());

    let context = context.build();
    let mut ssl = Ssl::new(&context).unwrap();

    ssl.set_signed_cert_timestamp_list(&list).unwrap();
    ssl.set_signed_cert_timestamp_list(&borrowed).unwrap();
    ssl.set_signed_cert_timestamp_list_bytes(list.as_bytes())
        .unwrap();
    assert!(ssl.set_signed_cert_timestamp_list_bytes(&[0, 0]).is_err());
}

#[test]
fn signed_cert_timestamp_list_bytes() {
    let list = BufferedSctList::new(&[vec![1, 2], vec![3]]).unwrap();
    let expected = list.as_bytes().to_vec();
    let mut server = Server::builder();
    server
        .ctx()
        .set_signed_cert_timestamp_list_bytes(list.as_bytes())
        .unwrap();
    let server = server.build();

    let client = server.client().build();
    let mut client = client.builder();
    assert!(client.ssl().signed_cert_timestamp_list_bytes().is_none());
    client.ssl().enable_signed_cert_timestamps();
    let stream = client.connect();

    assert_eq!(
        stream.ssl().signed_cert_timestamp_list_bytes(),
        Some(expected.as_slice())
    );
    let ssl_bytes = stream.ssl().signed_cert_timestamp_list_bytes().unwrap();
    let ssl_list = stream.ssl().signed_cert_timestamp_list().unwrap().unwrap();
    assert_eq!(ssl_list.as_bytes(), expected);
    assert_eq!(ssl_list.as_bytes().as_ptr(), ssl_bytes.as_ptr());
    assert_eq!(
        stream
            .ssl()
            .session()
            .unwrap()
            .signed_cert_timestamp_list_bytes(),
        Some(expected.as_slice())
    );
    let session = stream.ssl().session().unwrap();
    let session_bytes = session.signed_cert_timestamp_list_bytes().unwrap();
    let session_list = session.signed_cert_timestamp_list().unwrap().unwrap();
    assert_eq!(session_list.as_bytes(), expected);
    assert_eq!(session_list.as_bytes().as_ptr(), session_bytes.as_ptr());
}

#[test]
fn signed_cert_timestamp_list_bytes_absent() {
    let server = Server::builder().build();
    let client = server.client().build();
    let mut client = client.builder();
    client.ssl().enable_signed_cert_timestamps();
    let stream = client.connect();

    assert!(stream.ssl().signed_cert_timestamp_list_bytes().is_none());
    assert!(stream.ssl().signed_cert_timestamp_list().unwrap().is_none());
    assert!(stream
        .ssl()
        .session()
        .unwrap()
        .signed_cert_timestamp_list_bytes()
        .is_none());
    assert!(stream
        .ssl()
        .session()
        .unwrap()
        .signed_cert_timestamp_list()
        .unwrap()
        .is_none());
}

#[test]
fn signed_cert_timestamp_list_encodes_vecs() {
    let list = BufferedSctList::new(&[vec![1, 2], vec![3]]).unwrap();

    assert_eq!(list.as_bytes(), &[0, 7, 0, 2, 1, 2, 0, 1, 3]);
}

#[test]
fn signed_cert_timestamp_list_encodes_slices() {
    let scts: &[&[u8]] = &[&[1, 2], &[3]];
    let list = BufferedSctList::new(scts).unwrap();

    assert_eq!(list.as_bytes(), &[0, 7, 0, 2, 1, 2, 0, 1, 3]);
    assert_eq!((&list).into_iter().collect::<Vec<_>>(), scts);
    assert_eq!(
        format!("{list:?}"),
        r#"SctList { scts: [b"\x01\x02", b"\x03"] }"#
    );
}

#[test]
fn signed_cert_timestamp_list_from_bytes_borrows() {
    let bytes = [0, 7, 0, 2, 1, 2, 0, 1, 3];
    let list = BorrowedSctList::from_bytes(&bytes).unwrap();

    assert_eq!(list.as_bytes(), bytes);
    assert_eq!(list.as_bytes().as_ptr(), bytes.as_ptr());
    assert_eq!(
        format!("{list:?}"),
        r#"SctList { scts: [b"\x01\x02", b"\x03"] }"#
    );
}

#[test]
fn signed_cert_timestamp_list_converts_between_buffered_and_borrowed() {
    let buffered = BufferedSctList::new(&[&[1, 2][..], &[3][..]]).unwrap();
    let borrowed: BorrowedSctList<'_> = buffered.as_ref();

    assert_eq!(borrowed.as_bytes().as_ptr(), buffered.as_bytes().as_ptr());

    let copied: BufferedSctList = borrowed.to_buffered().unwrap();
    assert_eq!(copied.as_bytes(), buffered.as_bytes());
    assert_ne!(copied.as_bytes().as_ptr(), buffered.as_bytes().as_ptr());
    assert_eq!(copied.clone().as_bytes(), copied.as_bytes());
}

#[test]
fn signed_cert_timestamp_list_from_bytes_unchecked_stops_at_malformed_sct() {
    let bytes = [0, 6, 0, 1, 9, 0, 2, 8];
    let list = BorrowedSctList::from_bytes_unchecked(&bytes);

    assert_eq!(list.as_bytes().as_ptr(), bytes.as_ptr());
    assert_eq!((&list).into_iter().collect::<Vec<_>>(), &[&[9][..]]);
    assert_eq!(
        format!("{list:?}"),
        r#"SctList { scts: [b"\t"], trailing: b"\x00\x02\x08" }"#
    );
}

#[test]
fn signed_cert_timestamp_list_debug_includes_invalid_outer_length_as_trailing() {
    let list = BorrowedSctList::from_bytes_unchecked(&[0, 1, 0, 1, 9]);

    assert!(list.iter().next().is_none());
    assert_eq!(
        format!("{list:?}"),
        r#"SctList { scts: [], trailing: b"\x00\x01\x00\x01\t" }"#
    );
}

#[test]
fn signed_cert_timestamp_list_from_bytes_rejects_missing_list_length() {
    let error = BorrowedSctList::from_bytes(&[0]).unwrap_err();

    assert_eq!(
        error.to_string(),
        "encoded SCT list length is 1; at least 2 bytes are required"
    );
}

#[test]
fn signed_cert_timestamp_list_from_bytes_rejects_mismatched_list_length() {
    let error = BorrowedSctList::from_bytes(&[0, 2, 0]).unwrap_err();

    assert_eq!(
        error.to_string(),
        "encoded SCT payload length is 1, but the outer length declares 2"
    );
}

#[test]
fn signed_cert_timestamp_list_from_bytes_rejects_empty_list() {
    let error = BorrowedSctList::from_bytes(&[0, 0]).unwrap_err();

    assert_eq!(
        error.to_string(),
        "signed certificate timestamp list must contain at least one SCT"
    );
}

#[test]
fn signed_cert_timestamp_list_from_bytes_rejects_missing_sct_length() {
    let error = BorrowedSctList::from_bytes(&[0, 1, 0]).unwrap_err();

    assert_eq!(
        error.to_string(),
        "SCT at index 0 has 1 byte remaining, but its length requires 2 bytes"
    );
}

#[test]
fn signed_cert_timestamp_list_from_bytes_rejects_empty_sct() {
    let error = BorrowedSctList::from_bytes(&[0, 2, 0, 0]).unwrap_err();

    assert_eq!(error.to_string(), "SCT at index 0 must not be empty");
}

#[test]
fn signed_cert_timestamp_list_from_bytes_rejects_truncated_sct() {
    let error = BorrowedSctList::from_bytes(&[0, 3, 0, 2, 1]).unwrap_err();

    assert_eq!(
        error.to_string(),
        "SCT at index 0 declares length 2, but remaining data length is 1"
    );
}

#[test]
fn signed_cert_timestamp_list_rejects_empty_list() {
    let error = BufferedSctList::new::<&[u8]>(&[]).unwrap_err();

    assert_eq!(
        error.to_string(),
        "signed certificate timestamp list must contain at least one SCT"
    );
}

#[test]
fn signed_cert_timestamp_list_rejects_empty_sct() {
    let error = BufferedSctList::new(&[&[]]).unwrap_err();

    assert_eq!(error.to_string(), "SCT at index 0 must not be empty");
}

#[test]
fn signed_cert_timestamp_list_rejects_oversized_sct() {
    let error = BufferedSctList::new(&[vec![0; u16::MAX as usize + 1]]).unwrap_err();

    assert_eq!(
        error.to_string(),
        "SCT at index 0 is 65536 bytes, exceeding the maximum of 65535 bytes"
    );
}

#[test]
fn signed_cert_timestamp_list_rejects_oversized_payload() {
    let error = BufferedSctList::new(&[vec![0; u16::MAX as usize - 1]]).unwrap_err();

    assert_eq!(
        error.to_string(),
        "encoded SCT payload is 65536 bytes, exceeding the maximum of 65535 bytes"
    );
}

#[test]
fn signed_cert_timestamp_list_from_crypto_buffer_reuses_buffer() {
    let expected = BufferedSctList::new(&[vec![1, 2], vec![3]]).unwrap();
    let buffer = CryptoBuffer::copy_from_slice(expected.as_bytes()).unwrap();
    let buffer_ptr = buffer.as_bytes().as_ptr();

    let list = BufferedSctList::from_crypto_buffer(buffer).unwrap();
    assert_eq!(list.as_bytes().as_ptr(), buffer_ptr);
    assert_eq!(list.as_bytes(), expected.as_bytes());
    assert_eq!(
        list.iter().collect::<Vec<_>>(),
        vec![[1, 2].as_slice(), [3].as_slice()]
    );
}

#[test]
fn signed_cert_timestamp_list_from_crypto_buffer_rejects_malformed() {
    let empty = CryptoBuffer::copy_from_slice(&[0, 0]).unwrap();
    let error = BufferedSctList::from_crypto_buffer(empty).unwrap_err();
    assert_eq!(
        error.to_string(),
        "signed certificate timestamp list must contain at least one SCT"
    );

    let truncated = CryptoBuffer::copy_from_slice(&[0, 3, 0, 2, 1]).unwrap();
    let error = BufferedSctList::from_crypto_buffer(truncated).unwrap_err();
    assert_eq!(
        error.to_string(),
        "SCT at index 0 declares length 2, but remaining data length is 1"
    );
}
