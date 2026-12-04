use super::server::Server;
use crate::ssl::{self, AlpnProtocolList, Ssl, SslContext, SslMethod};

#[test]
fn set_alpn_protocol_list() {
    let list = AlpnProtocolList::new(&[b"h2"]).unwrap();
    let mut context = SslContext::builder(SslMethod::tls()).unwrap();
    context.set_alpn_protocol_list(&list).unwrap();
    context.set_alpn_protos(list.as_bytes()).unwrap();

    let context = context.build();
    let mut ssl = Ssl::new(&context).unwrap();
    ssl.set_alpn_protocol_list(&list).unwrap();
    ssl.set_alpn_protos(list.as_bytes()).unwrap();
}

/// Tests that when the `SslStream` is created as a server stream, the protocols
/// are correctly advertised to the client.
#[test]
fn server_advertises_multiple_protocols() {
    let mut server = Server::builder();
    let supported = AlpnProtocolList::new(&[&b"http/1.1"[..], &b"spdy/3.1"[..]]).unwrap();
    server
        .ctx()
        .set_alpn_protocol_list_callback(move |_, client| {
            supported
                .select_list_preferred(client)
                .ok_or(ssl::AlpnError::NOACK)
        });
    let server = server.build();

    let mut client = server.client();
    let protocols = AlpnProtocolList::new(&[b"spdy/3.1"]).unwrap();
    client.ctx().set_alpn_protocol_list(&protocols).unwrap();
    let stream = client.connect();
    assert_eq!(
        stream.ssl().selected_alpn_protocol(),
        Some(&b"spdy/3.1"[..])
    );
}

#[test]
fn protocol_list_callback_supports_custom_selection() {
    let mut server = Server::builder();
    server.ctx().set_alpn_protocol_list_callback(|_, client| {
        client.into_iter().nth(1).ok_or(ssl::AlpnError::NOACK)
    });
    let server = server.build();

    let mut client = server.client();
    let protocols = AlpnProtocolList::new(&[&b"http/1.1"[..], &b"spdy/3.1"[..]]).unwrap();
    client.ctx().set_alpn_protocol_list(&protocols).unwrap();
    let stream = client.connect();
    assert_eq!(
        stream.ssl().selected_alpn_protocol(),
        Some(&b"spdy/3.1"[..])
    );
}

#[test]
fn server_selects_none_fatally() {
    let mut server = Server::builder();
    let supported = AlpnProtocolList::new(&[&b"http/1.1"[..], &b"spdy/3.1"[..]]).unwrap();
    server
        .ctx()
        .set_alpn_protocol_list_callback(move |_, client| {
            supported
                .select_list_preferred(client)
                .ok_or(ssl::AlpnError::ALERT_FATAL)
        });
    server.should_error();
    let server = server.build();

    let mut client = server.client();
    client.ctx().set_alpn_protos(b"\x06http/2").unwrap();
    client.connect_err();
}

#[test]
fn server_selects_none() {
    let mut server = Server::builder();
    server.ctx().set_alpn_select_callback(|_, client| {
        ssl::select_next_proto(b"\x08http/1.1\x08spdy/3.1", client).ok_or(ssl::AlpnError::NOACK)
    });
    let server = server.build();

    let mut client = server.client();
    client.ctx().set_alpn_protos(b"\x06http/2").unwrap();
    let stream = client.connect();
    assert_eq!(None, stream.ssl().selected_alpn_protocol());
}

#[test]
fn select_next_proto_with_empty_lists() {
    assert_eq!(ssl::select_next_proto(b"", b""), None);
    assert_eq!(ssl::select_next_proto(b"", b"\x08http/1.1"), None);
    assert_eq!(ssl::select_next_proto(b"\x08http/1.1", b""), None);
}

#[test]
fn alpn_protocol_list_encodes_and_iterates() {
    let protocols: &[&[u8]] = &[b"h2", b"http/1.1"];
    let list = AlpnProtocolList::new(protocols).unwrap();

    assert_eq!(list.as_bytes(), b"\x02h2\x08http/1.1");
    assert_eq!(list.as_ref().into_iter().collect::<Vec<_>>(), protocols);
    assert_eq!(
        format!("{list:?}"),
        r#"AlpnProtocolList { items: [b"h2", b"http/1.1"] }"#
    );
}

#[test]
fn alpn_protocol_list_from_bytes_borrows() {
    let bytes = *b"\x02h2\x08http/1.1";
    let list = AlpnProtocolList::from_bytes(&bytes).unwrap();

    assert_eq!(list.as_bytes(), bytes);
    assert_eq!(list.as_bytes().as_ptr(), bytes.as_ptr());
}

#[test]
fn alpn_protocol_list_converts_between_owned_and_borrowed() {
    let owned = AlpnProtocolList::new(&[&b"h2"[..], &b"http/1.1"[..]]).unwrap();
    let borrowed: AlpnProtocolList<&[u8]> = owned.as_ref();

    assert_eq!(borrowed.as_bytes().as_ptr(), owned.as_bytes().as_ptr());
    let copied_borrowed = borrowed;
    assert_eq!(
        copied_borrowed.as_bytes().as_ptr(),
        borrowed.as_bytes().as_ptr()
    );
    assert_eq!(
        copied_borrowed.into_bytes().as_ptr(),
        borrowed.as_bytes().as_ptr()
    );
    let reborrowed: AlpnProtocolList<&[u8]> = borrowed.as_ref();
    assert_eq!(reborrowed.as_bytes().as_ptr(), borrowed.as_bytes().as_ptr());

    let copied: AlpnProtocolList<Vec<u8>> = borrowed.into_owned();
    assert_eq!(copied.as_bytes(), owned.as_bytes());
    assert_ne!(copied.as_bytes().as_ptr(), owned.as_bytes().as_ptr());
    assert_eq!(copied.clone().as_bytes(), copied.as_bytes());
    assert_eq!(copied.clone().into_bytes(), copied.as_bytes());
}

#[test]
fn alpn_protocol_list_from_bytes_unchecked_stops_at_malformed_protocol() {
    let bytes = *b"\x02h2\x03h";
    let list = AlpnProtocolList::from_bytes_unchecked(&bytes);

    assert_eq!(list.as_bytes().as_ptr(), bytes.as_ptr());
    assert_eq!(list.into_iter().collect::<Vec<_>>(), &[&b"h2"[..]]);
    assert_eq!(
        format!("{list:?}"),
        r#"AlpnProtocolList { items: [b"h2"], trailing: b"\x03h" }"#
    );
}

#[test]
fn alpn_protocol_list_selects_by_explicit_preference() {
    let supported = AlpnProtocolList::new(&[&b"h2"[..], &b"http/1.1"[..]]).unwrap();
    let input_bytes = *b"\x08http/1.1\x02h2";

    let input_preferred = {
        let input = AlpnProtocolList::from_bytes(&input_bytes).unwrap();
        supported.select_input_preferred(input).unwrap()
    };
    assert_eq!(input_preferred, b"http/1.1");
    assert_eq!(input_preferred.as_ptr(), input_bytes[1..].as_ptr());

    let list_preferred = {
        let input = AlpnProtocolList::from_bytes(&input_bytes).unwrap();
        supported.select_list_preferred(input).unwrap()
    };
    assert_eq!(list_preferred, b"h2");
    assert_eq!(list_preferred.as_ptr(), input_bytes[10..].as_ptr());
}

#[test]
fn alpn_protocol_list_rejects_invalid_protocols() {
    let empty = AlpnProtocolList::new(&[&b""[..]]).unwrap_err();
    assert_eq!(
        empty.to_string(),
        "ALPN protocol at index 0 must not be empty"
    );

    let oversized = AlpnProtocolList::new(&[vec![0; u8::MAX as usize + 1]]).unwrap_err();
    assert_eq!(
        oversized.to_string(),
        "ALPN protocol at index 0 is 256 bytes, exceeding the maximum of 255 bytes"
    );

    let truncated = AlpnProtocolList::from_bytes(b"\x03h2").unwrap_err();
    assert_eq!(
        truncated.to_string(),
        "ALPN protocol at index 0 declares length 3, but remaining data length is 2"
    );
}

#[test]
fn alpn_protocol_list_enforces_encoded_length_limit() {
    let mut protocols = vec![vec![0; u8::MAX as usize]; 255];
    protocols.push(vec![0; u8::MAX as usize - 1]);
    let maximum = AlpnProtocolList::new(&protocols).unwrap();
    assert_eq!(maximum.as_bytes().len(), u16::MAX as usize);

    protocols.push(vec![0]);
    let error = AlpnProtocolList::new(&protocols).unwrap_err();
    assert_eq!(
        error.to_string(),
        "encoded ALPN protocol list is 65537 bytes, exceeding the maximum of 65535 bytes"
    );
}

#[test]
fn server_without_alpn_does_not_select_a_protocol() {
    let server = Server::builder().build();

    let mut client = server.client();
    client.ctx().set_alpn_protos(b"\x06http/2").unwrap();
    let stream = client.connect();
    assert_eq!(None, stream.ssl().selected_alpn_protocol());
}
