use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(not(windows))]
use crate::ffi;
use crate::ssl::{
    ErrorCode, HandshakeError, MidHandshakeSslStream, Ssl, SslContext, SslContextBuilder,
    SslFiletype, SslMethod, SslSessionCacheMode, SslStream, SslVersion,
};

#[cfg(not(windows))]
#[test]
fn timeval_layout_matches_boring_sys() {
    use std::mem::{align_of, offset_of, size_of};

    assert_eq!(size_of::<libc::timeval>(), size_of::<ffi::timeval>());
    assert_eq!(align_of::<libc::timeval>(), align_of::<ffi::timeval>());
    assert_eq!(
        offset_of!(libc::timeval, tv_sec),
        offset_of!(ffi::timeval, tv_sec)
    );
    assert_eq!(
        offset_of!(libc::timeval, tv_usec),
        offset_of!(ffi::timeval, tv_usec)
    );

    fn assert_same_type<T>(_: &T, _: &T) {}

    let libc_timeval = libc::timeval::default();
    let ffi_timeval = ffi::timeval::default();
    assert_same_type(&libc_timeval.tv_sec, &ffi_timeval.tv_sec);
    assert_same_type(&libc_timeval.tv_usec, &ffi_timeval.tv_usec);
}

fn advance_handshake(
    handshake: &mut Option<MidHandshakeSslStream<TcpStream>>,
) -> Option<SslStream<TcpStream>> {
    match handshake.take().unwrap().handshake() {
        Ok(stream) => Some(stream),
        Err(HandshakeError::WouldBlock(next)) => {
            assert!(matches!(
                next.error().code(),
                ErrorCode::WANT_READ | ErrorCode::WANT_WRITE
            ));
            *handshake = Some(next);
            None
        }
        Err(error) => panic!("TLS handshake failed: {error}"),
    }
}

#[test]
fn session_psk_dhe_timeout() {
    const TIMEOUT: u32 = 1234;

    let mut server_context = SslContext::builder(SslMethod::tls()).unwrap();
    assert_eq!(
        server_context
            .use_thread_local_mock_clock(true)
            .unwrap_err()
            .to_string(),
        "the thread-local mock clock has not been set"
    );
    assert_eq!(
        SslContextBuilder::advance_thread_local_mock_clock(Duration::ZERO)
            .unwrap_err()
            .to_string(),
        "the thread-local mock clock has not been set"
    );
    assert_eq!(
        SslContextBuilder::set_thread_local_mock_clock(Duration::MAX)
            .unwrap_err()
            .to_string(),
        "the mock clock is outside the platform timeval range"
    );

    SslContextBuilder::set_thread_local_mock_clock(Duration::new(999_999, 999_999_999)).unwrap();
    assert_eq!(
        SslContextBuilder::advance_thread_local_mock_clock(Duration::MAX)
            .unwrap_err()
            .to_string(),
        "the mock clock is outside the platform timeval range"
    );
    SslContextBuilder::advance_thread_local_mock_clock(Duration::from_nanos(1)).unwrap();

    server_context
        .set_certificate_chain_file("src/ssl/test/cert.pem")
        .unwrap();
    server_context
        .set_private_key_file("test/key.pem", SslFiletype::PEM)
        .unwrap();
    server_context
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    server_context.set_session_psk_dhe_timeout(TIMEOUT);
    server_context.use_thread_local_mock_clock(true).unwrap();
    let server_context = server_context.build();

    let sessions = Arc::new(Mutex::new(Vec::new()));
    let mut client_context = SslContext::builder(SslMethod::tls()).unwrap();
    client_context
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    client_context.set_session_cache_mode(SslSessionCacheMode::CLIENT);
    client_context.use_thread_local_mock_clock(true).unwrap();
    let callback_sessions = sessions.clone();
    client_context.set_new_session_callback(move |_, session| {
        callback_sessions.lock().unwrap().push(session);
    });
    let client_context = client_context.build();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client_socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let server_socket = listener.accept().unwrap().0;
    client_socket.set_nonblocking(true).unwrap();
    server_socket.set_nonblocking(true).unwrap();

    let mut client_handshake = Some(
        Ssl::new(&client_context)
            .unwrap()
            .setup_connect(client_socket),
    );
    let mut server_handshake = Some(
        Ssl::new(&server_context)
            .unwrap()
            .setup_accept(server_socket),
    );
    let mut client = None;
    let mut server = None;
    for _ in 0..100 {
        if client.is_none() {
            client = advance_handshake(&mut client_handshake);
        }
        if server.is_none() {
            server = advance_handshake(&mut server_handshake);
        }
        if client.is_some() && server.is_some() {
            break;
        }
    }

    let mut client = client.expect("client handshake did not complete");
    let mut server = server.expect("server handshake did not complete");
    client.get_ref().set_nonblocking(false).unwrap();
    server.get_ref().set_nonblocking(false).unwrap();
    server.write_all(&[0]).unwrap();
    client.read_exact(&mut [0]).unwrap();

    let sessions = sessions.lock().unwrap();
    assert!(!sessions.is_empty());
    for session in &*sessions {
        assert!(session.ticket().is_some());
        assert_eq!(session.time(), 1_000_000);
        assert_eq!(session.timeout(), TIMEOUT);
    }
}
