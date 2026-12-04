use foreign_types::ForeignType;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::ffi;
use crate::ssl::test::server::Server;
use crate::ssl::{
    ErrorCode, GetSessionPendingError, HandshakeError, MidHandshakeSslStream, Ssl, SslContext,
    SslContextBuilder, SslEarlyDataReason, SslFiletype, SslMethod, SslMockClockError, SslOptions,
    SslSession, SslSessionCacheMode, SslSessionRef, SslStream, SslVersion,
};

#[test]
fn idle_session() {
    let ctx = SslContext::builder(SslMethod::tls()).unwrap().build();
    let ssl = Ssl::new(&ctx).unwrap();
    assert!(ssl.session().is_none());
}

#[test]
fn active_session() {
    let server = Server::builder().build();

    let s = server.client().connect();

    let session = s.ssl().session().unwrap();
    let len = session.master_key_len();
    let mut buf = vec![0; len - 1];
    let copied = session.master_key(&mut buf);
    assert_eq!(copied, buf.len());
    let mut buf = vec![0; len + 1];
    let copied = session.master_key(&mut buf);
    assert_eq!(copied, len);
}

#[test]
fn early_data_reason_constants() {
    assert_eq!(
        SslEarlyDataReason::UNKNOWN,
        SslEarlyDataReason(ffi::ssl_early_data_reason_t::ssl_early_data_unknown)
    );
    assert_eq!(
        SslEarlyDataReason::DISABLED,
        SslEarlyDataReason(ffi::ssl_early_data_reason_t::ssl_early_data_disabled)
    );
    assert_eq!(
        SslEarlyDataReason::ACCEPTED,
        SslEarlyDataReason(ffi::ssl_early_data_reason_t::ssl_early_data_accepted)
    );
    assert_eq!(
        SslEarlyDataReason::PROTOCOL_VERSION,
        SslEarlyDataReason(ffi::ssl_early_data_reason_t::ssl_early_data_protocol_version)
    );
    assert_eq!(
        SslEarlyDataReason::PEER_DECLINED,
        SslEarlyDataReason(ffi::ssl_early_data_reason_t::ssl_early_data_peer_declined)
    );
    assert_eq!(
        SslEarlyDataReason::NO_SESSION_OFFERED,
        SslEarlyDataReason(ffi::ssl_early_data_reason_t::ssl_early_data_no_session_offered)
    );
    assert_eq!(
        SslEarlyDataReason::SESSION_NOT_RESUMED,
        SslEarlyDataReason(ffi::ssl_early_data_reason_t::ssl_early_data_session_not_resumed)
    );
    assert_eq!(
        SslEarlyDataReason::UNSUPPORTED_FOR_SESSION,
        SslEarlyDataReason(ffi::ssl_early_data_reason_t::ssl_early_data_unsupported_for_session)
    );
    assert_eq!(
        SslEarlyDataReason::HELLO_RETRY_REQUEST,
        SslEarlyDataReason(ffi::ssl_early_data_reason_t::ssl_early_data_hello_retry_request)
    );
    assert_eq!(
        SslEarlyDataReason::ALPN_MISMATCH,
        SslEarlyDataReason(ffi::ssl_early_data_reason_t::ssl_early_data_alpn_mismatch)
    );
    assert_eq!(
        SslEarlyDataReason::CHANNEL_ID,
        SslEarlyDataReason(ffi::ssl_early_data_reason_t::ssl_early_data_channel_id)
    );
    assert_eq!(
        SslEarlyDataReason::TICKET_AGE_SKEW,
        SslEarlyDataReason(ffi::ssl_early_data_reason_t::ssl_early_data_ticket_age_skew)
    );
    assert_eq!(
        SslEarlyDataReason::QUIC_PARAMETER_MISMATCH,
        SslEarlyDataReason(ffi::ssl_early_data_reason_t::ssl_early_data_quic_parameter_mismatch)
    );
    assert_eq!(
        SslEarlyDataReason::ALPS_MISMATCH,
        SslEarlyDataReason(ffi::ssl_early_data_reason_t::ssl_early_data_alps_mismatch)
    );
    assert!(SslEarlyDataReason::ACCEPTED.is_accepted());
    assert!(!SslEarlyDataReason::UNKNOWN.is_accepted());
    assert_eq!(SslEarlyDataReason::ACCEPTED.name(), Some("accepted"));
    assert_eq!(
        SslEarlyDataReason(ffi::ssl_early_data_reason_t(11)).name(),
        None
    );
}

#[test]
fn early_data_state() {
    let mut server = Server::builder();
    server
        .ctx()
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    server.ssl_cb(|ssl| {
        assert_eq!(ssl.early_data_reason(), SslEarlyDataReason::UNKNOWN);
        assert!(!ssl.in_early_data());
        ssl.set_early_data_enabled(true);
    });
    server.io_cb(|stream| {
        assert_eq!(
            stream.ssl().early_data_reason(),
            SslEarlyDataReason::NO_SESSION_OFFERED
        );
        assert!(!stream.ssl().in_early_data());
    });

    server.build().client().connect();
}

#[test]
fn session_ticket_and_id_context() {
    let context = SslContext::builder(SslMethod::tls()).unwrap().build();
    let session = unsafe {
        let session = ffi::SSL_SESSION_new(context.as_ptr());
        assert!(!session.is_null());
        SslSession::from_ptr(session)
    };

    assert_eq!(session.ticket(), None);
    assert_eq!(session.id_context(), b"");
    assert_eq!(session.ticket_lifetime_hint(), 0);

    let ticket = b"ticket";
    let id_context = b"context";
    unsafe {
        assert_eq!(
            ffi::SSL_SESSION_set_ticket(session.as_ptr(), ticket.as_ptr(), ticket.len()),
            1
        );
        assert_eq!(
            ffi::SSL_SESSION_set1_id_context(
                session.as_ptr(),
                id_context.as_ptr(),
                id_context.len()
            ),
            1
        );
    }

    assert_eq!(session.ticket(), Some(ticket.as_slice()));
    assert_eq!(session.id_context(), id_context);
}

#[test]
fn early_data_capable_session() {
    assert_session_early_data_capability(false);
    assert_session_early_data_capability(true);
}

fn assert_session_early_data_capability(enabled: bool) {
    let mut server = Server::builder();
    server
        .ctx()
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    server.ctx().set_early_data_enabled(enabled);
    let server = server.build();

    let found_session = Arc::new(AtomicBool::new(false));
    let mut client = server.client();
    client
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::CLIENT);
    client.ctx().set_early_data_enabled(enabled);
    let callback_found_session = found_session.clone();
    client.ctx().set_new_session_callback(move |_, session| {
        assert_eq!(session.is_early_data_capable(), enabled);
        callback_found_session.store(true, Ordering::SeqCst);
    });

    client.connect();

    assert!(found_session.load(Ordering::SeqCst));
}

#[test]
fn accepted_early_data() {
    const EARLY_DATA: &[u8] = b"early data";

    let server_context = early_data_server_context();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        accept_initial_session(&listener, &server_context);

        let socket = listener.accept().unwrap().0;
        let ssl = Ssl::new(&server_context).unwrap();
        let mut stream = ssl.accept(socket).unwrap();
        assert!(stream.ssl().in_early_data());
        assert!(stream.ssl().early_data_reason().is_accepted());
        assert!(stream.ssl().session_reused());

        let mut buf = [0; EARLY_DATA.len()];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(buf, EARLY_DATA);

        let mut one_rtt_data = [0];
        stream.read_exact(&mut one_rtt_data).unwrap();
        assert_eq!(one_rtt_data, [1]);
        assert!(!stream.ssl().in_early_data());
        assert!(stream.ssl().early_data_reason().is_accepted());
        stream.write_all(&[0]).unwrap();
    });

    let (client_context, sessions) = early_data_client_context();
    let session = connect_and_get_session(&client_context, addr, &sessions);
    let mut stream = connect_with_session(&client_context, addr, &session);
    assert!(stream.ssl().in_early_data());
    assert_eq!(stream.ssl_write(EARLY_DATA).unwrap(), EARLY_DATA.len());

    stream.do_handshake().unwrap();
    assert!(!stream.ssl().in_early_data());
    assert!(stream.ssl().early_data_reason().is_accepted());
    assert!(stream.ssl().session_reused());
    stream.write_all(&[1]).unwrap();
    stream.read_exact(&mut [0]).unwrap();

    server.join().unwrap();
}

#[test]
fn rejected_early_data() {
    const EARLY_DATA: &[u8] = b"early data";

    let server_context = early_data_server_context();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        accept_initial_session(&listener, &server_context);

        let socket = listener.accept().unwrap().0;
        let mut ssl = Ssl::new(&server_context).unwrap();
        ssl.set_early_data_enabled(false);
        assert!(ssl.accept(socket).is_err());
    });

    let (client_context, sessions) = early_data_client_context();
    let session = connect_and_get_session(&client_context, addr, &sessions);
    let mut stream = connect_with_session(&client_context, addr, &session);
    assert!(stream.ssl().in_early_data());
    assert_eq!(stream.ssl_write(EARLY_DATA).unwrap(), EARLY_DATA.len());

    let error = stream.do_handshake().unwrap_err();
    assert_eq!(error.code(), ErrorCode::EARLY_DATA_REJECTED);
    assert_eq!(
        stream.ssl().early_data_reason(),
        SslEarlyDataReason::PEER_DECLINED
    );
    let error = stream.do_handshake().unwrap_err();
    assert_eq!(error.code(), ErrorCode::EARLY_DATA_REJECTED);

    drop(stream);
    server.join().unwrap();
}

fn early_data_server_context() -> SslContext {
    let mut context = SslContext::builder(SslMethod::tls()).unwrap();
    context
        .set_certificate_chain_file("src/ssl/test/cert.pem")
        .unwrap();
    context
        .set_private_key_file("test/key.pem", SslFiletype::PEM)
        .unwrap();
    context
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    context.set_early_data_enabled(true);
    context.build()
}

fn early_data_client_context() -> (SslContext, Arc<Mutex<Vec<SslSession>>>) {
    let sessions = Arc::new(Mutex::new(Vec::new()));
    let callback_sessions = sessions.clone();
    let mut context = SslContext::builder(SslMethod::tls()).unwrap();
    context
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    context.set_early_data_enabled(true);
    context.set_session_cache_mode(SslSessionCacheMode::CLIENT);
    context.set_new_session_callback(move |_, session| {
        callback_sessions.lock().unwrap().push(session);
    });
    (context.build(), sessions)
}

fn accept_initial_session(listener: &TcpListener, context: &SslContext) {
    let socket = listener.accept().unwrap().0;
    let ssl = Ssl::new(context).unwrap();
    let mut stream = ssl.accept(socket).unwrap();
    stream.write_all(&[0]).unwrap();
}

fn connect_and_get_session(
    context: &SslContext,
    addr: SocketAddr,
    sessions: &Mutex<Vec<SslSession>>,
) -> SslSession {
    let ssl = Ssl::new(context).unwrap();
    let socket = TcpStream::connect(addr).unwrap();
    let mut stream = ssl.connect(socket).unwrap();
    stream.read_exact(&mut [0]).unwrap();
    drop(stream);

    let session = sessions.lock().unwrap().pop().unwrap();
    assert!(session.is_early_data_capable());
    session
}

fn connect_with_session(
    context: &SslContext,
    addr: SocketAddr,
    session: &SslSessionRef,
) -> SslStream<TcpStream> {
    let mut ssl = Ssl::new(context).unwrap();
    unsafe { ssl.set_session(session).unwrap() };
    let socket = TcpStream::connect(addr).unwrap();
    ssl.connect(socket).unwrap()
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
        server_context.use_thread_local_mock_clock(true),
        Err(SslMockClockError::ClockNotSet)
    );
    assert_eq!(
        SslContextBuilder::advance_thread_local_mock_clock(Duration::ZERO),
        Err(SslMockClockError::ClockNotSet)
    );
    SslContextBuilder::set_thread_local_mock_clock(Duration::from_secs(libc::time_t::MAX as u64))
        .unwrap();
    assert_eq!(
        SslContextBuilder::advance_thread_local_mock_clock(Duration::from_secs(1)),
        Err(SslMockClockError::TimeOutOfRange)
    );
    SslContextBuilder::set_thread_local_mock_clock(Duration::from_secs(999_999)).unwrap();
    SslContextBuilder::advance_thread_local_mock_clock(Duration::from_secs(1)).unwrap();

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
        assert_eq!(session.timeout(), TIMEOUT);
    }
}

#[test]
fn new_get_session_callback() {
    new_get_session_callback_impl(false);
}

#[test]
fn raw_ssl_new_get_session_callbacks() {
    new_get_session_callback_impl(true);
}

fn new_get_session_callback_impl(raw_ssl_new: bool) {
    let found_session = Arc::new(AtomicBool::new(false));
    let server_session_der = Arc::new(Mutex::new(None));
    let client_session_der = Arc::new(Mutex::new(None));

    let mut server = Server::builder();

    if raw_ssl_new {
        server.raw_ssl_new();
    }

    server.expected_connections_count(2);
    server
        .ctx()
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    server.ctx().set_options(SslOptions::NO_TICKET);
    server
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::SERVER | SslSessionCacheMode::NO_INTERNAL);
    let server_session_der_cb = server_session_der.clone();
    server.ctx().set_new_session_callback(move |_, session| {
        *server_session_der_cb.lock().unwrap() = Some(session.to_der().unwrap());
    });
    let server_session_der_cb = server_session_der.clone();
    let found_session_cb = found_session.clone();
    unsafe {
        server.ctx().set_get_session_callback(move |_, id| {
            let session_der = server_session_der_cb.lock().unwrap();
            let Some(der) = session_der.as_deref() else {
                return Ok(None);
            };

            let session = SslSession::from_der(der).unwrap();

            found_session_cb.store(true, Ordering::SeqCst);

            assert_eq!(id, session.id());

            Ok(Some(session))
        });
    }
    server.ctx().set_session_id_context(b"foo").unwrap();

    let server = server.build();

    let mut client = server.client();

    client
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::CLIENT);
    let client_session_der_cb = client_session_der.clone();
    client.ctx().set_new_session_callback(move |_, session| {
        *client_session_der_cb.lock().unwrap() = Some(session.to_der().unwrap());
    });

    let client = client.build();

    client.builder().connect();

    assert!(client_session_der.lock().unwrap().is_some());
    assert!(server_session_der.lock().unwrap().is_some());
    assert!(!found_session.load(Ordering::SeqCst));

    let mut ssl_builder = client.builder();

    unsafe {
        let client_session_der = client_session_der.lock().unwrap();
        ssl_builder
            .ssl()
            .set_session(&SslSession::from_der(client_session_der.as_deref().unwrap()).unwrap())
            .unwrap();
    }

    ssl_builder.connect();

    assert!(found_session.load(Ordering::SeqCst));
}

#[test]
fn new_get_session_callback_pending() {
    static CALLED_SERVER_CALLBACK: AtomicBool = AtomicBool::new(false);

    let mut server = Server::builder();

    server
        .ctx()
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    server.ctx().set_options(SslOptions::NO_TICKET);
    server
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::SERVER | SslSessionCacheMode::NO_INTERNAL);
    unsafe {
        server.ctx().set_get_session_callback(|_, _| {
            if !CALLED_SERVER_CALLBACK.swap(true, Ordering::SeqCst) {
                return Err(GetSessionPendingError);
            }

            Ok(None)
        });
    }
    server.ctx().set_session_id_context(b"foo").unwrap();
    server.err_cb(|error| {
        let HandshakeError::WouldBlock(mid_handshake) = error else {
            panic!("should be WouldBlock");
        };

        assert!(mid_handshake.error().would_block());
        assert_eq!(mid_handshake.error().code(), ErrorCode::PENDING_SESSION);

        let mut socket = mid_handshake.handshake().unwrap();

        socket.write_all(&[0]).unwrap();
    });

    let server = server.build();

    let mut client = server.client();

    client
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::CLIENT);

    client.connect();
}

#[test]
fn new_session_callback_swapped_ctx() {
    static CALLED_BACK: AtomicBool = AtomicBool::new(false);

    let mut server = Server::builder();
    server.ctx().set_session_id_context(b"foo").unwrap();

    let server = server.build();

    let mut client = server.client();

    client
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::CLIENT | SslSessionCacheMode::NO_INTERNAL);
    client
        .ctx()
        .set_new_session_callback(|_, _| CALLED_BACK.store(true, Ordering::SeqCst));

    let mut client = client.build().builder();

    let ctx = SslContextBuilder::new(SslMethod::tls()).unwrap().build();
    client.ssl().set_ssl_context(&ctx).unwrap();

    client.connect();

    assert!(CALLED_BACK.load(Ordering::SeqCst));
}

#[test]
fn session_cache_size() {
    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    ctx.set_session_cache_size(1234);
    let ctx = ctx.build();
    assert_eq!(ctx.session_cache_size(), 1234);
}
