use super::server::Server;
use crate::error::ErrorStack;
use crate::hmac::HmacCtxRef;
use crate::ssl::test::MessageDigest;
use crate::ssl::HandshakeError;
use crate::ssl::Ssl;
use crate::ssl::SslContext;
use crate::ssl::SslFiletype;
use crate::ssl::SslMethod;
use crate::ssl::SslRef;
use crate::ssl::SslSession;
use crate::ssl::SslSessionCacheMode;
use crate::ssl::SslVersion;
use crate::ssl::TicketCipher;
use crate::ssl::TicketHmacCtx;
use crate::ssl::TicketKeyCallbackResult;
use crate::ssl::TicketKeyIv;
use crate::ssl::TicketKeyName;
use crate::ssl::TicketKeyOperation;
use crate::ssl::TicketKeyOutcome;
use crate::symm::Cipher;
use crate::symm::CipherCtxRef;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::OnceLock;
use std::sync::{Arc, Mutex};

static SUCCESS_ENCRYPTION_CALLED_BACK: AtomicU8 = AtomicU8::new(0);
static SUCCESS_DECRYPTION_CALLED_BACK: AtomicU8 = AtomicU8::new(0);
static NOOP_ENCRYPTION_CALLED_BACK: AtomicU8 = AtomicU8::new(0);
static NOOP_DECRYPTION_CALLED_BACK: AtomicU8 = AtomicU8::new(0);

#[test]
fn resume_session() {
    static SESSION_TICKET: OnceLock<SslSession> = OnceLock::new();
    static NST_RECIEVED_COUNT: AtomicU8 = AtomicU8::new(0);

    let mut server = Server::builder();
    server.expected_connections_count(2);
    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::CLIENT);
    client.ctx().set_new_session_callback(|_, session| {
        NST_RECIEVED_COUNT.fetch_add(1, Ordering::SeqCst);
        // The server sends multiple session tickets but we only care to retrieve one.
        let _ = SESSION_TICKET.set(session);
    });
    let ssl_stream = client.connect();

    assert!(!ssl_stream.ssl().session_reused());
    assert!(SESSION_TICKET.get().is_some());
    assert_eq!(NST_RECIEVED_COUNT.load(Ordering::SeqCst), 2);

    // Retrieve the session ticket
    let session_ticket = SESSION_TICKET.get().unwrap();

    // Attempt to resume the connection using the session ticket
    let client_2 = server.client();
    let mut ssl_builder = client_2.build().builder();
    unsafe { ssl_builder.ssl().set_session(session_ticket).unwrap() };
    let ssl_stream_2 = ssl_builder.connect();

    assert!(ssl_stream_2.ssl().session_reused());
}

#[test]
fn ticket_key_callback_uses_initial_context_after_context_swap() {
    #[allow(clippy::type_complexity)]
    fn callback(
        called: &Arc<AtomicBool>,
    ) -> Box<
        dyn Fn(
                &SslRef,
                &mut TicketKeyName,
                &mut TicketKeyIv,
                &mut CipherCtxRef,
                &mut HmacCtxRef,
                bool,
            ) -> TicketKeyCallbackResult
            + Send
            + Sync,
    > {
        let called = called.clone();
        Box::new(move |_, _, _, _, _, _| {
            called.store(true, Ordering::SeqCst);
            TicketKeyCallbackResult::Error
        })
    }

    let mut server = Server::builder();
    let initial_called = Arc::new(AtomicBool::new(false));
    unsafe {
        server
            .ctx()
            .set_ticket_key_callback(callback(&initial_called));
    }

    let mut replacement_context = SslContext::builder(SslMethod::tls()).unwrap();
    replacement_context
        .set_certificate_chain_file("src/ssl/test/cert.pem")
        .unwrap();
    replacement_context
        .set_private_key_file("test/key.pem", SslFiletype::PEM)
        .unwrap();
    let replacement_called = Arc::new(AtomicBool::new(false));
    unsafe {
        replacement_context.set_ticket_key_callback(callback(&replacement_called));
    }
    let replacement_context = replacement_context.build();
    server.ssl_cb(move |ssl| ssl.set_ssl_context(&replacement_context).unwrap());
    server.should_error();

    let server = server.build();
    let client_context = SslContext::builder(SslMethod::tls()).unwrap().build();
    Ssl::new(&client_context)
        .unwrap()
        .connect(server.connect_tcp())
        .unwrap();
    drop(server);

    assert!(initial_called.load(Ordering::SeqCst));
    assert!(!replacement_called.load(Ordering::SeqCst));
}

#[test]
fn legacy_callback_renew_result_succeeds_when_encrypting() {
    static SESSION_TICKET: OnceLock<SslSession> = OnceLock::new();
    static NST_RECIEVED_COUNT: AtomicU8 = AtomicU8::new(0);

    let mut server = Server::builder();
    server.expected_connections_count(2);
    unsafe {
        server
            .ctx()
            .set_ticket_key_callback(test_legacy_ticket_key_callback);
    };
    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::CLIENT);
    client.ctx().set_new_session_callback(|_, session| {
        NST_RECIEVED_COUNT.fetch_add(1, Ordering::SeqCst);
        // The server sends multiple session tickets but we only care to retrieve one.
        let _ = SESSION_TICKET.set(session);
    });
    let ssl_stream = client.connect();

    assert!(!ssl_stream.ssl().session_reused());
    assert!(SESSION_TICKET.get().is_some());
    assert_eq!(SUCCESS_ENCRYPTION_CALLED_BACK.load(Ordering::SeqCst), 2);
    assert_eq!(SUCCESS_DECRYPTION_CALLED_BACK.load(Ordering::SeqCst), 0);
    assert_eq!(NST_RECIEVED_COUNT.load(Ordering::SeqCst), 2);

    // Retrieve the session ticket
    let session_ticket = SESSION_TICKET.get().unwrap();

    // Attempt to resume the connection using the session ticket
    let client_2 = server.client();
    let mut ssl_builder = client_2.build().builder();
    unsafe { ssl_builder.ssl().set_session(session_ticket).unwrap() };
    let ssl_stream_2 = ssl_builder.connect();

    assert!(ssl_stream_2.ssl().session_reused());
    assert_eq!(SUCCESS_ENCRYPTION_CALLED_BACK.load(Ordering::SeqCst), 4);
    assert_eq!(SUCCESS_DECRYPTION_CALLED_BACK.load(Ordering::SeqCst), 1);
}

#[test]
fn ticket_key_handler_accepts_and_renews() {
    #[derive(Default)]
    struct ClientState {
        session_ticket: Option<SslSession>,
        received_count: u8,
    }

    let handler_state = Arc::new(Mutex::new(TicketKeyHandlerState::default()));
    let handler_state_index =
        SslContext::new_ex_index::<Arc<Mutex<TicketKeyHandlerState>>>().unwrap();
    let client_state = Arc::new(Mutex::new(ClientState::default()));

    let mut server = Server::builder();
    server.expected_connections_count(3);
    server
        .ctx()
        .set_ex_data(handler_state_index, handler_state.clone());
    server
        .ctx()
        .set_ticket_key_handler(move |ssl, hmac_ctx, operation| {
            let session_ctx = ssl.session_ctx();
            let state = session_ctx.ex_data(handler_state_index).unwrap();
            test_ticket_key_handler(state, hmac_ctx, operation)
        })
        .unwrap();
    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::CLIENT);
    let callback_state = client_state.clone();
    client.ctx().set_new_session_callback(move |_, session| {
        let mut state = callback_state.lock().unwrap();
        state.received_count += 1;
        state.session_ticket.get_or_insert(session);
    });
    let ssl_stream = client.connect();

    assert!(!ssl_stream.ssl().session_reused());
    let session_ticket = {
        let state = client_state.lock().unwrap();
        assert_eq!(state.received_count, 2);
        state.session_ticket.clone().unwrap()
    };
    {
        let state = handler_state.lock().unwrap();
        assert_eq!(state.encryption_count, 2);
        assert_eq!(state.decryption_count, 0);
    }

    let client_2 = server.client();
    let mut ssl_builder = client_2.build().builder();
    unsafe { ssl_builder.ssl().set_session(&session_ticket).unwrap() };
    let ssl_stream_2 = ssl_builder.connect();

    assert!(ssl_stream_2.ssl().session_reused());
    {
        let state = handler_state.lock().unwrap();
        assert_eq!(state.encryption_count, 4);
        assert_eq!(state.decryption_count, 1);
    }

    let client_3 = server.client();
    let mut ssl_builder = client_3.build().builder();
    unsafe { ssl_builder.ssl().set_session(&session_ticket).unwrap() };
    let ssl_stream_3 = ssl_builder.connect();

    assert!(ssl_stream_3.ssl().session_reused());
    let state = handler_state.lock().unwrap();
    assert_eq!(state.encryption_count, 6);
    assert_eq!(state.decryption_count, 2);
}

#[test]
fn ticket_key_handler_declines_encryption() {
    let handler_count = Arc::new(Mutex::new(0));
    let handler_count_index = SslContext::new_ex_index::<Arc<Mutex<u8>>>().unwrap();
    let ticket_count = Arc::new(Mutex::new(0));

    let mut server = Server::builder();
    server
        .ctx()
        .set_ex_data(handler_count_index, handler_count.clone());
    server
        .ctx()
        .set_ticket_key_handler(move |ssl, _, operation| {
            assert!(matches!(operation, TicketKeyOperation::Encrypt { .. }));
            let session_ctx = ssl.session_ctx();
            let count = session_ctx.ex_data(handler_count_index).unwrap();
            *count.lock().unwrap() += 1;
            Ok(TicketKeyOutcome::Decline)
        })
        .unwrap();
    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::CLIENT);
    let callback_count = ticket_count.clone();
    client.ctx().set_new_session_callback(move |_, _| {
        *callback_count.lock().unwrap() += 1;
    });
    let ssl_stream = client.connect();

    assert!(!ssl_stream.ssl().session_reused());
    assert_eq!(*handler_count.lock().unwrap(), 2);
    assert_eq!(*ticket_count.lock().unwrap(), 0);
}

#[test]
fn ticket_key_handler_error_aborts_handshake() {
    const ERROR_MESSAGE: &str = "ticket key handler failure";

    let handler_count = Arc::new(Mutex::new(0));
    let handler_count_index = SslContext::new_ex_index::<Arc<Mutex<u8>>>().unwrap();

    let mut server = Server::builder();
    server
        .ctx()
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    server
        .ctx()
        .set_ex_data(handler_count_index, handler_count.clone());
    server
        .ctx()
        .set_ticket_key_handler(move |ssl, _, _| {
            let session_ctx = ssl.session_ctx();
            let count = session_ctx.ex_data(handler_count_index).unwrap();
            *count.lock().unwrap() += 1;
            Err(ErrorStack::internal_error_str(ERROR_MESSAGE))
        })
        .unwrap();
    server.err_cb(|error| {
        let HandshakeError::Failure(handshake) = error else {
            panic!("expected handshake failure");
        };
        assert!(handshake.error().to_string().contains(ERROR_MESSAGE));
    });
    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    client.connect_err();
    drop(server);

    assert_eq!(*handler_count.lock().unwrap(), 1);
}

#[test]
fn ticket_key_handler_requires_x509() {
    let method = unsafe { SslMethod::tls_with_buffer() };
    let mut context = SslContext::builder(method).unwrap();

    let result =
        context.set_ticket_key_handler(|_, _, _| Ok::<_, ErrorStack>(TicketKeyOutcome::Decline));

    assert!(result.is_err());
}

#[test]
fn custom_callback_unrecognized_decryption_ticket() {
    static SESSION_TICKET: OnceLock<SslSession> = OnceLock::new();
    static NST_RECIEVED_COUNT: AtomicU8 = AtomicU8::new(0);

    let mut server = Server::builder();
    server.expected_connections_count(2);
    unsafe {
        server
            .ctx()
            .set_ticket_key_callback(test_noop_tickey_key_callback);
    };
    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::CLIENT);
    client.ctx().set_new_session_callback(|_, session| {
        NST_RECIEVED_COUNT.fetch_add(1, Ordering::SeqCst);
        // The server sends multiple session tickets but we only care to retrieve one.
        let _ = SESSION_TICKET.set(session);
    });
    let ssl_stream = client.connect();

    assert!(!ssl_stream.ssl().session_reused());
    assert!(SESSION_TICKET.get().is_some());
    assert_eq!(NOOP_ENCRYPTION_CALLED_BACK.load(Ordering::SeqCst), 2);
    assert_eq!(NOOP_DECRYPTION_CALLED_BACK.load(Ordering::SeqCst), 0);
    assert_eq!(NST_RECIEVED_COUNT.load(Ordering::SeqCst), 2);

    // Retrieve the session ticket
    let session_ticket = SESSION_TICKET.get().unwrap();

    // Attempt to resume the connection using the session ticket
    let client_2 = server.client();
    let mut ssl_builder = client_2.build().builder();
    unsafe { ssl_builder.ssl().set_session(session_ticket).unwrap() };
    let ssl_stream_2 = ssl_builder.connect();

    // Second connection was NOT resumed due to TicketKeyCallbackResult::Noop on decryption
    assert!(!ssl_stream_2.ssl().session_reused());
    assert_eq!(NOOP_ENCRYPTION_CALLED_BACK.load(Ordering::SeqCst), 4);
    assert_eq!(NOOP_DECRYPTION_CALLED_BACK.load(Ordering::SeqCst), 1);
}

// Successfully return a session ticket in encryption mode but return a
// TicketKeyCallbackResult::Noop in decryption mode.
fn test_noop_tickey_key_callback(
    _ssl: &SslRef,
    key_name: &mut TicketKeyName,
    iv: &mut TicketKeyIv,
    evp_ctx: &mut CipherCtxRef,
    hmac_ctx: &mut HmacCtxRef,
    encrypt: bool,
) -> TicketKeyCallbackResult {
    // These should only be used for testing purposes.
    const TEST_KEY_NAME: TicketKeyName = [5; 16];
    const TEST_CBC_IV: TicketKeyIv = [1; 16];
    const TEST_AES_128_CBC_KEY: [u8; 16] = [2; 16];
    const TEST_HMAC_KEY: [u8; 32] = [3; 32];

    let digest = MessageDigest::sha256();
    let cipher = Cipher::aes_128_cbc();

    if encrypt {
        NOOP_ENCRYPTION_CALLED_BACK.fetch_add(1, Ordering::SeqCst);

        // Ensure key_name and iv are initialized and set test values.
        assert_eq!(key_name, &[0; 16]);
        assert_eq!(iv, &[0; 16]);
        key_name.copy_from_slice(&TEST_KEY_NAME);
        iv.copy_from_slice(&TEST_CBC_IV);

        // Set the encryption context.
        evp_ctx
            .init_encrypt(&cipher, &TEST_AES_128_CBC_KEY, &TEST_CBC_IV)
            .unwrap();

        // Set the hmac context.
        hmac_ctx.init(&TEST_HMAC_KEY, &digest).unwrap();

        TicketKeyCallbackResult::Success
    } else {
        NOOP_DECRYPTION_CALLED_BACK.fetch_add(1, Ordering::SeqCst);

        // Check key_name matches.
        assert_eq!(key_name, &TEST_KEY_NAME);

        TicketKeyCallbackResult::Noop
    }
}

// Custom callback to encrypt and decrypt session tickets
fn test_legacy_ticket_key_callback(
    _ssl: &SslRef,
    key_name: &mut TicketKeyName,
    iv: &mut TicketKeyIv,
    evp_ctx: &mut CipherCtxRef,
    hmac_ctx: &mut HmacCtxRef,
    encrypt: bool,
) -> TicketKeyCallbackResult {
    // These should only be used for testing purposes.
    const TEST_KEY_NAME: TicketKeyName = [5; 16];
    const TEST_CBC_IV: TicketKeyIv = [1; 16];
    const TEST_AES_128_CBC_KEY: [u8; 16] = [2; 16];
    const TEST_HMAC_KEY: [u8; 32] = [3; 32];

    let digest = MessageDigest::sha256();
    let cipher = Cipher::aes_128_cbc();

    if encrypt {
        SUCCESS_ENCRYPTION_CALLED_BACK.fetch_add(1, Ordering::SeqCst);

        // Ensure key_name and iv are initialized and set test values.
        assert_eq!(key_name, &[0; 16]);
        assert_eq!(iv, &[0; 16]);
        key_name.copy_from_slice(&TEST_KEY_NAME);
        iv.copy_from_slice(&TEST_CBC_IV);

        // Set the encryption context.
        evp_ctx
            .init_encrypt(&cipher, &TEST_AES_128_CBC_KEY, &TEST_CBC_IV)
            .unwrap();

        // Set the hmac context.
        hmac_ctx.init(&TEST_HMAC_KEY, &digest).unwrap();
    } else {
        SUCCESS_DECRYPTION_CALLED_BACK.fetch_add(1, Ordering::SeqCst);

        // Check key_name matches.
        assert_eq!(key_name, &TEST_KEY_NAME);

        // Set the decryption context.
        evp_ctx
            .init_decrypt(&cipher, &TEST_AES_128_CBC_KEY, iv)
            .unwrap();

        // Set the hmac context.
        hmac_ctx.init(&TEST_HMAC_KEY, &digest).unwrap();
    }

    if encrypt {
        // BoringSSL treats any positive callback result as success when encrypting. Preserve the
        // legacy callback's behavior even though renewal is only meaningful when decrypting.
        TicketKeyCallbackResult::DecryptSuccessRenew
    } else {
        TicketKeyCallbackResult::Success
    }
}

#[derive(Default)]
struct TicketKeyHandlerState {
    encryption_count: u8,
    decryption_count: u8,
}

fn test_ticket_key_handler<'a>(
    state: &Mutex<TicketKeyHandlerState>,
    hmac_ctx: TicketHmacCtx<'a>,
    operation: TicketKeyOperation<'a>,
) -> Result<TicketKeyOutcome<'a>, ErrorStack> {
    const TEST_KEY_NAME: TicketKeyName = [5; 16];
    const TEST_AES_128_CBC_KEY: [u8; 16] = [2; 16];
    const TEST_HMAC_KEY: [u8; 32] = [3; 32];

    match operation {
        TicketKeyOperation::Encrypt { cipher } => {
            state.lock().unwrap().encryption_count += 1;

            let cipher = cipher.init(
                TEST_KEY_NAME,
                TicketCipher::Aes128Cbc,
                &TEST_AES_128_CBC_KEY,
            )?;
            let hmac = hmac_ctx.init(&TEST_HMAC_KEY, &MessageDigest::sha256())?;
            Ok(TicketKeyOutcome::Issue { cipher, hmac })
        }
        TicketKeyOperation::Decrypt { key_name, cipher } => {
            let renew = {
                let mut state = state.lock().unwrap();
                state.decryption_count += 1;
                state.decryption_count == 2
            };
            if key_name != &TEST_KEY_NAME {
                return Ok(TicketKeyOutcome::Decline);
            }

            let cipher = cipher.init(TicketCipher::Aes128Cbc, &TEST_AES_128_CBC_KEY)?;
            let hmac = hmac_ctx.init(&TEST_HMAC_KEY, &MessageDigest::sha256())?;
            if renew {
                Ok(TicketKeyOutcome::Renew { cipher, hmac })
            } else {
                Ok(TicketKeyOutcome::Accept { cipher, hmac })
            }
        }
    }
}
