use super::{SslContext, SslContextBuilder, SslRef};
use crate::error::ErrorStack;
use crate::ffi;
use crate::hash::MessageDigest;
use crate::hmac::HmacCtxRef;
use crate::symm::{Cipher, CipherCtxRef};
use foreign_types::ForeignTypeRef;
use openssl_macros::corresponds;
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::os::raw::c_int;

/// A session ticket key name.
pub type TicketKeyName = [u8; ffi::SSL_TICKET_KEY_NAME_LEN as usize];

/// A session ticket initialization vector.
pub type TicketKeyIv = [u8; ffi::EVP_MAX_IV_LENGTH as usize];

/// A cipher supported by the session ticket key handler.
///
/// The handler uses BoringSSL's cipher-and-HMAC session ticket format, which encrypts tickets
/// separately from authenticating them with an HMAC. AEAD ciphers require the `SSL_TICKET_AEAD_METHOD`
/// interface instead.
#[non_exhaustive]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TicketCipher {
    /// AES-128-CBC.
    Aes128Cbc,
    /// AES-192-CBC.
    Aes192Cbc,
    /// AES-256-CBC.
    Aes256Cbc,
}

impl TicketCipher {
    fn cipher(self) -> Cipher {
        match self {
            Self::Aes128Cbc => Cipher::aes_128_cbc(),
            Self::Aes192Cbc => Cipher::aes_192_cbc(),
            Self::Aes256Cbc => Cipher::aes_256_cbc(),
        }
    }
}

/// Ticket key callback status.
///
/// This type is retained for compatibility. New code should use [`TicketKeyOutcome`] with
/// [`SslContextBuilder::set_ticket_key_handler`] instead.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TicketKeyCallbackResult {
    /// Abort the handshake.
    Error,

    /// Continue with a full handshake.
    ///
    /// When in decryption mode, this indicates that the peer supplied session ticket was not
    /// recognized. When in encryption mode, this instructs boring to not send a session ticket.
    ///
    Noop,

    /// Resumption callback was successful.
    ///
    /// When in decryption mode, attempt an abbreviated handshake via session resumption. When in
    /// encryption mode, provide a new ticket to the client.
    Success,

    /// Resumption callback was successful. Attempt an abbreviated handshake, and additionally
    /// provide new session tickets to the peer.
    ///
    /// Session resumption short-circuits some security checks of a full-handshake, in exchange for
    /// potential performance gains. For this reason, a session ticket should only be valid for a
    /// limited time. Providing the peer with renewed session tickets allows them to continue
    /// session resumption with the new tickets.
    ///
    /// # Note
    ///
    /// This is a decryption specific status code.
    DecryptSuccessRenew,
}

impl From<TicketKeyCallbackResult> for c_int {
    fn from(value: TicketKeyCallbackResult) -> Self {
        match value {
            TicketKeyCallbackResult::Error => -1,
            TicketKeyCallbackResult::Noop => 0,
            TicketKeyCallbackResult::Success => 1,
            TicketKeyCallbackResult::DecryptSuccessRenew => 2,
        }
    }
}

/// A cipher context supplied when encrypting a new ticket.
pub struct TicketEncryptCipherCtx<'a> {
    ctx: &'a mut CipherCtxRef,
    iv: &'a mut TicketKeyIv,
}

impl<'a> TicketEncryptCipherCtx<'a> {
    /// Binds the key name, generates a fresh IV, and configures the context for ticket encryption.
    pub fn init(
        self,
        key_name: TicketKeyName,
        cipher: TicketCipher,
        key: &[u8],
    ) -> Result<TicketEncryptCipherReady<'a>, ErrorStack> {
        crate::rand::rand_bytes(self.iv)?;
        let cipher = cipher.cipher();
        self.ctx.init_encrypt(&cipher, key, self.iv)?;
        Ok(TicketEncryptCipherReady {
            key_name,
            ctx: PhantomData,
        })
    }
}

/// A cipher context supplied when decrypting a ticket.
pub struct TicketDecryptCipherCtx<'a> {
    ctx: &'a mut CipherCtxRef,
    iv: &'a TicketKeyIv,
}

impl<'a> TicketDecryptCipherCtx<'a> {
    /// Configures the context for ticket decryption.
    pub fn init(
        self,
        cipher: TicketCipher,
        key: &[u8],
    ) -> Result<TicketDecryptCipherReady<'a>, ErrorStack> {
        let cipher = cipher.cipher();
        self.ctx.init_decrypt(&cipher, key, self.iv)?;
        Ok(TicketDecryptCipherReady(PhantomData))
    }
}

/// An HMAC context supplied to a ticket key handler.
pub struct TicketHmacCtx<'a>(&'a mut HmacCtxRef);

impl<'a> TicketHmacCtx<'a> {
    fn new(ctx: &'a mut HmacCtxRef) -> Self {
        Self(ctx)
    }

    /// Configures the context with a key and digest.
    pub fn init(
        self,
        key: &[u8],
        digest: &MessageDigest,
    ) -> Result<TicketHmacReady<'a>, ErrorStack> {
        self.0.init(key, digest)?;
        Ok(TicketHmacReady(PhantomData))
    }
}

/// Proof that a ticket encryption context was configured successfully with a bound key name.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TicketEncryptCipherReady<'a> {
    key_name: TicketKeyName,
    ctx: PhantomData<&'a mut CipherCtxRef>,
}

impl TicketEncryptCipherReady<'_> {
    fn key_name(&self) -> TicketKeyName {
        self.key_name
    }
}

/// Proof that a ticket decryption context was configured successfully.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TicketDecryptCipherReady<'a>(PhantomData<&'a mut CipherCtxRef>);

/// Proof that a ticket HMAC context was configured successfully.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TicketHmacReady<'a>(PhantomData<&'a mut HmacCtxRef>);

/// A ticket operation supplied to a ticket key handler.
pub enum TicketKeyOperation<'a> {
    /// Issue a new ticket.
    Encrypt {
        /// The ticket encryption context.
        cipher: TicketEncryptCipherCtx<'a>,
    },

    /// Accept a ticket supplied by the peer.
    Decrypt {
        /// The key name read from the ticket.
        key_name: &'a TicketKeyName,
        /// The ticket decryption context.
        cipher: TicketDecryptCipherCtx<'a>,
    },
}

/// The outcome of a ticket key handler.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TicketKeyOutcome<'a> {
    /// Decline to issue or accept the ticket.
    Decline,

    /// Issue a new ticket using the configured contexts and bound key name.
    Issue {
        /// The configured ticket encryption context with its bound key name.
        cipher: TicketEncryptCipherReady<'a>,
        /// The configured ticket HMAC context.
        hmac: TicketHmacReady<'a>,
    },

    /// Accept the presented ticket using the configured contexts.
    Accept {
        /// The configured ticket decryption context.
        cipher: TicketDecryptCipherReady<'a>,
        /// The configured ticket HMAC context.
        hmac: TicketHmacReady<'a>,
    },

    /// Accept the presented ticket and issue a replacement.
    Renew {
        /// The configured ticket decryption context.
        cipher: TicketDecryptCipherReady<'a>,
        /// The configured ticket HMAC context.
        hmac: TicketHmacReady<'a>,
    },
}

impl SslContextBuilder {
    /// Configures a custom session ticket key callback for session resumption.
    ///
    /// Session Resumption uses the security context (aka. session tickets) of a previous
    /// connection to establish a new connection via an abbreviated handshake. Skipping portions of
    /// a handshake can potentially yield performance gains.
    ///
    /// An attacker that compromises a server's session ticket key can impersonate the server and,
    /// prior to TLS 1.3, retroactively decrypt all application traffic from sessions using that
    /// ticket key. Thus ticket keys must be regularly rotated for forward secrecy.
    ///
    /// CipherCtx and HmacCtx are guaranteed to be initialized.
    ///
    /// This method is retained for compatibility. New code should use
    /// [`SslContextBuilder::set_ticket_key_handler`] instead.
    ///
    /// # Panics
    ///
    /// This method panics if this context does not support X.509 certificates.
    ///
    /// # Safety
    ///
    /// The application is responsible for correctly setting the key_name, iv, encryption context
    /// and hmac context. See the [`SSL_CTX_set_tlsext_ticket_key_cb`] docs for additional info.
    ///
    /// [`SSL_CTX_set_tlsext_ticket_key_cb`]: https://commondatastorage.googleapis.com/chromium-boringssl-docs/ssl.h.html#SSL_CTX_set_tlsext_ticket_key_cb
    #[corresponds(SSL_CTX_set_tlsext_ticket_key_cb)]
    pub unsafe fn set_ticket_key_callback<F>(&mut self, callback: F)
    where
        F: Fn(
                &SslRef,
                &mut TicketKeyName,
                &mut TicketKeyIv,
                &mut CipherCtxRef,
                &mut HmacCtxRef,
                bool,
            ) -> TicketKeyCallbackResult
            + 'static
            + Sync
            + Send,
    {
        self.ctx.check_x509();

        unsafe {
            self.replace_ex_data(SslContext::cached_ex_index::<F>(), callback);
            ffi::SSL_CTX_set_tlsext_ticket_key_cb(self.as_ptr(), Some(raw_ticket_key::<F>))
        };
    }

    /// Configures a session ticket key handler for session resumption.
    ///
    /// The handler must bind a key name when configuring the encryption context. It must configure
    /// the supplied cipher and HMAC contexts before issuing, accepting, or renewing a ticket. The
    /// proof required by those outcomes is only produced after both contexts have been configured
    /// successfully. Returning an error adds it to the BoringSSL error queue and aborts the
    /// handshake.
    ///
    /// Session ticket keys must be regularly rotated for forward secrecy. A fresh IV is generated
    /// automatically when the ticket encryption context is configured.
    ///
    /// # Errors
    ///
    /// Returns an error if this context does not support X.509 certificates.
    #[corresponds(SSL_CTX_set_tlsext_ticket_key_cb)]
    pub fn set_ticket_key_handler<F>(&mut self, handler: F) -> Result<(), ErrorStack>
    where
        F: for<'a> Fn(
                &SslRef,
                TicketHmacCtx<'a>,
                TicketKeyOperation<'a>,
            ) -> Result<TicketKeyOutcome<'a>, ErrorStack>
            + 'static
            + Sync
            + Send,
    {
        self.ctx.try_check_x509()?;

        unsafe {
            self.set_ticket_key_callback(move |ssl, key_name, iv, cipher, hmac, encrypt| {
                let operation = if encrypt {
                    TicketKeyOperation::Encrypt {
                        cipher: TicketEncryptCipherCtx { ctx: cipher, iv },
                    }
                } else {
                    TicketKeyOperation::Decrypt {
                        key_name: &*key_name,
                        cipher: TicketDecryptCipherCtx {
                            ctx: cipher,
                            iv: &*iv,
                        },
                    }
                };

                match handler(ssl, TicketHmacCtx::new(hmac), operation) {
                    Err(error) => {
                        error.put();
                        TicketKeyCallbackResult::Error
                    }
                    Ok(TicketKeyOutcome::Decline) => TicketKeyCallbackResult::Noop,
                    Ok(TicketKeyOutcome::Issue { cipher, .. }) => {
                        *key_name = cipher.key_name();
                        TicketKeyCallbackResult::Success
                    }
                    Ok(TicketKeyOutcome::Accept { .. }) => TicketKeyCallbackResult::Success,
                    Ok(TicketKeyOutcome::Renew { .. }) => {
                        TicketKeyCallbackResult::DecryptSuccessRenew
                    }
                }
            });
        }

        Ok(())
    }
}

unsafe fn to_uninit<'a, T: 'a>(ptr: *mut T) -> &'a mut MaybeUninit<T> {
    assert!(!ptr.is_null());
    unsafe { &mut *ptr.cast::<MaybeUninit<T>>() }
}

unsafe extern "C" fn raw_ticket_key<F>(
    ssl: *mut ffi::SSL,
    key_name: *mut u8,
    iv: *mut u8,
    evp_ctx: *mut ffi::EVP_CIPHER_CTX,
    hmac_ctx: *mut ffi::HMAC_CTX,
    encrypt: c_int,
) -> c_int
where
    F: Fn(
            &SslRef,
            &mut TicketKeyName,
            &mut TicketKeyIv,
            &mut CipherCtxRef,
            &mut HmacCtxRef,
            bool,
        ) -> TicketKeyCallbackResult
        + 'static
        + Sync
        + Send,
{
    // SAFETY: BoringSSL provides a valid SSL pointer for the duration of the callback.
    let ssl = unsafe { SslRef::from_ptr_mut(ssl) };

    let session_ctx = ssl.session_ctx();
    let callback = session_ctx
        .ex_data::<F>(SslContext::cached_ex_index::<F>())
        .expect("expected session resumption callback");

    // SAFETY: BoringSSL provides a 16-byte key name buffer.
    let key_name = unsafe { to_uninit(key_name.cast::<TicketKeyName>()) };

    // SAFETY: BoringSSL provides EVP_MAX_IV_LENGTH bytes for the IV.
    //
    // https://github.com/google/boringssl/blob/main/ssl/ssl_session.cc#L331
    let iv = unsafe { to_uninit(iv.cast::<TicketKeyIv>()) };

    let encrypt = encrypt == 1;

    // The application must populate these fields when encrypting a new ticket. Initialize them
    // before exposing them through mutable references.
    if encrypt {
        *key_name = MaybeUninit::zeroed();
        *iv = MaybeUninit::zeroed();
    }
    let key_name = unsafe { key_name.assume_init_mut() };
    let iv = unsafe { iv.assume_init_mut() };

    // SAFETY: BoringSSL owns and initializes both contexts before invoking the callback.
    let evp_ctx = unsafe { CipherCtxRef::from_ptr_mut(evp_ctx) };
    let hmac_ctx = unsafe { HmacCtxRef::from_ptr_mut(hmac_ctx) };

    callback(ssl, key_name, iv, evp_ctx, hmac_ctx, encrypt).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_ciphers_use_aes_cbc() {
        for (ticket_cipher, cipher) in [
            (TicketCipher::Aes128Cbc, Cipher::aes_128_cbc()),
            (TicketCipher::Aes192Cbc, Cipher::aes_192_cbc()),
            (TicketCipher::Aes256Cbc, Cipher::aes_256_cbc()),
        ] {
            assert_eq!(ticket_cipher.cipher(), cipher);
        }
    }
}
