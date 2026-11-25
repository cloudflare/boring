//! Typed ownership states for an SSL connection.

use foreign_types::{ForeignType, ForeignTypeRef};
use libc::c_int;
use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::ops::{Deref, DerefMut};
use std::panic::resume_unwind;
use std::slice;

use super::error::InnerError;
use super::{
    Error, ErrorCode, ShutdownResult, ShutdownState, SslContextRef, SslRef, SESSION_CTX_INDEX,
};
use crate::bio::{self, Bio, BioMethod};
use crate::cvt_p;
use crate::error::ErrorStack;
use crate::ffi;

/// Marks an SSL connection which has no typed I/O method installed.
#[derive(Debug)]
pub struct Unconfigured;

/// An SSL connection being configured before a handshake.
pub struct SslBuilder<C = Unconfigured> {
    ssl: *mut ffi::SSL,
    _mode: PhantomData<C>,
}

/// An SSL connection whose handshake has not completed.
pub struct SslHandshake<C> {
    ssl: EstablishedSsl<C>,
    error: Error,
}

/// An SSL connection whose handshake has completed.
pub struct EstablishedSsl<C> {
    ssl: *mut ffi::SSL,
    _mode: PhantomData<C>,
}

macro_rules! ssl_owner {
    ($name:ident) => {
        unsafe impl<C> ForeignType for $name<C> {
            type CType = ffi::SSL;
            type Ref = SslRef;

            unsafe fn from_ptr(ptr: *mut ffi::SSL) -> Self {
                Self {
                    ssl: ptr,
                    _mode: PhantomData,
                }
            }

            fn as_ptr(&self) -> *mut ffi::SSL {
                self.ssl
            }
        }

        impl<C> Drop for $name<C> {
            fn drop(&mut self) {
                unsafe { crate::ex_data::ssl_free(self.ssl) }
            }
        }

        impl<C> Deref for $name<C> {
            type Target = SslRef;

            fn deref(&self) -> &Self::Target {
                unsafe { SslRef::from_ptr(self.ssl) }
            }
        }

        impl<C> DerefMut for $name<C> {
            fn deref_mut(&mut self) -> &mut Self::Target {
                unsafe { SslRef::from_ptr_mut(self.ssl) }
            }
        }

        impl<C> fmt::Debug for $name<C> {
            fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Debug::fmt(&**self, fmt)
            }
        }

        unsafe impl<C: Send> Send for $name<C> {}
        unsafe impl<C: Sync> Sync for $name<C> {}
    };
}

ssl_owner!(SslBuilder);
ssl_owner!(EstablishedSsl);

unsafe impl<C> ForeignType for SslHandshake<C> {
    type CType = ffi::SSL;
    type Ref = SslRef;

    unsafe fn from_ptr(ptr: *mut ffi::SSL) -> Self {
        Self {
            ssl: unsafe { EstablishedSsl::from_ptr(ptr) },
            error: initial_handshake_error(ptr),
        }
    }

    fn as_ptr(&self) -> *mut ffi::SSL {
        self.ssl.as_ptr()
    }

    fn into_ptr(self) -> *mut ffi::SSL {
        self.ssl.into_ptr()
    }
}

impl<C> Deref for SslHandshake<C> {
    type Target = SslRef;

    fn deref(&self) -> &Self::Target {
        &self.ssl
    }
}

impl<C> DerefMut for SslHandshake<C> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.ssl
    }
}

impl<C> fmt::Debug for SslHandshake<C> {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, fmt)
    }
}

fn initial_handshake_error(ssl: *mut ffi::SSL) -> Error {
    let is_server = unsafe { ffi::SSL_is_server(ssl) != 0 };
    let (code, message) = if is_server {
        (ErrorCode::WANT_READ, "accept handshake has not started yet")
    } else {
        (
            ErrorCode::WANT_WRITE,
            "connect handshake has not started yet",
        )
    };
    Error {
        code,
        cause: Some(InnerError::Io(io::Error::new(
            io::ErrorKind::WouldBlock,
            message,
        ))),
    }
}

impl SslBuilder<Unconfigured> {
    /// Creates a new SSL connection from `ctx`.
    pub fn new(ctx: &SslContextRef) -> Result<Self, ErrorStack> {
        unsafe {
            let ptr = cvt_p(ffi::SSL_new(ctx.as_ptr()))?;
            let mut ssl = Self::from_ptr(ptr);
            ssl.set_ex_data(*SESSION_CTX_INDEX, ctx.to_owned());
            ssl.initialize_ownership(ctx)?;
            Ok(ssl)
        }
    }

    /// Installs a typed BIO as both the read and write transport.
    pub fn set_bio<T: BioMethod>(mut self, bio: Bio<T>) -> SslBuilder<Bio<T>> {
        unsafe {
            let old_bio = self.replace_bio(&bio);
            let ssl = self.into_ptr();
            let bio = bio.into_ptr();
            ffi::SSL_set_bio(ssl, bio, bio);
            drop(old_bio);
            SslBuilder::from_ptr(ssl)
        }
    }
}

impl<C> SslBuilder<C> {
    /// Configures the connection as a TLS client.
    pub fn set_connect_state(&mut self) {
        unsafe { ffi::SSL_set_connect_state(self.as_ptr()) }
    }

    /// Configures the connection as a TLS server.
    pub fn set_accept_state(&mut self) {
        unsafe { ffi::SSL_set_accept_state(self.as_ptr()) }
    }

    /// Finishes configuration without performing any handshake I/O.
    #[must_use]
    pub fn build(self) -> SslHandshake<C> {
        unsafe { SslHandshake::from_ptr(self.into_ptr()) }
    }
}

impl<C> SslHandshake<C> {
    pub(crate) fn finish_handshake(mut self, ret: c_int) -> Result<EstablishedSsl<C>, Self> {
        if ret > 0 {
            return Ok(self.ssl);
        }

        self.error = make_error(&self, ret);
        Err(self)
    }

    /// Returns the error from the previous handshake attempt.
    #[must_use]
    pub fn error(&self) -> &Error {
        &self.error
    }

    /// Returns whether the handshake can be retried later.
    #[must_use]
    pub fn would_block(&self) -> bool {
        self.error().would_block()
    }

    /// Returns the error, discarding the handshake state.
    pub fn into_error(self) -> Error {
        self.error
    }

    pub(crate) fn map_error(&mut self, map: impl FnOnce(Error) -> Error) {
        let ssl = self.as_ptr();
        let error = std::mem::replace(&mut self.error, initial_handshake_error(ssl));
        self.error = map(error);
    }
}

impl SslHandshake<Unconfigured> {
    /// Advances the TLS handshake.
    pub fn handshake(self) -> Result<EstablishedSsl<Unconfigured>, Self> {
        let ret = unsafe { ffi::SSL_do_handshake(self.as_ptr()) };
        self.finish_handshake(ret)
    }
}

impl<T: BioMethod> SslHandshake<Bio<T>> {
    /// Advances the TLS handshake.
    pub fn handshake(self) -> Result<EstablishedSsl<Bio<T>>, Self> {
        let ret = unsafe { ffi::SSL_do_handshake(self.as_ptr()) };
        if let Some(panic) = unsafe { bio::take_panic::<T>(ffi::SSL_get_rbio(self.as_ptr())) } {
            resume_unwind(panic);
        }
        self.finish_handshake(ret)
    }
}

macro_rules! bio_accessors {
    ($name:ident) => {
        impl<T> $name<Bio<T>> {
            /// Returns the BIO method implementation.
            #[must_use]
            pub fn bio(&self) -> &T {
                unsafe { bio::data_ref(ffi::SSL_get_rbio(self.as_ptr())) }
            }

            /// Returns the BIO method implementation mutably.
            pub fn bio_mut(&mut self) -> &mut T {
                unsafe { bio::data_mut(ffi::SSL_get_rbio(self.as_ptr())) }
            }
        }
    };
}

bio_accessors!(SslBuilder);
bio_accessors!(SslHandshake);
bio_accessors!(EstablishedSsl);

impl<T: BioMethod> EstablishedSsl<Bio<T>> {
    /// Reads TLS application data.
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        unsafe {
            self.read_uninit(slice::from_raw_parts_mut(
                buf.as_mut_ptr().cast::<MaybeUninit<u8>>(),
                buf.len(),
            ))
        }
    }

    /// Reads TLS application data into a possibly-uninitialized buffer.
    ///
    /// # Safety
    ///
    /// No portion of `buf` may be de-initialized. On success, the first returned
    /// number of bytes must be initialized.
    pub unsafe fn read_uninit(&mut self, buf: &mut [MaybeUninit<u8>]) -> Result<usize, Error> {
        if buf.is_empty() {
            return Ok(0);
        }

        let len = usize::min(c_int::MAX as usize, buf.len()) as c_int;
        let ret = unsafe { ffi::SSL_read(self.as_ptr(), buf.as_mut_ptr().cast(), len) };
        if ret > 0 {
            Ok(ret as usize)
        } else {
            Err(self.make_error(ret))
        }
    }

    /// Writes TLS application data.
    pub fn write(&mut self, buf: &[u8]) -> Result<usize, Error> {
        if buf.is_empty() {
            return Ok(0);
        }

        let len = usize::min(c_int::MAX as usize, buf.len()) as c_int;
        let ret = unsafe { ffi::SSL_write(self.as_ptr(), buf.as_ptr().cast(), len) };
        if ret > 0 {
            Ok(ret as usize)
        } else {
            Err(self.make_error(ret))
        }
    }

    /// Shuts down the TLS session.
    pub fn shutdown(&mut self) -> Result<ShutdownResult, Error> {
        match unsafe { ffi::SSL_shutdown(self.as_ptr()) } {
            0 => Ok(ShutdownResult::Sent),
            1 => Ok(ShutdownResult::Received),
            ret => Err(self.make_error(ret)),
        }
    }

    /// Returns the session's shutdown state.
    #[must_use]
    pub fn get_shutdown(&self) -> ShutdownState {
        unsafe { ShutdownState::from_bits_retain(ffi::SSL_get_shutdown(self.as_ptr())) }
    }

    /// Sets the session's shutdown state.
    pub fn set_shutdown(&mut self, state: ShutdownState) {
        unsafe { ffi::SSL_set_shutdown(self.as_ptr(), state.bits()) }
    }

    fn make_error(&mut self, ret: c_int) -> Error {
        if let Some(panic) = unsafe { bio::take_panic::<T>(ffi::SSL_get_rbio(self.as_ptr())) } {
            resume_unwind(panic);
        }
        make_error(self, ret)
    }
}

pub(crate) fn make_error(ssl: &SslRef, ret: c_int) -> Error {
    let code = ssl.error_code(ret);
    let cause = match code {
        ErrorCode::SSL => Some(InnerError::Ssl(ErrorStack::get())),
        ErrorCode::SYSCALL => {
            let errors = ErrorStack::get();
            (!errors.errors().is_empty()).then_some(InnerError::Ssl(errors))
        }
        _ => None,
    };
    Error { code, cause }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bio::{BioMethodError, BioMethodTable, BioReadBuf, BioRef};
    use crate::ssl::{SslContext, SslMethod};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct RetryBio {
        value: usize,
    }

    impl BioMethod for RetryBio {
        fn read(
            &mut self,
            bio: &mut BioRef<Self>,
            _buf: &mut BioReadBuf<'_>,
        ) -> Result<(), BioMethodError> {
            bio.set_retry_read();
            Err(BioMethodError)
        }

        fn write(&mut self, bio: &mut BioRef<Self>, _buf: &[u8]) -> Result<usize, BioMethodError> {
            bio.set_retry_write();
            Err(BioMethodError)
        }
    }

    fn context() -> SslContext {
        SslContext::builder(SslMethod::tls()).unwrap().build()
    }

    #[test]
    fn missing_configuration_is_a_runtime_error() {
        let context = context();
        let error = SslBuilder::new(&context)
            .unwrap()
            .build()
            .handshake()
            .unwrap_err();
        assert!(!error.would_block());

        let mut builder = SslBuilder::new(&context).unwrap();
        builder.set_connect_state();
        let error = builder.build().handshake().unwrap_err();
        assert!(!error.would_block());
    }

    #[test]
    fn build_sets_initial_handshake_error() {
        let context = context();
        let mut client = SslBuilder::new(&context).unwrap();
        client.set_connect_state();
        let client = client.build();
        assert_eq!(client.error().code(), ErrorCode::WANT_WRITE);
        assert_eq!(
            client.error().io_error().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );

        let mut server = SslBuilder::new(&context).unwrap();
        server.set_accept_state();
        let server = server.build();
        assert_eq!(server.error().code(), ErrorCode::WANT_READ);
        assert_eq!(
            server.error().io_error().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn typed_bio_survives_handshake_retry() {
        let context = context();
        let bio = Bio::new(
            RetryBio { value: 1 },
            BioMethodTable::<RetryBio>::new().unwrap(),
        )
        .unwrap();
        let mut builder = SslBuilder::new(&context).unwrap().set_bio(bio);
        builder.bio_mut().value = 2;
        builder.set_connect_state();

        let ssl = builder.build().handshake().unwrap_err();
        assert!(ssl.would_block());
        assert_eq!(ssl.error().code(), ErrorCode::WANT_WRITE);
        assert_eq!(ssl.bio().value, 2);
    }

    #[test]
    fn shared_read_write_bio_drops_state_once() {
        struct DropBio(Arc<AtomicUsize>);

        impl BioMethod for DropBio {}

        impl Drop for DropBio {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let drops = Arc::new(AtomicUsize::new(0));
        let bio = Bio::new(
            DropBio(drops.clone()),
            BioMethodTable::<DropBio>::new().unwrap(),
        )
        .unwrap();
        let ssl = SslBuilder::new(&context()).unwrap().set_bio(bio);

        assert_eq!(drops.load(Ordering::Relaxed), 0);
        drop(ssl);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }
}
