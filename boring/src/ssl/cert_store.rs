use foreign_types::{ForeignType, ForeignTypeRef};
use openssl_macros::corresponds;
use std::fmt;
use std::path::Path;
use std::ptr;

use super::{path_to_cstring, SslContextBuilder, SslContextRef, SslRef};
use crate::cvt;
use crate::error::ErrorStack;
use crate::ffi;
use crate::x509::store::{X509Store, X509StoreBuilder, X509StoreBuilderRef, X509StoreRef};

/// An error returned when an SSL context's certificate store cannot be mutably borrowed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertStoreMutError(CertStoreMutErrorKind);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CertStoreMutErrorKind {
    Shared,
    Unsupported,
}

impl fmt::Display for CertStoreMutError {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            CertStoreMutErrorKind::Shared => fmt.write_str(
                "Shared X509Store can't be mutated. Use set_cert_store_builder() instead of \
                 set_cert_store() or completely finish building the cert store before setting it.",
            ),
            CertStoreMutErrorKind::Unsupported => {
                fmt.write_str("This context is not configured for X.509 certificates")
            }
        }
    }
}

impl std::error::Error for CertStoreMutError {}

impl From<CertStoreMutError> for ErrorStack {
    fn from(error: CertStoreMutError) -> Self {
        ErrorStack::internal_error(error)
    }
}

impl SslContextBuilder {
    /// Sets a custom certificate store for verifying peer certificates.
    #[corresponds(SSL_CTX_set0_verify_cert_store)]
    pub fn set_verify_cert_store(&mut self, cert_store: X509Store) -> Result<(), ErrorStack> {
        self.ctx.check_x509();

        unsafe {
            cvt(ffi::SSL_CTX_set0_verify_cert_store(
                self.as_ptr(),
                cert_store.into_ptr(),
            ))
        }
    }

    /// Replaces the context's certificate store, and keeps it immutable.
    ///
    /// This method allows sharing the `X509Store`, but calls to `cert_store_mut` will panic.
    ///
    /// Use [`set_cert_store_builder`] to set a mutable cert store
    /// (there's no way to have both sharing and mutability).
    #[corresponds(SSL_CTX_set_cert_store)]
    pub fn set_cert_store(&mut self, cert_store: X509Store) {
        self.ctx.check_x509();

        self.has_shared_cert_store = true;
        unsafe {
            ffi::SSL_CTX_set_cert_store(self.as_ptr(), cert_store.into_ptr());
        }
    }

    /// Replaces the context's certificate store, and allows mutating the store afterwards.
    #[corresponds(SSL_CTX_set_cert_store)]
    pub fn set_cert_store_builder(&mut self, cert_store: X509StoreBuilder) {
        self.ctx.check_x509();

        self.has_shared_cert_store = false;
        unsafe {
            ffi::SSL_CTX_set_cert_store(self.as_ptr(), cert_store.into_ptr());
        }
    }

    /// Replaces the context's certificate store, and keeps it immutable.
    ///
    /// This method allows sharing the `X509Store`, but calls to `cert_store_mut` will panic.
    #[corresponds(SSL_CTX_set_cert_store)]
    pub fn set_cert_store_ref(&mut self, cert_store: &X509Store) {
        self.set_cert_store(cert_store.to_owned());
    }

    /// Use the default locations of trusted certificates for verification.
    ///
    /// These locations are read from the `SSL_CERT_FILE` and `SSL_CERT_DIR` environment variables
    /// if present, or defaults specified at OpenSSL build time otherwise.
    #[corresponds(SSL_CTX_set_default_verify_paths)]
    pub fn set_default_verify_paths(&mut self) -> Result<(), ErrorStack> {
        self.try_cert_store_mut()?;

        unsafe { cvt(ffi::SSL_CTX_set_default_verify_paths(self.as_ptr())) }
    }

    /// Loads trusted root certificates from a file.
    ///
    /// The file should contain a sequence of PEM-formatted CA certificates.
    #[corresponds(SSL_CTX_load_verify_locations)]
    pub fn set_ca_file<P: AsRef<Path>>(&mut self, file: P) -> Result<(), ErrorStack> {
        self.load_verify_locations(Some(file.as_ref()), None)
    }

    /// Loads trusted root certificates from a file and/or a directory.
    #[corresponds(SSL_CTX_load_verify_locations)]
    pub fn load_verify_locations(
        &mut self,
        ca_file: Option<&Path>,
        ca_path: Option<&Path>,
    ) -> Result<(), ErrorStack> {
        self.try_cert_store_mut()?;

        let ca_file = ca_file.map(path_to_cstring).transpose()?;
        let ca_path = ca_path.map(path_to_cstring).transpose()?;

        unsafe {
            cvt(ffi::SSL_CTX_load_verify_locations(
                self.as_ptr(),
                ca_file.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
                ca_path.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            ))
        }
    }

    /// Returns a shared reference to the context's certificate store.
    #[corresponds(SSL_CTX_get_cert_store)]
    #[must_use]
    pub fn cert_store(&self) -> &X509StoreBuilderRef {
        self.ctx.check_x509();

        unsafe { X509StoreBuilderRef::from_ptr(ffi::SSL_CTX_get_cert_store(self.as_ptr())) }
    }

    /// Returns a mutable reference to the context's certificate store.
    ///
    /// Newly-created `SslContextBuilder` will have its own default mutable store.
    ///
    /// ## Panics
    ///
    /// * If a shared store has been set via [`set_cert_store_ref`]
    /// * If context has been created for Raw Public Key verification (requires `rpk` Cargo feature)
    ///
    #[corresponds(SSL_CTX_get_cert_store)]
    #[track_caller]
    pub fn cert_store_mut(&mut self) -> &mut X509StoreBuilderRef {
        self.try_cert_store_mut()
            .unwrap_or_else(|error| panic!("{error}"))
    }

    /// Tries to return a mutable reference to the context's certificate store.
    ///
    /// This fails if the context does not support X.509 certificates or if a shared store was set
    /// via [`set_cert_store_ref`].
    #[corresponds(SSL_CTX_get_cert_store)]
    pub fn try_cert_store_mut(&mut self) -> Result<&mut X509StoreBuilderRef, CertStoreMutError> {
        if !self.ctx.has_x509_support() {
            return Err(CertStoreMutError(CertStoreMutErrorKind::Unsupported));
        }
        if self.has_shared_cert_store {
            return Err(CertStoreMutError(CertStoreMutErrorKind::Shared));
        }

        // OTOH, it's not safe to return a shared &X509Store when the builder owns it exclusively
        Ok(
            unsafe {
                X509StoreBuilderRef::from_ptr_mut(ffi::SSL_CTX_get_cert_store(self.as_ptr()))
            },
        )
    }
}

impl SslContextRef {
    /// Returns a shared reference to the certificate store used for verification.
    #[corresponds(SSL_CTX_get_cert_store)]
    #[must_use]
    pub fn cert_store(&self) -> &X509StoreRef {
        self.check_x509();

        unsafe { X509StoreRef::from_ptr(ffi::SSL_CTX_get_cert_store(self.as_ptr())) }
    }
}

impl SslRef {
    /// Sets a custom certificate store for verifying peer certificates.
    #[corresponds(SSL_set0_verify_cert_store)]
    pub fn set_verify_cert_store(&mut self, cert_store: X509Store) -> Result<(), ErrorStack> {
        self.ssl_context().check_x509();

        unsafe {
            cvt(ffi::SSL_set0_verify_cert_store(
                self.as_ptr(),
                cert_store.into_ptr(),
            ))
        }
    }
}
