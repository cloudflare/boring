#[cfg(feature = "credential")]
use super::SslCredentialBuilder;
use super::{SslContextBuilder, SslRef, SslSessionRef};
use crate::cbb::Cbb;
use crate::crypto_buffer::CryptoBuffer;
use crate::error::ErrorStack;
use crate::util::DebugBytes;
use crate::{cvt, ffi};
use foreign_types::ForeignTypeRef;
use openssl_macros::corresponds;
use std::cell::RefCell;
use std::fmt;
use std::ptr;
use std::slice;

/// A serialized list of signed certificate timestamps.
#[derive(Clone)]
pub struct SctList<T>(T);

/// A serialized list of signed certificate timestamps backed by a [`CryptoBuffer`].
pub type BufferedSctList = SctList<CryptoBuffer>;

/// A borrowed serialized list of signed certificate timestamps.
pub type BorrowedSctList<'a> = SctList<&'a [u8]>;

impl<T: AsRef<[u8]>> fmt::Debug for SctList<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scts = DebugScts(RefCell::new(self.into_iter()));

        let mut debug = f.debug_struct("SctList");
        debug.field("scts", &scts);
        let trailing = scts.0.borrow().inner;
        if !trailing.is_empty() {
            debug.field("trailing", &DebugBytes::new(trailing));
        }
        debug.finish()
    }
}

struct DebugScts<'a>(RefCell<SctListIter<'a>>);

impl fmt::Debug for DebugScts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.borrow_mut().by_ref().map(DebugBytes::new))
            .finish()
    }
}

impl SctList<CryptoBuffer> {
    /// Serializes one or more SCTs as an RFC 6962 `SignedCertificateTimestampList`.
    pub fn new<T: AsRef<[u8]>>(scts: &[T]) -> Result<Self, SctListError> {
        if scts.is_empty() {
            return Err(SctListError(SctListErrorKind::EmptyList));
        }

        let mut encoded_scts_len = 0usize;
        for (index, sct) in scts.iter().enumerate() {
            let sct = sct.as_ref();
            if sct.is_empty() {
                return Err(SctListError(SctListErrorKind::EmptySct { index }));
            }
            if sct.len() > u16::MAX as usize {
                return Err(SctListError(SctListErrorKind::SctTooLong {
                    index,
                    len: sct.len(),
                }));
            }

            encoded_scts_len = encoded_scts_len
                .checked_add(2)
                .and_then(|len| len.checked_add(sct.len()))
                .ok_or(SctListError(SctListErrorKind::LengthOverflow))?;
            if encoded_scts_len > u16::MAX as usize {
                return Err(SctListError(SctListErrorKind::EncodedSctsTooLong {
                    len: encoded_scts_len,
                }));
            }
        }

        let encoded_len = 2usize
            .checked_add(encoded_scts_len)
            .ok_or(SctListError(SctListErrorKind::LengthOverflow))?;
        let mut encoded = Cbb::with_capacity(encoded_len)
            .map_err(|error| SctListError(SctListErrorKind::Storage(error)))?;
        {
            let mut handle = encoded.handle();
            handle
                .add_bytes(&(encoded_scts_len as u16).to_be_bytes())
                .map_err(|_| SctListError(SctListErrorKind::Storage(ErrorStack::get())))?;

            for sct in scts {
                let sct = sct.as_ref();
                handle
                    .add_bytes(&(sct.len() as u16).to_be_bytes())
                    .and_then(|()| handle.add_bytes(sct))
                    .map_err(|_| SctListError(SctListErrorKind::Storage(ErrorStack::get())))?;
            }
        }

        encoded.finish_crypto_buffer().map(Self).map_err(|()| {
            SctListError(SctListErrorKind::Storage(ErrorStack::internal_error_str(
                "encoded SCT list did not fill its buffer",
            )))
        })
    }

    /// Wraps a serialized RFC 6962 `SignedCertificateTimestampList` in a [`CryptoBuffer`] after
    /// validating it.
    pub fn from_crypto_buffer(buffer: CryptoBuffer) -> Result<Self, SctListError> {
        BorrowedSctList::from_bytes(buffer.as_bytes())?;
        Ok(Self(buffer))
    }
}

impl<'a> SctList<&'a [u8]> {
    /// Borrows a serialized RFC 6962 `SignedCertificateTimestampList` after validating it.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, SctListError> {
        if bytes.len() < 2 {
            return Err(SctListError(SctListErrorKind::MissingListLength {
                len: bytes.len(),
            }));
        }

        let declared_len = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
        let payload = &bytes[2..];
        if declared_len != payload.len() {
            return Err(SctListError(SctListErrorKind::ListLengthMismatch {
                declared: declared_len,
                actual: payload.len(),
            }));
        }
        if payload.is_empty() {
            return Err(SctListError(SctListErrorKind::EmptyList));
        }

        let mut remaining = payload;
        let mut index = 0;
        while !remaining.is_empty() {
            if remaining.len() < 2 {
                return Err(SctListError(SctListErrorKind::MissingSctLength {
                    index,
                    remaining: remaining.len(),
                }));
            }

            let sct_len = usize::from(u16::from_be_bytes([remaining[0], remaining[1]]));
            remaining = &remaining[2..];
            if sct_len == 0 {
                return Err(SctListError(SctListErrorKind::EmptySct { index }));
            }
            if sct_len > remaining.len() {
                return Err(SctListError(SctListErrorKind::TruncatedSct {
                    index,
                    declared: sct_len,
                    remaining: remaining.len(),
                }));
            }

            remaining = &remaining[sct_len..];
            index += 1;
        }

        Ok(Self::from_bytes_unchecked(bytes))
    }

    /// Borrows a serialized RFC 6962 `SignedCertificateTimestampList` without validating it.
    ///
    /// Iteration stops before the first malformed SCT. The [`Debug`] implementation indicates
    /// malformed input with a `trailing` field containing the unparsed bytes.
    #[must_use]
    pub fn from_bytes_unchecked(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Copies this list into a buffered list.
    pub fn to_buffered(&self) -> Result<BufferedSctList, ErrorStack> {
        CryptoBuffer::copy_from_slice(self.0).map(SctList)
    }
}

impl<T: AsRef<[u8]>> SctList<T> {
    /// Returns the serialized RFC 6962 `SignedCertificateTimestampList`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }

    /// Borrows this list's serialized RFC 6962 representation.
    #[must_use]
    pub fn as_ref(&self) -> BorrowedSctList<'_> {
        SctList(self.as_bytes())
    }

    /// Returns an iterator over the serialized SCTs in this list.
    ///
    /// For a list constructed without validation, iteration stops before the first malformed SCT.
    pub fn iter(&self) -> SctListIter<'_> {
        SctListIter::new(self.as_bytes())
    }
}

impl<'a, T: AsRef<[u8]>> IntoIterator for &'a SctList<T> {
    type Item = &'a [u8];
    type IntoIter = SctListIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// An iterator over the SCTs in an [`SctList`].
pub struct SctListIter<'a> {
    inner: &'a [u8],
    at_outer_length: bool,
}

impl<'a> SctListIter<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            inner: bytes,
            at_outer_length: true,
        }
    }
}

impl<'a> Iterator for SctListIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.at_outer_length {
            if self.inner.len() < 2 {
                return None;
            }

            let declared_len = usize::from(u16::from_be_bytes([self.inner[0], self.inner[1]]));
            let payload = &self.inner[2..];
            if declared_len != payload.len() || payload.is_empty() {
                return None;
            }

            self.inner = payload;
            self.at_outer_length = false;
        }
        if self.inner.is_empty() {
            return None;
        }
        if self.inner.len() < 2 {
            return None;
        }

        let len = usize::from(u16::from_be_bytes([self.inner[0], self.inner[1]]));
        if len == 0 || len > self.inner.len() - 2 {
            return None;
        }

        let sct = &self.inner[2..2 + len];
        self.inner = &self.inner[2 + len..];
        Some(sct)
    }
}

impl std::iter::FusedIterator for SctListIter<'_> {}

/// An error encountered while constructing an [`SctList`].
#[derive(Debug)]
pub struct SctListError(SctListErrorKind);

#[derive(Debug)]
enum SctListErrorKind {
    Storage(ErrorStack),
    EmptyList,
    EmptySct {
        index: usize,
    },
    SctTooLong {
        index: usize,
        len: usize,
    },
    EncodedSctsTooLong {
        len: usize,
    },
    LengthOverflow,
    MissingListLength {
        len: usize,
    },
    ListLengthMismatch {
        declared: usize,
        actual: usize,
    },
    MissingSctLength {
        index: usize,
        remaining: usize,
    },
    TruncatedSct {
        index: usize,
        declared: usize,
        remaining: usize,
    },
}

impl fmt::Display for SctListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            SctListErrorKind::Storage(_) => {
                f.write_str("failed to store the signed certificate timestamp list")
            }
            SctListErrorKind::EmptyList => {
                f.write_str("signed certificate timestamp list must contain at least one SCT")
            }
            SctListErrorKind::EmptySct { index } => {
                write!(f, "SCT at index {index} must not be empty")
            }
            SctListErrorKind::SctTooLong { index, len } => write!(
                f,
                "SCT at index {index} is {len} bytes, exceeding the maximum of {} bytes",
                u16::MAX
            ),
            SctListErrorKind::EncodedSctsTooLong { len } => write!(
                f,
                "encoded SCT payload is {len} bytes, exceeding the maximum of {} bytes",
                u16::MAX
            ),
            SctListErrorKind::LengthOverflow => {
                f.write_str("encoded SCT payload length overflowed usize")
            }
            SctListErrorKind::MissingListLength { len } => write!(
                f,
                "encoded SCT list length is {len}; at least 2 bytes are required"
            ),
            SctListErrorKind::ListLengthMismatch { declared, actual } => write!(
                f,
                "encoded SCT payload length is {actual}, but the outer length declares {declared}"
            ),
            SctListErrorKind::MissingSctLength { index, remaining } => write!(
                f,
                "SCT at index {index} has {remaining} byte remaining, but its length requires 2 bytes"
            ),
            SctListErrorKind::TruncatedSct {
                index,
                declared,
                remaining,
            } => write!(
                f,
                "SCT at index {index} declares length {declared}, but remaining data length is {remaining}"
            ),
        }
    }
}

impl std::error::Error for SctListError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.0 {
            SctListErrorKind::Storage(error) => Some(error),
            _ => None,
        }
    }
}

impl SslContextBuilder {
    /// Sets the signed certificate timestamp list to be returned to clients that request it.
    #[corresponds(SSL_CTX_set_signed_cert_timestamp_list)]
    pub fn set_signed_cert_timestamp_list(
        &mut self,
        list: &SctList<impl AsRef<[u8]>>,
    ) -> Result<(), ErrorStack> {
        self.set_signed_cert_timestamp_list_bytes(list.as_bytes())
    }

    /// Sets a serialized signed certificate timestamp list to be returned to requesting clients.
    ///
    /// BoringSSL copies the bytes.
    #[corresponds(SSL_CTX_set_signed_cert_timestamp_list)]
    pub fn set_signed_cert_timestamp_list_bytes(&mut self, list: &[u8]) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::SSL_CTX_set_signed_cert_timestamp_list(
                self.as_ptr(),
                list.as_ptr(),
                list.len(),
            ))
        }
    }

    /// Enables SCT requests on all client SSL handshakes.
    #[corresponds(SSL_CTX_enable_signed_cert_timestamps)]
    pub fn enable_signed_cert_timestamps(&mut self) {
        unsafe { ffi::SSL_CTX_enable_signed_cert_timestamps(self.as_ptr()) }
    }
}

impl SslSessionRef {
    /// Returns the server's signed certificate timestamp list, if present.
    ///
    /// The returned bytes are not guaranteed to be well formed.
    #[corresponds(SSL_SESSION_get0_signed_cert_timestamp_list)]
    #[must_use]
    pub fn signed_cert_timestamp_list_bytes(&self) -> Option<&[u8]> {
        unsafe {
            let mut data = ptr::null();
            let mut len = 0;
            ffi::SSL_SESSION_get0_signed_cert_timestamp_list(self.as_ptr(), &mut data, &mut len);

            if len == 0 {
                None
            } else {
                assert!(!data.is_null());
                // SAFETY: a non-empty SCT list is backed by the session's `CRYPTO_BUFFER`.
                Some(slice::from_raw_parts(data, len))
            }
        }
    }

    /// Returns and validates the server's signed certificate timestamp list, if present.
    pub fn signed_cert_timestamp_list(&self) -> Result<Option<BorrowedSctList<'_>>, SctListError> {
        self.signed_cert_timestamp_list_bytes()
            .map(BorrowedSctList::from_bytes)
            .transpose()
    }
}

impl SslRef {
    /// Enables signed certificate timestamp requests for this client connection.
    #[corresponds(SSL_enable_signed_cert_timestamps)]
    pub fn enable_signed_cert_timestamps(&mut self) {
        unsafe { ffi::SSL_enable_signed_cert_timestamps(self.as_ptr()) }
    }

    /// Returns the server's signed certificate timestamp list, if present.
    ///
    /// The returned bytes are not guaranteed to be well formed.
    #[corresponds(SSL_get0_signed_cert_timestamp_list)]
    #[must_use]
    pub fn signed_cert_timestamp_list_bytes(&self) -> Option<&[u8]> {
        unsafe {
            let mut data = ptr::null();
            let mut len = 0;
            ffi::SSL_get0_signed_cert_timestamp_list(self.as_ptr(), &mut data, &mut len);

            if len == 0 {
                None
            } else {
                assert!(!data.is_null());
                // SAFETY: a non-empty SCT list is backed by the current session's `CRYPTO_BUFFER`.
                Some(slice::from_raw_parts(data, len))
            }
        }
    }

    /// Returns and validates the server's signed certificate timestamp list, if present.
    pub fn signed_cert_timestamp_list(&self) -> Result<Option<BorrowedSctList<'_>>, SctListError> {
        self.signed_cert_timestamp_list_bytes()
            .map(BorrowedSctList::from_bytes)
            .transpose()
    }

    /// Sets the signed certificate timestamp list to be returned to the client.
    #[corresponds(SSL_set_signed_cert_timestamp_list)]
    pub fn set_signed_cert_timestamp_list(
        &mut self,
        list: &SctList<impl AsRef<[u8]>>,
    ) -> Result<(), ErrorStack> {
        self.set_signed_cert_timestamp_list_bytes(list.as_bytes())
    }

    /// Sets a serialized signed certificate timestamp list to be returned to the client.
    ///
    /// BoringSSL copies the bytes.
    #[corresponds(SSL_set_signed_cert_timestamp_list)]
    pub fn set_signed_cert_timestamp_list_bytes(&mut self, list: &[u8]) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::SSL_set_signed_cert_timestamp_list(
                self.as_ptr(),
                list.as_ptr(),
                list.len(),
            ))
        }
    }
}

#[cfg(feature = "credential")]
impl SslCredentialBuilder {
    /// Sets the signed certificate timestamp list to be returned to the client.
    #[corresponds(SSL_CREDENTIAL_set1_signed_cert_timestamp_list)]
    pub fn set_signed_cert_timestamp_list(
        &mut self,
        list: &BufferedSctList,
    ) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::SSL_CREDENTIAL_set1_signed_cert_timestamp_list(
                self.as_ptr(),
                list.0.as_ptr().cast_const(),
            ))
        }
    }
}
