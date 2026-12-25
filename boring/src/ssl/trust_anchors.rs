use super::{SslContextBuilder, SslRef};
use crate::cbb::relative_oid_to_text;
use crate::error::ErrorStack;
use crate::util::DebugBytes;
use crate::{cvt, ffi};
use foreign_types::ForeignTypeRef;
use openssl_macros::corresponds;
use std::cell::RefCell;
use std::fmt;
use std::ptr;
use std::slice;

/// A serialized list of trust-anchor IDs.
#[derive(Clone)]
pub struct TrustAnchorIdList<T>(T);

/// An owned serialized list of trust-anchor IDs.
pub type OwnedTrustAnchorIdList = TrustAnchorIdList<Box<[u8]>>;

/// A borrowed serialized list of trust-anchor IDs.
pub type BorrowedTrustAnchorIdList<'a> = TrustAnchorIdList<&'a [u8]>;

impl<T: AsRef<[u8]>> fmt::Debug for TrustAnchorIdList<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids = DebugIds(RefCell::new(self.into_iter()));

        let mut debug = f.debug_struct("TrustAnchorIdList");
        debug.field("ids", &ids);
        let trailing = ids.0.borrow().inner;
        if !trailing.is_empty() {
            debug.field("trailing", &DebugBytes::new(trailing));
        }
        debug.finish()
    }
}

struct DebugIds<'a>(RefCell<TrustAnchorIdListIter<'a>>);

impl fmt::Debug for DebugIds<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let capacity = usize::from(u8::MAX) * 4;
        let mut text = Box::<[u8]>::new_uninit_slice(capacity);
        let mut debug = f.debug_list();

        for id in self.0.borrow_mut().by_ref() {
            match relative_oid_to_text(text.as_mut(), id) {
                Ok(text) => debug.entry(&DebugRelativeOid(text)),
                Err(()) if is_valid_asn1_relative_oid(id) => {
                    debug.entry(&RelativeOidBytes(DebugBytes::new(id)))
                }
                Err(()) => debug.entry(&InvalidRelativeOid(DebugBytes::new(id))),
            };
        }

        debug.finish()
    }
}

struct DebugRelativeOid<'a>(&'a [u8]);

impl fmt::Debug for DebugRelativeOid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = std::str::from_utf8(self.0).expect("relative OID text is ASCII");
        f.write_str(text)
    }
}

fn is_valid_asn1_relative_oid(der: &[u8]) -> bool {
    let cbs = ffi::cbs_init(der);
    // SAFETY: `cbs` borrows `der`, which remains live for this call.
    unsafe { ffi::CBS_is_valid_asn1_relative_oid(&cbs) == 1 }
}

struct RelativeOidBytes<'a>(DebugBytes<'a>);

impl fmt::Debug for RelativeOidBytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RelativeOidBytes").field(&self.0).finish()
    }
}

struct InvalidRelativeOid<'a>(DebugBytes<'a>);

impl fmt::Debug for InvalidRelativeOid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("InvalidRelativeOid").field(&self.0).finish()
    }
}

impl TrustAnchorIdList<Box<[u8]>> {
    /// Serializes trust-anchor IDs as non-empty, `u8`-length-prefixed byte strings.
    ///
    /// An empty list is valid and may be used to signal support for the trust-anchor retry flow
    /// without requesting a specific trust anchor. BoringSSL validates the binary format of each
    /// trust-anchor ID when the list is applied to an SSL context or connection.
    pub fn new<T: AsRef<[u8]>>(ids: &[T]) -> Result<Self, TrustAnchorIdListError> {
        let mut encoded_len = 0usize;
        for (index, id) in ids.iter().enumerate() {
            let id = id.as_ref();
            if id.is_empty() {
                return Err(TrustAnchorIdListError(
                    TrustAnchorIdListErrorKind::EmptyId { index },
                ));
            }
            if id.len() > u8::MAX as usize {
                return Err(TrustAnchorIdListError(
                    TrustAnchorIdListErrorKind::IdTooLong {
                        index,
                        len: id.len(),
                    },
                ));
            }

            encoded_len = encoded_len
                .checked_add(1)
                .and_then(|len| len.checked_add(id.len()))
                .ok_or(TrustAnchorIdListError(
                    TrustAnchorIdListErrorKind::LengthOverflow,
                ))?;
        }

        let mut encoded = Vec::new();
        encoded
            .try_reserve_exact(encoded_len)
            .map_err(|_| TrustAnchorIdListError(TrustAnchorIdListErrorKind::LengthOverflow))?;
        for id in ids {
            let id = id.as_ref();
            encoded.push(id.len() as u8);
            encoded.extend_from_slice(id);
        }

        Ok(Self(encoded.into_boxed_slice()))
    }
}

impl<'a> TrustAnchorIdList<&'a [u8]> {
    /// Borrows a serialized trust-anchor ID list after validating its framing.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, TrustAnchorIdListError> {
        let mut remaining = bytes;
        let mut index = 0;
        while !remaining.is_empty() {
            let id_len = usize::from(remaining[0]);
            remaining = &remaining[1..];
            if id_len == 0 {
                return Err(TrustAnchorIdListError(
                    TrustAnchorIdListErrorKind::EmptyId { index },
                ));
            }
            if id_len > remaining.len() {
                return Err(TrustAnchorIdListError(
                    TrustAnchorIdListErrorKind::TruncatedId {
                        index,
                        declared: id_len,
                        remaining: remaining.len(),
                    },
                ));
            }

            remaining = &remaining[id_len..];
            index += 1;
        }

        Ok(Self::from_bytes_unchecked(bytes))
    }

    /// Borrows a serialized trust-anchor ID list without validating its framing.
    ///
    /// Iteration stops before the first malformed ID. The [`Debug`] implementation indicates
    /// malformed input with a `trailing` field containing the unparsed bytes.
    #[must_use]
    pub fn from_bytes_unchecked(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Copies this list into an owned list.
    #[must_use]
    pub fn to_owned(&self) -> OwnedTrustAnchorIdList {
        TrustAnchorIdList(self.0.into())
    }
}

impl<T: AsRef<[u8]>> TrustAnchorIdList<T> {
    /// Returns the serialized trust-anchor ID list.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }

    /// Borrows this list's serialized representation.
    #[must_use]
    pub fn as_ref(&self) -> BorrowedTrustAnchorIdList<'_> {
        TrustAnchorIdList(self.as_bytes())
    }

    /// Returns an iterator over the trust-anchor IDs in this list.
    ///
    /// For a list constructed without validation, iteration stops before the first malformed ID.
    pub fn iter(&self) -> TrustAnchorIdListIter<'_> {
        TrustAnchorIdListIter {
            inner: self.as_bytes(),
        }
    }
}

impl<'a, T: AsRef<[u8]>> IntoIterator for &'a TrustAnchorIdList<T> {
    type Item = &'a [u8];
    type IntoIter = TrustAnchorIdListIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// An iterator over the IDs in a [`TrustAnchorIdList`].
pub struct TrustAnchorIdListIter<'a> {
    inner: &'a [u8],
}

impl<'a> Iterator for TrustAnchorIdListIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.inner.is_empty() {
            return None;
        }

        let len = usize::from(self.inner[0]);
        if len == 0 || len > self.inner.len() - 1 {
            return None;
        }

        let id = &self.inner[1..1 + len];
        self.inner = &self.inner[1 + len..];
        Some(id)
    }
}

impl std::iter::FusedIterator for TrustAnchorIdListIter<'_> {}

/// An error encountered while constructing a [`TrustAnchorIdList`].
#[derive(Debug)]
pub struct TrustAnchorIdListError(TrustAnchorIdListErrorKind);

#[derive(Debug)]
enum TrustAnchorIdListErrorKind {
    EmptyId {
        index: usize,
    },
    IdTooLong {
        index: usize,
        len: usize,
    },
    TruncatedId {
        index: usize,
        declared: usize,
        remaining: usize,
    },
    LengthOverflow,
}

impl fmt::Display for TrustAnchorIdListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            TrustAnchorIdListErrorKind::EmptyId { index } => {
                write!(f, "trust-anchor ID at index {index} must not be empty")
            }
            TrustAnchorIdListErrorKind::IdTooLong { index, len } => write!(
                f,
                "trust-anchor ID at index {index} is {len} bytes, exceeding the maximum of {} bytes",
                u8::MAX
            ),
            TrustAnchorIdListErrorKind::TruncatedId {
                index,
                declared,
                remaining,
            } => write!(
                f,
                "trust-anchor ID at index {index} declares length {declared}, but remaining data length is {remaining}"
            ),
            TrustAnchorIdListErrorKind::LengthOverflow => {
                f.write_str("encoded trust-anchor ID list length overflowed usize")
            }
        }
    }
}

impl std::error::Error for TrustAnchorIdListError {}

impl SslContextBuilder {
    /// Configures the context to request a certificate issued by one of the specified trust anchors.
    #[corresponds(SSL_CTX_set1_requested_trust_anchors)]
    pub fn set_requested_trust_anchors(
        &mut self,
        ids: &TrustAnchorIdList<impl AsRef<[u8]>>,
    ) -> Result<(), ErrorStack> {
        self.set_requested_trust_anchors_bytes(ids.as_bytes())
    }

    /// Configures the context to request a certificate issued by one of the serialized trust anchors.
    ///
    /// `ids` contains non-empty, `u8`-length-prefixed trust-anchor IDs in native wire format. An
    /// empty slice is valid and signals support for the retry flow without requesting a specific
    /// trust anchor.
    #[corresponds(SSL_CTX_set1_requested_trust_anchors)]
    pub fn set_requested_trust_anchors_bytes(&mut self, ids: &[u8]) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::SSL_CTX_set1_requested_trust_anchors(
                self.as_ptr(),
                ids.as_ptr(),
                ids.len(),
            ))
        }
    }

    /// Configures the context to send the specified available trust anchors.
    #[corresponds(SSL_CTX_set1_available_trust_anchors)]
    pub fn set_available_trust_anchors(
        &mut self,
        ids: &TrustAnchorIdList<impl AsRef<[u8]>>,
    ) -> Result<(), ErrorStack> {
        self.set_available_trust_anchors_bytes(ids.as_bytes())
    }

    /// Configures the context to send the specified serialized available trust anchors.
    ///
    /// `ids` contains a non-empty list of non-empty, `u8`-length-prefixed trust-anchor IDs in
    /// native wire format, ordered by decreasing preference.
    #[corresponds(SSL_CTX_set1_available_trust_anchors)]
    pub fn set_available_trust_anchors_bytes(&mut self, ids: &[u8]) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::SSL_CTX_set1_available_trust_anchors(
                self.as_ptr(),
                ids.as_ptr(),
                ids.len(),
            ))
        }
    }
}

impl SslRef {
    /// Configures the connection to send the specified available trust anchors.
    #[corresponds(SSL_set1_available_trust_anchors)]
    pub fn set_available_trust_anchors(
        &mut self,
        ids: &TrustAnchorIdList<impl AsRef<[u8]>>,
    ) -> Result<(), ErrorStack> {
        self.set_available_trust_anchors_bytes(ids.as_bytes())
    }

    /// Configures the connection to send the specified serialized available trust anchors.
    ///
    /// `ids` contains a non-empty list of non-empty, `u8`-length-prefixed trust-anchor IDs in
    /// native wire format, ordered by decreasing preference.
    #[corresponds(SSL_set1_available_trust_anchors)]
    pub fn set_available_trust_anchors_bytes(&mut self, ids: &[u8]) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::SSL_set1_available_trust_anchors(
                self.as_ptr(),
                ids.as_ptr(),
                ids.len(),
            ))
        }
    }

    /// Returns the peer's available trust-anchor IDs, if provided.
    ///
    /// BoringSSL validates the list while parsing the peer's extension.
    ///
    /// This value is only available during the handshake. Clients can save it during certificate
    /// verification or from the handshake-done info callback to implement the retry flow.
    #[corresponds(SSL_get0_peer_available_trust_anchors)]
    #[must_use]
    pub fn peer_available_trust_anchors_bytes(&self) -> Option<&[u8]> {
        unsafe {
            let mut data = ptr::null();
            let mut len = 0;
            ffi::SSL_get0_peer_available_trust_anchors(self.as_ptr(), &mut data, &mut len);

            if len == 0 {
                None
            } else {
                assert!(!data.is_null());
                // SAFETY: BoringSSL returned a non-null handshake buffer of this length.
                Some(slice::from_raw_parts(data, len))
            }
        }
    }

    /// Returns the peer's available trust-anchor IDs, if provided.
    pub fn peer_available_trust_anchors(&self) -> Option<BorrowedTrustAnchorIdList<'_>> {
        self.peer_available_trust_anchors_bytes()
            .map(TrustAnchorIdList::from_bytes_unchecked)
    }

    /// Returns whether the peer reported that its certificate chain matched a requested trust anchor.
    ///
    /// This value is only available during the handshake and is intended for use during certificate
    /// verification.
    #[corresponds(SSL_peer_matched_trust_anchor)]
    #[must_use]
    pub fn peer_matched_trust_anchor(&self) -> bool {
        unsafe { ffi::SSL_peer_matched_trust_anchor(self.as_ptr()) != 0 }
    }
}
