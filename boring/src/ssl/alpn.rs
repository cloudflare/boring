use crate::util::DebugBytes;
use std::cell::RefCell;
use std::fmt;

/// A serialized list of Application-Layer Protocol Negotiation (ALPN) protocol identifiers.
#[derive(Clone, Copy)]
pub struct AlpnProtocolList<T>(T);

impl<T: AsRef<[u8]>> fmt::Debug for AlpnProtocolList<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let protocols = DebugProtocols(RefCell::new(self.iter()));

        let mut debug = f.debug_struct("AlpnProtocolList");
        debug.field("items", &protocols);
        let trailing = protocols.0.borrow().inner;
        if !trailing.is_empty() {
            debug.field("trailing", &DebugBytes::new(trailing));
        }
        debug.finish()
    }
}

struct DebugProtocols<'a>(RefCell<AlpnProtocolListIter<'a>>);

impl fmt::Debug for DebugProtocols<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.borrow_mut().by_ref().map(DebugBytes::new))
            .finish()
    }
}

impl<T> AlpnProtocolList<T> {
    /// Returns the serialized ALPN protocol list's backing storage.
    #[must_use]
    pub fn into_bytes(self) -> T {
        self.0
    }
}

impl AlpnProtocolList<Vec<u8>> {
    /// Serializes ALPN protocol identifiers in preference order.
    ///
    /// An empty list is valid and disables ALPN. Each protocol identifier must contain between one
    /// and 255 bytes, and the encoded list must fit in the 16-bit length field used by ALPN.
    pub fn new<P: AsRef<[u8]>>(protocols: &[P]) -> Result<Self, AlpnProtocolListError> {
        let mut encoded_len = 0usize;
        for (index, protocol) in protocols.iter().enumerate() {
            let protocol = protocol.as_ref();
            if protocol.is_empty() {
                return Err(AlpnProtocolListError(
                    AlpnProtocolListErrorKind::EmptyProtocol { index },
                ));
            }
            if protocol.len() > u8::MAX as usize {
                return Err(AlpnProtocolListError(
                    AlpnProtocolListErrorKind::ProtocolTooLong {
                        index,
                        len: protocol.len(),
                    },
                ));
            }

            encoded_len = encoded_len
                .checked_add(1)
                .and_then(|len| len.checked_add(protocol.len()))
                .ok_or(AlpnProtocolListError(
                    AlpnProtocolListErrorKind::LengthOverflow,
                ))?;
            if encoded_len > u16::MAX as usize {
                return Err(AlpnProtocolListError(
                    AlpnProtocolListErrorKind::EncodedListTooLong { len: encoded_len },
                ));
            }
        }

        let mut encoded = Vec::new();
        encoded.try_reserve_exact(encoded_len).map_err(|_| {
            AlpnProtocolListError(AlpnProtocolListErrorKind::EncodedListTooLong {
                len: encoded_len,
            })
        })?;
        for protocol in protocols {
            let protocol = protocol.as_ref();
            encoded.push(protocol.len() as u8);
            encoded.extend_from_slice(protocol);
        }

        Ok(Self(encoded))
    }
}

impl<'a> AlpnProtocolList<&'a [u8]> {
    /// Borrows a serialized ALPN protocol list after validating it.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, AlpnProtocolListError> {
        if bytes.len() > u16::MAX as usize {
            return Err(AlpnProtocolListError(
                AlpnProtocolListErrorKind::EncodedListTooLong { len: bytes.len() },
            ));
        }

        let mut remaining = bytes;
        let mut index = 0;
        while !remaining.is_empty() {
            let protocol_len = usize::from(remaining[0]);
            remaining = &remaining[1..];
            if protocol_len == 0 {
                return Err(AlpnProtocolListError(
                    AlpnProtocolListErrorKind::EmptyProtocol { index },
                ));
            }
            if protocol_len > remaining.len() {
                return Err(AlpnProtocolListError(
                    AlpnProtocolListErrorKind::TruncatedProtocol {
                        index,
                        declared: protocol_len,
                        remaining: remaining.len(),
                    },
                ));
            }

            remaining = &remaining[protocol_len..];
            index += 1;
        }

        Ok(Self::from_bytes_unchecked(bytes))
    }

    /// Borrows a serialized ALPN protocol list without validating it.
    ///
    /// Iteration stops before the first malformed protocol identifier. The [`Debug`]
    /// implementation indicates malformed input with a `trailing` field containing the unparsed
    /// bytes.
    #[must_use]
    pub fn from_bytes_unchecked(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Copies this list into an owned list.
    #[must_use]
    pub fn into_owned(self) -> AlpnProtocolList<Vec<u8>> {
        AlpnProtocolList(self.0.to_vec())
    }
}

impl<T: AsRef<[u8]>> AlpnProtocolList<T> {
    /// Returns the serialized ALPN protocol list.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }

    /// Borrows this list's serialized representation.
    #[must_use]
    pub fn as_ref(&self) -> AlpnProtocolList<&[u8]> {
        AlpnProtocolList(self.as_bytes())
    }

    /// Returns an iterator over the protocol identifiers in this list.
    ///
    /// For a list constructed without validation, iteration stops before the first malformed
    /// protocol identifier.
    pub fn iter(&self) -> AlpnProtocolListIter<'_> {
        self.as_ref().into_iter()
    }

    /// Selects the first protocol in `input` that is also present in this list.
    ///
    /// The returned protocol always borrows from `input`.
    #[must_use]
    pub fn select_input_preferred<'a>(
        &self,
        input: AlpnProtocolList<&'a [u8]>,
    ) -> Option<&'a [u8]> {
        find_alpn_protocol_match(input.0, self.as_bytes()).map(|(input, _)| input)
    }

    /// Selects the first protocol in this list that is also present in `input`.
    ///
    /// The returned protocol always borrows from `input`.
    #[must_use]
    pub fn select_list_preferred<'a>(&self, input: AlpnProtocolList<&'a [u8]>) -> Option<&'a [u8]> {
        find_alpn_protocol_match(self.as_bytes(), input.0).map(|(_, input)| input)
    }
}

impl<'a> IntoIterator for AlpnProtocolList<&'a [u8]> {
    type Item = &'a [u8];
    type IntoIter = AlpnProtocolListIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        AlpnProtocolListIter { inner: self.0 }
    }
}

/// An iterator over the protocol identifiers in an [`AlpnProtocolList`].
pub struct AlpnProtocolListIter<'a> {
    inner: &'a [u8],
}

impl<'a> Iterator for AlpnProtocolListIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let (&len, remaining) = self.inner.split_first()?;
        let len = usize::from(len);
        if len == 0 || len > remaining.len() {
            return None;
        }

        let (protocol, remaining) = remaining.split_at(len);
        self.inner = remaining;
        Some(protocol)
    }
}

impl std::iter::FusedIterator for AlpnProtocolListIter<'_> {}

fn find_alpn_protocol_match<'a, 'b>(
    preferred: &'a [u8],
    other: &'b [u8],
) -> Option<(&'a [u8], &'b [u8])> {
    AlpnProtocolListIter { inner: preferred }.find_map(|preferred| {
        AlpnProtocolListIter { inner: other }
            .find(|other| *other == preferred)
            .map(|other| (preferred, other))
    })
}

/// An error encountered while constructing an [`AlpnProtocolList`].
#[derive(Debug)]
pub struct AlpnProtocolListError(AlpnProtocolListErrorKind);

#[derive(Debug)]
enum AlpnProtocolListErrorKind {
    EmptyProtocol {
        index: usize,
    },
    ProtocolTooLong {
        index: usize,
        len: usize,
    },
    EncodedListTooLong {
        len: usize,
    },
    TruncatedProtocol {
        index: usize,
        declared: usize,
        remaining: usize,
    },
    LengthOverflow,
}

impl fmt::Display for AlpnProtocolListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            AlpnProtocolListErrorKind::EmptyProtocol { index } => {
                write!(f, "ALPN protocol at index {index} must not be empty")
            }
            AlpnProtocolListErrorKind::ProtocolTooLong { index, len } => write!(
                f,
                "ALPN protocol at index {index} is {len} bytes, exceeding the maximum of {} bytes",
                u8::MAX
            ),
            AlpnProtocolListErrorKind::EncodedListTooLong { len } => write!(
                f,
                "encoded ALPN protocol list is {len} bytes, exceeding the maximum of {} bytes",
                u16::MAX
            ),
            AlpnProtocolListErrorKind::TruncatedProtocol {
                index,
                declared,
                remaining,
            } => write!(
                f,
                "ALPN protocol at index {index} declares length {declared}, but remaining data length is {remaining}"
            ),
            AlpnProtocolListErrorKind::LengthOverflow => {
                f.write_str("encoded ALPN protocol list length overflowed usize")
            }
        }
    }
}

impl std::error::Error for AlpnProtocolListError {}
