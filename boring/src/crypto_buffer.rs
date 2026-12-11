use crate::cvt_p;
use crate::error::ErrorStack;
use crate::ffi;
use crate::stack::Stackable;
use foreign_types::{ForeignType, ForeignTypeRef};
use std::mem::MaybeUninit;
use std::ptr;
use std::slice;

foreign_type! {
    /// An immutable, reference-counted byte buffer.
    ///
    /// The buffer is not cleansed when freed and should not contain secret material.
    pub unsafe type CryptoBuffer: Send + Sync {
        type CType = ffi::CRYPTO_BUFFER;
        fn drop = ffi::CRYPTO_BUFFER_free;
        fn clone = ffi::CRYPTO_BUFFER_dup_ref;
    }
}

/// A uniquely owned [`CryptoBuffer`] whose contents may be initialized.
///
/// This type must not expose or clone the inner buffer while it is mutable.
pub(crate) struct CryptoBufferMut(CryptoBuffer);

impl CryptoBufferMut {
    /// Allocates an uninitialized buffer.
    pub(crate) fn try_new_uninit(capacity: usize) -> Result<Self, ErrorStack> {
        let mut data = ptr::null_mut();
        let buffer = unsafe { cvt_p(ffi::CRYPTO_BUFFER_alloc(&mut data, capacity))? };
        debug_assert_eq!(data.cast_const(), unsafe {
            ffi::CRYPTO_BUFFER_data(buffer)
        });
        Ok(Self(unsafe { CryptoBuffer::from_ptr(buffer) }))
    }

    /// Returns the immutable buffer, assuming it's been initialized.
    ///
    /// Callers must only freeze storage returned by a successful [`Cbb::finish`].
    ///
    /// [`Cbb::finish`]: crate::cbb::Cbb::finish
    ///
    /// # Safety
    ///
    /// The buffer must not be frozen until every byte has been initialized.
    pub(crate) unsafe fn assume_init(self) -> CryptoBuffer {
        self.0
    }
}

impl AsMut<[MaybeUninit<u8>]> for CryptoBufferMut {
    fn as_mut(&mut self) -> &mut [MaybeUninit<u8>] {
        let len = unsafe { ffi::CRYPTO_BUFFER_len(self.0.as_ptr()) };
        let data = unsafe { ffi::CRYPTO_BUFFER_data(self.0.as_ptr()) };
        if data.is_null() {
            debug_assert_eq!(len, 0);
            return &mut [];
        }

        // SAFETY: `CryptoBufferMut` is uniquely owned, and it can only be
        // constructed from the writable allocation returned by
        // `CRYPTO_BUFFER_alloc`.
        unsafe { slice::from_raw_parts_mut(data.cast_mut().cast(), len) }
    }
}

impl CryptoBuffer {
    /// Copies `bytes` into a new buffer.
    pub fn copy_from_slice(bytes: &[u8]) -> Result<Self, ErrorStack> {
        unsafe {
            cvt_p(ffi::CRYPTO_BUFFER_new(
                bytes.as_ptr(),
                bytes.len(),
                ptr::null_mut(),
            ))
            .map(|buffer| Self::from_ptr(buffer))
        }
    }
}

impl CryptoBufferRef {
    /// Returns the bytes stored in this buffer.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        let len = unsafe { ffi::CRYPTO_BUFFER_len(self.as_ptr()) };
        let data = unsafe { ffi::CRYPTO_BUFFER_data(self.as_ptr()) };
        if data.is_null() {
            debug_assert_eq!(len, 0);
            return &[];
        }

        unsafe { slice::from_raw_parts(data, len) }
    }
}

impl AsRef<[u8]> for CryptoBuffer {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl AsRef<[u8]> for CryptoBufferRef {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Stackable for CryptoBuffer {
    type StackType = ffi::stack_st_CRYPTO_BUFFER;
}

#[cfg(test)]
mod tests {
    use super::CryptoBuffer;
    use crate::cbb::Cbb;
    use crate::stack::Stack;
    use std::io::Write;

    #[test]
    fn copies_bytes() {
        let buffer = CryptoBuffer::copy_from_slice(b"test").unwrap();
        assert_eq!(buffer.as_bytes(), b"test");
        assert_eq!(AsRef::<[u8]>::as_ref(&buffer), b"test");
        assert_eq!(AsRef::<[u8]>::as_ref(&*buffer), b"test");

        let mut buffers = Stack::new().unwrap();
        buffers.push(buffer).unwrap();
        assert_eq!(buffers.len(), 1);
        assert_eq!(buffers[0].as_bytes(), b"test");

        let empty = CryptoBuffer::copy_from_slice(&[]).unwrap();
        assert!(empty.as_bytes().is_empty());
    }

    #[test]
    fn writer_initializes_buffer() {
        let mut cbb = Cbb::with_capacity(4).unwrap();
        cbb.handle().write_all(b"te").unwrap();
        cbb.handle().write_all(b"st").unwrap();
        let buffer = cbb.finish_crypto_buffer().unwrap();
        let cloned = buffer.clone();
        drop(buffer);
        assert_eq!(cloned.as_bytes(), b"test");
    }

    #[test]
    fn writer_supports_empty_buffer() {
        let mut cbb = Cbb::with_capacity(0).unwrap();
        assert_eq!(cbb.handle().write(&[]).unwrap(), 0);
        let buffer = cbb.finish_crypto_buffer().unwrap();
        assert!(buffer.as_bytes().is_empty());
    }
}
