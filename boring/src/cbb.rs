use crate::ffi;
use foreign_types::{ForeignTypeRef, Opaque};
use std::io;
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;
use std::slice;

pub(crate) struct Cbb<'a> {
    raw: ffi::CBB,
    _buffer: PhantomData<&'a mut [u8]>,
}

impl<'a> Cbb<'a> {
    #[cfg(test)]
    pub(crate) fn new(buffer: &'a mut [u8]) -> Self {
        unsafe { Self::from_raw_parts(buffer.as_mut_ptr(), buffer.len()) }
    }

    unsafe fn from_raw_parts(buffer: *mut u8, len: usize) -> Self {
        let mut raw = MaybeUninit::uninit();
        unsafe {
            // CBB_init_fixed is infallible and initializes `raw` to borrow `buffer`.
            assert_eq!(ffi::CBB_init_fixed(raw.as_mut_ptr(), buffer, len), 1);
            Self {
                raw: raw.assume_init(),
                _buffer: PhantomData,
            }
        }
    }

    unsafe fn reinit(&mut self, buffer: *mut u8, len: usize) {
        unsafe {
            ffi::CBB_cleanup(self.as_mut_ptr());
            assert_eq!(ffi::CBB_init_fixed(self.as_mut_ptr(), buffer, len), 1);
        }
    }
}

impl Deref for Cbb<'_> {
    type Target = CbbRef;

    fn deref(&self) -> &Self::Target {
        unsafe { CbbRef::from_ptr(std::ptr::from_ref(&self.raw).cast_mut()) }
    }
}

impl DerefMut for Cbb<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { CbbRef::from_ptr_mut(std::ptr::from_mut(&mut self.raw)) }
    }
}

pub(crate) struct CbbRef(Opaque);

unsafe impl ForeignTypeRef for CbbRef {
    type CType = ffi::CBB;
}

impl CbbRef {
    pub(crate) fn as_mut_ptr(&mut self) -> *mut ffi::CBB {
        std::ptr::from_mut(self).cast()
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        if self.is_empty() {
            return &[];
        }

        unsafe {
            let data = ffi::CBB_data(self.as_ptr());
            assert!(!data.is_null());
            slice::from_raw_parts(data, self.len())
        }
    }

    pub(crate) fn len(&self) -> usize {
        unsafe { ffi::CBB_len(self.as_ptr()) }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) fn push_asn1_relative_oid_from_der_to_text(&mut self, der: &[u8]) -> Result<(), ()> {
        unsafe {
            if ffi::CBB_add_asn1_relative_oid_from_der_to_text(
                self.as_mut_ptr(),
                der.as_ptr(),
                der.len(),
            ) == 1
            {
                Ok(())
            } else {
                Err(())
            }
        }
    }
}

impl io::Write for CbbRef {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if unsafe { ffi::CBB_add_bytes(self.as_mut_ptr(), buf.as_ptr(), buf.len()) } != 1 {
            return Err(io::Error::other("CBB_add_bytes failed"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if unsafe { ffi::CBB_flush(self.as_mut_ptr()) } != 1 {
            return Err(io::Error::other("CBB_flush failed"));
        }
        Ok(())
    }
}

pub(crate) struct VecCbb<'a> {
    cbb: Cbb<'a>,
    buffer: NonNull<u8>,
    capacity: usize,
    #[cfg(any(feature = "mldsa", test))]
    vec: NonNull<Vec<u8>>,
    #[cfg(any(feature = "mldsa", test))]
    original_len: usize,
}

impl<'a> VecCbb<'a> {
    pub(crate) fn new(vec: &'a mut Vec<u8>, additional: usize) -> Self {
        vec.reserve(additional);
        let original_len = vec.len();
        let buffer = unsafe { vec.as_mut_ptr().add(original_len) };
        // SAFETY: `reserve` made `additional` bytes available at `buffer`, and
        // the borrow represented by `Cbb<'a>` prevents the vector from moving
        // or reallocating until this builder is consumed.
        let cbb = unsafe { Cbb::from_raw_parts(buffer, additional) };

        Self {
            cbb,
            buffer: unsafe { NonNull::new_unchecked(buffer) },
            capacity: additional,
            #[cfg(any(feature = "mldsa", test))]
            vec: NonNull::from(vec),
            #[cfg(any(feature = "mldsa", test))]
            original_len,
        }
    }

    pub(crate) fn clear(&mut self) {
        unsafe { self.cbb.reinit(self.buffer.as_ptr(), self.capacity) }
    }

    #[cfg(any(feature = "mldsa", test))]
    pub(crate) fn finish(mut self) -> usize {
        let len = self.len();
        // SAFETY: the CBB initialized exactly `len` bytes in the vector's spare
        // capacity, and its fixed capacity prevents writing beyond that space.
        unsafe { self.vec.as_mut().set_len(self.original_len + len) };
        len
    }
}

impl Deref for VecCbb<'_> {
    type Target = CbbRef;

    fn deref(&self) -> &Self::Target {
        &self.cbb
    }
}

impl DerefMut for VecCbb<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.cbb
    }
}

impl io::Write for VecCbb<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.cbb.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.cbb.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::{Cbb, VecCbb};
    use std::io::Write;

    #[test]
    fn cbb_writes_to_fixed_buffer() {
        let mut buffer = [0; 4];
        let mut cbb = Cbb::new(&mut buffer);

        assert!(cbb.is_empty());
        cbb.write_all(b"test").unwrap();
        assert_eq!(cbb.as_bytes(), b"test");
    }

    #[test]
    fn vec_cbb_stages_and_finishes_bytes() {
        let mut buffer = b"prefix".to_vec();
        let mut cbb = VecCbb::new(&mut buffer, 4);

        cbb.write_all(b"old").unwrap();
        cbb.clear();
        cbb.write_all(b"test").unwrap();
        assert_eq!(cbb.as_bytes(), b"test");
        assert_eq!(cbb.finish(), 4);
        assert_eq!(buffer, b"prefixtest");
    }

    #[test]
    fn vec_cbb_does_not_commit_on_drop() {
        let mut buffer = b"prefix".to_vec();
        {
            let mut cbb = VecCbb::new(&mut buffer, 4);
            cbb.write_all(b"test").unwrap();
        }

        assert_eq!(buffer, b"prefix");
    }

    #[test]
    fn vec_cbb_can_clear_after_error() {
        let mut buffer = Vec::with_capacity(16);
        let mut cbb = VecCbb::new(&mut buffer, 16);

        assert!(cbb
            .push_asn1_relative_oid_from_der_to_text(&[0x80])
            .is_err());
        cbb.clear();
        cbb.push_asn1_relative_oid_from_der_to_text(&[9]).unwrap();

        assert_eq!(cbb.as_bytes(), b"9");
    }
}
