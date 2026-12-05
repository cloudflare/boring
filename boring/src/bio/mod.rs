use foreign_types::Opaque;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::ptr::{self, NonNull};
use std::slice;

use crate::error::ErrorStack;
use crate::ffi;
use crate::{cvt_p, try_int};

mod gets;
mod io;
mod method;

pub(crate) use self::gets::Gets;
pub(crate) use self::io::Io;
pub(crate) use self::method::{BioMethod, BioMethodError};

pub(crate) struct BorrowedMem<'a>(PhantomData<&'a [u8]>);

pub(crate) struct OwnedMem;

pub(crate) struct Bio<T> {
    bio: NonNull<ffi::BIO>,
    _marker: PhantomData<T>,
}

pub(crate) struct BioRef<T>(Opaque, PhantomData<T>);

impl<T> Bio<T> {
    unsafe fn from_ptr(bio: *mut ffi::BIO) -> Self {
        Self {
            bio: unsafe { NonNull::new_unchecked(bio) },
            _marker: PhantomData,
        }
    }

    pub(crate) fn as_ptr(&self) -> *mut ffi::BIO {
        self.bio.as_ptr()
    }

    pub(crate) fn into_ptr(self) -> *mut ffi::BIO {
        let bio = self.as_ptr();
        std::mem::forget(self);
        bio
    }
}

impl<T> Drop for Bio<T> {
    fn drop(&mut self) {
        unsafe {
            ffi::BIO_free_all(self.as_ptr());
        }
    }
}

impl<T> Deref for Bio<T> {
    type Target = BioRef<T>;

    fn deref(&self) -> &Self::Target {
        unsafe { &*self.as_ptr().cast() }
    }
}

impl<T> DerefMut for Bio<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.as_ptr().cast() }
    }
}

impl<T> BioRef<T> {
    pub(crate) fn as_ptr(&self) -> *mut ffi::BIO {
        ptr::from_ref(self).cast_mut().cast()
    }

    pub(crate) unsafe fn from_ptr<'a>(bio: *mut ffi::BIO) -> &'a Self {
        unsafe { &*bio.cast() }
    }

    pub(crate) unsafe fn from_ptr_mut<'a>(bio: *mut ffi::BIO) -> &'a mut Self {
        unsafe { &mut *bio.cast() }
    }

    fn set_retry_read(&mut self) {
        unsafe { ffi::BIO_set_retry_read(self.as_ptr()) }
    }

    fn set_retry_write(&mut self) {
        unsafe { ffi::BIO_set_retry_write(self.as_ptr()) }
    }
}

impl<'a> Bio<BorrowedMem<'a>> {
    pub(crate) fn from_slice(buf: &'a [u8]) -> Result<Self, ErrorStack> {
        ffi::init();

        unsafe {
            cvt_p(ffi::BIO_new_mem_buf(
                buf.as_ptr().cast(),
                try_int(buf.len())?,
            ))
            .map(|bio| Bio::from_ptr(bio))
        }
    }
}

impl Bio<OwnedMem> {
    pub(crate) fn new_mem() -> Result<Self, ErrorStack> {
        ffi::init();

        unsafe { cvt_p(ffi::BIO_new(ffi::BIO_s_mem())).map(|bio| Bio::from_ptr(bio)) }
    }

    pub(crate) fn contents(&self) -> &[u8] {
        unsafe {
            let mut contents = ptr::null();
            let mut len = 0;
            if ffi::BIO_mem_contents(self.as_ptr(), &mut contents, &mut len) == 0
                || len == 0
                || contents.is_null()
            {
                return &[];
            }
            slice::from_raw_parts(contents, len)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self as std_io, Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct TrackDrop(Arc<AtomicUsize>);

    impl BioMethod for TrackDrop {}

    impl Drop for TrackDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn boringssl_drops_method_state() {
        let drops = Arc::new(AtomicUsize::new(0));
        let bio = Bio::from_method(TrackDrop(drops.clone())).unwrap();
        let bio = bio.into_ptr();

        unsafe { ffi::BIO_free(bio) };

        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn owned_memory_grows() {
        let bio = Bio::new_mem().unwrap();

        assert_eq!(
            unsafe { ffi::BIO_write(bio.as_ptr(), b"hello".as_ptr().cast(), 5) },
            5
        );
        assert_eq!(bio.contents(), b"hello");
    }

    #[test]
    fn borrowed_memory_reads_slice() {
        let bio = Bio::from_slice(b"hello").unwrap();
        let mut output = [0; 5];

        assert_eq!(
            unsafe { ffi::BIO_read(bio.as_ptr(), output.as_mut_ptr().cast(), 5) },
            5
        );
        assert_eq!(&output, b"hello");
    }

    struct WouldBlock;

    impl Read for WouldBlock {
        fn read(&mut self, _buf: &mut [u8]) -> std_io::Result<usize> {
            Err(std_io::ErrorKind::WouldBlock.into())
        }
    }

    impl Write for WouldBlock {
        fn write(&mut self, _buf: &[u8]) -> std_io::Result<usize> {
            Err(std_io::ErrorKind::WouldBlock.into())
        }

        fn flush(&mut self) -> std_io::Result<()> {
            Err(std_io::ErrorKind::WouldBlock.into())
        }
    }

    #[test]
    fn io_preserves_retry_flags() {
        let bio = Bio::from_method(Io::new(WouldBlock)).unwrap();
        let mut output = [0];

        assert_eq!(
            unsafe { ffi::BIO_read(bio.as_ptr(), output.as_mut_ptr().cast(), 1) },
            -1
        );
        assert_ne!(unsafe { ffi::BIO_should_read(bio.as_ptr()) }, 0);
    }

    #[test]
    fn gets_reads_bounded_line_chunks() {
        let bio =
            Bio::from_method(Gets::new(std_io::Cursor::new(b"hello\nworld".to_vec()))).unwrap();
        let mut output = [0xff; 6];

        assert_eq!(
            unsafe { ffi::BIO_gets(bio.as_ptr(), output.as_mut_ptr().cast(), 6) },
            5
        );
        assert_eq!(&output, b"hello\0");

        output.fill(0xff);
        assert_eq!(
            unsafe { ffi::BIO_gets(bio.as_ptr(), output.as_mut_ptr().cast(), 6) },
            1
        );
        assert_eq!(&output[..2], b"\n\0");
        assert_eq!(output[2], 0xff);

        output.fill(0xff);
        assert_eq!(
            unsafe { ffi::BIO_gets(bio.as_ptr(), output.as_mut_ptr().cast(), 6) },
            5
        );
        assert_eq!(&output, b"world\0");
    }

    #[test]
    fn missing_method_state_pushes_error() {
        let bio = Bio::from_method(Io::new(std_io::Cursor::new(Vec::<u8>::new()))).unwrap();
        let state = unsafe { ffi::BIO_get_data(bio.as_ptr()) };
        unsafe { ffi::BIO_set_data(bio.as_ptr(), ptr::null_mut()) };
        let mut output = [0];
        let result = unsafe { ffi::BIO_read(bio.as_ptr(), output.as_mut_ptr().cast(), 1) };
        let errors = ErrorStack::get();
        unsafe { ffi::BIO_set_data(bio.as_ptr(), state) };

        assert_eq!(result, -1);
        assert!(!errors.errors().is_empty());
    }
}
