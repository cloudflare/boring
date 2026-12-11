use crate::crypto_buffer::{CryptoBuffer, CryptoBufferMut, CryptoBufferRef};
#[cfg(any(feature = "mldsa", all(test, feature = "mlkem")))]
use crate::cvt;
use crate::error::ErrorStack;
use crate::ffi;
use std::io;
use std::mem::MaybeUninit;
#[cfg(any(feature = "mldsa", all(test, feature = "mlkem")))]
use std::os::raw::c_int;
use std::slice;

/// A fixed-capacity CBB whose backing allocation is retained by `storage`.
///
/// # Aliasing invariant
///
/// A `Cbb<CryptoBufferMut>` has exclusive mutable access to an otherwise
/// immutable, reference-counted buffer. The backing storage must not be exposed
/// or cloned while the `Cbb` exists.
///
/// Constructors must be specialized to storage types whose address and length
/// remain stable while the CBB is active. In particular, a generic constructor
/// bounded only by `T: AsMut<[MaybeUninit<u8>]>` would be unsound because
/// `AsMut` does not provide those guarantees.
pub(crate) struct Cbb<T> {
    raw: ffi::CBB,
    storage: T,
    poison: CbbPoison,
}

/// Compile-time checks for the `Cbb<CryptoBufferMut>` aliasing invariant.
///
/// These checks cover the safe standard traits through which `Cbb` could
/// directly expose or clone its backing storage, and through which
/// `CryptoBufferMut` could expose its immutable buffer. They cannot detect every
/// possible future API, so the underlying rule remains: safe code must not be
/// able to access `CryptoBuffer` storage from a live `Cbb<_>`.
const _: () = {
    #[allow(dead_code)]
    trait MustNotImplementClone {}
    impl<T: Clone> MustNotImplementClone for T {}
    impl MustNotImplementClone for CryptoBufferMut {}
    impl MustNotImplementClone for Cbb<CryptoBufferMut> {}

    #[allow(dead_code)]
    trait MustNotImplementDeref {}
    impl<T: std::ops::Deref> MustNotImplementDeref for T {}
    impl MustNotImplementDeref for CryptoBufferMut {}
    impl MustNotImplementDeref for Cbb<CryptoBufferMut> {}

    #[allow(dead_code)]
    trait MustNotImplementAsRef<T: ?Sized> {}
    impl<T: ?Sized, U: AsRef<T>> MustNotImplementAsRef<T> for U {}
    impl MustNotImplementAsRef<CryptoBuffer> for CryptoBufferMut {}
    impl MustNotImplementAsRef<CryptoBufferRef> for CryptoBufferMut {}
    impl MustNotImplementAsRef<[u8]> for CryptoBufferMut {}
    impl MustNotImplementAsRef<CryptoBufferMut> for Cbb<CryptoBufferMut> {}
    impl MustNotImplementAsRef<CryptoBuffer> for Cbb<CryptoBufferMut> {}
    impl MustNotImplementAsRef<CryptoBufferRef> for Cbb<CryptoBufferMut> {}
    impl MustNotImplementAsRef<[u8]> for Cbb<CryptoBufferMut> {}

    #[allow(dead_code)]
    trait MustNotImplementAsMut<T: ?Sized> {}
    impl<T: ?Sized, U: AsMut<T>> MustNotImplementAsMut<T> for U {}
    impl MustNotImplementAsMut<CryptoBuffer> for CryptoBufferMut {}
    impl MustNotImplementAsMut<CryptoBufferRef> for CryptoBufferMut {}
    impl MustNotImplementAsMut<[u8]> for CryptoBufferMut {}
    impl MustNotImplementAsMut<CryptoBufferMut> for Cbb<CryptoBufferMut> {}
    impl MustNotImplementAsMut<CryptoBuffer> for Cbb<CryptoBufferMut> {}
    impl MustNotImplementAsMut<CryptoBufferRef> for Cbb<CryptoBufferMut> {}
    impl MustNotImplementAsMut<[u8]> for Cbb<CryptoBufferMut> {}

    #[allow(dead_code)]
    trait MustNotImplementBorrow<T: ?Sized> {}
    impl<T: ?Sized, U: std::borrow::Borrow<T>> MustNotImplementBorrow<T> for U {}
    impl MustNotImplementBorrow<CryptoBuffer> for CryptoBufferMut {}
    impl MustNotImplementBorrow<CryptoBufferRef> for CryptoBufferMut {}
    impl MustNotImplementBorrow<[u8]> for CryptoBufferMut {}
    impl MustNotImplementBorrow<CryptoBufferMut> for Cbb<CryptoBufferMut> {}
    impl MustNotImplementBorrow<CryptoBuffer> for Cbb<CryptoBufferMut> {}
    impl MustNotImplementBorrow<CryptoBufferRef> for Cbb<CryptoBufferMut> {}
    impl MustNotImplementBorrow<[u8]> for Cbb<CryptoBufferMut> {}

    #[allow(dead_code)]
    trait MustNotImplementBorrowMut<T: ?Sized> {}
    impl<T: ?Sized, U: std::borrow::BorrowMut<T>> MustNotImplementBorrowMut<T> for U {}
    impl MustNotImplementBorrowMut<CryptoBuffer> for CryptoBufferMut {}
    impl MustNotImplementBorrowMut<CryptoBufferRef> for CryptoBufferMut {}
    impl MustNotImplementBorrowMut<[u8]> for CryptoBufferMut {}
    impl MustNotImplementBorrowMut<CryptoBufferMut> for Cbb<CryptoBufferMut> {}
    impl MustNotImplementBorrowMut<CryptoBuffer> for Cbb<CryptoBufferMut> {}
    impl MustNotImplementBorrowMut<CryptoBufferRef> for Cbb<CryptoBufferMut> {}
    impl MustNotImplementBorrowMut<[u8]> for Cbb<CryptoBufferMut> {}
};

pub(crate) struct CbbHandle<'a> {
    raw: &'a mut ffi::CBB,
    poison: &'a mut CbbPoison,
}

#[derive(Default)]
pub(crate) struct CbbPoison {
    poisoned: bool,
}

#[derive(Debug)]
pub(crate) enum CbbError {
    BoringSsl(u32),
    Poisoned,
}

impl<'a> Cbb<&'a mut [MaybeUninit<u8>]> {
    pub(crate) fn new_fixed(buffer: &'a mut [MaybeUninit<u8>]) -> Self {
        // SAFETY: `buffer` retains the allocation borrowed by the CBB.
        let raw = unsafe { init_fixed(buffer) };
        Self {
            raw,
            storage: buffer,
            poison: CbbPoison::default(),
        }
    }
}

impl Cbb<CryptoBufferMut> {
    pub(crate) fn with_capacity(capacity: usize) -> Result<Self, ErrorStack> {
        let mut storage = CryptoBufferMut::try_new_uninit(capacity)?;
        // SAFETY: `storage` owns the stable allocation borrowed by the CBB.
        let raw = unsafe { init_fixed(storage.as_mut()) };
        Ok(Self {
            raw,
            storage,
            poison: CbbPoison::default(),
        })
    }
}

impl<T> Cbb<T> {
    pub(crate) fn handle(&mut self) -> CbbHandle<'_> {
        CbbHandle {
            raw: &mut self.raw,
            poison: &mut self.poison,
        }
    }

    pub(crate) fn is_poisoned(&self) -> bool {
        self.poison.poisoned
    }
}

impl<T: AsMut<[MaybeUninit<u8>]>> Cbb<T> {
    pub(crate) fn finish(mut self) -> Result<T, ()> {
        let len = unsafe { ffi::CBB_len(&self.raw) };
        unsafe { ffi::CBB_cleanup(&mut self.raw) };
        if self.poison.poisoned || len != self.storage.as_mut().len() {
            return Err(());
        }

        Ok(self.storage)
    }
}

impl Cbb<CryptoBufferMut> {
    pub(crate) fn finish_crypto_buffer(self) -> Result<CryptoBuffer, ()> {
        let buf = self.finish()?;
        // SAFETY: finish ensured it's initialized
        Ok(unsafe { buf.assume_init() })
    }
}

/// Formats a DER relative OID into caller-provided storage.
pub(crate) fn relative_oid_to_text<'a>(
    output: &'a mut [MaybeUninit<u8>],
    der: &[u8],
) -> Result<&'a [u8], ()> {
    let mut cbb = Cbb::new_fixed(output);
    if unsafe {
        ffi::CBB_add_asn1_relative_oid_from_der_to_text(&mut cbb.raw, der.as_ptr(), der.len())
    } != 1
    {
        unsafe { ffi::CBB_cleanup(&mut cbb.raw) };
        return Err(());
    }

    let written = unsafe { ffi::CBB_len(&cbb.raw) };
    unsafe { ffi::CBB_cleanup(&mut cbb.raw) };
    let output = cbb.storage;
    if written > output.len() {
        return Err(());
    }

    // SAFETY: BoringSSL initialized the `written` bytes added to the CBB, and
    // the bounds check above proves that they fit in `output`.
    Ok(unsafe { slice::from_raw_parts(output.as_ptr().cast(), written) })
}

/// Marshals a fixed-size value into `output`.
///
/// # Safety
///
/// `key` must be valid for `marshal`. The marshalling function must return zero
/// if any operation on the CBB fails, must not leave an active child CBB, and
/// must initialize every byte added or reserved by a successful call.
#[cfg(any(feature = "mldsa", all(test, feature = "mlkem")))]
pub(crate) unsafe fn marshal_into<K>(
    output: &mut [MaybeUninit<u8>],
    marshal: unsafe extern "C" fn(*mut ffi::CBB, *const K) -> c_int,
    key: &K,
) -> Result<(), ErrorStack> {
    let mut cbb = Cbb::new_fixed(output);
    if let Err(error) = cvt(unsafe { marshal(&mut cbb.raw, key) }) {
        unsafe { ffi::CBB_cleanup(&mut cbb.raw) };
        return Err(error);
    }

    cbb.finish().map(|_| ()).map_err(|()| {
        ErrorStack::internal_error_str("CBB marshalling did not fill its output buffer")
    })
}

impl CbbPoison {
    pub(crate) fn is_poisoned(&self) -> bool {
        self.poisoned
    }
}

impl CbbError {
    fn last_from_queue() -> Self {
        Self::BoringSsl(unsafe { ffi::ERR_peek_last_error() })
    }

    fn reason(&self) -> Option<i32> {
        let Self::BoringSsl(code) = self else {
            return None;
        };
        (ffi::ERR_GET_LIB(*code) == ffi::ERR_LIB_CRYPTO.0 as _).then(|| ffi::ERR_GET_REASON(*code))
    }

    fn kind(&self) -> io::ErrorKind {
        if matches!(self, Self::Poisoned) {
            return io::ErrorKind::BrokenPipe;
        }

        match self.reason() {
            Some(ffi::ERR_R_OVERFLOW) => io::ErrorKind::WriteZero,
            Some(ffi::ERR_R_MALLOC_FAILURE) => io::ErrorKind::OutOfMemory,
            _ => io::ErrorKind::Other,
        }
    }
}

impl From<CbbError> for io::Error {
    fn from(error: CbbError) -> Self {
        io::Error::from(error.kind())
    }
}

/// Initializes a fixed CBB over stable storage.
///
/// # Safety
///
/// `storage` must remain exclusively borrowed at the same address and length
/// until the returned CBB is cleaned up.
unsafe fn init_fixed(storage: &mut [MaybeUninit<u8>]) -> ffi::CBB {
    let mut raw = MaybeUninit::uninit();
    let initialized = unsafe {
        ffi::CBB_init_fixed(raw.as_mut_ptr(), storage.as_mut_ptr().cast(), storage.len())
    };
    debug_assert_eq!(initialized, 1);
    unsafe { raw.assume_init() }
}

impl<'a> CbbHandle<'a> {
    /// # Safety
    ///
    /// `raw` must be a valid CBB which can be mutated for `'a`. If the handle
    /// becomes poisoned, the failure must be propagated to the owner of `raw`,
    /// since an errored CBB must not be used again except for cleanup.
    pub(crate) unsafe fn from_raw_parts(raw: &'a mut ffi::CBB, poison: &'a mut CbbPoison) -> Self {
        CbbHandle { raw, poison }
    }

    pub(crate) fn is_poisoned(&self) -> bool {
        self.poison.is_poisoned()
    }

    pub(crate) fn add_bytes(&mut self, bytes: &[u8]) -> Result<(), CbbError> {
        if self.poison.poisoned {
            return Err(CbbError::Poisoned);
        }
        if bytes.is_empty() {
            return Ok(());
        }

        if unsafe { ffi::CBB_add_bytes(self.raw, bytes.as_ptr(), bytes.len()) } != 1 {
            self.poison.poisoned = true;
            return Err(CbbError::last_from_queue());
        }

        Ok(())
    }
}

impl io::Write for CbbHandle<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.add_bytes(bytes)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.poison.poisoned {
            return Err(CbbError::Poisoned.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Cbb;
    use crate::error::ErrorStack;
    use crate::ffi;
    use std::io::Write;
    use std::mem::MaybeUninit;
    use std::slice;

    fn finished_bytes(cbb: Cbb<&mut [MaybeUninit<u8>]>) -> &[u8] {
        let buffer = cbb.finish().unwrap();
        // SAFETY: successful `finish` proves the fixed CBB initialized the
        // entire buffer.
        unsafe { slice::from_raw_parts(buffer.as_ptr().cast(), buffer.len()) }
    }

    #[test]
    fn fixed_cbb_writes_to_buffer() {
        let mut buffer = [MaybeUninit::uninit(); 4];
        let mut cbb = Cbb::new_fixed(&mut buffer);

        cbb.handle().write_all(b"test").unwrap();
        assert_eq!(finished_bytes(cbb), b"test");
    }

    #[test]
    fn fixed_cbb_rejects_incomplete_buffer() {
        let mut buffer = [MaybeUninit::uninit(); 4];
        let mut cbb = Cbb::new_fixed(&mut buffer);

        cbb.handle().write_all(b"tes").unwrap();
        assert!(cbb.finish().is_err());
    }

    #[test]
    fn cbb_writer_latches_errors() {
        let _ = ErrorStack::get();
        let mut buffer = [MaybeUninit::uninit(); 1];
        let mut cbb = Cbb::new_fixed(&mut buffer);

        let mut handle = cbb.handle();
        assert_eq!(
            handle.write_all(b"too long").unwrap_err().kind(),
            std::io::ErrorKind::WriteZero
        );
        assert_eq!(
            handle.write_all(b"x").unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            handle.flush().unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
        let errors = ErrorStack::get();
        assert!(errors
            .errors()
            .iter()
            .any(|error| error.library_reason(ffi::ERR_LIB_CRYPTO) == Some(ffi::ERR_R_OVERFLOW)));
        assert!(cbb.finish().is_err());
    }
}
