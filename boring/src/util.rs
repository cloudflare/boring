use crate::error::ErrorStack;
use foreign_types::{ForeignType, ForeignTypeRef};
use std::any::Any;
use std::fmt;
use std::os::raw::{c_char, c_int, c_void};
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::slice;
use std::sync::{Mutex, OnceLock};

pub(crate) struct FallibleOnceLock<T> {
    cell: OnceLock<T>,
    init_lock: Mutex<()>,
}

impl<T> FallibleOnceLock<T> {
    pub(crate) const fn new() -> Self {
        Self {
            cell: OnceLock::new(),
            init_lock: Mutex::new(()),
        }
    }

    // TODO: Use `OnceLock::get_or_try_init` once it is stable at the MSRV.
    // https://github.com/rust-lang/rust/issues/109737
    pub(crate) fn get_or_try_init<E>(&self, init: impl FnOnce() -> Result<T, E>) -> Result<&T, E> {
        if let Some(value) = self.cell.get() {
            return Ok(value);
        }

        let _guard = self
            .init_lock
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(value) = self.cell.get() {
            return Ok(value);
        }

        let value = init()?;
        assert!(self.cell.set(value).is_ok());
        Ok(self.cell.get().unwrap())
    }
}

/// Formats bytes as an escaped byte string.
pub(crate) struct DebugBytes<'a>(&'a [u8]);

impl<'a> DebugBytes<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for DebugBytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "b\"{}\"", self.0.escape_ascii())
    }
}

/// Wraps a user-supplied callback and a slot for panics thrown inside the callback (while FFI
/// frames are on the stack).
///
/// When dropped, checks if the callback has panicked, and resumes unwinding if so.
pub struct CallbackState<F> {
    /// The user callback. Taken out of the `Option` when called.
    cb: Option<F>,
    /// If the callback panics, we place the panic object here, to be re-thrown once OpenSSL
    /// returns.
    panic: Option<Box<dyn Any + Send + 'static>>,
}

impl<F> CallbackState<F> {
    pub fn new(callback: F) -> Self {
        CallbackState {
            cb: Some(callback),
            panic: None,
        }
    }
}

impl<F> Drop for CallbackState<F> {
    fn drop(&mut self) {
        if let Some(panic) = self.panic.take() {
            panic::resume_unwind(panic);
        }
    }
}

/// Password callback function, passed to private key loading functions.
///
/// `cb_state` is expected to be a pointer to a `CallbackState`.
pub unsafe extern "C" fn invoke_passwd_cb<F>(
    buf: *mut c_char,
    size: c_int,
    _rwflag: c_int,
    cb_state: *mut c_void,
) -> c_int
where
    F: FnOnce(&mut [u8]) -> Result<usize, ErrorStack>,
{
    unsafe {
        let callback = &mut *cb_state.cast::<CallbackState<F>>();

        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: BoringSSL passes its non-null `PEM_BUFSIZE` stack buffer.
            let pass_slice = zeroed_slice_from_raw_parts_mut(buf.cast::<u8>(), size as usize);
            callback.cb.take().unwrap()(pass_slice)
        }));

        match result {
            Ok(Ok(len)) if len > size as usize => 0,
            Ok(Ok(len)) => len as c_int,
            Ok(Err(err)) => {
                err.put();
                0
            }
            Err(err) => {
                callback.panic = Some(err);
                0
            }
        }
    }
}

/// Zeroes an initialized-by-the-callback output buffer before exposing it to safe Rust.
///
/// # Safety
///
/// `data` must be non-null and valid for writes of `len` bytes.
pub(crate) unsafe fn zeroed_slice_from_raw_parts_mut<'a>(
    data: *mut u8,
    len: usize,
) -> &'a mut [u8] {
    unsafe {
        ptr::write_bytes(data, 0, len);
        slice::from_raw_parts_mut(data, len)
    }
}

#[allow(dead_code)]
pub trait ForeignTypeExt: ForeignType {
    unsafe fn from_ptr_opt(ptr: *mut Self::CType) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(unsafe { Self::from_ptr(ptr) })
        }
    }
}
impl<FT: ForeignType> ForeignTypeExt for FT {}

pub trait ForeignTypeRefExt: ForeignTypeRef {
    unsafe fn from_const_ptr<'a>(ptr: *const Self::CType) -> &'a Self {
        unsafe { Self::from_ptr(ptr.cast_mut()) }
    }

    unsafe fn from_const_ptr_opt<'a>(ptr: *const Self::CType) -> Option<&'a Self> {
        if ptr.is_null() {
            None
        } else {
            Some(unsafe { Self::from_const_ptr(ptr.cast_mut()) })
        }
    }
}
impl<FT: ForeignTypeRef> ForeignTypeRefExt for FT {}

#[cfg(test)]
mod tests {
    use super::FallibleOnceLock;

    #[test]
    fn fallible_once_lock_retries_failed_initialization() {
        let lock = FallibleOnceLock::new();
        assert_eq!(
            lock.get_or_try_init(|| Err::<u32, _>("initialization failed")),
            Err("initialization failed")
        );
        assert_eq!(*lock.get_or_try_init(|| Ok::<_, ()>(42)).unwrap(), 42);
        assert_eq!(
            *lock
                .get_or_try_init(|| -> Result<u32, ()> { panic!("already initialized") })
                .unwrap(),
            42
        );
    }
}
