use libc::{c_char, c_int, c_long, c_void};
use std::any::Any;
use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::{LazyLock, Mutex};

use super::{Bio, BioRef};
use crate::error::ErrorStack;
use crate::ffi;
use crate::{cvt, cvt_p};

pub(crate) struct BioMethodError;

pub(crate) trait BioMethod: Sized {
    fn read(&mut self, _bio: &mut BioRef<Self>, _buf: &mut [u8]) -> Result<usize, BioMethodError> {
        Err(BioMethodError)
    }

    fn write(&mut self, _bio: &mut BioRef<Self>, _buf: &[u8]) -> Result<usize, BioMethodError> {
        Err(BioMethodError)
    }

    fn gets(&mut self, _bio: &mut BioRef<Self>, _buf: &mut [u8]) -> Result<usize, BioMethodError> {
        Err(BioMethodError)
    }

    fn flush(&mut self, _bio: &mut BioRef<Self>) -> Result<(), BioMethodError> {
        Err(BioMethodError)
    }

    fn control(&mut self, _cmd: c_int) -> c_long {
        0
    }
}

struct BioMethodState<T> {
    data: T,
    panic: Option<Box<dyn Any + Send>>,
}

impl<T> BioRef<T> {
    pub(crate) fn method_data(&self) -> &T {
        unsafe {
            &ffi::BIO_get_data(self.as_ptr())
                .cast::<BioMethodState<T>>()
                .as_ref()
                .expect("BIO method state is missing")
                .data
        }
    }

    pub(crate) fn method_data_mut(&mut self) -> &mut T {
        unsafe {
            &mut ffi::BIO_get_data(self.as_ptr())
                .cast::<BioMethodState<T>>()
                .as_mut()
                .expect("BIO method state is missing")
                .data
        }
    }

    pub(crate) fn take_panic(&mut self) -> Option<Box<dyn Any + Send>> {
        unsafe {
            ffi::BIO_get_data(self.as_ptr())
                .cast::<BioMethodState<T>>()
                .as_mut()
                .expect("BIO method state is missing")
                .panic
                .take()
        }
    }
}

impl<T: BioMethod> Bio<T> {
    pub(crate) fn from_method(data: T) -> Result<Self, ErrorStack> {
        ffi::init();

        unsafe {
            let bio = cvt_p(ffi::BIO_new(method::<T>()?.as_ptr()))?;
            let state = Box::new(BioMethodState { data, panic: None });
            ffi::BIO_set_data(bio, Box::into_raw(state).cast());
            ffi::BIO_set_init(bio, 1);
            Ok(Bio::from_ptr(bio))
        }
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct CallbackSet {
    write: usize,
    read: usize,
    gets: usize,
    control: usize,
    destroy: usize,
}

impl CallbackSet {
    fn new<T: BioMethod>() -> Self {
        Self {
            write: raw_write::<T> as *const () as usize,
            read: raw_read::<T> as *const () as usize,
            gets: raw_gets::<T> as *const () as usize,
            control: raw_control::<T> as *const () as usize,
            destroy: raw_destroy::<T> as *const () as usize,
        }
    }
}

struct BioMethodTable(NonNull<ffi::BIO_METHOD>);

unsafe impl Send for BioMethodTable {}
unsafe impl Sync for BioMethodTable {}

impl BioMethodTable {
    fn as_ptr(&self) -> *mut ffi::BIO_METHOD {
        self.0.as_ptr()
    }
}

static BIO_METHODS: LazyLock<Mutex<HashMap<CallbackSet, &'static BioMethodTable>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn method<T: BioMethod>() -> Result<&'static BioMethodTable, ErrorStack> {
    let callbacks = CallbackSet::new::<T>();
    let mut methods = BIO_METHODS
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if let Some(method) = methods.get(&callbacks) {
        return Ok(method);
    }

    unsafe {
        let raw = NonNull::new(cvt_p(ffi::BIO_meth_new(
            ffi::BIO_TYPE_NONE,
            c"rust".as_ptr().cast(),
        ))?)
        .unwrap();
        let result = (|| {
            cvt(ffi::BIO_meth_set_write(raw.as_ptr(), Some(raw_write::<T>)))?;
            cvt(ffi::BIO_meth_set_read(raw.as_ptr(), Some(raw_read::<T>)))?;
            cvt(ffi::BIO_meth_set_gets(raw.as_ptr(), Some(raw_gets::<T>)))?;
            cvt(ffi::BIO_meth_set_ctrl(raw.as_ptr(), Some(raw_control::<T>)))?;
            cvt(ffi::BIO_meth_set_create(raw.as_ptr(), Some(raw_create)))?;
            cvt(ffi::BIO_meth_set_destroy(
                raw.as_ptr(),
                Some(raw_destroy::<T>),
            ))?;
            Ok(())
        })();
        if let Err(error) = result {
            ffi::BIO_meth_free(raw.as_ptr());
            return Err(error);
        }

        let method: &'static BioMethodTable = Box::leak(Box::new(BioMethodTable(raw)));
        methods.insert(callbacks, method);
        Ok(method)
    }
}

unsafe extern "C" fn raw_write<T: BioMethod>(
    bio: *mut ffi::BIO,
    buf: *const c_char,
    len: c_int,
) -> c_int {
    unsafe {
        // SAFETY: BoringSSL only invokes this callback with a valid BIO, a
        // positive length, and a buffer valid for that length.
        ffi::BIO_clear_retry_flags(bio);

        let state = ffi::BIO_get_data(bio).cast::<BioMethodState<T>>();
        if state.is_null() {
            put_missing_state_error();
            return -1;
        }
        let bio = BioRef::<T>::from_ptr_mut(bio);
        let buf = slice::from_raw_parts(buf.cast(), len as usize);
        match catch_unwind(AssertUnwindSafe(|| (*state).data.write(bio, buf))) {
            Ok(Ok(written)) => c_int::try_from(written).unwrap_or(-1),
            Ok(Err(_)) => -1,
            Err(error) => {
                (*state).panic = Some(error);
                -1
            }
        }
    }
}

unsafe extern "C" fn raw_gets<T: BioMethod>(
    bio: *mut ffi::BIO,
    buf: *mut c_char,
    len: c_int,
) -> c_int {
    unsafe {
        if len <= 0 {
            return 0;
        }

        // SAFETY: BoringSSL only invokes this callback with a valid BIO and a
        // non-null buffer valid for the positive length.
        ffi::BIO_clear_retry_flags(bio);

        let state = ffi::BIO_get_data(bio).cast::<BioMethodState<T>>();
        if state.is_null() {
            put_missing_state_error();
            return -1;
        }
        let bio = BioRef::<T>::from_ptr_mut(bio);
        let buf = slice::from_raw_parts_mut(buf.cast(), len as usize);
        let payload_len = buf.len() - 1;
        let result = catch_unwind(AssertUnwindSafe(|| {
            (*state).data.gets(bio, &mut buf[..payload_len])
        }));
        match result {
            Ok(Ok(read)) if read <= payload_len => {
                buf[read] = 0;
                c_int::try_from(read).unwrap_or(-1)
            }
            Ok(Ok(_)) | Ok(Err(_)) => -1,
            Err(error) => {
                (*state).panic = Some(error);
                -1
            }
        }
    }
}

unsafe extern "C" fn raw_read<T: BioMethod>(
    bio: *mut ffi::BIO,
    buf: *mut c_char,
    len: c_int,
) -> c_int {
    unsafe {
        // SAFETY: BoringSSL only invokes this callback with a valid BIO, a
        // positive length, and a buffer valid for that length.
        ffi::BIO_clear_retry_flags(bio);

        let state = ffi::BIO_get_data(bio).cast::<BioMethodState<T>>();
        if state.is_null() {
            put_missing_state_error();
            return -1;
        }
        let bio = BioRef::<T>::from_ptr_mut(bio);
        let buf = slice::from_raw_parts_mut(buf.cast(), len as usize);
        match catch_unwind(AssertUnwindSafe(|| (*state).data.read(bio, buf))) {
            Ok(Ok(read)) => c_int::try_from(read).unwrap_or(-1),
            Ok(Err(_)) => -1,
            Err(error) => {
                (*state).panic = Some(error);
                -1
            }
        }
    }
}

unsafe extern "C" fn raw_control<T: BioMethod>(
    bio: *mut ffi::BIO,
    cmd: c_int,
    _num: c_long,
    _ptr: *mut c_void,
) -> c_long {
    unsafe {
        if bio.is_null() {
            return 0;
        }
        let state = ffi::BIO_get_data(bio).cast::<BioMethodState<T>>();
        if state.is_null() {
            put_missing_state_error();
            return 0;
        }

        if cmd == ffi::BIO_CTRL_FLUSH {
            ffi::BIO_clear_retry_flags(bio);
            let bio = BioRef::<T>::from_ptr_mut(bio);
            match catch_unwind(AssertUnwindSafe(|| (*state).data.flush(bio))) {
                Ok(Ok(())) => 1,
                Ok(Err(_)) => 0,
                Err(error) => {
                    (*state).panic = Some(error);
                    0
                }
            }
        } else {
            match catch_unwind(AssertUnwindSafe(|| (*state).data.control(cmd))) {
                Ok(result) => result,
                Err(error) => {
                    (*state).panic = Some(error);
                    0
                }
            }
        }
    }
}

fn put_missing_state_error() {
    ErrorStack::internal_error_str("BIO method state is missing").put();
}

unsafe extern "C" fn raw_create(bio: *mut ffi::BIO) -> c_int {
    if bio.is_null() {
        return 0;
    }
    unsafe {
        ffi::BIO_set_init(bio, 0);
        ffi::BIO_set_data(bio, ptr::null_mut());
        ffi::BIO_set_flags(bio, 0);
    }
    1
}

unsafe extern "C" fn raw_destroy<T>(bio: *mut ffi::BIO) -> c_int {
    if bio.is_null() {
        return 0;
    }
    unsafe {
        let state = ffi::BIO_get_data(bio).cast::<BioMethodState<T>>();
        ffi::BIO_set_data(bio, ptr::null_mut());
        ffi::BIO_set_init(bio, 0);
        if !state.is_null() {
            drop(Box::from_raw(state));
        }
    }
    1
}
