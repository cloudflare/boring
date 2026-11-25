//! BoringSSL BIO abstractions.

use foreign_types::{ForeignType, ForeignTypeRef, Opaque};
use libc::{c_char, c_int, c_long, c_void};
use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::marker::PhantomData;
use std::mem::{self, MaybeUninit};
use std::ops::{Deref, DerefMut};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::{LazyLock, Mutex};

use crate::error::ErrorStack;
use crate::ex_data::{
    api, finish_free, mutable_api, try_ensure_ownership_ex_data, ExData, ExDataMut,
    ExDataOwnership, GetExData, LazyIndex, SetExData,
};
use crate::ffi;
use crate::{cvt, cvt_p, try_int};

pub(crate) struct MemBioSlice<'a>(*mut ffi::BIO, PhantomData<&'a [u8]>);

impl Drop for MemBioSlice<'_> {
    fn drop(&mut self) {
        unsafe {
            ffi::BIO_free_all(self.0);
        }
    }
}

impl<'a> MemBioSlice<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Result<MemBioSlice<'a>, ErrorStack> {
        ffi::init();

        let bio = unsafe {
            cvt_p(ffi::BIO_new_mem_buf(
                buf.as_ptr().cast(),
                try_int(buf.len())?,
            ))?
        };

        Ok(MemBioSlice(bio, PhantomData))
    }

    pub(crate) fn as_ptr(&self) -> *mut ffi::BIO {
        self.0
    }
}

pub(crate) struct MemBio(*mut ffi::BIO);

impl Drop for MemBio {
    fn drop(&mut self) {
        unsafe {
            ffi::BIO_free_all(self.0);
        }
    }
}

impl MemBio {
    pub(crate) fn new() -> Result<MemBio, ErrorStack> {
        ffi::init();

        let bio = unsafe { cvt_p(ffi::BIO_new(ffi::BIO_s_mem()))? };
        Ok(MemBio(bio))
    }

    pub(crate) fn as_ptr(&self) -> *mut ffi::BIO {
        self.0
    }

    pub(crate) fn get_buf(&self) -> &[u8] {
        unsafe {
            let mut ptr = ptr::null_mut();
            let len = ffi::BIO_get_mem_data(self.0, &mut ptr);
            if ptr.is_null() || len < 0 {
                return &[];
            }
            // SAFETY: the null case is handled above and the memory BIO owns `len` bytes.
            slice::from_raw_parts(ptr.cast_const().cast(), len as usize)
        }
    }
}

/// An error returned by a [`BioMethod`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BioMethodError;

/// A buffer provided to a [`BioMethod`] for reading data.
pub struct BioReadBuf<'a> {
    buf: &'a mut [MaybeUninit<u8>],
    filled: usize,
    initialized: usize,
}

impl<'a> BioReadBuf<'a> {
    /// Creates a buffer backed by initialized memory.
    pub fn new(buf: &'a mut [u8]) -> Self {
        let len = buf.len();
        let buf = unsafe { slice::from_raw_parts_mut(buf.as_mut_ptr().cast(), len) };
        Self {
            buf,
            filled: 0,
            initialized: len,
        }
    }

    /// Creates a buffer backed by possibly-uninitialized memory.
    pub fn uninit(buf: &'a mut [MaybeUninit<u8>]) -> Self {
        Self {
            buf,
            filled: 0,
            initialized: 0,
        }
    }

    /// Returns the initialized bytes which have been filled.
    #[must_use]
    pub fn filled(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self.buf.as_ptr().cast(), self.filled) }
    }

    /// Returns the remaining capacity of the buffer.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.filled
    }

    /// Returns the unfilled portion of the buffer.
    pub fn unfilled_mut(&mut self) -> &mut [MaybeUninit<u8>] {
        &mut self.buf[self.filled..]
    }

    /// Initializes and returns the unfilled portion of the buffer.
    pub fn initialize_unfilled(&mut self) -> &mut [u8] {
        for byte in &mut self.buf[self.initialized..] {
            byte.write(0);
        }
        self.initialized = self.buf.len();
        unsafe {
            slice::from_raw_parts_mut(
                self.buf.as_mut_ptr().add(self.filled).cast(),
                self.buf.len() - self.filled,
            )
        }
    }

    /// Marks the first `len` unfilled bytes as initialized.
    ///
    /// # Safety
    ///
    /// The first `len` bytes of [`Self::unfilled_mut`] must be initialized.
    pub unsafe fn assume_init(&mut self, len: usize) {
        assert!(len <= self.remaining());
        self.initialized = usize::max(self.initialized, self.filled + len);
    }

    /// Advances the filled portion of the buffer by `len` bytes.
    pub fn advance(&mut self, len: usize) {
        assert!(len <= self.initialized - self.filled);
        self.filled += len;
    }

    /// Appends `data` to the filled portion of the buffer.
    pub fn put_slice(&mut self, data: &[u8]) {
        assert!(data.len() <= self.remaining());
        for (slot, byte) in self.unfilled_mut().iter_mut().zip(data) {
            slot.write(*byte);
        }
        unsafe { self.assume_init(data.len()) };
        self.advance(data.len());
    }
}

/// A reason for retrying a special BIO operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BioRetryReason(c_int);

impl BioRetryReason {
    /// The BIO is waiting for a connection to complete.
    pub const CONNECT: Self = Self(ffi::BIO_RR_CONNECT);

    /// The BIO is waiting to accept a connection.
    pub const ACCEPT: Self = Self(ffi::BIO_RR_ACCEPT);

    /// Creates a retry reason from its raw BoringSSL value.
    #[must_use]
    pub const fn from_raw(raw: c_int) -> Self {
        Self(raw)
    }

    /// Returns the raw BoringSSL value.
    #[must_use]
    pub const fn as_raw(self) -> c_int {
        self.0
    }
}

/// Operations implemented by a custom [`Bio`].
pub trait BioMethod: Sized {
    /// Reads bytes into `buf`.
    fn read(
        &mut self,
        _bio: &mut BioRef<Self>,
        _buf: &mut BioReadBuf<'_>,
    ) -> Result<(), BioMethodError> {
        Err(BioMethodError)
    }

    /// Writes bytes from `buf`.
    fn write(&mut self, _bio: &mut BioRef<Self>, _buf: &[u8]) -> Result<usize, BioMethodError> {
        Err(BioMethodError)
    }

    /// Flushes pending output.
    fn flush(&mut self, _bio: &mut BioRef<Self>) -> Result<(), BioMethodError> {
        Err(BioMethodError)
    }
}

impl BioMethod for () {}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct CallbackSet {
    write: usize,
    read: usize,
    ctrl: usize,
    destroy: usize,
}

impl CallbackSet {
    fn new<T: BioMethod>() -> Self {
        Self {
            write: raw_write::<T> as *const () as usize,
            read: raw_read::<T> as *const () as usize,
            ctrl: raw_ctrl::<T> as *const () as usize,
            destroy: raw_destroy as *const () as usize,
        }
    }
}

#[derive(Clone, Copy)]
struct SendBioMethod(NonNull<ffi::BIO_METHOD>);

// SAFETY: Method tables are immutable after initialization and remain
// allocated for the duration of the process.
unsafe impl Send for SendBioMethod {}

static BIO_METHODS: LazyLock<Mutex<HashMap<CallbackSet, SendBioMethod>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// A BoringSSL method table specialized for `T`.
pub struct BioMethodTable<T> {
    method: NonNull<ffi::BIO_METHOD>,
    _marker: PhantomData<fn(T) -> T>,
}

impl<T: BioMethod> BioMethodTable<T> {
    /// Creates a method table whose callbacks dispatch to `T`.
    pub fn new() -> Result<Self, ErrorStack> {
        ffi::init();

        let callbacks = CallbackSet::new::<T>();
        let mut methods = BIO_METHODS
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let method = match methods.get(&callbacks).copied() {
            Some(method) => method.0,
            None => unsafe {
                let method = NonNull::new_unchecked(cvt_p(ffi::BIO_meth_new(
                    ffi::BIO_TYPE_NONE,
                    c"rust".as_ptr().cast(),
                ))?);
                let result = (|| {
                    cvt(ffi::BIO_meth_set_write_ex(
                        method.as_ptr(),
                        Some(raw_write::<T>),
                    ))?;
                    cvt(ffi::BIO_meth_set_read(method.as_ptr(), Some(raw_read::<T>)))?;
                    cvt(ffi::BIO_meth_set_ctrl(method.as_ptr(), Some(raw_ctrl::<T>)))?;
                    cvt(ffi::BIO_meth_set_create(method.as_ptr(), Some(raw_create)))?;
                    cvt(ffi::BIO_meth_set_destroy(
                        method.as_ptr(),
                        Some(raw_destroy),
                    ))?;
                    Ok(())
                })();

                if let Err(error) = result {
                    ffi::BIO_meth_free(method.as_ptr());
                    return Err(error);
                }
                methods.insert(callbacks, SendBioMethod(method));
                method
            },
        };

        Ok(BioMethodTable {
            method,
            _marker: PhantomData,
        })
    }

    fn as_ptr(&self) -> *mut ffi::BIO_METHOD {
        self.method.as_ptr()
    }
}

unsafe impl<T> Send for BioMethodTable<T> {}
unsafe impl<T> Sync for BioMethodTable<T> {}

struct BioState<T> {
    data: T,
    panic: Option<Box<dyn Any + Send>>,
}

/// An owned BoringSSL BIO containing state of type `T`.
pub struct Bio<T> {
    bio: NonNull<ffi::BIO>,
    _marker: PhantomData<T>,
}

/// A borrowed BoringSSL BIO containing state of type `T`.
pub struct BioRef<T>(Opaque, PhantomData<T>);

pub(crate) struct BioOwnership {
    drop_state: unsafe fn(*mut c_void),
}

impl Default for BioOwnership {
    fn default() -> Self {
        Self {
            drop_state: ignore_bio_state,
        }
    }
}

static BIO_OWNERSHIP_INDEX: LazyIndex<Bio<()>, ExDataOwnership<BioOwnership>> = LazyIndex::new();

unsafe impl ExData for Bio<()> {
    type Owner = Bio<()>;
    type Ref = BioRef<()>;
    type Ownership = BioOwnership;

    const NEW_INDEX: crate::ex_data::NewExDataIndex = ffi::BIO_get_ex_new_index;
    const GET: GetExData<Self::Ref> = unsafe {
        mem::transmute::<
            unsafe extern "C" fn(*const ffi::BIO, c_int) -> *mut c_void,
            GetExData<Self::Ref>,
        >(ffi::BIO_get_ex_data)
    };
    const OWNERSHIP_INDEX: &'static LazyIndex<Self::Owner, ExDataOwnership<Self::Ownership>> =
        &BIO_OWNERSHIP_INDEX;
}

unsafe impl<T> ExData for BioRef<T> {
    type Owner = Bio<()>;
    type Ref = BioRef<T>;
    type Ownership = BioOwnership;

    const NEW_INDEX: crate::ex_data::NewExDataIndex = <Bio<()> as ExData>::NEW_INDEX;
    const GET: GetExData<Self::Ref> = unsafe {
        mem::transmute::<
            unsafe extern "C" fn(*const ffi::BIO, c_int) -> *mut c_void,
            GetExData<Self::Ref>,
        >(ffi::BIO_get_ex_data)
    };
    const OWNERSHIP_INDEX: &'static LazyIndex<Self::Owner, ExDataOwnership<Self::Ownership>> =
        <Bio<()> as ExData>::OWNERSHIP_INDEX;
}

unsafe impl<T> ExDataMut for BioRef<T> {
    const SET: SetExData<Self::Ref> = ffi::BIO_set_ex_data;
}

api!(receiver = BioRef<T>, owner = Bio<()>, data = U,);
mutable_api!(mut_receiver = BioRef<T>, owner = Bio<()>,);

unsafe impl<T> ForeignType for Bio<T> {
    type CType = ffi::BIO;
    type Ref = BioRef<T>;

    unsafe fn from_ptr(ptr: *mut ffi::BIO) -> Self {
        Bio {
            bio: unsafe { NonNull::new_unchecked(ptr) },
            _marker: PhantomData,
        }
    }

    fn as_ptr(&self) -> *mut ffi::BIO {
        self.bio.as_ptr()
    }
}

unsafe impl<T> ForeignTypeRef for BioRef<T> {
    type CType = ffi::BIO;
}

unsafe impl<T: Send> Send for Bio<T> {}
unsafe impl<T: Sync> Sync for Bio<T> {}
unsafe impl<T: Send> Send for BioRef<T> {}
unsafe impl<T: Sync> Sync for BioRef<T> {}

unsafe fn bio_free(bio: *mut ffi::BIO) {
    let ownership: *mut ExDataOwnership<BioOwnership> = BIO_OWNERSHIP_INDEX
        .get()
        .map(|index| unsafe { ffi::BIO_get_ex_data(bio, index.as_raw()).cast() })
        .unwrap_or(ptr::null_mut());
    let state = unsafe { ffi::BIO_get_data(bio) };

    unsafe { ffi::BIO_free(bio) };
    if !ownership.is_null() && unsafe { (*ownership).should_drop } {
        let drop_state = unsafe { (*ownership).state.drop_state };
        unsafe { finish_free(ownership) };
        if !state.is_null() {
            unsafe { drop_state(state) };
        }
    }
}

impl<T> Drop for Bio<T> {
    fn drop(&mut self) {
        unsafe { bio_free(self.as_ptr()) }
    }
}

impl<T> Deref for Bio<T> {
    type Target = BioRef<T>;

    fn deref(&self) -> &Self::Target {
        unsafe { BioRef::from_ptr(self.as_ptr()) }
    }
}

impl<T> DerefMut for Bio<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { BioRef::from_ptr_mut(self.as_ptr()) }
    }
}

impl<T> fmt::Debug for Bio<T> {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.debug_struct("Bio").finish_non_exhaustive()
    }
}

impl<T> Bio<T> {
    pub(crate) fn to_owned_erased(&self) -> Bio<()> {
        unsafe {
            let result = ffi::BIO_up_ref(self.as_ptr());
            debug_assert_eq!(result, 1);
            Bio::from_ptr(self.as_ptr())
        }
    }
}

impl<T: BioMethod> Bio<T> {
    /// Creates a BIO containing `data` and dispatching through `table`.
    pub fn new(data: T, table: BioMethodTable<T>) -> Result<Self, ErrorStack> {
        ffi::init();

        unsafe {
            let bio = cvt_p(ffi::BIO_new(table.as_ptr()))?;
            let mut bio = Bio::from_ptr(bio);
            initialize_bio_ownership(&mut bio, drop_bio_state::<T>)?;
            let state = Box::new(BioState { data, panic: None });
            ffi::BIO_set_data(bio.as_ptr(), Box::into_raw(state).cast());
            ffi::BIO_set_init(bio.as_ptr(), 1);
            Ok(bio)
        }
    }

    /// Returns a shared reference to the method implementation.
    #[must_use]
    pub fn get_ref(&self) -> &T {
        &state(self).data
    }

    /// Returns a mutable reference to the method implementation.
    pub fn get_mut(&mut self) -> &mut T {
        &mut state_mut(self).data
    }
}

impl<T> BioRef<T> {
    /// Marks the current operation as retryable once the BIO is readable.
    pub fn set_retry_read(&mut self) {
        unsafe { ffi::BIO_set_retry_read(self.as_ptr()) }
    }

    /// Marks the current operation as retryable once the BIO is writable.
    pub fn set_retry_write(&mut self) {
        unsafe { ffi::BIO_set_retry_write(self.as_ptr()) }
    }

    /// Marks the current operation as retryable for a special reason.
    pub fn set_retry_special(&mut self, reason: BioRetryReason) {
        unsafe {
            ffi::BIO_set_retry_special(self.as_ptr());
            ffi::BIO_set_retry_reason(self.as_ptr(), reason.as_raw());
        }
    }
}

fn state<T>(bio: &BioRef<T>) -> &BioState<T> {
    unsafe {
        let data = ffi::BIO_get_data(bio.as_ptr()).cast::<BioState<T>>();
        assert!(!data.is_null());
        &*data
    }
}

fn state_mut<T>(bio: &mut BioRef<T>) -> &mut BioState<T> {
    unsafe {
        let data = ffi::BIO_get_data(bio.as_ptr()).cast::<BioState<T>>();
        assert!(!data.is_null());
        &mut *data
    }
}

unsafe fn drop_bio_state<T>(state: *mut c_void) {
    unsafe { drop(Box::<BioState<T>>::from_raw(state.cast())) };
}

unsafe fn ignore_bio_state(_state: *mut c_void) {}

fn initialize_bio_ownership<T>(
    bio: &mut BioRef<T>,
    drop_state: unsafe fn(*mut c_void),
) -> Result<(), ErrorStack> {
    let ownership = try_ensure_ownership_ex_data::<BioRef<T>>(bio.as_ptr())?;
    unsafe { (*ownership).state.drop_state = drop_state };
    Ok(())
}

pub(crate) unsafe fn data_ref<'a, T>(bio: *mut ffi::BIO) -> &'a T {
    let state = unsafe { ffi::BIO_get_data(bio).cast::<BioState<T>>().as_ref() }
        .expect("BIO state is missing");
    &state.data
}

pub(crate) unsafe fn data_mut<'a, T>(bio: *mut ffi::BIO) -> &'a mut T {
    let state = unsafe { ffi::BIO_get_data(bio).cast::<BioState<T>>().as_mut() }
        .expect("BIO state is missing");
    &mut state.data
}

pub(crate) unsafe fn take_panic<T>(bio: *mut ffi::BIO) -> Option<Box<dyn Any + Send>> {
    let state = unsafe { ffi::BIO_get_data(bio).cast::<BioState<T>>().as_mut() }
        .expect("BIO state is missing");
    state.panic.take()
}

unsafe extern "C" fn raw_write<T: BioMethod>(
    bio: *mut ffi::BIO,
    buf: *const c_char,
    len: usize,
    out_written: *mut usize,
) -> c_int {
    unsafe {
        ffi::BIO_clear_retry_flags(bio);
        *out_written = 0;

        let bio = BioRef::<T>::from_ptr_mut(bio);
        let state = ffi::BIO_get_data(bio.as_ptr()).cast::<BioState<T>>();
        if state.is_null() {
            return 0;
        }
        // SAFETY: BoringSSL only invokes BIO callbacks with a positive length and valid buffer.
        let buf = slice::from_raw_parts(buf.cast(), len);
        match catch_unwind(AssertUnwindSafe(|| (*state).data.write(bio, buf))) {
            Ok(Ok(written)) if written <= len => {
                *out_written = written;
                1
            }
            Ok(Ok(_)) | Ok(Err(_)) => 0,
            Err(error) => {
                (*state).panic = Some(error);
                0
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
        ffi::BIO_clear_retry_flags(bio);

        let Ok(len) = usize::try_from(len) else {
            return -1;
        };

        let bio = BioRef::<T>::from_ptr_mut(bio);
        let state = ffi::BIO_get_data(bio.as_ptr()).cast::<BioState<T>>();
        if state.is_null() {
            return -1;
        }
        // SAFETY: BoringSSL only invokes BIO callbacks with a positive length and valid buffer.
        let buf = slice::from_raw_parts_mut(buf.cast::<MaybeUninit<u8>>(), len);
        let mut buf = BioReadBuf::uninit(buf);

        match catch_unwind(AssertUnwindSafe(|| (*state).data.read(bio, &mut buf))) {
            Ok(Ok(())) => c_int::try_from(buf.filled().len()).unwrap_or(-1),
            Ok(Err(_)) => -1,
            Err(error) => {
                (*state).panic = Some(error);
                -1
            }
        }
    }
}

unsafe extern "C" fn raw_ctrl<T: BioMethod>(
    bio: *mut ffi::BIO,
    cmd: c_int,
    _num: c_long,
    _ptr: *mut c_void,
) -> c_long {
    unsafe {
        if cmd != ffi::BIO_CTRL_FLUSH {
            return 0;
        }

        let bio = BioRef::<T>::from_ptr_mut(bio);
        let state = ffi::BIO_get_data(bio.as_ptr()).cast::<BioState<T>>();
        if state.is_null() {
            return 0;
        }

        ffi::BIO_clear_retry_flags(bio.as_ptr());
        match catch_unwind(AssertUnwindSafe(|| (*state).data.flush(bio))) {
            Ok(Ok(())) => 1,
            Ok(Err(_)) => 0,
            Err(error) => {
                (*state).panic = Some(error);
                0
            }
        }
    }
}

unsafe extern "C" fn raw_create(bio: *mut ffi::BIO) -> c_int {
    unsafe {
        ffi::BIO_set_init(bio, 0);
        BIO_set_num(bio, 0);
        ffi::BIO_set_data(bio, ptr::null_mut());
        ffi::BIO_set_flags(bio, 0);
        1
    }
}

unsafe extern "C" fn raw_destroy(bio: *mut ffi::BIO) -> c_int {
    if bio.is_null() {
        return 0;
    }

    unsafe {
        ffi::BIO_set_data(bio, ptr::null_mut());
        ffi::BIO_set_init(bio, 0);

        1
    }
}

#[allow(bad_style)]
unsafe fn BIO_set_num(_bio: *mut ffi::BIO, _num: c_int) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct TestMethod {
        input: Vec<u8>,
        output: Vec<u8>,
        retry: bool,
        flushed: bool,
    }

    impl BioMethod for TestMethod {
        fn read(
            &mut self,
            bio: &mut BioRef<Self>,
            buf: &mut BioReadBuf<'_>,
        ) -> Result<(), BioMethodError> {
            if self.retry {
                bio.set_retry_read();
                return Err(BioMethodError);
            }

            let len = usize::min(buf.remaining(), self.input.len());
            buf.put_slice(&self.input[..len]);
            self.input.drain(..len);
            Ok(())
        }

        fn write(&mut self, _bio: &mut BioRef<Self>, buf: &[u8]) -> Result<usize, BioMethodError> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self, _bio: &mut BioRef<Self>) -> Result<(), BioMethodError> {
            self.flushed = true;
            Ok(())
        }
    }

    fn test_bio(method: TestMethod) -> Bio<TestMethod> {
        Bio::new(method, BioMethodTable::new().unwrap()).unwrap()
    }

    #[test]
    fn dispatches_operations() {
        let bio = test_bio(TestMethod {
            input: b"hello".to_vec(),
            ..TestMethod::default()
        });
        let mut read = [MaybeUninit::<u8>::uninit(); 5];
        let mut written = 0;

        unsafe {
            assert_eq!(ffi::BIO_read(bio.as_ptr(), read.as_mut_ptr().cast(), 5), 5);
            assert_eq!(
                ffi::BIO_write_ex(bio.as_ptr(), b"world".as_ptr().cast(), 5, &mut written,),
                1
            );
            assert_eq!(ffi::BIO_flush(bio.as_ptr()), 1);
        }

        let read = unsafe { slice::from_raw_parts(read.as_ptr().cast::<u8>(), read.len()) };
        assert_eq!(read, b"hello");
        assert_eq!(written, 5);
        assert_eq!(bio.get_ref().output, b"world");
        assert!(bio.get_ref().flushed);
    }

    #[test]
    fn initializes_only_unfilled_bytes() {
        let mut memory = [MaybeUninit::uninit(); 5];
        let mut buf = BioReadBuf::uninit(&mut memory);
        buf.put_slice(b"hi");

        assert_eq!(buf.initialize_unfilled(), &[0, 0, 0]);
        assert_eq!(buf.filled(), b"hi");
    }

    #[test]
    fn rejects_unknown_controls() {
        let bio = test_bio(TestMethod::default());

        assert_eq!(
            unsafe {
                ffi::BIO_ctrl(
                    bio.as_ptr(),
                    ffi::BIO_CTRL_DGRAM_QUERY_MTU,
                    0,
                    ptr::null_mut(),
                )
            },
            0
        );
    }

    #[test]
    fn reuses_method_table() {
        let first = BioMethodTable::<TestMethod>::new().unwrap();
        let second = BioMethodTable::<TestMethod>::new().unwrap();

        assert_eq!(first.as_ptr(), second.as_ptr());
    }

    #[test]
    fn preserves_retry_flags() {
        let bio = test_bio(TestMethod {
            retry: true,
            ..TestMethod::default()
        });
        let mut byte = 0;

        unsafe {
            assert_eq!(
                ffi::BIO_read(bio.as_ptr(), ptr::from_mut(&mut byte).cast(), 1),
                -1
            );
            assert_ne!(ffi::BIO_should_read(bio.as_ptr()), 0);
        }
    }

    #[test]
    fn owns_and_replaces_typed_ex_data() {
        let drops = Arc::new(Mutex::new(0));

        struct TrackDrop(Arc<Mutex<usize>>);

        impl Drop for TrackDrop {
            fn drop(&mut self) {
                *self.0.lock().unwrap() += 1;
            }
        }

        let index = Bio::<()>::new_ex_index::<TrackDrop>().unwrap();
        {
            let mut bio = test_bio(TestMethod::default());
            bio.set_ex_data(index, TrackDrop(drops.clone()));
            bio.set_ex_data(index, TrackDrop(drops.clone()));
            assert_eq!(*drops.lock().unwrap(), 1);
            drop(bio.replace_ex_data(index, TrackDrop(drops.clone())));
            assert_eq!(*drops.lock().unwrap(), 2);
            assert!(bio.ex_data(index).is_some());
        }

        assert_eq!(*drops.lock().unwrap(), 3);
    }
}
