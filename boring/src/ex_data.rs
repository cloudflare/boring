use crate::error::ErrorStack;
use crate::{cvt, cvt_n, ffi};
use foreign_types::ForeignTypeRef;
use libc::{c_int, c_long, c_void};
use std::any::TypeId;
use std::collections::HashMap;
use std::marker::PhantomData;
use std::mem;
use std::ptr::{self, NonNull};
use std::sync::{Mutex, OnceLock};

pub(crate) trait Free {
    unsafe fn free(ptr: *mut c_void);
}

pub(crate) struct BoxFree<T>(PhantomData<fn() -> T>);

impl<T> Free for BoxFree<T> {
    unsafe fn free(ptr: *mut c_void) {
        unsafe { drop(Box::<T>::from_raw(ptr.cast())) };
    }
}

unsafe extern "C" fn free_ex_data<F: Free>(
    _parent: *mut c_void,
    ptr: *mut c_void,
    _ad: *mut ffi::CRYPTO_EX_DATA,
    _idx: c_int,
    _argl: c_long,
    _argp: *mut c_void,
) {
    if !ptr.is_null() {
        unsafe { F::free(ptr) };
    }
}

/// A slot in a type's "extra data" structure.
///
/// It is parameterized over the type containing the extra data as well as the
/// type of the data in the slot.
pub struct Index<T, U>(c_int, PhantomData<fn() -> (T, U)>);

impl<T, U> Copy for Index<T, U> {}

impl<T, U> Clone for Index<T, U> {
    fn clone(&self) -> Index<T, U> {
        *self
    }
}

pub(crate) struct LazyIndex<O, T> {
    cell: OnceLock<Index<O, T>>,
    init_lock: Mutex<()>,
}

impl<O, T> LazyIndex<O, T> {
    pub(crate) const fn new() -> Self {
        Self {
            cell: OnceLock::new(),
            init_lock: Mutex::new(()),
        }
    }

    pub(crate) fn get(&self) -> Option<Index<O, T>> {
        self.cell.get().copied()
    }

    // TODO: Use `OnceLock::get_or_try_init` once it is stable at the MSRV.
    // https://github.com/rust-lang/rust/issues/109737
    pub(crate) fn get_or_try_init<E>(
        &self,
        init: impl FnOnce() -> Result<Index<O, T>, E>,
    ) -> Result<Index<O, T>, E> {
        if let Some(index) = self.get() {
            return Ok(index);
        }

        let _guard = self
            .init_lock
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(index) = self.get() {
            return Ok(index);
        }

        let index = init()?;
        assert!(self.cell.set(index).is_ok());
        Ok(index)
    }
}

impl<T, U> Index<T, U> {
    /// Creates an `Index` from a raw integer index.
    ///
    /// # Safety
    ///
    /// The caller must ensure that the index correctly maps to a `U` value stored in a `T`.
    #[must_use]
    pub unsafe fn from_raw(idx: c_int) -> Index<T, U> {
        Index(idx, PhantomData)
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    #[must_use]
    pub fn as_raw(&self) -> c_int {
        self.0
    }
}

macro_rules! ex_data_indexes {
    ($($vis:vis static $name:ident: $owner:ty => $data:ty,)+) => {
        $($vis static $name: std::sync::LazyLock<$crate::ex_data::Index<$owner, $data>> =
            std::sync::LazyLock::new(|| <$owner>::new_ex_index::<$data>().unwrap());)*
    };
}

pub(crate) use ex_data_indexes;

pub(crate) type NewExDataIndex = unsafe extern "C" fn(
    c_long,
    *mut c_void,
    *mut ffi::CRYPTO_EX_unused,
    ffi::CRYPTO_EX_dup,
    ffi::CRYPTO_EX_free,
) -> c_int;
pub(crate) type GetExData<T> =
    unsafe extern "C" fn(*mut <T as ForeignTypeRef>::CType, c_int) -> *mut c_void;
pub(crate) type SetExData<T> =
    unsafe extern "C" fn(*mut <T as ForeignTypeRef>::CType, c_int, *mut c_void) -> c_int;

/// # Safety
///
/// The owner, reference type, and functions must all use the same foreign
/// ex-data class.
pub(crate) unsafe trait ExData: Sized {
    type Owner: 'static;
    type Ref: ForeignTypeRef;
    type Ownership: Default + 'static;

    const NEW_INDEX: NewExDataIndex;
    const GET: GetExData<Self::Ref>;
    const OWNERSHIP_INDEX: &'static LazyIndex<Self::Owner, Self::Ownership>;
}

/// # Safety
///
/// `SET` and `LINK_OWNERSHIP` must operate on the ex-data class described by
/// [`ExData`].
pub(crate) unsafe trait ExDataMut: ExData {
    const SET: SetExData<Self::Ref>;
}

pub(crate) fn new_raw_ex_index<E, T, F>() -> Result<Index<E::Owner, T>, ErrorStack>
where
    E: ExData,
    F: Free,
{
    unsafe {
        ffi::init();
        let idx = cvt_n(E::NEW_INDEX(
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            None,
            Some(free_ex_data::<F>),
        ))?;
        Ok(Index::from_raw(idx))
    }
}

pub(crate) fn ownership_ex_index<E>() -> Result<Index<E::Owner, E::Ownership>, ErrorStack>
where
    E: ExData,
{
    E::OWNERSHIP_INDEX.get_or_try_init(new_raw_ex_index::<E, E::Ownership, BoxFree<E::Ownership>>)
}

pub(crate) fn has_ownership_ex_data<E>(ptr: *mut <E::Ref as ForeignTypeRef>::CType) -> bool
where
    E: ExData,
{
    E::OWNERSHIP_INDEX
        .get()
        .is_some_and(|index| unsafe { !E::GET(ptr, index.as_raw()).is_null() })
}

pub(crate) fn ownership_ex_data<E>(ptr: *mut <E::Ref as ForeignTypeRef>::CType) -> *mut E::Ownership
where
    E: ExData,
{
    let index = E::OWNERSHIP_INDEX
        .get()
        .expect("BUG: extra data ownership index missing");
    let ownership: *mut E::Ownership = unsafe { E::GET(ptr, index.as_raw()).cast() };
    assert!(!ownership.is_null(), "BUG: extra data ownership missing");
    ownership
}

pub(crate) fn try_ensure_ownership_ex_data<E>(
    ptr: *mut <E::Ref as ForeignTypeRef>::CType,
) -> Result<*mut E::Ownership, ErrorStack>
where
    E: ExDataMut,
{
    let index = ownership_ex_index::<E>()?;
    let ownership: *mut E::Ownership = unsafe { E::GET(ptr, index.as_raw()).cast() };
    if !ownership.is_null() {
        return Ok(ownership);
    }

    let mut ownership = Box::new(E::Ownership::default());
    unsafe {
        cvt(E::SET(
            ptr,
            index.as_raw(),
            ptr::from_mut(ownership.as_mut()).cast(),
        ))?;
    }
    Ok(Box::into_raw(ownership))
}

unsafe fn get_slot<E, T>(
    ptr: *mut <E::Ref as ForeignTypeRef>::CType,
    index: Index<E::Owner, T>,
) -> Option<NonNull<T>>
where
    E: ExData,
{
    NonNull::new(unsafe { E::GET(ptr, index.as_raw()).cast() })
}

pub(crate) fn get<E, T>(parent: &E::Ref, index: Index<E::Owner, T>) -> Option<&T>
where
    E: ExData,
{
    unsafe { get_slot::<E, T>(parent.as_ptr(), index) }.map(|ptr| unsafe { ptr.as_ref() })
}

pub(crate) fn get_mut<E, T>(parent: &mut E::Ref, index: Index<E::Owner, T>) -> Option<&mut T>
where
    E: ExDataMut,
{
    unsafe { get_slot::<E, T>(parent.as_ptr(), index) }.map(|mut ptr| unsafe { ptr.as_mut() })
}

pub(crate) fn try_store<E, T>(
    parent: &mut E::Ref,
    index: Index<E::Owner, T>,
    data: Option<T>,
) -> Result<Option<T>, ErrorStack>
where
    E: ExDataMut,
{
    if data.is_none() {
        let ownership_index = ownership_ex_index::<E>()?;
        if index.as_raw() < ownership_index.as_raw() {
            panic_borrowed_ex_data();
        }
    }

    let ptr = parent.as_ptr();
    match (unsafe { get_slot::<E, T>(ptr, index) }, data) {
        (Some(mut old), Some(data)) => Ok(Some(unsafe { mem::replace(old.as_mut(), data) })),
        (Some(old), None) => unsafe {
            cvt(E::SET(ptr, index.as_raw(), ptr::null_mut()))?;
            Ok(Some(*Box::from_raw(old.as_ptr())))
        },
        (None, Some(data)) => {
            let mut data = Box::new(data);
            unsafe {
                cvt(E::SET(
                    ptr,
                    index.as_raw(),
                    ptr::from_mut(data.as_mut()).cast(),
                ))?;
            }
            mem::forget(data);
            Ok(None)
        }
        (None, None) => Ok(None),
    }
}

#[cold]
#[inline(never)]
fn panic_borrowed_ex_data() -> ! {
    panic!("cannot take ownership of borrowed extra data");
}

macro_rules! cached_api {
    (owner = Ssl, indexes = $indexes:ident,) => {
        /// Returns the process-wide extra data index associated with `T`.
        ///
        /// The index is allocated lazily on first use and reused by subsequent calls for the same
        /// type. Callers must coordinate all uses of a given `T`, since they share one slot on every
        /// [`Ssl`].
        // FIXME should return a result?
        pub fn cached_ex_index<T>() -> $crate::ex_data::Index<Ssl, T>
        where
            T: 'static + Sync + Send,
        {
            $crate::ex_data::cached_ex_index::<Ssl, T>(&$indexes)
        }
    };
    (owner = $owner:ident, indexes = $indexes:ident,) => {
        // FIXME should return a result?
        pub(crate) fn cached_ex_index<T>() -> $crate::ex_data::Index<$owner, T>
        where
            T: 'static + Sync + Send,
        {
            $crate::ex_data::cached_ex_index::<$owner, T>(&$indexes)
        }
    };
    (owner = $owner:ident,) => {};
}

pub(crate) use cached_api;

pub(crate) fn cached_ex_index<O, T>(indexes: &Mutex<HashMap<TypeId, c_int>>) -> Index<O, T>
where
    O: ExData<Owner = O>,
    T: 'static + Sync + Send,
{
    unsafe {
        let idx = *indexes
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entry(TypeId::of::<T>())
            .or_insert_with(|| new_raw_ex_index::<O, T, BoxFree<T>>().unwrap().as_raw());
        Index::from_raw(idx)
    }
}

macro_rules! api {
    (
        receiver = $receiver:ident $(<$receiver_data:ident>)?,
        owner = $owner:ident,
        data = $data:ident,
        $(cached = $indexes:ident,) ?
    ) => {
        impl $owner {
            /// Returns a new extra data index.
            ///
            /// Each invocation returns a distinct index that can be used to store extra data on
            /// values of this type.
            pub fn new_ex_index<$data>() -> Result<$crate::ex_data::Index<Self, $data>, $crate::error::ErrorStack>
            where
                $data: 'static + Sync + Send,
            {
                $crate::ex_data::ownership_ex_index::<Self>()?;
                $crate::ex_data::new_raw_ex_index::<
                    Self,
                    $data,
                    $crate::ex_data::BoxFree<$data>,
                >()
            }

            $crate::ex_data::cached_api!(
                owner = $owner,
                $(indexes = $indexes,)?
            );
        }

        impl$(<$receiver_data>)? $receiver$(<$receiver_data>)? {
            /// Returns a reference to the extra data at `index`.
            #[must_use]
            pub fn ex_data<$data>(
                &self,
                index: $crate::ex_data::Index<$owner, $data>,
            ) -> Option<&$data> {
                $crate::ex_data::get::<Self, $data>(self, index)
            }
        }
    };
}

pub(crate) use api;

macro_rules! mutable_api {
    (
        mut_receiver = $mut_receiver:ident $(<$mut_receiver_data:ident>)?,
        owner = $owner:ident,
    ) => {
        impl$(<$mut_receiver_data>)? $mut_receiver$(<$mut_receiver_data>)? {
            /// Returns a mutable reference to the extra data at `index`.
            pub fn ex_data_mut<T>(
                &mut self,
                index: $crate::ex_data::Index<$owner, T>,
            ) -> Option<&mut T> {
                let parent = unsafe {
                    <<Self as $crate::ex_data::ExData>::Ref as foreign_types::ForeignTypeRef>::from_ptr_mut(self.as_ptr())
                };
                $crate::ex_data::get_mut::<Self, T>(parent, index)
            }

            /// Sets or overwrites the extra data at `index`.
            pub fn set_ex_data<T>(
                &mut self,
                index: $crate::ex_data::Index<$owner, T>,
                data: T,
            ) {
                self.try_set_ex_data(index, data)
                    .expect("failed to set extra data");
            }

            /// Replaces the extra data at `index`, returning the previous value.
            pub fn replace_ex_data<T>(
                &mut self,
                index: $crate::ex_data::Index<$owner, T>,
                data: T,
            ) -> Option<T> {
                self.try_replace_ex_data(index, data)
                    .expect("failed to replace extra data")
            }

            /// Removes and returns the extra data at `index`.
            pub fn remove_ex_data<T>(
                &mut self,
                index: $crate::ex_data::Index<$owner, T>,
            ) -> Option<T> {
                let parent = unsafe {
                    <<Self as $crate::ex_data::ExData>::Ref as foreign_types::ForeignTypeRef>::from_ptr_mut(self.as_ptr())
                };
                $crate::ex_data::try_store::<Self, T>(parent, index, None)
                    .expect("failed to remove extra data")
            }

            /// Tries to set or overwrite the extra data at `index`.
            pub fn try_set_ex_data<T>(
                &mut self,
                index: $crate::ex_data::Index<$owner, T>,
                data: T,
            ) -> Result<(), $crate::error::ErrorStack> {
                let parent = unsafe {
                    <<Self as $crate::ex_data::ExData>::Ref as foreign_types::ForeignTypeRef>::from_ptr_mut(self.as_ptr())
                };
                $crate::ex_data::try_store::<Self, T>(parent, index, Some(data)).map(drop)
            }

            /// Tries to replace the extra data at `index`, returning the previous value.
            pub fn try_replace_ex_data<T>(
                &mut self,
                index: $crate::ex_data::Index<$owner, T>,
                data: T,
            ) -> Result<Option<T>, $crate::error::ErrorStack> {
                let parent = unsafe {
                    <<Self as $crate::ex_data::ExData>::Ref as foreign_types::ForeignTypeRef>::from_ptr_mut(self.as_ptr())
                };
                $crate::ex_data::try_store::<Self, T>(parent, index, Some(data))
            }
        }
    };
}

pub(crate) use mutable_api;
