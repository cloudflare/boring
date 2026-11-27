use crate::error::ErrorStack;
use crate::ssl::{Ssl, SslContext, SslContextOwnership, SslOwnership};
#[cfg(feature = "credential")]
use crate::ssl::{SslCredential, SslCredentialOwnership};
use crate::x509::X509StoreContext;
use crate::{cvt, cvt_n, ffi};
use foreign_types::{ForeignType, ForeignTypeRef};
use intrusive_collections::linked_list::AtomicLink;
use intrusive_collections::{intrusive_adapter, LinkedList, UnsafeRef};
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

#[repr(C)]
pub(crate) struct ExDataSlot<T> {
    value: T,
    link: ExDataLink,
}

struct ExDataLink {
    inner: AtomicLink,
    drop_slot: unsafe fn(*mut ExDataLink),
}

intrusive_adapter!(ExDataAdapter = UnsafeRef<ExDataLink>: ExDataLink { inner => AtomicLink });

pub(crate) struct ExDataSlotFree;

impl Free for ExDataSlotFree {
    unsafe fn free(_ptr: *mut c_void) {}
}

pub(crate) struct ExDataOwnership<T> {
    slots: LinkedList<ExDataAdapter>,
    pub(crate) should_drop: bool,
    pub(crate) state: T,
}

impl<T> ExDataOwnership<T> {
    fn new(state: T) -> Self {
        Self {
            slots: LinkedList::new(ExDataAdapter::new()),
            should_drop: false,
            state,
        }
    }

    unsafe fn insert<V>(&mut self, slot: *mut ExDataSlot<V>) {
        let link = unsafe { ptr::addr_of!((*slot).link) };
        self.slots.push_back(unsafe { UnsafeRef::from_raw(link) });
    }

    unsafe fn remove<V>(&mut self, slot: *mut ExDataSlot<V>) -> V {
        let link = unsafe { ptr::addr_of!((*slot).link) };
        let removed = unsafe { self.slots.cursor_mut_from_ptr(link).remove() }
            .expect("BUG: extra data slot missing from intrusive list");
        debug_assert_eq!(UnsafeRef::into_raw(removed), link.cast_mut());

        let ExDataSlot { value, .. } = *unsafe { Box::from_raw(slot) };
        value
    }
}

impl<T> Drop for ExDataOwnership<T> {
    fn drop(&mut self) {
        while let Some(link) = self.slots.pop_front() {
            let link = UnsafeRef::into_raw(link);
            let drop_slot = unsafe { (*link).drop_slot };
            unsafe { drop_slot(link) };
        }
    }
}

impl<T> Free for ExDataOwnership<T> {
    unsafe fn free(ptr: *mut c_void) {
        unsafe { (*ptr.cast::<Self>()).should_drop = true };
    }
}

unsafe fn finish_free<T>(ownership: *mut ExDataOwnership<T>) {
    if !ownership.is_null() && unsafe { (*ownership).should_drop } {
        unsafe { drop(Box::from_raw(ownership)) };
    }
}

pub(crate) unsafe fn ssl_free(ssl: *mut ffi::SSL) {
    let ownership = unsafe { ssl_ownership(ssl) };
    let context = unsafe { ffi::SSL_get_SSL_CTX(ssl) };
    let context = if unsafe { ssl_context_ownership(context) }.is_null() {
        None
    } else {
        unsafe {
            ffi::SSL_CTX_up_ref(context);
            Some(SslContext::from_ptr(context))
        }
    };

    unsafe { ffi::SSL_free(ssl) };
    unsafe { finish_free(ownership) };
    drop(context);
}

pub(crate) unsafe fn ssl_context_free(context: *mut ffi::SSL_CTX) {
    let ownership = unsafe { ssl_context_ownership(context) };
    unsafe { ffi::SSL_CTX_free(context) };
    unsafe { finish_free(ownership) };
}

#[cfg(feature = "credential")]
pub(crate) unsafe fn ssl_credential_free(credential: *mut ffi::SSL_CREDENTIAL) {
    let ownership = unsafe { ssl_credential_ownership(credential) };
    unsafe { ffi::SSL_CREDENTIAL_free(credential) };
    unsafe { finish_free(ownership) };
}

pub(crate) unsafe fn with_x509_store_context_cleanup<R>(
    context: *mut ffi::X509_STORE_CTX,
    cleanup: impl FnOnce() -> R,
) -> R {
    let ownership: *mut ExDataOwnership<()> = <X509StoreContext as ExData>::OWNERSHIP_INDEX
        .get()
        .map(|index| unsafe { ffi::X509_STORE_CTX_get_ex_data(context, index.as_raw()).cast() })
        .unwrap_or(ptr::null_mut());
    let ssl_index = X509StoreContext::ssl_idx().expect("BUG: store context SSL index missing");
    let ssl = unsafe { ffi::X509_STORE_CTX_get_ex_data(context, ssl_index.as_raw()).cast() };
    let ssl_ownership = unsafe { ssl_ownership(ssl) };
    let result = cleanup();
    if !ownership.is_null() && unsafe { (*ownership).should_drop } {
        if !ssl_ownership.is_null() {
            let contexts = unsafe { &mut (*ssl_ownership).state.x509_store_contexts };
            let position = contexts
                .iter()
                .position(|&candidate| candidate == ownership)
                .expect("BUG: X509 store context ownership missing from SSL");
            contexts.swap_remove(position);
        }
        unsafe { finish_free(ownership) };
    }
    result
}

pub(crate) unsafe fn x509_store_context_free(context: *mut ffi::X509_STORE_CTX) {
    unsafe { with_x509_store_context_cleanup(context, || ffi::X509_STORE_CTX_free(context)) };
}

unsafe fn ssl_context_ownership(
    context: *mut ffi::SSL_CTX,
) -> *mut ExDataOwnership<SslContextOwnership> {
    <SslContext as ExData>::OWNERSHIP_INDEX
        .get()
        .map(|index| unsafe { ffi::SSL_CTX_get_ex_data(context, index.as_raw()).cast() })
        .unwrap_or(ptr::null_mut())
}

unsafe fn ssl_ownership(ssl: *mut ffi::SSL) -> *mut ExDataOwnership<SslOwnership> {
    if ssl.is_null() {
        return ptr::null_mut();
    }
    <Ssl as ExData>::OWNERSHIP_INDEX
        .get()
        .map(|index| unsafe { ffi::SSL_get_ex_data(ssl, index.as_raw()).cast() })
        .unwrap_or(ptr::null_mut())
}

#[cfg(feature = "credential")]
unsafe fn ssl_credential_ownership(
    credential: *mut ffi::SSL_CREDENTIAL,
) -> *mut ExDataOwnership<SslCredentialOwnership> {
    <SslCredential as ExData>::OWNERSHIP_INDEX
        .get()
        .map(|index| unsafe { ffi::SSL_CREDENTIAL_get_ex_data(credential, index.as_raw()).cast() })
        .unwrap_or(ptr::null_mut())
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
    const OWNERSHIP_INDEX: &'static LazyIndex<Self::Owner, ExDataOwnership<Self::Ownership>>;
}

pub(crate) type LinkOwnership<E> = unsafe fn(
    *mut <<E as ExData>::Ref as ForeignTypeRef>::CType,
    *mut ExDataOwnership<<E as ExData>::Ownership>,
);

unsafe fn ignore_ownership<E: ExData>(
    _ptr: *mut <E::Ref as ForeignTypeRef>::CType,
    _ownership: *mut ExDataOwnership<E::Ownership>,
) {
}

/// # Safety
///
/// `SET` and `LINK_OWNERSHIP` must operate on the ex-data class described by
/// [`ExData`].
pub(crate) unsafe trait ExDataMut: ExData {
    const SET: SetExData<Self::Ref>;
    const LINK_OWNERSHIP: LinkOwnership<Self> = ignore_ownership::<Self>;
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

pub(crate) fn ownership_ex_index<E>(
) -> Result<Index<E::Owner, ExDataOwnership<E::Ownership>>, ErrorStack>
where
    E: ExData,
{
    E::OWNERSHIP_INDEX.get_or_try_init(
        new_raw_ex_index::<E, ExDataOwnership<E::Ownership>, ExDataOwnership<E::Ownership>>,
    )
}

pub(crate) fn has_ownership_ex_data<E>(ptr: *mut <E::Ref as ForeignTypeRef>::CType) -> bool
where
    E: ExData,
{
    E::OWNERSHIP_INDEX
        .get()
        .is_some_and(|index| unsafe { !E::GET(ptr, index.as_raw()).is_null() })
}

pub(crate) fn ownership_ex_data<E>(
    ptr: *mut <E::Ref as ForeignTypeRef>::CType,
) -> *mut ExDataOwnership<E::Ownership>
where
    E: ExData,
{
    let index = E::OWNERSHIP_INDEX
        .get()
        .expect("BUG: extra data ownership index missing");
    let ownership: *mut ExDataOwnership<E::Ownership> =
        unsafe { E::GET(ptr, index.as_raw()).cast() };
    assert!(!ownership.is_null(), "BUG: extra data ownership missing");
    ownership
}

pub(crate) fn try_ensure_ownership_ex_data<E>(
    ptr: *mut <E::Ref as ForeignTypeRef>::CType,
) -> Result<*mut ExDataOwnership<E::Ownership>, ErrorStack>
where
    E: ExDataMut,
{
    let index = ownership_ex_index::<E>()?;
    let ownership: *mut ExDataOwnership<E::Ownership> =
        unsafe { E::GET(ptr, index.as_raw()).cast() };
    if !ownership.is_null() {
        return Ok(ownership);
    }

    let mut ownership = Box::new(ExDataOwnership::new(E::Ownership::default()));
    unsafe {
        cvt(E::SET(
            ptr,
            index.as_raw(),
            ptr::from_mut(ownership.as_mut()).cast(),
        ))?;
    }
    let ownership = Box::into_raw(ownership);
    unsafe { (E::LINK_OWNERSHIP)(ptr, ownership) };
    Ok(ownership)
}

unsafe fn get_slot<E, T>(
    ptr: *mut <E::Ref as ForeignTypeRef>::CType,
    index: Index<E::Owner, T>,
) -> Option<NonNull<ExDataSlot<T>>>
where
    E: ExData,
{
    NonNull::new(unsafe { E::GET(ptr, index.as_raw()).cast() })
}

pub(crate) fn get<E, T>(parent: &E::Ref, index: Index<E::Owner, T>) -> Option<&T>
where
    E: ExData,
{
    unsafe { get_slot::<E, T>(parent.as_ptr(), index) }
        .map(|slot| unsafe { &(*slot.as_ptr()).value })
}

pub(crate) fn get_mut<E, T>(parent: &mut E::Ref, index: Index<E::Owner, T>) -> Option<&mut T>
where
    E: ExDataMut,
{
    unsafe { get_slot::<E, T>(parent.as_ptr(), index) }
        .map(|slot| unsafe { &mut (*slot.as_ptr()).value })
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
        (Some(slot), Some(data)) => Ok(Some(unsafe {
            mem::replace(&mut (*slot.as_ptr()).value, data)
        })),
        (Some(old), None) => unsafe {
            cvt(E::SET(ptr, index.as_raw(), ptr::null_mut()))?;
            Ok(Some((*ownership_ex_data::<E>(ptr)).remove(old.as_ptr())))
        },
        (None, Some(data)) => {
            let ownership = try_ensure_ownership_ex_data::<E>(ptr)?;

            unsafe fn drop_slot<T>(link: *mut ExDataLink) {
                let slot = unsafe {
                    link.cast::<u8>()
                        .sub(mem::offset_of!(ExDataSlot<T>, link))
                        .cast::<ExDataSlot<T>>()
                };
                unsafe { drop(Box::from_raw(slot)) };
            }

            let mut slot = Box::new(ExDataSlot {
                value: data,
                link: ExDataLink {
                    inner: AtomicLink::new(),
                    drop_slot: drop_slot::<T>,
                },
            });
            unsafe {
                cvt(E::SET(
                    ptr,
                    index.as_raw(),
                    ptr::from_mut(slot.as_mut()).cast(),
                ))?;
                (*ownership).insert(ptr::from_mut(slot.as_mut()));
            }
            mem::forget(slot);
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
    ownership_ex_index::<O>().expect("failed to initialize extra data ownership");
    unsafe {
        let idx = *indexes
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entry(TypeId::of::<T>())
            .or_insert_with(|| {
                new_raw_ex_index::<O, ExDataSlot<T>, ExDataSlotFree>()
                    .unwrap()
                    .as_raw()
            });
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
                let index = $crate::ex_data::new_raw_ex_index::<
                    Self,
                    $crate::ex_data::ExDataSlot<$data>,
                    $crate::ex_data::ExDataSlotFree,
                >()?;
                Ok(unsafe { $crate::ex_data::Index::from_raw(index.as_raw()) })
            }

            $crate::ex_data::cached_api!(
                owner = $owner,
                $(indexes = $indexes,)?
            );
        }

        impl$(<$receiver_data>)? $receiver$(<$receiver_data>)? {
            #[allow(dead_code)]
            pub(crate) fn has_ex_data_ownership(&self) -> bool {
                $crate::ex_data::has_ownership_ex_data::<Self>(self.as_ptr())
            }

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
