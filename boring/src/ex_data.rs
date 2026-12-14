use foreign_types::{ForeignType, ForeignTypeRef};
use std::marker::PhantomData;
use std::mem;
use std::os::raw::{c_int, c_void};
use std::ptr;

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

/// Stores `data` in the `index` slot of `owner` with `set`, one of
/// BoringSSL's `*_set_ex_data` functions.
///
/// Those functions only fail when they cannot allocate memory, and then they do
/// not keep the pointer. The box is dropped instead of leaked, and this panics
/// like any other allocation failure, rather than returning as if the data had
/// been stored.
///
/// # Safety
///
/// `set` must be the `*_set_ex_data` function for `O`.
pub(crate) unsafe fn set_boxed<O: ForeignType, T>(
    owner: &mut O::Ref,
    set: unsafe extern "C" fn(*mut O::CType, c_int, *mut c_void) -> c_int,
    index: Index<O, T>,
    data: T,
) {
    let mut data = Box::new(data);
    let ptr = ptr::from_mut::<T>(&mut data).cast::<c_void>();
    // SAFETY: `owner` is a valid `O`, `index` was created for `O`, and the
    // caller guarantees that `set` is the setter for `O`.
    if unsafe { set(owner.as_ptr(), index.as_raw(), ptr) } == 0 {
        // BoringSSL did not keep the pointer.
        drop(data);
        panic!("failed to store ex_data: out of memory");
    }
    // BoringSSL owns the value now and frees it through the index's free callback.
    mem::forget(data);
}
