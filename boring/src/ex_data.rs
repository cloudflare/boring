use libc::c_int;
use std::marker::PhantomData;
use std::sync::{Mutex, OnceLock};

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
