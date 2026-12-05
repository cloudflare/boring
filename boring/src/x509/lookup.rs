use foreign_types::{ForeignTypeRef, Opaque};
use std::ffi::{CStr, CString, OsStr};
use std::path::Path;

use super::store::X509StoreBuilderRef;
use super::X509;
use crate::error::ErrorStack;
use crate::ffi;
use crate::{cvt, cvt_p};

pub(super) struct X509LookupMethodRef(Opaque);

unsafe impl ForeignTypeRef for X509LookupMethodRef {
    type CType = ffi::X509_LOOKUP_METHOD;
}

impl X509LookupMethodRef {
    pub(super) fn hash_dir() -> &'static Self {
        unsafe {
            let method = ffi::X509_LOOKUP_hash_dir();
            debug_assert!(!method.is_null());
            Self::from_ptr(method.cast_mut())
        }
    }
}

pub(super) struct X509LookupRef(Opaque);

unsafe impl ForeignTypeRef for X509LookupRef {
    type CType = ffi::X509_LOOKUP;
}

impl X509LookupRef {
    pub(super) fn add_dir(&mut self, path: &Path) -> Result<(), ErrorStack> {
        let path = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(ErrorStack::internal_error)?;
        unsafe {
            cvt(ffi::X509_LOOKUP_add_dir(
                self.as_ptr(),
                path.as_ptr(),
                ffi::X509_FILETYPE_PEM,
            ))
        }
    }
}

impl X509StoreBuilderRef {
    pub(super) fn add_lookup(
        &mut self,
        method: &X509LookupMethodRef,
    ) -> Result<&mut X509LookupRef, ErrorStack> {
        unsafe {
            let lookup = cvt_p(ffi::X509_STORE_add_lookup(self.as_ptr(), method.as_ptr()))?;
            Ok(X509LookupRef::from_ptr_mut(lookup))
        }
    }
}

impl X509 {
    pub(crate) fn default_cert_file() -> &'static Path {
        unsafe { static_path(ffi::X509_get_default_cert_file()) }
    }

    pub(crate) fn default_cert_dir() -> &'static Path {
        unsafe { static_path(ffi::X509_get_default_cert_dir()) }
    }
}

unsafe fn static_path(path: *const libc::c_char) -> &'static Path {
    debug_assert!(!path.is_null());
    let path: &'static CStr = unsafe { CStr::from_ptr(path) };
    debug_assert!(path.to_bytes().is_ascii());
    // SAFETY: ASCII is valid in `OsStr`'s encoded byte representation on all
    // supported platforms.
    Path::new(unsafe { OsStr::from_encoded_bytes_unchecked(path.to_bytes()) })
}
