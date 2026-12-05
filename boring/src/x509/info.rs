use foreign_types::{ForeignType, ForeignTypeRef, Opaque};
use std::io::BufRead;
use std::panic::resume_unwind;
use std::ptr;

use super::crl::X509CrlRef;
use super::X509Ref;
use crate::bio::{Bio, Gets};
use crate::error::ErrorStack;
use crate::ffi;
use crate::stack::{Stack, Stackable};

pub(super) struct X509Info(*mut ffi::X509_INFO);

pub(super) struct X509InfoRef(Opaque);

unsafe impl ForeignType for X509Info {
    type CType = ffi::X509_INFO;
    type Ref = X509InfoRef;

    unsafe fn from_ptr(ptr: *mut Self::CType) -> Self {
        Self(ptr)
    }

    fn as_ptr(&self) -> *mut Self::CType {
        self.0
    }
}

unsafe impl ForeignTypeRef for X509InfoRef {
    type CType = ffi::X509_INFO;
}

impl Drop for X509Info {
    fn drop(&mut self) {
        unsafe { ffi::X509_INFO_free(self.as_ptr()) }
    }
}

impl Stackable for X509Info {
    type StackType = ffi::stack_st_X509_INFO;
}

impl X509Info {
    pub(super) fn from_pem_bio<S: BufRead>(
        bio: &mut Bio<Gets<S>>,
    ) -> Result<Stack<Self>, ErrorStack> {
        let infos = unsafe {
            ffi::PEM_X509_INFO_read_bio(bio.as_ptr(), ptr::null_mut(), None, ptr::null_mut())
        };

        if let Some(panic) = bio.take_panic() {
            resume_unwind(panic);
        }

        // BoringSSL's file BIO treats an `fgets` read error as EOF. Discard
        // the more precise Rust I/O error to preserve the parser outcome and
        // error queue, including errors such as `PEM_R_BAD_END_LINE`.
        let _ = bio.method_data_mut().take_error();

        if infos.is_null() {
            return Err(ErrorStack::get());
        }

        Ok(unsafe { Stack::from_ptr(infos) })
    }
}

impl X509InfoRef {
    pub(super) fn certificate(&self) -> Option<&X509Ref> {
        let certificate = unsafe { (*self.as_ptr()).x509 };
        if certificate.is_null() {
            None
        } else {
            Some(unsafe { X509Ref::from_ptr(certificate) })
        }
    }

    pub(super) fn crl(&self) -> Option<&X509CrlRef> {
        let crl = unsafe { (*self.as_ptr()).crl };
        if crl.is_null() {
            None
        } else {
            Some(unsafe { X509CrlRef::from_ptr(crl) })
        }
    }
}
