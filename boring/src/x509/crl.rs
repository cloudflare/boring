//! Certificate revocation lists describe certificates that have been revoked
//! by their issuer and should no longer be trusted.
//!
//! An [`X509Crl`] can be added to an X.509 store or supplied while verifying a
//! certificate chain.

use foreign_types::{ForeignType, ForeignTypeRef};
use openssl_macros::corresponds;
use std::{fmt, mem, ptr};

use crate::asn1::{Asn1BitStringRef, Asn1Integer, Asn1IntegerRef, Asn1TimeRef};
use crate::bio::MemBio;
use crate::error::ErrorStack;
use crate::ffi;
use crate::hash::{DigestBytes, MessageDigest};
use crate::pkey::{HasPrivate, HasPublic, PKeyRef};
use crate::stack::{StackRef, Stackable};
use crate::try_int;
use crate::util::{FallibleOnceLock, ForeignTypeRefExt};
use crate::x509::{X509AlgorithmRef, X509Extension, X509ExtensionRef, X509NameRef};
use crate::{cvt, cvt_n, cvt_nz, cvt_p};

foreign_type_and_impl_send_sync! {
    type CType = ffi::X509_REVOKED;
    fn drop = ffi::X509_REVOKED_free;

    /// Information about a revoked certificate.
    pub struct X509Revoked;
}

impl Stackable for X509Revoked {
    type StackType = ffi::stack_st_X509_REVOKED;
}

impl X509Revoked {
    /// Creates a revoked certificate entry.
    #[corresponds(X509_REVOKED_new)]
    pub fn new(
        serial_number: &Asn1IntegerRef,
        revocation_date: &Asn1TimeRef,
    ) -> Result<Self, ErrorStack> {
        Ok(X509RevokedBuilder::new_with_serial_number(serial_number, revocation_date)?.build())
    }
}

impl X509RevokedRef {
    /// Returns the serial number of the revoked certificate.
    #[corresponds(X509_REVOKED_get0_serialNumber)]
    #[must_use]
    pub fn serial_number(&self) -> &Asn1IntegerRef {
        unsafe {
            let serial = ffi::X509_REVOKED_get0_serialNumber(self.as_ptr());
            Asn1IntegerRef::from_const_ptr_opt(serial)
                .expect("revoked certificate serial number must not be null")
        }
    }

    /// Returns the certificate's revocation date.
    #[corresponds(X509_REVOKED_get0_revocationDate)]
    #[must_use]
    pub fn revocation_date(&self) -> &Asn1TimeRef {
        unsafe {
            let date = ffi::X509_REVOKED_get0_revocationDate(self.as_ptr());
            Asn1TimeRef::from_const_ptr_opt(date)
                .expect("revoked certificate date must not be null")
        }
    }

    /// Returns the entry's extensions.
    #[corresponds(X509_REVOKED_get0_extensions)]
    #[must_use]
    pub fn extensions(&self) -> Option<&StackRef<X509Extension>> {
        unsafe {
            StackRef::<X509Extension>::from_const_ptr_opt(ffi::X509_REVOKED_get0_extensions(
                self.as_ptr(),
            ))
        }
    }

    /// Deep clone
    #[corresponds(X509_REVOKED_dup)]
    pub fn to_owned(&self) -> Result<X509Revoked, ErrorStack> {
        unsafe { cvt_p(ffi::X509_REVOKED_dup(self.as_ptr())).map(|ptr| X509Revoked::from_ptr(ptr)) }
    }
}

impl fmt::Debug for X509RevokedRef {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        let serial = self
            .serial_number()
            .to_bn()
            .and_then(|serial| serial.to_hex_str());
        let serial = serial.as_deref().map_or("", |serial| &**serial);

        let mut debug = formatter.debug_struct("X509Revoked");
        debug.field("serial_number", &serial);
        debug.field("revocation_date", self.revocation_date());
        debug.finish()
    }
}

/// A builder for an [`X509Revoked`] entry.
pub struct X509RevokedBuilder(X509Revoked);

impl X509RevokedBuilder {
    /// Creates a builder with the entry's required fields.
    pub fn new_with_serial_number(
        serial_number: &Asn1IntegerRef,
        revocation_date: &Asn1TimeRef,
    ) -> Result<Self, ErrorStack> {
        let mut revoked = Self::new()?;
        revoked.set_serial_number(serial_number)?;
        revoked.set_revocation_date(revocation_date)?;
        Ok(revoked)
    }

    /// Appends an extension to the revoked certificate entry.
    ///
    /// The CRL containing this entry must use version 2.
    #[corresponds(X509_REVOKED_add_ext)]
    pub fn append_extension(&mut self, extension: &X509ExtensionRef) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::X509_REVOKED_add_ext(
                self.0.as_ptr(),
                extension.as_ptr(),
                -1,
            ))
        }
    }

    /// Consumes the builder and returns the revoked certificate entry.
    #[must_use]
    pub fn build(self) -> X509Revoked {
        self.0
    }

    /// Creates a new builder.
    ///
    /// Use [`Self::new_with_serial_number`].
    #[corresponds(X509_REVOKED_new)]
    pub fn new() -> Result<Self, ErrorStack> {
        unsafe {
            ffi::init();
            cvt_p(ffi::X509_REVOKED_new()).map(|revoked| Self(X509Revoked::from_ptr(revoked)))
        }
    }

    /// Sets the serial number of the revoked certificate.
    #[corresponds(X509_REVOKED_set_serialNumber)]
    pub fn set_serial_number(&mut self, serial: &Asn1IntegerRef) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::X509_REVOKED_set_serialNumber(
                self.0.as_ptr(),
                serial.as_ptr(),
            ))
        }
    }

    /// Sets the revocation date of the revoked certificate.
    #[corresponds(X509_REVOKED_set_revocationDate)]
    pub fn set_revocation_date(&mut self, date: &Asn1TimeRef) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::X509_REVOKED_set_revocationDate(
                self.0.as_ptr(),
                date.as_ptr(),
            ))
        }
    }
}

unsafe fn clone_x509_crl(crl: *mut ffi::X509_CRL) -> *mut ffi::X509_CRL {
    unsafe { ffi::X509_CRL_up_ref(crl) };
    crl
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::X509_CRL;
    fn drop = ffi::X509_CRL_free;
    fn clone = clone_x509_crl;

    /// An X.509 certificate revocation list.
    pub struct X509Crl;
}

impl Stackable for X509Crl {
    type StackType = ffi::stack_st_X509_CRL;
}

impl X509Crl {
    /// Returns a new CRL builder.
    pub fn builder() -> Result<X509CrlBuilder, ErrorStack> {
        X509CrlBuilder::new()
    }

    from_pem! {
        /// Deserializes a PEM-encoded X.509 certificate revocation list.
        #[corresponds(PEM_read_bio_X509_CRL)]
        from_pem,
        X509Crl,
        ffi::PEM_read_bio_X509_CRL
    }

    from_der! {
        /// Deserializes a DER-encoded X.509 certificate revocation list.
        #[corresponds(d2i_X509_CRL)]
        from_der,
        X509Crl,
        ffi::d2i_X509_CRL,
        ::std::os::raw::c_long
    }
}

impl X509CrlRef {
    fn ensure_revoked_sorted(&self) -> Result<(), ErrorStack> {
        static COFFEE: FallibleOnceLock<Asn1Integer> = FallibleOnceLock::new();

        let serial = COFFEE.get_or_try_init(|| unsafe {
            let serial = Asn1Integer::from_ptr(cvt_p(ffi::ASN1_INTEGER_new())?);
            cvt(ffi::ASN1_INTEGER_set_uint64(serial.as_ptr(), 0xC0FFEE))?;
            Ok(serial)
        })?;

        unsafe {
            let mut ignored = ptr::null_mut();
            ffi::X509_CRL_get0_by_serial(self.as_ptr(), &mut ignored, serial.as_ptr());
        }
        Ok(())
    }

    /// Returns the CRL version.
    ///
    /// The value is zero-indexed, so a version 2 CRL returns `1`.
    #[corresponds(X509_CRL_get_version)]
    #[must_use]
    pub fn version(&self) -> i32 {
        unsafe { ffi::X509_CRL_get_version(self.as_ptr()) as i32 }
    }

    /// Returns the CRL's last update time.
    #[corresponds(X509_CRL_get0_lastUpdate)]
    #[must_use]
    pub fn last_update(&self) -> Option<&Asn1TimeRef> {
        unsafe { Asn1TimeRef::from_const_ptr_opt(ffi::X509_CRL_get0_lastUpdate(self.as_ptr())) }
    }

    /// Returns the CRL's next update time.
    #[corresponds(X509_CRL_get0_nextUpdate)]
    #[must_use]
    pub fn next_update(&self) -> Option<&Asn1TimeRef> {
        unsafe { Asn1TimeRef::from_const_ptr_opt(ffi::X509_CRL_get0_nextUpdate(self.as_ptr())) }
    }

    /// Returns the CRL's issuer name.
    #[corresponds(X509_CRL_get_issuer)]
    #[must_use]
    pub fn issuer_name(&self) -> &X509NameRef {
        unsafe {
            X509NameRef::from_const_ptr_opt(ffi::X509_CRL_get_issuer(self.as_ptr()))
                .expect("CRL issuer name must not be null")
        }
    }

    /// Returns the CRL's extensions.
    #[corresponds(X509_CRL_get0_extensions)]
    #[must_use]
    pub fn extensions(&self) -> Option<&StackRef<X509Extension>> {
        unsafe {
            StackRef::<X509Extension>::from_const_ptr_opt(ffi::X509_CRL_get0_extensions(
                self.as_ptr(),
            ))
        }
    }

    /// Returns the revoked certificate entries, sorted by serial number.
    #[corresponds(X509_CRL_get_REVOKED)]
    pub fn revoked(&self) -> Result<Option<&StackRef<X509Revoked>>, ErrorStack> {
        self.ensure_revoked_sorted()?;
        unsafe {
            Ok(StackRef::<X509Revoked>::from_const_ptr_opt(
                ffi::X509_CRL_get_REVOKED(self.as_ptr()),
            ))
        }
    }

    // openssl-rust compat
    #[doc(hidden)]
    pub fn get_revoked(&self) -> Option<&StackRef<X509Revoked>> {
        self.revoked().ok()?
    }

    /// Returns the CRL's signature and signature algorithm.
    #[corresponds(X509_CRL_get0_signature)]
    #[must_use]
    pub fn signature(&self) -> (&Asn1BitStringRef, &X509AlgorithmRef) {
        unsafe {
            let mut signature = ptr::null();
            let mut algorithm = ptr::null();
            ffi::X509_CRL_get0_signature(self.as_ptr(), &mut signature, &mut algorithm);
            (
                Asn1BitStringRef::from_const_ptr_opt(signature)
                    .expect("CRL signature must not be null"),
                X509AlgorithmRef::from_const_ptr_opt(algorithm)
                    .expect("CRL signature algorithm must not be null"),
            )
        }
    }

    /// Returns a digest of the DER representation of the CRL.
    #[corresponds(X509_CRL_digest)]
    pub fn digest(&self, hash_type: MessageDigest) -> Result<DigestBytes, ErrorStack> {
        self.ensure_revoked_sorted()?;
        unsafe {
            let mut digest = DigestBytes {
                buf: [0; ffi::EVP_MAX_MD_SIZE as usize],
                len: ffi::EVP_MAX_MD_SIZE as usize,
            };
            let mut len = try_int(ffi::EVP_MAX_MD_SIZE)?;
            cvt(ffi::X509_CRL_digest(
                self.as_ptr(),
                hash_type.as_ptr(),
                digest.buf.as_mut_ptr(),
                &mut len,
            ))?;
            digest.len = try_int(len)?;
            Ok(digest)
        }
    }

    /// Checks whether the CRL was signed with the given public key.
    ///
    /// This checks only the signature, not certificate chain validity.
    #[corresponds(X509_CRL_verify)]
    pub fn verify<T>(&self, key: &PKeyRef<T>) -> Result<bool, ErrorStack>
    where
        T: HasPublic,
    {
        self.ensure_revoked_sorted()?;
        unsafe { cvt_n(ffi::X509_CRL_verify(self.as_ptr(), key.as_ptr())).map(|n| n != 0) }
    }

    /// Serializes the CRL to PEM.
    #[corresponds(PEM_write_bio_X509_CRL)]
    pub fn to_pem(&self) -> Result<Vec<u8>, ErrorStack> {
        self.ensure_revoked_sorted()?;
        unsafe {
            let bio = MemBio::new()?;
            cvt(ffi::PEM_write_bio_X509_CRL(bio.as_ptr(), self.as_ptr()))?;
            Ok(bio.get_buf().to_owned())
        }
    }

    /// Serializes the CRL to DER.
    #[corresponds(i2d_X509_CRL)]
    pub fn to_der(&self) -> Result<Vec<u8>, ErrorStack> {
        self.ensure_revoked_sorted()?;
        unsafe {
            let len = cvt_nz(ffi::i2d_X509_CRL(self.as_ptr(), ptr::null_mut()))?;
            let mut buf = vec![0; len.get()];
            cvt(ffi::i2d_X509_CRL(self.as_ptr(), &mut buf.as_mut_ptr()))?;
            Ok(buf)
        }
    }
}

impl fmt::Debug for X509CrlRef {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        let mut debug = formatter.debug_struct("X509Crl");
        debug.field("version", &self.version());
        debug.field("issuer_name", self.issuer_name());
        debug.field("signature_algorithm", &self.signature().1.object());
        if let Some(last_update) = self.last_update() {
            debug.field("last_update", last_update);
        }
        if let Some(next_update) = self.next_update() {
            debug.field("next_update", next_update);
        }
        if let Ok(Some(revoked)) = self.revoked() {
            debug.field("revoked", &revoked);
        }
        debug.finish()
    }
}

impl fmt::Debug for X509Crl {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        X509CrlRef::fmt(self, formatter)
    }
}

/// A builder for an [`X509Crl`].
pub struct X509CrlBuilder(X509Crl);

impl X509CrlBuilder {
    /// Creates a new builder.
    #[corresponds(X509_CRL_new)]
    pub fn new() -> Result<Self, ErrorStack> {
        unsafe {
            ffi::init();
            cvt_p(ffi::X509_CRL_new()).map(|crl| Self(X509Crl::from_ptr(crl)))
        }
    }

    /// Appends an extension to the CRL.
    ///
    /// CRLs containing extensions must use version 2.
    #[corresponds(X509_CRL_add_ext)]
    pub fn append_extension(
        &mut self,
        extension: impl AsRef<X509ExtensionRef>,
    ) -> Result<(), ErrorStack> {
        let extension = extension.as_ref();
        unsafe {
            cvt(ffi::X509_CRL_add_ext(
                self.0.as_ptr(),
                extension.as_ptr(),
                -1,
            ))
        }
    }

    // openssl-rust compat
    #[doc(hidden)]
    pub fn append_extension2(&mut self, extension: &X509ExtensionRef) -> Result<(), ErrorStack> {
        self.append_extension(extension)
    }

    /// Signs the CRL with a private key.
    #[corresponds(X509_CRL_sign)]
    pub fn signed<T>(self, key: &PKeyRef<T>, hash: MessageDigest) -> Result<X509Crl, ErrorStack>
    where
        T: HasPrivate,
    {
        unsafe {
            cvt(ffi::X509_CRL_sign(
                self.0.as_ptr(),
                key.as_ptr(),
                hash.as_ptr(),
            ))?;
            let crl = cvt_p(ffi::X509_CRL_dup(self.0.as_ptr()))?;
            Ok(X509Crl::from_ptr(crl))
        }
    }

    /// Adds a revoked certificate entry to the CRL.
    ///
    /// If the entry contains extensions, the CRL must use version 2.
    #[corresponds(X509_CRL_add0_revoked)]
    pub fn add_revoked(&mut self, revoked: X509Revoked) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::X509_CRL_add0_revoked(
                self.0.as_ptr(),
                revoked.as_ptr(),
            ))?;
            mem::forget(revoked);
            Ok(())
        }
    }

    /// Sets the CRL issuer name.
    #[corresponds(X509_CRL_set_issuer_name)]
    pub fn set_issuer_name(&mut self, issuer_name: &X509NameRef) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::X509_CRL_set_issuer_name(
                self.0.as_ptr(),
                issuer_name.as_ptr(),
            ))
        }
    }

    /// Sets the CRL version.
    ///
    /// The value is zero-indexed, so a version 2 CRL must pass `1`.
    #[corresponds(X509_CRL_set_version)]
    pub fn set_version(&mut self, version: i32) -> Result<(), ErrorStack> {
        unsafe { cvt(ffi::X509_CRL_set_version(self.0.as_ptr(), version.into())) }
    }

    /// Sets the time when this CRL was issued.
    #[corresponds(X509_CRL_set1_lastUpdate)]
    pub fn set_last_update(&mut self, last_update: &Asn1TimeRef) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::X509_CRL_set1_lastUpdate(
                self.0.as_ptr(),
                last_update.as_ptr(),
            ))
        }
    }

    /// Sets the time when a newer CRL is expected.
    #[corresponds(X509_CRL_set1_nextUpdate)]
    pub fn set_next_update(&mut self, next_update: &Asn1TimeRef) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::X509_CRL_set1_nextUpdate(
                self.0.as_ptr(),
                next_update.as_ptr(),
            ))
        }
    }
}
