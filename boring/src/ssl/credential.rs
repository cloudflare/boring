use crate::crypto_buffer::{CryptoBuffer, CryptoBufferRef};
use crate::error::ErrorStack;
use crate::ex_data::Index;
use crate::pkey::{PKeyRef, Private};
use crate::ssl::callbacks;
use crate::ssl::{PrivateKeyMethod, SslRef, SslSignatureAlgorithm};
use crate::{cvt, cvt_0i, cvt_n, cvt_p};
use crate::{ffi, free_data_box};
use foreign_types::{ForeignType, ForeignTypeRef};
use openssl_macros::corresponds;
use std::any::TypeId;
use std::collections::HashMap;
use std::ffi::{c_int, c_void};
use std::mem;
use std::ptr;
use std::sync::{LazyLock, Mutex};

static SSL_CREDENTIAL_INDEXES: LazyLock<Mutex<HashMap<TypeId, c_int>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

foreign_type_and_impl_send_sync! {
    type CType = ffi::SSL_CREDENTIAL;
    fn drop = ffi::SSL_CREDENTIAL_free;
    fn clone = clone_ssl_credential;

    /// A credential.
    pub struct SslCredential;
}

unsafe fn clone_ssl_credential(credential: *mut ffi::SSL_CREDENTIAL) -> *mut ffi::SSL_CREDENTIAL {
    unsafe { ffi::SSL_CREDENTIAL_up_ref(credential) };
    credential
}

impl SslCredential {
    /// Creates an empty X.509 credential.
    #[corresponds(SSL_CREDENTIAL_new_x509)]
    pub fn new_x509() -> Result<SslCredentialBuilder, ErrorStack> {
        unsafe {
            Ok(SslCredentialBuilder(Self::from_ptr(cvt_p(
                ffi::SSL_CREDENTIAL_new_x509(),
            )?)))
        }
    }

    /// Create a credential suitable for a handshake using a raw public key.
    #[corresponds(SSL_CREDENTIAL_new_raw_public_key_empty)]
    #[cfg(feature = "rpk")]
    pub fn new_raw_public_key() -> Result<SslCredentialBuilder, ErrorStack> {
        unsafe {
            Ok(SslCredentialBuilder(Self::from_ptr(cvt_p(
                ffi::SSL_CREDENTIAL_new_raw_public_key_empty(),
            )?)))
        }
    }

    /// Returns a new extra data index.
    ///
    /// Each invocation of this function is guaranteed to return a distinct index. These can be used
    /// to store data in the context that can be retrieved later by callbacks, for example.
    #[corresponds(SSL_C_get_ex_new_index)]
    pub fn new_ex_index<T>() -> Result<Index<Self, T>, ErrorStack>
    where
        T: 'static + Sync + Send,
    {
        unsafe {
            ffi::init();
            let idx = cvt_n(get_new_ssl_credential_idx(Some(free_data_box::<T>)))?;
            Ok(Index::from_raw(idx))
        }
    }

    // FIXME should return a result?
    pub(crate) fn cached_ex_index<T>() -> Index<Self, T>
    where
        T: 'static + Sync + Send,
    {
        unsafe {
            let idx = *SSL_CREDENTIAL_INDEXES
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(TypeId::of::<T>())
                .or_insert_with(|| Self::new_ex_index::<T>().unwrap().as_raw());
            Index::from_raw(idx)
        }
    }
}

impl SslCredentialRef {
    /// Returns whether this credential has all required properties configured.
    #[corresponds(SSL_CREDENTIAL_is_complete)]
    #[must_use]
    pub fn is_complete(&self) -> bool {
        unsafe { ffi::SSL_CREDENTIAL_is_complete(self.as_ptr()) != 0 }
    }

    /// Returns a reference to the extra data at the specified index.
    #[corresponds(SSL_CREDENTIAL_get_ex_data)]
    #[must_use]
    pub fn ex_data<T>(&self, index: Index<SslCredential, T>) -> Option<&T> {
        unsafe {
            let data = ffi::SSL_CREDENTIAL_get_ex_data(self.as_ptr(), index.as_raw());
            if data.is_null() {
                None
            } else {
                Some(&*(data as *const T))
            }
        }
    }

    // Unsafe because SSL contexts are not guaranteed to be unique, we call
    // this only from SslCredentialBuilder.
    #[corresponds(SSL_CREDENTIAL_get_ex_data)]
    pub(crate) unsafe fn ex_data_mut<T>(
        &mut self,
        index: Index<SslCredential, T>,
    ) -> Option<&mut T> {
        let data = ffi::SSL_CREDENTIAL_get_ex_data(self.as_ptr(), index.as_raw());
        if data.is_null() {
            None
        } else {
            Some(&mut *data.cast::<T>())
        }
    }

    // Unsafe because SSL contexts are not guaranteed to be unique, we call
    // this only from SslCredentialBuilder.
    #[corresponds(SSL_CREDENTIAL_set_ex_data)]
    pub(crate) unsafe fn replace_ex_data<T>(
        &mut self,
        index: Index<SslCredential, T>,
        data: T,
    ) -> Option<T> {
        if let Some(old) = self.ex_data_mut(index) {
            return Some(mem::replace(old, data));
        }

        unsafe {
            let data = Box::into_raw(Box::new(data)).cast::<c_void>();
            ffi::SSL_CREDENTIAL_set_ex_data(self.as_ptr(), index.as_raw(), data);
        }

        None
    }
}

/// A builder for [`SslCredential`]
pub struct SslCredentialBuilder(SslCredential);

impl SslCredentialBuilder {
    pub(crate) fn as_ptr(&self) -> *mut ffi::SSL_CREDENTIAL {
        self.0.as_ptr()
    }

    /// Returns whether this credential has all required properties configured.
    #[corresponds(SSL_CREDENTIAL_is_complete)]
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.0.is_complete()
    }

    /// Sets or overwrites the extra data at the specified index.
    ///
    /// This can be used to provide data to callbacks registered with the context. Use the
    /// `SslCredential::new_ex_index` method to create an `Index`.
    ///
    /// Any previous value will be returned and replaced by the new one.
    #[corresponds(SSL_CREDENTIAL_set_ex_data)]
    pub fn replace_ex_data<T>(&mut self, index: Index<SslCredential, T>, data: T) -> Option<T> {
        unsafe { self.0.replace_ex_data(index, data) }
    }

    // Sets the private key of the credential.
    #[corresponds(SSL_CREDENTIAL_set1_private_key)]
    pub fn set_private_key(&mut self, private_key: &PKeyRef<Private>) -> Result<(), ErrorStack> {
        unsafe {
            cvt_0i(ffi::SSL_CREDENTIAL_set1_private_key(
                self.0.as_ptr(),
                private_key.as_ptr(),
            ))
            .map(|_| ())
        }
    }

    /// Sets the signature algorithms used when signing with this credential's private key.
    #[corresponds(SSL_CREDENTIAL_set1_signing_algorithm_prefs)]
    pub fn set_signing_algorithm_prefs(
        &mut self,
        prefs: &[SslSignatureAlgorithm],
    ) -> Result<(), ErrorStack> {
        unsafe {
            cvt_0i(ffi::SSL_CREDENTIAL_set1_signing_algorithm_prefs(
                self.0.as_ptr(),
                prefs.as_ptr().cast(),
                prefs.len(),
            ))
            .map(|_| ())
        }
    }

    /// Configures a custom private key method on the credential.
    ///
    /// See [`PrivateKeyMethod`] for more details.
    #[corresponds(SSL_CREDENTIAL_set_private_key_method)]
    pub fn set_private_key_method<M>(&mut self, method: M) -> Result<(), ErrorStack>
    where
        M: PrivateKeyMethod,
    {
        struct CredentialPrivateKeyMethodSource;

        impl callbacks::PrivateKeyMethodSource for CredentialPrivateKeyMethodSource {
            type Owner = SslCredential;

            fn get_owner(ssl: &SslRef) -> Option<Self::Owner> {
                Some(ssl.selected_credential()?.to_owned())
            }

            fn get_callback<M>(owner: &Self::Owner) -> Option<&M>
            where
                M: PrivateKeyMethod,
            {
                owner.ex_data(SslCredential::cached_ex_index::<M>())
            }
        }

        let table: &'static _ = &ffi::SSL_PRIVATE_KEY_METHOD {
            sign: Some(callbacks::raw_sign::<M, CredentialPrivateKeyMethodSource>),
            decrypt: Some(callbacks::raw_decrypt::<M, CredentialPrivateKeyMethodSource>),
            complete: Some(callbacks::raw_complete::<M, CredentialPrivateKeyMethodSource>),
        };

        unsafe {
            self.replace_ex_data(SslCredential::cached_ex_index::<M>(), method);

            cvt_0i(ffi::SSL_CREDENTIAL_set_private_key_method(
                self.0.as_ptr(),
                table,
            ))
            .map(|_| ())
        }
    }

    /// Sets the credential's certificate chain, starting with the leaf certificate.
    #[corresponds(SSL_CREDENTIAL_set1_cert_chain)]
    pub fn set_cert_chain(&mut self, certs: &[CryptoBuffer]) -> Result<(), ErrorStack> {
        // SAFETY: `CryptoBuffer` is `#[repr(transparent)]` over `NonNull<ffi::CRYPTO_BUFFER>`,
        // so `&[CryptoBuffer]` has the same layout as `CRYPTO_BUFFER *const *`.
        unsafe {
            cvt(ffi::SSL_CREDENTIAL_set1_cert_chain(
                self.0.as_ptr(),
                certs.as_ptr().cast(),
                certs.len(),
            ))
        }
    }

    /// Sets or clears the credential's stapled OCSP response.
    #[corresponds(SSL_CREDENTIAL_set1_ocsp_response)]
    pub fn set_ocsp_response(&mut self, ocsp: Option<&CryptoBufferRef>) -> Result<(), ErrorStack> {
        let ocsp_ptr = ocsp.map_or(ptr::null(), |buffer| buffer.as_ptr().cast_const());
        unsafe {
            cvt(ffi::SSL_CREDENTIAL_set1_ocsp_response(
                self.0.as_ptr(),
                ocsp_ptr,
            ))
        }
    }

    /// Sets the credential's session ID context to partition session resumption.
    #[corresponds(SSL_CREDENTIAL_set1_session_id_context)]
    pub fn set_session_id_context(&mut self, sid_ctx: &[u8]) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::SSL_CREDENTIAL_set1_session_id_context(
                self.0.as_ptr(),
                sid_ctx.as_ptr(),
                sid_ctx.len(),
            ))
        }
    }

    /// Sets the SPKI of the raw public key credential.
    ///
    /// If `spki` is `None`, the SPKI is extracted from the credential's private key.
    #[corresponds(SSL_CREDENTIAL_set1_spki)]
    #[cfg(feature = "rpk")]
    pub fn set_spki_bytes(&mut self, spki: Option<&[u8]>) -> Result<(), ErrorStack> {
        let spki = spki.map(CryptoBuffer::copy_from_slice).transpose()?;
        let spki = spki.as_ref().map_or(ptr::null_mut(), ForeignType::as_ptr);

        unsafe { cvt_0i(ffi::SSL_CREDENTIAL_set1_spki(self.0.as_ptr(), spki)).map(|_| ()) }
    }

    #[must_use]
    pub fn build(self) -> SslCredential {
        self.0
    }
}

unsafe fn get_new_ssl_credential_idx(f: ffi::CRYPTO_EX_free) -> c_int {
    ffi::SSL_CREDENTIAL_get_ex_new_index(0, ptr::null_mut(), ptr::null_mut(), None, f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_buffer::CryptoBuffer;
    use crate::ec::{EcGroup, EcKey};
    use crate::nid::Nid;
    use crate::pkey::PKey;
    use crate::ssl::{BorrowedSctList, BufferedSctList};
    use crate::x509::X509;

    static TEST_CERT_PEM: &[u8] = include_bytes!("test/cert.pem");
    static TEST_KEY_PEM: &[u8] = include_bytes!("../../test/key.pem");

    fn generate_key() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = EcKey::generate(&group).unwrap();
        PKey::from_ec_key(ec_key).unwrap()
    }

    fn test_leaf_der() -> CryptoBuffer {
        let cert = X509::from_pem(TEST_CERT_PEM).unwrap();
        CryptoBuffer::copy_from_slice(&cert.to_der().unwrap()).unwrap()
    }

    fn test_private_key() -> PKey<Private> {
        PKey::private_key_from_pem(TEST_KEY_PEM).unwrap()
    }

    #[cfg(feature = "rpk")]
    fn spki_from_pkey(pkey: &PKey<Private>) -> Vec<u8> {
        pkey.public_key_to_der().unwrap()
    }

    #[test]
    fn x509_builder_completeness() {
        let leaf = test_leaf_der();
        let key = test_private_key();

        let mut builder = SslCredential::new_x509().unwrap();
        assert!(!builder.is_complete());

        builder.set_cert_chain(&[leaf]).unwrap();
        assert!(!builder.is_complete());

        builder.set_private_key(&key).unwrap();
        assert!(builder.is_complete());

        let credential = builder.build();
        assert!(credential.is_complete());
    }

    #[test]
    fn x509_set_cert_chain_rejects_empty_invalid_and_mismatched_key() {
        let leaf = test_leaf_der();
        let invalid = CryptoBuffer::copy_from_slice(b"not a der cert").unwrap();
        let wrong_key = generate_key();

        let mut builder = SslCredential::new_x509().unwrap();
        assert!(builder.set_cert_chain(&[]).is_err());
        assert!(builder.set_cert_chain(&[invalid]).is_err());

        builder.set_private_key(&wrong_key).unwrap();
        assert!(builder.set_cert_chain(&[leaf]).is_err());
    }

    #[test]
    fn x509_ocsp_sct_and_session_id_context() {
        let ocsp = CryptoBuffer::copy_from_slice(b"mock-ocsp").unwrap();
        let valid_scts = BufferedSctList::new(&[b"sct-1".as_slice()]).unwrap();
        let invalid_scts = BorrowedSctList::from_bytes_unchecked(&[0, 0])
            .to_buffered()
            .unwrap();

        let mut builder = SslCredential::new_x509().unwrap();
        builder.set_ocsp_response(Some(&ocsp)).unwrap();
        builder.set_ocsp_response(None).unwrap();
        builder.set_signed_cert_timestamp_list(&valid_scts).unwrap();
        assert!(builder
            .set_signed_cert_timestamp_list(&invalid_scts)
            .is_err());

        builder.set_session_id_context(b"ctx-1").unwrap();
        builder.set_session_id_context(&[]).unwrap();
        assert!(builder.set_session_id_context(&[b'x'; 33]).is_err());
    }

    #[cfg(feature = "rpk")]
    #[test]
    fn rpk_rejects_x509_setters() {
        let leaf = test_leaf_der();
        let ocsp = CryptoBuffer::copy_from_slice(b"mock-ocsp").unwrap();
        let scts = BufferedSctList::new(&[b"sct-1".as_slice()]).unwrap();

        let mut builder = SslCredential::new_raw_public_key().unwrap();
        assert!(builder.set_cert_chain(&[leaf]).is_err());
        assert!(builder.set_ocsp_response(Some(&ocsp)).is_err());
        assert!(builder.set_ocsp_response(None).is_err());
        assert!(builder.set_signed_cert_timestamp_list(&scts).is_err());
    }

    #[cfg(feature = "rpk")]
    #[test]
    fn set_spki_bytes_none_derives_from_private_key() {
        let key = generate_key();

        let mut cred = SslCredential::new_raw_public_key().unwrap();
        cred.set_private_key(&key).unwrap();
        // With a private key set, passing `None` should succeed and derive the
        // SPKI from the private key.
        cred.set_spki_bytes(None).unwrap();
    }

    #[cfg(feature = "rpk")]
    #[test]
    fn set_signing_algorithm_prefs() {
        let key = generate_key();
        let mut cred = SslCredential::new_raw_public_key().unwrap();
        cred.set_private_key(&key).unwrap();
        cred.set_signing_algorithm_prefs(&[SslSignatureAlgorithm::ECDSA_SECP256R1_SHA256])
            .unwrap();
    }

    #[cfg(feature = "rpk")]
    #[test]
    fn set_spki_bytes_none_without_private_key_fails() {
        let mut cred = SslCredential::new_raw_public_key().unwrap();
        // Without a private key, passing `None` should return an error.
        let err = cred.set_spki_bytes(None).unwrap_err();
        assert!(!err.errors().is_empty());
    }

    #[cfg(feature = "rpk")]
    #[test]
    fn set_spki_bytes_some_matching_private_key_succeeds() {
        let key = generate_key();
        let spki = spki_from_pkey(&key);

        let mut cred = SslCredential::new_raw_public_key().unwrap();
        cred.set_private_key(&key).unwrap();
        cred.set_spki_bytes(Some(&spki)).unwrap();
    }

    #[cfg(feature = "rpk")]
    #[test]
    fn set_spki_bytes_some_mismatched_private_key_fails() {
        let key = generate_key();
        let other_key = generate_key();
        let wrong_spki = spki_from_pkey(&other_key);

        let mut cred = SslCredential::new_raw_public_key().unwrap();
        cred.set_private_key(&key).unwrap();
        // The public key derived from `wrong_spki` does not match the
        // configured private key, so this must fail.
        let err = cred.set_spki_bytes(Some(&wrong_spki)).unwrap_err();
        assert!(!err.errors().is_empty());
    }
}
