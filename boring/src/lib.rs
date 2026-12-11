//! Bindings to BoringSSL
//!
//! This crate provides a safe interface to the BoringSSL cryptography library.
//!
//! # Versioning
//!
//! ## Crate versioning
//!
//! The crate and all the related crates (FFI bindings, etc.) are released simultaneously and all
//! bumped to the same version disregard whether particular crate has any API changes or not.
//! However, semantic versioning guarantees still hold, as all the crate versions will be updated
//! based on the crate with most significant changes.
//!
//! ## BoringSSL version
//!
//! By default, the crate statically links against a pinned BoringSSL revision, vendored as a
//! submodule at `boring-sys/deps/boringssl`. The current pin is upstream tag `0.20261020.0`.
//! *Note*: any BoringSSL revision bumps will be released as a minor version update of all crates.
//!
//! # Compilation and linking options
//!
//! ## Environment variables
//!
//! This crate uses various environment variables to tweak how boring is built. The variables
//! are all prefixed by `BORING_BSSL_` for non-FIPS builds, and by `BORING_BSSL_FIPS_` for FIPS builds.
//!
//! ## Support for pre-built binaries or custom source
//!
//! While this crate can build BoringSSL on its own, you may want to provide pre-built binaries instead.
//! To do so, specify the environment variable `BORING_BSSL_PATH` or `BORING_BSSL_FIPS_PATH` with
//! the path to the binaries.
//!
//! You can also provide specific headers by setting `BORING_BSSL{,_FIPS}_INCLUDE_PATH`.
//!
//! _Notes_: The crate will look for headers in the`$BORING_BSSL{,_FIPS}_INCLUDE_PATH/openssl/`
//! folder, make sure to place your headers there.
//!
//! In alternative a different path for the BoringSSL source code directory can be specified by setting
//! `BORING_BSSL{,_FIPS}_SOURCE_PATH` which will automatically be compiled during the build process.
//!
//! _Warning_: When providing a different version of BoringSSL make sure to use a compatible one, the
//! crate relies on the presence of certain functions.
//!
//! ## FIPS 140-3
//!
//! Use the `fips` feature to enable building the BoringCrypto FIPS module in FIPS mode. The
//! vendored BoringSSL sources are the [update stream of a validated
//! module](https://github.com/google/boringssl/blob/main/crypto/fipsmodule/FIPS.md#update-stream).
//!
//! `boring-sys` comes with a test that FIPS is enabled/disabled depending on the feature flag. You can run it as follows:
//!
//! ```bash
//! $ cargo test --features fips fips::is_enabled
//! ```
//!
//! ## Linking current BoringSSL version with precompiled FIPS-validated module (`bcm.o`)
//!
//! It's possible to link latest supported version of BoringSSL with FIPS-validated crypto module
//! (`bcm.o`). To enable this compilation option one should enable `fips-link-precompiled`
//! compilation feature and provide a `BORING_BSSL_FIPS_PRECOMPILED_BCM_O` env variable with a path to the
//! precompiled FIPS-validated `bcm.o` module.
//!
//! Note that `BORING_BSSL_PRECOMPILED_BCM_O` is never used, as linking BoringSSL with precompiled non-FIPS
//! module is not supported.
//!
//! ## Linking with a C++ standard library
//!
//! Recent versions of boringssl require some C++ standard library features, so boring needs to link
//! with a STL implementation. This can be controlled using the BORING_BSSL_RUST_CPPLIB variable. If
//! no library is specified, libc++ is used on macOS and iOS whereas libstdc++ is used on other Unix
//! systems.
//!
//! # Optional patches
//!
//! ## Raw Public Key
//!
//! The crate can be compiled with [RawPublicKey](https://datatracker.ietf.org/doc/html/rfc7250)
//! support by turning on `rpk` compilation feature.
//!
//! ## Post-quantum cryptography
//!
//! Upstream BoringSSL now supports and enables `X25519MLKEM768`, the recommended
//! post-quantum key agreement from RFC 10024, by default.  The `pq-experimental`
//! feature is a no-op kept only for backwards compatibility.
//!
//! We patch BoringSSL to additionally support these key agreements, they will be removed in the
//! future:
//!
//! - `X25519Kyber768Draft00`, under codepoint `0x6399`. This is the pre-standard predecessor of
//!   `X25519MLKEM768`. Not recommended; it's being phased out.
//! - `P256Kyber768Draft00`, under codepoint `0xfe32`, which uses P-256 as the classical part.
//!   In the past we needed this for compliance reasons. Not recommended; it's being phased out.
//!
//! Upstream BoringSSL supports ML-DSA for authentication in TLS 1.3, but only enables it for
//! servers by default. We patch BoringSSL to enable ML-DSA for clients by default as well, and
//! enable ML-DSA for both in the fips202205 and fips202609 compliance profiles.

#[macro_use]
extern crate bitflags;
#[macro_use]
extern crate foreign_types;
extern crate boring_sys as ffi;
#[cfg(test)]
extern crate hex;

use std::ffi::{c_int, c_long, c_void};
use std::num::NonZeroUsize;

#[doc(inline)]
pub use crate::ffi::init;

use crate::error::ErrorStack;

#[macro_use]
mod macros;

mod bio;
mod cbb;
pub mod crypto_buffer;
#[macro_use]
mod util;
pub mod aead;
pub mod aes;
pub mod asn1;
pub mod base64;
pub mod bn;
pub mod conf;
pub mod derive;
pub mod dh;
pub mod dsa;
pub mod ec;
pub mod ecdsa;
pub mod error;
pub mod ex_data;
pub mod fips;
pub mod hash;
pub mod hkdf;
pub mod hmac;
pub mod hpke;
pub mod memcmp;
#[cfg(feature = "mldsa")]
pub mod mldsa;
#[cfg(feature = "mlkem")]
pub mod mlkem;
pub mod nid;
pub mod pkcs12;
pub mod pkcs5;
pub mod pkey;
#[cfg(feature = "prf")]
pub mod prf;
pub mod rand;
pub mod rsa;
pub mod sha;
pub mod sign;
#[cfg(feature = "slhdsa")]
pub mod slhdsa;
pub mod srtp;
pub mod ssl;
pub mod stack;
pub mod string;
pub mod symm;
pub mod version;
pub mod x509;

fn cvt_p<T>(r: *mut T) -> Result<*mut T, ErrorStack> {
    if r.is_null() {
        Err(ErrorStack::get())
    } else {
        Ok(r)
    }
}

fn cvt_0(r: usize) -> Result<(), ErrorStack> {
    if r == 0 {
        Err(ErrorStack::get())
    } else {
        Ok(())
    }
}

fn cvt_0i(r: c_int) -> Result<(), ErrorStack> {
    if r == 0 {
        Err(ErrorStack::get())
    } else {
        Ok(())
    }
}

fn cvt(r: c_int) -> Result<(), ErrorStack> {
    if r <= 0 {
        Err(ErrorStack::get())
    } else {
        Ok(())
    }
}

fn cvt_nz(r: c_int) -> Result<NonZeroUsize, ErrorStack> {
    usize::try_from(r)
        .ok()
        .and_then(NonZeroUsize::new)
        .ok_or_else(ErrorStack::get)
}

fn cvt_n(r: c_int) -> Result<c_int, ErrorStack> {
    if r < 0 {
        Err(ErrorStack::get())
    } else {
        Ok(r)
    }
}

unsafe fn try_slice<'a, T: Sized + 'static, L: TryInto<usize> + Copy + 'static>(
    ptr: *const T,
    len_in_items: L,
) -> Option<&'a [T]> {
    safe_slice_size::<T, L>(len_in_items)
        .filter(|_| !ptr.is_null())
        .map(|len| {
            // C/C++ may assume the pointer can be anything if it's not dereferenced, which isn't true in Rust
            if len > 0 {
                std::slice::from_raw_parts(ptr, len)
            } else {
                &[]
            }
        })
}

unsafe fn try_slice_mut<'a, T: Sized + 'static, L: TryInto<usize> + Copy + 'static>(
    ptr: *mut T,
    len_in_items: L,
) -> Result<&'a mut [T], ErrorStack> {
    safe_slice_size::<T, L>(len_in_items)
        .filter(|_| !ptr.is_null())
        .map(|len| {
            if len > 0 {
                std::slice::from_raw_parts_mut(ptr, len)
            } else {
                &mut []
            }
        })
        .ok_or_else(|| ErrorStack::internal_error_str("invalid slice"))
}

fn safe_slice_size<T: Sized, L: TryInto<usize>>(len_in_items: L) -> Option<usize> {
    let len = len_in_items.try_into().ok()?;
    // it's UB to have larger allocation size in Rust
    if len.checked_mul(size_of::<T>())? < isize::MAX as usize {
        Some(len)
    } else {
        None
    }
}

fn try_int<F, T>(from: F) -> Result<T, ErrorStack>
where
    F: TryInto<T> + Send + Sync + Copy + 'static,
    T: Send + Sync + Copy + 'static,
{
    from.try_into()
        .map_err(|_| ErrorStack::internal_error_str("int overflow"))
}

unsafe extern "C" fn free_data_box<T>(
    _parent: *mut c_void,
    ptr: *mut c_void,
    _ad: *mut ffi::CRYPTO_EX_DATA,
    _idx: c_int,
    _argl: c_long,
    _argp: *mut c_void,
) {
    if !ptr.is_null() {
        unsafe {
            drop(Box::<T>::from_raw(ptr.cast::<T>()));
        }
    }
}
