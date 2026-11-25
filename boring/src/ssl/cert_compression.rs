use super::{SslContextBuilder, SslContextOwnership, SslRef};
use crate::error::ErrorStack;
use crate::ffi;
use foreign_types::ForeignTypeRef;
use openssl_macros::corresponds;
use std::io::{self, Write};
use std::mem;
use std::ptr::{self, NonNull};
use std::slice;

// IANA assigned identifier of compression algorithm. See https://www.rfc-editor.org/rfc/rfc8879.html#name-compression-algorithms
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct CertificateCompressionAlgorithm(pub(super) u16);

impl CertificateCompressionAlgorithm {
    pub const ZLIB: Self = Self(ffi::TLSEXT_cert_compression_zlib as u16);

    pub const BROTLI: Self = Self(ffi::TLSEXT_cert_compression_brotli as u16);
}

/// Describes certificate compression algorithm. Implementation MUST implement transformation at least in one direction.
pub trait CertificateCompressor: Send + Sync + 'static {
    /// An IANA assigned identifier of compression algorithm
    const ALGORITHM: CertificateCompressionAlgorithm;

    /// Indicates if compressor support compression
    const CAN_COMPRESS: bool;

    /// Indicates if compressor support decompression
    const CAN_DECOMPRESS: bool;

    /// Perform compression of `input` buffer and write compressed data to `output`.
    #[allow(unused_variables)]
    fn compress<W>(&self, input: &[u8], output: &mut W) -> io::Result<()>
    where
        W: Write,
    {
        Err(io::Error::other("not implemented"))
    }

    /// Perform decompression of `input` buffer and write compressed data to `output`.
    #[allow(unused_variables)]
    fn decompress<W>(&self, input: &[u8], output: &mut W) -> io::Result<()>
    where
        W: Write,
    {
        Err(io::Error::other("not implemented"))
    }
}

pub(super) trait DynCertificateCompressor: Send + Sync {
    fn compress(&self, input: &[u8], output: &mut dyn Write) -> io::Result<()>;
    fn decompress(&self, input: &[u8], output: &mut dyn Write) -> io::Result<()>;
}

impl<C: CertificateCompressor> DynCertificateCompressor for C {
    fn compress(&self, input: &[u8], mut output: &mut dyn Write) -> io::Result<()> {
        self.compress(input, &mut output)
    }

    fn decompress(&self, input: &[u8], mut output: &mut dyn Write) -> io::Result<()> {
        self.decompress(input, &mut output)
    }
}

impl SslContextOwnership {
    fn certificate_compressor_index(algorithm: CertificateCompressionAlgorithm) -> usize {
        usize::from(algorithm.0)
            .checked_sub(1)
            .filter(|&index| index < 2)
            .expect("BUG: unsupported certificate compression algorithm")
    }

    fn insert_certificate_compressor<C: CertificateCompressor>(&mut self, compressor: C) {
        let index = Self::certificate_compressor_index(C::ALGORITHM);
        self.certificate_compressors
            .get_or_insert_with(|| Box::new([None, None]))[index] = Some(Box::new(compressor));
    }

    fn certificate_compressor(
        &self,
        algorithm: CertificateCompressionAlgorithm,
    ) -> Option<&dyn DynCertificateCompressor> {
        let index = Self::certificate_compressor_index(algorithm);
        self.certificate_compressors.as_ref()?[index].as_deref()
    }
}

impl SslContextBuilder {
    /// Registers a certificate compression algorithm.
    ///
    /// [`SSL_CTX_add_cert_compression_alg`]: https://commondatastorage.googleapis.com/chromium-boringssl-docs/ssl.h.html#SSL_CTX_add_cert_compression_alg
    #[corresponds(SSL_CTX_add_cert_compression_alg)]
    pub fn add_certificate_compression_algorithm<C>(
        &mut self,
        compressor: C,
    ) -> Result<(), ErrorStack>
    where
        C: CertificateCompressor,
    {
        const {
            assert!(C::CAN_COMPRESS || C::CAN_DECOMPRESS, "Either compression or decompression must be supported for algorithm to be registered");
        };
        let success = unsafe {
            ffi::SSL_CTX_add_cert_compression_alg(
                self.as_ptr(),
                C::ALGORITHM.0,
                const {
                    if C::CAN_COMPRESS {
                        Some(raw_ssl_cert_compress::<C>)
                    } else {
                        None
                    }
                },
                const {
                    if C::CAN_DECOMPRESS {
                        Some(raw_ssl_cert_decompress::<C>)
                    } else {
                        None
                    }
                },
            ) == 1
        };
        if !success {
            return Err(ErrorStack::get());
        }
        self.try_ownership_mut()
            .expect("failed to initialize SSL context ownership state")
            .insert_certificate_compressor(compressor);
        Ok(())
    }
}

unsafe extern "C" fn raw_ssl_cert_compress<C>(
    ssl: *mut ffi::SSL,
    out: *mut ffi::CBB,
    input: *const u8,
    input_len: usize,
) -> ::std::os::raw::c_int
where
    C: CertificateCompressor,
{
    const {
        assert!(C::CAN_COMPRESS);
    }

    // SAFETY: boring provides valid inputs.
    let ssl = unsafe { SslRef::from_ptr_mut(ssl) };

    let ssl_context = ssl.ssl_context();
    let compressor = ssl_context
        .ownership()
        .and_then(|ownership| ownership.certificate_compressor(C::ALGORITHM))
        .expect("BUG: certificate compression missed");

    // SAFETY: BoringSSL passes a span backed by the certificate message.
    let input_slice = unsafe { slice::from_raw_parts(input, input_len) };
    let mut writer = CryptoByteBuilder::from_ptr(out);
    if compressor.compress(input_slice, &mut writer).is_err() {
        return 0;
    }

    1
}

unsafe extern "C" fn raw_ssl_cert_decompress<C>(
    ssl: *mut ffi::SSL,
    out: *mut *mut ffi::CRYPTO_BUFFER,
    uncompressed_len: usize,
    input: *const u8,
    input_len: usize,
) -> ::std::os::raw::c_int
where
    C: CertificateCompressor,
{
    const {
        assert!(C::CAN_DECOMPRESS);
    }

    // SAFETY: boring provides valid inputs.
    let ssl = unsafe { SslRef::from_ptr_mut(ssl) };

    let ssl_context = ssl.ssl_context();
    let compressor = ssl_context
        .ownership()
        .and_then(|ownership| ownership.certificate_compressor(C::ALGORITHM))
        .expect("BUG: certificate compression missed");

    let Ok(mut decompression_buffer) = CryptoBufferBuilder::with_capacity(uncompressed_len) else {
        return 0;
    };

    // SAFETY: BoringSSL passes a span backed by the compressed certificate message.
    let input_slice = unsafe { slice::from_raw_parts(input, input_len) };

    if compressor
        .decompress(input_slice, decompression_buffer.as_writer())
        .is_err()
    {
        return 0;
    }

    let Ok(crypto_buffer) = decompression_buffer.build() else {
        return 0;
    };

    unsafe { *out = crypto_buffer };
    1
}

struct CryptoByteBuilder<'a>(*mut ffi::CBB, std::marker::PhantomData<&'a [u8]>);

impl CryptoByteBuilder<'_> {
    fn from_ptr(ptr: *mut ffi::CBB) -> Self {
        Self(ptr, Default::default())
    }
}

impl Write for CryptoByteBuilder<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let success = unsafe { ffi::CBB_add_bytes(self.0, buf.as_ptr(), buf.len()) == 1 };
        if !success {
            return Err(io::Error::other("CBB_add_bytes failed"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let success = unsafe { ffi::CBB_flush(self.0) == 1 };
        if !success {
            return Err(io::Error::other("CBB_flush failed"));
        }
        Ok(())
    }
}

struct CryptoBufferBuilder<'a> {
    buffer: *mut ffi::CRYPTO_BUFFER,
    cursor: io::Cursor<&'a mut [u8]>,
}

impl<'a> CryptoBufferBuilder<'a> {
    fn with_capacity(capacity: usize) -> Result<CryptoBufferBuilder<'a>, ErrorStack> {
        let mut data: *mut u8 = ptr::null_mut();
        let buffer = unsafe { crate::cvt_p(ffi::CRYPTO_BUFFER_alloc(&mut data, capacity))? };
        let data = NonNull::new(data).unwrap_or_else(|| {
            assert_eq!(capacity, 0);
            NonNull::dangling()
        });
        Ok(CryptoBufferBuilder {
            buffer,
            // SAFETY: non-empty allocations return a valid pointer; empty ones use a dangling one.
            cursor: io::Cursor::new(unsafe { slice::from_raw_parts_mut(data.as_ptr(), capacity) }),
        })
    }

    fn as_writer(&mut self) -> &mut (impl Write + 'a) {
        &mut self.cursor
    }

    fn build(mut self) -> Result<*mut ffi::CRYPTO_BUFFER, ErrorStack> {
        let buffer_capacity = unsafe { ffi::CRYPTO_BUFFER_len(self.buffer) };
        if self.cursor.position() != buffer_capacity as u64 {
            // Make sure all bytes in buffer initialized as required by Boring SSL.
            return Err(ErrorStack::internal_error_str("invalid len"));
        }
        // Drop is no-op if the buffer is null
        Ok(mem::replace(&mut self.buffer, ptr::null_mut()))
    }
}

impl Drop for CryptoBufferBuilder<'_> {
    fn drop(&mut self) {
        if !self.buffer.is_null() {
            unsafe {
                boring_sys::CRYPTO_BUFFER_free(self.buffer);
            }
        }
    }
}
