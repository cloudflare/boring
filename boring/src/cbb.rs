use crate::ffi;
use std::io;
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::ptr::NonNull;
use std::slice;

pub(crate) struct FixedCbb<'a> {
    raw: ffi::CBB,
    buffer: &'a mut [MaybeUninit<u8>],
}

impl<'a> FixedCbb<'a> {
    pub(crate) fn new(buffer: &'a mut [MaybeUninit<u8>]) -> Self {
        let mut raw = MaybeUninit::uninit();
        unsafe {
            // CBB_init_fixed is infallible and initializes `raw` to borrow `buffer`.
            let initialized =
                ffi::CBB_init_fixed(raw.as_mut_ptr(), buffer.as_mut_ptr().cast(), buffer.len());
            debug_assert_eq!(initialized, 1);
            Self {
                raw: raw.assume_init(),
                buffer,
            }
        }
    }

    pub(crate) fn cbb(&mut self) -> CbbRef<'_> {
        let buffer = self.buffer.as_mut_ptr().cast();
        let capacity = self.buffer.len();
        unsafe {
            ffi::CBB_cleanup(&mut self.raw);
            let initialized = ffi::CBB_init_fixed(&mut self.raw, buffer, capacity);
            debug_assert_eq!(initialized, 1);
        }
        CbbRef::new(&mut self.raw)
    }
}

pub(crate) struct CbbRef<'a> {
    raw: NonNull<ffi::CBB>,
    _borrow: PhantomData<&'a mut ffi::CBB>,
}

impl<'a> CbbRef<'a> {
    fn new(raw: &'a mut ffi::CBB) -> Self {
        Self {
            raw: NonNull::from(raw),
            _borrow: PhantomData,
        }
    }

    pub(crate) unsafe fn from_ptr(raw: *mut ffi::CBB) -> Self {
        Self {
            raw: NonNull::new(raw).expect("CBB pointer is non-null"),
            _borrow: PhantomData,
        }
    }

    #[cfg(any(feature = "mldsa", all(test, feature = "mlkem")))]
    pub(crate) fn as_mut_ptr(&mut self) -> *mut ffi::CBB {
        self.raw.as_ptr()
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        if self.is_empty() {
            return &[];
        }

        unsafe {
            let data = ffi::CBB_data(self.raw.as_ptr());
            assert!(!data.is_null());
            slice::from_raw_parts(data, self.len())
        }
    }

    pub(crate) fn len(&self) -> usize {
        unsafe { ffi::CBB_len(self.raw.as_ptr()) }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) fn write(self, buf: &[u8]) -> io::Result<Self> {
        if unsafe { ffi::CBB_add_bytes(self.raw.as_ptr(), buf.as_ptr(), buf.len()) } != 1 {
            return Err(io::Error::other("CBB_add_bytes failed"));
        }
        Ok(self)
    }

    pub(crate) fn flush(self) -> io::Result<Self> {
        if unsafe { ffi::CBB_flush(self.raw.as_ptr()) } != 1 {
            return Err(io::Error::other("CBB_flush failed"));
        }
        Ok(self)
    }

    pub(crate) fn push_asn1_relative_oid_from_der_to_text(self, der: &[u8]) -> Result<Self, ()> {
        if unsafe {
            ffi::CBB_add_asn1_relative_oid_from_der_to_text(
                self.raw.as_ptr(),
                der.as_ptr(),
                der.len(),
            )
        } == 1
        {
            Ok(self)
        } else {
            Err(())
        }
    }
}

pub(crate) struct CbbWriter<'a> {
    cbb: Option<CbbRef<'a>>,
}

impl<'a> CbbWriter<'a> {
    pub(crate) fn new(cbb: CbbRef<'a>) -> Self {
        Self { cbb: Some(cbb) }
    }

    pub(crate) fn into_result(self) -> Result<(), ()> {
        self.cbb.map(drop).ok_or(())
    }
}

impl io::Write for CbbWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let cbb = self
            .cbb
            .take()
            .ok_or_else(|| io::Error::other("CBB is unusable after a failed write"))?;
        self.cbb = Some(cbb.write(buf)?);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let cbb = self
            .cbb
            .take()
            .ok_or_else(|| io::Error::other("CBB is unusable after a failed write"))?;
        self.cbb = Some(cbb.flush()?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{CbbWriter, FixedCbb};
    use std::io::Write;
    use std::mem::MaybeUninit;

    #[test]
    fn fixed_cbb_writes_to_buffer() {
        let mut buffer = [MaybeUninit::uninit(); 4];
        let mut builder = FixedCbb::new(&mut buffer);
        let cbb = builder.cbb();

        assert!(cbb.is_empty());
        let cbb = cbb.write(b"test").unwrap();
        assert_eq!(cbb.as_bytes(), b"test");
    }

    #[test]
    fn fixed_cbb_resets_buffer() {
        let mut buffer = [MaybeUninit::uninit(); 4];
        let mut builder = FixedCbb::new(&mut buffer);

        {
            let _cbb = builder.cbb().write(b"old").unwrap();
        }
        let cbb = builder.cbb().write(b"test").unwrap();
        assert_eq!(cbb.as_bytes(), b"test");
    }

    #[test]
    fn fixed_cbb_can_reset_after_error() {
        let mut buffer = [MaybeUninit::uninit(); 16];
        let mut builder = FixedCbb::new(&mut buffer);

        assert!(builder
            .cbb()
            .push_asn1_relative_oid_from_der_to_text(&[0x80])
            .is_err());
        let cbb = builder
            .cbb()
            .push_asn1_relative_oid_from_der_to_text(&[9])
            .unwrap();

        assert_eq!(cbb.as_bytes(), b"9");
    }

    #[test]
    fn cbb_writer_latches_errors() {
        let mut buffer = [MaybeUninit::uninit(); 1];
        let mut builder = FixedCbb::new(&mut buffer);
        let mut writer = CbbWriter::new(builder.cbb());

        assert!(writer.write_all(b"too long").is_err());
        assert!(writer.write_all(b"x").is_err());
        assert!(writer.into_result().is_err());

        let cbb = builder.cbb().write(b"x").unwrap();
        assert_eq!(cbb.as_bytes(), b"x");
    }
}
