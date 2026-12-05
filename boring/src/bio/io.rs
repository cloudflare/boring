use libc::{c_int, c_long};
use std::io::{self, Read, Write};

use super::{BioMethod, BioMethodError, BioRef};
use crate::ffi;

pub(crate) struct Io<S> {
    stream: Option<S>,
    error: Option<io::Error>,
    dtls_mtu_size: c_long,
}

impl<S> Io<S> {
    pub(crate) fn new(stream: S) -> Self {
        Self {
            stream: Some(stream),
            error: None,
            dtls_mtu_size: 0,
        }
    }

    pub(crate) fn get_ref(&self) -> &S {
        self.stream.as_ref().expect("BIO stream has been taken")
    }

    pub(crate) fn get_mut(&mut self) -> &mut S {
        self.stream.as_mut().expect("BIO stream has been taken")
    }

    pub(crate) fn take(&mut self) -> S {
        self.stream.take().expect("BIO stream has been taken")
    }

    pub(crate) fn take_error(&mut self) -> Option<io::Error> {
        self.error.take()
    }

    pub(crate) fn set_dtls_mtu_size(&mut self, mtu_size: usize) {
        if mtu_size as u64 > c_long::MAX as u64 {
            panic!("Given MTU size {mtu_size} can't be represented in a positive `c_long` range")
        }
        self.dtls_mtu_size = mtu_size as c_long;
    }
}

impl<S: Read + Write> BioMethod for Io<S> {
    fn read(&mut self, bio: &mut BioRef<Self>, buf: &mut [u8]) -> Result<usize, BioMethodError> {
        match self.get_mut().read(buf) {
            Ok(read) => Ok(read),
            Err(error) => {
                if retriable_error(&error) {
                    bio.set_retry_read();
                }
                self.error = Some(error);
                Err(BioMethodError)
            }
        }
    }

    fn write(&mut self, bio: &mut BioRef<Self>, buf: &[u8]) -> Result<usize, BioMethodError> {
        match self.get_mut().write(buf) {
            Ok(written) => Ok(written),
            Err(error) => {
                if retriable_error(&error) {
                    bio.set_retry_write();
                }
                self.error = Some(error);
                Err(BioMethodError)
            }
        }
    }

    fn flush(&mut self, bio: &mut BioRef<Self>) -> Result<(), BioMethodError> {
        match self.get_mut().flush() {
            Ok(()) => Ok(()),
            Err(error) => {
                if retriable_error(&error) {
                    bio.set_retry_write();
                }
                self.error = Some(error);
                Err(BioMethodError)
            }
        }
    }

    fn control(&mut self, cmd: c_int) -> c_long {
        if cmd == ffi::BIO_CTRL_DGRAM_QUERY_MTU {
            self.dtls_mtu_size
        } else {
            0
        }
    }
}

fn retriable_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::NotConnected
    )
}
