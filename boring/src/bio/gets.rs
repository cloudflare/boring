use std::io::{self, BufRead};

use super::{BioMethod, BioMethodError, BioRef};

pub(crate) struct Gets<S> {
    reader: S,
    error: Option<io::Error>,
}

impl<S> Gets<S> {
    pub(crate) fn new(reader: S) -> Self {
        Self {
            reader,
            error: None,
        }
    }

    pub(crate) fn take_error(&mut self) -> Option<io::Error> {
        self.error.take()
    }
}

impl<S: BufRead> BioMethod for Gets<S> {
    fn gets(&mut self, _bio: &mut BioRef<Self>, buf: &mut [u8]) -> Result<usize, BioMethodError> {
        let mut read = 0;
        while read < buf.len() {
            let available = match self.reader.fill_buf() {
                Ok(available) => available,
                Err(error) => {
                    self.error = Some(error);
                    return Err(BioMethodError);
                }
            };
            if available.is_empty() {
                break;
            }

            let remaining = buf.len() - read;
            let newline = available.iter().position(|&byte| byte == b'\n');
            let consumed = newline.map_or(available.len(), |position| position + 1);
            let consumed = consumed.min(remaining);
            let found_newline = newline.is_some_and(|position| position < consumed);
            buf[read..read + consumed].copy_from_slice(&available[..consumed]);
            self.reader.consume(consumed);
            read += consumed;

            if found_newline {
                break;
            }
        }

        Ok(read)
    }
}
