//! Native BoringSSL BIO callbacks for Tokio streams.

use boring::bio::{Bio, BioMethod, BioMethodError, BioMethodTable, BioReadBuf, BioRef};
use boring::error::ErrorStack;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

pub(crate) struct TokioBio<S> {
    stream: Option<S>,
    waker: Option<Waker>,
    pub(crate) first_read: Option<Instant>,
    pub(crate) tls_shutdown_complete: bool,
    pub(crate) error: Option<io::Error>,
}

impl<S> TokioBio<S> {
    pub(crate) fn new(stream: S) -> Bio<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        Self::try_new(stream).expect("failed to create Tokio BIO")
    }

    fn try_new(stream: S) -> Result<Bio<Self>, ErrorStack>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let table = BioMethodTable::<Self>::new()?;
        Bio::new(
            Self {
                stream: Some(stream),
                waker: None,
                first_read: None,
                tls_shutdown_complete: false,
                error: None,
            },
            table,
        )
    }

    pub(crate) fn set_waker(&mut self, ctx: Option<&mut Context<'_>>) {
        self.waker = ctx.map(|ctx| ctx.waker().clone());
    }

    pub(crate) fn take_error(&mut self) -> Option<io::Error> {
        self.error.take()
    }

    pub(crate) fn get_ref(&self) -> &S {
        self.stream
            .as_ref()
            .expect("Tokio BIO stream has already been taken")
    }

    pub(crate) fn get_mut(&mut self) -> &mut S {
        self.stream
            .as_mut()
            .expect("Tokio BIO stream has already been taken")
    }

    pub(crate) fn take(&mut self) -> S {
        self.stream
            .take()
            .expect("Tokio BIO stream has already been taken")
    }

    fn with_context<F, R>(&mut self, f: F) -> R
    where
        S: Unpin,
        F: FnOnce(&mut Context<'_>, Pin<&mut S>) -> R,
    {
        let waker = self
            .waker
            .as_ref()
            .expect("BUG: missing waker in Tokio BIO")
            .clone();
        let mut ctx = Context::from_waker(&waker);
        f(&mut ctx, Pin::new(self.get_mut()))
    }

    fn failed<T>(&mut self, error: io::Error) -> Result<T, BioMethodError> {
        self.error = Some(error);
        Err(BioMethodError)
    }
}

impl<S> BioMethod for TokioBio<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn read(
        &mut self,
        bio: &mut BioRef<Self>,
        buf: &mut BioReadBuf<'_>,
    ) -> Result<(), BioMethodError> {
        let result = self.with_context(|ctx, stream| {
            let mut read_buf = ReadBuf::uninit(buf.unfilled_mut());
            match stream.poll_read(ctx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let initialized = read_buf.initialized().len();
                    let read = read_buf.filled().len();
                    unsafe { buf.assume_init(initialized) };
                    buf.advance(read);
                    Poll::Ready(Ok(read))
                }
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => Poll::Pending,
            }
        });

        match result {
            Poll::Ready(Ok(read)) => {
                if read > 0 && self.first_read.is_none() {
                    self.first_read = Some(Instant::now());
                }
                Ok(())
            }
            Poll::Ready(Err(error)) => self.failed(error),
            Poll::Pending => {
                bio.set_retry_read();
                Err(BioMethodError)
            }
        }
    }

    fn write(&mut self, bio: &mut BioRef<Self>, buf: &[u8]) -> Result<usize, BioMethodError> {
        match self.with_context(|ctx, stream| stream.poll_write(ctx, buf)) {
            Poll::Ready(Ok(written)) => Ok(written),
            Poll::Ready(Err(error)) => self.failed(error),
            Poll::Pending => {
                bio.set_retry_write();
                Err(BioMethodError)
            }
        }
    }

    fn flush(&mut self, bio: &mut BioRef<Self>) -> Result<(), BioMethodError> {
        match self.with_context(|ctx, stream| stream.poll_flush(ctx)) {
            Poll::Ready(Ok(())) => Ok(()),
            Poll::Ready(Err(error)) => {
                self.error = Some(error);
                Err(BioMethodError)
            }
            Poll::Pending => {
                bio.set_retry_write();
                Err(BioMethodError)
            }
        }
    }
}

impl<S: fmt::Debug> fmt::Debug for TokioBio<S> {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.get_ref(), fmt)
    }
}
