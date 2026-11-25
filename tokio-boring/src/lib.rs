//! Async TLS streams backed by BoringSSL
//!
//! This library is an implementation of TLS streams using BoringSSL for
//! negotiating the connection. Each TLS stream implements the `Read` and
//! `Write` traits to interact and interoperate with the rest of the futures I/O
//! ecosystem. Client connections initiated from this crate verify hostnames
//! automatically and by default.
//!
//! `tokio-boring` exports this ability through [`accept`] and [`connect`]. `accept` should
//! be used by servers, and `connect` by clients. These augment the functionality provided by the
//! [`boring`] crate, on which this crate is built. Configuration of TLS parameters is still
//! primarily done through the [`boring`] crate.
#![warn(missing_docs)]

use boring::bio::Bio;
use boring::error::ErrorStack;
use boring::ssl::connection::{EstablishedSsl, SslBuilder, SslHandshake, Unconfigured};
use boring::ssl::{self, ConnectConfiguration, ErrorCode, ShutdownResult, SslAcceptor, SslRef};
use boring::x509::X509VerifyError;
use boring_sys as ffi;
use foreign_types::ForeignType;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

mod async_callbacks;
mod bridge;
pub mod client;

use self::bridge::TokioBio;

pub use crate::async_callbacks::SslContextBuilderExt;
pub use boring::ssl::{
    AsyncPrivateKeyMethod, AsyncPrivateKeyMethodError, AsyncSelectCertError, BoxGetSessionFinish,
    BoxGetSessionFuture, BoxPrivateKeyMethodFinish, BoxPrivateKeyMethodFuture,
    BoxSelectCertActionFinish, BoxSelectCertActionFuture, BoxSelectCertFinish, BoxSelectCertFuture,
    ExDataFuture, SelectCertAction,
};

type TokioConnection<S> = Bio<TokioBio<S>>;
type TokioHandshake<S> = SslHandshake<TokioConnection<S>>;

/// Asynchronously performs a client-side TLS handshake over the provided stream.
///
/// This function automatically sets the task waker on the `Ssl` from `config` to
/// allow to make use of async callbacks provided by the boring crate.
pub async fn connect<S>(
    config: ConnectConfiguration,
    domain: &str,
    stream: S,
) -> Result<SslStream<S>, HandshakeError<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ssl = config.into_ssl(domain).map_err(HandshakeError::setup)?;
    SslStreamBuilder::new(ssl, stream).connect().await
}

/// Asynchronously performs a server-side TLS handshake over the provided stream.
///
/// This function automatically sets the task waker on the `Ssl` from `config` to
/// allow to make use of async callbacks provided by the boring crate.
pub async fn accept<S>(acceptor: &SslAcceptor, stream: S) -> Result<SslStream<S>, HandshakeError<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ssl = ssl::Ssl::new(acceptor.context()).map_err(HandshakeError::setup)?;
    SslStreamBuilder::new(ssl, stream).accept().await
}

/// A partially constructed `SslStream`, useful for unusual handshakes.
pub struct SslStreamBuilder<S> {
    inner: SslBuilder<TokioConnection<S>>,
}

impl<S> SslStreamBuilder<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Begins creating an `SslStream` atop `stream`.
    pub fn new(ssl: ssl::Ssl, stream: S) -> Self {
        Self {
            inner: ssl.set_bio(TokioBio::new(stream)),
        }
    }

    /// Initiates a client-side TLS handshake.
    pub async fn accept(mut self) -> Result<SslStream<S>, HandshakeError<S>> {
        self.inner.set_accept_state();
        HandshakeFuture(Some(self.inner.build())).await
    }

    /// Initiates a server-side TLS handshake.
    pub async fn connect(mut self) -> Result<SslStream<S>, HandshakeError<S>> {
        self.inner.set_connect_state();
        HandshakeFuture(Some(self.inner.build())).await
    }
}

impl<S> SslStreamBuilder<S> {
    /// Returns a shared reference to the `Ssl` object associated with this builder.
    #[must_use]
    pub fn ssl(&self) -> &SslRef {
        &self.inner
    }

    /// Returns a mutable reference to the `Ssl` object associated with this builder.
    pub fn ssl_mut(&mut self) -> &mut SslRef {
        &mut self.inner
    }
}

/// A wrapper around an underlying raw stream which implements the SSL
/// protocol.
///
/// A `SslStream<S>` represents a handshake that has been completed successfully
/// and both the server and the client are ready for receiving and sending
/// data. Bytes read from a `SslStream` are decrypted from `S` and bytes written
/// to a `SslStream` are encrypted when passing through to `S`.
///
/// Shutting down the writer sends the local TLS close notification and shuts
/// down the underlying writer. Continue reading to receive any remaining
/// application data and the peer's close notification.
#[derive(Debug)]
pub struct SslStream<S>(EstablishedSsl<TokioConnection<S>>);

impl<S> SslStream<S> {
    /// Returns a shared reference to the `Ssl` object associated with this stream.
    #[must_use]
    pub fn ssl(&self) -> &SslRef {
        &self.0
    }

    /// Returns a mutable reference to the `Ssl` object associated with this stream.
    pub fn ssl_mut(&mut self) -> &mut SslRef {
        &mut self.0
    }

    /// Returns a shared reference to the underlying stream.
    #[must_use]
    pub fn get_ref(&self) -> &S {
        self.0.bio().get_ref()
    }

    /// Returns a mutable reference to the underlying stream.
    pub fn get_mut(&mut self) -> &mut S {
        self.0.bio_mut().get_mut()
    }

    /// Returns when a read from the underlying stream first returned data, or
    /// `None` if nothing has been read yet.
    ///
    /// For a server this is the first read of the peer's ClientHello, and for
    /// a client the first read of the ServerHello. This is useful for measuring
    /// handshake latency without counting time spent waiting for the peer. The
    /// timestamp is taken when the read completes, so socket buffering and task
    /// scheduling can put it some time after the bytes actually arrived.
    #[must_use]
    pub fn first_read_at(&self) -> Option<Instant> {
        self.0.bio().first_read
    }

    fn run_in_context<F, R>(&mut self, ctx: &mut Context<'_>, f: F) -> R
    where
        F: FnOnce(&mut EstablishedSsl<TokioConnection<S>>) -> R,
    {
        self.0.bio_mut().set_waker(Some(ctx));
        let result = f(&mut self.0);
        self.0.bio_mut().set_waker(None);
        result
    }
}

impl<S> SslStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Constructs an `SslStream` from a pointer to the underlying OpenSSL `SSL` struct.
    ///
    /// This is useful if the handshake has already been completed elsewhere.
    ///
    /// # Safety
    ///
    /// The caller must ensure the pointer is valid and transfers ownership of it to this function.
    /// The connection's read and write BIOs are replaced with a BIO wrapping `stream`.
    pub unsafe fn from_raw_parts(ssl: *mut ffi::SSL, stream: S) -> Self {
        let builder =
            unsafe { SslBuilder::<Unconfigured>::from_ptr(ssl) }.set_bio(TokioBio::new(stream));
        Self(unsafe { EstablishedSsl::from_ptr(builder.into_ptr()) })
    }
}

fn cvt<S, T>(
    ssl: &mut EstablishedSsl<TokioConnection<S>>,
    result: Result<T, ssl::Error>,
) -> Poll<io::Result<T>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match result {
        Ok(value) => Poll::Ready(Ok(value)),
        Err(error) => {
            if let Some(error) = ssl.bio_mut().take_error() {
                return Poll::Ready(Err(error));
            }
            if matches!(error.code(), ErrorCode::WANT_READ | ErrorCode::WANT_WRITE) {
                Poll::Pending
            } else {
                Poll::Ready(Err(io::Error::other(error)))
            }
        }
    }
}

impl<S> AsyncRead for SslStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        ctx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = self.run_in_context(ctx, |ssl| unsafe { ssl.read_uninit(buf.unfilled_mut()) });
        let read = match result {
            Err(error) if error.code() == ErrorCode::ZERO_RETURN => Poll::Ready(Ok(0)),
            Err(error) if error.code() == ErrorCode::SYSCALL && self.0.bio().error.is_none() => {
                Poll::Ready(Ok(0))
            }
            result => cvt(&mut self.0, result),
        };

        match read {
            Poll::Ready(Ok(read)) => {
                unsafe { buf.assume_init(read) };
                buf.advance(read);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S> AsyncWrite for SslStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        ctx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = self.run_in_context(ctx, |ssl| ssl.write(buf));
        cvt(&mut self.0, result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = Pin::get_mut(self.as_mut());
        Pin::new(this.0.bio_mut().get_mut()).poll_flush(ctx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.0.bio().tls_shutdown_complete {
            let result = self.run_in_context(ctx, EstablishedSsl::shutdown);
            match result {
                Ok(ShutdownResult::Sent | ShutdownResult::Received) => {}
                Err(error) if error.code() == ErrorCode::ZERO_RETURN => {}
                result => match cvt(&mut self.0, result) {
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                },
            }
            self.0.bio_mut().tls_shutdown_complete = true;
        }

        let this = Pin::get_mut(self.as_mut());
        Pin::new(this.0.bio_mut().get_mut()).poll_shutdown(ctx)
    }
}

enum HandshakeErrorInner<S> {
    SetupFailure(ErrorStack),
    Failure(TokioHandshake<S>),
}

/// The error type returned after a failed handshake.
pub struct HandshakeError<S>(HandshakeErrorInner<S>);

impl<S> HandshakeError<S> {
    pub(crate) fn setup(error: ErrorStack) -> Self {
        Self(HandshakeErrorInner::SetupFailure(error))
    }

    /// Returns a shared reference to the `Ssl` object associated with this error.
    #[must_use]
    pub fn ssl(&self) -> Option<&SslRef> {
        match &self.0 {
            HandshakeErrorInner::Failure(ssl) => Some(ssl),
            HandshakeErrorInner::SetupFailure(_) => None,
        }
    }

    /// Converts error to the source data stream that was used for the handshake.
    #[must_use]
    pub fn into_source_stream(mut self) -> Option<S> {
        match &mut self.0 {
            HandshakeErrorInner::Failure(ssl) => Some(ssl.bio_mut().take()),
            HandshakeErrorInner::SetupFailure(_) => None,
        }
    }

    /// Returns a reference to the source data stream.
    #[must_use]
    pub fn as_source_stream(&self) -> Option<&S> {
        match &self.0 {
            HandshakeErrorInner::Failure(ssl) => Some(ssl.bio().get_ref()),
            HandshakeErrorInner::SetupFailure(_) => None,
        }
    }

    /// Returns the error code, if any.
    #[must_use]
    pub fn code(&self) -> Option<ErrorCode> {
        match &self.0 {
            HandshakeErrorInner::Failure(ssl) => Some(ssl.error().code()),
            HandshakeErrorInner::SetupFailure(_) => None,
        }
    }

    /// Returns a reference to the inner I/O error, if any.
    #[must_use]
    pub fn as_io_error(&self) -> Option<&io::Error> {
        match &self.0 {
            HandshakeErrorInner::Failure(ssl) => ssl.bio().error.as_ref(),
            HandshakeErrorInner::SetupFailure(_) => None,
        }
    }
}

impl<S: fmt::Debug> fmt::Debug for HandshakeError<S> {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            HandshakeErrorInner::SetupFailure(error) => {
                fmt.debug_tuple("SetupFailure").field(error).finish()
            }
            HandshakeErrorInner::Failure(ssl) => fmt
                .debug_struct("Failure")
                .field("stream", ssl.bio().get_ref())
                .field("ssl", ssl)
                .field("error", ssl.error())
                .finish(),
        }
    }
}

impl<S> fmt::Display for HandshakeError<S> {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            HandshakeErrorInner::SetupFailure(error) => {
                write!(fmt, "TLS stream setup failed {error}")
            }
            HandshakeErrorInner::Failure(ssl) => {
                let error = ssl.error();
                if !ssl.ssl_context().has_x509_support() {
                    return write!(fmt, "TLS handshake failed {error}");
                }

                match ssl.verify_result() {
                    Ok(()) | Err(X509VerifyError::INVALID_CALL) => {
                        write!(fmt, "TLS handshake failed")?
                    }
                    Err(verify) => write!(
                        fmt,
                        "TLS handshake failed: cert verification failed - {verify}"
                    )?,
                }
                write!(fmt, " {error}")
            }
        }
    }
}

impl<S: fmt::Debug> Error for HandshakeError<S> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.0 {
            HandshakeErrorInner::SetupFailure(error) => Some(error),
            HandshakeErrorInner::Failure(ssl) => Some(ssl.error()),
        }
    }
}

/// Future for an ongoing TLS handshake.
///
/// See [`connect`] and [`accept`].
pub struct HandshakeFuture<S>(Option<TokioHandshake<S>>);

impl<S> Future for HandshakeFuture<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<SslStream<S>, HandshakeError<S>>;

    fn poll(mut self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut handshake = self.0.take().expect("future polled after completion");
        handshake.bio_mut().set_waker(Some(ctx));
        handshake.set_task_waker(Some(ctx.waker().clone()));

        match handshake.handshake() {
            Ok(mut ssl) => {
                ssl.bio_mut().set_waker(None);
                ssl.set_task_waker(None);
                Poll::Ready(Ok(SslStream(ssl)))
            }
            Err(mut handshake) => {
                handshake.bio_mut().set_waker(None);
                handshake.set_task_waker(None);
                if handshake.would_block() {
                    self.0 = Some(handshake);
                    Poll::Pending
                } else {
                    Poll::Ready(Err(HandshakeError(HandshakeErrorInner::Failure(handshake))))
                }
            }
        }
    }
}
