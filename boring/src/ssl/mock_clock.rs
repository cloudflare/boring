use std::cell::Cell;
use std::fmt;
use std::time::Duration;

use crate::ffi;

use super::SslContextBuilder;

thread_local! {
    static THREAD_LOCAL_MOCK_CLOCK: Cell<Option<ThreadLocalMockClock>> = const { Cell::new(None) };
}

/// An error returned while configuring the thread-local mock clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SslMockClockError(SslMockClockErrorKind);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SslMockClockErrorKind {
    ClockNotSet,
    TimeOutOfRange,
    ThreadLocalUnavailable,
}

impl fmt::Display for SslMockClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            SslMockClockErrorKind::ClockNotSet => "the thread-local mock clock has not been set",
            SslMockClockErrorKind::TimeOutOfRange => {
                "the mock clock is outside the platform timeval range"
            }
            SslMockClockErrorKind::ThreadLocalUnavailable => {
                "the thread-local mock clock is unavailable"
            }
        })
    }
}

impl std::error::Error for SslMockClockError {}

#[derive(Clone, Copy)]
struct ThreadLocalMockClock {
    time: Duration,
    timeval: libc::timeval,
}

impl ThreadLocalMockClock {
    fn new(time: Duration) -> Result<Self, SslMockClockError> {
        Ok(Self {
            time,
            timeval: libc::timeval {
                tv_sec: time
                    .as_secs()
                    .try_into()
                    .map_err(|_| SslMockClockError(SslMockClockErrorKind::TimeOutOfRange))?,
                // `subsec_micros` is always less than one million, which every supported C
                // `long` or `suseconds_t` can represent.
                tv_usec: time.subsec_micros() as _,
            },
        })
    }
}

/// Copies the prevalidated thread-local time into BoringSSL's output.
///
/// BoringSSL always passes null for `ssl` and a valid, non-null pointer for `out_clock`. This
/// callback must not panic or otherwise unwind across the C ABI boundary.
unsafe extern "C" fn raw_thread_local_mock_time(
    _ssl: *const ffi::SSL,
    out_clock: *mut ffi::timeval,
) {
    let clock = THREAD_LOCAL_MOCK_CLOCK
        .try_with(Cell::get)
        .ok()
        .flatten()
        .map(|clock| clock.timeval)
        .unwrap_or_default();

    // BoringSSL passes a valid pointer to the platform's C `struct timeval`. On Windows the
    // bindgen type is opaque, while `libc::timeval` provides the concrete Winsock layout.
    unsafe { out_clock.cast::<libc::timeval>().write(clock) };
}

impl SslContextBuilder {
    /// Sets the mock clock for the current thread to `time`, measured from the Unix epoch.
    ///
    /// This function is intended only for testing.
    ///
    /// Sub-microsecond precision is retained when the clock is advanced, but BoringSSL observes
    /// the clock at microsecond precision.
    pub fn set_thread_local_mock_clock(time: Duration) -> Result<(), SslMockClockError> {
        let clock = ThreadLocalMockClock::new(time)?;
        THREAD_LOCAL_MOCK_CLOCK
            .try_with(|state| state.set(Some(clock)))
            .map_err(|_| SslMockClockError(SslMockClockErrorKind::ThreadLocalUnavailable))
    }

    /// Advances the mock clock for the current thread by `delta`.
    ///
    /// This function is intended only for testing.
    ///
    /// The clock is left unchanged if it has not been set or the resulting timestamp cannot be
    /// represented by the platform's `timeval`.
    pub fn advance_thread_local_mock_clock(delta: Duration) -> Result<(), SslMockClockError> {
        THREAD_LOCAL_MOCK_CLOCK
            .try_with(|clock| {
                let current = clock
                    .get()
                    .ok_or(SslMockClockError(SslMockClockErrorKind::ClockNotSet))?;
                let advanced = current
                    .time
                    .checked_add(delta)
                    .ok_or(SslMockClockError(SslMockClockErrorKind::TimeOutOfRange))?;
                clock.set(Some(ThreadLocalMockClock::new(advanced)?));
                Ok(())
            })
            .map_err(|_| SslMockClockError(SslMockClockErrorKind::ThreadLocalUnavailable))?
    }

    /// Configures whether this context uses the mock clock for the current thread.
    ///
    /// This function is intended only for testing.
    ///
    /// All contexts configured this way on a thread share the same clock. Connections must be used
    /// on the thread where the clock was set and advanced. Enabling the clock fails without
    /// changing the context if the clock has not been set. Disabling the clock always succeeds.
    pub fn use_thread_local_mock_clock(&mut self, enabled: bool) -> Result<(), SslMockClockError> {
        if enabled {
            let is_set = THREAD_LOCAL_MOCK_CLOCK
                .try_with(|clock| clock.get().is_some())
                .map_err(|_| SslMockClockError(SslMockClockErrorKind::ThreadLocalUnavailable))?;
            if !is_set {
                return Err(SslMockClockError(SslMockClockErrorKind::ClockNotSet));
            }
        }

        unsafe {
            ffi::SSL_CTX_set_current_time_cb(
                self.as_ptr(),
                enabled.then_some(raw_thread_local_mock_time),
            )
        };
        Ok(())
    }
}
