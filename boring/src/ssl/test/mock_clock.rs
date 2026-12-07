use std::time::Duration;

#[cfg(not(windows))]
use crate::ffi;
use crate::ssl::{SslContext, SslContextBuilder, SslMethod};

#[cfg(not(windows))]
#[test]
fn timeval_layout_matches_boring_sys() {
    use std::mem::{align_of, offset_of, size_of};

    assert_eq!(size_of::<libc::timeval>(), size_of::<ffi::timeval>());
    assert_eq!(align_of::<libc::timeval>(), align_of::<ffi::timeval>());
    assert_eq!(
        offset_of!(libc::timeval, tv_sec),
        offset_of!(ffi::timeval, tv_sec)
    );
    assert_eq!(
        offset_of!(libc::timeval, tv_usec),
        offset_of!(ffi::timeval, tv_usec)
    );

    fn assert_same_type<T>(_: &T, _: &T) {}

    let libc_timeval = libc::timeval::default();
    let ffi_timeval = ffi::timeval::default();
    assert_same_type(&libc_timeval.tv_sec, &ffi_timeval.tv_sec);
    assert_same_type(&libc_timeval.tv_usec, &ffi_timeval.tv_usec);
}

#[test]
fn thread_local_mock_clock() {
    let mut context = SslContext::builder(SslMethod::tls()).unwrap();

    // Disabling the clock always succeeds, even if it was never set.
    context.use_thread_local_mock_clock(false).unwrap();

    assert_eq!(
        context
            .use_thread_local_mock_clock(true)
            .unwrap_err()
            .to_string(),
        "the thread-local mock clock has not been set"
    );
    assert_eq!(
        SslContextBuilder::advance_thread_local_mock_clock(Duration::ZERO)
            .unwrap_err()
            .to_string(),
        "the thread-local mock clock has not been set"
    );
    assert_eq!(
        SslContextBuilder::set_thread_local_mock_clock(Duration::MAX)
            .unwrap_err()
            .to_string(),
        "the mock clock is outside the platform timeval range"
    );

    SslContextBuilder::set_thread_local_mock_clock(Duration::new(999_999, 999_999_999)).unwrap();
    assert_eq!(
        SslContextBuilder::advance_thread_local_mock_clock(Duration::MAX)
            .unwrap_err()
            .to_string(),
        "the mock clock is outside the platform timeval range"
    );

    // A failed advance leaves the clock unchanged, so it remains usable.
    SslContextBuilder::advance_thread_local_mock_clock(Duration::from_nanos(1)).unwrap();

    context.use_thread_local_mock_clock(true).unwrap();
    context.use_thread_local_mock_clock(false).unwrap();
}
