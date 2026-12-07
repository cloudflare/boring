use std::time::Duration;

use crate::ssl::{SslContext, SslContextBuilder, SslMethod};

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
