//! `*_set_ex_data` must not leak the value, or report success, when BoringSSL
//! fails to store it. This test binary replaces BoringSSL's allocator so that
//! the allocation inside `CRYPTO_set_ex_data` can be made to fail.
//!
//! Replacing the allocator relies on BoringSSL's weak `OPENSSL_memory_*`
//! symbols, which only works this way on Linux.
#![cfg(target_os = "linux")]

use std::alloc::{alloc, dealloc, Layout};
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use boring::ssl::{Ssl, SslContext, SslMethod};
use boring::x509::X509StoreContext;

static FAIL_ALLOCATIONS: AtomicBool = AtomicBool::new(false);

const HEADER: usize = 16;

fn layout(size: usize) -> Layout {
    Layout::from_size_align(size + HEADER, HEADER).unwrap()
}

#[unsafe(no_mangle)]
extern "C" fn OPENSSL_memory_alloc(size: usize) -> *mut c_void {
    if FAIL_ALLOCATIONS.load(Ordering::SeqCst) {
        return std::ptr::null_mut();
    }
    unsafe {
        let base = alloc(layout(size));
        if base.is_null() {
            return std::ptr::null_mut();
        }
        base.cast::<usize>().write(size);
        base.add(HEADER).cast()
    }
}

#[unsafe(no_mangle)]
extern "C" fn OPENSSL_memory_free(ptr: *mut c_void) {
    if ptr.is_null() {
        return;
    }
    unsafe {
        let base = ptr.cast::<u8>().sub(HEADER);
        dealloc(base, layout(base.cast::<usize>().read()));
    }
}

#[unsafe(no_mangle)]
extern "C" fn OPENSSL_memory_get_size(ptr: *mut c_void) -> usize {
    unsafe { ptr.cast::<u8>().sub(HEADER).cast::<usize>().read() }
}

static DROPS: AtomicUsize = AtomicUsize::new(0);

struct Tracked;

impl Drop for Tracked {
    fn drop(&mut self) {
        DROPS.fetch_add(1, Ordering::SeqCst);
    }
}

/// Runs `set` with allocations failing, and checks that it panics and that the
/// value it was given was dropped rather than leaked.
fn assert_fails_without_leak(what: &str, set: impl FnOnce()) {
    let before = DROPS.load(Ordering::SeqCst);
    FAIL_ALLOCATIONS.store(true, Ordering::SeqCst);
    let result = catch_unwind(AssertUnwindSafe(set));
    FAIL_ALLOCATIONS.store(false, Ordering::SeqCst);
    assert!(result.is_err(), "{what}: set_ex_data reported success");
    assert_eq!(
        DROPS.load(Ordering::SeqCst),
        before + 1,
        "{what}: value was leaked"
    );
}

/// Allocates many indices and returns the last one.
fn far_index<I>(mut new_index: impl FnMut() -> I) -> I {
    let mut index = new_index();
    for _ in 0..1023 {
        index = new_index();
    }
    index
}

// All cases run in one test so that no other test allocates while
// allocations are failing. Each object is created before its index, and the
// index is far past the slots it already uses, so that storing the value
// needs a new allocation.
#[test]
fn set_ex_data_allocation_failure() {
    let mut builder = SslContext::builder(SslMethod::tls()).unwrap();
    let ctx_index = far_index(|| SslContext::new_ex_index::<Tracked>().unwrap());
    assert_fails_without_leak("SslContextBuilder", || {
        builder.set_ex_data(ctx_index, Tracked);
    });
    let ctx = builder.build();
    assert!(ctx.ex_data(ctx_index).is_none());

    let mut ssl = Ssl::new(&ctx).unwrap();
    let ssl_index = far_index(|| Ssl::new_ex_index::<Tracked>().unwrap());
    assert_fails_without_leak("Ssl", || ssl.set_ex_data(ssl_index, Tracked));
    assert!(ssl.ex_data(ssl_index).is_none());

    let mut store_ctx = X509StoreContext::new().unwrap();
    let store_ctx_index = X509StoreContext::new_ex_index::<Tracked>().unwrap();
    assert_fails_without_leak("X509StoreContext", || {
        store_ctx.set_ex_data(store_ctx_index, Tracked);
    });

    // Once memory is available again, storing works as before.
    ssl.set_ex_data(ssl_index, Tracked);
    assert!(ssl.ex_data(ssl_index).is_some());
}
