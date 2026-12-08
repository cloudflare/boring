#[test]
fn boring_pq_patch_is_applied() {
    let function = std::hint::black_box(boring_sys::SSL_use_second_keyshare as *const ());
    assert!(!function.is_null());
}
