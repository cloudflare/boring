# FFI safety

- Check BoringSSL source for pointer nullability before calling
  `slice::from_raw_parts(_mut)`, including when length is zero.
- Slice pointers must be non-null even when length is zero.
- Bind retained method tables as `&'static` to prove const promotion occurred.

# SSL callbacks

- Check BoringSSL source to determine which context owns each callback after
  context swaps.
- Callbacks copied into an SSL use SSL-owned callback state.
- Session callbacks use the retained initial context.
- Context-selected callbacks use and retain the selected context.
- Keep session-context tracking in `boring/src/ssl/mod.rs`; initialize it for
  Rust-created SSL objects and preserve the initial context before swapping a
  raw SSL object's context.
- Raw callbacks must use the appropriate ownership helper instead of extending
  ex-data reference lifetimes with pointer casts.
- Keep per-SSL asynchronous callback state directly in `SslOwnership`.
