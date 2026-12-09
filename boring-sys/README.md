# Low-level bindings to BoringSSL

[BoringSSL](https://boringssl.googlesource.com/boringssl) is Google's fork of OpenSSL for Chrome/Chromium and Android.

This crate builds the BoringSSL library (or optionally links a pre-built version) and generates FFI bindings for it.
It supports [FIPS-compatible builds of BoringSSL](https://boringssl.googlesource.com/boringssl/+/master/crypto/fipsmodule/FIPS.md),
as well as [Post-Quantum crypto](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
and [Raw Public Key](https://docs.rs/boring/latest/boring/ssl/struct.SslRef.html#method.peer_pubkey) extensions.

To use BoringSSL from Rust, prefer the [higher-level safe API](https://docs.rs/boring).

## Windows builds

Building the bundled BoringSSL sources for x86 or x86_64 Windows targets
requires [NASM](https://www.nasm.us/) to be installed and available in `PATH`.

## Custom sysroots

Set `BORING_BSSL_SYSROOT` (`BORING_BSSL_FIPS_SYSROOT` for FIPS builds) to use a
custom sysroot. The sysroot is passed to bindgen and, unless
`CMAKE_TOOLCHAIN_FILE` is set, to CMake for native and cross-compilation builds.
Custom CMake toolchain files are responsible for configuring their own sysroot.

## Externally linked BoringSSL

Set `BORING_BSSL_NO_LINK=1` (`BORING_BSSL_FIPS_NO_LINK=1` for FIPS builds)
together with `BORING_BSSL_INCLUDE_PATH` (`BORING_BSSL_FIPS_INCLUDE_PATH`)
when an external build system such as Bazel builds and links BoringSSL
directly. This skips building BoringSSL and emitting Cargo link directives,
and only generates the Rust FFI bindings from the provided headers.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed under the terms of both the Apache License,
Version 2.0 and the MIT license without any additional terms or conditions.
