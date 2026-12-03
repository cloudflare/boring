fn main() {
    println!("cargo:version={}", env!("CARGO_PKG_VERSION"));
    println!("cargo:version_major={}", env!("CARGO_PKG_VERSION_MAJOR"));
}
