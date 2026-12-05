#![cfg(all(windows, target_env = "gnu"))]

use boring::stack::Stack;
use boring::x509::store::X509StoreBuilder;
use boring::x509::{X509StoreContext, X509};
use std::env;
use std::path::Path;

#[test]
fn default_paths_reads_runtime_ssl_cert_file() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    env::set_var("SSL_CERT_FILE", manifest_dir.join("test/root-ca.pem"));
    env::set_var("SSL_CERT_DIR", manifest_dir.join("test/no-such-cert-dir"));

    let mut store = X509StoreBuilder::new().unwrap();
    let result = store.set_default_paths();
    // The fixture is valid on December 15, 2025.
    store.verify_param_mut().set_time(1_765_756_800);

    result.unwrap();
    let store = store.build();
    let certificate = X509::from_pem(include_bytes!("../test/root-ca.pem")).unwrap();
    let chain = Stack::new().unwrap();
    let mut context = X509StoreContext::new().unwrap();
    assert!(context
        .init(&store, &certificate, &chain, |context| {
            context.verify_cert()
        })
        .unwrap());
}
