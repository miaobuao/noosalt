#[path = "contracts/hpke.rs"]
mod hpke;
#[path = "contracts/index.rs"]
mod index;
#[path = "contracts/local.rs"]
mod local;
#[path = "contracts/metadata.rs"]
mod metadata;
#[path = "contracts/object.rs"]
mod object;
#[path = "contracts/private_keys.rs"]
mod private_keys;
#[cfg(not(target_arch = "wasm32"))]
#[path = "proptest_crypto.rs"]
mod proptest_crypto;
#[path = "contracts/recovery.rs"]
mod recovery;
#[path = "contracts/recovery_bundle.rs"]
mod recovery_bundle;
#[path = "contracts/signatures.rs"]
mod signatures;
#[path = "contracts/support.rs"]
mod support;
