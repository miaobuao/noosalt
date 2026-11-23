//! Consolidated protocol-types integration test suite.

#[path = "bootstrap.rs"]
mod bootstrap;
#[path = "codec.rs"]
mod codec;
#[path = "control.rs"]
mod control;
#[path = "custody.rs"]
mod custody;
#[path = "inventory.rs"]
mod inventory;
#[path = "local_work.rs"]
mod local_work;
#[path = "objects.rs"]
mod objects;
#[cfg(not(target_arch = "wasm32"))]
#[path = "proptest_wire.rs"]
mod proptest_wire;
#[path = "replication.rs"]
mod replication;
#[path = "resource.rs"]
mod resource;
#[path = "seal.rs"]
mod seal;
