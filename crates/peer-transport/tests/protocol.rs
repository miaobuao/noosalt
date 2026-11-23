//! Consolidated peer-transport protocol test suite.

#![allow(
    clippy::large_futures,
    reason = "async integration tests combine multi-peer handshake and transfer futures inline"
)]
#![cfg(not(target_arch = "wasm32"))]

#[path = "support/bodies.rs"]
mod bodies;
#[path = "support/resources.rs"]
mod resources;
mod support;

#[path = "catalog.rs"]
mod catalog;
#[path = "custody.rs"]
mod custody;
#[path = "handshake.rs"]
mod handshake;
#[path = "metadata.rs"]
mod metadata;
#[cfg(target_os = "linux")]
#[path = "pairing_and_invitations.rs"]
mod pairing_and_invitations;
#[path = "resource_seal.rs"]
mod resource_seal;
#[path = "transport.rs"]
mod transport;
#[path = "user_control.rs"]
mod user_control;
