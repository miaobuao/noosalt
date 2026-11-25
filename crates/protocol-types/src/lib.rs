//! Stable value types and wire encoding, independent of host and vendor types.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod blind_mailbox;
pub mod cipher;
pub mod codec;
pub mod compression;
pub mod control;
pub mod conversation;
pub mod envelope;
pub mod fact;
mod identity;
mod ids;
pub mod inventory;
#[cfg(kani)]
mod kani_proofs;
pub mod local;
pub mod recovery;
pub mod replication;
mod resource;
pub mod seal;
mod set;
mod signature;
mod sparse;

pub use compression::PayloadCompressionV1;

pub use identity::{DeviceRef, Subject};
pub use ids::*;
pub use resource::{
    DomainVisibility, EntryName, InvalidEntryName, MAX_INLINE_LOG_SEGMENT_BYTES,
    MAX_LOG_SEGMENT_PARENTS, MAX_LOG_SEGMENT_UNCOMPRESSED_BYTES, ResourceKind, ResourceRef,
    ResourceWritePolicy, StorageEpoch,
};
pub use set::CanonicalSet;
pub use signature::Ed25519Signature;

mod sealed {
    pub trait ByteOrderedId {}
}

/// Closed set of identifiers whose ordering is their raw byte ordering.
pub trait ByteOrderedId: sealed::ByteOrderedId + Ord + codec::WireValue {}
