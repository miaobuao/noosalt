//! Stable value types and wire encoding, independent of host and vendor types.

pub mod cipher;
pub mod codec;
pub mod control;
pub mod envelope;
pub mod fact;
mod identity;
mod ids;
pub mod inventory;
pub mod local;
pub mod recovery;
pub mod replication;
mod resource;
pub mod seal;
mod set;
mod signature;
mod sparse;

pub use identity::{DeviceRef, Subject};
pub use ids::*;
pub use resource::{
    DomainVisibility, EntryName, InvalidEntryName, ResourceKind, ResourceRef, ResourceWritePolicy,
};
pub use set::CanonicalSet;
pub use signature::Ed25519Signature;

mod sealed {
    pub trait ByteOrderedId {}
}

/// Closed set of identifiers whose ordering is their raw byte ordering.
pub trait ByteOrderedId: sealed::ByteOrderedId + Ord + codec::WireValue {}
