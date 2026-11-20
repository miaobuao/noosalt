//! Causal CRDT documents (RGA Text, LWW Map, RGA List) with deterministic CBOR
//! encoding, shallow history-stripping snapshots for isolated sharing, and
//! domain-bound real-time deltas over authenticated device sessions.

pub mod doc;
pub mod id;
pub mod list;
pub mod map;
mod rga;
pub mod text;
pub mod value;
pub mod wire;

use std::fmt;

use protocol_types::codec::DecodeError;

pub use doc::{CrdtDoc, CrdtOp, DocEdit, OpEnvelope};
pub use id::{Frontiers, OpId, ReplicaId, VersionVector};
pub use list::RgaList;
pub use map::LwwMap;
pub use text::RgaText;
pub use value::CrdtValue;
pub use wire::{
    MAX_REALTIME_FRAME_BYTES, REALTIME_CRDT_ALPN, RealtimeEnvelope, RealtimePlaintext,
    open_realtime_payload, recv_realtime_envelope, seal_realtime_payload, send_realtime_envelope,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CrdtError {
    Decode(DecodeError),
    InvalidOp,
    InvalidCausalOrder,
    MissingOrigin(OpId),
    MissingTarget(OpId),
    ConflictingOp(OpId),
    OutOfBounds,
    Crypto,
    Transport(String),
    Unauthorized,
}

impl fmt::Display for CrdtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(err) => write!(f, "crdt decode error: {err}"),
            Self::InvalidOp => f.write_str("invalid crdt operation"),
            Self::InvalidCausalOrder => f.write_str("invalid causal ordering or lamport clock"),
            Self::MissingOrigin(id) => write!(f, "missing origin op {id:?}"),
            Self::MissingTarget(id) => write!(f, "missing target op {id:?}"),
            Self::ConflictingOp(id) => write!(f, "conflicting duplicate op {id:?}"),
            Self::OutOfBounds => f.write_str("crdt index out of bounds"),
            Self::Crypto => f.write_str("crdt encryption or authentication failed"),
            Self::Transport(msg) => write!(f, "crdt transport error: {msg}"),
            Self::Unauthorized => f.write_str("unauthorized realtime crdt operation"),
        }
    }
}

impl std::error::Error for CrdtError {}

impl From<DecodeError> for CrdtError {
    fn from(value: DecodeError) -> Self {
        Self::Decode(value)
    }
}
