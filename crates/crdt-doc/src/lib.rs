//! Loro-backed collaborative CRDT documents with zero-leakage clean snapshot
//! isolation and domain-bound real-time deltas over authenticated device sessions.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod doc;
#[cfg(feature = "wire")]
pub mod wire;

use std::fmt;

pub use doc::{CrdtDoc, DocEdit, ROOT_LIST, ROOT_MAP, ROOT_TEXT};
pub use loro;
pub use loro::{
    ExportMode, Frontiers, ID, ImportStatus, LoroDoc, LoroEncodeError, LoroError, LoroValue,
    PeerID, VersionVector,
};
#[cfg(feature = "wire")]
use protocol_types::codec::DecodeError;
#[cfg(feature = "wire")]
pub use wire::{
    MAX_REALTIME_FRAME_BYTES, REALTIME_CRDT_HKDF_SALT, RealtimeEnvelope, RealtimePlaintext,
    decode_realtime_envelope_for_target, open_realtime_payload, recv_realtime_envelope,
    seal_realtime_payload, send_realtime_envelope,
};

#[derive(Debug, PartialEq)]
pub enum CrdtError {
    Loro(loro::LoroError),
    Encode(loro::LoroEncodeError),
    #[cfg(feature = "wire")]
    Decode(DecodeError),
    PendingDependencies,
    #[cfg(feature = "wire")]
    Crypto,
    #[cfg(feature = "wire")]
    Transport(String),
    #[cfg(feature = "wire")]
    Unauthorized,
}

impl fmt::Display for CrdtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Loro(err) => write!(f, "loro error: {err}"),
            Self::Encode(err) => write!(f, "loro encode error: {err}"),
            #[cfg(feature = "wire")]
            Self::Decode(err) => write!(f, "crdt wire decode error: {err}"),
            Self::PendingDependencies => {
                f.write_str("crdt document snapshot has unresolved causal dependencies")
            }
            #[cfg(feature = "wire")]
            Self::Crypto => f.write_str("crdt encryption or authentication failed"),
            #[cfg(feature = "wire")]
            Self::Transport(msg) => write!(f, "crdt transport error: {msg}"),
            #[cfg(feature = "wire")]
            Self::Unauthorized => f.write_str("unauthorized realtime crdt operation"),
        }
    }
}

impl std::error::Error for CrdtError {}

impl From<loro::LoroError> for CrdtError {
    fn from(value: loro::LoroError) -> Self {
        Self::Loro(value)
    }
}

impl From<loro::LoroEncodeError> for CrdtError {
    fn from(value: loro::LoroEncodeError) -> Self {
        Self::Encode(value)
    }
}

#[cfg(feature = "wire")]
impl From<DecodeError> for CrdtError {
    fn from(value: DecodeError) -> Self {
        Self::Decode(value)
    }
}
