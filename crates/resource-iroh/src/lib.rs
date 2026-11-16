//! An encrypted transport adapter, not an identity bootstrap or access policy.
//!
//! The host configures connectivity and drives each handshake step without
//! borrowing its kernel across network waits. A completed device connection
//! still requires ordinary kernel qualifications for every resource operation.

mod body;
mod connection;
mod error;
mod file_fetch;
mod framing;
mod handshake;
mod metadata;
mod resource;
mod sources;

pub use body::{
    BodyClient, BodyFetch, BodyFetchProgress, BodyIncoming, BodyOpening, BodyPreparation,
    BodyReply, BodyRequest, BodyServer, FileBodyFetch,
};
pub use connection::{
    ConnectionWatcher, TransportConnection, TransportEndpoint, TransportIncoming,
};
pub use error::TransportError;
pub use file_fetch::{
    FileFetchAction, FileFetchAttempt, FileFetchAttempts, FileFetchDispatch, FileFetchDriver,
    FileFetchEvent, FileFetchOutcome, FileFetchProgress, FileFetchReady, FileFetchScan,
    FileFetchSchedule, FileFetchTurn, FileFetchWaits,
};
pub use handshake::{DeviceConnection, DeviceHandshake, DeviceHello, DeviceProof, PeerProof};
pub use metadata::{
    MetadataClient, MetadataFetch, MetadataFetchProgress, MetadataIncoming, MetadataOpening,
    MetadataReply, MetadataRequest, MetadataServer,
};
pub use resource::{ResourceIncoming, ResourceStream};
pub use sources::DeviceSourceQueue;

/// The adapter owns a dedicated endpoint and only accepts this protocol.
pub const ALPN: &[u8] = b"noosalt/replication/1";
