//! An encrypted transport adapter, not an identity bootstrap or access policy.
//!
//! The host configures connectivity and drives each handshake step without
//! borrowing its kernel across network waits. A completed device connection
//! still requires ordinary kernel qualifications for every resource operation.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

mod blind_mailbox;
mod body;
mod catalog;
mod connection;
mod control_fetch;
mod convergence;
mod custody;
mod domain_control;
mod domain_seal;
mod domain_sync;
mod domain_user_control;
mod error;
mod file_fetch;
mod framing;
mod handshake;
mod invitation;
mod key_shard;
mod management;
mod member_channel;
mod metadata;
mod pairing;
mod peer_caps;
mod protection;
mod public_read;
mod realtime_crdt;
mod recovery;
mod resource_seal;
mod sources;
mod streams;
mod user_control;

pub use blind_mailbox::{BlindDepotIncoming, MAX_BLIND_MAILBOX_FRAME_BYTES, call_blind_mailbox};
pub use body::{
    BodyClient, BodyFetch, BodyFetchProgress, BodyIncoming, BodyOpening, BodyPreparation,
    BodyReply, BodyRequest, BodyServer, FileBodyFetch,
};
pub use catalog::{
    DomainCatalogClient, DomainCatalogIncoming, DomainCatalogOpening, DomainCatalogRequest,
    DomainCatalogResponder, DomainCatalogServer, UserCatalogClient, UserCatalogIncoming,
    UserCatalogOpening, UserCatalogRequest, UserCatalogResponder, UserCatalogServer,
};
pub use connection::{
    ConnectionWatcher, TransportConnection, TransportEndpoint, TransportIncoming, TransportProtocol,
};
pub use convergence::{DomainConvergence, DomainConvergenceProgress};
pub use custody::{
    CustodyCheckFetch, CustodyCheckProgress, CustodyClient, CustodyIncoming, CustodyOpening,
    CustodyReply, CustodyRequest, CustodyServer, CustodyUpload, CustodyUploadProgress,
};
pub use domain_control::{
    DomainControlClient, DomainControlFetch, DomainControlFetchProgress, DomainControlIncoming,
    DomainControlOpening, DomainControlReply, DomainControlRequest, DomainControlServer,
};
pub use domain_seal::{
    DomainSealClient, DomainSealFetch, DomainSealFetchProgress, DomainSealIncoming,
    DomainSealOpening, DomainSealReply, DomainSealRequest, DomainSealServer,
};
pub use domain_sync::{
    DomainSyncClient, DomainSyncIncoming, DomainSyncIncomingRequest, DomainSyncOpening,
    DomainSyncResponder, DomainSyncServer,
};
pub use domain_user_control::{
    DomainUserControlClient, DomainUserControlFetch, DomainUserControlFetchProgress,
    DomainUserControlIncoming, DomainUserControlOpening, DomainUserControlReply,
    DomainUserControlRequest, DomainUserControlServer,
};
pub use error::TransportError;
pub use file_fetch::{
    FileFetchAction, FileFetchAttempt, FileFetchAttempts, FileFetchDispatch, FileFetchDriver,
    FileFetchEvent, FileFetchOutcome, FileFetchProgress, FileFetchReady, FileFetchScan,
    FileFetchSchedule, FileFetchTurn, FileFetchWaits,
};
pub use handshake::{DeviceConnection, DeviceHandshake, DeviceHello, DeviceProof, PeerProof};
pub use invitation::{
    InvitationChallenged, InvitationChallenging, InvitationClaimed, InvitationIncomingHello,
    InvitationInitiator, InvitationProving, InvitationResponder, InvitationResponding,
    InvitationVerifying,
};
pub use key_shard::{
    KeyShardClient, KeyShardFetchProgress, KeyShardIncoming, KeyShardOpening, KeyShardReply,
    KeyShardRequest, KeyShardServer,
};
pub use management::{
    ManagementClient, ManagementIncoming, ManagementOpening, ManagementRequest,
    ManagementResponder, ManagementServer, UncheckedManagementRequest,
};
pub use member_channel::{
    EncodedMemberChannelFrame, MAX_MEMBER_CHANNEL_FRAME_BYTES, MemberChannelIncoming,
    decode_member_channel_frame, encode_member_channel_frame, send_encoded_member_channel_frame,
    send_member_channel_frame,
};
pub use metadata::{
    MetadataClient, MetadataFetch, MetadataFetchProgress, MetadataIncoming, MetadataOpening,
    MetadataReply, MetadataRequest, MetadataServer,
};
pub use pairing::{
    PairingApproverChallenging, PairingApproverConfirming, PairingApproverConnection,
    PairingApproverHello, PairingApproverVerifying, PairingEnrolleeChallenged,
    PairingEnrolleeConnection, PairingEnrolleeProving, PairingEnrolleeVerifying, PairingInitiator,
    PairingPollResponder, PairingResponder,
};
pub use peer_caps::{MAX_PEER_CAPS_FRAME_BYTES, PeerCapsIncoming, exchange_peer_caps};
pub use protection::{
    ProtectionAction, ProtectionAttempt, ProtectionAttempts, ProtectionDispatch, ProtectionDriver,
    ProtectionEvent, ProtectionOutcome, ProtectionProgress, ProtectionReady, ProtectionScan,
    ProtectionSchedule, ProtectionTargets, ProtectionTurn, ProtectionWaits,
};
pub use public_read::{PublicReadClient, PublicReadIncoming};
pub use realtime_crdt::{
    MAX_REALTIME_CRDT_FRAME_BYTES, RealtimeCrdtIncoming, send_realtime_crdt_frame,
};
pub use recovery::{
    RecoveryChallenge, RecoveryControlClient, RecoveryControlFetch, RecoveryControlFetchProgress,
    RecoveryControlIncoming, RecoveryControlOpening, RecoveryControlReply, RecoveryControlRequest,
    RecoveryControlServer, RecoveryCustodyClient, RecoveryCustodyFetch,
    RecoveryCustodyFetchProgress, RecoveryCustodyIncoming, RecoveryCustodyOpening,
    RecoveryCustodyQuery, RecoveryCustodyReply, RecoveryCustodyServer, RecoveryIncoming,
    RecoveryPeerProof, RecoveryProverConnection, RecoveryProverHandshake, RecoveryProverProof,
    RecoveryPublishIncoming, RecoveryPublishRequest, RecoveryStream, RecoveryVerifierConnection,
    RecoveryVerifierHandshake,
};
pub use resource_seal::{
    ResourceSealClient, ResourceSealFetch, ResourceSealFetchProgress, ResourceSealIncoming,
    ResourceSealOpening, ResourceSealReply, ResourceSealRequest,
};
pub use sources::DeviceSourceQueue;
pub use streams::{ReplicaIncoming, ReplicaStream};
pub use user_control::{
    UserControlClient, UserControlFetch, UserControlFetchProgress, UserControlIncoming,
    UserControlOpening, UserControlReply, UserControlRequest, UserControlServer,
};

/// The adapter owns a dedicated endpoint and accepts explicit protocol ALPNs.
pub const ALPN: &[u8] = b"noosalt/replication/1";
pub const PAIRING_ALPN: &[u8] = b"noosalt/pairing/1";
pub const INVITATION_ALPN: &[u8] = b"noosalt/invitation/1";
pub const RECOVERY_ALPN: &[u8] = b"noosalt/recovery/1";
pub const PUBLIC_READ_ALPN: &[u8] = b"noosalt/public-read/1";
pub const GOSSIP_ALPN: &[u8] = b"/iroh-gossip/1";
