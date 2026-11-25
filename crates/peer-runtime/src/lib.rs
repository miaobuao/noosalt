//! L3 single-writer async runtime over the synchronous product host,
//! monotonic cursor event log, and zero-oracle peer anti-entropy coordinator.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod cursor;
pub use cursor::{
    EventLog, ObservationBatch, ObserveScope, ProductEvent, RuntimeCursor, SequencedEvent,
    SyncCompletion, SyncCoordinatorState,
};

pub mod actor;
pub mod blind_mailbox;
pub mod entropy;
pub mod gossip;
mod sync;

pub use actor::{
    BlindDeliveryMode, BlindPublishResult, BodySyncPolicy, ConversationParentAccess,
    DomainAreaSubscription, DomainDeltaCapsuleApplyReport, FileImportOrigin, FileImportStatus,
    GcPolicy, LocalConversationLinkV1, LocalConversationReceiptStateV1, LocalReceiptWatermarkV1,
    LogSegmentSummary, MAX_STREAMING_FILE_CHUNK_BYTES, ResourceDeliveryStatus, RuntimeConfig,
    RuntimeError, RuntimeHandle, SyncPolicy,
};
pub use blind_mailbox::{BlindMailboxConfig, BlindMailboxStats};
pub use entropy::OsEntropy;
pub use peer_workflows::GcReport;
pub use sync::{DomainSyncPhase, DomainSyncProgress};
