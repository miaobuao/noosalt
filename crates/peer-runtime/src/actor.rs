use std::sync::Arc;

use n0_future::task::JoinHandle;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};

mod conversations;
pub(crate) mod depot;
mod files;
mod incoming;
mod lifecycle;
mod member_channel;
mod pairing;
mod public_read;
mod realtime;
mod state;
mod types;
mod web_storage;

pub use depot::{BlindDeliveryMode, BlindPublishResult};
pub use files::MAX_STREAMING_FILE_CHUNK_BYTES;
pub use peer_workflows::{
    ConversationParentAccess, DomainDeltaCapsuleApplyReport, FileImportOrigin, FileImportStatus,
    LocalConversationLinkV1, LocalConversationReceiptStateV1, LocalReceiptWatermarkV1,
    LogSegmentSummary,
};
pub(crate) use state::{RuntimeInner, RuntimeState, wait_for_shutdown, wait_for_watch_flag};
pub use types::{
    BodySyncPolicy, DomainAreaSubscription, GcPolicy, ResourceDeliveryStatus, RuntimeConfig,
    RuntimeError, SyncPolicy,
};
pub(crate) use types::{
    IDLE_BACKOFF_MAX, PooledPeerConnection, current_unix_secs, product_to_transport,
};
pub(crate) use web_storage::{flush_web_namespace, with_web_object_prefetch_unflushed};

pub struct RuntimeHandle<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
> {
    inner: Arc<RuntimeInner<R, O>>,
    tasks: Arc<tokio::sync::Mutex<Vec<JoinHandle<()>>>>,
}

impl<R: InstallationRepository + Send + 'static, O: ObjectRepository + Send + 'static> Clone
    for RuntimeHandle<R, O>
{
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            tasks: Arc::clone(&self.tasks),
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, target_arch = "wasm32"))]
use std::collections::{BTreeMap, BTreeSet};
#[cfg(all(test, target_arch = "wasm32"))]
use std::sync::Mutex;

#[cfg(all(test, target_arch = "wasm32"))]
use peer_transport::{TransportEndpoint, TransportError};
#[cfg(all(test, target_arch = "wasm32"))]
use peer_workflows::IntentError;
#[cfg(all(test, target_arch = "wasm32"))]
use protocol_types::{IdentityProfileId, ProtocolProfileId};
#[cfg(all(test, target_arch = "wasm32"))]
use replica_kernel::repository::RepositoryError;
#[cfg(all(test, target_arch = "wasm32"))]
use tokio::sync::{Notify, Semaphore, mpsc, watch};

#[cfg(all(test, target_arch = "wasm32"))]
use crate::cursor::{EventLog, SyncCoordinatorState};
#[cfg(all(test, target_arch = "wasm32"))]
use crate::entropy::OsEntropy;
#[cfg(all(test, target_arch = "wasm32"))]
use types::{
    BoundedBodyCache, DEFAULT_BACKOFF_BASE, DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_INVITATION_ENTRYPOINT_TIMEOUT, DEFAULT_INVITATION_RETRY_BASE, DEFAULT_MAX_FRAME_BYTES,
    DEFAULT_POLL_INTERVAL, DEFAULT_REALTIME_IDLE_TIMEOUT, MAX_ACTIVE_PEER_CONNS,
    MAX_CONCURRENT_HANDSHAKES,
};
#[cfg(all(test, target_arch = "wasm32"))]
use web_storage::watch_storage_failure;

#[cfg(all(test, target_arch = "wasm32"))]
#[path = "actor/web_tests.rs"]
mod web_tests;
