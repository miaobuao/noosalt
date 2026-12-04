mod calls;
mod domains_builtin;
mod notifications_builtin;
mod pubsub_builtin;
mod routing;
mod state;
mod stream_builtin;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
mod wire;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use n0_future::task::AbortOnDropHandle;
use peer_fabric::{DirectStreamHandle, DirectStreamUnregister, EphemeralChannel};
use tokio::sync::{Semaphore, broadcast, oneshot};

use crate::runtime_services::error::ClientError;
use crate::runtime_services::manifest::{KernelContract, UnitKind};
use crate::runtime_services::model::{ServiceBusDirective, ServiceCallerIdentity, ServiceEvent};
use crate::runtime_services::process::FsPathAnchor;

pub use calls::{
    srv_call, srv_call_with_handles, srv_connect, srv_connect_target, srv_disconnect,
    srv_list_contract_providers, srv_list_instances, srv_ready, srv_report_provider_launch_error,
    srv_send_frame, srv_unready,
};
pub(crate) use state::release_bus_resources;
pub(crate) use wire::{ServiceConnectionRecord, ServiceEndpoint, ServiceKind};

const MAX_CONNECTIONS_PER_PID: usize = 64;
const MAX_SUBS_PER_CONN: usize = 64;
const MAX_STREAM_LISTENERS_PER_CONN: usize = 16;
const MAX_STREAMS_PER_CONN: usize = 32;
const INITIAL_STREAM_CREDITS: usize = 16;
const MAX_STREAM_CREDITS: usize = 64;
const MAX_INFLIGHT_CALLS_PER_CONN: usize = 32;
const MAX_CALL_DEPTH: u8 = 8;
const MAX_SRV_JSON_BYTES: usize = 256 * 1024;
const MAX_SRV_BINARY_BYTES: usize = 4 * 1024 * 1024;
const MAX_PENDING_FRAMES_PER_CONN: usize = 128;
const MAX_PENDING_BYTES_PER_CONN: usize = 8 * 1024 * 1024;
const SRV_READY_TIMEOUT_MS: u64 = 5_000;
const MAX_PENDING_LAUNCH_WAITERS: usize = 64;
const LOCAL_EVENT_CHANNEL_CAPACITY: usize = 512;
const DIRECTIVE_CHANNEL_CAPACITY: usize = 128;

#[derive(Clone, Debug)]
struct EphemeralSubscription {
    sub_id: String,
    channel: EphemeralChannel,
    anchor: FsPathAnchor,
}

struct ActiveStreamListener {
    anchor: FsPathAnchor,
    _unregister: DirectStreamUnregister,
    _task: AbortOnDropHandle<()>,
}

struct ActiveDirectStream {
    anchor: FsPathAnchor,
    handle: Arc<DirectStreamHandle>,
    credits: Arc<Semaphore>,
    _task: AbortOnDropHandle<()>,
}

#[derive(Default)]
struct StreamConnectionState {
    listeners: BTreeMap<String, ActiveStreamListener>,
    streams: BTreeMap<String, ActiveDirectStream>,
}

#[derive(Clone, Debug)]
struct InflightUserlandCall {
    call_id: String,
    depth: u8,
    call_handles: Vec<String>,
}

#[derive(Clone, Debug)]
struct UserlandConnectionState {
    contract: String,
    caller_pid: u64,
    caller_identity: ServiceCallerIdentity,
    provider_pid: u64,
    provider_unit_kind: UnitKind,
    connection_handles: Vec<String>,
    inflight_calls: BTreeMap<String, InflightUserlandCall>,
    pending_frames_to_caller: usize,
    pending_bytes_to_caller: usize,
    pending_frames_to_provider: usize,
    pending_bytes_to_provider: usize,
}

enum ServiceConnectionState {
    Stateless {
        kind: ServiceKind,
        required_contract: Option<KernelContract>,
    },
    Pubsub {
        ephemeral: Vec<EphemeralSubscription>,
    },
    Stream(StreamConnectionState),
    Userland(Box<UserlandConnectionState>),
}

impl ServiceConnectionState {
    const fn endpoint(&self) -> ServiceEndpoint {
        match self {
            Self::Stateless { kind, .. } => ServiceEndpoint::Kernel(*kind),
            Self::Pubsub { .. } => ServiceEndpoint::Kernel(ServiceKind::Pubsub),
            Self::Stream(_) => ServiceEndpoint::Kernel(ServiceKind::Stream),
            Self::Userland(_) => ServiceEndpoint::Userland,
        }
    }
}

struct ServiceConnectionEntry {
    connection_id: String,
    pid: u64,
    state: ServiceConnectionState,
}

impl ServiceConnectionEntry {
    fn record(&self) -> ServiceConnectionRecord {
        ServiceConnectionRecord {
            connection_id: self.connection_id.clone(),
            pid: self.pid,
            endpoint: self.state.endpoint(),
        }
    }
}

#[derive(Clone, Debug)]
struct ReadyProviderRecord {
    pid: u64,
    package_ref_key: String,
    app_id: String,
    source_space_hex: Option<String>,
    unit_id: String,
    unit_kind: UnitKind,
    contracts: BTreeSet<String>,
}

struct PendingLaunchWaiter {
    caller_pid: u64,
    package_ref_key: String,
    unit_id: String,
    contract: String,
    tx: Option<oneshot::Sender<Result<u64, ClientError>>>,
}

struct TeardownActions {
    unmount_provider_handles: Vec<(u64, Vec<String>)>,
    events: Vec<ServiceEvent>,
    terminate_workers: Vec<(u64, String)>,
}

pub(crate) struct ServiceBusState {
    next_seq: AtomicU64,
    connections: Mutex<BTreeMap<String, ServiceConnectionEntry>>,
    ready_providers: Mutex<BTreeMap<u64, ReadyProviderRecord>>,
    pending_launches: Mutex<BTreeMap<String, PendingLaunchWaiter>>,
    local_events_tx: broadcast::Sender<ServiceEvent>,
    directives_tx: broadcast::Sender<ServiceBusDirective>,
}
