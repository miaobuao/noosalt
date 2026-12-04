use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

use peer_fabric::{
    ApproverPairingStateSnapshot, DomainSyncPhase, FabricDataPlane, FabricEvent, FabricFacade,
    KeyHostSecurityTier, NodeIdentityStatus, UserDeviceStatus,
};
use serde::Serialize;
use space_fs::{
    FsBackend, FsBackendWatchEvent, FsDirEntry, FsError, FsNodeKind, FsPath, FsReadChunk,
    FsSegment, FsStat, FsWatchCallback, FsWatchGuard, ScopedFuture, clamp_byte_range,
};
use web_time::Instant;

use crate::fs::map_fabric_err;
use crate::runtime_services::accounts::{AccountBinding, read_account_summary};
use crate::runtime_services::host::{
    StagedSpaceRegistry, build_blind_custodian_status_from_fabric, build_space_info,
    is_space_visible, list_blind_access_token_summaries, summarize_dedicated_node_entries,
};
use crate::runtime_services::manifest::{GrantedCapability, KernelContract};
use crate::runtime_services::model::{
    BlindAccessTokenSummary, BlindCustodianStatusInfo, DedicatedBlindNodeSummary,
    DomainSyncPhaseKind, DomainSyncProgressInfo, KeySecurityTierKind, MemberRole, StorageOverview,
};
use crate::runtime_services::package::{PackageRegistryStore, PackageSummary};
use crate::runtime_services::storage::compute_storage_overview;
use crate::runtime_services::sys_tree::SysTree;

/// Cooldown window coalescing high-frequency `RecordAccepted` notifications on `/sys/storage`
/// (leading + trailing edge) so chat/file sync bursts never trigger full storage scan storms.
const STORAGE_RECORD_NOTIFY_COOLDOWN_MS: u64 = 2_000;
/// Short revision-stamped snapshot coalescing window for `/sys/{spaces,node,devices,packages}`
/// so multiple apps waking simultaneously share one computed JSON snapshot.
const SYS_SNAPSHOT_TTL_MS: u64 = 150;
/// Revision-stamped snapshot coalescing window for `/sys/storage` (invalidated immediately on
/// any explicit storage mutation or record write).
const SYS_STORAGE_SNAPSHOT_TTL_MS: u64 = 1_000;

/// Closed set of watchable synthetic views under `/sys`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SysWatchTopic {
    Spaces,
    Node,
    Devices,
    Storage,
    Packages,
}

impl SysWatchTopic {
    const COUNT: usize = 5;

    const fn index(self) -> usize {
        match self {
            Self::Spaces => 0,
            Self::Node => 1,
            Self::Devices => 2,
            Self::Storage => 3,
            Self::Packages => 4,
        }
    }

    const fn snapshot_ttl(self) -> Duration {
        match self {
            Self::Storage => Duration::from_millis(SYS_STORAGE_SNAPSHOT_TTL_MS),
            Self::Spaces | Self::Node | Self::Devices | Self::Packages => {
                Duration::from_millis(SYS_SNAPSHOT_TTL_MS)
            }
        }
    }

    /// Relative path inside the `/sys` mount for this synthetic entry.
    pub const fn rel_path(self) -> &'static str {
        match self {
            Self::Spaces => "/spaces",
            Self::Node => "/node",
            Self::Devices => "/devices",
            Self::Storage => "/storage",
            Self::Packages => "/packages",
        }
    }

    /// Maps a `/sys`-relative path (`/spaces`, `/node`, ...) to its synthetic topic.
    fn from_rel_path(path: &FsPath) -> Option<Self> {
        match path.as_str() {
            "/spaces" => Some(Self::Spaces),
            "/node" => Some(Self::Node),
            "/devices" => Some(Self::Devices),
            "/storage" => Some(Self::Storage),
            "/packages" => Some(Self::Packages),
            _ => None,
        }
    }

    pub fn is_readable_with(self, caps: &BTreeSet<GrantedCapability>) -> bool {
        let has = |contract: KernelContract| {
            let need = GrantedCapability::kernel_srv(contract);
            caps.iter().any(|held| need.is_runtime_granted_by(held))
        };
        match self {
            Self::Spaces => has(KernelContract::SpacesRead),
            Self::Node | Self::Devices | Self::Storage => has(KernelContract::HostNode),
            Self::Packages => has(KernelContract::PkgRead),
        }
    }
}

struct SysWatchSubscriber {
    /// `Some(topic)` watches a single entry (`/spaces`, `/node`, ...); `None` watches `/sys` itself.
    filter: Option<SysWatchTopic>,
    caps: Arc<RwLock<BTreeSet<GrantedCapability>>>,
    on_event: FsWatchCallback,
}

struct SysWatchGuard {
    id: u64,
    subscribers: Weak<Mutex<BTreeMap<u64, SysWatchSubscriber>>>,
    filter: Option<SysWatchTopic>,
    caps: Arc<RwLock<BTreeSet<GrantedCapability>>>,
}

impl Drop for SysWatchGuard {
    fn drop(&mut self) {
        if let Some(map) = self.subscribers.upgrade()
            && let Ok(mut guard) = map.lock()
        {
            guard.remove(&self.id);
        }
    }
}

impl FsWatchGuard for SysWatchGuard {
    fn is_alive(&self) -> bool {
        if self.subscribers.strong_count() == 0 {
            return false;
        }
        let Some(topic) = self.filter else {
            return true;
        };
        self.caps
            .read()
            .ok()
            .is_some_and(|caps| topic.is_readable_with(&caps))
    }
}

#[derive(Default)]
struct StorageNotifyThrottle {
    last_sent: Option<Instant>,
    pending_trailing: bool,
}

#[derive(Clone)]
struct CachedTopicSnapshot {
    revision: u64,
    captured_at: Instant,
    bytes: Arc<Vec<u8>>,
}

type InFlightResult = Result<Arc<Vec<u8>>, FsError>;
type InFlightMap =
    Mutex<BTreeMap<(SysWatchTopic, u64), tokio::sync::watch::Receiver<Option<InFlightResult>>>>;

struct InFlightLeaderGuard {
    key: (SysWatchTopic, u64),
    in_flight: Arc<InFlightMap>,
}

impl Drop for InFlightLeaderGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.in_flight.lock() {
            map.remove(&self.key);
        }
    }
}

fn deliver_topic_to_subscribers(
    subscribers: &Mutex<BTreeMap<u64, SysWatchSubscriber>>,
    topic: SysWatchTopic,
) {
    let Ok(rel_path) = FsPath::parse(topic.rel_path()) else {
        return;
    };
    let callbacks: Vec<FsWatchCallback> = match subscribers.lock() {
        Ok(guard) => guard
            .values()
            .filter(|sub| {
                sub.filter.is_none_or(|f| f == topic)
                    && sub
                        .caps
                        .read()
                        .ok()
                        .is_some_and(|caps| topic.is_readable_with(&caps))
            })
            .map(|sub| Arc::clone(&sub.on_event))
            .collect(),
        Err(_) => Vec::new(),
    };
    for cb in callbacks {
        cb(FsBackendWatchEvent {
            rel_path: rel_path.clone(),
            lagged: false,
        });
    }
}

/// Backend-internal watch notification hub and shared singleflight snapshot cache used by all
/// [`SysNamespaceBackend`] instances on a node.
///
/// Enforces live process capabilities at delivery time, self-unregisters on `Drop`, throttles
/// high-frequency `RecordAccepted -> /sys/storage` notifications with leading+trailing coalescing,
/// and coalesces concurrent multi-app `/sys/*` reads at the same revision.
pub(crate) struct SysWatchHub {
    next_id: AtomicU64,
    subscribers: Arc<Mutex<BTreeMap<u64, SysWatchSubscriber>>>,
    topic_revisions: Arc<[AtomicU64; SysWatchTopic::COUNT]>,
    snapshot_cache: Arc<Mutex<BTreeMap<SysWatchTopic, CachedTopicSnapshot>>>,
    in_flight: Arc<InFlightMap>,
    storage_throttle: Arc<Mutex<StorageNotifyThrottle>>,
    storage_record_cooldown: Duration,
}

impl Default for SysWatchHub {
    fn default() -> Self {
        Self::with_storage_cooldown(Duration::from_millis(STORAGE_RECORD_NOTIFY_COOLDOWN_MS))
    }
}

impl SysWatchHub {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_storage_cooldown(storage_record_cooldown: Duration) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            subscribers: Arc::new(Mutex::new(BTreeMap::new())),
            topic_revisions: Arc::new(std::array::from_fn(|_| AtomicU64::new(1))),
            snapshot_cache: Arc::new(Mutex::new(BTreeMap::new())),
            in_flight: Arc::new(Mutex::new(BTreeMap::new())),
            storage_throttle: Arc::new(Mutex::new(StorageNotifyThrottle::default())),
            storage_record_cooldown,
        }
    }

    fn topic_revision(&self, topic: SysWatchTopic) -> u64 {
        self.topic_revisions[topic.index()].load(Ordering::Acquire)
    }

    fn invalidate_cache(&self, topic: SysWatchTopic) {
        self.topic_revisions[topic.index()].fetch_add(1, Ordering::AcqRel);
        if let Ok(mut cache) = self.snapshot_cache.lock() {
            cache.remove(&topic);
        }
    }

    fn has_subscribers_for(&self, topic: SysWatchTopic) -> bool {
        self.subscribers.lock().ok().is_some_and(|guard| {
            guard.values().any(|sub| {
                sub.filter.is_none_or(|f| f == topic)
                    && sub
                        .caps
                        .read()
                        .ok()
                        .is_some_and(|caps| topic.is_readable_with(&caps))
            })
        })
    }

    /// Returns cached or in-flight bytes for `topic` at the current revision, or runs `render`
    /// once as the singleflight leader and shares the resulting bytes with concurrent callers.
    async fn get_or_render<F, Fut>(
        &self,
        topic: SysWatchTopic,
        render: F,
    ) -> Result<Arc<Vec<u8>>, FsError>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Vec<u8>, FsError>>,
    {
        loop {
            let revision = self.topic_revision(topic);
            let ttl = topic.snapshot_ttl();
            if let Ok(cache) = self.snapshot_cache.lock()
                && let Some(entry) = cache.get(&topic)
                && entry.revision == revision
                && entry.captured_at.elapsed() <= ttl
            {
                return Ok(Arc::clone(&entry.bytes));
            }

            let key = (topic, revision);
            enum Role {
                Follower(tokio::sync::watch::Receiver<Option<InFlightResult>>),
                Leader(tokio::sync::watch::Sender<Option<InFlightResult>>),
            }
            let role = {
                let mut map = self
                    .in_flight
                    .lock()
                    .map_err(|_| FsError::Backend("sys snapshot lock poisoned".into()))?;
                if let Some(rx) = map.get(&key) {
                    Role::Follower(rx.clone())
                } else {
                    let (tx, rx) = tokio::sync::watch::channel(None);
                    map.insert(key, rx);
                    Role::Leader(tx)
                }
            };

            match role {
                Role::Follower(mut rx) => {
                    loop {
                        if let Some(res) = rx.borrow().clone() {
                            return res;
                        }
                        if rx.changed().await.is_err() {
                            // Leader was dropped/cancelled mid-flight; retry cleanly.
                            break;
                        }
                    }
                }
                Role::Leader(tx) => {
                    let _guard = InFlightLeaderGuard {
                        key,
                        in_flight: Arc::clone(&self.in_flight),
                    };
                    let computed = render().await.map(Arc::new);
                    if let Ok(ref bytes) = computed
                        && self.topic_revision(topic) == revision
                        && let Ok(mut cache) = self.snapshot_cache.lock()
                    {
                        cache.insert(
                            topic,
                            CachedTopicSnapshot {
                                revision,
                                captured_at: Instant::now(),
                                bytes: Arc::clone(bytes),
                            },
                        );
                    }
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "having zero concurrent followers waiting on singleflight is normal"
                    )]
                    let _ = tx.send(Some(computed.clone()));
                    return computed;
                }
            }
        }
    }

    fn subscribe(
        &self,
        filter: Option<SysWatchTopic>,
        caps: Arc<RwLock<BTreeSet<GrantedCapability>>>,
        on_event: FsWatchCallback,
    ) -> Result<Box<dyn FsWatchGuard>, FsError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut guard = self
            .subscribers
            .lock()
            .map_err(|_| FsError::Backend("sys watch hub lock poisoned".into()))?;
        guard.insert(
            id,
            SysWatchSubscriber {
                filter,
                caps: Arc::clone(&caps),
                on_event,
            },
        );
        Ok(Box::new(SysWatchGuard {
            id,
            subscribers: Arc::downgrade(&self.subscribers),
            filter,
            caps,
        }))
    }

    pub(crate) fn notify(&self, topic: SysWatchTopic) {
        self.invalidate_cache(topic);
        if topic == SysWatchTopic::Storage
            && let Ok(mut state) = self.storage_throttle.lock()
        {
            state.last_sent = Some(Instant::now());
            state.pending_trailing = false;
        }
        deliver_topic_to_subscribers(&self.subscribers, topic);
    }

    fn notify_storage_record_accepted(&self) {
        // Always invalidate cached snapshots immediately so direct reads never return stale data.
        self.invalidate_cache(SysWatchTopic::Storage);
        self.invalidate_cache(SysWatchTopic::Spaces);
        self.invalidate_cache(SysWatchTopic::Node);

        if !self.has_subscribers_for(SysWatchTopic::Storage) {
            return;
        }

        enum ThrottleAction {
            DeliverNow,
            ScheduleTrailing(Duration),
            Coalesced,
        }

        let action = {
            let Ok(mut state) = self.storage_throttle.lock() else {
                return;
            };
            let now = Instant::now();
            match state.last_sent {
                None => {
                    state.last_sent = Some(now);
                    state.pending_trailing = false;
                    ThrottleAction::DeliverNow
                }
                Some(last) => {
                    let elapsed = now.saturating_duration_since(last);
                    if elapsed >= self.storage_record_cooldown {
                        state.last_sent = Some(now);
                        state.pending_trailing = false;
                        ThrottleAction::DeliverNow
                    } else if !state.pending_trailing {
                        state.pending_trailing = true;
                        ThrottleAction::ScheduleTrailing(
                            self.storage_record_cooldown.saturating_sub(elapsed),
                        )
                    } else {
                        ThrottleAction::Coalesced
                    }
                }
            }
        };

        match action {
            ThrottleAction::DeliverNow => {
                deliver_topic_to_subscribers(&self.subscribers, SysWatchTopic::Storage);
            }
            ThrottleAction::ScheduleTrailing(delay) => {
                let subscribers_weak = Arc::downgrade(&self.subscribers);
                let throttle = Arc::clone(&self.storage_throttle);
                let revisions = Arc::clone(&self.topic_revisions);
                let cache = Arc::clone(&self.snapshot_cache);
                let flush_fut = async move {
                    n0_future::time::sleep(delay).await;
                    let should_deliver = match throttle.lock() {
                        Ok(mut state) => {
                            if state.pending_trailing {
                                state.pending_trailing = false;
                                state.last_sent = Some(Instant::now());
                                true
                            } else {
                                false
                            }
                        }
                        Err(_) => false,
                    };
                    if should_deliver && let Some(subscribers) = subscribers_weak.upgrade() {
                        revisions[SysWatchTopic::Storage.index()].fetch_add(1, Ordering::AcqRel);
                        if let Ok(mut guard) = cache.lock() {
                            guard.remove(&SysWatchTopic::Storage);
                        }
                        deliver_topic_to_subscribers(&subscribers, SysWatchTopic::Storage);
                    }
                };
                #[cfg(not(target_arch = "wasm32"))]
                {
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        handle.spawn(flush_fut);
                    } else if let Ok(mut state) = self.storage_throttle.lock() {
                        state.pending_trailing = false;
                    }
                }
                #[cfg(target_arch = "wasm32")]
                {
                    n0_future::task::spawn(flush_fut);
                }
            }
            ThrottleAction::Coalesced => {}
        }
    }

    /// Maps node-level fabric events to the affected synthetic `/sys` files.
    pub(crate) fn notify_fabric_event(&self, event: &FabricEvent) {
        match event {
            FabricEvent::DomainControlUpdated { .. } => {
                self.notify(SysWatchTopic::Spaces);
                self.notify(SysWatchTopic::Storage);
            }
            FabricEvent::InvitationUpdated => {
                self.notify(SysWatchTopic::Spaces);
            }
            FabricEvent::NetworkStateChanged => {
                self.notify(SysWatchTopic::Node);
                self.notify(SysWatchTopic::Spaces);
            }
            FabricEvent::HostChanged | FabricEvent::LocalRetired => {
                self.notify(SysWatchTopic::Node);
                self.notify(SysWatchTopic::Devices);
                self.notify(SysWatchTopic::Spaces);
            }
            FabricEvent::PairingUpdated => {
                self.notify(SysWatchTopic::Devices);
            }
            FabricEvent::RecordAccepted { .. } => {
                self.notify_storage_record_accepted();
            }
            _ => {}
        }
    }
}

/// Optional live node-wide runtime context attached by host lifecycle for `/sys` synthetic views.
pub(crate) struct SysRuntimeContext {
    pub(crate) fabric: Arc<dyn FabricFacade>,
    pub(crate) staged_spaces: Arc<StagedSpaceRegistry>,
    pub(crate) account_binding: Option<AccountBinding>,
    pub(crate) data_dir: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SysSpaceSyncState {
    Synced,
    Syncing,
    Offline,
    Idle,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SysConnectivityState {
    Reachable,
    Relay,
    Known,
    Unknown,
    Offline,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SysSpaceEntry {
    pub space_hex: String,
    pub domain_hex: String,
    pub root_resource_hex: String,
    pub owner_hex: String,
    pub role: Option<&'static str>,
    pub can_write: bool,
    pub is_personal: bool,
    pub crypto_ready: bool,
    pub member_count: u64,
    pub sync_state: SysSpaceSyncState,
    pub sync_progress: Option<DomainSyncProgressInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SysSpacesDoc {
    pub schema_version: u64,
    pub spaces: Vec<SysSpaceEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SysNodeDoc {
    pub schema_version: u64,
    pub account_label: Option<String>,
    pub local_account_count: usize,
    pub user_hex: Option<String>,
    pub device_hex: Option<String>,
    pub endpoint_hex: String,
    pub data_dir: String,
    pub online: bool,
    pub syncing: bool,
    pub connectivity_state: SysConnectivityState,
    pub relay_connected: bool,
    pub relay_urls: Vec<String>,
    pub connected_peers: usize,
    pub known_peers: usize,
    pub addrs: Vec<String>,
    pub sync_progress: Vec<DomainSyncProgressInfo>,
    pub key_security_tier: KeySecurityTierKind,
    pub has_sealed_root: bool,
    pub recovery_backup_exported_at_ms: Option<u64>,
    pub can_assist_offline_sync: bool,
    pub blind_custodian: Option<BlindCustodianStatusInfo>,
    pub dedicated_blind_nodes: Vec<DedicatedBlindNodeSummary>,
    pub blind_access_tokens: Vec<BlindAccessTokenSummary>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SysDeviceItem {
    pub device_hex: String,
    pub endpoint_hex: String,
    pub is_local: bool,
    pub status: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SysDevicesDoc {
    pub schema_version: u64,
    pub pending_pairings_count: usize,
    pub devices: Vec<SysDeviceItem>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SysStorageDoc {
    pub schema_version: u64,
    #[serde(flatten)]
    pub overview: StorageOverview,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SysPackagesDoc {
    pub schema_version: u64,
    pub packages: Vec<PackageSummary>,
}

/// Canonical single-source-of-truth connectivity calculation based on actual connected peers and
/// verified live relay sessions (never mistaking local interface bind addresses for online status).
pub fn compute_node_connectivity(
    connected_peers: usize,
    known_peers: usize,
    relay_connected: bool,
    has_active_sync: bool,
) -> (bool, bool, SysConnectivityState) {
    let online = connected_peers > 0 || relay_connected;
    let syncing = online && has_active_sync;
    let state = if connected_peers > 0 {
        SysConnectivityState::Reachable
    } else if relay_connected {
        SysConnectivityState::Relay
    } else if known_peers > 0 {
        SysConnectivityState::Known
    } else {
        SysConnectivityState::Offline
    };
    (online, syncing, state)
}

/// Canonical per-Space sync state derived from true node reachability, active peer count,
/// multi-device status, and per-domain sync phase.
pub fn compute_space_sync_state(
    node_online: bool,
    connected_peers: usize,
    is_personal: bool,
    member_count: u64,
    active_device_count: usize,
    phase: Option<DomainSyncPhaseKind>,
) -> SysSpaceSyncState {
    if let Some(p) = phase {
        match p {
            DomainSyncPhaseKind::SyncingMetadata
            | DomainSyncPhaseKind::SyncingBodies
            | DomainSyncPhaseKind::Connecting => {
                if node_online {
                    return SysSpaceSyncState::Syncing;
                }
                return SysSpaceSyncState::Offline;
            }
            DomainSyncPhaseKind::WaitingPeer | DomainSyncPhaseKind::WaitingHost => {
                return SysSpaceSyncState::Offline;
            }
            DomainSyncPhaseKind::Idle => {}
        }
    }
    if !node_online {
        return SysSpaceSyncState::Offline;
    }
    if connected_peers > 0 || (is_personal && member_count <= 1 && active_device_count <= 1) {
        SysSpaceSyncState::Synced
    } else {
        SysSpaceSyncState::Idle
    }
}

fn map_phase(phase: DomainSyncPhase) -> DomainSyncPhaseKind {
    match phase {
        DomainSyncPhase::Idle => DomainSyncPhaseKind::Idle,
        DomainSyncPhase::WaitingPeer => DomainSyncPhaseKind::WaitingPeer,
        DomainSyncPhase::WaitingHost => DomainSyncPhaseKind::WaitingHost,
        DomainSyncPhase::Connecting => DomainSyncPhaseKind::Connecting,
        DomainSyncPhase::SyncingMetadata => DomainSyncPhaseKind::SyncingMetadata,
        DomainSyncPhase::SyncingBodies => DomainSyncPhaseKind::SyncingBodies,
    }
}

fn map_key_tier(tier: KeyHostSecurityTier) -> KeySecurityTierKind {
    match tier {
        KeyHostSecurityTier::SoftwareMemory => KeySecurityTierKind::SoftwareMemory,
        KeyHostSecurityTier::FileProtected => KeySecurityTierKind::FileProtected,
        KeyHostSecurityTier::BrowserSubtleCrypto => KeySecurityTierKind::BrowserSubtleCrypto,
        KeyHostSecurityTier::OsKeychain => KeySecurityTierKind::OsKeychain,
        KeyHostSecurityTier::HardwareBacked => KeySecurityTierKind::HardwareBacked,
    }
}

fn role_str(role: MemberRole) -> &'static str {
    match role {
        MemberRole::Owner => "Owner",
        MemberRole::Manager => "Manager",
        MemberRole::Editor => "Editor",
        MemberRole::Viewer => "Viewer",
    }
}

fn device_status_str(status: UserDeviceStatus) -> &'static str {
    match status {
        UserDeviceStatus::ManagementHost => "management_host",
        UserDeviceStatus::Active => "active",
        UserDeviceStatus::Retired => "retired",
    }
}

fn is_active_sync_phase(phase: DomainSyncPhaseKind) -> bool {
    matches!(
        phase,
        DomainSyncPhaseKind::SyncingMetadata
            | DomainSyncPhaseKind::SyncingBodies
            | DomainSyncPhaseKind::Connecting
    )
}

fn can_assist_offline_sync() -> bool {
    crate::runtime_services::model::platform_can_assist_offline_sync()
}

/// Capability-gated read-only `/sys` filesystem unifying static distribution trees (`/sys/sdk`,
/// `/sys/apps`) and pure kernel state views (`/sys/spaces`, `/sys/node`, `/sys/devices`,
/// `/sys/storage`, `/sys/packages`).
pub struct SysNamespaceBackend {
    static_sys: Arc<dyn FsBackend>,
    fabric: Arc<dyn FabricDataPlane>,
    packages: Arc<PackageRegistryStore>,
    sys_runtime: Option<Arc<SysRuntimeContext>>,
    watch_hub: Arc<SysWatchHub>,
    caps: Arc<RwLock<BTreeSet<GrantedCapability>>>,
    fallback_staged: Arc<StagedSpaceRegistry>,
}

impl SysNamespaceBackend {
    pub(crate) fn new(
        fabric: Arc<dyn FabricDataPlane>,
        sys: Arc<SysTree>,
        packages: Arc<PackageRegistryStore>,
        sys_runtime: Option<Arc<SysRuntimeContext>>,
        watch_hub: Arc<SysWatchHub>,
        caps: Arc<RwLock<BTreeSet<GrantedCapability>>>,
    ) -> Self {
        let static_sys = Arc::clone(sys.backend());
        Self {
            static_sys,
            fabric,
            packages,
            sys_runtime,
            watch_hub,
            caps,
            fallback_staged: Arc::new(StagedSpaceRegistry::default()),
        }
    }

    fn has_contract(&self, contract: KernelContract) -> bool {
        let Ok(caps) = self.caps.read() else {
            return false;
        };
        let need = GrantedCapability::kernel_srv(contract);
        caps.iter().any(|held| need.is_runtime_granted_by(held))
    }

    fn can_read_topic(&self, topic: SysWatchTopic) -> bool {
        let Ok(caps) = self.caps.read() else {
            return false;
        };
        topic.is_readable_with(&caps)
    }

    fn can_read_apps_tree(&self) -> bool {
        self.has_contract(KernelContract::PkgRead)
    }

    fn staged_spaces(&self) -> &StagedSpaceRegistry {
        self.sys_runtime
            .as_ref()
            .map(|rt| rt.staged_spaces.as_ref())
            .unwrap_or(self.fallback_staged.as_ref())
    }

    async fn render_spaces_json(&self) -> Result<Vec<u8>, FsError> {
        let local_user = self.fabric.local_user().await.ok();
        let domains = self.fabric.list_domains().await.map_err(map_fabric_err)?;
        let staged = self.staged_spaces();

        let (node_online, connected_peers, active_device_count, progress_map) =
            if let Some(rt) = &self.sys_runtime {
                let status_fut = rt.fabric.status();
                let devices_fut = rt.fabric.list_devices();
                let progress_futs = domains.iter().copied().map(|domain| {
                    let fabric = Arc::clone(&rt.fabric);
                    async move { (domain, fabric.sync_progress(domain).await) }
                });
                let ((status_res, devices_res), progress_results) = n0_future::future::zip(
                    n0_future::future::zip(status_fut, devices_fut),
                    n0_future::join_all(progress_futs),
                )
                .await;
                let status = status_res.ok();
                let connected = status.as_ref().map(|s| s.connected_peers).unwrap_or(0);
                let relay_connected = status.as_ref().is_some_and(|s| s.relay_connected);
                let node_online = connected > 0 || relay_connected;
                let active_devices = devices_res
                    .ok()
                    .map(|list| {
                        list.into_iter()
                            .filter(|d| !matches!(d.status, UserDeviceStatus::Retired))
                            .count()
                    })
                    .unwrap_or(1);
                let mut prog_map = BTreeMap::new();
                for (domain, res) in progress_results {
                    if let Ok(p) = res {
                        prog_map.insert(
                            domain,
                            DomainSyncProgressInfo {
                                domain_hex: hex::encode(p.domain.as_bytes()),
                                phase: map_phase(p.phase),
                                meta_done: p.meta.done(),
                                meta_total: p.meta.total(),
                                files_done: p.files.done(),
                                files_total: p.files.total(),
                                bytes_done: p.bytes.done(),
                                bytes_total: p.bytes.total(),
                            },
                        );
                    }
                }
                (node_online, connected, active_devices, prog_map)
            } else {
                (false, 0, 1, BTreeMap::new())
            };

        let info_results = n0_future::join_all(domains.iter().copied().map(|domain| {
            let fabric = Arc::clone(&self.fabric);
            async move { (domain, fabric.domain_info(domain).await) }
        }))
        .await;

        let mut spaces = Vec::new();
        for (domain, info_res) in info_results {
            let Ok(Some(info)) = info_res else {
                continue;
            };
            if !is_space_visible(local_user, staged, &info) {
                continue;
            }
            let sp = build_space_info(local_user, info);
            let role = sp.role.map(role_str);
            let can_write = matches!(
                sp.role,
                Some(MemberRole::Owner | MemberRole::Manager | MemberRole::Editor)
            );
            let sync_progress = progress_map.get(&domain).cloned();
            let sync_state = compute_space_sync_state(
                node_online,
                connected_peers,
                sp.is_personal,
                sp.member_count,
                active_device_count,
                sync_progress.as_ref().map(|p| p.phase),
            );
            spaces.push(SysSpaceEntry {
                space_hex: sp.space_hex,
                domain_hex: sp.domain_hex,
                root_resource_hex: sp.root_resource_hex,
                owner_hex: sp.owner_hex,
                role,
                can_write,
                is_personal: sp.is_personal,
                crypto_ready: sp.crypto_ready,
                member_count: sp.member_count,
                sync_state,
                sync_progress,
            });
        }
        spaces.sort_by_key(|a| std::cmp::Reverse(a.is_personal));
        serde_json::to_vec(&SysSpacesDoc {
            schema_version: 1,
            spaces,
        })
        .map_err(|e| FsError::Backend(format!("encode /sys/spaces: {e}")))
    }

    async fn render_node_json(&self) -> Result<Vec<u8>, FsError> {
        let Some(rt) = &self.sys_runtime else {
            return Err(FsError::NotFound);
        };
        let status = rt.fabric.status().await.map_err(map_fabric_err)?;
        let (user_hex, device_hex) = match status.identity {
            NodeIdentityStatus::Unlocked { user, device } => (
                Some(hex::encode(user.as_bytes())),
                Some(hex::encode(device.as_bytes())),
            ),
            NodeIdentityStatus::Uninitialized | NodeIdentityStatus::Locked => (None, None),
        };
        let (account_label, local_account_count) = match &rt.account_binding {
            Some(binding) => read_account_summary(binding).await,
            None => (None, 1),
        };

        let domains = self.fabric.list_domains().await.unwrap_or_default();
        let progress_results = n0_future::join_all(domains.into_iter().map(|domain| {
            let fabric = Arc::clone(&rt.fabric);
            async move { fabric.sync_progress(domain).await }
        }))
        .await;
        let mut sync_progress = Vec::with_capacity(progress_results.len());
        for p in progress_results.into_iter().flatten() {
            sync_progress.push(DomainSyncProgressInfo {
                domain_hex: hex::encode(p.domain.as_bytes()),
                phase: map_phase(p.phase),
                meta_done: p.meta.done(),
                meta_total: p.meta.total(),
                files_done: p.files.done(),
                files_total: p.files.total(),
                bytes_done: p.bytes.done(),
                bytes_total: p.bytes.total(),
            });
        }
        let has_active_sync = sync_progress.iter().any(|p| is_active_sync_phase(p.phase));
        let (online, syncing, connectivity_state) = compute_node_connectivity(
            status.connected_peers,
            status.known_peers,
            status.relay_connected,
            has_active_sync,
        );
        let data_dir = rt
            .account_binding
            .as_ref()
            .map(|b| b.root_dir.clone())
            .unwrap_or_else(|| rt.data_dir.clone());
        let blind_access_tokens = if status.is_unlocked() {
            list_blind_access_token_summaries(rt.fabric.as_ref())
                .await
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let blind_custodian = if status.is_unlocked() {
            build_blind_custodian_status_from_fabric(rt.fabric.as_ref(), &status)
                .await
                .ok()
        } else {
            None
        };
        let dedicated_blind_nodes = if status.is_unlocked() {
            rt.fabric
                .blind_client_routing_policy()
                .await
                .map(|policy| summarize_dedicated_node_entries(&policy.dedicated_nodes))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let doc = SysNodeDoc {
            schema_version: 1,
            account_label,
            local_account_count,
            user_hex,
            device_hex,
            endpoint_hex: hex::encode(status.endpoint.as_bytes()),
            data_dir,
            online,
            syncing,
            connectivity_state,
            relay_connected: status.relay_connected,
            relay_urls: status.relay_urls,
            connected_peers: status.connected_peers,
            known_peers: status.known_peers,
            addrs: status.addrs,
            sync_progress,
            key_security_tier: map_key_tier(status.key_security_tier),
            has_sealed_root: status.has_sealed_root,
            recovery_backup_exported_at_ms: status.recovery_backup_exported_at_ms,
            can_assist_offline_sync: can_assist_offline_sync(),
            blind_custodian,
            dedicated_blind_nodes,
            blind_access_tokens,
        };
        serde_json::to_vec(&doc).map_err(|e| FsError::Backend(format!("encode /sys/node: {e}")))
    }

    async fn render_devices_json(&self) -> Result<Vec<u8>, FsError> {
        let Some(rt) = &self.sys_runtime else {
            return Err(FsError::NotFound);
        };
        let status = rt.fabric.status().await.map_err(map_fabric_err)?;
        let local_dev = status.device();
        let devices = rt
            .fabric
            .list_devices()
            .await
            .map_err(map_fabric_err)?
            .into_iter()
            .map(|d| SysDeviceItem {
                device_hex: hex::encode(d.device.as_bytes()),
                endpoint_hex: d
                    .endpoint
                    .map(|ep| hex::encode(ep.as_bytes()))
                    .unwrap_or_default(),
                is_local: local_dev == Some(d.device),
                status: device_status_str(d.status),
            })
            .collect();
        let pending_pairings_count = rt
            .fabric
            .list_pairings()
            .await
            .ok()
            .map(|list| {
                list.into_iter()
                    .filter(|p| matches!(p.state, ApproverPairingStateSnapshot::Verified { .. }))
                    .count()
            })
            .unwrap_or(0);
        serde_json::to_vec(&SysDevicesDoc {
            schema_version: 1,
            pending_pairings_count,
            devices,
        })
        .map_err(|e| FsError::Backend(format!("encode /sys/devices: {e}")))
    }

    async fn render_storage_json(&self) -> Result<Vec<u8>, FsError> {
        let Some(rt) = &self.sys_runtime else {
            return Err(FsError::NotFound);
        };
        let overview = compute_storage_overview(&rt.fabric)
            .await
            .map_err(|e| FsError::Backend(e.message))?;
        serde_json::to_vec(&SysStorageDoc {
            schema_version: 1,
            overview,
        })
        .map_err(|e| FsError::Backend(format!("encode /sys/storage: {e}")))
    }

    async fn render_packages_json(&self) -> Result<Vec<u8>, FsError> {
        let packages = self.packages.list_installed_packages().await?;
        serde_json::to_vec(&SysPackagesDoc {
            schema_version: 1,
            packages,
        })
        .map_err(|e| FsError::Backend(format!("encode /sys/packages: {e}")))
    }

    async fn render_topic(&self, topic: SysWatchTopic) -> Result<Arc<Vec<u8>>, FsError> {
        if !self.can_read_topic(topic) {
            return Err(FsError::NotFound);
        }
        self.watch_hub
            .get_or_render(topic, || async move {
                match topic {
                    SysWatchTopic::Spaces => self.render_spaces_json().await,
                    SysWatchTopic::Node => self.render_node_json().await,
                    SysWatchTopic::Devices => self.render_devices_json().await,
                    SysWatchTopic::Storage => self.render_storage_json().await,
                    SysWatchTopic::Packages => self.render_packages_json().await,
                }
            })
            .await
    }

    fn classify_relative(path: &FsPath) -> SysPathKind {
        match path.as_str() {
            "/" => SysPathKind::Root,
            "/spaces" => SysPathKind::Topic(SysWatchTopic::Spaces),
            "/node" => SysPathKind::Topic(SysWatchTopic::Node),
            "/devices" => SysPathKind::Topic(SysWatchTopic::Devices),
            "/storage" => SysPathKind::Topic(SysWatchTopic::Storage),
            "/packages" => SysPathKind::Topic(SysWatchTopic::Packages),
            p if p == "/sdk" || p.starts_with("/sdk/") => SysPathKind::StaticSdk,
            p if p == "/apps" || p.starts_with("/apps/") => SysPathKind::StaticApps,
            _ => SysPathKind::Unknown,
        }
    }
}

enum SysPathKind {
    Root,
    StaticSdk,
    StaticApps,
    Topic(SysWatchTopic),
    Unknown,
}

fn dir_entry_simple(name: &str, kind: FsNodeKind, size: u64) -> Result<FsDirEntry, FsError> {
    Ok(FsDirEntry {
        name: FsSegment::parse(name)?,
        kind,
        size,
        readonly: true,
        version_hex: None,
        resource_hex: None,
        entry_hex: None,
        write_policy: None,
        creator_user_hex: None,
    })
}

impl FsBackend for SysNamespaceBackend {
    fn stat<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<FsStat, FsError>> {
        Box::pin(async move {
            match Self::classify_relative(path) {
                SysPathKind::Root => Ok(FsStat {
                    path: path.clone(),
                    kind: FsNodeKind::Directory,
                    size: 0,
                    readonly: true,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                }),
                SysPathKind::StaticSdk => self.static_sys.stat(path).await,
                SysPathKind::StaticApps => {
                    if !self.can_read_apps_tree() {
                        return Err(FsError::NotFound);
                    }
                    self.static_sys.stat(path).await
                }
                SysPathKind::Topic(topic) => {
                    let bytes = self.render_topic(topic).await?;
                    Ok(FsStat {
                        path: path.clone(),
                        kind: FsNodeKind::File,
                        size: bytes.len() as u64,
                        readonly: true,
                        version_hex: None,
                        resource_hex: None,
                        entry_hex: None,
                        write_policy: None,
                        creator_user_hex: None,
                    })
                }
                SysPathKind::Unknown => Err(FsError::NotFound),
            }
        })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsDirEntry>, FsError>> {
        Box::pin(async move {
            match Self::classify_relative(path) {
                SysPathKind::Root => {
                    let mut entries = Vec::new();
                    if self.can_read_apps_tree() {
                        entries.push(dir_entry_simple("apps", FsNodeKind::Directory, 0)?);
                    }
                    if self.sys_runtime.is_some() && self.can_read_topic(SysWatchTopic::Devices) {
                        entries.push(dir_entry_simple("devices", FsNodeKind::File, 0)?);
                    }
                    if self.sys_runtime.is_some() && self.can_read_topic(SysWatchTopic::Node) {
                        entries.push(dir_entry_simple("node", FsNodeKind::File, 0)?);
                    }
                    if self.can_read_topic(SysWatchTopic::Packages) {
                        entries.push(dir_entry_simple("packages", FsNodeKind::File, 0)?);
                    }
                    entries.push(dir_entry_simple("sdk", FsNodeKind::Directory, 0)?);
                    if self.can_read_topic(SysWatchTopic::Spaces) {
                        entries.push(dir_entry_simple("spaces", FsNodeKind::File, 0)?);
                    }
                    if self.sys_runtime.is_some() && self.can_read_topic(SysWatchTopic::Storage) {
                        entries.push(dir_entry_simple("storage", FsNodeKind::File, 0)?);
                    }
                    Ok(entries)
                }
                SysPathKind::StaticSdk => self.static_sys.readdir(path).await,
                SysPathKind::StaticApps => {
                    if !self.can_read_apps_tree() {
                        return Err(FsError::NotFound);
                    }
                    self.static_sys.readdir(path).await
                }
                SysPathKind::Topic(topic) => {
                    if !self.can_read_topic(topic) {
                        return Err(FsError::NotFound);
                    }
                    Err(FsError::NotADirectory)
                }
                SysPathKind::Unknown => Err(FsError::NotFound),
            }
        })
    }

    fn read<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        Box::pin(async move {
            match Self::classify_relative(path) {
                SysPathKind::Root => Err(FsError::IsADirectory),
                SysPathKind::StaticSdk => self.static_sys.read(path).await,
                SysPathKind::StaticApps => {
                    if !self.can_read_apps_tree() {
                        return Err(FsError::NotFound);
                    }
                    self.static_sys.read(path).await
                }
                SysPathKind::Topic(topic) => {
                    self.render_topic(topic).await.map(|arc| (*arc).clone())
                }
                SysPathKind::Unknown => Err(FsError::NotFound),
            }
        })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a FsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        Box::pin(async move {
            match Self::classify_relative(path) {
                SysPathKind::Root => Err(FsError::IsADirectory),
                SysPathKind::StaticSdk => self.static_sys.read_range(path, offset, len).await,
                SysPathKind::StaticApps => {
                    if !self.can_read_apps_tree() {
                        return Err(FsError::NotFound);
                    }
                    self.static_sys.read_range(path, offset, len).await
                }
                SysPathKind::Topic(topic) => {
                    let bytes = self.render_topic(topic).await?;
                    let total_size = bytes.len() as u64;
                    let (start, end, eof) = clamp_byte_range(total_size, offset, len);
                    let s = usize::try_from(start).unwrap_or(bytes.len());
                    let e = usize::try_from(end).unwrap_or(bytes.len());
                    FsReadChunk::new(bytes[s..e].to_vec(), total_size, eof)
                }
                SysPathKind::Unknown => Err(FsError::NotFound),
            }
        })
    }

    fn write<'a>(
        &'a self,
        _path: &'a FsPath,
        _data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn mkdir<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn remove<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn rename<'a>(
        &'a self,
        _from: &'a FsPath,
        _to: &'a FsPath,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn watch<'a>(
        &'a self,
        path: &'a FsPath,
        recursive: bool,
        on_event: FsWatchCallback,
    ) -> ScopedFuture<'a, Result<Box<dyn FsWatchGuard>, FsError>> {
        Box::pin(async move {
            if path.is_root() {
                return self
                    .watch_hub
                    .subscribe(None, Arc::clone(&self.caps), on_event);
            }
            if let Some(topic) = SysWatchTopic::from_rel_path(path) {
                if !self.can_read_topic(topic) {
                    return Err(FsError::NotFound);
                }
                return self
                    .watch_hub
                    .subscribe(Some(topic), Arc::clone(&self.caps), on_event);
            }
            let first = path.segments().next();
            if first == Some("apps") && !self.can_read_apps_tree() {
                return Err(FsError::NotFound);
            }
            if matches!(first, Some("sdk" | "apps")) {
                return self.static_sys.watch(path, recursive, on_event).await;
            }
            Err(FsError::NotFound)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_node_never_reports_online_or_synced() {
        let (online, syncing, conn) = compute_node_connectivity(0, 0, false, false);
        assert!(!online);
        assert!(!syncing);
        assert_eq!(conn, SysConnectivityState::Offline);

        let sync_state =
            compute_space_sync_state(online, 0, true, 1, 1, Some(DomainSyncPhaseKind::Idle));
        assert_eq!(sync_state, SysSpaceSyncState::Offline);
    }

    #[test]
    fn relay_connected_distinguishes_single_device_personal_from_multi_device_idle() {
        let (online, syncing, conn) = compute_node_connectivity(0, 1, true, false);
        assert!(online);
        assert!(!syncing);
        assert_eq!(conn, SysConnectivityState::Relay);

        // Single-device personal Space on relay is synced.
        assert_eq!(
            compute_space_sync_state(online, 0, true, 1, 1, Some(DomainSyncPhaseKind::Idle)),
            SysSpaceSyncState::Synced
        );
        // Multi-device personal Space with 0 active peers is idle (not falsely synced).
        assert_eq!(
            compute_space_sync_state(online, 0, true, 1, 2, Some(DomainSyncPhaseKind::Idle)),
            SysSpaceSyncState::Idle
        );
        // Shared Space with 0 active peers is idle.
        assert_eq!(
            compute_space_sync_state(online, 0, false, 3, 1, Some(DomainSyncPhaseKind::Idle)),
            SysSpaceSyncState::Idle
        );
        // Connected peer with idle phase is synced.
        assert_eq!(
            compute_space_sync_state(true, 1, false, 3, 1, Some(DomainSyncPhaseKind::Idle)),
            SysSpaceSyncState::Synced
        );
        // Active metadata sync overrides to syncing while online.
        assert_eq!(
            compute_space_sync_state(
                true,
                1,
                false,
                3,
                1,
                Some(DomainSyncPhaseKind::SyncingMetadata)
            ),
            SysSpaceSyncState::Syncing
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn dev_mounts_and_sys_views_enforce_live_capabilities_and_watch_revocation() {
        use std::num::NonZeroU32;

        use node_substrate::hal::{EnvPort, KeyPort, RawStorePort};
        use node_substrate::mem_hal::{
            DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore,
        };
        use node_substrate::{EndpointId, LocalNode, UserIdentity};
        use peer_fabric::{FabricNode, PeerCaps, ProtocolFlags, SpaceId, StorageClass};
        use space_fs::{DevBackend, Namespace, StaticTreeBackend};

        use crate::SpaceOs;
        use crate::runtime_services::fs_watch::FsWatchRegistry;
        use crate::runtime_services::instances::LaunchOrigin;
        use crate::runtime_services::model::{PermissionDecisionKind, PermissionTargetInput};
        use crate::runtime_services::process::{ProcessManager, TargetKind};
        use crate::runtime_services::sys_tree::SysTree;

        // 1. Verify `/dev/mounts` reflects live namespace mounts and stays read-only.
        let ns = Arc::new(Namespace::new());
        let dev = Arc::new(DevBackend::with_namespace(
            7,
            "00",
            "sys.test",
            Arc::downgrade(&ns),
        ));
        ns.bind(FsPath::parse("/dev").expect("dev"), dev, true, "dev")
            .expect("bind dev");
        let mounts_bytes = ns
            .read(&FsPath::parse("/dev/mounts").expect("mounts"))
            .await
            .expect("read /dev/mounts");
        let mounts_val: serde_json::Value =
            serde_json::from_slice(&mounts_bytes).expect("parse /dev/mounts");
        assert_eq!(mounts_val["schemaVersion"], 1);
        assert_eq!(mounts_val["mounts"].as_array().map(Vec::len), Some(1));
        assert_eq!(mounts_val["mounts"][0]["mountPoint"], "/dev");
        assert!(matches!(
            ns.write(&FsPath::parse("/dev/mounts").expect("mounts"), b"{}")
                .await,
            Err(FsError::ReadOnly)
        ));

        // 2. Boot a real in-memory FabricNode + ProcessManager with runtime context.
        let hub = InMemoryNetHub::new();
        let local = LocalNode::open_store(
            hub.register_endpoint(EndpointId::from_bytes([0x61; 32])),
            Arc::new(InMemoryRawStore::new()) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed([0x62; 32])) as Arc<dyn KeyPort>,
            Arc::new(DeterministicEnv::new(1_000, 1_750_000_000_000)) as Arc<dyn EnvPort>,
        )
        .await
        .expect("open store");
        let user = UserIdentity::from_seed([0x63; 32]);
        let _ = local
            .initialize_identity(&user, [0x64; 32])
            .await
            .expect("init identity");
        let fabric_node = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                StorageClass::Durable,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("boot fabric");
        let fabric: Arc<dyn FabricFacade> = fabric_node;
        let personal = SpaceId::personal(user.user_id());
        let data_plane: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;
        let os = SpaceOs::new(Arc::clone(&data_plane));
        let _ = os
            .create_space(
                personal.default_domain(),
                "/personal",
                BTreeMap::new(),
                [0x01; 32],
            )
            .await
            .expect("create personal space");

        const TEST_ICON_WEBP: &[u8] = &[
            82, 73, 70, 70, 30, 0, 0, 0, 87, 69, 66, 80, 86, 80, 56, 76, 17, 0, 0, 0, 47, 1, 64, 0,
            0, 7, 208, 162, 198, 84, 186, 255, 129, 136, 232, 127, 0, 0,
        ];
        const WB_MANIFEST: &[u8] = br#"{
            "name": "sys.workbench",
            "version": "0.1.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Workbench" },
                "icon": "assets/icon.webp",
                "units": [{
                    "id": "main",
                    "kind": "surface",
                    "entry": "index.html",
                    "provides": ["sys.surface.wm@1"],
                    "capabilities": [
                        {
                            "id": "srv:connect",
                            "arguments": {
                                "contracts": [
                                    "kernel.wm@1",
                                    "kernel.spaces.read@1",
                                    "kernel.host.node@1",
                                    "kernel.pkg.read@1",
                                    "kernel.portal.pick@1"
                                ]
                            },
                            "reason": { "en": "Read live kernel views and manage workspace" }
                        }
                    ]
                }]
            }
        }"#;
        const MIN_MANIFEST: &[u8] = br#"{
            "name": "sys.minimal",
            "version": "0.1.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Minimal" },
                "icon": "assets/icon.webp",
                "units": [{
                    "id": "main",
                    "kind": "surface",
                    "entry": "index.html",
                    "capabilities": []
                }]
            }
        }"#;

        let static_backend = StaticTreeBackend::from_assets(&[
            ("/sdk/spacekernel.js", b"// sdk"),
            ("/apps/sys.workbench/package.json", WB_MANIFEST),
            ("/apps/sys.workbench/assets/icon.webp", TEST_ICON_WEBP),
            ("/apps/sys.workbench/index.html", b"<html></html>"),
            ("/apps/sys.minimal/package.json", MIN_MANIFEST),
            ("/apps/sys.minimal/assets/icon.webp", TEST_ICON_WEBP),
            ("/apps/sys.minimal/index.html", b"<html></html>"),
        ])
        .expect("build static sys tree");
        let sys_tree = Arc::new(SysTree::from_static(Arc::new(static_backend)));
        let staged = Arc::new(StagedSpaceRegistry::default());
        let pm = ProcessManager::with_runtime(
            Arc::clone(&fabric),
            sys_tree,
            staged,
            None,
            "/tmp/test-node".to_owned(),
        );

        // Privileged workbench reads all `/sys/*` views + watches `/sys/spaces` & `/sys/node`.
        let wb = pm
            .spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("spawn workbench");
        let wb_proc = pm.process(wb.pid).expect("wb proc");

        // Minimal process sees ONLY `/sys/sdk`; all privileged views return NotFound.
        let (min_launched, _) = pm
            .spawn_instance(
                wb.pid,
                None,
                "sys.minimal",
                LaunchOrigin::Launcher,
                None,
                None,
                None,
            )
            .await
            .expect("spawn minimal");
        let min_launched = min_launched.expect("minimal launched");
        let min_proc = pm.process(min_launched.pid).expect("min proc");
        let min_sys_entries: Vec<String> = min_proc
            .namespace
            .readdir(&FsPath::parse("/sys").expect("sys"))
            .await
            .expect("readdir /sys")
            .into_iter()
            .map(|e| e.name.as_str().to_owned())
            .collect();
        assert_eq!(min_sys_entries, vec!["sdk".to_owned()]);
        for denied in [
            "/sys/spaces",
            "/sys/node",
            "/sys/devices",
            "/sys/storage",
            "/sys/packages",
            "/sys/apps",
        ] {
            assert!(
                matches!(
                    min_proc
                        .namespace
                        .read(&FsPath::parse(denied).expect("p"))
                        .await,
                    Err(FsError::NotFound)
                ),
                "unprivileged process must get NotFound on {denied}"
            );
        }

        let spaces_json: serde_json::Value = serde_json::from_slice(
            &wb_proc
                .namespace
                .read(&FsPath::parse("/sys/spaces").expect("spaces"))
                .await
                .expect("read /sys/spaces"),
        )
        .expect("parse spaces");
        assert_eq!(spaces_json["schemaVersion"], 1);
        assert_eq!(spaces_json["spaces"].as_array().map(Vec::len), Some(1));
        assert_eq!(spaces_json["spaces"][0]["syncState"], "offline");

        let node_json: serde_json::Value = serde_json::from_slice(
            &wb_proc
                .namespace
                .read(&FsPath::parse("/sys/node").expect("node"))
                .await
                .expect("read /sys/node"),
        )
        .expect("parse node");
        assert_eq!(node_json["online"], false);
        assert_eq!(node_json["relayConnected"], false);

        let devices_json: serde_json::Value = serde_json::from_slice(
            &wb_proc
                .namespace
                .read(&FsPath::parse("/sys/devices").expect("devices"))
                .await
                .expect("read /sys/devices"),
        )
        .expect("parse devices");
        assert_eq!(devices_json["devices"].as_array().map(Vec::len), Some(1));

        let storage_json: serde_json::Value = serde_json::from_slice(
            &wb_proc
                .namespace
                .read(&FsPath::parse("/sys/storage").expect("storage"))
                .await
                .expect("read /sys/storage"),
        )
        .expect("parse storage");
        assert_eq!(storage_json["schemaVersion"], 1);

        let pkgs_json: serde_json::Value = serde_json::from_slice(
            &wb_proc
                .namespace
                .read(&FsPath::parse("/sys/packages").expect("packages"))
                .await
                .expect("read /sys/packages"),
        )
        .expect("parse packages");
        assert!(
            pkgs_json["packages"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        );

        // Backend-native fs.watch on `/sys/spaces`, `/sys/node`, `/sys` dir, and `/dev/mounts`
        // flows uniformly through `Namespace::watch` with zero path hardcoding in `FsWatchRegistry`.
        let watches = FsWatchRegistry::new();
        let mut backend_rx = watches.subscribe_backend_events();
        let w_spaces = watches
            .register_watch(
                &data_plane,
                &wb_proc,
                &FsPath::parse("/sys/spaces").expect("spaces"),
                false,
            )
            .await
            .expect("watch /sys/spaces");
        let w_node = watches
            .register_watch(
                &data_plane,
                &wb_proc,
                &FsPath::parse("/sys/node").expect("node"),
                false,
            )
            .await
            .expect("watch /sys/node");
        let w_sys_dir = watches
            .register_watch(
                &data_plane,
                &wb_proc,
                &FsPath::parse("/sys").expect("sys"),
                false,
            )
            .await
            .expect("watch /sys dir");
        let w_mounts = watches
            .register_watch(
                &data_plane,
                &wb_proc,
                &FsPath::parse("/dev/mounts").expect("mounts"),
                false,
            )
            .await
            .expect("watch /dev/mounts");
        assert!(
            watches
                .register_watch(
                    &data_plane,
                    &min_proc,
                    &FsPath::parse("/sys/spaces").expect("spaces"),
                    false,
                )
                .await
                .is_err(),
            "unprivileged watch on /sys/spaces must fail closed"
        );

        // Open a read handle on `/sys/spaces` to verify hot-revoke evicts open handles too.
        let open_spaces_h = wb_proc
            .namespace
            .open(&FsPath::parse("/sys/spaces").expect("spaces"), false)
            .await
            .expect("open /sys/spaces");

        pm.notify_sys_topic(SysWatchTopic::Spaces);
        let mut fired = Vec::new();
        while let Ok(ev) = backend_rx.try_recv() {
            fired.push((ev.watch_id, ev.path));
        }
        assert!(fired.contains(&(w_spaces.watch_id.clone(), "/sys/spaces".to_owned())));
        assert!(fired.contains(&(w_sys_dir.watch_id.clone(), "/sys/spaces".to_owned())));
        assert!(!fired.iter().any(|(id, _)| id == &w_node.watch_id));

        // Hot-revoke `kernel.spaces.read@1` while keeping `kernel.host.node@1`.
        let _ = pm
            .permissions_set_by_host(
                &wb_proc.package_ref.canonical_key(),
                &wb_proc.unit_id,
                &PermissionTargetInput::Capability {
                    key: GrantedCapability::kernel_srv(KernelContract::SpacesRead).to_key(),
                },
                PermissionDecisionKind::Deny,
                None,
            )
            .await
            .expect("revoke spaces.read");
        watches.prune_for_pid(wb.pid, &pm);

        assert!(matches!(
            wb_proc.namespace.handle_meta(open_spaces_h),
            Err(FsError::NotFound)
        ));
        assert!(matches!(
            wb_proc
                .namespace
                .read(&FsPath::parse("/sys/spaces").expect("spaces"))
                .await,
            Err(FsError::NotFound)
        ));

        pm.notify_sys_topic(SysWatchTopic::Spaces);
        assert!(
            backend_rx.try_recv().is_err(),
            "revoked /sys/spaces watch and /sys dir watch must not leak revoked topic events"
        );

        // Unrelated `/sys/node` watch remains alive and fires without mount-generation churn!
        pm.notify_sys_topic(SysWatchTopic::Node);
        let mut node_fired = Vec::new();
        while let Ok(ev) = backend_rx.try_recv() {
            node_fired.push((ev.watch_id, ev.path));
        }
        assert!(node_fired.contains(&(w_node.watch_id.clone(), "/sys/node".to_owned())));
        assert!(node_fired.contains(&(w_sys_dir.watch_id.clone(), "/sys/node".to_owned())));

        // Binding a mount in `wb_proc.namespace` automatically wakes `/dev/mounts` watchers!
        wb_proc
            .namespace
            .bind(
                FsPath::parse("/tmp/demo").expect("demo"),
                Arc::new(space_fs::MemoryBackend::new()),
                true,
                "demo",
            )
            .expect("bind demo");
        let mount_ev = backend_rx
            .try_recv()
            .expect("/dev/mounts watch must fire on namespace bind");
        assert_eq!(mount_ev.watch_id, w_mounts.watch_id);
        assert_eq!(mount_ev.path, "/dev/mounts");

        // External Web handle registration enforces PortalPick + `web_h` prefix, keeps
        // `/dev/mounts` `stat.size == read.len()`, exposes `/open/web_h*`, and wakes `/dev/mounts`.
        assert!(matches!(
            pm.register_external_mount(min_launched.pid, "web_h_denied", false, None),
            Err(FsError::PermissionDenied)
        ));
        assert!(matches!(
            pm.register_external_mount(wb.pid, "h_not_web", false, None),
            Err(FsError::InvalidInput(_))
        ));
        let after_reg = pm
            .register_external_mount(wb.pid, "web_h_demo1", false, Some("device-web"))
            .expect("register external web mount");
        assert!(
            after_reg
                .iter()
                .any(|m| m.mount_point == "/open/web_h_demo1"
                    && m.readonly
                    && m.source == "device-web")
        );
        let reg_ev = backend_rx
            .try_recv()
            .expect("/dev/mounts watch must fire when registering external Web mount");
        assert_eq!(reg_ev.watch_id, w_mounts.watch_id);
        assert_eq!(reg_ev.path, "/dev/mounts");

        let dev_mounts_stat = wb_proc
            .namespace
            .stat(&FsPath::parse("/dev/mounts").expect("mounts"))
            .await
            .expect("stat /dev/mounts");
        let dev_mounts_bytes = wb_proc
            .namespace
            .read(&FsPath::parse("/dev/mounts").expect("mounts"))
            .await
            .expect("read /dev/mounts");
        assert_eq!(dev_mounts_stat.size, dev_mounts_bytes.len() as u64);
        let dev_mounts_doc: serde_json::Value =
            serde_json::from_slice(&dev_mounts_bytes).expect("parse /dev/mounts");
        assert!(
            dev_mounts_doc["mounts"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|m| m["mountPoint"] == "/open/web_h_demo1"))
        );
        let open_entries = wb_proc
            .namespace
            .readdir(&FsPath::parse("/open").expect("open"))
            .await
            .expect("readdir /open");
        assert!(
            open_entries
                .iter()
                .any(|e| e.name.as_str() == "web_h_demo1")
        );

        let after_unreg = pm
            .unregister_external_mount(wb.pid, "web_h_demo1")
            .expect("unregister external web mount");
        assert!(
            !after_unreg
                .iter()
                .any(|m| m.mount_point == "/open/web_h_demo1")
        );
        let unreg_ev = backend_rx
            .try_recv()
            .expect("/dev/mounts watch must fire when unregistering external Web mount");
        assert_eq!(unreg_ev.watch_id, w_mounts.watch_id);
        assert_eq!(unreg_ev.path, "/dev/mounts");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn storage_record_notifications_coalesce_leading_and_trailing_while_explicit_is_immediate()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hub = Arc::new(SysWatchHub::with_storage_cooldown(Duration::from_millis(
            60,
        )));
        let caps = Arc::new(RwLock::new(BTreeSet::from([
            GrantedCapability::kernel_srv(KernelContract::HostNode),
        ])));
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_cb = Arc::clone(&hits);
        let _guard = hub
            .subscribe(
                Some(SysWatchTopic::Storage),
                Arc::clone(&caps),
                Arc::new(move |_| {
                    hits_cb.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .expect("subscribe storage");

        let ev = FabricEvent::RecordAccepted {
            domain: peer_fabric::AccessDomainId::from_bytes([0x01; 32]),
            object: peer_fabric::ObjectId::from_bytes([0x02; 32]),
            record_id: peer_fabric::RecordId::from_bytes([0x03; 32]),
        };

        // Burst of 50 RecordAccepted events fires only 1 leading edge synchronously.
        for _ in 0..50 {
            hub.notify_fabric_event(&ev);
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "burst must coalesce to one immediate leading notification"
        );

        // After the cooldown window elapses, exactly 1 trailing notification fires.
        n0_future::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "coalesced burst must emit one trailing notification after cooldown"
        );

        // Inside the new cooldown window (only ~40ms since the trailing flush), another burst
        // arms a trailing timer without firing immediately; explicit `notify(Storage)` fires
        // immediately and cancels the pending trailing timer so no duplicate fires afterwards.
        hub.notify_fabric_event(&ev);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "event within cooldown after trailing flush must stay throttled"
        );
        hub.notify(SysWatchTopic::Storage);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            3,
            "explicit storage mutation must deliver immediately"
        );
        n0_future::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            3,
            "explicit notify must cancel any pending trailing timer"
        );

        // Once the cooldown window has elapsed, a fresh RecordAccepted fires immediately again.
        hub.notify_fabric_event(&ev);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            4,
            "event after full cooldown must fire leading edge immediately"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn sys_snapshot_singleflight_coalesces_concurrent_reads_and_invalidates_on_notify() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hub = Arc::new(SysWatchHub::new());
        let renders = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(tokio::sync::Notify::new());

        // Launch 5 concurrent callers at revision 1; only ONE render should execute.
        let mut futs = Vec::new();
        for _ in 0..5 {
            let hub = Arc::clone(&hub);
            let renders = Arc::clone(&renders);
            let barrier = Arc::clone(&barrier);
            futs.push(async move {
                hub.get_or_render(SysWatchTopic::Spaces, || {
                    let renders = Arc::clone(&renders);
                    let barrier = Arc::clone(&barrier);
                    async move {
                        let n = renders.fetch_add(1, Ordering::SeqCst) + 1;
                        barrier.notified().await;
                        Ok(format!("rev-{n}").into_bytes())
                    }
                })
                .await
                .expect("render")
            });
        }

        let release = async {
            n0_future::time::sleep(Duration::from_millis(20)).await;
            barrier.notify_waiters();
        };
        let (results, ()) = n0_future::future::zip(n0_future::join_all(futs), release).await;
        assert_eq!(renders.load(Ordering::SeqCst), 1);
        for bytes in results {
            assert_eq!(bytes.as_slice(), b"rev-1");
        }

        // Immediate follow-up read within TTL reuses cached bytes without re-rendering.
        let cached = hub
            .get_or_render(SysWatchTopic::Spaces, || async {
                renders.fetch_add(1, Ordering::SeqCst);
                Ok(b"should-not-run".to_vec())
            })
            .await
            .expect("cached");
        assert_eq!(cached.as_slice(), b"rev-1");
        assert_eq!(renders.load(Ordering::SeqCst), 1);

        // Notifying Spaces bumps revision and forces immediate fresh render with 0ms staleness.
        hub.notify(SysWatchTopic::Spaces);
        let fresh = hub
            .get_or_render(SysWatchTopic::Spaces, || async {
                renders.fetch_add(1, Ordering::SeqCst);
                Ok(b"rev-2".to_vec())
            })
            .await
            .expect("fresh");
        assert_eq!(fresh.as_slice(), b"rev-2");
        assert_eq!(renders.load(Ordering::SeqCst), 2);
    }
}
