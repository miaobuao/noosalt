use std::collections::{BTreeMap, HashMap};
#[cfg(not(target_arch = "wasm32"))]
use std::ffi::OsString;
#[cfg(not(target_arch = "wasm32"))]
use std::fs::OpenOptions;
use std::future::Future;
#[cfg(not(target_arch = "wasm32"))]
use std::io::Write;
#[cfg(not(target_arch = "wasm32"))]
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::ops::Deref;
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use crdt_doc::{CrdtDoc, DocEdit};
use identity_root::{EncryptedRecoveryCard, RecoveryCard};
#[cfg(not(target_arch = "wasm32"))]
use iroh::RelayMode;
use iroh::endpoint::presets;
#[cfg(target_arch = "wasm32")]
use local_repository::wasm::{NamespaceAccess, NamespaceLease, NamespaceOpenError};
#[cfg(not(target_arch = "wasm32"))]
use local_repository::{FileObjectRepository, SqliteInstallationRepository, SqliteRepository};
#[cfg(target_arch = "wasm32")]
use local_repository::{WebInstallationRepository, WebObjectRepository};
use peer_runtime::{
    DomainSyncPhase, ObservationBatch, ObserveScope, OsEntropy, ProductEvent, RuntimeConfig,
    RuntimeCursor, RuntimeError, RuntimeHandle, SequencedEvent,
};
use peer_transport::TransportEndpoint;
use peer_workflows::product::DirectoryListing;
use peer_workflows::{
    ApproverPairingPhase, ClaimerInvitationPhase, EnrolleePairingPhase, Host, HostError,
    HostLockState, IntentError, KeyHostInteraction, OutboxExecution, ProductError,
    RecoveryMaterialHost, RecoverySetupRequest,
};
#[cfg(not(target_arch = "wasm32"))]
use platform_keyhost::FileRecoveryMaterialHost;
use platform_keyhost::HandoverRecoveryMaterialHost;
use protocol_crypto::EntropySource;
use protocol_types::{
    AccessDomainId, DeviceId, EndpointId, EntryId, EntryName, FileImportId, InvitationId,
    OperationId, PairingCeremonyId, ResourceId, ResourceKind, ResourceRef, SpaceId, UserControlId,
    UserId,
};
use replica_kernel::GrantAudience;
use replica_kernel::Subject;
use replica_kernel::authority::Role;
#[cfg(target_arch = "wasm32")]
use replica_kernel::repository::InstallationRepository;

use crate::accounts::{AccountBinding, ensure_no_duplicate_user, record_bound_identity};
use crate::bundle::{
    InvitationBundleV1, InvitationEntrypoint, PairingBundleV1, RecoveryAssistBundleV1,
};
use crate::error::{ClientError, ClientErrorCode, is_missing_object};
#[cfg(not(target_arch = "wasm32"))]
use crate::keyhost::{ClientKeyHost, resolve_key_file_path};
#[cfg(target_arch = "wasm32")]
use crate::keyhost::{
    KeyHostInitializationState, flush_client_key_host, inspect_client_key_host_for_initialization,
    open_client_key_host,
};
use crate::keyhost::{load_or_create_endpoint_key, load_subject_hint, save_subject_hint};
use crate::model::*;
use crate::{CLIENT_IDENTITY_PROFILE, CLIENT_PROTOCOL_PROFILE};
use space_apps::{
    ApprovedMount, BindingMatchKind, BindingScope, CAP_SHELL_EXEC, LaunchMode, MatchTier,
    OpenDecisionKind as CoreOpenDecision, PackageInstallStatus, ProcessKind, ProcessManager,
    SpaceIconCache, TargetKind, UnitActivation, UnitKind, clear_space_icon as clear_space_icon_vfs,
    resolve_space_icon_data_url, set_space_icon as set_space_icon_vfs,
};
#[cfg(not(target_arch = "wasm32"))]
use space_shell::{ShellSession, TerminalSession, TerminalStatusKind};
use space_vfs::{StaticTreeBackend, VfsError, VfsNodeKind as CoreVfsNodeKind, VfsPath};
use space_vfs_adapters::SpaceBackend;
use zeroize::Zeroizing;

#[cfg(not(target_arch = "wasm32"))]
type ShellTable = tokio::sync::Mutex<BTreeMap<u64, Arc<tokio::sync::Mutex<ShellSession>>>>;
#[cfg(not(target_arch = "wasm32"))]
type PtyEntry = (u64, Arc<tokio::sync::Mutex<TerminalSession>>);
#[cfg(not(target_arch = "wasm32"))]
type PtyTable = tokio::sync::Mutex<BTreeMap<u64, PtyEntry>>;
type HostRuntimeHandle = RuntimeHandle<HostRepo, HostObjects>;
type NodeIconCacheParts = (NodeDirectory, HostRuntimeHandle, Arc<SpaceIconCache>);
type NodeVfsParts = (
    NodeDirectory,
    HostRuntimeHandle,
    Arc<ProcessManager<HostRepo, HostObjects>>,
);

#[cfg(not(target_arch = "wasm32"))]
struct ShellRuntimeState {
    shells: ShellTable,
    ptys: PtyTable,
    next_pty_id: AtomicU64,
}

#[cfg(not(target_arch = "wasm32"))]
impl ShellRuntimeState {
    fn new() -> Self {
        Self {
            shells: tokio::sync::Mutex::new(BTreeMap::new()),
            ptys: tokio::sync::Mutex::new(BTreeMap::new()),
            next_pty_id: AtomicU64::new(1),
        }
    }

    async fn remove_pids(&self, pids: &[u64]) {
        if pids.is_empty() {
            return;
        }
        {
            let mut shells = self.shells.lock().await;
            for p in pids {
                shells.remove(p);
            }
        }
        {
            let mut ptys = self.ptys.lock().await;
            ptys.retain(|_, (owner_pid, _)| !pids.contains(owner_pid));
        }
    }

    async fn clear(&self) {
        self.shells.lock().await.clear();
        self.ptys.lock().await.clear();
    }

    fn try_clear(&self) {
        if let Ok(mut shells) = self.shells.try_lock() {
            shells.clear();
        }
        if let Ok(mut ptys) = self.ptys.try_lock() {
            ptys.clear();
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
type HostRepo = SqliteInstallationRepository;
#[cfg(not(target_arch = "wasm32"))]
type HostObjects = FileObjectRepository;

#[cfg(target_arch = "wasm32")]
type HostRepo = WebInstallationRepository;
#[cfg(target_arch = "wasm32")]
type HostObjects = WebObjectRepository;

#[derive(Clone)]
struct NodeDirectory {
    name: String,
    #[cfg(target_arch = "wasm32")]
    access: NamespaceAccess,
    #[cfg(target_arch = "wasm32")]
    key_host: Arc<WebKeyHostActivity>,
}

impl Deref for NodeDirectory {
    type Target = str;

    fn deref(&self) -> &str {
        &self.name
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl AsRef<std::ffi::OsStr> for NodeDirectory {
    fn as_ref(&self) -> &std::ffi::OsStr {
        self.name.as_ref()
    }
}

#[cfg(target_arch = "wasm32")]
struct WebKeyHostActivity {
    serial: Arc<tokio::sync::Mutex<()>>,
    failure: Mutex<Option<ClientError>>,
}

#[cfg(target_arch = "wasm32")]
impl NodeDirectory {
    fn for_lease(lease: &NamespaceLease) -> Self {
        Self {
            name: lease.namespace().to_owned(),
            access: lease.access(),
            key_host: Arc::new(WebKeyHostActivity {
                serial: Arc::new(tokio::sync::Mutex::new(())),
                failure: Mutex::new(None),
            }),
        }
    }

    fn key_host_failure(&self) -> Result<(), ClientError> {
        let failure = self
            .key_host
            .failure
            .lock()
            .map_err(|_| ClientError::internal("key host activity poisoned"))?;
        match failure.as_ref() {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    async fn run_key_host<T: 'static>(
        &self,
        operation: impl Future<Output = Result<T, ClientError>> + 'static,
    ) -> Result<T, ClientError> {
        // Waiting for the serial slot is cancellable; once an IndexedDB or
        // WebCrypto operation starts it must finish before the lease releases.
        let serial = Arc::clone(&self.key_host.serial).lock_owned().await;
        self.key_host_failure()?;
        let key_host = Arc::clone(&self.key_host);
        self.access
            .run(async move {
                let _serial = serial;
                let result = operation.await;
                if let Err(error) = &result
                    && let Ok(mut failure) = key_host.failure.lock()
                {
                    failure.get_or_insert_with(|| error.clone());
                }
                result
            })
            .await
            .map_err(|error| ClientError::repository("access storage", error))?
    }
}

struct NodeEntry {
    data_dir: NodeDirectory,
    relay_enabled: bool,
    handle: RuntimeHandle<HostRepo, HostObjects>,
    vfs_apps: Arc<ProcessManager<HostRepo, HostObjects>>,
    #[cfg(not(target_arch = "wasm32"))]
    shell_state: Arc<ShellRuntimeState>,
    space_icon_cache: Arc<SpaceIconCache>,
    account_binding: Option<AccountBinding>,
    recorded_subject: Mutex<Option<Subject>>,
    #[cfg(target_arch = "wasm32")]
    lease: Option<NamespaceLease>,
}

#[cfg(target_arch = "wasm32")]
impl Drop for NodeEntry {
    fn drop(&mut self) {
        self.vfs_apps.invalidate_all();
        if let Some(lease) = self.lease.take() {
            let _ = lease.begin_close();
            self.handle.begin_shutdown();
            let handle = self.handle.clone();
            // An unexpected registry/close drop must stop the host before the
            // lease's no-flush fallback invalidates and releases its mount.
            wasm_bindgen_futures::spawn_local(async move {
                handle.shutdown().await;
                drop(lease);
            });
        }
    }
}

static NODES: OnceLock<Mutex<BTreeMap<u64, NodeEntry>>> = OnceLock::new();
static NEXT_NODE_ID: AtomicU64 = AtomicU64::new(1);

#[cfg(not(target_arch = "wasm32"))]
static TOKIO_RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

#[cfg(not(target_arch = "wasm32"))]
fn tokio_rt() -> &'static tokio::runtime::Runtime {
    TOKIO_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("build client-core tokio runtime")
    })
}

fn nodes_map() -> &'static Mutex<BTreeMap<u64, NodeEntry>> {
    NODES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn run_on_runtime<T: Send + 'static>(
    fut: impl Future<Output = Result<T, ClientError>> + Send + 'static,
) -> Result<T, ClientError> {
    tokio_rt()
        .spawn(fut)
        .await
        .map_err(|err| ClientError::internal(format!("runtime task join error: {err}")))?
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn run_on_runtime<'a, T: 'a>(
    fut: impl Future<Output = Result<T, ClientError>> + 'a,
) -> std::pin::Pin<Box<dyn Future<Output = Result<T, ClientError>> + 'a>> {
    Box::pin(fut)
}

fn get_node(
    node_id: u64,
) -> Result<(NodeDirectory, bool, RuntimeHandle<HostRepo, HostObjects>), ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok((
        entry.data_dir.clone(),
        entry.relay_enabled,
        entry.handle.clone(),
    ))
}

fn get_node_with_icon_cache(node_id: u64) -> Result<NodeIconCacheParts, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok((
        entry.data_dir.clone(),
        entry.handle.clone(),
        Arc::clone(&entry.space_icon_cache),
    ))
}

pub(crate) fn get_node_binding(node_id: u64) -> Result<Option<AccountBinding>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok(entry.account_binding.clone())
}

pub(crate) fn get_node_handle(
    node_id: u64,
) -> Result<Option<RuntimeHandle<HostRepo, HostObjects>>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    Ok(guard.get(&node_id).map(|entry| entry.handle.clone()))
}

pub(crate) fn find_open_node_for_binding(
    binding: &AccountBinding,
) -> Result<Option<u64>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    Ok(guard.iter().find_map(|(id, entry)| {
        entry
            .account_binding
            .as_ref()
            .is_some_and(|b| b.root_key == binding.root_key && b.account_id == binding.account_id)
            .then_some(*id)
    }))
}

pub(crate) fn open_nodes_for_binding(binding: &AccountBinding) -> Result<Vec<u64>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    Ok(guard
        .iter()
        .filter_map(|(id, entry)| {
            entry
                .account_binding
                .as_ref()
                .is_some_and(|b| {
                    b.root_key == binding.root_key && b.account_id == binding.account_id
                })
                .then_some(*id)
        })
        .collect())
}

pub(crate) fn open_nodes_for_root(root_key: &str) -> Result<Vec<u64>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    Ok(guard
        .iter()
        .filter_map(|(id, entry)| {
            entry
                .account_binding
                .as_ref()
                .is_some_and(|b| b.root_key == root_key)
                .then_some(*id)
        })
        .collect())
}

#[expect(clippy::type_complexity)]
pub(crate) fn other_bound_handles(
    binding: &AccountBinding,
) -> Result<Vec<(AccountBinding, RuntimeHandle<HostRepo, HostObjects>)>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    Ok(guard
        .values()
        .filter_map(|entry| {
            entry
                .account_binding
                .as_ref()
                .filter(|b| b.root_key == binding.root_key && b.account_id != binding.account_id)
                .map(|b| (b.clone(), entry.handle.clone()))
        })
        .collect())
}

pub(crate) fn has_recorded_subject(node_id: u64, subject: Subject) -> Result<bool, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let Some(entry) = guard.get(&node_id) else {
        return Ok(false);
    };
    let recorded = entry
        .recorded_subject
        .lock()
        .map_err(|_| ClientError::internal("recorded subject lock poisoned"))?;
    Ok(*recorded == Some(subject))
}

pub(crate) fn mark_recorded_subject(node_id: u64, subject: Subject) -> Result<(), ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    if let Some(entry) = guard.get(&node_id) {
        let mut recorded = entry
            .recorded_subject
            .lock()
            .map_err(|_| ClientError::internal("recorded subject lock poisoned"))?;
        *recorded = Some(subject);
    }
    Ok(())
}

fn get_node_vfs(node_id: u64) -> Result<NodeVfsParts, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok((
        entry.data_dir.clone(),
        entry.handle.clone(),
        Arc::clone(&entry.vfs_apps),
    ))
}

#[cfg(not(target_arch = "wasm32"))]
fn get_node_shell_state(node_id: u64) -> Result<Arc<ShellRuntimeState>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok(Arc::clone(&entry.shell_state))
}

#[cfg(target_arch = "wasm32")]
async fn provision_web_startup<T>(
    lease: &NamespaceLease,
    directory: &NodeDirectory,
    create: impl FnOnce() -> Result<T, ClientError>,
) -> Result<T, ClientError> {
    let namespace = directory.name.clone();
    coordinate_web_startup(lease, directory, create, async move {
        flush_client_key_host(&namespace)
            .await
            .map_err(|error| ClientError::key_host("flush key host", &error))
    })
    .await
}

#[cfg(target_arch = "wasm32")]
async fn coordinate_web_startup<T>(
    lease: &NamespaceLease,
    directory: &NodeDirectory,
    create: impl FnOnce() -> Result<T, ClientError>,
    flush_key_host: impl Future<Output = Result<(), ClientError>> + 'static,
) -> Result<T, ClientError> {
    if directory.name != lease.namespace() {
        return Err(ClientError::internal(
            "startup directory does not match lease",
        ));
    }
    let mut gate = lease
        .begin_startup_commit(&directory.access)
        .map_err(|error| ClientError::repository("begin startup publication", error))?;
    // Creation is synchronous: its repository drafts stay private while the
    // independently stored key is sealed under the same owner's lease.
    let created = create()?;
    directory.run_key_host(flush_key_host).await?;
    gate.allow_publication()
        .map_err(|error| ClientError::repository("allow startup publication", error))?;
    local_repository::wasm::flush_namespace(&directory.name)
        .await
        .map_err(|error| ClientError::repository("publish startup storage", error))?;
    gate.complete()
        .map_err(|error| ClientError::repository("complete startup publication", error))?;
    Ok(created)
}

async fn flush_if_web(data_dir: &NodeDirectory) -> Result<(), ClientError> {
    #[cfg(target_arch = "wasm32")]
    {
        // Preserve the first key-host error and never replay its pending keys
        // merely because a later caller or close tries to flush again.
        data_dir.key_host_failure()?;
        data_dir
            .access
            .check()
            .map_err(|error| ClientError::repository("flush storage", error))?;
        local_repository::wasm::flush_namespace(&data_dir.name)
            .await
            .map_err(|error| ClientError::repository("flush storage", error))?;
        let namespace = data_dir.name.clone();
        data_dir
            .run_key_host(async move {
                flush_client_key_host(&namespace)
                    .await
                    .map_err(|error| ClientError::key_host("flush key host", &error))
            })
            .await?;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = data_dir;
    }
    Ok(())
}

async fn flush_if_web_for_handle(
    data_dir: &NodeDirectory,
    handle: &RuntimeHandle<HostRepo, HostObjects>,
) -> Result<(), ClientError> {
    match flush_if_web(data_dir).await {
        Ok(()) => Ok(()),
        Err(error) => {
            #[cfg(target_arch = "wasm32")]
            if matches!(
                error.code,
                ClientErrorCode::StorageCorrupt
                    | ClientErrorCode::StorageError
                    | ClientErrorCode::KeyHostUnavailable
            ) {
                handle
                    .fault_storage(replica_kernel::repository::RepositoryError::OutcomeUnknown)
                    .await;
            }
            #[cfg(not(target_arch = "wasm32"))]
            let _ = handle;
            Err(error)
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn map_namespace_open_error(error: NamespaceOpenError) -> ClientError {
    let mut mapped = ClientError::repository("open storage", error.status());
    mapped.message = format!("open storage: {error}");
    mapped
}

#[cfg(target_arch = "wasm32")]
fn merge_cleanup<T>(
    result: Result<T, ClientError>,
    cleanup: Result<(), ClientError>,
) -> Result<T, ClientError> {
    match (result, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Ok(_), Err(error)) | (Err(error), Ok(())) => Err(error),
        (Err(mut original), Err(cleanup)) => {
            original.message = format!("{}; {}", original.message, cleanup.message);
            Err(original)
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn finish_namespace<T>(
    lease: NamespaceLease,
    result: Result<T, ClientError>,
) -> Result<T, ClientError> {
    let release = lease
        .release()
        .await
        .map_err(|error| ClientError::repository("release storage lock", error));
    merge_cleanup(result, release)
}

async fn collect_endpoint_addrs(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    wait_relay: bool,
) -> Vec<String> {
    if wait_relay && handle.endpoint_addr().addrs.is_empty() {
        tokio::select! {
            () = handle.endpoint().online() => {}
            () = n0_future::time::sleep(std::time::Duration::from_secs(3)) => {}
        }
    }
    let ep_addr = handle.endpoint_addr();
    let mut out: Vec<String> = ep_addr.ip_addrs().map(ToString::to_string).collect();
    out.extend(ep_addr.relay_urls().map(ToString::to_string));
    out
}

fn parse_transport_addrs(raw: &[String]) -> Result<Vec<iroh::TransportAddr>, ClientError> {
    raw.iter()
        .map(|s| {
            if let Ok(sock) = s.parse::<SocketAddr>() {
                Ok(iroh::TransportAddr::Ip(sock))
            } else if let Ok(relay) = s.parse::<iroh::RelayUrl>() {
                Ok(iroh::TransportAddr::Relay(relay))
            } else {
                Err(ClientError::invalid_input(format!("invalid addr '{s}'")))
            }
        })
        .collect()
}

fn rand_32() -> Result<[u8; 32], ClientError> {
    let mut entropy =
        OsEntropy::open().map_err(|e| ClientError::internal(format!("open entropy: {e}")))?;
    let mut out = [0_u8; 32];
    entropy
        .fill_256_bits(&mut out)
        .map_err(|_| ClientError::internal("OS entropy unavailable"))?;
    Ok(out)
}

fn parse_hex_32(raw: &str, label: &str) -> Result<[u8; 32], ClientError> {
    let bytes = hex::decode(raw.trim())
        .map_err(|_| ClientError::invalid_input(format!("invalid {label} hex")))?;
    bytes
        .try_into()
        .map_err(|_| ClientError::invalid_input(format!("{label} must be 32 bytes (64 hex chars)")))
}

fn parse_resource_ref(domain_hex: &str, resource_hex: &str) -> Result<ResourceRef, ClientError> {
    Ok(ResourceRef {
        domain: AccessDomainId::from_bytes(parse_hex_32(domain_hex, "domain")?),
        resource: ResourceId::from_bytes(parse_hex_32(resource_hex, "resource")?),
    })
}

fn map_role(role: Role) -> MemberRole {
    match role {
        Role::Owner => MemberRole::Owner,
        Role::Manager { .. } => MemberRole::Manager,
        Role::Editor => MemberRole::Editor,
        Role::Viewer => MemberRole::Viewer,
    }
}

fn role_into_kernel(role: MemberRole) -> Role {
    match role {
        MemberRole::Owner => Role::Owner,
        MemberRole::Manager => Role::Manager {
            editors: true,
            viewers: true,
        },
        MemberRole::Editor => Role::Editor,
        MemberRole::Viewer => Role::Viewer,
    }
}

fn map_lock_state(state: HostLockState) -> LockState {
    match state {
        HostLockState::Locked => LockState::Locked,
        HostLockState::LockedPendingCleanup => LockState::Locking,
        HostLockState::Unlocked => LockState::Unlocked,
    }
}

fn map_approver_phase(phase: ApproverPairingPhase) -> ApproverPairingPhaseKind {
    match phase {
        ApproverPairingPhase::Offered => ApproverPairingPhaseKind::Offered,
        ApproverPairingPhase::Challenged => ApproverPairingPhaseKind::Challenged,
        ApproverPairingPhase::Verified => ApproverPairingPhaseKind::Verified,
        ApproverPairingPhase::Approved => ApproverPairingPhaseKind::Approved,
        ApproverPairingPhase::Rejected => ApproverPairingPhaseKind::Rejected,
    }
}

fn map_enrollee_phase(phase: EnrolleePairingPhase) -> EnrolleePairingPhaseKind {
    match phase {
        EnrolleePairingPhase::Initialized => EnrolleePairingPhaseKind::Initialized,
        EnrolleePairingPhase::ApproverVerified => EnrolleePairingPhaseKind::ApproverVerified,
        EnrolleePairingPhase::Enrolled => EnrolleePairingPhaseKind::Enrolled,
        EnrolleePairingPhase::Rejected => EnrolleePairingPhaseKind::Rejected,
    }
}

fn map_claimer_phase(phase: ClaimerInvitationPhase) -> InvitationPhaseKind {
    match phase {
        ClaimerInvitationPhase::Imported => InvitationPhaseKind::Imported,
        ClaimerInvitationPhase::Admitted => InvitationPhaseKind::Admitted,
        ClaimerInvitationPhase::PendingManagementHost => InvitationPhaseKind::PendingHost,
        ClaimerInvitationPhase::Rejected => InvitationPhaseKind::Rejected,
    }
}

fn map_sync_phase(phase: DomainSyncPhase) -> DomainSyncPhaseKind {
    match phase {
        DomainSyncPhase::Idle => DomainSyncPhaseKind::Idle,
        DomainSyncPhase::WaitingPeer => DomainSyncPhaseKind::WaitingPeer,
        DomainSyncPhase::WaitingHost => DomainSyncPhaseKind::WaitingHost,
        DomainSyncPhase::Connecting => DomainSyncPhaseKind::Connecting,
        DomainSyncPhase::SyncingMetadata => DomainSyncPhaseKind::SyncingMetadata,
        DomainSyncPhase::SyncingBodies => DomainSyncPhaseKind::SyncingBodies,
    }
}

fn format_transport_addrs(addrs: &[iroh::TransportAddr]) -> Vec<String> {
    addrs
        .iter()
        .filter_map(|addr| match addr {
            iroh::TransportAddr::Ip(sock) => Some(sock.to_string()),
            iroh::TransportAddr::Relay(relay) => Some(relay.to_string()),
            #[allow(unreachable_patterns)]
            _ => None,
        })
        .collect()
}

fn lock_state_str(state: HostLockState) -> &'static str {
    match state {
        HostLockState::Locked => "locked",
        HostLockState::LockedPendingCleanup => "locking",
        HostLockState::Unlocked => "unlocked",
    }
}

async fn resolve_directory(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    space: SpaceId,
    segments: &[String],
) -> Result<ResourceRef, ClientError> {
    let mut current = space.root_ref();
    for seg in segments {
        let listing: DirectoryListing = handle
            .list_directory_committed(current)
            .await
            .map_err(|e| ClientError::from_runtime("list directory", &e))?;
        let matches: Vec<_> = listing
            .entries
            .into_iter()
            .filter(|e| !e.is_removed() && e.names.iter().any(|n| n.name.as_str() == seg))
            .collect();
        match matches.len() {
            0 => {
                return Err(ClientError::not_found(format!(
                    "directory not found: {seg}"
                )));
            }
            1 => current = matches[0].target,
            _ => {
                return Err(ClientError::new(
                    ClientErrorCode::Conflict,
                    format!("conflicting directory entries named '{seg}'"),
                ));
            }
        }
    }
    Ok(current)
}

fn map_directory_listing(listing: DirectoryListing) -> Vec<DirectoryEntryInfo> {
    let mut out = Vec::new();
    for entry in listing.entries {
        if entry.is_removed() {
            continue;
        }
        let name = entry
            .names
            .first()
            .map(|n| n.name.as_str().to_owned())
            .unwrap_or_else(|| hex::encode(entry.id.as_bytes()));
        let kind = match entry.kind {
            Some(ResourceKind::Directory) => EntryKind::Directory,
            Some(ResourceKind::File) => EntryKind::File,
            None => EntryKind::Unknown,
        };
        out.push(DirectoryEntryInfo {
            entry_hex: hex::encode(entry.id.as_bytes()),
            name,
            kind,
            domain_hex: hex::encode(entry.target.domain.as_bytes()),
            resource_hex: hex::encode(entry.target.resource.as_bytes()),
        });
    }
    out
}

fn find_live_entry_id(listing: &DirectoryListing, entry_id: EntryId) -> Option<ResourceRef> {
    listing
        .entries
        .iter()
        .find(|e| !e.is_removed() && e.id == entry_id)
        .map(|e| e.target)
}

fn map_event(entry: &SequencedEvent) -> WatchEvent {
    let (kind, domain_hex, space_hex, resource_hex, detail) = match &entry.event {
        ProductEvent::HostChanged {
            lock_state,
            subject,
        } => (
            WatchEventKind::HostChanged,
            None,
            None,
            None,
            format!(
                "{}:{}",
                lock_state_str(*lock_state),
                subject
                    .map(|s| hex::encode(s.user.as_bytes()))
                    .unwrap_or_default()
            ),
        ),
        ProductEvent::OperationUpdated {
            operation,
            domain,
            space,
            resource,
        } => (
            WatchEventKind::OperationUpdated,
            domain.map(|d| hex::encode(d.as_bytes())),
            space.map(|s| hex::encode(s.as_bytes())),
            resource.map(|r| hex::encode(r.resource.as_bytes())),
            hex::encode(operation.as_bytes()),
        ),
        ProductEvent::DomainConverged {
            domain,
            deferred_seals,
        } => (
            WatchEventKind::DomainConverged,
            Some(hex::encode(domain.as_bytes())),
            None,
            None,
            format!("deferred={}", deferred_seals.len()),
        ),
        ProductEvent::DomainSyncProgress { domain } => (
            WatchEventKind::DomainSyncProgress,
            Some(hex::encode(domain.as_bytes())),
            None,
            None,
            String::new(),
        ),
        ProductEvent::SpaceChanged { space, domain } => (
            WatchEventKind::SpaceChanged,
            Some(hex::encode(domain.as_bytes())),
            Some(hex::encode(space.as_bytes())),
            None,
            hex::encode(space.as_bytes()),
        ),
        ProductEvent::ResourceUpdated { target, version } => (
            WatchEventKind::ResourceUpdated,
            Some(hex::encode(target.domain.as_bytes())),
            None,
            Some(hex::encode(target.resource.as_bytes())),
            version
                .map(|v| hex::encode(v.object_id().as_bytes()))
                .unwrap_or_default(),
        ),
        ProductEvent::OutboxUpdated { operation, phase } => (
            WatchEventKind::OutboxUpdated,
            None,
            None,
            None,
            format!("{} {phase:?}", hex::encode(operation.as_bytes())),
        ),
        ProductEvent::PairingUpdated { ceremony } => (
            WatchEventKind::PairingUpdated,
            None,
            None,
            None,
            hex::encode(ceremony.as_bytes()),
        ),
        ProductEvent::InvitationUpdated {
            invitation,
            domain,
            space,
        } => (
            WatchEventKind::InvitationUpdated,
            Some(hex::encode(domain.as_bytes())),
            space.map(|s| hex::encode(s.as_bytes())),
            None,
            hex::encode(invitation.as_bytes()),
        ),
        ProductEvent::PeerSynced {
            endpoint,
            changed: _,
        } => (
            WatchEventKind::PeerSynced,
            None,
            None,
            None,
            hex::encode(endpoint.as_bytes()),
        ),
        ProductEvent::RealtimeDeltaReceived {
            target,
            author,
            update,
        } => (
            WatchEventKind::RealtimeDelta,
            Some(hex::encode(target.domain.as_bytes())),
            None,
            Some(hex::encode(target.resource.as_bytes())),
            format!(
                "realtime-delta:{}:{}",
                hex::encode(author.device.as_bytes()),
                hex::encode(update)
            ),
        ),
        ProductEvent::RealtimePresenceReceived {
            target,
            author,
            cursor,
            selection_end,
            status,
        } => (
            WatchEventKind::RealtimePresence,
            Some(hex::encode(target.domain.as_bytes())),
            None,
            Some(hex::encode(target.resource.as_bytes())),
            format!(
                "realtime-presence:{}:{cursor}:{selection_end}:{status}",
                hex::encode(author.device.as_bytes()),
            ),
        ),
        ProductEvent::LocalRetired { subject } => (
            WatchEventKind::LocalRetired,
            None,
            None,
            None,
            hex::encode(subject.device.as_bytes()),
        ),
    };
    WatchEvent {
        cursor: entry.cursor.0,
        kind,
        domain_hex,
        space_hex,
        resource_hex,
        detail,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn cleanup_blank_native_dir(dir: &Path, key_file: Option<&str>) -> Result<(), ClientError> {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && (s == "store.sqlite" || s.starts_with("store.sqlite"))
            {
                std::fs::remove_file(entry.path()).map_err(|e| {
                    ClientError::new(
                        ClientErrorCode::StorageError,
                        format!("remove blank {s}: {e}"),
                    )
                })?;
            }
        }
    }
    let obj_dir = dir.join("objects");
    if obj_dir.exists() {
        std::fs::remove_dir_all(&obj_dir).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("remove blank objects dir: {e}"),
            )
        })?;
    }
    if let Some(kpath) = resolve_key_file_path(dir, key_file.map(Path::new))
        && let (Some(kparent), Some(kname)) =
            (kpath.parent(), kpath.file_name().and_then(|n| n.to_str()))
        && let Ok(entries) = std::fs::read_dir(kparent)
    {
        for entry in entries.flatten() {
            if let Some(s) = entry.file_name().to_str()
                && (s == kname || s.starts_with(&format!("{kname}.noosalt-store-key-v1")))
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn resolve_for_containment(path: &Path) -> Result<PathBuf, ClientError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| ClientError::new(ClientErrorCode::StorageError, format!("cwd: {e}")))?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for component in abs.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    let mut probe = normalized.clone();
    let mut suffix: Vec<OsString> = Vec::new();
    let base = loop {
        match std::fs::canonicalize(&probe) {
            Ok(canonical) => break canonical,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Ok(meta) = probe.symlink_metadata()
                    && meta.file_type().is_symlink()
                {
                    return Err(ClientError::invalid_input(
                        "recovery card path cannot traverse a broken symlink",
                    ));
                }
                let Some(name) = probe.file_name().map(|s| s.to_os_string()) else {
                    return Err(ClientError::new(
                        ClientErrorCode::StorageError,
                        "cannot resolve recovery card path root",
                    ));
                };
                suffix.push(name);
                if !probe.pop() {
                    return Err(ClientError::new(
                        ClientErrorCode::StorageError,
                        "cannot resolve recovery card path ancestor",
                    ));
                }
            }
            Err(err) => {
                return Err(ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("inspect path {}: {err}", probe.display()),
                ));
            }
        }
    };
    let mut resolved = base;
    for part in suffix.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

#[cfg(not(target_arch = "wasm32"))]
fn ensure_path_outside_dir(target: &Path, dir: &Path) -> Result<(), ClientError> {
    if target.as_os_str().is_empty() {
        return Err(ClientError::invalid_input("recovery card path is empty"));
    }
    let resolved_target = resolve_for_containment(target)?;
    let resolved_dir = resolve_for_containment(dir)?;
    if resolved_target == resolved_dir || resolved_target.starts_with(&resolved_dir) {
        return Err(ClientError::invalid_input(
            "recovery card path must be outside the workspace data directory",
        ));
    }
    Ok(())
}

pub fn prepare_recovery_card() -> Result<PreparedRecoveryCard, ClientError> {
    let mut entropy =
        OsEntropy::open().map_err(|e| ClientError::internal(format!("open entropy: {e}")))?;
    let operation = OperationId::from_bytes(rand_32()?);
    let card = RecoveryCard::generate(operation, CLIENT_IDENTITY_PROFILE, &mut entropy)
        .map_err(|e| ClientError::internal(format!("generate recovery card: {e:?}")))?;
    let raw = card.expose_bytes();
    let card_bytes = raw.as_bytes().to_vec();
    drop(raw);
    Ok(PreparedRecoveryCard {
        user_hex: hex::encode(card.binding().user.as_bytes()),
        card_id_hex: hex::encode(card.id().as_bytes()),
        card_bytes,
    })
}

fn prepared_identities_map() -> &'static Mutex<HashMap<String, Zeroizing<Vec<u8>>>> {
    static PREPARED_IDENTITIES: OnceLock<Mutex<HashMap<String, Zeroizing<Vec<u8>>>>> =
        OnceLock::new();
    PREPARED_IDENTITIES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn generate_prepared_encrypted_recovery_card(
    password: Zeroizing<String>,
    hint: Option<String>,
) -> Result<(PreparedEncryptedRecoveryCard, Zeroizing<Vec<u8>>), ClientError> {
    let mut entropy =
        OsEntropy::open().map_err(|e| ClientError::internal(format!("open entropy: {e}")))?;
    let operation = OperationId::from_bytes(rand_32()?);
    let prep_rand = rand_32()?;
    let card = RecoveryCard::generate(operation, CLIENT_IDENTITY_PROFILE, &mut entropy)
        .map_err(|e| ClientError::identity("generate recovery card", &e))?;
    let encrypted = EncryptedRecoveryCard::seal(&card, &password, hint.as_deref(), &mut entropy)
        .map_err(|e| ClientError::identity("encrypt recovery card", &e))?;
    let preparation_id = hex::encode(&prep_rand[..16]);
    let raw = card.expose_bytes();
    let raw_bytes = Zeroizing::new(raw.as_bytes().to_vec());
    drop(raw);
    let prepared = PreparedEncryptedRecoveryCard {
        preparation_id,
        user_hex: hex::encode(card.binding().user.as_bytes()),
        card_id_hex: hex::encode(card.id().as_bytes()),
        card_type: encrypted.card_type().to_owned(),
        hint: encrypted.hint().map(str::to_owned),
        card_bytes: encrypted.to_bytes(),
        card_armor: encrypted.to_armor(),
    };
    Ok((prepared, raw_bytes))
}

pub async fn prepare_encrypted_recovery_card(
    password: String,
    hint: Option<String>,
) -> Result<PreparedEncryptedRecoveryCard, ClientError> {
    let password = Zeroizing::new(password);
    let hint = hint.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    });
    let (prepared, raw_bytes) = {
        #[cfg(not(target_arch = "wasm32"))]
        {
            run_on_runtime(async move {
                tokio::task::spawn_blocking(move || {
                    generate_prepared_encrypted_recovery_card(password, hint)
                })
                .await
                .map_err(|e| ClientError::internal(format!("prepare recovery task failed: {e}")))?
            })
            .await?
        }
        #[cfg(target_arch = "wasm32")]
        {
            generate_prepared_encrypted_recovery_card(password, hint)?
        }
    };
    let mut guard = prepared_identities_map()
        .lock()
        .map_err(|_| ClientError::internal("prepared recovery registry poisoned"))?;
    guard.insert(prepared.preparation_id.clone(), raw_bytes);
    Ok(prepared)
}

pub fn discard_prepared_recovery_card(preparation_id: String) {
    if let Ok(mut guard) = prepared_identities_map().lock() {
        guard.remove(preparation_id.trim());
    }
}

pub fn inspect_recovery_card(card_input: Vec<u8>) -> Result<RecoveryCardPreview, ClientError> {
    let card_input = Zeroizing::new(card_input);
    let encrypted = EncryptedRecoveryCard::from_bytes_or_armor(&card_input)
        .map_err(|e| ClientError::identity("decode encrypted recovery card", &e))?;
    if encrypted.profile() != CLIENT_IDENTITY_PROFILE {
        return Err(ClientError::invalid_input(
            "unexpected recovery card identity profile",
        ));
    }
    let preview = encrypted.preview();
    Ok(RecoveryCardPreview {
        card_type: preview.card_type,
        user_hex: hex::encode(preview.user.as_bytes()),
        hint: preview.hint,
    })
}

pub fn export_recovery_card_file(
    target_path: String,
    disallowed_data_dir: String,
    card_bytes: Vec<u8>,
) -> Result<(), ClientError> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (target_path, disallowed_data_dir, card_bytes);
        Err(ClientError::invalid_input(
            "direct filesystem export is unavailable on Web",
        ))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let encrypted = EncryptedRecoveryCard::from_bytes(&card_bytes)
            .map_err(|e| ClientError::identity("invalid encrypted recovery card", &e))?;
        if encrypted.profile() != CLIENT_IDENTITY_PROFILE {
            return Err(ClientError::invalid_input(
                "unexpected recovery card identity profile",
            ));
        }
        if target_path.trim().is_empty() {
            return Err(ClientError::invalid_input("recovery card path is empty"));
        }
        let target = Path::new(&target_path);
        ensure_path_outside_dir(target, Path::new(&disallowed_data_dir))?;
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("create recovery dir: {e}"),
                )
            })?;
        }
        match target.symlink_metadata() {
            Ok(meta) if !meta.file_type().is_file() => {
                return Err(ClientError::invalid_input(
                    "recovery card target path must be a regular file",
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("stat recovery card target: {err}"),
                ));
            }
        }
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
                .open(target)
                .map_err(|e| {
                    ClientError::new(
                        ClientErrorCode::StorageError,
                        format!("open recovery card file: {e}"),
                    )
                })?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    ClientError::new(
                        ClientErrorCode::StorageError,
                        format!("set recovery card permissions: {e}"),
                    )
                })?;
            file
        };
        #[cfg(not(unix))]
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(target)
            .map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("open recovery card file: {e}"),
                )
            })?;
        file.write_all(&card_bytes).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("write recovery card file: {e}"),
            )
        })?;
        file.sync_all().map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("sync recovery card file: {e}"),
            )
        })?;
        #[cfg(unix)]
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
            && let Ok(dir) = std::fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

enum InitRecoverySource {
    #[cfg(not(target_arch = "wasm32"))]
    File(PathBuf),
    ConfirmedHandover(Box<HandoverRecoveryMaterialHost>),
}

fn validate_confirmed_handover(
    bytes: Zeroizing<Vec<u8>>,
) -> Result<HandoverRecoveryMaterialHost, ClientError> {
    let rec_host = HandoverRecoveryMaterialHost::from_confirmed_bytes(bytes)
        .map_err(|e| ClientError::invalid_input(format!("invalid confirmed recovery card: {e}")))?;
    if rec_host.profile() != CLIENT_IDENTITY_PROFILE {
        return Err(ClientError::invalid_input(
            "unexpected recovery card identity profile",
        ));
    }
    Ok(rec_host)
}

pub async fn init_node(
    data_dir: String,
    key_file: Option<String>,
    recovery_out: Option<String>,
    confirmed_recovery_card: Option<Vec<u8>>,
) -> Result<NodeInit, ClientError> {
    let source = match (recovery_out.as_deref(), confirmed_recovery_card) {
        (Some(_), Some(_)) => {
            return Err(ClientError::invalid_input(
                "specify either recovery_out or confirmed_recovery_card, not both",
            ));
        }
        (None, None) => {
            return Err(ClientError::invalid_input(
                "recovery material must be confirmed or exported before initializing",
            ));
        }
        (Some(path), None) => {
            #[cfg(target_arch = "wasm32")]
            {
                let _ = path;
                return Err(ClientError::invalid_input(
                    "web recovery export uses pre-confirmed handover",
                ));
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                ensure_path_outside_dir(Path::new(path), Path::new(&data_dir))?;
                InitRecoverySource::File(PathBuf::from(path))
            }
        }
        (None, Some(bytes)) => {
            let rec_host = validate_confirmed_handover(Zeroizing::new(bytes))?;
            InitRecoverySource::ConfirmedHandover(Box::new(rec_host))
        }
    };
    run_on_runtime(async move {
        #[cfg(not(target_arch = "wasm32"))]
        let (store_hex, user_hex, device_hex, endpoint_hex) = {
            let dir = PathBuf::from(&data_dir);
            std::fs::create_dir_all(&dir).map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("create data-dir: {e}"),
                )
            })?;
            let db_path = dir.join("store.sqlite");
            if db_path.exists() {
                if load_subject_hint(&dir)?.is_some() {
                    return Err(ClientError::already_exists(format!(
                        "installation already exists at {}",
                        db_path.display()
                    )));
                }
                cleanup_blank_native_dir(&dir, key_file.as_deref())?;
            }
            let mut entropy = OsEntropy::open()
                .map_err(|e| ClientError::internal(format!("open entropy: {e}")))?;
            let ep_secret = load_or_create_endpoint_key(&dir, &mut entropy)?;
            let endpoint_id = EndpointId::from_bytes(*ep_secret.public().as_bytes());
            let mut key_host = ClientKeyHost::open(&dir, key_file.as_deref().map(Path::new))
                .map_err(|e| ClientError::key_host("open key host", &e))?;
            let repo = SqliteRepository::discover(&db_path)
                .map_err(|e| {
                    ClientError::new(ClientErrorCode::StorageError, format!("discover db: {e:?}"))
                })?
                .into_repository();
            let objects_path = dir.join("objects");

            let host = match source {
                InitRecoverySource::File(rec_path) => {
                    if let Some(parent) = rec_path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        std::fs::create_dir_all(parent).map_err(|e| {
                            ClientError::new(
                                ClientErrorCode::StorageError,
                                format!("create recovery dir: {e}"),
                            )
                        })?;
                    }
                    let mut rec_host = FileRecoveryMaterialHost::approve_target(&rec_path)
                        .map_err(|e| ClientError::recovery_material("approve recovery file", &e))?;
                    let setup = RecoverySetupRequest {
                        target: rec_host.target(),
                        operation: OperationId::from_bytes(rand_32()?),
                        profile: CLIENT_IDENTITY_PROFILE,
                    };
                    Host::create_installation(
                        repo,
                        |store| FileObjectRepository::create(&objects_path, store),
                        &mut key_host,
                        &mut rec_host,
                        setup,
                        endpoint_id,
                        KeyHostInteraction::UserInitiated,
                        &mut entropy,
                    )
                    .map_err(|e| {
                        ClientError::from_runtime("create installation", &RuntimeError::Product(e))
                    })?
                }
                InitRecoverySource::ConfirmedHandover(mut rec_host) => {
                    let setup = RecoverySetupRequest {
                        target: rec_host.target(),
                        operation: rec_host.operation(),
                        profile: rec_host.profile(),
                    };
                    Host::create_installation(
                        repo,
                        |store| FileObjectRepository::create(&objects_path, store),
                        &mut key_host,
                        &mut *rec_host,
                        setup,
                        endpoint_id,
                        KeyHostInteraction::UserInitiated,
                        &mut entropy,
                    )
                    .map_err(|e| {
                        ClientError::from_runtime("create installation", &RuntimeError::Product(e))
                    })?
                }
            };

            let status = host.status();
            let subject = status
                .subject
                .ok_or_else(|| ClientError::internal("initialized host missing subject"))?;
            let _ = save_subject_hint(&dir, subject)?;
            drop(host);
            (
                hex::encode(status.store.as_bytes()),
                hex::encode(subject.user.as_bytes()),
                hex::encode(subject.device.as_bytes()),
                hex::encode(endpoint_id.as_bytes()),
            )
        };

        #[cfg(target_arch = "wasm32")]
        let (store_hex, user_hex, device_hex, endpoint_hex) = {
            let mut rec_host = match source {
                InitRecoverySource::ConfirmedHandover(rec_host) => *rec_host,
            };
            let lease = local_repository::wasm::open_namespace(&data_dir)
                .await
                .map_err(map_namespace_open_error)?;
            let directory = NodeDirectory::for_lease(&lease);
            let result = async {
                if !local_repository::wasm::is_empty_for_initialization(&directory.access)
                    .map_err(|e| ClientError::repository("inspect storage for initialization", e))?
                {
                    return Err(ClientError::already_exists(format!(
                        "cannot initialize {data_dir}: storage contains existing or unrecognized data"
                    )));
                }
                let namespace = data_dir.clone();
                let key_host_state = directory
                    .run_key_host(async move {
                        inspect_client_key_host_for_initialization(&namespace)
                            .await
                            .map_err(|e| ClientError::key_host("inspect key host for initialization", &e))
                    })
                    .await?;
                match key_host_state {
                    KeyHostInitializationState::Empty
                    | KeyHostInitializationState::PreparedWrappingKey => {}
                    KeyHostInitializationState::StoreKeyEvidence => {
                        return Err(ClientError::already_exists(format!(
                            "cannot initialize {data_dir}: key host contains sealed or in-memory store-key evidence"
                        )));
                    }
                }
                let mut entropy = OsEntropy::open()
                    .map_err(|e| ClientError::internal(format!("open entropy: {e}")))?;
                let namespace = data_dir.clone();
                let key_file = key_file.clone();
                let mut key_host = directory
                    .run_key_host(async move {
                        open_client_key_host(&namespace, key_file.as_deref())
                            .await
                            .map_err(|e| ClientError::key_host("open key host", &e))
                    })
                    .await?;
                let ep_secret = load_or_create_endpoint_key(&data_dir, &mut entropy)?;
                let endpoint_id = EndpointId::from_bytes(*ep_secret.public().as_bytes());
                let repo = WebInstallationRepository::discover(&data_dir)
                    .map_err(|e| ClientError::repository("discover storage", e))?;
                let setup = RecoverySetupRequest {
                    target: rec_host.target(),
                    operation: rec_host.operation(),
                    profile: rec_host.profile(),
                };
                provision_web_startup(&lease, &directory, || {
                    let host = Host::create_installation(
                        repo,
                        |store| WebObjectRepository::create(&data_dir, store),
                        &mut key_host,
                        &mut rec_host,
                        setup,
                        endpoint_id,
                        KeyHostInteraction::UserInitiated,
                        &mut entropy,
                    )
                    .map_err(|e| {
                        ClientError::from_runtime("create installation", &RuntimeError::Product(e))
                    })?;
                    let status = host.status();
                    let subject = status
                        .subject
                        .ok_or_else(|| ClientError::internal("initialized host missing subject"))?;
                    let _ = save_subject_hint(&data_dir, subject)?;
                    drop(host);
                    Ok((
                        hex::encode(status.store.as_bytes()),
                        hex::encode(subject.user.as_bytes()),
                        hex::encode(subject.device.as_bytes()),
                        hex::encode(endpoint_id.as_bytes()),
                    ))
                })
                .await
            }
            .await;
            // The recovery card was already exported and confirmed by the user
            // prior to init_node, so release waits cleanly without one-shot loss.
            finish_namespace(lease, result).await?
        };

        Ok(NodeInit {
            store_hex,
            user_hex,
            device_hex,
            endpoint_hex,
            recovery_out,
        })
    })
    .await
}

async fn initialize_node_identity_with_handover(
    node_id: u64,
    mut rec_host: HandoverRecoveryMaterialHost,
) -> Result<NodeInit, ClientError> {
    let preview_user = rec_host.binding().user;
    let setup = RecoverySetupRequest {
        target: rec_host.target(),
        operation: rec_host.operation(),
        profile: rec_host.profile(),
    };
    run_on_runtime(async move {
        ensure_no_duplicate_user(node_id, preview_user).await?;
        let (dir, _, handle) = get_node(node_id)?;
        let (store, subject) = handle
            .initialize_user_identity(&mut rec_host, setup, KeyHostInteraction::UserInitiated)
            .map_err(|e| ClientError::from_runtime("initialize identity", &e))?;
        #[cfg(not(target_arch = "wasm32"))]
        let _ = save_subject_hint(Path::new(&dir), subject)?;
        #[cfg(target_arch = "wasm32")]
        let _ = save_subject_hint(&dir, subject)?;
        flush_if_web_for_handle(&dir, &handle).await?;
        record_bound_identity(node_id, subject).await?;
        mark_recorded_subject(node_id, subject)?;
        Ok(NodeInit {
            store_hex: hex::encode(store.as_bytes()),
            user_hex: hex::encode(subject.user.as_bytes()),
            device_hex: hex::encode(subject.device.as_bytes()),
            endpoint_hex: hex::encode(handle.endpoint_id().as_bytes()),
            recovery_out: None,
        })
    })
    .await
}

pub async fn initialize_node_identity(
    node_id: u64,
    confirmed_recovery_card: Vec<u8>,
) -> Result<NodeInit, ClientError> {
    let rec_host = validate_confirmed_handover(Zeroizing::new(confirmed_recovery_card))?;
    initialize_node_identity_with_handover(node_id, rec_host).await
}

pub async fn initialize_node_identity_from_prepared(
    node_id: u64,
    preparation_id: String,
) -> Result<NodeInit, ClientError> {
    let trimmed_id = preparation_id.trim().to_owned();
    let raw_bytes = {
        let guard = prepared_identities_map()
            .lock()
            .map_err(|_| ClientError::internal("prepared recovery registry poisoned"))?;
        guard
            .get(&trimmed_id)
            .cloned()
            .ok_or_else(|| ClientError::not_found("prepared recovery card not found"))?
    };
    let rec_host = validate_confirmed_handover(raw_bytes)?;
    let init = initialize_node_identity_with_handover(node_id, rec_host).await?;
    discard_prepared_recovery_card(trimmed_id);
    Ok(init)
}

pub async fn recover_node_identity(
    node_id: u64,
    card_input: Vec<u8>,
    password: String,
    assist_bundle_hex: String,
) -> Result<NodeInit, ClientError> {
    let bundle = RecoveryAssistBundleV1::from_hex(&assist_bundle_hex)
        .map_err(|e| ClientError::invalid_input(format!("decode recovery assist bundle: {e:?}")))?;
    let addrs = parse_transport_addrs(&bundle.addrs)?;
    let card_input = Zeroizing::new(card_input);
    let password = Zeroizing::new(password);
    let encrypted = EncryptedRecoveryCard::from_bytes_or_armor(&card_input)
        .map_err(|e| ClientError::identity("decode encrypted recovery card", &e))?;
    if encrypted.profile() != CLIENT_IDENTITY_PROFILE {
        return Err(ClientError::invalid_input(
            "unexpected recovery card identity profile",
        ));
    }
    let preview_user = encrypted.preview().user;
    run_on_runtime(async move {
        ensure_no_duplicate_user(node_id, preview_user).await?;
        #[cfg(not(target_arch = "wasm32"))]
        let recovery_card = tokio::task::spawn_blocking(move || {
            encrypted
                .open(&password)
                .map_err(|e| ClientError::identity("decrypt recovery card", &e))
        })
        .await
        .map_err(|e| ClientError::internal(format!("decrypt task join error: {e}")))??;
        #[cfg(target_arch = "wasm32")]
        let recovery_card = encrypted
            .open(&password)
            .map_err(|e| ClientError::identity("decrypt recovery card", &e))?;

        let (dir, _, handle) = get_node(node_id)?;
        let (store, subject) = handle
            .recover_identity_from_peer(&recovery_card, bundle.endpoint, addrs)
            .await
            .map_err(|e| ClientError::from_runtime("recover identity", &e))?;
        #[cfg(not(target_arch = "wasm32"))]
        let _ = save_subject_hint(Path::new(&dir), subject)?;
        #[cfg(target_arch = "wasm32")]
        let _ = save_subject_hint(&dir, subject)?;
        flush_if_web_for_handle(&dir, &handle).await?;
        record_bound_identity(node_id, subject).await?;
        mark_recorded_subject(node_id, subject)?;
        Ok(NodeInit {
            store_hex: hex::encode(store.as_bytes()),
            user_hex: hex::encode(subject.user.as_bytes()),
            device_hex: hex::encode(subject.device.as_bytes()),
            endpoint_hex: hex::encode(handle.endpoint_id().as_bytes()),
            recovery_out: None,
        })
    })
    .await
}

fn map_outbox_user_control(outcome: OutboxExecution<UserControlId>) -> ManagementActionResult {
    match outcome {
        OutboxExecution::Executed(control_id) => ManagementActionResult {
            executed: true,
            control_hex: Some(hex::encode(control_id.object_id().as_bytes())),
            operation_hex: None,
        },
        OutboxExecution::Queued(status) => ManagementActionResult {
            executed: false,
            control_hex: None,
            operation_hex: Some(hex::encode(status.id.as_bytes())),
        },
    }
}

pub async fn create_recovery_assist_bundle(node_id: u64) -> Result<String, ClientError> {
    run_on_runtime(async move {
        let (_, relay_enabled, handle) = get_node(node_id)?;
        let status = handle
            .status_committed()
            .await
            .map_err(|e| ClientError::from_runtime("node status", &e))?;
        if status.subject.is_none() {
            return Err(ClientError::invalid_input(
                "identity is not initialized on this device",
            ));
        }
        let addrs = collect_endpoint_addrs(&handle, relay_enabled).await;
        let bundle = RecoveryAssistBundleV1 {
            endpoint: handle.endpoint_id(),
            addrs,
        };
        Ok(bundle.to_hex())
    })
    .await
}

pub async fn list_devices(node_id: u64) -> Result<Vec<DeviceInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let devices = handle
            .list_user_devices_committed()
            .await
            .map_err(|e| ClientError::from_runtime("list devices", &e))?;
        Ok(devices
            .into_iter()
            .map(|d| DeviceInfo {
                device_hex: hex::encode(d.device.as_bytes()),
                endpoint_hex: hex::encode(d.endpoint.as_bytes()),
                is_local: d.is_local,
                is_management_host: d.is_management_host,
                is_retired: d.is_retired,
            })
            .collect())
    })
    .await
}

pub async fn request_management_handover(
    node_id: u64,
) -> Result<ManagementActionResult, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let operation = OperationId::from_bytes(rand_32()?);
        let outcome = handle
            .request_management_handover(operation)
            .map_err(|e| ClientError::from_runtime("request management handover", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_outbox_user_control(outcome))
    })
    .await
}

pub async fn retire_device(
    node_id: u64,
    device_hex: String,
) -> Result<ManagementActionResult, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let device = DeviceId::from_bytes(parse_hex_32(&device_hex, "device")?);
        let operation = OperationId::from_bytes(rand_32()?);
        let outcome = handle
            .retire_device(operation, device)
            .map_err(|e| ClientError::from_runtime("retire device", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_outbox_user_control(outcome))
    })
    .await
}

pub async fn open_node(
    data_dir: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
) -> Result<u64, ClientError> {
    open_node_with_binding(data_dir, key_file, bind_addr, no_relay, None).await
}

pub(crate) async fn open_node_with_binding(
    data_dir: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
    account_binding: Option<AccountBinding>,
) -> Result<u64, ClientError> {
    run_on_runtime(async move {
        let relay_enabled = !no_relay;
        #[cfg(not(target_arch = "wasm32"))]
        let host = {
            let dir = PathBuf::from(&data_dir);
            std::fs::create_dir_all(&dir).map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("create data-dir: {e}"),
                )
            })?;
            let mut entropy = OsEntropy::open()
                .map_err(|e| ClientError::internal(format!("open entropy: {e}")))?;
            let secret = load_or_create_endpoint_key(&dir, &mut entropy)?;
            let builder = if no_relay {
                let bind = match bind_addr.as_deref() {
                    Some(raw) => raw.parse::<SocketAddr>().map_err(|e| {
                        ClientError::invalid_input(format!("invalid bind addr '{raw}': {e}"))
                    })?,
                    None => SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                };
                iroh::Endpoint::builder(presets::Minimal)
                    .secret_key(secret)
                    .relay_mode(RelayMode::Disabled)
                    .clear_ip_transports()
                    .bind_addr(bind)
                    .map_err(|e| {
                        ClientError::new(
                            ClientErrorCode::NetworkError,
                            format!("configure bind addr: {e}"),
                        )
                    })?
            } else {
                let mut b = iroh::Endpoint::builder(presets::N0).secret_key(secret);
                if let Some(raw) = bind_addr.as_deref() {
                    let bind = raw.parse::<SocketAddr>().map_err(|e| {
                        ClientError::invalid_input(format!("invalid bind addr '{raw}': {e}"))
                    })?;
                    b = b.clear_ip_transports().bind_addr(bind).map_err(|e| {
                        ClientError::new(
                            ClientErrorCode::NetworkError,
                            format!("configure bind addr: {e}"),
                        )
                    })?;
                }
                b
            };
            let endpoint = TransportEndpoint::bind(builder).await.map_err(|e| {
                ClientError::new(
                    ClientErrorCode::NetworkError,
                    format!("bind transport endpoint: {e:?}"),
                )
            })?;

            let db_path = dir.join("store.sqlite");
            let objects_path = dir.join("objects");
            let mut key_host = ClientKeyHost::open(&dir, key_file.as_deref().map(Path::new))
                .map_err(|e| ClientError::key_host("open key host", &e))?;

            let host = if !db_path.exists() {
                let repo = SqliteRepository::discover(&db_path)
                    .map_err(|e| {
                        ClientError::new(
                            ClientErrorCode::StorageError,
                            format!("discover db: {e:?}"),
                        )
                    })?
                    .into_repository();
                Host::create_blank_installation(
                    repo,
                    |store| {
                        if objects_path.exists() {
                            FileObjectRepository::open(&objects_path)
                        } else {
                            FileObjectRepository::create(&objects_path, store)
                        }
                    },
                    &mut key_host,
                    KeyHostInteraction::UserInitiated,
                    &mut entropy,
                )
                .map_err(|e| {
                    ClientError::from_runtime(
                        "create blank installation",
                        &RuntimeError::Product(e),
                    )
                })?
            } else {
                let repo = SqliteRepository::discover(&db_path)
                    .map_err(|e| {
                        ClientError::new(
                            ClientErrorCode::StorageError,
                            format!("discover existing db: {e:?}"),
                        )
                    })?
                    .into_repository();
                let mut host = Host::open_existing(
                    repo,
                    |store| {
                        if objects_path.exists() {
                            FileObjectRepository::open(&objects_path)
                        } else {
                            FileObjectRepository::create(&objects_path, store)
                        }
                    },
                    &mut key_host,
                    KeyHostInteraction::UserInitiated,
                    &mut entropy,
                )
                .map_err(|e| {
                    ClientError::from_runtime(
                        "open existing installation",
                        &RuntimeError::Product(e),
                    )
                })?;

                if let Some(subj) = load_subject_hint(&dir)? {
                    host.unlock(
                        subj,
                        &mut key_host,
                        KeyHostInteraction::UserInitiated,
                        &mut entropy,
                    )
                    .map_err(|e| {
                        ClientError::from_runtime("unlock installation", &RuntimeError::Product(e))
                    })?;
                    host
                } else {
                    match host.unlock_enrollee_pairing(
                        &mut key_host,
                        KeyHostInteraction::UserInitiated,
                        &mut entropy,
                    ) {
                        Ok(status) => {
                            if status.phase == EnrolleePairingPhase::Enrolled {
                                let _ = save_subject_hint(&dir, status.local_subject);
                            }
                            host
                        }
                        Err(ProductError::Host(HostError::Session(
                            IntentError::UnknownPairingCeremony,
                        ))) => {
                            drop(host);
                            let repo = SqliteRepository::discover(&db_path)
                                .map_err(|e| {
                                    ClientError::new(
                                        ClientErrorCode::StorageError,
                                        format!("discover existing db: {e:?}"),
                                    )
                                })?
                                .into_repository();
                            Host::open_blank_installation(
                                repo,
                                |store| {
                                    if objects_path.exists() {
                                        FileObjectRepository::open(&objects_path)
                                    } else {
                                        FileObjectRepository::create(&objects_path, store)
                                    }
                                },
                                &mut key_host,
                                KeyHostInteraction::UserInitiated,
                                &mut entropy,
                            )
                            .map_err(|e| {
                                ClientError::from_runtime(
                                    "open blank installation",
                                    &RuntimeError::Product(e),
                                )
                            })?
                        }
                        Err(e) => {
                            return Err(ClientError::from_runtime(
                                "unlock enrollee pairing",
                                &RuntimeError::Product(e),
                            ));
                        }
                    }
                }
            };
            (host, endpoint)
        };

        #[cfg(target_arch = "wasm32")]
        let _ = bind_addr;
        #[cfg(target_arch = "wasm32")]
        let lease = local_repository::wasm::open_namespace(&data_dir)
            .await
            .map_err(map_namespace_open_error)?;
        #[cfg(target_arch = "wasm32")]
        let directory = NodeDirectory::for_lease(&lease);
        #[cfg(target_arch = "wasm32")]
        let prepared = async {
            if no_relay {
                return Err(ClientError::invalid_input(
                    "Web runtime requires relay connectivity",
                ));
            }
            let existing = {
                let repo = WebInstallationRepository::discover(&data_dir)
                    .map_err(|e| ClientError::repository("discover storage", e))?;
                repo.database_state()
                    != replica_kernel::repository::InstallationDatabaseState::Absent
            };
            if !existing {
                if !local_repository::wasm::is_empty_for_initialization(&directory.access)
                    .map_err(|e| ClientError::repository("inspect storage for initialization", e))?
                {
                    return Err(ClientError::new(
                        ClientErrorCode::StorageCorrupt,
                        format!(
                            "cannot initialize blank storage for {data_dir}: repository contains existing or unrecognized data"
                        ),
                    ));
                }
                let namespace = data_dir.clone();
                let key_host_state = directory
                    .run_key_host(async move {
                        inspect_client_key_host_for_initialization(&namespace)
                            .await
                            .map_err(|e| {
                                ClientError::key_host("inspect key host for initialization", &e)
                            })
                    })
                    .await?;
                match key_host_state {
                    KeyHostInitializationState::Empty
                    | KeyHostInitializationState::PreparedWrappingKey => {}
                    KeyHostInitializationState::StoreKeyEvidence => {
                        return Err(ClientError::new(
                            ClientErrorCode::StorageCorrupt,
                            format!(
                                "cannot create blank installation for {data_dir}: key host already contains store-key evidence"
                            ),
                        ));
                    }
                }
            }
            let mut entropy = OsEntropy::open()
                .map_err(|e| ClientError::internal(format!("open entropy: {e}")))?;
            let secret = load_or_create_endpoint_key(&data_dir, &mut entropy)?;
            let builder = iroh::Endpoint::builder(presets::N0).secret_key(secret);
            let endpoint = TransportEndpoint::bind(builder).await.map_err(|e| {
                ClientError::new(
                    ClientErrorCode::NetworkError,
                    format!("bind transport endpoint: {e:?}"),
                )
            })?;

            let namespace = data_dir.clone();
            let key_file = key_file.clone();
            let mut key_host = directory
                .run_key_host(async move {
                    open_client_key_host(&namespace, key_file.as_deref())
                        .await
                        .map_err(|e| ClientError::key_host("open key host", &e))
                })
                .await?;
            let repo = WebInstallationRepository::discover(&data_dir)
                .map_err(|e| ClientError::repository("discover storage", e))?;
            let host = if !existing {
                provision_web_startup(&lease, &directory, || {
                    Host::create_blank_installation(
                        repo,
                        |store| {
                            if WebObjectRepository::exists_in_namespace(&data_dir) {
                                WebObjectRepository::open(&data_dir)
                            } else {
                                WebObjectRepository::create(&data_dir, store)
                            }
                        },
                        &mut key_host,
                        KeyHostInteraction::UserInitiated,
                        &mut entropy,
                    )
                    .map_err(|e| {
                        ClientError::from_runtime(
                            "create blank installation",
                            &RuntimeError::Product(e),
                        )
                    })
                })
                .await?
            } else {
                let mut host = Host::open_existing(
                    repo,
                    |store| {
                        if WebObjectRepository::exists_in_namespace(&data_dir) {
                            WebObjectRepository::open(&data_dir)
                        } else {
                            WebObjectRepository::create(&data_dir, store)
                        }
                    },
                    &mut key_host,
                    KeyHostInteraction::UserInitiated,
                    &mut entropy,
                )
                .map_err(|e| {
                    ClientError::from_runtime(
                        "open existing installation",
                        &RuntimeError::Product(e),
                    )
                })?;

                let host = if let Some(subj) = load_subject_hint(&data_dir)? {
                    host.unlock(
                        subj,
                        &mut key_host,
                        KeyHostInteraction::UserInitiated,
                        &mut entropy,
                    )
                    .map_err(|e| {
                        ClientError::from_runtime("unlock installation", &RuntimeError::Product(e))
                    })?;
                    host
                } else {
                    match host.unlock_enrollee_pairing(
                        &mut key_host,
                        KeyHostInteraction::UserInitiated,
                        &mut entropy,
                    ) {
                        Ok(status) => {
                            if status.phase == EnrolleePairingPhase::Enrolled {
                                let _ = save_subject_hint(&data_dir, status.local_subject);
                            }
                            host
                        }
                        Err(ProductError::Host(HostError::Session(
                            IntentError::UnknownPairingCeremony,
                        ))) => {
                            drop(host);
                            let repo = WebInstallationRepository::discover(&data_dir)
                                .map_err(|e| ClientError::repository("discover storage", e))?;
                            Host::open_blank_installation(
                                repo,
                                |store| {
                                    if WebObjectRepository::exists_in_namespace(&data_dir) {
                                        WebObjectRepository::open(&data_dir)
                                    } else {
                                        WebObjectRepository::create(&data_dir, store)
                                    }
                                },
                                &mut key_host,
                                KeyHostInteraction::UserInitiated,
                                &mut entropy,
                            )
                            .map_err(|e| {
                                ClientError::from_runtime(
                                    "open blank installation",
                                    &RuntimeError::Product(e),
                                )
                            })?
                        }
                        Err(e) => {
                            return Err(ClientError::from_runtime(
                                "unlock enrollee pairing",
                                &RuntimeError::Product(e),
                            ));
                        }
                    }
                };
                flush_if_web(&directory).await?;
                host
            };
            Ok::<_, ClientError>((host, endpoint))
        }
        .await;
        #[cfg(target_arch = "wasm32")]
        let (host, endpoint) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => return finish_namespace(lease, Err(error)).await,
        };

        #[cfg(not(target_arch = "wasm32"))]
        let (host, endpoint) = host;
        #[cfg(not(target_arch = "wasm32"))]
        let directory = NodeDirectory {
            name: data_dir.clone(),
        };

        let sys = Arc::new(
            StaticTreeBackend::from_assets(sys_apps::system_assets())
                .map_err(|e| map_vfs_error("init sys assets", e))?,
        );
        #[cfg_attr(not(target_arch = "wasm32"), expect(unused_mut))]
        let mut cfg = RuntimeConfig::new(CLIENT_IDENTITY_PROFILE, CLIENT_PROTOCOL_PROFILE);
        #[cfg(target_arch = "wasm32")]
        {
            cfg.storage_namespace = Some(data_dir.clone());
        }
        // On Web, acquire the registry before spawning tasks. There is no
        // cancellation point between spawning and transferring the lease.
        #[cfg(target_arch = "wasm32")]
        let mut guard = match nodes_map().lock() {
            Ok(guard) => guard,
            Err(_) => {
                drop(host);
                drop(endpoint);
                return finish_namespace(
                    lease,
                    Err(ClientError::internal("node registry poisoned")),
                )
                .await;
            }
        };
        #[cfg(target_arch = "wasm32")]
        let handle = match RuntimeHandle::spawn(host, endpoint, cfg) {
            Ok(handle) => handle,
            Err(error) => {
                drop(guard);
                return finish_namespace(
                    lease,
                    Err(ClientError::from_runtime("spawn runtime", &error)),
                )
                .await;
            }
        };
        #[cfg(not(target_arch = "wasm32"))]
        let handle = RuntimeHandle::spawn(host, endpoint, cfg)
            .map_err(|e| ClientError::from_runtime("spawn runtime", &e))?;
        let id = NEXT_NODE_ID.fetch_add(1, Ordering::Relaxed);
        #[cfg(not(target_arch = "wasm32"))]
        let mut guard = nodes_map()
            .lock()
            .map_err(|_| ClientError::internal("node registry poisoned"))?;
        guard.insert(
            id,
            NodeEntry {
                data_dir: directory,
                relay_enabled,
                vfs_apps: Arc::new(ProcessManager::new(handle.clone(), sys)),
                #[cfg(not(target_arch = "wasm32"))]
                shell_state: Arc::new(ShellRuntimeState::new()),
                space_icon_cache: Arc::new(SpaceIconCache::default()),
                account_binding,
                recorded_subject: Mutex::new(None),
                handle,
                #[cfg(target_arch = "wasm32")]
                lease: Some(lease),
            },
        );
        Ok(id)
    })
    .await
}

async fn close_entry(
    #[cfg_attr(not(target_arch = "wasm32"), expect(unused_mut))] mut entry: NodeEntry,
    #[cfg(target_arch = "wasm32")] closing: Result<NamespaceAccess, ClientError>,
) -> Result<(), ClientError> {
    entry.handle.shutdown().await;
    #[cfg(not(target_arch = "wasm32"))]
    {
        flush_if_web(&entry.data_dir).await
    }
    #[cfg(target_arch = "wasm32")]
    {
        let result = match closing {
            Ok(access) => {
                let lease = entry.lease.as_ref().expect("node owns namespace lease");
                match lease.wait_for_operations().await {
                    Ok(()) => {
                        let mut directory = entry.data_dir.clone();
                        directory.access = access;
                        flush_if_web(&directory).await
                    }
                    Err(error) => Err(ClientError::repository("wait for storage", error)),
                }
            }
            Err(error) => Err(error),
        };
        let lease = entry.lease.take().expect("node owns namespace lease");
        finish_namespace(lease, result).await
    }
}

pub async fn close_node(node_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let entry = {
            let mut guard = nodes_map()
                .lock()
                .map_err(|_| ClientError::internal("node registry poisoned"))?;
            guard.remove(&node_id)
        };
        let Some(entry) = entry else {
            return Ok(());
        };
        #[cfg(target_arch = "wasm32")]
        let closing = entry
            .lease
            .as_ref()
            .expect("node owns namespace lease")
            .begin_close()
            .map_err(|error| ClientError::repository("close storage", error));
        // Only a committed identity may become the reopen hint. Do not wait
        // for a dirty view here: stop other handle clones before yielding.
        let hint_result = if let Ok(status) = entry.handle.status()
            && let Some(subj) = status.subject
        {
            #[cfg(not(target_arch = "wasm32"))]
            {
                save_subject_hint(Path::new(&entry.data_dir), subj).map(|_| ())
            }
            #[cfg(target_arch = "wasm32")]
            {
                save_subject_hint(&entry.data_dir, subj).map(|_| ())
            }
        } else {
            Ok(())
        };
        entry.vfs_apps.invalidate_all();
        #[cfg(not(target_arch = "wasm32"))]
        entry.shell_state.try_clear();
        entry.handle.begin_shutdown();
        #[cfg(not(target_arch = "wasm32"))]
        {
            let result = close_entry(entry).await;
            result.and(hint_result)
        }
        #[cfg(target_arch = "wasm32")]
        {
            // The namespace is reserved before the first await, including the
            // interval after the repositories are dropped but before release.
            // A cancelled caller must not abandon a live host or release its
            // lock early. Dropping the join handle detaches this cleanup.
            n0_future::task::spawn(async move {
                let result = close_entry(entry, closing).await;
                merge_cleanup(result, hint_result)
            })
            .await
            .map_err(|error| ClientError::internal(format!("close task join error: {error}")))?
        }
    })
    .await
}

pub async fn node_status(node_id: u64) -> Result<NodeStatus, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let status = handle
            .status_committed()
            .await
            .map_err(|e| ClientError::from_runtime("status", &e))?;
        if let Some(subj) = status.subject {
            #[cfg(not(target_arch = "wasm32"))]
            let _ = save_subject_hint(Path::new(&dir), subj);
            #[cfg(target_arch = "wasm32")]
            if save_subject_hint(&dir, subj).unwrap_or(false) {
                flush_if_web_for_handle(&dir, &handle).await?;
            }
            if !has_recorded_subject(node_id, subj)? {
                record_bound_identity(node_id, subj).await?;
                mark_recorded_subject(node_id, subj)?;
            }
        }
        let addrs = collect_endpoint_addrs(&handle, false).await;
        Ok(NodeStatus {
            node_id,
            store_hex: hex::encode(status.store.as_bytes()),
            lock_state: map_lock_state(status.lock_state),
            user_hex: status.subject.map(|s| hex::encode(s.user.as_bytes())),
            device_hex: status.subject.map(|s| hex::encode(s.device.as_bytes())),
            endpoint_hex: hex::encode(handle.endpoint_id().as_bytes()),
            addrs,
        })
    })
    .await
}

fn build_space_info_base(
    s: peer_workflows::product::SpaceSummary,
    icon_data_url: Option<String>,
) -> SpaceInfo {
    let name = s
        .names
        .first()
        .map(|n| n.name.as_str().to_owned())
        .unwrap_or_else(|| hex::encode(s.space.as_bytes()));
    SpaceInfo {
        space_hex: hex::encode(s.space.as_bytes()),
        domain_hex: hex::encode(s.default_domain.as_bytes()),
        root_resource_hex: hex::encode(s.root_directory.as_bytes()),
        name,
        owner_hex: hex::encode(s.owner.as_bytes()),
        role: map_role(s.role),
        member_count: s.member_count as u64,
        crypto_ready: s.crypto_ready,
        icon_data_url,
    }
}

pub async fn list_spaces(node_id: u64) -> Result<Vec<SpaceInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, handle, icon_cache) = get_node_with_icon_cache(node_id)?;
        let spaces = handle
            .list_spaces_committed()
            .await
            .map_err(|e| ClientError::from_runtime("list spaces", &e))?;
        let mut out = Vec::with_capacity(spaces.len());
        for s in spaces {
            let icon_data_url = if s.crypto_ready {
                let backend = SpaceBackend::new(handle.clone(), s.space);
                resolve_space_icon_data_url(s.space, &backend, &icon_cache).await
            } else {
                None
            };
            out.push(build_space_info_base(s, icon_data_url));
        }
        Ok(out)
    })
    .await
}

pub async fn create_space(node_id: u64, name: String) -> Result<SpaceInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let entry_name = EntryName::new(&name)
            .map_err(|e| ClientError::invalid_input(format!("invalid space name: {e}")))?;
        let op = OperationId::from_bytes(rand_32()?);
        let space = SpaceId::from_bytes(rand_32()?);
        let s = handle
            .create_space(op, space, entry_name)
            .map_err(|e| ClientError::from_runtime("create space", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        let mut info = build_space_info_base(s, None);
        info.name = name;
        Ok(info)
    })
    .await
}

async fn require_space_icon_maintainer(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    space_hex: &str,
) -> Result<(SpaceId, peer_workflows::product::SpaceSummary), ClientError> {
    let space = SpaceId::from_bytes(parse_hex_32(space_hex, "space")?);
    let spaces = handle
        .list_spaces_committed()
        .await
        .map_err(|e| ClientError::from_runtime("list spaces", &e))?;
    let summary = spaces
        .into_iter()
        .find(|s| s.space == space)
        .ok_or_else(|| ClientError::not_found(format!("unknown space '{space_hex}'")))?;
    if !matches!(summary.role, Role::Owner | Role::Manager { .. }) {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "only space owners and managers can change the space icon",
        ));
    }
    Ok((space, summary))
}

pub async fn set_space_icon(
    node_id: u64,
    space_hex: String,
    file_name: String,
    bytes: Vec<u8>,
) -> Result<SpaceInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, icon_cache) = get_node_with_icon_cache(node_id)?;
        let (space, summary) = require_space_icon_maintainer(&handle, &space_hex).await?;
        let backend = SpaceBackend::new(handle.clone(), space);
        let icon_url = set_space_icon_vfs(space, &backend, &icon_cache, &file_name, &bytes)
            .await
            .map_err(|e| map_vfs_error("set space icon", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(build_space_info_base(summary, Some(icon_url)))
    })
    .await
}

pub async fn clear_space_icon(node_id: u64, space_hex: String) -> Result<SpaceInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, icon_cache) = get_node_with_icon_cache(node_id)?;
        let (space, summary) = require_space_icon_maintainer(&handle, &space_hex).await?;
        let backend = SpaceBackend::new(handle.clone(), space);
        clear_space_icon_vfs(space, &backend, &icon_cache)
            .await
            .map_err(|e| map_vfs_error("clear space icon", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(build_space_info_base(summary, None))
    })
    .await
}

async fn list_domain_members_committed(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    domain: AccessDomainId,
) -> Result<Vec<MemberInfo>, ClientError> {
    let (owner, members) = handle
        .domain_members_committed(domain)
        .await
        .map_err(|e| ClientError::from_runtime("domain members", &e))?;
    Ok(members
        .into_iter()
        .map(|(user, role)| MemberInfo {
            user_hex: hex::encode(user.as_bytes()),
            role: map_role(role),
            is_owner: user == owner,
        })
        .collect())
}

pub async fn domain_members(
    node_id: u64,
    domain_hex: String,
) -> Result<Vec<MemberInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let domain = AccessDomainId::from_bytes(parse_hex_32(&domain_hex, "domain")?);
        list_domain_members_committed(&handle, domain).await
    })
    .await
}

async fn list_directory_inner(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    dir_ref: ResourceRef,
) -> Result<Vec<DirectoryEntryInfo>, ClientError> {
    let listing = handle
        .list_directory_committed(dir_ref)
        .await
        .map_err(|e| ClientError::from_runtime("list directory", &e))?;
    Ok(map_directory_listing(listing))
}

async fn create_directory_inner(
    dir: &NodeDirectory,
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    parent: ResourceRef,
    name: String,
) -> Result<DirectoryEntryInfo, ClientError> {
    let entry_name = EntryName::new(&name)
        .map_err(|e| ClientError::invalid_input(format!("invalid folder name: {e}")))?;
    let listing = handle
        .list_directory_committed(parent)
        .await
        .map_err(|e| ClientError::from_runtime("list directory", &e))?;
    if listing.entries.iter().any(|e| {
        !e.is_removed()
            && e.names
                .iter()
                .any(|n| n.name.as_str() == entry_name.as_str())
    }) {
        return Err(ClientError::already_exists(format!(
            "an entry named '{}' already exists",
            entry_name.as_str()
        )));
    }
    let child = ResourceRef {
        domain: parent.domain,
        resource: ResourceId::from_bytes(rand_32()?),
    };
    let (entry_id, _, _) = handle
        .create_mounted_directory(
            OperationId::from_bytes(rand_32()?),
            OperationId::from_bytes(rand_32()?),
            parent,
            entry_name,
            child,
        )
        .map_err(|e| ClientError::from_runtime("create directory", &e))?;
    flush_if_web_for_handle(dir, handle).await?;
    Ok(DirectoryEntryInfo {
        entry_hex: hex::encode(entry_id.as_bytes()),
        name,
        kind: EntryKind::Directory,
        domain_hex: hex::encode(child.domain.as_bytes()),
        resource_hex: hex::encode(child.resource.as_bytes()),
    })
}

async fn rename_entry_inner(
    dir: &NodeDirectory,
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    parent: ResourceRef,
    entry_id: EntryId,
    new_name: String,
) -> Result<(), ClientError> {
    let target_name = EntryName::new(&new_name)
        .map_err(|e| ClientError::invalid_input(format!("invalid entry name: {e}")))?;
    let listing = handle
        .list_directory_committed(parent)
        .await
        .map_err(|e| ClientError::from_runtime("list directory", &e))?;
    if find_live_entry_id(&listing, entry_id).is_none() {
        return Err(ClientError::not_found("entry not found in directory"));
    }
    if listing.entries.iter().any(|e| {
        !e.is_removed()
            && e.id != entry_id
            && e.names
                .iter()
                .any(|n| n.name.as_str() == target_name.as_str())
    }) {
        return Err(ClientError::already_exists(format!(
            "an entry named '{}' already exists",
            target_name.as_str()
        )));
    }
    handle
        .rename_directory_entry(
            OperationId::from_bytes(rand_32()?),
            parent,
            entry_id,
            target_name,
        )
        .map_err(|e| ClientError::from_runtime("rename entry", &e))?;
    flush_if_web_for_handle(dir, handle).await?;
    Ok(())
}

async fn remove_entry_inner(
    dir: &NodeDirectory,
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    parent: ResourceRef,
    entry_id: EntryId,
) -> Result<(), ClientError> {
    handle
        .remove_directory_entry(OperationId::from_bytes(rand_32()?), parent, entry_id)
        .map_err(|e| ClientError::from_runtime("remove entry", &e))?;
    flush_if_web_for_handle(dir, handle).await?;
    Ok(())
}

async fn save_file_inner(
    dir: &NodeDirectory,
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    target: ResourceRef,
    data: Vec<u8>,
) -> Result<FileSaved, ClientError> {
    let import = FileImportId::from_bytes(rand_32()?);
    let history = handle
        .list_file_history_committed(target)
        .await
        .map_err(|e| ClientError::from_runtime("inspect file history", &e))?;
    let base = history
        .current
        .ok_or_else(|| ClientError::invalid_input("target is not a file with an active version"))?;
    let receipt = handle
        .save_file_committed(import, target, base, &data)
        .await
        .map_err(|e| ClientError::from_runtime("save file", &e))?;
    flush_if_web_for_handle(dir, handle).await?;
    Ok(FileSaved {
        domain_hex: hex::encode(receipt.target.domain.as_bytes()),
        resource_hex: hex::encode(receipt.target.resource.as_bytes()),
        version_hex: hex::encode(receipt.version.fact_id().object_id().as_bytes()),
        total_length: receipt.total_length,
    })
}

async fn write_file_inner(
    dir: &NodeDirectory,
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    parent: ResourceRef,
    name: String,
    data: Vec<u8>,
) -> Result<FileSaved, ClientError> {
    let entry_name = EntryName::new(&name)
        .map_err(|e| ClientError::invalid_input(format!("invalid file name: {e}")))?;
    let listing = handle
        .list_directory_committed(parent)
        .await
        .map_err(|e| ClientError::from_runtime("list directory", &e))?;

    let matches: Vec<_> = listing
        .entries
        .into_iter()
        .filter(|e| {
            !e.is_removed()
                && e.names
                    .iter()
                    .any(|n| n.name.as_str() == entry_name.as_str())
        })
        .collect();
    if matches.len() > 1 {
        return Err(ClientError::new(
            ClientErrorCode::Conflict,
            format!(
                "multiple entries named '{}' exist; address by resource ref or rename first",
                entry_name.as_str()
            ),
        ));
    }
    if let Some(existing) = matches.into_iter().next() {
        return match existing.kind {
            Some(ResourceKind::File) => save_file_inner(dir, handle, existing.target, data).await,
            Some(ResourceKind::Directory) => Err(ClientError::already_exists(format!(
                "a directory named '{}' already exists",
                entry_name.as_str()
            ))),
            None => Err(ClientError::new(
                ClientErrorCode::Conflict,
                format!("entry '{}' metadata is not yet synced", entry_name.as_str()),
            )),
        };
    }

    let import = FileImportId::from_bytes(rand_32()?);
    let target = ResourceRef {
        domain: parent.domain,
        resource: ResourceId::from_bytes(rand_32()?),
    };
    let (receipt, _, _) = handle
        .create_mounted_file(
            import,
            OperationId::from_bytes(rand_32()?),
            parent,
            entry_name,
            target,
            &data,
        )
        .map_err(|e| ClientError::from_runtime("create file", &e))?;
    flush_if_web_for_handle(dir, handle).await?;
    Ok(FileSaved {
        domain_hex: hex::encode(receipt.target.domain.as_bytes()),
        resource_hex: hex::encode(receipt.target.resource.as_bytes()),
        version_hex: hex::encode(receipt.version.fact_id().object_id().as_bytes()),
        total_length: receipt.total_length,
    })
}

pub async fn list_directory_by_ref(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
) -> Result<Vec<DirectoryEntryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let dir_ref = parse_resource_ref(&domain_hex, &resource_hex)?;
        list_directory_inner(&handle, dir_ref).await
    })
    .await
}

pub async fn list_directory(
    node_id: u64,
    space_hex: String,
    path_segments: Vec<String>,
) -> Result<Vec<DirectoryEntryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let dir_ref = resolve_directory(&handle, space, &path_segments).await?;
        list_directory_inner(&handle, dir_ref).await
    })
    .await
}

pub async fn create_directory_in(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
    name: String,
) -> Result<DirectoryEntryInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let parent = parse_resource_ref(&domain_hex, &resource_hex)?;
        create_directory_inner(&dir, &handle, parent, name).await
    })
    .await
}

pub async fn create_directory(
    node_id: u64,
    space_hex: String,
    parent_segments: Vec<String>,
    name: String,
) -> Result<DirectoryEntryInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let parent = resolve_directory(&handle, space, &parent_segments).await?;
        create_directory_inner(&dir, &handle, parent, name).await
    })
    .await
}

pub async fn rename_entry_in(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
    entry_hex: String,
    new_name: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let parent = parse_resource_ref(&domain_hex, &resource_hex)?;
        let entry_id = EntryId::from_bytes(parse_hex_32(&entry_hex, "entry")?);
        rename_entry_inner(&dir, &handle, parent, entry_id, new_name).await
    })
    .await
}

pub async fn rename_entry(
    node_id: u64,
    space_hex: String,
    parent_segments: Vec<String>,
    entry_hex: String,
    new_name: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let parent = resolve_directory(&handle, space, &parent_segments).await?;
        let entry_id = EntryId::from_bytes(parse_hex_32(&entry_hex, "entry")?);
        rename_entry_inner(&dir, &handle, parent, entry_id, new_name).await
    })
    .await
}

pub async fn remove_entry_in(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
    entry_hex: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let parent = parse_resource_ref(&domain_hex, &resource_hex)?;
        let entry_id = EntryId::from_bytes(parse_hex_32(&entry_hex, "entry")?);
        remove_entry_inner(&dir, &handle, parent, entry_id).await
    })
    .await
}

pub async fn remove_entry(
    node_id: u64,
    space_hex: String,
    parent_segments: Vec<String>,
    entry_hex: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let parent = resolve_directory(&handle, space, &parent_segments).await?;
        let entry_id = EntryId::from_bytes(parse_hex_32(&entry_hex, "entry")?);
        remove_entry_inner(&dir, &handle, parent, entry_id).await
    })
    .await
}

pub async fn write_file_in(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
    name: String,
    data: Vec<u8>,
) -> Result<FileSaved, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let parent = parse_resource_ref(&domain_hex, &resource_hex)?;
        write_file_inner(&dir, &handle, parent, name, data).await
    })
    .await
}

pub async fn save_file_bytes(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
    data: Vec<u8>,
) -> Result<FileSaved, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let target = parse_resource_ref(&domain_hex, &resource_hex)?;
        save_file_inner(&dir, &handle, target, data).await
    })
    .await
}

pub async fn put_file_bytes(
    node_id: u64,
    space_hex: String,
    parent_segments: Vec<String>,
    name: String,
    data: Vec<u8>,
) -> Result<FileSaved, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let parent = resolve_directory(&handle, space, &parent_segments).await?;
        write_file_inner(&dir, &handle, parent, name, data).await
    })
    .await
}

pub async fn read_file_bytes(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
) -> Result<FileContent, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let target = parse_resource_ref(&domain_hex, &resource_hex)?;
        let res = match handle.read_file_committed(target).await {
            Ok(res) => res,
            Err(err) => {
                if is_missing_object(&err)
                    && let Ok(history) = handle.list_file_history_committed(target).await
                {
                    let mut fallback = None;
                    for v in history.versions.iter().rev() {
                        if let Ok(read) =
                            handle.read_file_version_committed(target, v.version).await
                        {
                            fallback = Some(read);
                            break;
                        }
                    }
                    match fallback {
                        Some(res) => res,
                        None => return Err(ClientError::from_runtime("read file", &err)),
                    }
                } else {
                    return Err(ClientError::from_runtime("read file", &err));
                }
            }
        };
        Ok(FileContent {
            domain_hex: hex::encode(res.target.domain.as_bytes()),
            resource_hex: hex::encode(res.target.resource.as_bytes()),
            version_hex: hex::encode(res.version.fact_id().object_id().as_bytes()),
            total_length: res.total_length,
            bytes: res.bytes,
        })
    })
    .await
}

pub async fn file_history(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
) -> Result<Vec<FileVersionInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let target = parse_resource_ref(&domain_hex, &resource_hex)?;
        let listing = handle
            .list_file_history_committed(target)
            .await
            .map_err(|e| ClientError::from_runtime("list file history", &e))?;
        Ok(listing
            .versions
            .into_iter()
            .map(|v| FileVersionInfo {
                version_hex: hex::encode(v.version.fact_id().object_id().as_bytes()),
                author_user_hex: hex::encode(v.author.user.as_bytes()),
                author_device_hex: hex::encode(v.author.device.as_bytes()),
                total_length: v.total_length,
                parent_count: v.parents.as_slice().len() as u64,
            })
            .collect())
    })
    .await
}

pub async fn create_pairing_offer(node_id: u64) -> Result<PairingOfferInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, relay_enabled, handle) = get_node(node_id)?;
        let offer = handle
            .create_pairing_offer()
            .map_err(|e| ClientError::from_runtime("create pairing offer", &e))?;
        let ceremony_hex = hex::encode(offer.ceremony.as_bytes());
        let addrs = collect_endpoint_addrs(&handle, relay_enabled).await;
        let bundle = PairingBundleV1 { offer, addrs };
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(PairingOfferInfo {
            ceremony_hex,
            bundle_hex: bundle.to_hex(),
        })
    })
    .await
}

pub async fn enrollee_pairing_status(
    node_id: u64,
) -> Result<Option<EnrolleePairingInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let status = handle
            .enrollee_pairing_status_committed()
            .await
            .map_err(|e| ClientError::from_runtime("enrollee pairing status", &e))?;
        Ok(status.map(|s| EnrolleePairingInfo {
            ceremony_hex: hex::encode(s.ceremony.as_bytes()),
            phase: map_enrollee_phase(s.phase),
            user_hex: hex::encode(s.local_subject.user.as_bytes()),
            device_hex: hex::encode(s.local_subject.device.as_bytes()),
        }))
    })
    .await
}

pub async fn reset_enrollee_pairing(node_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        handle
            .reset_enrollee_pairing()
            .await
            .map_err(|e| ClientError::from_runtime("reset enrollee pairing", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn join_pairing(
    node_id: u64,
    bundle_hex: String,
) -> Result<EnrolleePairingInfo, ClientError> {
    run_on_runtime(async move {
        let bundle = PairingBundleV1::from_hex(&bundle_hex)
            .map_err(|e| ClientError::invalid_input(format!("decode pairing bundle: {e:?}")))?;
        ensure_no_duplicate_user(node_id, bundle.offer.user).await?;
        let (dir, _, handle) = get_node(node_id)?;
        let addrs = parse_transport_addrs(&bundle.addrs)?;
        let status = handle
            .join_pairing_transport(bundle.offer, addrs)
            .await
            .map_err(|e| ClientError::from_runtime("join pairing", &e))?;
        if status.phase == EnrolleePairingPhase::Enrolled {
            #[cfg(not(target_arch = "wasm32"))]
            let _ = save_subject_hint(Path::new(&dir), status.local_subject);
            #[cfg(target_arch = "wasm32")]
            let _ = save_subject_hint(&dir, status.local_subject);
        }
        flush_if_web_for_handle(&dir, &handle).await?;
        if status.phase == EnrolleePairingPhase::Enrolled {
            record_bound_identity(node_id, status.local_subject).await?;
            mark_recorded_subject(node_id, status.local_subject)?;
        }
        Ok(EnrolleePairingInfo {
            ceremony_hex: hex::encode(status.ceremony.as_bytes()),
            phase: map_enrollee_phase(status.phase),
            user_hex: hex::encode(status.local_subject.user.as_bytes()),
            device_hex: hex::encode(status.local_subject.device.as_bytes()),
        })
    })
    .await
}

pub async fn list_pairings(node_id: u64) -> Result<Vec<ApproverPairingInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let list = handle
            .list_approver_pairings_committed()
            .await
            .map_err(|e| ClientError::from_runtime("list pairings", &e))?;
        Ok(list
            .into_iter()
            .map(|p| ApproverPairingInfo {
                ceremony_hex: hex::encode(p.ceremony.as_bytes()),
                phase: map_approver_phase(p.phase),
                verified: p.verified,
                candidate_user_hex: p.candidate.map(|s| hex::encode(s.user.as_bytes())),
                candidate_device_hex: p.candidate.map(|s| hex::encode(s.device.as_bytes())),
            })
            .collect())
    })
    .await
}

pub async fn approve_pairing(
    node_id: u64,
    ceremony_hex: String,
) -> Result<ApproverPairingInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let ceremony = PairingCeremonyId::from_bytes(parse_hex_32(&ceremony_hex, "ceremony")?);
        let p = handle
            .approve_pairing(ceremony)
            .map_err(|e| ClientError::from_runtime("approve pairing", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(ApproverPairingInfo {
            ceremony_hex: hex::encode(p.ceremony.as_bytes()),
            phase: map_approver_phase(p.phase),
            verified: p.verified,
            candidate_user_hex: p.candidate.map(|s| hex::encode(s.user.as_bytes())),
            candidate_device_hex: p.candidate.map(|s| hex::encode(s.device.as_bytes())),
        })
    })
    .await
}

pub async fn reject_pairing(
    node_id: u64,
    ceremony_hex: String,
) -> Result<ApproverPairingInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let ceremony = PairingCeremonyId::from_bytes(parse_hex_32(&ceremony_hex, "ceremony")?);
        let p = handle
            .reject_pairing(ceremony)
            .map_err(|e| ClientError::from_runtime("reject pairing", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(ApproverPairingInfo {
            ceremony_hex: hex::encode(p.ceremony.as_bytes()),
            phase: map_approver_phase(p.phase),
            verified: p.verified,
            candidate_user_hex: p.candidate.map(|s| hex::encode(s.user.as_bytes())),
            candidate_device_hex: p.candidate.map(|s| hex::encode(s.device.as_bytes())),
        })
    })
    .await
}

pub async fn dismiss_pairing(node_id: u64, ceremony_hex: String) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let ceremony = PairingCeremonyId::from_bytes(parse_hex_32(&ceremony_hex, "ceremony")?);
        handle
            .dismiss_pairing(ceremony)
            .map_err(|e| ClientError::from_runtime("dismiss pairing", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

struct SpaceInvitationOptions {
    space: SpaceId,
    role: MemberRole,
    expected_user_hex: Option<String>,
    max_uses: Option<u32>,
    expires_at_unix_secs: Option<u64>,
}

async fn build_space_invitation(
    dir: &NodeDirectory,
    relay_enabled: bool,
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    opts: SpaceInvitationOptions,
) -> Result<InvitationCreated, ClientError> {
    let SpaceInvitationOptions {
        space,
        role,
        expected_user_hex,
        max_uses,
        expires_at_unix_secs,
    } = opts;
    let parsed_role = role_into_kernel(role);
    if max_uses == Some(0) {
        return Err(ClientError::invalid_input("max_uses must be at least 1"));
    }
    let expected_user = expected_user_hex
        .filter(|s| !s.trim().is_empty())
        .map(|s| parse_hex_32(&s, "expected_user").map(UserId::from_bytes))
        .transpose()?;
    let audience = match expected_user {
        Some(user) => GrantAudience::Targeted(user),
        None => GrantAudience::Open { max_uses },
    };
    let invitation = handle
        .create_space_invitation(space, parsed_role, true, audience, expires_at_unix_secs)
        .map_err(|e| ClientError::from_runtime("create invitation", &e))?;
    let admit = invitation
        .grant
        .admit_member()
        .ok_or_else(|| ClientError::internal("created grant missing AdmitMember action"))?;
    let invitation_hex = hex::encode(invitation.invitation_id().as_bytes());
    let domain = admit.domain;
    let domain_hex = hex::encode(domain.as_bytes());
    let local_addrs = collect_endpoint_addrs(handle, relay_enabled).await;
    let local_ep = handle.endpoint_id();
    let mut entrypoints = vec![InvitationEntrypoint {
        endpoint: local_ep,
        addrs: local_addrs,
    }];
    if let Ok(extra) = handle.domain_host_and_manager_entrypoints(domain, 8) {
        for (ep, taddrs) in extra {
            if ep != local_ep {
                entrypoints.push(InvitationEntrypoint {
                    endpoint: ep,
                    addrs: format_transport_addrs(&taddrs),
                });
            }
        }
    }
    let hint_space_name = handle
        .list_spaces_committed()
        .await
        .ok()
        .and_then(|spaces| {
            spaces
                .into_iter()
                .find(|s| s.space == space)
                .and_then(|s| s.names.first().map(|n| n.name.as_str().to_owned()))
        });
    let bundle = InvitationBundleV1 {
        invitation,
        entrypoints,
        hint_space_name,
    };
    flush_if_web_for_handle(dir, handle).await?;
    Ok(InvitationCreated {
        invitation_hex,
        domain_hex,
        bundle_hex: bundle.to_hex(),
    })
}

pub async fn create_space_invitation(
    node_id: u64,
    space_hex: String,
    role: MemberRole,
    expected_user_hex: Option<String>,
    max_uses: Option<u32>,
    expires_at_unix_secs: Option<u64>,
) -> Result<InvitationCreated, ClientError> {
    run_on_runtime(async move {
        let (dir, relay_enabled, handle) = get_node(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        build_space_invitation(
            &dir,
            relay_enabled,
            &handle,
            SpaceInvitationOptions {
                space,
                role,
                expected_user_hex,
                max_uses,
                expires_at_unix_secs,
            },
        )
        .await
    })
    .await
}

pub async fn claim_invitation(
    node_id: u64,
    bundle_hex: String,
) -> Result<InvitationClaimed, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let bundle = InvitationBundleV1::from_hex(&bundle_hex)
            .map_err(|e| ClientError::invalid_input(format!("decode invitation bundle: {e:?}")))?;
        let admit = bundle
            .invitation
            .grant
            .admit_member()
            .ok_or_else(|| ClientError::invalid_input("unsupported grant action in bundle"))?;
        if admit.space.is_none() {
            return Err(ClientError::invalid_input(
                "standalone domain invitations are not supported; use a space invitation",
            ));
        }
        let mut entrypoints = Vec::with_capacity(bundle.entrypoints.len().max(1));
        for ep in bundle.entrypoints {
            entrypoints.push((ep.endpoint, parse_transport_addrs(&ep.addrs)?));
        }
        if entrypoints.is_empty() {
            entrypoints.push((bundle.invitation.issuer_endpoint, Vec::new()));
        }
        let status = handle
            .claim_invitation_transport(bundle.invitation, entrypoints, bundle.hint_space_name)
            .await
            .map_err(|e| ClientError::from_runtime("claim invitation", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(InvitationClaimed {
            invitation_hex: hex::encode(status.invitation.as_bytes()),
            domain_hex: hex::encode(status.domain.as_bytes()),
            phase: map_claimer_phase(status.phase),
            hint_space_name: status.hint_space_name,
        })
    })
    .await
}

pub async fn list_pending_invitations(
    node_id: u64,
) -> Result<Vec<PendingInvitationInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let spaces = handle
            .list_spaces_committed()
            .await
            .map_err(|e| ClientError::from_runtime("list spaces", &e))?;
        let settled_domains: std::collections::BTreeSet<_> =
            spaces.into_iter().map(|s| s.default_domain).collect();
        let records = handle
            .list_pending_invitations_committed()
            .await
            .map_err(|e| ClientError::from_runtime("list pending invitations", &e))?;
        Ok(records
            .into_iter()
            .filter(|rec| {
                rec.status.phase != ClaimerInvitationPhase::Rejected
                    && !settled_domains.contains(&rec.status.domain)
            })
            .map(|rec| PendingInvitationInfo {
                invitation_hex: hex::encode(rec.status.invitation.as_bytes()),
                domain_hex: hex::encode(rec.status.domain.as_bytes()),
                space_hex: rec.status.space.map(|s| hex::encode(s.as_bytes())),
                hint_space_name: rec.status.hint_space_name,
                role: map_role(rec.status.role),
                include_history: rec.status.include_history,
                phase: map_claimer_phase(rec.status.phase),
                expires_at_unix_secs: rec.status.expires_at_unix_secs,
                inviter_hex: hex::encode(rec.status.inviter.user.as_bytes()),
            })
            .collect())
    })
    .await
}

pub async fn cancel_pending_invitation(
    node_id: u64,
    invitation_hex: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let invitation = InvitationId::from_bytes(parse_hex_32(&invitation_hex, "invitation")?);
        handle
            .cancel_pending_invitation(invitation)
            .map_err(|e| ClientError::from_runtime("cancel pending invitation", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn list_domain_sync_progress(
    node_id: u64,
) -> Result<Vec<DomainSyncProgressInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let entries = handle
            .domain_sync_progress()
            .map_err(|e| ClientError::from_runtime("domain sync progress", &e))?;
        Ok(entries
            .into_iter()
            .map(|p| DomainSyncProgressInfo {
                domain_hex: hex::encode(p.domain.as_bytes()),
                phase: map_sync_phase(p.phase),
                meta_done: p.meta_done,
                meta_total: p.meta_total,
                files_done: p.files_done,
                files_total: p.files_total,
                bytes_done: p.bytes_done,
                bytes_total: p.bytes_total,
            })
            .collect())
    })
    .await
}

fn map_domain_grant_summary(g: peer_workflows::DomainGrantSummary) -> SpaceGrantInfo {
    let (audience_kind, target_user_hex, max_uses) = match g.audience {
        GrantAudience::Targeted(u) => (
            GrantAudienceKind::Targeted,
            Some(hex::encode(u.as_bytes())),
            Some(1),
        ),
        GrantAudience::Open { max_uses } => (GrantAudienceKind::Open, None, max_uses),
    };
    SpaceGrantInfo {
        grant_id_hex: hex::encode(g.grant_id.as_bytes()),
        domain_hex: hex::encode(g.domain.as_bytes()),
        space_hex: g.space.map(|s| hex::encode(s.as_bytes())),
        issuer_hex: hex::encode(g.issuer.user.as_bytes()),
        role: map_role(g.role),
        include_history: g.include_history,
        audience_kind,
        target_user_hex,
        max_uses,
        expires_at_unix_secs: g.expires_at_unix_secs,
        uses: g.uses,
        revoked: g.revoked,
        expired: g.expired,
        exhausted: g.exhausted,
    }
}

pub async fn list_space_grants(
    node_id: u64,
    space_hex: String,
) -> Result<Vec<SpaceGrantInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let grants = handle
            .list_domain_grants_committed(space.default_domain())
            .await
            .map_err(|e| ClientError::from_runtime("list space grants", &e))?;
        Ok(grants.into_iter().map(map_domain_grant_summary).collect())
    })
    .await
}

pub async fn revoke_space_grant(
    node_id: u64,
    space_hex: String,
    grant_id_hex: String,
) -> Result<ManagementActionResult, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let domain = space.default_domain();
        let grant_id = InvitationId::from_bytes(parse_hex_32(&grant_id_hex, "grant_id")?);
        let outcome = handle
            .revoke_domain_grant(domain, grant_id)
            .map_err(|e| ClientError::from_runtime("revoke space grant", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(match outcome {
            OutboxExecution::Executed(record) => ManagementActionResult {
                executed: true,
                control_hex: Some(hex::encode(record.object_id().as_bytes())),
                operation_hex: Some(hex::encode(
                    OperationId::for_grant_revocation(domain, grant_id).as_bytes(),
                )),
            },
            OutboxExecution::Queued(status) => ManagementActionResult {
                executed: false,
                control_hex: None,
                operation_hex: Some(hex::encode(status.id.as_bytes())),
            },
        })
    })
    .await
}

pub async fn trigger_sync(node_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        handle
            .sync_now()
            .map_err(|e| ClientError::from_runtime("trigger sync", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn latest_cursor(node_id: u64) -> Result<u64, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        Ok(handle
            .latest_committed_cursor()
            .await
            .map_err(|e| ClientError::from_runtime("latest cursor", &e))?
            .0)
    })
    .await
}

pub fn subscribe_events(
    node_id: u64,
    cursor: u64,
    mut on_batch: impl FnMut(WatchBatch) -> bool + Send + 'static,
) -> Result<(), ClientError> {
    let (_, _, handle) = get_node(node_id)?;
    let task_fut = async move {
        let mut cur = RuntimeCursor(cursor);
        loop {
            match handle.wait_for_events(ObserveScope::All, cur).await {
                Ok(ObservationBatch::Events {
                    events,
                    next_cursor,
                }) => {
                    cur = next_cursor;
                    let batch = WatchBatch {
                        events: events.iter().map(map_event).collect(),
                        next_cursor: next_cursor.0,
                        lagged: false,
                        fault: None,
                    };
                    if !on_batch(batch) {
                        break;
                    }
                }
                Ok(ObservationBatch::Lagged { resumed_at, .. }) => {
                    cur = resumed_at;
                    let batch = WatchBatch {
                        events: Vec::new(),
                        next_cursor: resumed_at.0,
                        lagged: true,
                        fault: None,
                    };
                    if !on_batch(batch) {
                        break;
                    }
                }
                Err(RuntimeError::Shutdown) => break,
                Err(err) => {
                    let _ = on_batch(WatchBatch {
                        events: Vec::new(),
                        next_cursor: cur.0,
                        lagged: false,
                        fault: Some(ClientError::from_runtime("event stream", &err)),
                    });
                    break;
                }
            }
        }
    };
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio_rt().spawn(task_fut);
    }
    #[cfg(target_arch = "wasm32")]
    {
        n0_future::task::spawn(task_fut);
    }
    Ok(())
}

pub async fn lock_node(node_id: u64) -> Result<LockState, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, vfs_apps) = get_node_vfs(node_id)?;
        let lock_state = handle
            .lock()
            .map_err(|e| ClientError::from_runtime("lock node", &e))?;
        vfs_apps.invalidate_all();
        #[cfg(not(target_arch = "wasm32"))]
        if let Ok(shell_state) = get_node_shell_state(node_id) {
            shell_state.clear().await;
        }
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_lock_state(lock_state))
    })
    .await
}

fn map_vfs_error(op: &str, err: VfsError) -> ClientError {
    let msg = format!("{op}: {err}");
    match err {
        VfsError::NotFound => ClientError::not_found(msg),
        VfsError::MissingObject => ClientError::new(ClientErrorCode::MissingObject, msg),
        VfsError::PermissionDenied => ClientError::new(ClientErrorCode::PermissionDenied, msg),
        VfsError::ReadOnly => ClientError::new(ClientErrorCode::ReadOnly, msg),
        VfsError::SessionInvalidated => ClientError::new(ClientErrorCode::SessionInvalidated, msg),
        VfsError::AlreadyExists => ClientError::new(ClientErrorCode::AlreadyExists, msg),
        VfsError::Conflict => ClientError::new(ClientErrorCode::Conflict, msg),
        VfsError::Cancelled => ClientError::new(ClientErrorCode::Cancelled, msg),
        VfsError::Unsupported => ClientError::new(ClientErrorCode::Unsupported, msg),
        VfsError::NotADirectory => ClientError::new(ClientErrorCode::NotADirectory, msg),
        VfsError::IsADirectory => ClientError::new(ClientErrorCode::IsADirectory, msg),
        VfsError::InvalidPath | VfsError::InvalidInput(_) => ClientError::invalid_input(msg),
        VfsError::Backend(_) => ClientError::internal(msg),
    }
}

fn map_vfs_kind(kind: CoreVfsNodeKind) -> VfsNodeKind {
    match kind {
        CoreVfsNodeKind::File => VfsNodeKind::File,
        CoreVfsNodeKind::Directory => VfsNodeKind::Directory,
        CoreVfsNodeKind::CrdtDoc => VfsNodeKind::CrdtDoc,
    }
}

fn map_launch_mode(m: LaunchMode) -> LaunchModeKind {
    match m {
        LaunchMode::SingleInstance => LaunchModeKind::SingleInstance,
        LaunchMode::MultiInstance => LaunchModeKind::MultiInstance,
    }
}

fn map_process_kind(k: ProcessKind) -> ProcessKindInfo {
    match k {
        ProcessKind::Gui => ProcessKindInfo::Gui,
        ProcessKind::Service => ProcessKindInfo::Service,
    }
}

fn map_install_status(s: PackageInstallStatus) -> PackageInstallStatusKind {
    match s {
        PackageInstallStatus::BuiltIn => PackageInstallStatusKind::BuiltIn,
        PackageInstallStatus::NotInstalled => PackageInstallStatusKind::NotInstalled,
        PackageInstallStatus::Installed => PackageInstallStatusKind::Installed,
        PackageInstallStatus::UpdateAvailable => PackageInstallStatusKind::UpdateAvailable,
    }
}

fn map_target_kind(t: TargetKindInfo) -> TargetKind {
    match t {
        TargetKindInfo::SpaceGraphical => TargetKind::SpaceGraphical,
        TargetKindInfo::SpaceRescue => TargetKind::SpaceRescue,
    }
}

fn map_unit_kind(k: UnitKind) -> UnitKindInfo {
    match k {
        UnitKind::Surface => UnitKindInfo::Surface,
        UnitKind::Service => UnitKindInfo::Service,
        UnitKind::Oneshot => UnitKindInfo::Oneshot,
    }
}

fn map_unit_activation(a: UnitActivation) -> UnitActivationInfo {
    match a {
        UnitActivation::Manual => UnitActivationInfo::Manual,
        UnitActivation::OnDemand => UnitActivationInfo::OnDemand,
        UnitActivation::Eager => UnitActivationInfo::Eager,
    }
}

fn map_binding_scope(s: BindingScope) -> BindingScopeKind {
    match s {
        BindingScope::Global => BindingScopeKind::Global,
        BindingScope::Space => BindingScopeKind::Space,
    }
}

fn unmap_binding_scope(s: BindingScopeKind) -> BindingScope {
    match s {
        BindingScopeKind::Global => BindingScope::Global,
        BindingScopeKind::Space => BindingScope::Space,
    }
}

fn map_binding_match_kind(k: BindingMatchKind) -> BindingMatchKindInfo {
    match k {
        BindingMatchKind::Contract => BindingMatchKindInfo::Contract,
        BindingMatchKind::Extension => BindingMatchKindInfo::Extension,
        BindingMatchKind::MimeExact => BindingMatchKindInfo::MimeExact,
        BindingMatchKind::MimeFamily => BindingMatchKindInfo::MimeFamily,
    }
}

fn unmap_binding_match_kind(k: BindingMatchKindInfo) -> BindingMatchKind {
    match k {
        BindingMatchKindInfo::Contract => BindingMatchKind::Contract,
        BindingMatchKindInfo::Extension => BindingMatchKind::Extension,
        BindingMatchKindInfo::MimeExact => BindingMatchKind::MimeExact,
        BindingMatchKindInfo::MimeFamily => BindingMatchKind::MimeFamily,
    }
}

fn map_package_summary(p: space_apps::PackageSummary) -> PackageSummaryInfo {
    PackageSummaryInfo {
        app_id: p.app_id,
        name: p.name,
        version: p.version,
        entry: p.entry,
        icon_data_url: p.icon_data_url,
        accent: p.accent,
        description: p.description,
        ui_kit: p.ui_kit,
        launch_mode: map_launch_mode(p.launch_mode),
        built_in: p.built_in,
        source_path: p.source_path,
        install_status: map_install_status(p.install_status),
        installed_hash_hex: p.installed_hash_hex,
        source_hash_hex: p.source_hash_hex,
        requested_mounts: p
            .requested_mounts
            .into_iter()
            .map(|m| AppMountSpec {
                mount_point: m.mount_point,
                space_subpath: m.space_subpath,
                writable: m.writable,
            })
            .collect(),
        approved_mounts: p
            .approved_mounts
            .into_iter()
            .map(|m| AppMountSpec {
                mount_point: m.mount_point,
                space_subpath: m.space_subpath,
                writable: m.writable,
            })
            .collect(),
        requested_capabilities: p.requested_capabilities,
        approved_capabilities: p.approved_capabilities,
        file_handlers: p
            .file_handlers
            .into_iter()
            .map(|h| FileHandlerInfo {
                id: h.id,
                actions: h.actions,
                mime_types: h.mime_types,
                extensions: h.extensions,
            })
            .collect(),
        services: p
            .services
            .into_iter()
            .map(|s| ServiceSpecInfo {
                id: s.id,
                entry: s.entry,
                triggers: s.triggers,
            })
            .collect(),
        provides: p.provides,
        units: p
            .units
            .into_iter()
            .map(|u| UnitSummaryInfo {
                id: u.id,
                kind: map_unit_kind(u.kind),
                activation: map_unit_activation(u.activation),
                launch_mode: map_launch_mode(u.launch_mode),
                provides: u.provides,
            })
            .collect(),
    }
}

fn map_open_target(t: space_apps::OpenTargetInfo) -> OpenTargetInfo {
    OpenTargetInfo {
        handle_id: t.handle_id,
        path: t.path,
        display_path: t.display_path,
        name: t.name,
        mime: t.mime,
        action: t.action,
        writable: t.writable,
    }
}

fn map_launched_process(l: space_apps::LaunchedProcess) -> LaunchedProcessInfo {
    LaunchedProcessInfo {
        pid: l.pid,
        ppid: l.ppid,
        kind: map_process_kind(l.kind),
        app_id: l.app_id,
        name: l.name,
        icon_data_url: l.icon_data_url,
        accent: l.accent,
        ui_kit: l.ui_kit,
        launch_mode: map_launch_mode(l.launch_mode),
        built_in: l.built_in,
        tree_hash_hex: l.tree_hash_hex,
        entry_path: l.entry_path,
        entry_html: l.entry_html,
        app_files: l
            .app_files
            .into_iter()
            .map(|f| AppBundleFileInfo {
                path: f.path,
                mime: f.mime,
                bytes: f.bytes,
            })
            .collect(),
        mounts: map_mounts(l.mounts),
        capabilities: l.capabilities,
    }
}

fn map_mounts(mounts: Vec<space_vfs::MountInfo>) -> Vec<VfsMountInfo> {
    mounts
        .into_iter()
        .map(|m| VfsMountInfo {
            mount_point: m.mount_point.as_str().to_owned(),
            readonly: !m.writable,
            source: m.label,
        })
        .collect()
}

fn doc_state_info(
    doc: &CrdtDoc,
    tips: Vec<protocol_types::FileVersionId>,
) -> Result<CrdtDocStateInfo, ClientError> {
    let map_json = serde_json::to_string(&doc.map_json())
        .map_err(|e| ClientError::internal(format!("serialize crdt map: {e}")))?;
    let list_json = serde_json::to_string(&doc.list_json())
        .map_err(|e| ClientError::internal(format!("serialize crdt list: {e}")))?;
    let frontiers = doc.frontier_strings();
    let tips = tips
        .into_iter()
        .map(|v| hex::encode(v.fact_id().object_id().as_bytes()))
        .collect();
    Ok(CrdtDocStateInfo {
        text: doc.text(),
        map_json,
        list_json,
        frontiers,
        tips,
        op_count: doc.op_count() as u64,
    })
}

pub async fn read_sys_asset(path: String) -> Result<Vec<u8>, ClientError> {
    let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("sys asset path", e))?;
    let bytes = sys_apps::read_system_asset(vfs_path.as_str())
        .ok_or_else(|| ClientError::not_found(format!("missing sys asset '{path}'")))?;
    Ok(bytes.to_vec())
}

pub async fn proc_spawn_desktop(
    node_id: u64,
    space_hex: String,
    target: TargetKindInfo,
) -> Result<LaunchedProcessInfo, ClientError> {
    run_on_runtime(async move {
        let (_, handle, pm) = get_node_vfs(node_id)?;
        let status = handle
            .status_committed()
            .await
            .map_err(|e| ClientError::from_runtime("node status", &e))?;
        if status.lock_state != HostLockState::Unlocked {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "node is locked",
            ));
        }
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let spaces = handle
            .list_spaces_committed()
            .await
            .map_err(|e| ClientError::from_runtime("list spaces", &e))?;
        if !spaces.iter().any(|s| s.space == space) {
            return Err(ClientError::not_found(format!(
                "unknown space '{space_hex}'"
            )));
        }
        let launched = pm
            .spawn_desktop(space, map_target_kind(target))
            .await
            .map_err(|e| map_vfs_error("spawn desktop", e))?;
        Ok(map_launched_process(launched))
    })
    .await
}

pub async fn proc_spawn_app(
    node_id: u64,
    desktop_pid: u64,
    app_id: String,
) -> Result<LaunchedProcessInfo, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let launched = pm
            .spawn_app(desktop_pid, &app_id)
            .await
            .map_err(|e| map_vfs_error("spawn app", e))?;
        Ok(map_launched_process(launched))
    })
    .await
}

pub async fn proc_list(node_id: u64, pid: u64) -> Result<Vec<ProcessSummaryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let list = pm
            .list_processes_for_pid(pid)
            .map_err(|e| map_vfs_error("list processes", e))?;
        Ok(list
            .into_iter()
            .map(|p| ProcessSummaryInfo {
                pid: p.pid,
                ppid: p.ppid,
                kind: map_process_kind(p.kind),
                app_id: p.app_id,
                name: p.name,
                space_hex: p.space_hex,
                built_in: p.built_in,
                active_target: p.active_target.map(map_open_target),
            })
            .collect())
    })
    .await
}

pub async fn proc_kill(node_id: u64, pid: u64) -> Result<Vec<u64>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let killed = pm
            .kill_process(pid)
            .map_err(|e| map_vfs_error("kill process", e))?;
        #[cfg(not(target_arch = "wasm32"))]
        if !killed.is_empty()
            && let Ok(shell_state) = get_node_shell_state(node_id)
        {
            shell_state.remove_pids(&killed).await;
        }
        Ok(killed)
    })
    .await
}

pub async fn proc_grant_mount(
    node_id: u64,
    pid: u64,
    mount_point: String,
    space_subpath: String,
    writable: bool,
) -> Result<Vec<VfsMountInfo>, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let mounts = pm
            .grant_process_mount(pid, &mount_point, &space_subpath, writable)
            .await
            .map_err(|e| map_vfs_error("grant mount", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_mounts(mounts))
    })
    .await
}

pub async fn pkg_list_installed(
    node_id: u64,
    pid: u64,
) -> Result<Vec<PackageSummaryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let list = pm
            .list_installed_packages_for_pid(pid)
            .await
            .map_err(|e| map_vfs_error("list installed packages", e))?;
        Ok(list.into_iter().map(map_package_summary).collect())
    })
    .await
}

pub async fn pkg_list_catalog(
    node_id: u64,
    pid: u64,
) -> Result<Vec<PackageSummaryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let list = pm
            .list_catalog_packages_for_pid(pid)
            .await
            .map_err(|e| map_vfs_error("list package catalog", e))?;
        Ok(list.into_iter().map(map_package_summary).collect())
    })
    .await
}

pub async fn pkg_inspect_catalog(
    node_id: u64,
    pid: u64,
    app_id: String,
) -> Result<PackageSummaryInfo, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let pkg = pm
            .inspect_catalog_package_for_pid(pid, &app_id)
            .await
            .map_err(|e| map_vfs_error("inspect package", e))?;
        Ok(map_package_summary(pkg))
    })
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn pkg_install_or_update(
    node_id: u64,
    pid: u64,
    app_id: String,
    approved_mounts: Vec<AppMountSpec>,
    approved_capabilities: Vec<String>,
    installed_at_ms: u64,
) -> Result<PackageInstallOutcomeInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let mounts = approved_mounts
            .into_iter()
            .map(|m| ApprovedMount {
                mount_point: m.mount_point,
                space_subpath: m.space_subpath,
                writable: m.writable,
            })
            .collect();
        let outcome = pm
            .install_or_update_package_for_pid(
                pid,
                &app_id,
                mounts,
                approved_capabilities,
                installed_at_ms,
            )
            .await
            .map_err(|e| map_vfs_error("install package", e))?;
        #[cfg(not(target_arch = "wasm32"))]
        if !outcome.killed_pids.is_empty()
            && let Ok(shell_state) = get_node_shell_state(node_id)
        {
            shell_state.remove_pids(&outcome.killed_pids).await;
        }
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(PackageInstallOutcomeInfo {
            summary: map_package_summary(outcome.summary),
            killed_pids: outcome.killed_pids,
        })
    })
    .await
}

pub async fn pkg_uninstall(
    node_id: u64,
    pid: u64,
    app_id: String,
) -> Result<PackageUninstallOutcomeInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let outcome = pm
            .uninstall_package_for_pid(pid, &app_id)
            .await
            .map_err(|e| map_vfs_error("uninstall package", e))?;
        #[cfg(not(target_arch = "wasm32"))]
        if !outcome.killed_pids.is_empty()
            && let Ok(shell_state) = get_node_shell_state(node_id)
        {
            shell_state.remove_pids(&outcome.killed_pids).await;
        }
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(PackageUninstallOutcomeInfo {
            removed: outcome.removed,
            killed_pids: outcome.killed_pids,
        })
    })
    .await
}

pub async fn sys_resolve_open(
    node_id: u64,
    caller_pid: u64,
    path: String,
    action: String,
    force_chooser: bool,
) -> Result<OpenResolutionInfo, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let res = pm
            .resolve_open(caller_pid, &path, &action, force_chooser)
            .await
            .map_err(|e| map_vfs_error("resolve open", e))?;
        Ok(OpenResolutionInfo {
            path: res.path,
            file_name: res.file_name,
            mime: res.mime,
            extension: res.extension,
            action: res.action,
            writable: res.writable,
            decision: match res.decision {
                CoreOpenDecision::AutoLaunch => OpenDecisionKind::AutoLaunch,
                CoreOpenDecision::Choose => OpenDecisionKind::Choose,
                CoreOpenDecision::NoHandler => OpenDecisionKind::NoHandler,
            },
            auto_app_id: res.auto_app_id,
            active_pref_scope: res.active_pref_scope.map(map_binding_scope),
            active_pref_app_id: res.active_pref_app_id,
            candidates: res
                .candidates
                .into_iter()
                .map(|c| OpenHandlerCandidateInfo {
                    app_id: c.app_id,
                    name: c.name,
                    icon_data_url: c.icon_data_url,
                    accent: c.accent,
                    built_in: c.built_in,
                    handler_id: c.handler_id,
                    tier: match c.tier {
                        MatchTier::Exact => OpenHandlerMatchTierKind::Exact,
                        MatchTier::Family => OpenHandlerMatchTierKind::Family,
                        MatchTier::Fallback => OpenHandlerMatchTierKind::Fallback,
                    },
                    match_reason: c.match_reason,
                })
                .collect(),
        })
    })
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn sys_commit_open(
    node_id: u64,
    caller_pid: u64,
    desktop_pid: u64,
    path: String,
    action: String,
    target_app_id: String,
    save_binding_scope: Option<BindingScopeKind>,
    save_binding_match_kind: Option<BindingMatchKindInfo>,
) -> Result<CommittedOpenInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let save_binding = match (save_binding_scope, save_binding_match_kind) {
            (Some(s), Some(k)) => Some((unmap_binding_scope(s), unmap_binding_match_kind(k))),
            (Some(s), None) => Some((unmap_binding_scope(s), BindingMatchKind::Extension)),
            _ => None,
        };
        let committed = pm
            .commit_open(
                caller_pid,
                desktop_pid,
                &path,
                &action,
                &target_app_id,
                save_binding,
            )
            .await
            .map_err(|e| map_vfs_error("commit open", e))?;
        if save_binding.is_some() {
            flush_if_web_for_handle(&dir, &handle).await?;
        }
        Ok(CommittedOpenInfo {
            reused_existing: committed.reused_existing,
            launched: committed.launched.map(map_launched_process),
            pid: committed.pid,
            target: map_open_target(committed.target),
        })
    })
    .await
}

pub async fn sys_commit_save_as(
    node_id: u64,
    caller_pid: u64,
    dir_subpath: String,
    file_name: String,
    data: Vec<u8>,
) -> Result<OpenTargetInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let target = pm
            .commit_save_as(caller_pid, &dir_subpath, &file_name, &data)
            .await
            .map_err(|e| map_vfs_error("save as", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_open_target(target))
    })
    .await
}

pub async fn bindings_list(node_id: u64, pid: u64) -> Result<Vec<BindingEntryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let list = pm
            .list_bindings_for_pid(pid)
            .await
            .map_err(|e| map_vfs_error("list bindings", e))?;
        Ok(list
            .into_iter()
            .map(|b| BindingEntryInfo {
                scope: map_binding_scope(b.scope),
                match_kind: map_binding_match_kind(b.match_kind),
                key: b.key,
                target_package_id: b.target_package_id,
                target_unit_id: b.target_unit_id,
            })
            .collect())
    })
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn bindings_set(
    node_id: u64,
    pid: u64,
    scope: BindingScopeKind,
    match_kind: BindingMatchKindInfo,
    key: String,
    target_package_id: String,
    target_unit_id: Option<String>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        pm.set_binding_for_pid(
            pid,
            unmap_binding_scope(scope),
            unmap_binding_match_kind(match_kind),
            &key,
            &target_package_id,
            target_unit_id,
        )
        .await
        .map_err(|e| map_vfs_error("set binding", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn bindings_clear(
    node_id: u64,
    pid: u64,
    scope: BindingScopeKind,
    match_kind: BindingMatchKindInfo,
    key: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        pm.clear_binding_for_pid(
            pid,
            unmap_binding_scope(scope),
            unmap_binding_match_kind(match_kind),
            &key,
        )
        .await
        .map_err(|e| map_vfs_error("clear binding", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn vfs_stat(node_id: u64, pid: u64, path: String) -> Result<VfsStatInfo, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs stat pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs stat path", e))?;
        let st = proc_ref
            .namespace
            .stat(&vfs_path)
            .await
            .map_err(|e| map_vfs_error("vfs stat", e))?;
        Ok(VfsStatInfo {
            path: st.path.as_str().to_owned(),
            kind: map_vfs_kind(st.kind),
            size: st.size,
            readonly: st.readonly,
            version_hex: st.version_hex,
            resource_hex: st.resource_hex,
            entry_hex: st.entry_hex,
        })
    })
    .await
}

pub async fn vfs_readdir(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<VfsDirEntryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs readdir pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs readdir path", e))?;
        let items = proc_ref
            .namespace
            .readdir(&vfs_path)
            .await
            .map_err(|e| map_vfs_error("vfs readdir", e))?;
        Ok(items
            .into_iter()
            .map(|e| VfsDirEntryInfo {
                name: e.name,
                kind: map_vfs_kind(e.kind),
                size: e.size,
                readonly: e.readonly,
                resource_hex: e.resource_hex,
                entry_hex: e.entry_hex,
            })
            .collect())
    })
    .await
}

pub async fn vfs_read(node_id: u64, pid: u64, path: String) -> Result<Vec<u8>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs read pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs read path", e))?;
        proc_ref
            .namespace
            .read(&vfs_path)
            .await
            .map_err(|e| map_vfs_error("vfs read", e))
    })
    .await
}

pub async fn vfs_write(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs write pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs write path", e))?;
        proc_ref
            .namespace
            .write(&vfs_path, &data)
            .await
            .map_err(|e| map_vfs_error("vfs write", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn vfs_mkdir(node_id: u64, pid: u64, path: String) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs mkdir pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs mkdir path", e))?;
        proc_ref
            .namespace
            .mkdir(&vfs_path)
            .await
            .map_err(|e| map_vfs_error("vfs mkdir", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn vfs_remove(node_id: u64, pid: u64, path: String) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs remove pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs remove path", e))?;
        proc_ref
            .namespace
            .remove(&vfs_path)
            .await
            .map_err(|e| map_vfs_error("vfs remove", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn vfs_rename(
    node_id: u64,
    pid: u64,
    from: String,
    to: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs rename pid", e))?;
        let from_path = VfsPath::parse(&from).map_err(|e| map_vfs_error("vfs rename from", e))?;
        let to_path = VfsPath::parse(&to).map_err(|e| map_vfs_error("vfs rename to", e))?;
        proc_ref
            .namespace
            .rename(&from_path, &to_path)
            .await
            .map_err(|e| map_vfs_error("vfs rename", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn vfs_open(
    node_id: u64,
    pid: u64,
    path: String,
    writable: bool,
) -> Result<u64, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs open pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs open path", e))?;
        proc_ref
            .vfs_open_handle(&vfs_path, writable)
            .await
            .map_err(|e| map_vfs_error("vfs open", e))
    })
    .await
}

pub async fn vfs_read_range(
    node_id: u64,
    pid: u64,
    handle_id: u64,
    offset: u64,
    len: u64,
) -> Result<VfsReadChunkInfo, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs read range pid", e))?;
        let chunk = proc_ref
            .vfs_read_handle_range(handle_id, offset, len)
            .await
            .map_err(|e| map_vfs_error("vfs read range", e))?;
        Ok(VfsReadChunkInfo {
            data: chunk.data,
            total_size: chunk.total_size,
            eof: chunk.eof,
        })
    })
    .await
}

pub async fn vfs_write_cas(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
    expected_version_hex: Option<String>,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs write cas pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs write cas path", e))?;
        let version = proc_ref
            .vfs_write_cas(&vfs_path, &data, expected_version_hex.as_deref())
            .await
            .map_err(|e| map_vfs_error("vfs write cas", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(version)
    })
    .await
}

pub async fn vfs_close(node_id: u64, pid: u64, handle_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs close pid", e))?;
        proc_ref
            .vfs_close_handle(handle_id)
            .map_err(|e| map_vfs_error("vfs close", e))
    })
    .await
}

pub async fn vfs_read_tips(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<VfsFileTipInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs read tips pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs read tips path", e))?;
        let tips = proc_ref
            .read_tips(&vfs_path)
            .await
            .map_err(|e| map_vfs_error("vfs read tips", e))?;
        Ok(tips
            .into_iter()
            .map(|t| VfsFileTipInfo {
                version_hex: t.version_hex,
                size: t.size,
            })
            .collect())
    })
    .await
}

pub async fn vfs_merge_write(
    node_id: u64,
    pid: u64,
    path: String,
    parent_version_hexes: Vec<String>,
    data: Vec<u8>,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs merge write pid", e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs merge write path", e))?;
        let version = proc_ref
            .merge_write(&vfs_path, &parent_version_hexes, &data)
            .await
            .map_err(|e| map_vfs_error("vfs merge write", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(version)
    })
    .await
}

pub async fn vfs_list_mounts(node_id: u64, pid: u64) -> Result<Vec<VfsMountInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs mounts pid", e))?;
        let mounts = proc_ref
            .namespace
            .mounts()
            .map_err(|e| map_vfs_error("vfs mounts", e))?;
        Ok(map_mounts(mounts))
    })
    .await
}

pub async fn vfs_file_history(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<FileVersionInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("vfs history pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("vfs history path", e))?;
        let versions = proc_ref
            .file_history(&vfs_path)
            .await
            .map_err(|e| map_vfs_error("vfs history", e))?;
        Ok(versions
            .into_iter()
            .map(|v| FileVersionInfo {
                version_hex: v.version_hex,
                author_user_hex: v.author_user_hex,
                author_device_hex: v.author_device_hex,
                total_length: v.total_length,
                parent_count: v.parent_count,
            })
            .collect())
    })
    .await
}

pub async fn crdt_open(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<CrdtDocStateInfo, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("crdt open pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("crdt open path", e))?;
        let opened = proc_ref
            .open_crdt_doc(&vfs_path)
            .await
            .map_err(|e| map_vfs_error("crdt open", e))?;
        doc_state_info(&opened.doc, opened.tips)
    })
    .await
}

pub async fn crdt_apply_edit(
    node_id: u64,
    pid: u64,
    path: String,
    edit_json: String,
) -> Result<CrdtDocStateInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("crdt edit pid", e))?;
        let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("crdt edit path", e))?;
        let edit: DocEdit = serde_json::from_str(&edit_json)
            .map_err(|e| ClientError::invalid_input(format!("invalid crdt edit json: {e}")))?;
        let (doc, _target, tips) = proc_ref
            .apply_crdt_edit(&vfs_path, edit)
            .await
            .map_err(|e| map_vfs_error("crdt edit", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        doc_state_info(&doc, tips)
    })
    .await
}

pub async fn crdt_export_shallow_snapshot(
    node_id: u64,
    pid: u64,
    path: String,
    dest_path: String,
) -> Result<CrdtShallowExportInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("crdt shallow pid", e))?;
        let src_vfs = VfsPath::parse(&path).map_err(|e| map_vfs_error("crdt shallow src", e))?;
        let dst_vfs =
            VfsPath::parse(&dest_path).map_err(|e| map_vfs_error("crdt shallow dst", e))?;
        let (shallow_doc, bytes) = proc_ref
            .export_crdt_shallow_snapshot(&src_vfs, &dst_vfs)
            .await
            .map_err(|e| map_vfs_error("crdt shallow export", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        let state = doc_state_info(&shallow_doc, Vec::new())?;
        Ok(CrdtShallowExportInfo {
            dest_path,
            byte_len: bytes.len() as u64,
            state,
        })
    })
    .await
}

pub async fn crdt_export_clean_snapshot(
    node_id: u64,
    pid: u64,
    path: String,
    dest_path: String,
) -> Result<CrdtShallowExportInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("crdt clean pid", e))?;
        let src_vfs = VfsPath::parse(&path).map_err(|e| map_vfs_error("crdt clean src", e))?;
        let dst_vfs = VfsPath::parse(&dest_path).map_err(|e| map_vfs_error("crdt clean dst", e))?;
        let (clean_doc, bytes) = proc_ref
            .export_crdt_clean_snapshot(&src_vfs, &dst_vfs)
            .await
            .map_err(|e| map_vfs_error("crdt clean export", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        let state = doc_state_info(&clean_doc, Vec::new())?;
        Ok(CrdtShallowExportInfo {
            dest_path,
            byte_len: bytes.len() as u64,
            state,
        })
    })
    .await
}

#[cfg(not(target_arch = "wasm32"))]
fn map_pty_status(kind: TerminalStatusKind) -> ShellPtyStatusKind {
    match kind {
        TerminalStatusKind::Idle => ShellPtyStatusKind::Idle,
        TerminalStatusKind::Exited => ShellPtyStatusKind::Exited,
    }
}

pub async fn shell_exec(
    node_id: u64,
    pid: u64,
    cwd: Option<String>,
    command: String,
) -> Result<ShellExecInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm.process(pid).map_err(|e| map_vfs_error("shell pid", e))?;
        if !proc_ref.has_capability(CAP_SHELL_EXEC) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks com.noosalt.shell@1 capability",
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (&dir, &handle, &cwd, &command);
            Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "shell runs in lazy web wasm module",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let shell_state = get_node_shell_state(node_id)?;
            let cwd_path = match cwd {
                Some(raw_cwd) => {
                    let p = VfsPath::parse(&raw_cwd).map_err(|e| map_vfs_error("shell cwd", e))?;
                    let stat = proc_ref
                        .namespace
                        .stat(&p)
                        .await
                        .map_err(|e| map_vfs_error("shell cwd", e))?;
                    if stat.kind != CoreVfsNodeKind::Directory {
                        return Err(ClientError::new(
                            ClientErrorCode::NotADirectory,
                            "cwd is not a directory",
                        ));
                    }
                    Some(p)
                }
                None => None,
            };
            let shell_arc = {
                let mut guard = shell_state.shells.lock().await;
                Arc::clone(guard.entry(pid).or_insert_with(|| {
                    Arc::new(tokio::sync::Mutex::new(ShellSession::new(Arc::clone(
                        &proc_ref.namespace,
                    ))))
                }))
            };
            let out = {
                let mut shell = shell_arc.lock().await;
                shell.execute(cwd_path.as_ref(), &command).await
            };
            flush_if_web_for_handle(&dir, &handle).await?;
            Ok(ShellExecInfo {
                stdout: out.stdout,
                stderr: out.stderr,
                exit_code: out.exit_code,
                cwd: out.cwd.as_str().to_owned(),
            })
        }
    })
    .await
}

pub async fn shell_pty_open(
    node_id: u64,
    pid: u64,
    initial_cwd: Option<String>,
    rows: u16,
    cols: u16,
) -> Result<ShellPtyOpenInfo, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("shell pty open pid", e))?;
        if !proc_ref.has_capability(CAP_SHELL_EXEC) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks com.noosalt.shell@1 capability",
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (&initial_cwd, rows, cols);
            Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "shell runs in lazy web wasm module",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let shell_state = get_node_shell_state(node_id)?;
            let cwd_path = match initial_cwd {
                Some(raw_cwd) => {
                    let p =
                        VfsPath::parse(&raw_cwd).map_err(|e| map_vfs_error("shell pty cwd", e))?;
                    let stat = proc_ref
                        .namespace
                        .stat(&p)
                        .await
                        .map_err(|e| map_vfs_error("shell pty cwd", e))?;
                    if stat.kind != CoreVfsNodeKind::Directory {
                        return Err(ClientError::new(
                            ClientErrorCode::NotADirectory,
                            "initial_cwd is not a directory",
                        ));
                    }
                    Some(p)
                }
                None => None,
            };
            let mut term = TerminalSession::new(
                Arc::clone(&proc_ref.namespace),
                cwd_path.as_ref(),
                rows.max(1),
                cols.max(1),
            );
            let poll = term.run_until_idle().await;
            let pty_id = shell_state.next_pty_id.fetch_add(1, Ordering::Relaxed);
            shell_state
                .ptys
                .lock()
                .await
                .insert(pty_id, (pid, Arc::new(tokio::sync::Mutex::new(term))));
            Ok(ShellPtyOpenInfo {
                pty_id,
                status: map_pty_status(poll.status),
                exit_code: poll.exit_code,
                output: poll.output,
            })
        }
    })
    .await
}

pub async fn shell_pty_write(
    node_id: u64,
    pid: u64,
    pty_id: u64,
    input: Vec<u8>,
) -> Result<ShellPtyPollInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("shell pty write pid", e))?;
        if !proc_ref.has_capability(CAP_SHELL_EXEC) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks com.noosalt.shell@1 capability",
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (&dir, &handle, pty_id, &input);
            Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "shell runs in lazy web wasm module",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let shell_state = get_node_shell_state(node_id)?;
            let term_arc = {
                let guard = shell_state.ptys.lock().await;
                let (owner_pid, term) = guard
                    .get(&pty_id)
                    .ok_or_else(|| ClientError::not_found(format!("unknown pty_id {pty_id}")))?;
                if *owner_pid != pid {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "pty owned by another process",
                    ));
                }
                Arc::clone(term)
            };
            let poll = {
                let mut term = term_arc.lock().await;
                if !input.is_empty() {
                    let _ = term.send(&input);
                }
                term.run_until_idle().await
            };
            flush_if_web_for_handle(&dir, &handle).await?;
            Ok(ShellPtyPollInfo {
                status: map_pty_status(poll.status),
                exit_code: poll.exit_code,
                output: poll.output,
            })
        }
    })
    .await
}

pub async fn shell_pty_resize(
    node_id: u64,
    pid: u64,
    pty_id: u64,
    rows: u16,
    cols: u16,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("shell pty resize pid", e))?;
        if !proc_ref.has_capability(CAP_SHELL_EXEC) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks com.noosalt.shell@1 capability",
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (pty_id, rows, cols);
            Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "shell runs in lazy web wasm module",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let shell_state = get_node_shell_state(node_id)?;
            let term_arc = {
                let guard = shell_state.ptys.lock().await;
                let (owner_pid, term) = guard
                    .get(&pty_id)
                    .ok_or_else(|| ClientError::not_found(format!("unknown pty_id {pty_id}")))?;
                if *owner_pid != pid {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "pty owned by another process",
                    ));
                }
                Arc::clone(term)
            };
            let term = term_arc.lock().await;
            term.resize(rows.max(1), cols.max(1));
            Ok(())
        }
    })
    .await
}

pub async fn shell_pty_transcript(
    node_id: u64,
    pid: u64,
    pty_id: u64,
) -> Result<Vec<ShellCommandRecordInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("shell pty transcript pid", e))?;
        if !proc_ref.has_capability(CAP_SHELL_EXEC) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks com.noosalt.shell@1 capability",
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = pty_id;
            Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "shell runs in lazy web wasm module",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let shell_state = get_node_shell_state(node_id)?;
            let term_arc = {
                let guard = shell_state.ptys.lock().await;
                let (owner_pid, term) = guard
                    .get(&pty_id)
                    .ok_or_else(|| ClientError::not_found(format!("unknown pty_id {pty_id}")))?;
                if *owner_pid != pid {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "pty owned by another process",
                    ));
                }
                Arc::clone(term)
            };
            let term = term_arc.lock().await;
            Ok(term
                .take_transcript()
                .into_iter()
                .map(|r| ShellCommandRecordInfo {
                    command: r.command,
                    output: r.output,
                    output_truncated: r.output_truncated,
                    exit_code: r.exit_code,
                })
                .collect())
        }
    })
    .await
}

pub async fn shell_pty_close(node_id: u64, pid: u64, pty_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("shell pty close pid", e))?;
        if !proc_ref.has_capability(CAP_SHELL_EXEC) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks com.noosalt.shell@1 capability",
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = pty_id;
            Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "shell runs in lazy web wasm module",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let shell_state = get_node_shell_state(node_id)?;
            let mut guard = shell_state.ptys.lock().await;
            let Some((owner_pid, _)) = guard.get(&pty_id) else {
                return Ok(());
            };
            if *owner_pid != pid {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "pty owned by another process",
                ));
            }
            guard.remove(&pty_id);
            Ok(())
        }
    })
    .await
}

pub async fn members_list(node_id: u64, pid: u64) -> Result<Vec<MemberInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .ensure_members_read(pid)
            .map_err(|e| map_vfs_error("members list", e))?;
        list_domain_members_committed(&handle, proc_ref.space.default_domain()).await
    })
    .await
}

pub async fn members_create_invitation(
    node_id: u64,
    pid: u64,
    role: MemberRole,
    expected_user_hex: Option<String>,
    max_uses: Option<u32>,
    expires_at_unix_secs: Option<u64>,
) -> Result<InvitationCreated, ClientError> {
    run_on_runtime(async move {
        let (_, relay_enabled, _) = get_node(node_id)?;
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .ensure_members_manage(pid)
            .map_err(|e| map_vfs_error("members invite", e))?;
        build_space_invitation(
            &dir,
            relay_enabled,
            &handle,
            SpaceInvitationOptions {
                space: proc_ref.space,
                role,
                expected_user_hex,
                max_uses,
                expires_at_unix_secs,
            },
        )
        .await
    })
    .await
}

pub async fn members_list_grants(
    node_id: u64,
    pid: u64,
) -> Result<Vec<SpaceGrantInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .ensure_members_manage(pid)
            .map_err(|e| map_vfs_error("members list grants", e))?;
        let grants = handle
            .list_domain_grants_committed(proc_ref.space.default_domain())
            .await
            .map_err(|e| ClientError::from_runtime("members list grants", &e))?;
        Ok(grants.into_iter().map(map_domain_grant_summary).collect())
    })
    .await
}

pub async fn members_revoke_grant(
    node_id: u64,
    pid: u64,
    grant_id_hex: String,
) -> Result<ManagementActionResult, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .ensure_members_manage(pid)
            .map_err(|e| map_vfs_error("members revoke grant", e))?;
        let domain = proc_ref.space.default_domain();
        let grant_id = InvitationId::from_bytes(parse_hex_32(&grant_id_hex, "grant_id")?);
        let outcome = handle
            .revoke_domain_grant(domain, grant_id)
            .map_err(|e| ClientError::from_runtime("members revoke grant", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(match outcome {
            OutboxExecution::Executed(record) => ManagementActionResult {
                executed: true,
                control_hex: Some(hex::encode(record.object_id().as_bytes())),
                operation_hex: Some(hex::encode(
                    OperationId::for_grant_revocation(domain, grant_id).as_bytes(),
                )),
            },
            OutboxExecution::Queued(status) => ManagementActionResult {
                executed: false,
                control_hex: None,
                operation_hex: Some(hex::encode(status.id.as_bytes())),
            },
        })
    })
    .await
}

#[cfg(all(test, target_arch = "wasm32"))]
mod web_tests;
