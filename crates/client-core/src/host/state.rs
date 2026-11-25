use std::collections::BTreeMap;
use std::future::Future;
use std::ops::Deref;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(target_arch = "wasm32")]
use local_repository::wasm::{NamespaceAccess, NamespaceLease, NamespaceOpenError};
#[cfg(not(target_arch = "wasm32"))]
use local_repository::{FileObjectRepository, SqliteInstallationRepository};
#[cfg(target_arch = "wasm32")]
use local_repository::{WebInstallationRepository, WebObjectRepository};
use peer_runtime::RuntimeHandle;
use replica_kernel::Subject;
use space_apps::{ProcessManager, SpaceIconCache};
#[cfg(not(target_arch = "wasm32"))]
use space_shell::{ShellSession, TerminalSession};

use super::service_bus::ServiceBusState;
use super::streaming::StreamingSessionRegistry;
use crate::accounts::AccountBinding;
use crate::error::ClientError;
#[cfg(target_arch = "wasm32")]
use crate::error::ClientErrorCode;
#[cfg(target_arch = "wasm32")]
use crate::keyhost::flush_client_key_host;

#[cfg(not(target_arch = "wasm32"))]
type ShellTable = tokio::sync::Mutex<BTreeMap<u64, Arc<tokio::sync::Mutex<ShellSession>>>>;
#[cfg(not(target_arch = "wasm32"))]
type PtyEntry = (u64, Arc<tokio::sync::Mutex<TerminalSession>>);
#[cfg(not(target_arch = "wasm32"))]
type PtyTable = tokio::sync::Mutex<BTreeMap<u64, PtyEntry>>;
pub(super) type HostRuntimeHandle = RuntimeHandle<HostRepo, HostObjects>;
pub(super) type NodeIconCacheParts = (NodeDirectory, HostRuntimeHandle, Arc<SpaceIconCache>);
pub(super) type NodeVfsParts = (
    NodeDirectory,
    HostRuntimeHandle,
    Arc<ProcessManager<HostRepo, HostObjects>>,
);
pub(super) type NodeEventParts = (
    HostRuntimeHandle,
    Arc<ProcessManager<HostRepo, HostObjects>>,
    Arc<ServiceBusState>,
);
pub(super) type NodeStreamingParts = (
    NodeDirectory,
    HostRuntimeHandle,
    Arc<ProcessManager<HostRepo, HostObjects>>,
    Arc<StreamingSessionRegistry>,
);

#[cfg(not(target_arch = "wasm32"))]
pub(super) struct ShellRuntimeState {
    pub(super) shells: ShellTable,
    pub(super) ptys: PtyTable,
    pub(super) next_pty_id: AtomicU64,
}

#[cfg(not(target_arch = "wasm32"))]
impl ShellRuntimeState {
    pub(super) fn new() -> Self {
        Self {
            shells: tokio::sync::Mutex::new(BTreeMap::new()),
            ptys: tokio::sync::Mutex::new(BTreeMap::new()),
            next_pty_id: AtomicU64::new(1),
        }
    }

    pub(super) async fn remove_pids(&self, pids: &[u64]) {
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

    pub(super) async fn clear(&self) {
        self.shells.lock().await.clear();
        self.ptys.lock().await.clear();
    }

    pub(super) fn try_clear(&self) {
        if let Ok(mut shells) = self.shells.try_lock() {
            shells.clear();
        }
        if let Ok(mut ptys) = self.ptys.try_lock() {
            ptys.clear();
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) type HostRepo = SqliteInstallationRepository;
#[cfg(not(target_arch = "wasm32"))]
pub(super) type HostObjects = FileObjectRepository;

#[cfg(target_arch = "wasm32")]
pub(super) type HostRepo = WebInstallationRepository;
#[cfg(target_arch = "wasm32")]
pub(super) type HostObjects = WebObjectRepository;

#[derive(Clone)]
pub(super) struct NodeDirectory {
    pub(super) name: String,
    #[cfg(target_arch = "wasm32")]
    pub(super) access: NamespaceAccess,
    #[cfg(target_arch = "wasm32")]
    pub(super) key_host: Arc<WebKeyHostActivity>,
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
pub(super) struct WebKeyHostActivity {
    serial: Arc<tokio::sync::Mutex<()>>,
    failure: Mutex<Option<ClientError>>,
}

#[cfg(target_arch = "wasm32")]
impl NodeDirectory {
    pub(super) fn for_lease(lease: &NamespaceLease) -> Self {
        Self {
            name: lease.namespace().to_owned(),
            access: lease.access(),
            key_host: Arc::new(WebKeyHostActivity {
                serial: Arc::new(tokio::sync::Mutex::new(())),
                failure: Mutex::new(None),
            }),
        }
    }

    pub(super) fn key_host_failure(&self) -> Result<(), ClientError> {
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

    pub(super) async fn run_key_host<T: 'static>(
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

pub(super) struct NodeEntry {
    pub(super) data_dir: NodeDirectory,
    pub(super) relay_enabled: bool,
    pub(super) handle: RuntimeHandle<HostRepo, HostObjects>,
    pub(super) vfs_apps: Arc<ProcessManager<HostRepo, HostObjects>>,
    pub(super) service_bus: Arc<ServiceBusState>,
    pub(super) streaming: Arc<StreamingSessionRegistry>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) shell_state: Arc<ShellRuntimeState>,
    pub(super) space_icon_cache: Arc<SpaceIconCache>,
    pub(super) account_binding: Option<AccountBinding>,
    pub(super) recorded_subject: Mutex<Option<Subject>>,
    #[cfg(target_arch = "wasm32")]
    pub(super) lease: Option<NamespaceLease>,
}

#[cfg(target_arch = "wasm32")]
impl Drop for NodeEntry {
    fn drop(&mut self) {
        self.vfs_apps.invalidate_all();
        self.service_bus.clear();
        self.streaming.clear_sync();
        if let Some(lease) = self.lease.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate errors while initiating namespace lease shutdown"
            )]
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
pub(super) static NEXT_NODE_ID: AtomicU64 = AtomicU64::new(1);

#[cfg(not(target_arch = "wasm32"))]
static TOKIO_RT: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn tokio_rt() -> Result<&'static tokio::runtime::Runtime, ClientError> {
    match TOKIO_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("build client-core tokio runtime: {err}"))
    }) {
        Ok(rt) => Ok(rt),
        Err(msg) => Err(ClientError::internal(msg.clone())),
    }
}

pub(super) fn nodes_map() -> &'static Mutex<BTreeMap<u64, NodeEntry>> {
    NODES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn run_on_runtime<T: Send + 'static>(
    fut: impl Future<Output = Result<T, ClientError>> + Send + 'static,
) -> std::pin::Pin<Box<dyn Future<Output = Result<T, ClientError>> + Send>> {
    Box::pin(async move {
        tokio_rt()?
            .spawn(fut)
            .await
            .map_err(|err| ClientError::internal(format!("runtime task join error: {err}")))?
    })
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn run_on_runtime<'a, T: 'a>(
    fut: impl Future<Output = Result<T, ClientError>> + 'a,
) -> std::pin::Pin<Box<dyn Future<Output = Result<T, ClientError>> + 'a>> {
    Box::pin(fut)
}

pub(super) fn get_node(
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

pub(super) fn get_node_with_icon_cache(node_id: u64) -> Result<NodeIconCacheParts, ClientError> {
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

#[expect(
    clippy::type_complexity,
    reason = "boxed async web namespace factory closure captures platform-generic handles"
)]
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

pub(super) fn has_recorded_subject(node_id: u64, subject: Subject) -> Result<bool, ClientError> {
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

pub(super) fn get_node_vfs(node_id: u64) -> Result<NodeVfsParts, ClientError> {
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

pub(super) fn get_node_service_bus(node_id: u64) -> Result<Arc<ServiceBusState>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok(Arc::clone(&entry.service_bus))
}

pub(super) fn get_node_streaming(node_id: u64) -> Result<NodeStreamingParts, ClientError> {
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
        Arc::clone(&entry.streaming),
    ))
}

pub(super) fn get_node_streaming_registry(
    node_id: u64,
) -> Result<(HostRuntimeHandle, Arc<StreamingSessionRegistry>), ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok((entry.handle.clone(), Arc::clone(&entry.streaming)))
}

pub(super) fn get_node_event_parts(node_id: u64) -> Result<NodeEventParts, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok((
        entry.handle.clone(),
        Arc::clone(&entry.vfs_apps),
        Arc::clone(&entry.service_bus),
    ))
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn get_node_shell_state(node_id: u64) -> Result<Arc<ShellRuntimeState>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok(Arc::clone(&entry.shell_state))
}

#[cfg(target_arch = "wasm32")]
pub(super) async fn provision_web_startup<T>(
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
pub(super) async fn coordinate_web_startup<T>(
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

pub(super) async fn flush_if_web(data_dir: &NodeDirectory) -> Result<(), ClientError> {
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

pub(super) async fn flush_if_web_for_handle(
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
pub(super) fn merge_cleanup<T>(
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
