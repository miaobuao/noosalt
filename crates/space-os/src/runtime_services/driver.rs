use std::sync::{Arc, OnceLock};

use peer_fabric::{FabricFacade, FabricFuture};

use super::error::ClientError;
use super::model::{
    IssuedPushInviteInfo, NetworkPreferences, PushAgentPublicStatusInfo, PushClientRuntimeConfig,
    PushClientStatusInfo, PushDeviceTargetInput, PushPreviewRingEntry,
};
use super::sys_tree::SysTree;

/// Request passed from `space-os` to the composition root (`node-bootstrap`) to open a node.
#[derive(Clone, Debug)]
pub struct OpenNodeRequest {
    pub data_dir: String,
    pub root_dir: Option<String>,
    pub key_file: Option<String>,
    pub bind_addr: Option<String>,
    pub no_relay: bool,
    pub network: NetworkPreferences,
}

pub type ShutdownHook = Box<dyn FnOnce() -> FabricFuture<'static, ()> + Send>;
pub type NetworkReconcileHook =
    Arc<dyn Fn(NetworkPreferences) -> FabricFuture<'static, Result<(), ClientError>> + Send + Sync>;

/// Zero-HTTP platform port bridging `space-os` push administration to the composition root's
/// `BlindPushAgentComponent` (desktop/CLI only) and `PushClientComponent` (all targets).
pub trait PushRuntimePort: Send + Sync {
    fn agent_public_status(
        &self,
    ) -> FabricFuture<'_, Result<PushAgentPublicStatusInfo, ClientError>>;

    fn issue_private_invite_uri(
        &self,
        label: String,
    ) -> FabricFuture<'_, Result<IssuedPushInviteInfo, ClientError>>;

    fn client_status(&self) -> FabricFuture<'_, Result<PushClientStatusInfo, ClientError>>;

    fn apply_client_preferences(
        &self,
        prefs: PushClientRuntimeConfig,
    ) -> FabricFuture<'_, Result<(), ClientError>>;

    fn update_device_subscription(
        &self,
        target: Option<PushDeviceTargetInput>,
    ) -> FabricFuture<'_, Result<PushClientStatusInfo, ClientError>>;

    fn trigger_client_sync(&self) -> FabricFuture<'_, Result<PushClientStatusInfo, ClientError>>;

    fn on_node_unlocked(&self) -> FabricFuture<'_, Result<(), ClientError>>;

    /// Rust-only internal accessor returning preview decryption ring entries for active non-muted
    /// domains. Never exposed to any `HostAdminOp` JSON response.
    fn collect_preview_ring_entries(
        &self,
    ) -> FabricFuture<'_, Result<Vec<PushPreviewRingEntry>, ClientError>>;
}

/// Live node handle returned by [`PlatformRuntimeDriver::open_node`].
pub struct OpenedPlatformNode {
    pub fabric: Arc<dyn FabricFacade>,
    pub shutdown: ShutdownHook,
    pub reconcile_network: Option<NetworkReconcileHook>,
    pub push_runtime: Option<Arc<dyn PushRuntimePort>>,
}

/// Narrow platform boundary implemented once by `node-bootstrap` (composition root) so
/// `space-os` remains strictly pure L4 (zero `driver-*` or `sys-apps` dependencies).
pub trait PlatformRuntimeDriver: Send + Sync {
    fn open_node(
        &self,
        req: OpenNodeRequest,
    ) -> FabricFuture<'_, Result<OpenedPlatformNode, ClientError>>;

    fn shared_sys_tree(&self) -> Result<Arc<SysTree>, ClientError>;

    fn read_web_registry<'a>(
        &'a self,
        root_key: &'a str,
    ) -> FabricFuture<'a, Result<Option<Vec<u8>>, ClientError>>;

    fn write_web_registry<'a>(
        &'a self,
        root_key: &'a str,
        bytes: &'a [u8],
    ) -> FabricFuture<'a, Result<(), ClientError>>;

    fn purge_account_storage<'a>(
        &'a self,
        data_dir: &'a str,
        key_file: Option<&'a str>,
    ) -> FabricFuture<'a, Result<(), ClientError>>;
}

static PLATFORM_DRIVER: OnceLock<Arc<dyn PlatformRuntimeDriver>> = OnceLock::new();

pub fn register_platform_driver(driver: Arc<dyn PlatformRuntimeDriver>) {
    if PLATFORM_DRIVER.set(driver).is_err() {
        // Already registered; idempotent.
    }
}

pub fn platform_driver() -> Result<&'static Arc<dyn PlatformRuntimeDriver>, ClientError> {
    PLATFORM_DRIVER
        .get()
        .ok_or_else(|| ClientError::internal("platform runtime driver not registered"))
}
