use std::sync::{Arc, OnceLock};

use peer_fabric::{FabricFacade, FabricFuture};

use super::error::ClientError;
use super::sys_tree::SysTree;

/// Request passed from `space-os` to the composition root (`node-bootstrap`) to open a node.
#[derive(Clone, Debug)]
pub struct OpenNodeRequest {
    pub data_dir: String,
    pub key_file: Option<String>,
    pub bind_addr: Option<String>,
    pub no_relay: bool,
}

pub type ShutdownHook = Box<dyn FnOnce() -> FabricFuture<'static, ()> + Send>;

/// Live node handle returned by [`PlatformRuntimeDriver::open_node`].
pub struct OpenedPlatformNode {
    pub fabric: Arc<dyn FabricFacade>,
    pub shutdown: ShutdownHook,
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
