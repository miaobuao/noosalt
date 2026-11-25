#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

//! Thin Composition Root (`< 300 LoC`, LayeredKernel & §7.2):
//! Assembles peripheral platform drivers (`driver-iroh`, `driver-storage`, `driver-keyhost`)
//! strictly upward through `L2 LocalNode -> L3 FabricNode -> L4 SpaceOs`.
//! Zero business logic, zero cryptographic protocols, zero scheduling loops.

use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use driver_iroh::{IrohDriverConfig, IrohNetDriver};
#[cfg(not(target_arch = "wasm32"))]
use driver_keyhost::FileKeyPort;
use driver_keyhost::MemoryKeyPort;
#[cfg(target_arch = "wasm32")]
use driver_keyhost::WebSubtleKeyPort;
#[cfg(not(target_arch = "wasm32"))]
use driver_storage::SqliteRawStore;
#[cfg(target_arch = "wasm32")]
use driver_storage::WasmIdbRawStore;
use n0_future::task::{AbortOnDropHandle, spawn};
use n0_future::time::sleep;
use node_substrate::hal::{
    AlpnId, EnvPort, HalError, HalFuture, KeyPort, RawNetPort, RawStorePort,
};
use node_substrate::{DeviceIdentity, LocalNode, NodeError, PeerCaps, StorageClass};
use peer_fabric::{FabricError, FabricFacade, FabricNode, PEER_LINK_ALPN};
use space_os::SpaceOs;
use web_time::{Instant, SystemTime, UNIX_EPOCH};

/// Production wall/monotonic clock + OS CSPRNG environment port (portable across native & Web).
pub struct SystemEnv {
    started_at: Instant,
}

impl SystemEnv {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
        }
    }
}

impl Default for SystemEnv {
    fn default() -> Self {
        Self::new()
    }
}

impl EnvPort for SystemEnv {
    fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn wall_clock_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(0)
    }

    fn fill_random(&self, dst: &mut [u8]) {
        // Fail-closed: NEVER return silently with all-zero key/nonce buffers on OS CSPRNG failure!
        if getrandom::fill(dst).is_err() {
            std::process::abort();
        }
    }

    fn sleep_ms(&self, ms: u64) -> HalFuture<'_, ()> {
        Box::pin(async move {
            sleep(Duration::from_millis(ms)).await;
        })
    }
}

#[derive(Debug)]
pub enum BootstrapError {
    Hal(HalError),
    Node(NodeError),
    Fabric(FabricError),
}

impl From<HalError> for BootstrapError {
    fn from(v: HalError) -> Self {
        Self::Hal(v)
    }
}
impl From<NodeError> for BootstrapError {
    fn from(v: NodeError) -> Self {
        Self::Node(v)
    }
}
impl From<FabricError> for BootstrapError {
    fn from(v: FabricError) -> Self {
        Self::Fabric(v)
    }
}
impl fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for BootstrapError {}

/// Explicit native keyhost protection mode (strictly fail-closed; never falls back silently).
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug)]
pub enum NativeKeyMode {
    /// OS Keychain (Linux Secret Service / macOS Keychain / Windows DPAPI).
    OsKeychain { installation_id: String },
    /// Explicit operator-approved `0o600` local key file inside data directory.
    ExplicitKeyFile { path: PathBuf },
    /// Ephemeral in-memory key (tests / stateless sessions).
    EphemeralMemory,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
pub struct NativeBootstrapConfig {
    pub data_dir: PathBuf,
    pub key_mode: NativeKeyMode,
    pub device: DeviceIdentity,
    pub storage_class: StorageClass,
    pub iroh: IrohDriverConfig,
}

#[cfg(target_arch = "wasm32")]
#[derive(Clone)]
pub struct WebBootstrapConfig {
    pub namespace: String,
    pub device: DeviceIdentity,
    pub storage_class: StorageClass,
    pub iroh: IrohDriverConfig,
    pub ephemeral_key: bool,
}

/// Assembled live node stack (`L2 LocalNode -> L3 FabricNode -> L4 SpaceOs`).
pub struct BootstrappedNode {
    pub local: Arc<LocalNode>,
    pub fabric: Arc<FabricNode>,
    pub os: Arc<SpaceOs>,
    pub iroh: Option<Arc<IrohNetDriver>>,
    bg_tasks: Vec<AbortOnDropHandle<()>>,
}

impl BootstrappedNode {
    /// Gracefully aborts and awaits background fabric tasks (ensuring all `Arc<RawStorePort>`
    /// / writer-lock handles are dropped synchronously before returning) and closes `iroh`.
    pub async fn shutdown(self) {
        for task in self.bg_tasks {
            task.abort();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "aborted JoinHandle returns JoinError::Cancelled"
            )]
            let _ = task.await;
        }
        if let Some(iroh) = self.iroh {
            iroh.close().await;
        }
    }
}

/// Generic Composition Root helper wiring any concrete HAL ports into `L2 -> L3 -> L4`.
pub async fn boot_with_ports(
    device: DeviceIdentity,
    storage_class: StorageClass,
    net: Arc<dyn RawNetPort>,
    store: Arc<dyn RawStorePort>,
    key_port: Arc<dyn KeyPort>,
    env: Arc<dyn EnvPort>,
    iroh: Option<Arc<IrohNetDriver>>,
) -> Result<BootstrappedNode, BootstrapError> {
    let max_frame_bytes = u32::try_from(net.max_mesh_frame_bytes()).unwrap_or(u32::MAX);
    let local = LocalNode::boot_from_store(device, net, store, key_port, env).await?;
    let caps = PeerCaps {
        storage_class,
        max_frame_bytes,
        protocol_flags: 1,
    };
    let fabric = FabricNode::boot(Arc::clone(&local), caps).await?;
    let stream_loop = AbortOnDropHandle::new(spawn(Arc::clone(&fabric).run_stream_accept_loop()));
    let mesh_loop = AbortOnDropHandle::new(spawn(Arc::clone(&fabric).run_mesh_event_loop()));
    let os = SpaceOs::new(Arc::clone(&fabric) as Arc<dyn FabricFacade>);
    Ok(BootstrappedNode {
        local,
        fabric,
        os,
        iroh,
        bg_tasks: vec![stream_loop, mesh_loop],
    })
}

fn ensure_peer_link_alpn(alpns: &mut Vec<AlpnId>) {
    if !alpns.iter().any(|a| a.0.as_slice() == PEER_LINK_ALPN) {
        alpns.push(AlpnId::from_bytes(PEER_LINK_ALPN));
    }
}

/// Boots a full native Noosalt node backed by real `driver-iroh`, `driver-storage` (SQLite WAL),
/// and `driver-keyhost`.
#[cfg(not(target_arch = "wasm32"))]
pub async fn boot_native(
    mut config: NativeBootstrapConfig,
) -> Result<BootstrappedNode, BootstrapError> {
    ensure_peer_link_alpn(&mut config.iroh.alpns);
    let store: Arc<dyn RawStorePort> = Arc::new(SqliteRawStore::open(&config.data_dir)?);
    let key_port: Arc<dyn KeyPort> = match config.key_mode {
        NativeKeyMode::ExplicitKeyFile { path } => Arc::new(FileKeyPort::open(path)?),
        NativeKeyMode::EphemeralMemory => Arc::new(MemoryKeyPort::new()),
        NativeKeyMode::OsKeychain { installation_id } => {
            #[cfg(target_os = "linux")]
            {
                Arc::new(driver_keyhost::LinuxSecretServiceKeyPort::new(
                    installation_id,
                ))
            }
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            {
                Arc::new(driver_keyhost::AppleKeychainKeyPort::new(installation_id))
            }
            #[cfg(windows)]
            {
                let _ = installation_id;
                Arc::new(driver_keyhost::WindowsDpapiKeyPort::open(&config.data_dir)?)
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios", windows)))]
            {
                let _ = installation_id;
                // Fail-closed: NEVER silently fall back to plaintext key files when OsKeychain is requested!
                return Err(BootstrapError::Hal(HalError::Key(
                    "OS keychain protection unavailable on this platform".into(),
                )));
            }
        }
    };
    let iroh = IrohNetDriver::bind(config.iroh).await?;
    let env: Arc<dyn EnvPort> = Arc::new(SystemEnv::new());
    boot_with_ports(
        config.device,
        config.storage_class,
        Arc::clone(&iroh) as Arc<dyn RawNetPort>,
        store,
        key_port,
        env,
        Some(iroh),
    )
    .await
}

/// Boots a full Web (`wasm32`) Noosalt node backed by real `driver-iroh`, `driver-storage`
/// (strict IndexedDB), and `driver-keyhost` (`SubtleCrypto` non-extractable wrapping key).
#[cfg(target_arch = "wasm32")]
pub async fn boot_web(mut config: WebBootstrapConfig) -> Result<BootstrappedNode, BootstrapError> {
    ensure_peer_link_alpn(&mut config.iroh.alpns);
    let store: Arc<dyn RawStorePort> = Arc::new(WasmIdbRawStore::open(&config.namespace).await?);
    let key_port: Arc<dyn KeyPort> = if config.ephemeral_key {
        Arc::new(MemoryKeyPort::new())
    } else {
        Arc::new(WebSubtleKeyPort::new(config.namespace))
    };
    let iroh = IrohNetDriver::bind(config.iroh).await?;
    let env: Arc<dyn EnvPort> = Arc::new(SystemEnv::new());
    boot_with_ports(
        config.device,
        config.storage_class,
        Arc::clone(&iroh) as Arc<dyn RawNetPort>,
        store,
        key_port,
        env,
        Some(iroh),
    )
    .await
}

/// Embedded system app bundle count probe (confirms `sys-apps` asset availability at composition root).
pub fn embedded_sys_apps_available() -> bool {
    !sys_apps::system_app_index().is_empty()
}
