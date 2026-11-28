#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]
//! Thin Composition Root (`< 300 LoC`): wires peripheral drivers strictly
//! upward through `L2 LocalNode -> L3 FabricNode -> L4 SpaceOs`. Zero business logic.

use driver_iroh::{IrohDriverConfig, IrohNetDriver};
use driver_keyhost as kh;
#[cfg(not(target_arch = "wasm32"))]
pub use driver_keyhost::NativeKeyMode;
use driver_storage as st;
use n0_future::{
    task::{AbortOnDropHandle, spawn},
    time::sleep,
};
use node_substrate::{
    DeviceIdentity, LocalNode,
    hal::{EnvPort, HalError, HalFuture, KeyPort, KvNamespace, RawNetPort, RawStorePort},
};
use peer_fabric::{
    FABRIC_ALPNS, FabricFacade, FabricFuture, FabricNode, PeerCaps, ProtocolFlags, StorageClass,
};
use space_os::{
    SpaceOs,
    runtime_services::{
        ClientError, OpenNodeRequest, OpenedPlatformNode, PlatformRuntimeDriver, SysTree,
        register_platform_driver,
    },
};
#[cfg(not(target_arch = "wasm32"))]
use std::path::PathBuf;
use std::{
    num::NonZeroU32,
    sync::{Arc, OnceLock},
    time::Duration,
};
use web_time::{Instant, SystemTime, UNIX_EPOCH};
#[cfg(target_os = "android")]
pub use {driver_iroh::install_android_jni_context, driver_keyhost::init_android_keyhost};

pub type BootstrapError = ClientError;
/// Transport binding for bootstrap: prevents pairing a `RawNetPort` with an unrelated `IrohNetDriver`.
pub enum BootstrapNet {
    Iroh(Arc<IrohNetDriver>),
    Custom(Arc<dyn RawNetPort>),
}
pub struct SystemEnv(Instant);
impl Default for SystemEnv {
    fn default() -> Self {
        Self(Instant::now())
    }
}
impl EnvPort for SystemEnv {
    fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
    fn wall_clock_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(0)
    }
    fn fill_random(&self, dst: &mut [u8]) {
        if getrandom::fill(dst).is_err() {
            std::process::abort();
        }
    }
    fn sleep_ms(&self, ms: u64) -> HalFuture<'_, ()> {
        Box::pin(async move { sleep(Duration::from_millis(ms)).await })
    }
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
pub struct BootstrappedNode {
    pub local: Arc<LocalNode>,
    pub fabric: Arc<FabricNode>,
    pub os: Arc<SpaceOs>,
    pub iroh: Option<Arc<IrohNetDriver>>,
    bg_tasks: Vec<AbortOnDropHandle<()>>,
}
impl BootstrappedNode {
    pub async fn shutdown(self) {
        for task in self.bg_tasks {
            task.abort();
            #[expect(clippy::let_underscore_must_use, reason = "abort shutdown loop")]
            let _ = task.await;
        }
        if let Some(iroh) = self.iroh {
            iroh.close().await;
        }
    }
}
fn herr(ctx: &str) -> impl FnOnce(HalError) -> ClientError + '_ {
    move |e| ClientError::from_hal(ctx, &e)
}
fn iid(dir: &str) -> String {
    hex::encode(blake3::hash(dir.as_bytes()).as_bytes())
}
async fn boot_core(
    device: Option<DeviceIdentity>,
    storage_class: StorageClass,
    transport: BootstrapNet,
    store: Arc<dyn RawStorePort>,
    kp: Arc<dyn KeyPort>,
    env: Arc<dyn EnvPort>,
) -> Result<BootstrappedNode, BootstrapError> {
    let (net, iroh) = match transport {
        BootstrapNet::Iroh(driver) => (Arc::clone(&driver) as Arc<dyn RawNetPort>, Some(driver)),
        BootstrapNet::Custom(net) => (net, None),
    };
    let max_frame = NonZeroU32::new(net.max_mesh_frame_bytes().try_into().unwrap_or(u32::MAX))
        .ok_or_else(|| ClientError::invalid_input("max_mesh_frame_bytes must be non-zero"))?;
    let local = match device {
        Some(dev) => LocalNode::boot_from_store(dev, net, store, kp, env).await,
        None => LocalNode::open_store(net, store, kp, env).await,
    }
    .map_err(|e| ClientError::from_node("open local node", &e))?;
    let caps = PeerCaps::new(storage_class, max_frame, ProtocolFlags::V1);
    let fabric = FabricNode::boot(Arc::clone(&local), caps)
        .await
        .map_err(|e| ClientError::from_fabric("boot fabric", &e))?;
    let bg_tasks = vec![
        AbortOnDropHandle::new(spawn(Arc::clone(&fabric).run_stream_accept_loop())),
        AbortOnDropHandle::new(spawn(Arc::clone(&fabric).run_mesh_event_loop())),
    ];
    let os = SpaceOs::new(Arc::clone(&fabric) as Arc<dyn FabricFacade>);
    Ok(BootstrappedNode {
        local,
        fabric,
        os,
        iroh,
        bg_tasks,
    })
}
async fn boot_iroh(
    store: Arc<dyn RawStorePort>,
    kp: Arc<dyn KeyPort>,
    cfg: IrohDriverConfig,
    device: Option<DeviceIdentity>,
    class: StorageClass,
) -> Result<BootstrappedNode, BootstrapError> {
    let iroh = IrohNetDriver::bind(cfg).await.map_err(herr("iroh"))?;
    let env: Arc<dyn EnvPort> = Arc::new(SystemEnv::default());
    boot_core(device, class, BootstrapNet::Iroh(iroh), store, kp, env).await
}
pub async fn boot_with_ports(
    device: DeviceIdentity,
    storage_class: StorageClass,
    transport: BootstrapNet,
    store: Arc<dyn RawStorePort>,
    key_port: Arc<dyn KeyPort>,
    env: Arc<dyn EnvPort>,
) -> Result<BootstrappedNode, BootstrapError> {
    boot_core(Some(device), storage_class, transport, store, key_port, env).await
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn boot_native(
    mut cfg: NativeBootstrapConfig,
) -> Result<BootstrappedNode, BootstrapError> {
    cfg.iroh.ensure_alpns(&FABRIC_ALPNS).map_err(herr("alpn"))?;
    let store: Arc<dyn RawStorePort> =
        Arc::new(st::SqliteRawStore::open(&cfg.data_dir).map_err(herr("store"))?);
    let kp = kh::open_native_key_port(&cfg.data_dir, cfg.key_mode).map_err(herr("keyhost"))?;
    boot_iroh(store, kp, cfg.iroh, Some(cfg.device), cfg.storage_class).await
}

#[cfg(all(target_arch = "wasm32", feature = "web-lazy-sys-apps"))]
struct WebFetcher;
#[cfg(all(target_arch = "wasm32", feature = "web-lazy-sys-apps"))]
impl space_os::runtime_services::SysAssetFetcher for WebFetcher {
    fn fetch<'a>(
        &'a self,
        r: &'a str,
        p: &'a str,
    ) -> space_os::runtime_services::SysAssetFuture<'a> {
        Box::pin(sys_apps::fetch_lazy_asset(r, p))
    }
}

static SHARED_SYS: OnceLock<Result<Arc<SysTree>, String>> = OnceLock::new();
struct BootstrapPlatformDriver;
impl PlatformRuntimeDriver for BootstrapPlatformDriver {
    fn open_node(
        &self,
        req: OpenNodeRequest,
    ) -> FabricFuture<'_, Result<OpenedPlatformNode, ClientError>> {
        Box::pin(async move {
            let d = &req.data_dir;
            let store = st::open_platform_store(d).await.map_err(herr("store"))?;
            let kp = kh::open_platform_key_port(d, req.key_file.as_deref(), iid(d))
                .map_err(herr("keyhost"))?;
            let env = SystemEnv::default();
            let seed = node_substrate::load_or_create_sealed_seed_32(
                &store,
                &kp,
                &env,
                KvNamespace::TransportSecret,
                b"endpoint_secret_v1",
            )
            .await
            .map_err(herr("seed"))?;
            let cfg = IrohDriverConfig::for_platform(
                &FABRIC_ALPNS,
                req.bind_addr.as_deref(),
                req.no_relay,
                seed,
            )
            .map_err(|e| ClientError::invalid_input(e.to_string()))?;
            let cls = if cfg!(target_arch = "wasm32") {
                StorageClass::Intermittent
            } else {
                StorageClass::Durable
            };
            let node = boot_iroh(store, kp, cfg, None, cls).await?;
            let fabric: Arc<dyn FabricFacade> = Arc::clone(&node.fabric) as Arc<dyn FabricFacade>;
            let shutdown = Box::new(move || -> FabricFuture<'static, ()> {
                Box::pin(async move { node.shutdown().await })
            });
            Ok(OpenedPlatformNode { fabric, shutdown })
        })
    }
    fn shared_sys_tree(&self) -> Result<Arc<SysTree>, ClientError> {
        SHARED_SYS
            .get_or_init(|| {
                let pre = sys_apps::system_app_index()
                    .iter()
                    .map(|a| (a.app_id, a.tree_hash_hex));
                #[cfg(all(target_arch = "wasm32", feature = "web-lazy-sys-apps"))]
                let tree = SysTree::from_lazy(
                    sys_apps::system_asset_index()
                        .iter()
                        .map(|m| (m.path, m.size, m.blake3)),
                    sys_apps::system_assets(),
                    Arc::new(WebFetcher),
                    pre,
                );
                #[cfg(not(all(target_arch = "wasm32", feature = "web-lazy-sys-apps")))]
                let tree = SysTree::from_embedded(sys_apps::system_assets(), pre);
                tree.map(Arc::new).map_err(|e| e.to_string())
            })
            .as_ref()
            .map(Arc::clone)
            .map_err(|m| ClientError::internal(format!("init sys assets: {m}")))
    }
    fn read_web_registry<'a>(
        &'a self,
        k: &'a str,
    ) -> FabricFuture<'a, Result<Option<Vec<u8>>, ClientError>> {
        Box::pin(async move { st::read_web_registry(k).await.map_err(herr("read reg")) })
    }
    fn write_web_registry<'a>(
        &'a self,
        k: &'a str,
        b: &'a [u8],
    ) -> FabricFuture<'a, Result<(), ClientError>> {
        Box::pin(async move {
            st::write_web_registry(k, b)
                .await
                .map_err(herr("write reg"))
        })
    }
    fn purge_account_storage<'a>(
        &'a self,
        d: &'a str,
        kf: Option<&'a str>,
    ) -> FabricFuture<'a, Result<(), ClientError>> {
        Box::pin(async move {
            if let Ok(kp) = kh::open_platform_key_port(d, kf, iid(d)) {
                #[expect(clippy::let_underscore_must_use, reason = "best-effort wipe")]
                let _ = kp.wipe_master_key().await;
            }
            st::destroy_namespace(d).await.map_err(herr("destroy"))
        })
    }
}

pub fn ensure_platform_driver_registered() {
    register_platform_driver(Arc::new(BootstrapPlatformDriver));
}
pub fn embedded_sys_apps_available() -> bool {
    !sys_apps::system_app_index().is_empty()
}
