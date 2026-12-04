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

use driver_iroh::{
    IrohDriverConfig, IrohNetDriver, RelayPolicy, RelayUrl,
    default_volunteer_directory_url_from_env, fetch_directory_snapshot,
};
#[cfg(not(target_arch = "wasm32"))]
use driver_iroh::{
    post_volunteer_heartbeat_cbor, read_cached_directory_snapshot, write_cached_directory_snapshot,
};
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
    BlindClientRoutingPolicy, BlindCustodianAccessPolicy, BlindCustodianPolicy, BlindDhtNodeCardV1,
    BlindDropCustodianMode, FABRIC_ALPNS, FabricDataPlane, FabricFacade, FabricFuture, FabricNode,
    PeerCaps, ProtocolFlags, StorageClass, WireValue,
};
use space_os::{
    SpaceOs,
    runtime_services::{
        ClientError, NetworkPreferences, NetworkReconcileHook, OpenNodeRequest, OpenedPlatformNode,
        PlatformRuntimeDriver, SysTree, build_blind_custodian_policy, register_platform_driver,
    },
};
#[cfg(not(target_arch = "wasm32"))]
use std::path::PathBuf;
use std::{
    num::NonZeroU32,
    sync::{Arc, OnceLock, RwLock},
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
    #[cfg(not(target_arch = "wasm32"))]
    sqlite: Option<Arc<st::SqliteRawStore>>,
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
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(sqlite) = self.sqlite {
            sqlite.close_async().await;
        }
    }
}
fn herr(ctx: &str) -> impl FnOnce(HalError) -> ClientError + '_ {
    move |e| ClientError::from_hal(ctx, &e)
}
#[derive(Clone)]
struct BootDropPolicy {
    initial_mode: BlindDropCustodianMode,
    custodian_policy: Option<BlindCustodianPolicy>,
    client_routing_policy: Option<BlindClientRoutingPolicy>,
}

impl BootDropPolicy {
    fn default_for_class(storage_class: StorageClass) -> Self {
        let initial_mode = if storage_class == StorageClass::Ephemeral
            || cfg!(any(
                target_arch = "wasm32",
                target_os = "android",
                target_os = "ios"
            )) {
            BlindDropCustodianMode::Off
        } else {
            BlindDropCustodianMode::Active
        };
        Self {
            initial_mode,
            custodian_policy: None,
            client_routing_policy: None,
        }
    }
}

async fn boot_core(
    device: Option<DeviceIdentity>,
    storage_class: StorageClass,
    drop_policy: BootDropPolicy,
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
    let fabric =
        FabricNode::boot_with_drop_mode(Arc::clone(&local), caps, drop_policy.initial_mode)
            .await
            .map_err(|e| ClientError::from_fabric("boot fabric", &e))?;
    if let Some(custodian_policy) = drop_policy.custodian_policy {
        fabric.apply_blind_custodian_policy(custodian_policy);
    }
    if let Some(routing_policy) = drop_policy.client_routing_policy {
        fabric.apply_blind_client_routing_policy(routing_policy);
    }
    let bg_tasks = fabric.spawn_background_tasks();
    let os = SpaceOs::new(Arc::clone(&fabric) as Arc<dyn FabricDataPlane>);
    Ok(BootstrappedNode {
        local,
        fabric,
        os,
        iroh,
        #[cfg(not(target_arch = "wasm32"))]
        sqlite: None,
        bg_tasks,
    })
}
async fn boot_iroh(
    store: Arc<dyn RawStorePort>,
    kp: Arc<dyn KeyPort>,
    cfg: IrohDriverConfig,
    device: Option<DeviceIdentity>,
    class: StorageClass,
    drop_policy: BootDropPolicy,
) -> Result<BootstrappedNode, BootstrapError> {
    let iroh = IrohNetDriver::bind(cfg).await.map_err(herr("iroh"))?;
    let env: Arc<dyn EnvPort> = Arc::new(SystemEnv::default());
    boot_core(
        device,
        class,
        drop_policy,
        BootstrapNet::Iroh(iroh),
        store,
        kp,
        env,
    )
    .await
}
pub async fn boot_with_ports(
    device: DeviceIdentity,
    storage_class: StorageClass,
    transport: BootstrapNet,
    store: Arc<dyn RawStorePort>,
    key_port: Arc<dyn KeyPort>,
    env: Arc<dyn EnvPort>,
) -> Result<BootstrappedNode, BootstrapError> {
    boot_core(
        Some(device),
        storage_class,
        BootDropPolicy::default_for_class(storage_class),
        transport,
        store,
        key_port,
        env,
    )
    .await
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn boot_native(
    mut cfg: NativeBootstrapConfig,
) -> Result<BootstrappedNode, BootstrapError> {
    cfg.iroh.ensure_alpns(&FABRIC_ALPNS).map_err(herr("alpn"))?;
    let sqlite = Arc::new(st::SqliteRawStore::open(&cfg.data_dir).map_err(herr("store"))?);
    let store: Arc<dyn RawStorePort> = Arc::clone(&sqlite) as Arc<dyn RawStorePort>;
    let kp = kh::open_native_key_port(&cfg.data_dir, cfg.key_mode).map_err(herr("keyhost"))?;
    let drop_policy = BootDropPolicy::default_for_class(cfg.storage_class);
    let mut node = boot_iroh(
        store,
        kp,
        cfg.iroh,
        Some(cfg.device),
        cfg.storage_class,
        drop_policy,
    )
    .await?;
    node.sqlite = Some(sqlite);
    Ok(node)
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

fn should_ingest_directory_dht_seeds(network: &NetworkPreferences) -> bool {
    !network.blind_dedicated_only
}

fn should_fetch_directory_snapshot(network: &NetworkPreferences) -> bool {
    network.use_official_relays || !network.blind_dedicated_only
}

#[cfg(not(target_arch = "wasm32"))]
fn should_post_directory_heartbeat(
    network: &NetworkPreferences,
    policy: &BlindCustodianPolicy,
) -> bool {
    network.assist_offline_sync
        && !network.blind_custodian_whitelist_only
        && policy.enabled
        && policy.access_policy == BlindCustodianAccessPolicy::Public
}

fn directory_extra_relays(
    network: &NetworkPreferences,
    directory_relays: &[RelayUrl],
) -> Vec<RelayUrl> {
    if !network.use_official_relays {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(directory_relays.len());
    for url in directory_relays {
        if !out.contains(url) {
            out.push(url.clone());
        }
    }
    out
}

fn resolve_relay_policy_for_network(
    network: &NetworkPreferences,
    extra_relays: &[RelayUrl],
) -> Result<RelayPolicy, ClientError> {
    if network.use_official_relays
        && network.custom_relay_urls.is_empty()
        && extra_relays.is_empty()
    {
        return RelayPolicy::from_runtime_env().map_err(herr("relay policy"));
    }
    RelayPolicy::from_user_settings(
        network.use_official_relays,
        &network.custom_relay_urls,
        extra_relays,
    )
    .map_err(herr("relay policy"))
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
            #[cfg(not(target_arch = "wasm32"))]
            let (store, sqlite_store) = {
                let dir = std::path::Path::new(d);
                std::fs::create_dir_all(dir)
                    .map_err(|e| herr("store")(HalError::Store(format!("create data_dir: {e}"))))?;
                let sqlite = Arc::new(st::SqliteRawStore::open(dir).map_err(herr("store"))?);
                let port: Arc<dyn RawStorePort> = Arc::clone(&sqlite) as Arc<dyn RawStorePort>;
                (port, Some(sqlite))
            };
            #[cfg(target_arch = "wasm32")]
            let store = st::open_platform_store(d).await.map_err(herr("store"))?;
            LocalNode::check_store_version_gate(store.as_ref())
                .await
                .map_err(|e| ClientError::from_node("store version gate", &e))?;
            let kp =
                kh::open_platform_key_port(d, req.key_file.as_deref()).map_err(herr("keyhost"))?;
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

            #[cfg(not(target_arch = "wasm32"))]
            let directory_cache_path = req
                .root_dir
                .as_deref()
                .map(|r| PathBuf::from(r).join("directory-snapshot-cache.json"));

            #[cfg(not(target_arch = "wasm32"))]
            let cached_directory = directory_cache_path
                .as_deref()
                .and_then(|path| read_cached_directory_snapshot(path).ok())
                .flatten();
            #[cfg(target_arch = "wasm32")]
            let cached_directory: Option<driver_iroh::DirectorySnapshot> = None;

            let initial_directory_relays = cached_directory
                .as_ref()
                .map(|d| d.relays.clone())
                .unwrap_or_default();
            let initial_extra_relays =
                directory_extra_relays(&req.network, &initial_directory_relays);
            let relay_policy =
                resolve_relay_policy_for_network(&req.network, &initial_extra_relays)?;

            let cfg = IrohDriverConfig::for_platform_with_policy(
                &FABRIC_ALPNS,
                req.bind_addr.as_deref(),
                req.no_relay,
                relay_policy,
                req.network.enable_lan_discovery,
                seed,
            )
            .map_err(|e| ClientError::invalid_input(e.to_string()))?;
            let is_client_only_platform = cfg!(any(
                target_arch = "wasm32",
                target_os = "android",
                target_os = "ios"
            ));
            let cls = if is_client_only_platform {
                StorageClass::Intermittent
            } else {
                StorageClass::Durable
            };
            // Resolve BlindDrop custodian & DHT server mode BEFORE boot_dht_subsystem() and
            // spawn_background_tasks() so client-only platforms, opt-out desktops, and
            // whitelist-only custodians never open a public DHT server window and preserve
            // their persisted ClientDhtCache across reboots.
            let custodian_policy = build_blind_custodian_policy(&req.network);
            let initial_mode = if is_client_only_platform
                || !custodian_policy.enabled
                || custodian_policy.access_policy == BlindCustodianAccessPolicy::WhitelistOnly
            {
                BlindDropCustodianMode::Off
            } else {
                BlindDropCustodianMode::Active
            };
            let drop_policy = BootDropPolicy {
                initial_mode,
                custodian_policy: Some(custodian_policy),
                client_routing_policy: Some(BlindClientRoutingPolicy {
                    dedicated_nodes: Vec::new(),
                    dedicated_only: req.network.blind_dedicated_only,
                    auto_blind_file_max_mb: req.network.auto_blind_file_max_mb,
                }),
            };
            let mut node = boot_iroh(store, kp, cfg, None, cls, drop_policy).await?;
            #[cfg(not(target_arch = "wasm32"))]
            {
                node.sqlite = sqlite_store;
            }

            let shared_network_prefs = Arc::new(RwLock::new(req.network.clone()));
            let shared_directory_relays = Arc::new(RwLock::new(initial_directory_relays));
            if should_ingest_directory_dht_seeds(&req.network)
                && let Some(cached_dir) = cached_directory
            {
                let decoded: Vec<BlindDhtNodeCardV1> = cached_dir
                    .volunteer_cards_cbor
                    .into_iter()
                    .filter_map(|raw| BlindDhtNodeCardV1::from_canonical_bytes(&raw).ok())
                    .collect();
                if !decoded.is_empty() {
                    let _ = node.fabric.ingest_external_dht_cards(decoded).await;
                }
            }

            if !req.no_relay
                && let Some(dir_url) = default_volunteer_directory_url_from_env()
            {
                // 1. Cold-start & periodic read-only fetch for ALL platforms (Desktop, Mobile, CLI, Web/WASM).
                //    Single CDN-cached GET /v1/volunteers.json delivers both D1-managed relays and volunteers.
                let fetch_url = dir_url.clone();
                let fabric_for_fetch = Arc::clone(&node.fabric);
                let iroh_for_dir = node.iroh.as_ref().map(Arc::clone);
                let net_prefs_for_dir = Arc::clone(&shared_network_prefs);
                let dir_relays_state = Arc::clone(&shared_directory_relays);
                #[cfg(not(target_arch = "wasm32"))]
                let dir_cache_path = directory_cache_path.clone();
                node.bg_tasks.push(AbortOnDropHandle::new(spawn(async move {
                    loop {
                        let pre_fetch_net = net_prefs_for_dir
                            .read()
                            .map(|g| g.clone())
                            .unwrap_or_default();
                        if should_fetch_directory_snapshot(&pre_fetch_net)
                            && let Ok((raw_json, snapshot)) =
                                fetch_directory_snapshot(&fetch_url).await
                        {
                            #[cfg(not(target_arch = "wasm32"))]
                            if let Some(ref p) = dir_cache_path
                                && write_cached_directory_snapshot(p, &raw_json).is_err()
                            {
                                // Keep in-memory update even if cache write fails transiently.
                            }
                            #[cfg(target_arch = "wasm32")]
                            let _ = &raw_json;

                            let next_dir_relays = snapshot.relays;
                            if let Ok(mut guard) = dir_relays_state.write() {
                                *guard = next_dir_relays.clone();
                            }
                            let current_net = net_prefs_for_dir
                                .read()
                                .map(|g| g.clone())
                                .unwrap_or_default();
                            if let Some(ref iroh_drv) = iroh_for_dir
                                && current_net.use_official_relays
                            {
                                let extra_relays =
                                    directory_extra_relays(&current_net, &next_dir_relays);
                                if let Ok(policy) =
                                    resolve_relay_policy_for_network(&current_net, &extra_relays)
                                    && let Ok(urls) = policy.resolved_relay_urls()
                                    && !urls.is_empty()
                                    && iroh_drv.reconcile_relays(&urls).await.is_err()
                                {
                                    // Keep existing active relays on transient reconcile error.
                                }
                            }

                            if should_ingest_directory_dht_seeds(&current_net) {
                                let decoded: Vec<BlindDhtNodeCardV1> = snapshot
                                    .volunteer_cards_cbor
                                    .into_iter()
                                    .filter_map(|raw| {
                                        BlindDhtNodeCardV1::from_canonical_bytes(&raw).ok()
                                    })
                                    .collect();
                                if !decoded.is_empty() {
                                    let _ =
                                        fabric_for_fetch.ingest_external_dht_cards(decoded).await;
                                }
                            }
                        }
                        sleep(Duration::from_secs(6 * 60 * 60)).await;
                    }
                })));

                // 2. Opt-in custodian directory heartbeat strictly for Desktop & CLI (NEVER Mobile/Web,
                //    NEVER when assist_offline_sync is disabled or blind_custodian_whitelist_only is enabled).
                #[cfg(not(target_arch = "wasm32"))]
                if !cfg!(any(target_os = "android", target_os = "ios")) {
                    let hb_url = dir_url;
                    let fabric_for_hb = Arc::clone(&node.fabric);
                    let net_prefs_for_hb = Arc::clone(&shared_network_prefs);
                    node.bg_tasks.push(AbortOnDropHandle::new(spawn(async move {
                        let mut mode_rx = fabric_for_hb.subscribe_blind_drop_mode();
                        let mut first_tick = true;
                        loop {
                            let current_net = net_prefs_for_hb
                                .read()
                                .map(|g| g.clone())
                                .unwrap_or_default();
                            let live_policy = fabric_for_hb.blind_custodian_policy();
                            if should_post_directory_heartbeat(&current_net, &live_policy)
                                && let Some(card) =
                                    fabric_for_hb.build_local_dht_card(!first_tick).await
                                && card.mode == BlindDropCustodianMode::Active
                            {
                                let cbor = card.to_canonical_bytes();
                                if post_volunteer_heartbeat_cbor(&hb_url, &cbor).await.is_err() {
                                    // Best-effort heartbeat; Blind Kademlia DHT remains the primary overlay.
                                }
                            }
                            first_tick = false;
                            // 45 minutes + deterministic per-node jitter (0..10 min) keeps
                            // Cloudflare Workers Free Tier comfortably below 100k req/day.
                            let mut jitter_bytes = [0u8; 2];
                            fabric_for_hb.fill_random(&mut jitter_bytes);
                            let jitter_secs = u64::from(u16::from_be_bytes(jitter_bytes)) % 600;
                            let wait = Duration::from_secs(45 * 60 + jitter_secs);
                            let keep_going = n0_future::future::race(
                                async {
                                    sleep(wait).await;
                                    true
                                },
                                async { mode_rx.changed().await.is_ok() },
                            )
                            .await;
                            if !keep_going {
                                break;
                            }
                        }
                    })));
                }
            }

            let reconcile_network: Option<NetworkReconcileHook> = node.iroh.as_ref().map(|drv| {
                let drv = Arc::clone(drv);
                let fabric_for_net = Arc::clone(&node.fabric);
                let net_prefs_state = Arc::clone(&shared_network_prefs);
                let dir_relays_state = Arc::clone(&shared_directory_relays);
                Arc::new(move |next_net: NetworkPreferences| {
                    let drv = Arc::clone(&drv);
                    let fabric_for_net = Arc::clone(&fabric_for_net);
                    let net_prefs_state = Arc::clone(&net_prefs_state);
                    let dir_relays_state = Arc::clone(&dir_relays_state);
                    Box::pin(async move {
                        if let Ok(mut guard) = net_prefs_state.write() {
                            *guard = next_net.clone();
                        }
                        fabric_for_net
                            .apply_blind_custodian_policy(build_blind_custodian_policy(&next_net));
                        let mut next_routing = fabric_for_net.blind_client_routing_policy();
                        next_routing.dedicated_only = next_net.blind_dedicated_only;
                        next_routing.auto_blind_file_max_mb = next_net.auto_blind_file_max_mb;
                        fabric_for_net.apply_blind_client_routing_policy(next_routing);
                        let current_dir_relays = dir_relays_state
                            .read()
                            .map(|g| g.clone())
                            .unwrap_or_default();
                        let extra_relays = directory_extra_relays(&next_net, &current_dir_relays);
                        let policy = resolve_relay_policy_for_network(&next_net, &extra_relays)?;
                        let urls = policy
                            .resolved_relay_urls()
                            .map_err(herr("resolve relays"))?;
                        drv.reconcile_relays(&urls)
                            .await
                            .map_err(herr("reconcile relays"))?;
                        Ok(())
                    }) as FabricFuture<'static, Result<(), ClientError>>
                }) as NetworkReconcileHook
            });

            let fabric: Arc<dyn FabricFacade> = Arc::clone(&node.fabric) as Arc<dyn FabricFacade>;
            let shutdown = Box::new(move || -> FabricFuture<'static, ()> {
                Box::pin(async move { node.shutdown().await })
            });
            Ok(OpenedPlatformNode {
                fabric,
                shutdown,
                reconcile_network,
            })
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
            kh::wipe_platform_key_port(d, kf)
                .await
                .map_err(herr("wipe key"))?;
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

#[cfg(all(test, not(target_arch = "wasm32")))]
mod purge_tests {
    use space_os::runtime_services::{
        NetworkPreferences, PlatformRuntimeDriver, build_blind_custodian_policy,
    };

    use super::{
        BootstrapPlatformDriver, should_fetch_directory_snapshot,
        should_ingest_directory_dht_seeds, should_post_directory_heartbeat,
    };

    #[test]
    fn directory_guards_enforce_whitelist_only_and_dedicated_only() {
        let mut net = NetworkPreferences::default();
        assert!(!should_post_directory_heartbeat(
            &net,
            &build_blind_custodian_policy(&net)
        ));
        assert!(should_ingest_directory_dht_seeds(&net));
        assert!(should_fetch_directory_snapshot(&net));

        // Public custodian posts heartbeats.
        net.assist_offline_sync = true;
        assert!(should_post_directory_heartbeat(
            &net,
            &build_blind_custodian_policy(&net)
        ));

        // Whitelist-only custodian NEVER posts heartbeats to the public directory.
        net.blind_custodian_whitelist_only = true;
        assert!(!should_post_directory_heartbeat(
            &net,
            &build_blind_custodian_policy(&net)
        ));

        // Dedicated-only clients NEVER ingest public directory DHT seeds,
        // yet still fetch directory relays when use_official_relays is enabled.
        net.blind_dedicated_only = true;
        assert!(!should_ingest_directory_dht_seeds(&net));
        assert!(should_fetch_directory_snapshot(&net));

        // Dedicated-only + official relays disabled skips directory snapshot fetch altogether.
        net.use_official_relays = false;
        assert!(!should_fetch_directory_snapshot(&net));
    }

    #[tokio::test]
    async fn purge_account_storage_propagates_key_wipe_failure_without_destroying_data_dir() {
        let base = std::env::temp_dir().join(format!(
            "sk-purge-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let data_dir = base.join("acct");
        let sentinel = data_dir.join("sentinel.txt");
        let bogus_key_dir = base.join("key_is_a_directory");
        std::fs::create_dir_all(&data_dir).expect("mkdir data_dir");
        std::fs::write(&sentinel, b"must survive failed wipe").expect("write sentinel");
        std::fs::create_dir_all(&bogus_key_dir).expect("mkdir bogus key dir");

        let driver = BootstrapPlatformDriver;
        let data_str = data_dir.to_string_lossy().into_owned();
        let bogus_str = bogus_key_dir.to_string_lossy().into_owned();

        // Passing a directory as explicit key_file makes key wipe fail deterministically.
        let err = driver
            .purge_account_storage(&data_str, Some(&bogus_str))
            .await
            .expect_err("key wipe failure must propagate from purge_account_storage");
        assert!(
            err.message.contains("wipe key"),
            "unexpected error message: {}",
            err.message
        );
        assert!(
            sentinel.exists(),
            "data_dir must remain intact when key wipe fails so purge can be retried"
        );

        // Missing explicit key_file succeeds cleanly and destroys data_dir.
        let missing_key = base.join("nonexistent.key").to_string_lossy().into_owned();
        driver
            .purge_account_storage(&data_str, Some(&missing_key))
            .await
            .expect("missing key file purge succeeds");
        assert!(!data_dir.exists(), "data_dir must be removed after purge");

        let _ = std::fs::remove_dir_all(&base);
    }
}
