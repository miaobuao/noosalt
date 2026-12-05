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

mod push_runtime;

#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
use blind_push::{BlindPushAgentComponent, NativeHttpPushDelivery};
use blind_push::{PushClientComponent, PushClientConfig, PushClientStatus};
use bytes::Bytes;
#[cfg(not(target_arch = "wasm32"))]
use driver_iroh::post_volunteer_heartbeat_cbor;
use driver_iroh::{
    DirectorySnapshot, IrohDriverConfig, IrohNetDriver, RelayPolicy, RelayUrl,
    default_volunteer_directory_url_from_env, fetch_directory_snapshot,
    parse_directory_snapshot_json,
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
    hal::{
        EnvPort, HalError, HalFuture, KeyPort, KvNamespace, KvWriteOp, RawNetPort, RawStorePort,
    },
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
        PlatformRuntimeDriver, PushRuntimePort, SysTree, build_blind_custodian_policy,
        register_platform_driver,
    },
};

#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
use self::push_runtime::build_push_agent_policy;
use self::push_runtime::{
    BootstrapPushRuntimePort, parse_directory_push_agents, should_use_directory_push_agents,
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

/// Dedicated `KvNamespace::Service` partition for cross-platform directory snapshot caching
/// (shared identically across SQLite on Native and IndexedDB on Web/WASM).
const DIRECTORY_CACHE_SERVICE_NS: u8 = 2;
const DIRECTORY_SNAPSHOT_KV_KEY: &[u8] = b"directory_snapshot_v1";
const DIRECTORY_STEADY_POLL_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const DIRECTORY_RETRY_BACKOFF_SECS: &[u64] = &[15, 30, 60, 120, 300, 900, 1800];

fn next_directory_poll_delay(consecutive_failures: u32) -> Duration {
    if consecutive_failures == 0 {
        return DIRECTORY_STEADY_POLL_INTERVAL;
    }
    let idx = usize::try_from(consecutive_failures.saturating_sub(1))
        .unwrap_or(DIRECTORY_RETRY_BACKOFF_SECS.len().saturating_sub(1))
        .min(DIRECTORY_RETRY_BACKOFF_SECS.len().saturating_sub(1));
    Duration::from_secs(DIRECTORY_RETRY_BACKOFF_SECS[idx])
}

async fn load_cached_directory_snapshot(store: &dyn RawStorePort) -> Option<DirectorySnapshot> {
    let raw = store
        .get(
            KvNamespace::Service(DIRECTORY_CACHE_SERVICE_NS),
            DIRECTORY_SNAPSHOT_KV_KEY,
        )
        .await
        .ok()??;
    let text = std::str::from_utf8(raw.as_ref()).ok()?;
    parse_directory_snapshot_json(text).ok()
}

async fn save_cached_directory_snapshot(
    store: &dyn RawStorePort,
    raw_json: &str,
) -> Result<(), String> {
    let _ = parse_directory_snapshot_json(raw_json)?;
    store
        .commit_batch(vec![KvWriteOp::Put {
            ns: KvNamespace::Service(DIRECTORY_CACHE_SERVICE_NS),
            key: DIRECTORY_SNAPSHOT_KV_KEY.to_vec(),
            value: Bytes::copy_from_slice(raw_json.as_bytes()),
        }])
        .await
        .map_err(|e| format!("persist directory snapshot cache: {e}"))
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

            let store_for_dir = Arc::clone(&store);
            let cached_directory = load_cached_directory_snapshot(store.as_ref()).await;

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
            let initial_directory_push_agents = cached_directory
                .as_ref()
                .map(|d| parse_directory_push_agents(&d.push_agents))
                .unwrap_or_default();
            let shared_directory_push_agents =
                Arc::new(RwLock::new(initial_directory_push_agents.clone()));

            #[cfg(all(
                not(target_arch = "wasm32"),
                not(target_os = "android"),
                not(target_os = "ios")
            ))]
            let push_agent = {
                let initial_push_policy = match build_push_agent_policy(&req.network) {
                    Ok(policy) => policy,
                    Err(err) => {
                        node.shutdown().await;
                        return Err(err);
                    }
                };
                match BlindPushAgentComponent::start(
                    Arc::clone(&node.fabric),
                    initial_push_policy,
                    Arc::new(NativeHttpPushDelivery::new()),
                )
                .await
                {
                    Ok(agent) => agent,
                    Err(e) => {
                        node.shutdown().await;
                        return Err(ClientError::internal(format!("start push agent: {e}")));
                    }
                }
            };

            let push_client = Arc::new(PushClientComponent::new(
                Arc::clone(&node.fabric),
                PushClientConfig {
                    public_directory_agents: if should_use_directory_push_agents(&req.network) {
                        initial_directory_push_agents
                    } else {
                        Vec::new()
                    },
                    ..PushClientConfig::default()
                },
            ));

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
                let dir_push_agents_state = Arc::clone(&shared_directory_push_agents);
                let push_client_for_dir = Arc::clone(&push_client);
                node.bg_tasks.push(AbortOnDropHandle::new(spawn(async move {
                    let mut consecutive_failures: u32 = 0;
                    loop {
                        let pre_fetch_net = net_prefs_for_dir
                            .read()
                            .map(|g| g.clone())
                            .unwrap_or_default();
                        if should_fetch_directory_snapshot(&pre_fetch_net) {
                            match fetch_directory_snapshot(&fetch_url).await {
                                Ok((raw_json, snapshot)) => {
                                    consecutive_failures = 0;
                                    if save_cached_directory_snapshot(
                                        store_for_dir.as_ref(),
                                        &raw_json,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        // Keep in-memory update even if cache write fails transiently.
                                    }

                                    let next_dir_relays = snapshot.relays;
                                    if let Ok(mut guard) = dir_relays_state.write() {
                                        *guard = next_dir_relays.clone();
                                    }
                                    let next_dir_push_agents =
                                        parse_directory_push_agents(&snapshot.push_agents);
                                    let effective_dir_push_agents =
                                        if !next_dir_push_agents.is_empty() {
                                            if let Ok(mut guard) = dir_push_agents_state.write() {
                                                *guard = next_dir_push_agents.clone();
                                            }
                                            next_dir_push_agents
                                        } else {
                                            dir_push_agents_state
                                                .read()
                                                .map(|g| g.clone())
                                                .unwrap_or_default()
                                        };
                                    let current_net = net_prefs_for_dir
                                        .read()
                                        .map(|g| g.clone())
                                        .unwrap_or_default();
                                    let prev_dir_empty = push_client_for_dir
                                        .config()
                                        .public_directory_agents
                                        .is_empty();
                                    let allow_dir_agents =
                                        should_use_directory_push_agents(&current_net);
                                    let has_next_dir_agents =
                                        allow_dir_agents && !effective_dir_push_agents.is_empty();
                                    if allow_dir_agents {
                                        push_client_for_dir
                                            .set_directory_agents(effective_dir_push_agents);
                                    } else {
                                        push_client_for_dir.set_directory_agents(Vec::new());
                                    }
                                    let client_cfg = push_client_for_dir.config();
                                    if client_cfg.enabled
                                        && client_cfg.delivery_target.is_some()
                                        && client_cfg.custom_agent.is_none()
                                        && has_next_dir_agents
                                        && (prev_dir_empty
                                            || matches!(
                                                push_client_for_dir.status(),
                                                PushClientStatus::Unconfigured
                                            ))
                                    {
                                        #[expect(
                                            clippy::let_underscore_must_use,
                                            reason = "best-effort cold-start push registration on directory discovery"
                                        )]
                                        let _ = push_client_for_dir.sync_registration().await;
                                    }
                                    if let Some(ref iroh_drv) = iroh_for_dir
                                        && current_net.use_official_relays
                                    {
                                        let extra_relays =
                                            directory_extra_relays(&current_net, &next_dir_relays);
                                        if let Ok(policy) = resolve_relay_policy_for_network(
                                            &current_net,
                                            &extra_relays,
                                        ) && let Ok(urls) = policy.resolved_relay_urls()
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
                                            let _ = fabric_for_fetch
                                                .ingest_external_dht_cards(decoded)
                                                .await;
                                        }
                                    }
                                }
                                Err(_) => {
                                    consecutive_failures = consecutive_failures.saturating_add(1);
                                }
                            }
                        } else {
                            consecutive_failures = 0;
                        }
                        // Periodic push lease renewal runs unconditionally (including custom agents
                        // with `blind_dedicated_only` or during transient directory CDN outages).
                        let client_cfg = push_client_for_dir.config();
                        if client_cfg.enabled && client_cfg.delivery_target.is_some() {
                            const LEASE_RENEW_WINDOW_MS: u64 = 24 * 60 * 60 * 1_000;
                            let now_wall_ms =
                                fabric_for_fetch.local_node().env().wall_clock_ms();
                            let lease_near_expiry = matches!(
                                push_client_for_dir.status(),
                                PushClientStatus::Registered {
                                    lease_expires_at_wall_ms,
                                    ..
                                } if lease_expires_at_wall_ms.saturating_sub(now_wall_ms)
                                    <= LEASE_RENEW_WINDOW_MS
                            );
                            if lease_near_expiry {
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "best-effort background push lease renewal"
                                )]
                                let _ = push_client_for_dir.sync_registration().await;
                            }
                        }
                        sleep(next_directory_poll_delay(consecutive_failures)).await;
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
                let dir_push_agents_state = Arc::clone(&shared_directory_push_agents);
                let push_client_for_net = Arc::clone(&push_client);
                #[cfg(all(
                    not(target_arch = "wasm32"),
                    not(target_os = "android"),
                    not(target_os = "ios")
                ))]
                let push_agent_for_net = Arc::clone(&push_agent);
                Arc::new(move |next_net: NetworkPreferences| {
                    let drv = Arc::clone(&drv);
                    let fabric_for_net = Arc::clone(&fabric_for_net);
                    let net_prefs_state = Arc::clone(&net_prefs_state);
                    let dir_relays_state = Arc::clone(&dir_relays_state);
                    let dir_push_agents_state = Arc::clone(&dir_push_agents_state);
                    let push_client_for_net = Arc::clone(&push_client_for_net);
                    #[cfg(all(
                        not(target_arch = "wasm32"),
                        not(target_os = "android"),
                        not(target_os = "ios")
                    ))]
                    let push_agent_for_net = Arc::clone(&push_agent_for_net);
                    Box::pin(async move {
                        let next_net = next_net.sanitize_for_platform();
                        // Validate ALL inputs up front before mutating any live state so an
                        // invalid policy or relay URL leaves existing runtime state untouched.
                        #[cfg(all(
                            not(target_arch = "wasm32"),
                            not(target_os = "android"),
                            not(target_os = "ios")
                        ))]
                        let next_push_policy = build_push_agent_policy(&next_net)?;

                        let current_dir_relays = dir_relays_state
                            .read()
                            .map(|g| g.clone())
                            .unwrap_or_default();
                        let extra_relays = directory_extra_relays(&next_net, &current_dir_relays);
                        let relay_policy =
                            resolve_relay_policy_for_network(&next_net, &extra_relays)?;
                        let urls = relay_policy
                            .resolved_relay_urls()
                            .map_err(herr("resolve relays"))?;

                        // Apply validated relay & push-agent mutations before in-memory state.
                        drv.reconcile_relays(&urls)
                            .await
                            .map_err(herr("reconcile relays"))?;
                        #[cfg(all(
                            not(target_arch = "wasm32"),
                            not(target_os = "android"),
                            not(target_os = "ios")
                        ))]
                        {
                            push_agent_for_net
                                .set_policy(next_push_policy)
                                .await
                                .map_err(|e| {
                                    ClientError::internal(format!("reconcile push agent: {e}"))
                                })?;
                        }

                        if let Ok(mut guard) = net_prefs_state.write() {
                            *guard = next_net.clone();
                        }
                        fabric_for_net
                            .apply_blind_custodian_policy(build_blind_custodian_policy(&next_net));
                        let mut next_routing = fabric_for_net.blind_client_routing_policy();
                        next_routing.dedicated_only = next_net.blind_dedicated_only;
                        next_routing.auto_blind_file_max_mb = next_net.auto_blind_file_max_mb;
                        fabric_for_net.apply_blind_client_routing_policy(next_routing);

                        let next_dir_push_agents = if should_use_directory_push_agents(&next_net) {
                            dir_push_agents_state
                                .read()
                                .map(|g| g.clone())
                                .unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        push_client_for_net.set_directory_agents(next_dir_push_agents);
                        if next_net.blind_dedicated_only {
                            // `sync_registration()` runs serialized inside `rpc_gate`, cleaning up
                            // any active or persisted public Directory registration and updating
                            // status fail-closed to `BlockedByDedicatedOnly` when no custom agent
                            // is configured.
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort serialized cleanup and status refresh when blind_dedicated_only is enabled"
                            )]
                            let _ = push_client_for_net.sync_registration().await;
                        }
                        Ok(())
                    }) as FabricFuture<'static, Result<(), ClientError>>
                }) as NetworkReconcileHook
            });

            #[cfg(all(
                not(target_arch = "wasm32"),
                not(target_os = "android"),
                not(target_os = "ios")
            ))]
            let push_runtime: Arc<dyn PushRuntimePort> =
                Arc::new(BootstrapPushRuntimePort::new_native(
                    Arc::clone(&node.fabric),
                    Arc::clone(&push_agent),
                    Arc::clone(&push_client),
                    Arc::clone(&shared_directory_push_agents),
                    Arc::clone(&shared_network_prefs),
                ));
            #[cfg(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))]
            let push_runtime: Arc<dyn PushRuntimePort> =
                Arc::new(BootstrapPushRuntimePort::new_client_only(
                    Arc::clone(&node.fabric),
                    Arc::clone(&push_client),
                    Arc::clone(&shared_directory_push_agents),
                    Arc::clone(&shared_network_prefs),
                ));

            let fabric: Arc<dyn FabricFacade> = Arc::clone(&node.fabric) as Arc<dyn FabricFacade>;
            #[cfg(all(
                not(target_arch = "wasm32"),
                not(target_os = "android"),
                not(target_os = "ios")
            ))]
            let push_agent_for_shutdown = Arc::clone(&push_agent);
            let shutdown = Box::new(move || -> FabricFuture<'static, ()> {
                Box::pin(async move {
                    #[cfg(all(
                        not(target_arch = "wasm32"),
                        not(target_os = "android"),
                        not(target_os = "ios")
                    ))]
                    push_agent_for_shutdown.shutdown();
                    node.shutdown().await
                })
            });
            Ok(OpenedPlatformNode {
                fabric,
                shutdown,
                reconcile_network,
                push_runtime: Some(push_runtime),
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
    use std::time::Duration;

    use node_substrate::mem_hal::InMemoryRawStore;
    use space_os::runtime_services::{
        NetworkPreferences, PlatformRuntimeDriver, build_blind_custodian_policy,
    };

    use super::{
        BootstrapPlatformDriver, load_cached_directory_snapshot, next_directory_poll_delay,
        save_cached_directory_snapshot, should_fetch_directory_snapshot,
        should_ingest_directory_dht_seeds, should_post_directory_heartbeat,
    };

    #[test]
    fn directory_poll_delay_backs_off_on_failures_and_resets_on_success() {
        assert_eq!(
            next_directory_poll_delay(0),
            Duration::from_secs(6 * 60 * 60)
        );
        assert_eq!(next_directory_poll_delay(1), Duration::from_secs(15));
        assert_eq!(next_directory_poll_delay(2), Duration::from_secs(30));
        assert_eq!(next_directory_poll_delay(3), Duration::from_secs(60));
        assert_eq!(next_directory_poll_delay(4), Duration::from_secs(120));
        assert_eq!(next_directory_poll_delay(5), Duration::from_secs(300));
        assert_eq!(next_directory_poll_delay(6), Duration::from_secs(900));
        assert_eq!(next_directory_poll_delay(7), Duration::from_secs(1800));
        assert_eq!(next_directory_poll_delay(99), Duration::from_secs(1800));
    }

    #[tokio::test]
    async fn unified_kv_directory_cache_round_trips_and_rejects_malformed_snapshots() {
        let store = InMemoryRawStore::default();
        assert!(load_cached_directory_snapshot(&store).await.is_none());

        let valid_json = r#"{
            "version": 1,
            "generatedAtMs": 1,
            "ttlSeconds": 300,
            "relays": ["https://relay.example.com:8443"],
            "pushAgents": [],
            "volunteers": []
        }"#;
        save_cached_directory_snapshot(&store, valid_json)
            .await
            .expect("save valid directory snapshot");

        let restored = load_cached_directory_snapshot(&store)
            .await
            .expect("load cached directory snapshot");
        assert_eq!(restored.relays.len(), 1);
        assert_eq!(
            restored.relays[0].as_str(),
            "https://relay.example.com:8443/"
        );

        // Invalid snapshot fails closed without clobbering existing cached relays.
        assert!(
            save_cached_directory_snapshot(&store, r#"{"version": 99, "volunteers": []}"#)
                .await
                .is_err()
        );
        let still_intact = load_cached_directory_snapshot(&store)
            .await
            .expect("existing valid cache survives failed overwrite");
        assert_eq!(still_intact.relays.len(), 1);
    }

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

    #[test]
    fn push_directory_guards_policy_mapping_and_uri_roundtrip() {
        use crate::push_runtime::{
            build_push_agent_policy, is_public_push_relay_url, sanitize_public_push_addrs,
            should_use_directory_push_agents,
        };
        use blind_push::{
            MAX_PUSH_ALLOWED_RULES, PrivatePushAgentInvite, PublicPushAgentRecord, PushAgentMode,
        };
        use peer_fabric::{BlindAccessTokenPair, EndpointId};
        use space_os::runtime_services::host::parse_push_agent_uri;
        use space_os::runtime_services::model::PushAgentModeKind;
        use zeroize::Zeroizing;

        // Default network preferences allow public directory Push Agent discovery.
        let mut net = NetworkPreferences::default();
        assert!(should_use_directory_push_agents(&net));
        assert!(should_fetch_directory_snapshot(&net));

        // Dedicated-only disables public directory Push Agents strictly.
        net.blind_dedicated_only = true;
        assert!(!should_use_directory_push_agents(&net));
        net.use_official_relays = false;
        assert!(!should_fetch_directory_snapshot(&net));

        // build_push_agent_policy enforces Private-only LAN targets, prefix wildcards, and defaults.
        let pub_net = NetworkPreferences {
            push_agent_mode: PushAgentModeKind::Public,
            push_agent_allow_private_lan_targets: true,
            push_agent_max_mailboxes_per_client: 900,
            push_agent_allowed_rules: vec!["ntfy.example.com/up*".to_owned()],
            push_agent_vapid_subject: "mailto:ops@example.com".to_owned(),
            ..NetworkPreferences::default()
        };
        let pub_pol = build_push_agent_policy(&pub_net).expect("valid public policy");
        assert_eq!(pub_pol.mode, PushAgentMode::Public);
        assert!(!pub_pol.allow_private_lan_targets);
        assert_eq!(pub_pol.max_mailboxes_per_client, 512);
        assert_eq!(pub_pol.allowed_rules.len(), 1);
        assert_eq!(
            pub_pol.allowed_rules[0].to_rule_string(),
            "ntfy.example.com/up*"
        );

        let priv_net = NetworkPreferences {
            push_agent_mode: PushAgentModeKind::Private,
            push_agent_allow_private_lan_targets: true,
            ..NetworkPreferences::default()
        };
        let priv_pol = build_push_agent_policy(&priv_net).expect("valid private policy");
        assert_eq!(priv_pol.mode, PushAgentMode::Private);
        assert!(priv_pol.allow_private_lan_targets);
        assert!(
            !priv_pol.allowed_rules.is_empty(),
            "empty rules must fall back to built-in default public rules"
        );

        // Fail-closed policy parsing: invalid rules, excessive rules, or invalid VAPID subject MUST error!
        let bad_rule_only = NetworkPreferences {
            push_agent_mode: PushAgentModeKind::Private,
            push_agent_allowed_rules: vec!["not a valid rule!".to_owned()],
            ..NetworkPreferences::default()
        };
        assert!(
            build_push_agent_policy(&bad_rule_only).is_err(),
            "invalid push_agent_allowed_rules MUST fail closed instead of falling back to defaults"
        );
        let mixed_bad_rule = NetworkPreferences {
            push_agent_mode: PushAgentModeKind::Private,
            push_agent_allowed_rules: vec![
                "ntfy.example.com/up*".to_owned(),
                "bad rule!".to_owned(),
            ],
            ..NetworkPreferences::default()
        };
        assert!(
            build_push_agent_policy(&mixed_bad_rule).is_err(),
            "partial invalid push_agent_allowed_rules MUST fail closed instead of silently dropping"
        );
        let too_many_rules = NetworkPreferences {
            push_agent_mode: PushAgentModeKind::Private,
            push_agent_allowed_rules: (0..=MAX_PUSH_ALLOWED_RULES)
                .map(|i| format!("push-{i}.example.com/up*"))
                .collect(),
            ..NetworkPreferences::default()
        };
        assert!(
            build_push_agent_policy(&too_many_rules).is_err(),
            "exceeding MAX_PUSH_ALLOWED_RULES MUST fail closed"
        );
        let bad_vapid = NetworkPreferences {
            push_agent_mode: PushAgentModeKind::Private,
            push_agent_vapid_subject: "http://insecure.example.com".to_owned(),
            ..NetworkPreferences::default()
        };
        assert!(
            build_push_agent_policy(&bad_vapid).is_err(),
            "invalid push_agent_vapid_subject MUST fail closed instead of falling back to default"
        );

        // Public relay URL & address sanitization strictly rejects private/LAN/localhost/reserved targets.
        for rejected in [
            "https://localhost:8443/",
            "http://127.0.0.1:8080/",
            "https://192.168.1.50/relay",
            "https://10.0.0.5/",
            "https://172.16.0.10/",
            "https://169.254.169.254/",
            "https://[::1]/",
            "https://[fe80::1]/",
            "https://[fd00::1]/",
            "https://[::ffff:192.168.1.1]/",
            "https://nas.local/",
            "https://relay.internal/",
            "https://router.home.arpa/",
            "https://intranet/",
            "https://user:pass@relay.example.org/",
            "https://relay.example.org/?token=1",
            "https://relay.example.org/#frag",
            "ftp://relay.example.org/",
        ] {
            assert!(
                !is_public_push_relay_url(rejected),
                "expected non-public/invalid push relay URL to be rejected: {rejected}"
            );
        }
        for accepted in [
            "https://relay.example.org/",
            "https://relay.example.org:8443/path",
            "http://1.1.1.1:8080/",
        ] {
            assert!(
                is_public_push_relay_url(accepted),
                "expected public push relay URL to be accepted: {accepted}"
            );
        }
        assert!(
            sanitize_public_push_addrs(&[
                "https://localhost:8443/".to_owned(),
                "http://127.0.0.1:8080/".to_owned(),
                "https://192.168.1.50/relay".to_owned(),
                "https://[::ffff:10.0.0.1]/".to_owned(),
                "https://nas.local/".to_owned(),
                "192.168.1.2:4433".to_owned(),
                "10.0.0.2:4433".to_owned(),
            ])
            .is_empty(),
            "private/LAN relay URLs and private LAN socket addrs MUST be filtered out"
        );
        assert_eq!(
            sanitize_public_push_addrs(&[
                "127.0.0.1:4433".to_owned(),
                "https://192.168.1.50/relay".to_owned(),
                "https://relay.example.org/".to_owned(),
                "1.1.1.1:4433".to_owned(),
            ]),
            vec![
                "https://relay.example.org/".to_owned(),
                "1.1.1.1:4433".to_owned(),
            ]
        );

        // Cross-crate URI canonical round-trip: blind_push -> space_os::host::parse_push_agent_uri.
        let p256_g: [u8; 65] = [
            0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63,
            0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39,
            0x45, 0xd8, 0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e,
            0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e,
            0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
        ];
        let ep = EndpointId::from_bytes([0x55; 32]);
        let public_rec = PublicPushAgentRecord::new(
            ep,
            vec!["203.0.114.9:4433".to_owned()],
            p256_g,
            Some("Community Agent".to_owned()),
        )
        .expect("public record");
        let parsed_pub =
            parse_push_agent_uri(&public_rec.to_public_uri()).expect("space-os parses public URI");
        assert_eq!(parsed_pub.endpoint, ep);
        assert_eq!(parsed_pub.label.as_deref(), Some("Community Agent"));
        assert!(!parsed_pub.has_token);

        let invite = PrivatePushAgentInvite {
            agent: public_rec,
            token: Some(BlindAccessTokenPair {
                token_id: [0x11; 16],
                token_secret: Zeroizing::new([0x22; 32]),
            }),
        };
        let parsed_inv =
            parse_push_agent_uri(&invite.to_invite_uri()).expect("space-os parses invite URI");
        assert_eq!(parsed_inv.endpoint, ep);
        assert!(parsed_inv.has_token);
    }

    #[tokio::test]
    async fn bootstrap_mounts_push_runtime_reconciles_mode_and_issues_invite() {
        use space_os::runtime_services::OpenNodeRequest;
        use space_os::runtime_services::model::{PushAgentModeKind, PushClientRuntimeConfig};

        let base = std::env::temp_dir().join(format!(
            "sk-push-boot-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let data_dir = base.join("acct");
        let key_file = base.join("master.key");
        std::fs::create_dir_all(&data_dir).expect("mkdir");

        // Invalid initial push policy MUST fail closed AND shut down the opened node cleanly
        // so reopening the exact same data_dir immediately afterwards succeeds!
        let bad_boot_net = NetworkPreferences {
            use_official_relays: false,
            enable_lan_discovery: false,
            blind_dedicated_only: true,
            push_agent_mode: PushAgentModeKind::Private,
            push_agent_allowed_rules: vec!["not a valid rule!".to_owned()],
            ..NetworkPreferences::default()
        };
        assert!(
            BootstrapPlatformDriver
                .open_node(OpenNodeRequest {
                    data_dir: data_dir.to_string_lossy().into_owned(),
                    root_dir: None,
                    key_file: Some(key_file.to_string_lossy().into_owned()),
                    bind_addr: Some("127.0.0.1:0".to_owned()),
                    no_relay: true,
                    network: bad_boot_net,
                })
                .await
                .is_err(),
            "open_node with invalid push_agent_allowed_rules MUST fail closed"
        );

        let net = NetworkPreferences {
            use_official_relays: false,
            enable_lan_discovery: false,
            blind_dedicated_only: true,
            ..NetworkPreferences::default()
        };

        let opened = BootstrapPlatformDriver
            .open_node(OpenNodeRequest {
                data_dir: data_dir.to_string_lossy().into_owned(),
                root_dir: None,
                key_file: Some(key_file.to_string_lossy().into_owned()),
                bind_addr: Some("127.0.0.1:0".to_owned()),
                no_relay: true,
                network: net.clone(),
            })
            .await
            .expect("open_node succeeds cleanly after failed startup shutdown");

        let push = opened
            .push_runtime
            .as_ref()
            .expect("bootstrap must attach push_runtime");
        let init_status = push
            .agent_public_status()
            .await
            .expect("initial push agent status");
        assert_eq!(init_status.mode, PushAgentModeKind::Off);
        assert!(init_status.platform_supported);

        // Initialize node identity so sealed VAPID key & PushAgent access tokens can be issued.
        let user = node_substrate::UserIdentity::from_seed([0x33; 32]);
        let boot = opened
            .fabric
            .initialize_identity(user, [0x44; 32])
            .await
            .expect("initialize identity");
        let personal_domain = peer_fabric::SpaceId::personal(boot.user).default_domain();
        let os = space_os::SpaceOs::new(std::sync::Arc::clone(&opened.fabric)
            as std::sync::Arc<dyn peer_fabric::FabricDataPlane>);
        let _ = os
            .create_space(
                personal_domain,
                "/space",
                std::collections::BTreeMap::new(),
                [0x42; 32],
            )
            .await
            .expect("create personal space");
        push.on_node_unlocked().await.expect("on_node_unlocked");

        // Reconcile network preferences live to Private Push Agent mode.
        let mut private_net = net.clone();
        private_net.push_agent_mode = PushAgentModeKind::Private;
        private_net.push_agent_allowed_rules = vec!["ntfy.example.com/up*".to_owned()];
        private_net.push_agent_vapid_subject = "mailto:ops@example.com".to_owned();
        let reconcile = opened
            .reconcile_network
            .as_ref()
            .expect("reconcile_network hook");
        reconcile(private_net.clone())
            .await
            .expect("reconcile to Private");

        let priv_status = push
            .agent_public_status()
            .await
            .expect("private agent status");
        assert_eq!(priv_status.mode, PushAgentModeKind::Private);
        assert!(
            priv_status.vapid_public_key_hex.is_some(),
            "VAPID public key must be generated in Private mode"
        );
        assert_eq!(
            priv_status.allowed_rules,
            vec!["ntfy.example.com/up*".to_owned()]
        );

        // Validate-before-mutate: invalid push rule or invalid VAPID subject during reconcile MUST
        // fail cleanly and leave the prior live Private policy completely untouched!
        let mut bad_rule_reconcile = private_net.clone();
        bad_rule_reconcile.push_agent_mode = PushAgentModeKind::Public;
        bad_rule_reconcile.push_agent_allowed_rules = vec!["bad rule!".to_owned()];
        assert!(
            reconcile(bad_rule_reconcile).await.is_err(),
            "reconcile with invalid push rule MUST fail closed"
        );
        let mut bad_vapid_reconcile = private_net.clone();
        bad_vapid_reconcile.push_agent_mode = PushAgentModeKind::Off;
        bad_vapid_reconcile.push_agent_vapid_subject = "http://insecure.example.com".to_owned();
        assert!(
            reconcile(bad_vapid_reconcile).await.is_err(),
            "reconcile with invalid VAPID subject MUST fail closed"
        );
        let still_priv_status = push
            .agent_public_status()
            .await
            .expect("status after rejected reconciles");
        assert_eq!(still_priv_status.mode, PushAgentModeKind::Private);
        assert_eq!(
            still_priv_status.allowed_rules,
            vec!["ntfy.example.com/up*".to_owned()]
        );

        let issued = push
            .issue_private_invite_uri("Phone".to_owned())
            .await
            .expect("issue push-invite:// URI");
        assert!(issued.invite_uri.starts_with("push-invite://v1/"));
        let parsed = space_os::runtime_services::host::parse_push_agent_uri(&issued.invite_uri)
            .expect("issued invite must parse canonically");
        assert!(parsed.has_token);

        // Apply enabled+preview config and verify Rust-only preview key ring populates.
        push.apply_client_preferences(PushClientRuntimeConfig {
            enabled: true,
            preview_enabled: true,
            custom_agent_uri: Some(issued.invite_uri),
            muted_domains: Default::default(),
            include_personal_on_third_party: false,
        })
        .await
        .expect("apply_client_preferences");
        let ring = push
            .collect_preview_ring_entries()
            .await
            .expect("collect_preview_ring_entries");
        assert!(
            !ring.is_empty(),
            "preview ring should include Personal Space when using same-account Push Agent"
        );

        // Shut down cleanly.
        (opened.shutdown)().await;
        let _ = std::fs::remove_dir_all(&base);
    }
}
