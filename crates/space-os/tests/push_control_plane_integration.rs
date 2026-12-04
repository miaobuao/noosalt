//! Integration tests for SpaceOS push control plane:
//! - Device-level `NetworkPreferences` push fields, `sanitize_for_platform()`, and CBOR `WireValue`
//! - `HostAdminOp` `RemoteCommandPolicy` boundaries for all push administration commands
//! - Encrypted `Personal` Space `PushPreferencesDoc` (`/.spacekernel/push_preferences.json`)
//!   + AEAD-sealed local KV cache bootstrap hydration & multi-device sync
//! - Redacted `PushClientStatusInfo` (never leaks raw invite tokens or raw domain AEAD keys)
//! - Rust-only `collect_push_preview_ring_entries` respecting `enabled`, `preview_enabled`,
//!   `muted_domains`, and `include_personal_on_third_party`
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
};
use peer_fabric::{
    AccessDomainId, AppendRecordRequest, BlindCipherEnvelopeV1, BlindDropCustodianMode,
    BoundedCanonicalSet, Decoder, Encoder, FabricDataPlane, FabricFacade, FabricFuture, FabricNode,
    InlinePayload, PeerCaps, ProtocolFlags, RecordPayloadV1, SpaceId, StorageClass, WireValue,
};
use serde_json::{Value, json};
use space_fs::{FsBackend, FsError, FsPath};
use space_os::fs::SpaceFsBackend;
use space_os::projectors::{NodeKind, project_dir, project_file};
use space_os::runtime_services::accounts::{self, validate_network_preferences};
use space_os::runtime_services::driver::{
    OpenNodeRequest, OpenedPlatformNode, PlatformRuntimeDriver, PushRuntimePort,
    register_platform_driver,
};
use space_os::runtime_services::error::{ClientError, ClientErrorCode};
use space_os::runtime_services::host::{
    self, PUSH_PREFERENCES_LOCAL_KV_KEY, PUSH_PREFERENCES_SPACE_PATH, PushPreferencesDoc,
};
use space_os::runtime_services::host_dispatch::{
    HostAdminOp, HostCommand, RemoteCommandPolicy, dispatch_host_command,
};
use space_os::runtime_services::model::{
    AccountNodeState, DirectoryPushAgentSummary, IssuedPushInviteInfo, NetworkPreferences,
    NodeIdentityState, PushAgentModeKind, PushAgentPublicStatusInfo, PushClientRuntimeConfig,
    PushClientStatusInfo, PushDeviceTargetInput, PushPreviewRingEntry, PushRegistrationStateKind,
};
use space_os::runtime_services::sys_tree::SysTree;
use zeroize::Zeroizing;

/// Generator point `G` of NIST P-256 (uncompressed SEC1 65-byte encoding).
const TEST_P256_G: [u8; 65] = [
    0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
    0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2,
    0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
    0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51,
    0xf5,
];

fn encode_test_push_invite_uri(
    endpoint: EndpointId,
    label: Option<&str>,
    token_id: [u8; 16],
    token_secret: [u8; 32],
) -> String {
    let mut enc = Encoder::with_capacity(256);
    enc.array(3);
    enc.unsigned(1); // schema version
    enc.array(5); // PublicPushAgentRecord
    enc.unsigned(1);
    enc.bytes(endpoint.as_bytes());
    enc.array(1);
    enc.text("203.0.114.55:4433");
    enc.bytes(&TEST_P256_G);
    match label {
        Some(l) => enc.text(l),
        None => enc.null(),
    }
    enc.array(1); // Option::Some
    enc.array(2); // BlindAccessTokenPair
    enc.bytes(&token_id);
    enc.bytes(&token_secret);
    format!(
        "push-invite://v1/{}",
        URL_SAFE_NO_PAD.encode(enc.into_bytes())
    )
}

struct MockPushRuntime {
    fabric: Arc<FabricNode>,
    applied_configs: Mutex<Vec<PushClientRuntimeConfig>>,
    device_target: Mutex<Option<PushDeviceTargetInput>>,
    sync_count: Mutex<usize>,
    unlocked_count: Mutex<usize>,
    sync_gate: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
}

impl MockPushRuntime {
    fn new(fabric: Arc<FabricNode>) -> Self {
        Self {
            fabric,
            applied_configs: Mutex::new(Vec::new()),
            device_target: Mutex::new(None),
            sync_count: Mutex::new(0),
            unlocked_count: Mutex::new(0),
            sync_gate: Mutex::new(None),
        }
    }

    fn arm_one_shot_sync_gate(&self) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *self.sync_gate.lock().expect("lock") = Some((Arc::clone(&entered), Arc::clone(&release)));
        (entered, release)
    }

    fn latest_config(&self) -> PushClientRuntimeConfig {
        self.applied_configs
            .lock()
            .expect("lock")
            .last()
            .cloned()
            .unwrap_or_default()
    }

    fn build_status(&self) -> PushClientStatusInfo {
        let cfg = self.latest_config();
        let has_sub = self.device_target.lock().expect("lock").is_some();
        let parsed = cfg
            .custom_agent_uri
            .as_deref()
            .and_then(|u| host::parse_push_agent_uri(u).ok());
        PushClientStatusInfo {
            enabled: cfg.enabled,
            preview_enabled: cfg.preview_enabled,
            active_agent_endpoint_hex: parsed.as_ref().map(|p| hex::encode(p.endpoint.as_bytes())),
            active_agent_label: parsed.as_ref().and_then(|p| p.label.clone()),
            active_agent_vapid_public_key_hex: parsed
                .as_ref()
                .map(|p| hex::encode(p.vapid_public_key)),
            is_custom_agent: parsed.is_some(),
            custom_agent_has_token: parsed.as_ref().is_some_and(|p| p.has_token),
            has_device_subscription: has_sub,
            registration_state: if cfg.enabled && has_sub && parsed.is_some() {
                PushRegistrationStateKind::Registered
            } else if cfg.enabled {
                PushRegistrationStateKind::Unconfigured
            } else {
                PushRegistrationStateKind::Idle
            },
            accepted_mailbox_count: usize::from(cfg.enabled && has_sub),
            truncated_count: 0,
            lease_expires_at_wall_ms: None,
            last_error: None,
            directory_agents_count: 1,
            directory_agents: vec![DirectoryPushAgentSummary {
                endpoint_hex: hex::encode([0xD1; 32]),
                addrs: vec!["198.51.100.10:4433".to_owned()],
                vapid_public_key_hex: hex::encode(TEST_P256_G),
                label: Some("Public Relay".to_owned()),
            }],
            muted_domain_ids: cfg
                .muted_domains
                .iter()
                .map(|d| hex::encode(d.as_bytes()))
                .collect(),
            include_personal_on_third_party: cfg.include_personal_on_third_party,
        }
    }
}

impl PushRuntimePort for MockPushRuntime {
    fn agent_public_status(
        &self,
    ) -> FabricFuture<'_, Result<PushAgentPublicStatusInfo, ClientError>> {
        Box::pin(async move {
            Ok(PushAgentPublicStatusInfo {
                mode: PushAgentModeKind::Private,
                endpoint_hex: hex::encode(self.fabric.endpoint_id().as_bytes()),
                addrs: vec!["203.0.114.55:4433".to_owned()],
                vapid_public_key_hex: Some(hex::encode(TEST_P256_G)),
                public_uri: Some("push-agent://v1/mock".to_owned()),
                allowed_rules: vec!["ntfy.example.com/up*".to_owned()],
                max_mailboxes_per_client: 128,
                allow_preview_forwarding: true,
                allow_private_lan_targets: false,
                active_registrations: 0,
                active_watched_mailboxes: 0,
                delivered_count: 0,
                vapid_auth_rejected_count: 0,
                platform_supported: true,
            })
        })
    }

    fn issue_private_invite_uri(
        &self,
        label: String,
    ) -> FabricFuture<'_, Result<IssuedPushInviteInfo, ClientError>> {
        Box::pin(async move {
            let invite_uri = encode_test_push_invite_uri(
                self.fabric.endpoint_id(),
                Some(&label),
                [0xA5; 16],
                [0x5A; 32],
            );
            Ok(IssuedPushInviteInfo {
                token_id_hex: hex::encode([0xA5; 16]),
                label,
                invite_uri,
                vapid_public_key_hex: hex::encode(TEST_P256_G),
                created_at_ms: 1_720_000_000_000,
            })
        })
    }

    fn client_status(&self) -> FabricFuture<'_, Result<PushClientStatusInfo, ClientError>> {
        Box::pin(async move { Ok(self.build_status()) })
    }

    fn apply_client_preferences(
        &self,
        prefs: PushClientRuntimeConfig,
    ) -> FabricFuture<'_, Result<(), ClientError>> {
        Box::pin(async move {
            self.applied_configs.lock().expect("lock").push(prefs);
            Ok(())
        })
    }

    fn update_device_subscription(
        &self,
        target: Option<PushDeviceTargetInput>,
    ) -> FabricFuture<'_, Result<PushClientStatusInfo, ClientError>> {
        Box::pin(async move {
            *self.device_target.lock().expect("lock") = target;
            Ok(self.build_status())
        })
    }

    fn trigger_client_sync(&self) -> FabricFuture<'_, Result<PushClientStatusInfo, ClientError>> {
        Box::pin(async move {
            let gate = self.sync_gate.lock().expect("lock").take();
            if let Some((entered, release)) = gate {
                entered.notify_one();
                release.notified().await;
            }
            *self.sync_count.lock().expect("lock") += 1;
            Ok(self.build_status())
        })
    }

    fn on_node_unlocked(&self) -> FabricFuture<'_, Result<(), ClientError>> {
        Box::pin(async move {
            *self.unlocked_count.lock().expect("lock") += 1;
            Ok(())
        })
    }

    fn collect_preview_ring_entries(
        &self,
    ) -> FabricFuture<'_, Result<Vec<PushPreviewRingEntry>, ClientError>> {
        Box::pin(async move {
            let cfg = self.latest_config();
            if !cfg.enabled || !cfg.preview_enabled {
                return Ok(Vec::new());
            }
            let watches = self
                .fabric
                .list_active_domain_notify_watches()
                .map_err(|e| ClientError::internal(format!("watches: {e:?}")))?;
            let is_third_party = cfg.custom_agent_uri.is_none();
            let mut out = Vec::new();
            for w in watches {
                if cfg.muted_domains.contains(&w.domain)
                    || cfg.muted_domains.contains(&w.parent_domain)
                {
                    continue;
                }
                if w.is_personal && is_third_party && !cfg.include_personal_on_third_party {
                    continue;
                }
                let mailbox_id = w.notify_watch.mailbox_id();
                let envelope_aad = BlindCipherEnvelopeV1::aead_aad(
                    mailbox_id,
                    w.notify_watch.write_vk(),
                    w.notify_watch.read_vk(),
                );
                out.push(PushPreviewRingEntry {
                    domain: w.domain,
                    mailbox_id: *mailbox_id.as_bytes(),
                    notify_aead_key: Zeroizing::new(*w.notify_aead_key.expose_secret()),
                    envelope_aad,
                });
            }
            Ok(out)
        })
    }
}

struct NodeProvision {
    hub: Arc<InMemoryNetHub>,
    endpoint: EndpointId,
    store: InMemoryRawStore,
    key_seed: [u8; 32],
    env: Arc<DeterministicEnv>,
    pre_boot_identity: Option<(UserIdentity, DeviceIdentity, Vec<UserControlRecordV1>)>,
    live_push_runtime: Option<Arc<MockPushRuntime>>,
    live_fabric: Option<Arc<FabricNode>>,
}

#[derive(Default)]
struct TestDriverState {
    provisions: BTreeMap<String, NodeProvision>,
    next_ep_tag: u8,
}

struct TestPlatformDriver {
    state: Mutex<TestDriverState>,
}

fn driver_singleton() -> &'static Arc<TestPlatformDriver> {
    static DRIVER: OnceLock<Arc<TestPlatformDriver>> = OnceLock::new();
    DRIVER.get_or_init(|| {
        let d = Arc::new(TestPlatformDriver {
            state: Mutex::new(TestDriverState::default()),
        });
        register_platform_driver(Arc::clone(&d) as Arc<dyn PlatformRuntimeDriver>);
        d
    })
}

impl PlatformRuntimeDriver for TestPlatformDriver {
    fn open_node(
        &self,
        req: OpenNodeRequest,
    ) -> FabricFuture<'_, Result<OpenedPlatformNode, ClientError>> {
        Box::pin(async move {
            let (hub, endpoint, store, key_seed, env, pre_boot) = {
                let mut st = self.state.lock().expect("lock");
                if let Some(prov) = st.provisions.get_mut(&req.data_dir) {
                    (
                        Arc::clone(&prov.hub),
                        prov.endpoint,
                        prov.store.clone(),
                        prov.key_seed,
                        Arc::clone(&prov.env),
                        prov.pre_boot_identity.clone(),
                    )
                } else {
                    st.next_ep_tag = st.next_ep_tag.wrapping_add(1).max(1);
                    let tag = st.next_ep_tag;
                    let hub = Arc::new(InMemoryNetHub::new());
                    let endpoint = EndpointId::from_bytes([tag; 32]);
                    let store = InMemoryRawStore::new();
                    let key_seed = [tag.wrapping_add(0x50); 32];
                    let env = Arc::new(DeterministicEnv::new(1_000, 1_750_000_000_000));
                    st.provisions.insert(
                        req.data_dir.clone(),
                        NodeProvision {
                            hub: Arc::clone(&hub),
                            endpoint,
                            store: store.clone(),
                            key_seed,
                            env: Arc::clone(&env),
                            pre_boot_identity: None,
                            live_push_runtime: None,
                            live_fabric: None,
                        },
                    );
                    (hub, endpoint, store, key_seed, env, None)
                }
            };

            let net = hub.register_endpoint(endpoint);
            let key = Arc::new(InMemoryKey::from_seed(key_seed));
            let local = match pre_boot {
                Some((_, device, ucs)) => {
                    let node = LocalNode::boot_from_store(
                        device,
                        net,
                        Arc::new(store),
                        key,
                        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
                    )
                    .await
                    .map_err(|e| ClientError::from_node("boot test local node", &e))?;
                    for uc in ucs {
                        node.apply_user_control(uc)
                            .await
                            .map_err(|e| ClientError::from_node("apply test uc", &e))?;
                    }
                    node
                }
                None => LocalNode::open_store(
                    net,
                    Arc::new(store),
                    key,
                    Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
                )
                .await
                .map_err(|e| ClientError::from_node("open test local node", &e))?,
            };

            let caps = PeerCaps::new(
                StorageClass::Durable,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            );
            let fabric = FabricNode::boot_with_drop_mode(
                Arc::clone(&local),
                caps,
                BlindDropCustodianMode::Off,
            )
            .await
            .map_err(|e| ClientError::from_fabric("boot test fabric", &e))?;
            let bg_tasks = fabric.spawn_handlers();
            let push_mock = Arc::new(MockPushRuntime::new(Arc::clone(&fabric)));
            {
                let mut st = self.state.lock().expect("lock");
                if let Some(prov) = st.provisions.get_mut(&req.data_dir) {
                    prov.live_push_runtime = Some(Arc::clone(&push_mock));
                    prov.live_fabric = Some(Arc::clone(&fabric));
                }
            }
            let shutdown = Box::new(move || -> FabricFuture<'static, ()> {
                Box::pin(async move {
                    for task in bg_tasks {
                        task.abort();
                    }
                })
            });
            Ok(OpenedPlatformNode {
                fabric: Arc::clone(&fabric) as Arc<dyn FabricFacade>,
                shutdown,
                reconcile_network: None,
                push_runtime: Some(push_mock as Arc<dyn PushRuntimePort>),
            })
        })
    }

    fn shared_sys_tree(&self) -> Result<Arc<SysTree>, ClientError> {
        let tree = SysTree::from_embedded(&[], std::iter::empty::<(&str, &str)>())
            .map_err(|e| ClientError::internal(e.to_string()))?;
        Ok(Arc::new(tree))
    }

    fn read_web_registry<'a>(
        &'a self,
        _root_key: &'a str,
    ) -> FabricFuture<'a, Result<Option<Vec<u8>>, ClientError>> {
        Box::pin(async { Ok(None) })
    }

    fn write_web_registry<'a>(
        &'a self,
        _root_key: &'a str,
        _bytes: &'a [u8],
    ) -> FabricFuture<'a, Result<(), ClientError>> {
        Box::pin(async { Ok(()) })
    }

    fn purge_account_storage<'a>(
        &'a self,
        data_dir: &'a str,
        _key_file: Option<&'a str>,
    ) -> FabricFuture<'a, Result<(), ClientError>> {
        Box::pin(async move {
            let mut st = self.state.lock().expect("lock");
            st.provisions.remove(data_dir);
            Ok(())
        })
    }
}

async fn dispatch_json(cmd: &str, args: Value) -> Value {
    let resp = dispatch_host_command(cmd, args, None)
        .await
        .unwrap_or_else(|e| panic!("dispatch {cmd} failed: {e:?}"));
    resp.result
}

fn temp_test_dir(prefix: &str) -> String {
    let dir = std::env::temp_dir().join(format!(
        "sk-{prefix}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir.to_string_lossy().into_owned()
}

#[test]
fn push_network_preferences_wire_roundtrip_and_platform_sanitization() {
    let prefs = NetworkPreferences {
        push_agent_mode: PushAgentModeKind::Public,
        push_agent_allowed_rules: vec![
            "ntfy.example.com/up*".to_owned(),
            "*.push.services.mozilla.com".to_owned(),
        ],
        push_agent_max_mailboxes_per_client: 999,
        push_agent_allow_preview_forwarding: false,
        push_agent_allow_private_lan_targets: true,
        push_agent_vapid_subject: "mailto:ops@example.com".to_owned(),
        android_foreground_sync_enabled: true,
        ..NetworkPreferences::default()
    };

    let sanitized = prefs.clone().sanitize_for_platform();
    assert_eq!(sanitized.push_agent_max_mailboxes_per_client, 512);
    assert!(
        !sanitized.push_agent_allow_private_lan_targets,
        "Public mode must coerce allow_private_lan_targets to false"
    );

    let validated = validate_network_preferences(sanitized.clone()).expect("validate");
    let mut enc = Encoder::with_capacity(256);
    validated.encode(&mut enc);
    let bytes = enc.into_bytes();
    let mut dec = Decoder::new(&bytes);
    let decoded = NetworkPreferences::decode(&mut dec).expect("decode 18-field NetworkPreferences");
    assert_eq!(decoded, validated);
    assert_eq!(decoded.push_agent_mode, PushAgentModeKind::Public);
    assert_eq!(
        decoded.push_agent_allowed_rules,
        vec![
            "ntfy.example.com/up*".to_owned(),
            "*.push.services.mozilla.com".to_owned(),
        ]
    );
    assert!(decoded.android_foreground_sync_enabled);
}

#[test]
fn push_host_admin_op_remote_command_policy_matches_security_boundary() {
    assert_eq!(
        HostAdminOp::PushAgentPublicStatus.remote_policy(),
        RemoteCommandPolicy::Allowed
    );
    assert_eq!(
        HostAdminOp::PushGetClientStatus.remote_policy(),
        RemoteCommandPolicy::Allowed
    );

    for denied in [
        HostAdminOp::PushIssueInviteUri,
        HostAdminOp::PushSetCustomAgent,
        HostAdminOp::PushClearCustomAgent,
        HostAdminOp::PushSetMutedDomain,
        HostAdminOp::PushSetPreferences,
        HostAdminOp::PushUpdateDeviceSubscription,
        HostAdminOp::PushTriggerSync,
    ] {
        assert_eq!(
            denied.remote_policy(),
            RemoteCommandPolicy::Denied,
            "{denied:?} MUST be denied over remote CLI WebSocket"
        );
    }

    // Verify HostCommand::parse accepts every snake_case wire command name.
    for cmd_name in [
        "push_agent_public_status",
        "push_issue_invite_uri",
        "push_get_client_status",
        "push_set_custom_agent",
        "push_clear_custom_agent",
        "push_set_muted_domain",
        "push_set_preferences",
        "push_update_device_subscription",
        "push_trigger_sync",
    ] {
        assert!(
            matches!(HostCommand::parse(cmd_name), Some(HostCommand::Admin(_))),
            "expected HostCommand::Admin for '{cmd_name}'"
        );
    }
}

#[tokio::test]
async fn push_preferences_persist_encrypted_in_personal_space_sync_across_devices_and_hide_secrets()
{
    let driver = driver_singleton();
    let hub = Arc::new(InMemoryNetHub::new());
    let env = Arc::new(DeterministicEnv::new(42, 1_720_000_000_000));

    let user = UserIdentity::from_seed([0x71; 32]);
    let dev_a = DeviceIdentity::from_seed(user.user_id(), [0x72; 32]);
    let dev_b = DeviceIdentity::from_seed(user.user_id(), [0x73; 32]);
    let genesis = UserControlRecordV1::sign_genesis(
        &user,
        UserControlOp::AuthorizeDevice {
            device: dev_a.device_id(),
            hpke_pubkey: dev_a.hpke_public_key(),
        },
    );
    let enroll_b = UserControlRecordV1::sign_next(
        &user,
        &genesis,
        UserControlOp::AuthorizeDevice {
            device: dev_b.device_id(),
            hpke_pubkey: dev_b.hpke_public_key(),
        },
    );
    let records = vec![genesis, enroll_b];

    let root_a = temp_test_dir("push-ctrl-a");
    let root_b = temp_test_dir("push-ctrl-b");
    let store_a = InMemoryRawStore::new();
    let store_b = InMemoryRawStore::new();
    let ep_a = EndpointId::from_bytes([0x81; 32]);
    let ep_b = EndpointId::from_bytes([0x82; 32]);

    // Initialize workspace A slot data dir so we can pre-register our shared-hub provision.
    let ws_a = accounts::open_accounts_workspace(root_a.clone(), None, None, true)
        .await
        .expect("open ws_a");
    let acct_a = ws_a.active_account_id.clone();
    accounts::close_accounts_workspace(root_a.clone())
        .await
        .expect("close ws_a");

    let slot_dir_a = std::path::Path::new(&root_a)
        .join("accounts")
        .join(&acct_a)
        .to_string_lossy()
        .into_owned();
    {
        let mut st = driver.state.lock().expect("lock");
        st.provisions.insert(
            slot_dir_a.clone(),
            NodeProvision {
                hub: Arc::clone(&hub),
                endpoint: ep_a,
                store: store_a.clone(),
                key_seed: [0x91; 32],
                env: Arc::clone(&env),
                pre_boot_identity: Some((user.clone(), dev_a.clone(), records.clone())),
                live_push_runtime: None,
                live_fabric: None,
            },
        );
    }

    let ws_a = accounts::open_accounts_workspace(root_a.clone(), None, None, true)
        .await
        .expect("reopen ws_a");
    let AccountNodeState::Open { node_id: node_a } = ws_a.accounts[0].node_state else {
        panic!("expected open node_a");
    };
    host::unlock_node(node_a).await.expect("unlock node_a");

    // Materialize Personal Space on Device A, plus a shared team Space.
    let personal_status = host::node_status(node_a).await.expect("status");
    let personal_hex = match personal_status.identity {
        NodeIdentityState::Unlocked {
            personal_space_hex, ..
        } => personal_space_hex,
        other => panic!("expected unlocked identity, got {other:?}"),
    };
    let personal_staged = host::begin_create_space(node_a, Some(personal_hex.clone()))
        .await
        .expect("begin personal space");
    let _ = host::commit_create_space(node_a, personal_staged.staging_id)
        .await
        .expect("commit personal space");

    let team_staged = host::begin_create_space(node_a, None)
        .await
        .expect("begin team space");
    let team_space = host::commit_create_space(node_a, team_staged.staging_id)
        .await
        .expect("commit team space");
    let team_domain_hex = team_space.space_hex.clone();
    let team_domain_id = AccessDomainId::from_bytes(
        hex::decode(&team_domain_hex)
            .expect("hex")
            .try_into()
            .expect("32 bytes"),
    );

    // Configure custom push-invite:// URI with a secret token via HostAdminOp.
    let secret_token_bytes = [0xDE; 32];
    let secret_token_hex = hex::encode(secret_token_bytes);
    let invite_uri = encode_test_push_invite_uri(
        EndpointId::from_bytes([0xE1; 32]),
        Some("Home Push Agent"),
        [0xAA; 16],
        secret_token_bytes,
    );

    let set_agent_json = dispatch_json(
        "push_set_custom_agent",
        json!({ "nodeId": node_a, "uri": invite_uri }),
    )
    .await;
    let set_agent_str = set_agent_json.to_string();
    assert!(
        !set_agent_str.contains(&secret_token_hex) && !set_agent_str.contains(&invite_uri),
        "HostAdminOp response MUST NEVER echo secret push-invite URI or token"
    );
    assert_eq!(set_agent_json["isCustomAgent"], true);
    assert_eq!(set_agent_json["customAgentHasToken"], true);
    assert_eq!(set_agent_json["activeAgentLabel"], "Home Push Agent");

    // Enable push + preview, mute team domain, and register device subscription.
    let prefs_res = dispatch_json(
        "push_set_preferences",
        json!({
            "nodeId": node_a,
            "enabled": true,
            "previewEnabled": true,
            "includePersonalOnThirdParty": false
        }),
    )
    .await;
    assert_eq!(prefs_res["enabled"], true);
    assert_eq!(prefs_res["previewEnabled"], true);

    let mute_res = dispatch_json(
        "push_set_muted_domain",
        json!({ "nodeId": node_a, "domainId": team_domain_hex, "muted": true }),
    )
    .await;
    assert_eq!(mute_res["mutedDomainIds"], json!([team_domain_hex]));

    let sub_res = dispatch_json(
        "push_update_device_subscription",
        json!({
            "nodeId": node_a,
            "target": {
                "endpoint": "https://push.example.org/sub/1",
                "p256dh": hex::encode(TEST_P256_G),
                "auth": hex::encode([0x42; 16]),
                "useVapid": true
            }
        }),
    )
    .await;
    assert_eq!(sub_res["hasDeviceSubscription"], true);
    assert_eq!(sub_res["registrationState"], "registered");

    // Verify userland SpaceFsBackend FAILS CLOSED on `/.spacekernel/push_preferences.json`,
    // while the underlying Personal Space object stores valid VersionedJson v1 PushPreferencesDoc.
    let fabric_a = {
        let st = driver.state.lock().expect("lock");
        Arc::clone(
            st.provisions
                .get(&slot_dir_a)
                .and_then(|p| p.live_fabric.as_ref())
                .expect("live fabric a"),
        )
    };
    let personal_space_id = SpaceId::from_bytes(
        hex::decode(&personal_hex)
            .expect("personal hex")
            .try_into()
            .expect("32 bytes"),
    );
    let dp_a: Arc<dyn FabricDataPlane> = Arc::clone(&fabric_a) as Arc<dyn FabricDataPlane>;
    let personal_fs = SpaceFsBackend::for_space(Arc::clone(&dp_a), personal_space_id);
    assert!(
        matches!(
            personal_fs
                .read(&FsPath::parse(PUSH_PREFERENCES_SPACE_PATH).expect("path"))
                .await,
            Err(FsError::PermissionDenied)
        ),
        "userland SpaceFsBackend MUST fail closed on /.spacekernel/push_preferences.json"
    );

    let personal_dom = personal_space_id.default_domain();
    let root_obj = dp_a
        .domain_info(personal_dom)
        .await
        .expect("domain info")
        .expect("personal domain exists")
        .domain_roots[0];
    let root_recs = dp_a
        .list_object_records(personal_dom, root_obj)
        .await
        .expect("root records");
    let sk_dir = project_dir(personal_dom, root_obj, &root_recs)
        .entries
        .into_iter()
        .find(|e| e.name.as_str() == ".spacekernel" && e.kind == NodeKind::Dir)
        .expect(".spacekernel dir exists")
        .target_object;
    let sk_recs = dp_a
        .list_object_records(personal_dom, sk_dir)
        .await
        .expect("spacekernel dir records");
    let doc_obj = project_dir(personal_dom, sk_dir, &sk_recs)
        .entries
        .into_iter()
        .find(|e| e.name.as_str() == "push_preferences.json" && e.kind == NodeKind::File)
        .expect("push_preferences.json file exists")
        .target_object;
    let doc_recs = dp_a
        .list_object_records(personal_dom, doc_obj)
        .await
        .expect("push_preferences.json records");
    let doc_proj = project_file(&doc_recs);
    let doc_bytes = match doc_proj.content() {
        space_os::projectors::FileContentView::Inline(bytes) => bytes.clone(),
        other => panic!("expected inline VersionedJson payload, got {other:?}"),
    };
    let decoded_doc = PushPreferencesDoc::decode_v1(&doc_bytes).expect("decode VersionedJson v1");
    assert!(decoded_doc.enabled());
    assert!(decoded_doc.preview_enabled());
    assert!(decoded_doc.muted_domains().contains(&team_domain_id));
    assert_eq!(decoded_doc.custom_agent_uri(), Some(invite_uri.as_str()));

    // Verify AEAD-sealed local KV bootstrap cache exists too.
    let cached_kv = dp_a
        .local_kv_get(PUSH_PREFERENCES_LOCAL_KV_KEY)
        .await
        .expect("read sealed local KV")
        .expect("push_preferences_cache_v1 populated");
    let decoded_kv = PushPreferencesDoc::decode_v1(&cached_kv).expect("decode cached KV v1");
    assert_eq!(decoded_kv, decoded_doc);

    // Verify Rust-only preview key ring excludes the muted team domain and includes Personal Space.
    let ring = host::collect_push_preview_ring_entries(node_a)
        .await
        .expect("collect_push_preview_ring_entries");
    assert!(
        !ring.iter().any(|e| e.domain == team_domain_id),
        "muted domain MUST be excluded from preview decryption ring"
    );
    assert!(
        !ring.is_empty(),
        "non-muted active domain must appear in Rust-only preview decryption ring"
    );
    // Verify client_status JSON NEVER leaks any preview AEAD key material.
    let client_status_json = dispatch_json("push_get_client_status", json!({ "nodeId": node_a }))
        .await
        .to_string();
    for entry in &ring {
        let key_hex = hex::encode(*entry.notify_aead_key);
        assert!(
            !client_status_json.contains(&key_hex),
            "HostAdminOp JSON MUST NEVER expose raw notify_aead_key"
        );
    }

    // Disabling preview clears the Rust-only preview decryption ring immediately.
    let _ = dispatch_json(
        "push_set_preferences",
        json!({ "nodeId": node_a, "previewEnabled": false }),
    )
    .await;
    let empty_ring = host::collect_push_preview_ring_entries(node_a)
        .await
        .expect("collect empty ring");
    assert!(empty_ring.is_empty());

    // Reboot Device A: sealed local KV cache hydrates PushRuntimePort immediately on unlock.
    accounts::close_accounts_workspace(root_a.clone())
        .await
        .expect("close ws_a for reboot");
    let ws_a_reboot = accounts::open_accounts_workspace(root_a.clone(), None, None, true)
        .await
        .expect("reboot ws_a");
    let AccountNodeState::Open {
        node_id: node_a_reboot,
    } = ws_a_reboot.accounts[0].node_state
    else {
        panic!("expected reopened node_a");
    };
    host::unlock_node(node_a_reboot)
        .await
        .expect("unlock rebooted node_a");
    let after_reboot = host::push_get_client_status(node_a_reboot)
        .await
        .expect("status after reboot");
    assert!(after_reboot.enabled);
    assert!(!after_reboot.preview_enabled);
    assert!(after_reboot.is_custom_agent);
    assert!(after_reboot.custom_agent_has_token);
    assert_eq!(after_reboot.muted_domain_ids, vec![team_domain_hex.clone()]);
    assert!(!PUSH_PREFERENCES_LOCAL_KV_KEY.is_empty());

    // Boot Device B of the same account on the shared hub: Personal Space sync propagates
    // encrypted `push_preferences.json` automatically to Device B!
    let ws_b_init = accounts::open_accounts_workspace(root_b.clone(), None, None, true)
        .await
        .expect("init ws_b");
    let acct_b = ws_b_init.active_account_id.clone();
    accounts::close_accounts_workspace(root_b.clone())
        .await
        .expect("close init ws_b");
    let slot_dir_b = std::path::Path::new(&root_b)
        .join("accounts")
        .join(&acct_b)
        .to_string_lossy()
        .into_owned();
    {
        let mut st = driver.state.lock().expect("lock");
        st.provisions.insert(
            slot_dir_b.clone(),
            NodeProvision {
                hub: Arc::clone(&hub),
                endpoint: ep_b,
                store: store_b,
                key_seed: [0x92; 32],
                env: Arc::clone(&env),
                pre_boot_identity: Some((user, dev_b, records)),
                live_push_runtime: None,
                live_fabric: None,
            },
        );
    }
    let ws_b = accounts::open_accounts_workspace(root_b.clone(), None, None, true)
        .await
        .expect("open ws_b");
    let AccountNodeState::Open { node_id: node_b } = ws_b.accounts[0].node_state else {
        panic!("expected open node_b");
    };
    host::unlock_node(node_b).await.expect("unlock node_b");

    // Wait briefly for Personal Space sync from Device A -> Device B to hydrate push prefs.
    let fabric_b = {
        let st = driver.state.lock().expect("lock");
        Arc::clone(
            st.provisions
                .get(&slot_dir_b)
                .and_then(|p| p.live_fabric.as_ref())
                .expect("live fabric b"),
        )
    };
    fabric_b
        .sync_with_peer(ep_a, personal_dom)
        .await
        .expect("sync Personal Space A -> B");

    let mut synced_on_b = false;
    for _ in 0..50 {
        let st_b = host::push_get_client_status(node_b)
            .await
            .expect("status b");
        if st_b.enabled && st_b.is_custom_agent && st_b.muted_domain_ids.contains(&team_domain_hex)
        {
            synced_on_b = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        synced_on_b,
        "Device B must receive encrypted push preferences via Personal Space sync"
    );

    // Verify push_issue_invite_uri rejects removed unenforced parameters (`maxMailboxes` / `expiresInMs`)
    // and omits them from the response wire shape.
    let bad_invite_err = dispatch_host_command(
        "push_issue_invite_uri",
        json!({ "nodeId": node_a_reboot, "label": "Phone", "maxMailboxes": 64 }),
        None,
    )
    .await
    .expect_err("unenforced maxMailboxes parameter must be rejected");
    assert_eq!(bad_invite_err.code, ClientErrorCode::InvalidInput);
    let good_invite = dispatch_json(
        "push_issue_invite_uri",
        json!({ "nodeId": node_a_reboot, "label": "Phone" }),
    )
    .await;
    assert!(
        good_invite["inviteUri"]
            .as_str()
            .is_some_and(|u| u.starts_with("push-invite://v1/"))
    );
    assert!(good_invite.get("maxMailboxes").is_none());
    assert!(good_invite.get("expiresInMs").is_none());

    accounts::close_accounts_workspace(root_a.clone())
        .await
        .expect("close a");
    accounts::close_accounts_workspace(root_b.clone())
        .await
        .expect("close b");
    let _ = std::fs::remove_dir_all(&root_a);
    let _ = std::fs::remove_dir_all(&root_b);
}

#[tokio::test]
async fn push_prefs_lock_released_before_trigger_client_sync_rpc() {
    let driver = driver_singleton();
    let hub = Arc::new(InMemoryNetHub::new());
    let env = Arc::new(DeterministicEnv::new(43, 1_721_000_000_000));
    let user = UserIdentity::from_seed([0x61; 32]);
    let dev = DeviceIdentity::from_seed(user.user_id(), [0x62; 32]);
    let genesis = UserControlRecordV1::sign_genesis(
        &user,
        UserControlOp::AuthorizeDevice {
            device: dev.device_id(),
            hpke_pubkey: dev.hpke_public_key(),
        },
    );

    let root = temp_test_dir("push-lock-order");
    let ws_init = accounts::open_accounts_workspace(root.clone(), None, None, true)
        .await
        .expect("init ws");
    let acct = ws_init.active_account_id.clone();
    accounts::close_accounts_workspace(root.clone())
        .await
        .expect("close init ws");

    let slot_dir = std::path::Path::new(&root)
        .join("accounts")
        .join(&acct)
        .to_string_lossy()
        .into_owned();
    {
        let mut st = driver.state.lock().expect("lock");
        st.provisions.insert(
            slot_dir.clone(),
            NodeProvision {
                hub: Arc::clone(&hub),
                endpoint: EndpointId::from_bytes([0x63; 32]),
                store: InMemoryRawStore::new(),
                key_seed: [0x64; 32],
                env: Arc::clone(&env),
                pre_boot_identity: Some((user, dev, vec![genesis])),
                live_push_runtime: None,
                live_fabric: None,
            },
        );
    }

    let ws = accounts::open_accounts_workspace(root.clone(), None, None, true)
        .await
        .expect("reopen ws");
    let AccountNodeState::Open { node_id } = ws.accounts[0].node_state else {
        panic!("expected open node");
    };
    host::unlock_node(node_id).await.expect("unlock");
    let personal_hex = match host::node_status(node_id).await.expect("status").identity {
        NodeIdentityState::Unlocked {
            personal_space_hex, ..
        } => personal_space_hex,
        other => panic!("expected unlocked identity, got {other:?}"),
    };
    let staged = host::begin_create_space(node_id, Some(personal_hex))
        .await
        .expect("begin personal");
    let _ = host::commit_create_space(node_id, staged.staging_id)
        .await
        .expect("commit personal");

    let mock_rt = {
        let st = driver.state.lock().expect("lock");
        Arc::clone(
            st.provisions
                .get(&slot_dir)
                .and_then(|p| p.live_push_runtime.as_ref())
                .expect("live push runtime"),
        )
    };
    let (entered, release) = mock_rt.arm_one_shot_sync_gate();

    // Start preference mutation; its `trigger_client_sync` RPC will block on `release`.
    let mutation_task = tokio::spawn(async move {
        host::push_set_preferences(node_id, Some(true), Some(false), None).await
    });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("trigger_client_sync must be reached");

    // While `trigger_client_sync` is blocked, `push_get_client_status` (which acquires
    // `push_prefs_lock_for`) MUST complete immediately without blocking or deadlocking!
    let status_during_rpc = tokio::time::timeout(
        Duration::from_millis(500),
        host::push_get_client_status(node_id),
    )
    .await
    .expect("push_prefs_lock_for MUST be released before awaiting trigger_client_sync")
    .expect("push_get_client_status during blocked RPC");
    assert!(status_during_rpc.enabled);

    // Concurrent second mutation must also acquire the lock cleanly without waiting on the blocked RPC.
    let second_mut = tokio::time::timeout(
        Duration::from_millis(500),
        host::push_set_preferences(node_id, Some(true), Some(true), None),
    )
    .await
    .expect("concurrent push_set_preferences MUST not block on earlier network sync")
    .expect("second mutation succeeds");
    assert!(second_mut.preview_enabled);

    release.notify_one();
    let first_mut = tokio::time::timeout(Duration::from_secs(2), mutation_task)
        .await
        .expect("first mutation join timeout")
        .expect("first mutation task join")
        .expect("first mutation succeeds");
    assert!(first_mut.enabled);

    accounts::close_accounts_workspace(root.clone())
        .await
        .expect("close ws");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn push_corrupt_and_newer_schema_docs_never_brick_open_or_unlock_and_enforce_recovery_boundary()
 {
    let driver = driver_singleton();
    let hub = Arc::new(InMemoryNetHub::new());
    let env = Arc::new(DeterministicEnv::new(44, 1_722_000_000_000));
    let user = UserIdentity::from_seed([0x51; 32]);
    let dev = DeviceIdentity::from_seed(user.user_id(), [0x52; 32]);
    let genesis = UserControlRecordV1::sign_genesis(
        &user,
        UserControlOp::AuthorizeDevice {
            device: dev.device_id(),
            hpke_pubkey: dev.hpke_public_key(),
        },
    );

    let root = temp_test_dir("push-corrupt-future");
    let store = InMemoryRawStore::new();
    let ws_init = accounts::open_accounts_workspace(root.clone(), None, None, true)
        .await
        .expect("init ws");
    let acct = ws_init.active_account_id.clone();
    accounts::close_accounts_workspace(root.clone())
        .await
        .expect("close init ws");

    let slot_dir = std::path::Path::new(&root)
        .join("accounts")
        .join(&acct)
        .to_string_lossy()
        .into_owned();
    {
        let mut st = driver.state.lock().expect("lock");
        st.provisions.insert(
            slot_dir.clone(),
            NodeProvision {
                hub: Arc::clone(&hub),
                endpoint: EndpointId::from_bytes([0x53; 32]),
                store,
                key_seed: [0x54; 32],
                env: Arc::clone(&env),
                pre_boot_identity: Some((user, dev, vec![genesis])),
                live_push_runtime: None,
                live_fabric: None,
            },
        );
    }

    let ws = accounts::open_accounts_workspace(root.clone(), None, None, true)
        .await
        .expect("open ws");
    let AccountNodeState::Open { node_id } = ws.accounts[0].node_state else {
        panic!("expected open node");
    };
    host::unlock_node(node_id).await.expect("unlock");
    let personal_hex = match host::node_status(node_id).await.expect("status").identity {
        NodeIdentityState::Unlocked {
            personal_space_hex, ..
        } => personal_space_hex,
        other => panic!("expected unlocked identity, got {other:?}"),
    };
    let staged = host::begin_create_space(node_id, Some(personal_hex.clone()))
        .await
        .expect("begin personal");
    let _ = host::commit_create_space(node_id, staged.staging_id)
        .await
        .expect("commit personal");

    // Materialize `/.spacekernel/push_preferences.json` cleanly first.
    let _ = host::push_set_preferences(node_id, Some(true), Some(true), None)
        .await
        .expect("seed push preferences");

    let personal_space_id = SpaceId::from_bytes(
        hex::decode(&personal_hex)
            .expect("personal hex")
            .try_into()
            .expect("32 bytes"),
    );
    let personal_dom = personal_space_id.default_domain();

    let locate_doc_obj = |dp: Arc<dyn FabricDataPlane>| async move {
        let root_obj = dp
            .domain_info(personal_dom)
            .await
            .expect("domain info")
            .expect("personal domain exists")
            .domain_roots[0];
        let root_recs = dp
            .list_object_records(personal_dom, root_obj)
            .await
            .expect("root records");
        let sk_dir = project_dir(personal_dom, root_obj, &root_recs)
            .entries
            .into_iter()
            .find(|e| e.name.as_str() == ".spacekernel" && e.kind == NodeKind::Dir)
            .expect(".spacekernel exists")
            .target_object;
        let sk_recs = dp
            .list_object_records(personal_dom, sk_dir)
            .await
            .expect("sk records");
        project_dir(personal_dom, sk_dir, &sk_recs)
            .entries
            .into_iter()
            .find(|e| e.name.as_str() == "push_preferences.json" && e.kind == NodeKind::File)
            .expect("push_preferences.json exists")
            .target_object
    };

    // 1. Corrupt `/.spacekernel/push_preferences.json` directly via FabricDataPlane.
    let fabric_1 = {
        let st = driver.state.lock().expect("lock");
        Arc::clone(
            st.provisions
                .get(&slot_dir)
                .and_then(|p| p.live_fabric.as_ref())
                .expect("live fabric 1"),
        )
    };
    let dp_1: Arc<dyn FabricDataPlane> = Arc::clone(&fabric_1) as Arc<dyn FabricDataPlane>;
    let doc_obj = locate_doc_obj(Arc::clone(&dp_1)).await;
    let existing_recs = dp_1
        .list_object_records(personal_dom, doc_obj)
        .await
        .expect("doc recs");
    let tips = project_file(&existing_recs).tips().to_vec();
    let _ = dp_1
        .append_record(AppendRecordRequest {
            domain: personal_dom,
            object: doc_obj,
            parents: BoundedCanonicalSet::try_new(tips).expect("tips"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(b"{corrupt-not-valid-json".to_vec()).expect("inline"),
            ),
            retained_refs: BoundedCanonicalSet::empty(),
        })
        .await
        .expect("plant corrupt push_preferences.json");

    // Reopen & unlock MUST SUCCEED (account never bricked!), keeping push fail-closed disabled.
    accounts::close_accounts_workspace(root.clone())
        .await
        .expect("close before corrupt reboot");
    let ws_corrupt = accounts::open_accounts_workspace(root.clone(), None, None, true)
        .await
        .expect("open_accounts_workspace MUST NOT brick on corrupt push_preferences.json");
    let AccountNodeState::Open {
        node_id: node_corrupt,
    } = ws_corrupt.accounts[0].node_state
    else {
        panic!("expected reopened node_corrupt");
    };
    host::unlock_node(node_corrupt)
        .await
        .expect("unlock_node MUST NOT brick on corrupt push_preferences.json");

    let corrupt_status = host::push_get_client_status(node_corrupt)
        .await
        .expect("push_get_client_status reports corrupt fault");
    assert!(!corrupt_status.enabled);
    assert!(!corrupt_status.preview_enabled);
    assert_eq!(
        corrupt_status.registration_state,
        PushRegistrationStateKind::Error
    );
    assert!(
        corrupt_status
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("StorageCorrupt")),
        "expected corrupt fault detail in last_error, got {:?}",
        corrupt_status.last_error
    );
    assert!(
        host::collect_push_preview_ring_entries(node_corrupt)
            .await
            .expect("ring on corrupt")
            .is_empty(),
        "preview decryption ring MUST stay empty when push preferences are corrupt"
    );

    // Explicit recovery via `push_clear_custom_agent` resets corrupt doc to a clean v1 default.
    let recovered = host::push_clear_custom_agent(node_corrupt)
        .await
        .expect("push_clear_custom_agent recovers corrupt push preferences");
    assert!(recovered.last_error.is_none());
    let re_enabled = host::push_set_preferences(node_corrupt, Some(true), Some(true), None)
        .await
        .expect("push_set_preferences succeeds after recovery");
    assert!(re_enabled.enabled);
    assert!(re_enabled.preview_enabled);

    // 2. Plant a future-schema document (`schema_version: 2`) at `/.spacekernel/push_preferences.json`.
    let fabric_2 = {
        let st = driver.state.lock().expect("lock");
        Arc::clone(
            st.provisions
                .get(&slot_dir)
                .and_then(|p| p.live_fabric.as_ref())
                .expect("live fabric 2"),
        )
    };
    let dp_2: Arc<dyn FabricDataPlane> = Arc::clone(&fabric_2) as Arc<dyn FabricDataPlane>;
    let doc_obj_2 = locate_doc_obj(Arc::clone(&dp_2)).await;
    let existing_recs_2 = dp_2
        .list_object_records(personal_dom, doc_obj_2)
        .await
        .expect("doc recs 2");
    let tips_2 = project_file(&existing_recs_2).tips().to_vec();
    let future_schema_bytes = br#"{"schema_version":2,"enabled":true,"preview_enabled":true}"#;
    let _ = dp_2
        .append_record(AppendRecordRequest {
            domain: personal_dom,
            object: doc_obj_2,
            parents: BoundedCanonicalSet::try_new(tips_2).expect("tips 2"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(future_schema_bytes.to_vec()).expect("inline future"),
            ),
            retained_refs: BoundedCanonicalSet::empty(),
        })
        .await
        .expect("plant newer-schema push_preferences.json");

    // Reopen & unlock MUST STILL SUCCEED, keeping push fail-closed disabled.
    accounts::close_accounts_workspace(root.clone())
        .await
        .expect("close before newer-schema reboot");
    let ws_newer = accounts::open_accounts_workspace(root.clone(), None, None, true)
        .await
        .expect("open_accounts_workspace MUST NOT brick on newer-schema push_preferences.json");
    let AccountNodeState::Open {
        node_id: node_newer,
    } = ws_newer.accounts[0].node_state
    else {
        panic!("expected reopened node_newer");
    };
    host::unlock_node(node_newer)
        .await
        .expect("unlock_node MUST NOT brick on newer-schema push_preferences.json");

    let newer_status = host::push_get_client_status(node_newer)
        .await
        .expect("push_get_client_status reports newer-schema fault");
    assert!(!newer_status.enabled);
    assert!(!newer_status.preview_enabled);
    assert_eq!(
        newer_status.registration_state,
        PushRegistrationStateKind::Error
    );
    assert!(
        newer_status
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("StorageVersionTooNew")),
        "expected newer-schema fault detail in last_error, got {:?}",
        newer_status.last_error
    );

    // Every mutation MUST refuse `StorageVersionTooNew` and NEVER overwrite the newer-schema doc!
    assert_eq!(
        host::push_clear_custom_agent(node_newer)
            .await
            .expect_err("clear_custom_agent must refuse newer schema")
            .code,
        ClientErrorCode::StorageVersionTooNew
    );
    assert_eq!(
        host::push_set_preferences(node_newer, Some(false), None, None)
            .await
            .expect_err("set_preferences must refuse newer schema")
            .code,
        ClientErrorCode::StorageVersionTooNew
    );
    let dummy_invite = encode_test_push_invite_uri(
        EndpointId::from_bytes([0xE9; 32]),
        Some("Blocked Agent"),
        [0xBB; 16],
        [0xCC; 32],
    );
    assert_eq!(
        host::push_set_custom_agent(node_newer, dummy_invite)
            .await
            .expect_err("set_custom_agent must refuse newer schema")
            .code,
        ClientErrorCode::StorageVersionTooNew
    );
    assert_eq!(
        host::push_set_muted_domain(node_newer, personal_hex.clone(), true)
            .await
            .expect_err("set_muted_domain must refuse newer schema")
            .code,
        ClientErrorCode::StorageVersionTooNew
    );

    // Confirm underlying Personal Space file bytes are untouched (still schema_version: 2).
    let fabric_3 = {
        let st = driver.state.lock().expect("lock");
        Arc::clone(
            st.provisions
                .get(&slot_dir)
                .and_then(|p| p.live_fabric.as_ref())
                .expect("live fabric 3"),
        )
    };
    let dp_3: Arc<dyn FabricDataPlane> = Arc::clone(&fabric_3) as Arc<dyn FabricDataPlane>;
    let final_recs = dp_3
        .list_object_records(personal_dom, doc_obj_2)
        .await
        .expect("final doc recs");
    let final_proj = project_file(&final_recs);
    let final_bytes = match final_proj.content() {
        space_os::projectors::FileContentView::Inline(bytes) => bytes.clone(),
        other => panic!("expected inline bytes, got {other:?}"),
    };
    assert_eq!(
        final_bytes.as_slice(),
        future_schema_bytes,
        "newer-schema push_preferences.json MUST remain untouched on disk"
    );

    accounts::close_accounts_workspace(root.clone())
        .await
        .expect("close ws");
    let _ = std::fs::remove_dir_all(&root);
}
