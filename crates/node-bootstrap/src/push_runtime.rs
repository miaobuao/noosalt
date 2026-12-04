//! Composition-root bridge implementing `space_os::runtime_services::PushRuntimePort`
//! over `blind_push::PushClientComponent` (all targets) and `blind_push::BlindPushAgentComponent`
//! (desktop/CLI only).

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
use blind_push::{
    BlindPushAgentComponent, MAX_PUSH_ALLOWED_RULES, PushAgentMode, PushAgentPolicy,
    PushTargetRule, default_public_push_rules, is_valid_vapid_subject,
};
use blind_push::{
    MAX_PUSH_AGENT_ADDR_BYTES, MAX_PUSH_AGENT_ADDRS, PUSH_AGENT_URI_PREFIX, PUSH_INVITE_URI_PREFIX,
    PrivatePushAgentInvite, PublicPushAgentRecord, PushClientComponent, PushClientStatus,
    PushDeliveryTargetV1,
};
use driver_iroh::DirectoryPushAgentEntry;
#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
use peer_fabric::BlindAccessTokenScope;
use peer_fabric::{
    BlindAdmissionCredentialV1, BlindCipherEnvelopeV1, FabricFuture, FabricNode, is_non_public_ip,
    normalize_ip,
};
#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
use space_os::runtime_services::model::{
    MAX_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT, MIN_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT,
};
use space_os::runtime_services::{
    ClientError, ClientErrorCode, DirectoryPushAgentSummary, IssuedPushInviteInfo,
    NetworkPreferences, PushAgentModeKind, PushAgentPublicStatusInfo, PushClientRuntimeConfig,
    PushClientStatusInfo, PushDeviceTargetInput, PushPreviewRingEntry, PushRegistrationStateKind,
    PushRuntimePort,
};
use url::{Host, Url};
use zeroize::Zeroizing;

pub(crate) fn should_use_directory_push_agents(network: &NetworkPreferences) -> bool {
    !network.blind_dedicated_only
}

pub(crate) fn parse_directory_push_agents(
    entries: &[DirectoryPushAgentEntry],
) -> Vec<PublicPushAgentRecord> {
    entries
        .iter()
        .filter_map(|entry| {
            PublicPushAgentRecord::new(
                entry.endpoint(),
                entry.addrs().to_vec(),
                *entry.vapid_public_key(),
                entry.label().map(str::to_owned),
            )
            .ok()
        })
        .collect()
}

#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
pub(crate) fn build_push_agent_policy(
    network: &NetworkPreferences,
) -> Result<PushAgentPolicy, ClientError> {
    let mode = match network.push_agent_mode {
        PushAgentModeKind::Off => PushAgentMode::Off,
        PushAgentModeKind::Private => PushAgentMode::Private,
        PushAgentModeKind::Public => PushAgentMode::Public,
    };
    let allowed_rules = if network.push_agent_allowed_rules.is_empty() {
        default_public_push_rules()
    } else {
        if network.push_agent_allowed_rules.len() > MAX_PUSH_ALLOWED_RULES {
            return Err(ClientError::invalid_input(format!(
                "push_agent_allowed_rules exceeds maximum of {MAX_PUSH_ALLOWED_RULES} rules"
            )));
        }
        let mut parsed = Vec::with_capacity(network.push_agent_allowed_rules.len());
        for raw in &network.push_agent_allowed_rules {
            let rule = PushTargetRule::parse(raw).map_err(|e| {
                ClientError::invalid_input(format!(
                    "invalid push_agent_allowed_rules entry '{raw}': {e:?}"
                ))
            })?;
            parsed.push(rule);
        }
        parsed
    };
    if !is_valid_vapid_subject(&network.push_agent_vapid_subject) {
        return Err(ClientError::invalid_input(
            "invalid push_agent_vapid_subject: must be a valid mailto:... or https://... URI",
        ));
    }
    let vapid_subject = network.push_agent_vapid_subject.clone();
    let max_mailboxes_per_client = network.push_agent_max_mailboxes_per_client.clamp(
        MIN_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT,
        MAX_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT,
    );
    let allow_private_lan_targets =
        mode == PushAgentMode::Private && network.push_agent_allow_private_lan_targets;
    let mut base = match mode {
        PushAgentMode::Off => PushAgentPolicy::off(),
        PushAgentMode::Private => PushAgentPolicy::private_default(vapid_subject.clone()),
        PushAgentMode::Public => PushAgentPolicy::public_default(vapid_subject.clone()),
    };
    base.allowed_rules = allowed_rules;
    base.max_mailboxes_per_client = max_mailboxes_per_client;
    base.allow_preview_forwarding = network.push_agent_allow_preview_forwarding;
    base.allow_private_lan_targets = allow_private_lan_targets;
    base.vapid_subject = vapid_subject;
    base.validate()
        .map_err(|e| ClientError::invalid_input(format!("invalid push agent policy: {e:?}")))?;
    Ok(base)
}

#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
fn map_agent_mode_to_kind(mode: PushAgentMode) -> PushAgentModeKind {
    match mode {
        PushAgentMode::Off => PushAgentModeKind::Off,
        PushAgentMode::Private => PushAgentModeKind::Private,
        PushAgentMode::Public => PushAgentModeKind::Public,
    }
}

pub(crate) fn is_public_push_relay_url(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > MAX_PUSH_AGENT_ADDR_BYTES
        || !raw.is_ascii()
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return false;
    }
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    if !matches!(parsed.scheme(), "https" | "http") {
        return false;
    }
    if parsed.port() == Some(0) {
        return false;
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    let Some(host) = parsed.host() else {
        return false;
    };
    match host {
        Host::Ipv4(v4) => !is_non_public_ip(normalize_ip(IpAddr::V4(v4))),
        Host::Ipv6(v6) => !is_non_public_ip(normalize_ip(IpAddr::V6(v6))),
        Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if lower.is_empty()
                || !lower.contains('.')
                || lower == "localhost"
                || lower.ends_with(".localhost")
                || lower == "local"
                || lower.ends_with(".local")
                || lower == "internal"
                || lower.ends_with(".internal")
                || lower == "home.arpa"
                || lower.ends_with(".home.arpa")
            {
                return false;
            }
            if let Ok(ip) = lower.parse::<IpAddr>() {
                return !is_non_public_ip(normalize_ip(ip));
            }
            true
        }
    }
}

pub(crate) fn sanitize_public_push_addrs(addrs: &[String]) -> Vec<String> {
    let mut public = Vec::new();
    let mut loopback = Vec::new();
    for raw in addrs {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_PUSH_AGENT_ADDR_BYTES
            || !trimmed.is_ascii()
            || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            continue;
        }
        if let Ok(sock) = trimmed.parse::<SocketAddr>() {
            if sock.port() == 0 {
                continue;
            }
            let norm_ip = normalize_ip(sock.ip());
            if !is_non_public_ip(norm_ip) {
                if !public.iter().any(|s| s == trimmed) {
                    public.push(trimmed.to_owned());
                }
            } else if norm_ip.is_loopback() && !loopback.iter().any(|s| s == trimmed) {
                loopback.push(trimmed.to_owned());
            }
        } else if is_public_push_relay_url(trimmed) && !public.iter().any(|s| s == trimmed) {
            public.push(trimmed.to_owned());
        }
    }
    let mut chosen = if !public.is_empty() { public } else { loopback };
    chosen.truncate(MAX_PUSH_AGENT_ADDRS);
    chosen
}

fn decode_fixed_hex_or_b64url<const N: usize>(
    raw: &str,
    field: &str,
) -> Result<[u8; N], ClientError> {
    let trimmed = raw.trim();
    if trimmed.len() == N * 2
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(bytes) = hex::decode(trimmed)
        && let Ok(arr) = bytes.try_into()
    {
        return Ok(arr);
    }
    for decoded in [
        URL_SAFE_NO_PAD.decode(trimmed),
        URL_SAFE.decode(trimmed),
        STANDARD.decode(trimmed),
    ]
    .into_iter()
    .flatten()
    {
        if let Ok(arr) = decoded.try_into() {
            return Ok(arr);
        }
    }
    Err(ClientError::invalid_input(format!(
        "{field} must be {N} bytes encoded as hex or base64url"
    )))
}

fn parse_custom_agent_uri(raw: &str) -> Result<PrivatePushAgentInvite, ClientError> {
    let trimmed = raw.trim();
    if trimmed.starts_with(PUSH_INVITE_URI_PREFIX) {
        return PrivatePushAgentInvite::from_invite_uri(trimmed)
            .map_err(|e| ClientError::invalid_input(format!("invalid push-invite URI: {e:?}")));
    }
    if trimmed.starts_with(PUSH_AGENT_URI_PREFIX) {
        let agent = PublicPushAgentRecord::from_public_uri(trimmed)
            .map_err(|e| ClientError::invalid_input(format!("invalid push-agent URI: {e:?}")))?;
        return Ok(PrivatePushAgentInvite { agent, token: None });
    }
    Err(ClientError::invalid_input(
        "custom push agent URI must start with push-invite://v1/ or push-agent://v1/",
    ))
}

pub(crate) struct BootstrapPushRuntimePort {
    fabric: Arc<FabricNode>,
    #[cfg(all(
        not(target_arch = "wasm32"),
        not(target_os = "android"),
        not(target_os = "ios")
    ))]
    agent: Arc<BlindPushAgentComponent>,
    client: Arc<PushClientComponent>,
    shared_directory_push_agents: Arc<RwLock<Vec<PublicPushAgentRecord>>>,
    shared_network_prefs: Arc<RwLock<NetworkPreferences>>,
}

impl BootstrapPushRuntimePort {
    #[cfg(all(
        not(target_arch = "wasm32"),
        not(target_os = "android"),
        not(target_os = "ios")
    ))]
    pub(crate) fn new_native(
        fabric: Arc<FabricNode>,
        agent: Arc<BlindPushAgentComponent>,
        client: Arc<PushClientComponent>,
        shared_directory_push_agents: Arc<RwLock<Vec<PublicPushAgentRecord>>>,
        shared_network_prefs: Arc<RwLock<NetworkPreferences>>,
    ) -> Self {
        Self {
            fabric,
            agent,
            client,
            shared_directory_push_agents,
            shared_network_prefs,
        }
    }

    #[cfg(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))]
    pub(crate) fn new_client_only(
        fabric: Arc<FabricNode>,
        client: Arc<PushClientComponent>,
        shared_directory_push_agents: Arc<RwLock<Vec<PublicPushAgentRecord>>>,
        shared_network_prefs: Arc<RwLock<NetworkPreferences>>,
    ) -> Self {
        Self {
            fabric,
            client,
            shared_directory_push_agents,
            shared_network_prefs,
        }
    }

    fn current_directory_agents_for_client(&self) -> Vec<PublicPushAgentRecord> {
        let dedicated_only = self
            .shared_network_prefs
            .read()
            .map(|g| g.blind_dedicated_only)
            .unwrap_or(false)
            || self.fabric.blind_client_routing_policy().dedicated_only;
        if dedicated_only {
            return Vec::new();
        }
        self.shared_directory_push_agents
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn build_client_status_sync(&self) -> PushClientStatusInfo {
        let cfg = self.client.config();
        let st = self.client.status();
        let dir_agents = self
            .shared_directory_push_agents
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let directory_summaries: Vec<DirectoryPushAgentSummary> = dir_agents
            .iter()
            .map(|rec| DirectoryPushAgentSummary {
                endpoint_hex: hex::encode(rec.endpoint().as_bytes()),
                addrs: rec.addrs().to_vec(),
                vapid_public_key_hex: hex::encode(rec.vapid_public_key()),
                label: rec.label().map(str::to_owned),
            })
            .collect();

        let (active_record, is_custom_agent, custom_agent_has_token) =
            if let Some(ref custom) = cfg.custom_agent {
                (Some(custom.agent.clone()), true, custom.token.is_some())
            } else if !self.fabric.blind_client_routing_policy().dedicated_only {
                (cfg.public_directory_agents.first().cloned(), false, false)
            } else {
                (None, false, false)
            };

        let (
            registration_state,
            accepted_mailbox_count,
            truncated_count,
            lease_expires_at_wall_ms,
            last_error,
            status_endpoint_hex,
            status_vapid_hex,
        ) = match st {
            PushClientStatus::Disabled => (
                PushRegistrationStateKind::Idle,
                0,
                0,
                None,
                None,
                None,
                None,
            ),
            PushClientStatus::Unconfigured => (
                PushRegistrationStateKind::Unconfigured,
                0,
                0,
                None,
                None,
                None,
                None,
            ),
            PushClientStatus::BlockedByDedicatedOnly => (
                PushRegistrationStateKind::Error,
                0,
                0,
                None,
                Some("public directory push agents blocked by dedicated-only policy".to_owned()),
                None,
                None,
            ),
            PushClientStatus::Registered {
                agent_endpoint,
                vapid_public_key,
                lease_expires_at_wall_ms,
                accepted_mailbox_count,
                truncated_count,
                ..
            } => (
                PushRegistrationStateKind::Registered,
                accepted_mailbox_count,
                truncated_count,
                Some(lease_expires_at_wall_ms),
                None,
                Some(hex::encode(agent_endpoint.as_bytes())),
                Some(hex::encode(vapid_public_key)),
            ),
            PushClientStatus::Unregistered { agent_endpoint, .. } => (
                PushRegistrationStateKind::Idle,
                0,
                0,
                None,
                None,
                Some(hex::encode(agent_endpoint.as_bytes())),
                None,
            ),
            PushClientStatus::Rejected {
                agent_endpoint,
                reason,
            } => (
                PushRegistrationStateKind::Rejected,
                0,
                0,
                None,
                Some(format!("{reason:?}")),
                Some(hex::encode(agent_endpoint.as_bytes())),
                None,
            ),
            PushClientStatus::VapidMismatch { agent_endpoint } => (
                PushRegistrationStateKind::Error,
                0,
                0,
                None,
                Some("push agent VAPID public key mismatch".to_owned()),
                Some(hex::encode(agent_endpoint.as_bytes())),
                None,
            ),
            PushClientStatus::Failed {
                agent_endpoint,
                message,
            } => (
                PushRegistrationStateKind::Error,
                0,
                0,
                None,
                Some(message),
                Some(hex::encode(agent_endpoint.as_bytes())),
                None,
            ),
        };

        let active_agent_endpoint_hex = active_record
            .as_ref()
            .map(|r| hex::encode(r.endpoint().as_bytes()))
            .or(status_endpoint_hex);
        let active_agent_label = active_record
            .as_ref()
            .and_then(|r| r.label().map(str::to_owned));
        let active_agent_vapid_public_key_hex = active_record
            .as_ref()
            .map(|r| hex::encode(r.vapid_public_key()))
            .or(status_vapid_hex);

        PushClientStatusInfo {
            enabled: cfg.enabled,
            preview_enabled: cfg.preview_enabled,
            active_agent_endpoint_hex,
            active_agent_label,
            active_agent_vapid_public_key_hex,
            is_custom_agent,
            custom_agent_has_token,
            has_device_subscription: cfg.delivery_target.is_some(),
            registration_state,
            accepted_mailbox_count,
            truncated_count,
            lease_expires_at_wall_ms,
            last_error,
            directory_agents_count: directory_summaries.len(),
            directory_agents: directory_summaries,
            muted_domain_ids: cfg
                .muted_domains
                .iter()
                .map(|d| hex::encode(d.as_bytes()))
                .collect(),
            include_personal_on_third_party: cfg.allow_personal_on_third_party,
        }
    }

    fn is_third_party_active_agent(&self) -> bool {
        let cfg = self.client.config();
        let Some(custom) = cfg.custom_agent else {
            return true;
        };
        let target_ep = custom.agent.endpoint();
        if target_ep == self.fabric.endpoint_id() {
            return false;
        }
        let (cred, _) = self
            .fabric
            .build_blind_admission_credential_for_target(target_ep, [0u8; 32], [0u8; 32], None);
        !matches!(cred, BlindAdmissionCredentialV1::AccountDevice(_))
    }
}

impl PushRuntimePort for BootstrapPushRuntimePort {
    fn agent_public_status(
        &self,
    ) -> FabricFuture<'_, Result<PushAgentPublicStatusInfo, ClientError>> {
        Box::pin(async move {
            let endpoint = self.fabric.endpoint_id();
            let raw_addrs = self.fabric.local_node().raw_net().local_addrs();
            let sanitized_addrs = sanitize_public_push_addrs(&raw_addrs);
            #[cfg(all(
                not(target_arch = "wasm32"),
                not(target_os = "android"),
                not(target_os = "ios")
            ))]
            {
                let policy = self.agent.policy();
                let stats = self.agent.stats();
                let vapid_pk = self.agent.vapid_public_key();
                let public_uri = if policy.mode != PushAgentMode::Off
                    && let Some(pk) = vapid_pk
                {
                    PublicPushAgentRecord::new(endpoint, sanitized_addrs.clone(), pk, None)
                        .ok()
                        .map(|r| r.to_public_uri())
                } else {
                    None
                };
                Ok(PushAgentPublicStatusInfo {
                    mode: map_agent_mode_to_kind(policy.mode),
                    endpoint_hex: hex::encode(endpoint.as_bytes()),
                    addrs: sanitized_addrs,
                    vapid_public_key_hex: vapid_pk.map(hex::encode),
                    public_uri,
                    allowed_rules: policy
                        .allowed_rules
                        .iter()
                        .map(PushTargetRule::to_rule_string)
                        .collect(),
                    max_mailboxes_per_client: policy.effective_max_mailboxes_per_client(),
                    allow_preview_forwarding: policy.allow_preview_forwarding,
                    allow_private_lan_targets: policy.effective_allow_private_lan_targets(),
                    active_registrations: self.agent.active_registration_count(),
                    active_watched_mailboxes: self.agent.active_unique_mailbox_count(),
                    delivered_count: stats.delivered_count,
                    vapid_auth_rejected_count: stats.vapid_auth_rejected_count,
                    platform_supported: true,
                })
            }
            #[cfg(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))]
            {
                Ok(PushAgentPublicStatusInfo {
                    mode: PushAgentModeKind::Off,
                    endpoint_hex: hex::encode(endpoint.as_bytes()),
                    addrs: sanitized_addrs,
                    vapid_public_key_hex: None,
                    public_uri: None,
                    allowed_rules: Vec::new(),
                    max_mailboxes_per_client: 0,
                    allow_preview_forwarding: false,
                    allow_private_lan_targets: false,
                    active_registrations: 0,
                    active_watched_mailboxes: 0,
                    delivered_count: 0,
                    vapid_auth_rejected_count: 0,
                    platform_supported: false,
                })
            }
        })
    }

    fn issue_private_invite_uri(
        &self,
        label: String,
    ) -> FabricFuture<'_, Result<IssuedPushInviteInfo, ClientError>> {
        Box::pin(async move {
            #[cfg(all(
                not(target_arch = "wasm32"),
                not(target_os = "android"),
                not(target_os = "ios")
            ))]
            {
                let policy = self.agent.policy();
                if policy.mode == PushAgentMode::Off {
                    return Err(ClientError::invalid_input(
                        "push agent must be enabled (private or public) before issuing an invite URI",
                    ));
                }
                if self.agent.vapid_public_key().is_none() {
                    self.agent
                        .sync_after_unlock()
                        .await
                        .map_err(|e| ClientError::internal(format!("sync push agent: {e}")))?;
                }
                let vapid_pk = self.agent.vapid_public_key().ok_or_else(|| {
                    ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "node must be unlocked before issuing a push invite URI",
                    )
                })?;
                let issued = self
                    .fabric
                    .create_scoped_blind_access_token(label, None, BlindAccessTokenScope::PushAgent)
                    .await
                    .map_err(|e| ClientError::from_fabric("issue push agent access token", &e))?;
                let endpoint = self.fabric.endpoint_id();
                let addrs =
                    sanitize_public_push_addrs(&self.fabric.local_node().raw_net().local_addrs());
                let record = PublicPushAgentRecord::new(
                    endpoint,
                    addrs.clone(),
                    vapid_pk,
                    Some(issued.info.label.clone()),
                )
                .or_else(|_| PublicPushAgentRecord::new(endpoint, addrs, vapid_pk, None))
                .map_err(|e| {
                    ClientError::internal(format!("build push agent public record: {e:?}"))
                })?;
                let invite = PrivatePushAgentInvite {
                    agent: record,
                    token: Some(issued.token),
                };
                Ok(IssuedPushInviteInfo {
                    token_id_hex: hex::encode(issued.info.token_id),
                    label: issued.info.label,
                    invite_uri: invite.to_invite_uri(),
                    vapid_public_key_hex: hex::encode(vapid_pk),
                    created_at_ms: issued.info.created_at_ms,
                })
            }
            #[cfg(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))]
            {
                let _ = label;
                Err(ClientError::new(
                    ClientErrorCode::Unsupported,
                    "push agent hosting is not supported on this platform",
                ))
            }
        })
    }

    fn client_status(&self) -> FabricFuture<'_, Result<PushClientStatusInfo, ClientError>> {
        Box::pin(async move { Ok(self.build_client_status_sync()) })
    }

    fn apply_client_preferences(
        &self,
        prefs: PushClientRuntimeConfig,
    ) -> FabricFuture<'_, Result<(), ClientError>> {
        Box::pin(async move {
            let custom_agent = prefs
                .custom_agent_uri
                .as_deref()
                .map(parse_custom_agent_uri)
                .transpose()?;
            let dir_agents = self.current_directory_agents_for_client();
            self.client.update_config(|cfg| {
                cfg.enabled = prefs.enabled;
                cfg.preview_enabled = prefs.preview_enabled;
                cfg.allow_personal_on_third_party = prefs.include_personal_on_third_party;
                cfg.muted_domains = prefs.muted_domains;
                cfg.custom_agent = custom_agent;
                cfg.public_directory_agents = dir_agents;
            });
            Ok(())
        })
    }

    fn update_device_subscription(
        &self,
        target: Option<PushDeviceTargetInput>,
    ) -> FabricFuture<'_, Result<PushClientStatusInfo, ClientError>> {
        Box::pin(async move {
            match target {
                Some(input) => {
                    let p256dh: [u8; 65] = decode_fixed_hex_or_b64url(&input.p256dh, "p256dh")?;
                    let auth: [u8; 16] = decode_fixed_hex_or_b64url(&input.auth, "auth")?;
                    let wire_target = PushDeliveryTargetV1 {
                        endpoint: input.endpoint.trim().to_owned(),
                        p256dh,
                        auth,
                        use_vapid: input.use_vapid,
                    };
                    wire_target.validate().map_err(|e| {
                        ClientError::invalid_input(format!(
                            "invalid push device subscription: {e:?}"
                        ))
                    })?;

                    let dir_agents = self.current_directory_agents_for_client();
                    self.client.update_config(|cfg| {
                        cfg.delivery_target = Some(wire_target);
                        cfg.public_directory_agents = dir_agents;
                    });
                }
                None => {
                    self.client.update_config(|cfg| {
                        cfg.delivery_target = None;
                    });
                }
            }
            // Single `rpc_gate`-serialized reconciliation handles both live registration and
            // best-effort unregister on cleared/disabled subscriptions against current config.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "registration or unregister outcome is surfaced via client_status()"
            )]
            let _ = self.client.sync_registration().await;
            Ok(self.build_client_status_sync())
        })
    }

    fn trigger_client_sync(&self) -> FabricFuture<'_, Result<PushClientStatusInfo, ClientError>> {
        Box::pin(async move {
            self.client
                .set_directory_agents(self.current_directory_agents_for_client());
            // Single `rpc_gate`-serialized reconciliation reads live config inside the gate and
            // automatically unregisters any previous agent when disabled, unsubscribed, switched,
            // or blocked by `dedicated_only`.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "sync outcome is recorded in PushClientComponent::status()"
            )]
            let _ = self.client.sync_registration().await;
            Ok(self.build_client_status_sync())
        })
    }

    fn on_node_unlocked(&self) -> FabricFuture<'_, Result<(), ClientError>> {
        Box::pin(async move {
            #[cfg(all(
                not(target_arch = "wasm32"),
                not(target_os = "android"),
                not(target_os = "ios")
            ))]
            {
                if let Err(err) = self.agent.sync_after_unlock().await {
                    return Err(ClientError::internal(format!(
                        "sync push agent after unlock: {err}"
                    )));
                }
            }
            let cfg = self.client.config();
            if cfg.enabled && cfg.delivery_target.is_some() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort push client registration sync after node unlock"
                )]
                let _ = self.client.sync_registration().await;
            }
            Ok(())
        })
    }

    fn collect_preview_ring_entries(
        &self,
    ) -> FabricFuture<'_, Result<Vec<PushPreviewRingEntry>, ClientError>> {
        Box::pin(async move {
            let cfg = self.client.config();
            if !cfg.enabled || !cfg.preview_enabled {
                return Ok(Vec::new());
            }
            let is_third_party = self.is_third_party_active_agent();
            let watches = self
                .fabric
                .list_active_domain_notify_watches()
                .map_err(|e| ClientError::from_fabric("list active domain notify watches", &e))?;
            let mut out = Vec::new();
            for entry in watches {
                if cfg.muted_domains.contains(&entry.domain)
                    || cfg.muted_domains.contains(&entry.parent_domain)
                {
                    continue;
                }
                if is_third_party && entry.is_personal && !cfg.allow_personal_on_third_party {
                    continue;
                }
                let mailbox_id = entry.notify_watch.mailbox_id();
                let envelope_aad = BlindCipherEnvelopeV1::aead_aad(
                    mailbox_id,
                    entry.notify_watch.write_vk(),
                    entry.notify_watch.read_vk(),
                );
                out.push(PushPreviewRingEntry {
                    domain: entry.domain,
                    mailbox_id: *mailbox_id.as_bytes(),
                    notify_aead_key: Zeroizing::new(*entry.notify_aead_key.expose_secret()),
                    envelope_aad,
                });
            }
            Ok(out)
        })
    }
}
