//! Built-in `/srv` kernel notification hint capability (`kernel.notifications.hint@1`).
//!
//! Shared identically by built-in apps and third-party user apps with zero privileged bypasses:
//! - Requires explicit `srv:connect:kernel.notifications.hint@1` grant.
//! - Requires writable mount access to the target `domainId` AND active editor/manager/owner role
//!   for the local user in that domain.
//! - Automatically skips the local sender's own `UserId`, deduplicates recipients, verifies
//!   every target recipient is an active member of `domainId`, bounds per-call fanout (`<= 64`),
//!   strictly validates `routeRef`, clamps text fields into canonical `NotificationHintV1` CBOR,
//!   and deposits per-recipient encrypted hints concurrently with bounded parallelism.

use std::collections::BTreeSet;
use std::sync::Arc;

use blind_push::{HintKind, NotificationHintV1, validate_route_ref};
use n0_future::join_all;
use peer_fabric::{DropTtlMs, FabricDataPlane, Role, UserId};
use serde::{Deserialize, Serialize};

use super::wire::ServiceConnectionRecord;
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::kernel_services::{DomainHex, UserHex, decode_params, ok_typed};
use crate::runtime_services::manifest::{GrantedCapability, KernelContract};
use crate::runtime_services::model::ServiceCallResponse;
use crate::runtime_services::process::ProcessManager;

/// Maximum unique non-self recipients accepted per single `send_hint` call.
pub const MAX_NOTIFICATION_HINT_RECIPIENTS: usize = 64;
const MAX_CONCURRENT_HINT_DEPOSITS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WireHintKind {
    DirectMessage,
    GroupMessage,
    Mention,
    InviteOrControl,
}

impl From<WireHintKind> for HintKind {
    fn from(value: WireHintKind) -> Self {
        match value {
            WireHintKind::DirectMessage => Self::DirectMessage,
            WireHintKind::GroupMessage => Self::GroupMessage,
            WireHintKind::Mention => Self::Mention,
            WireHintKind::InviteOrControl => Self::InviteOrControl,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SendHintParams {
    domain_id: DomainHex,
    recipients: Vec<UserHex>,
    kind: WireHintKind,
    space_title: String,
    #[serde(default)]
    channel_title: Option<String>,
    #[serde(default)]
    sender_label: String,
    #[serde(default)]
    excerpt: String,
    #[serde(default)]
    route_ref: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SendHintResultWire {
    sent_count: usize,
    skipped_self: bool,
}

pub(super) async fn handle_notifications_hint_call(
    fabric: &dyn FabricDataPlane,
    pm: &Arc<ProcessManager>,
    conn: &ServiceConnectionRecord,
    method: &str,
    params_json: &str,
) -> Result<ServiceCallResponse, ClientError> {
    match method {
        "send_hint" => {
            let p: SendHintParams = decode_params(params_json)?;
            let proc_ref = pm
                .process(conn.pid)
                .map_err(|e| ClientError::from_fs("notifications.send_hint process", &e))?;

            // 1. Explicit manifest capability check (identical for built-in and third-party apps).
            if !proc_ref.has_capability(&GrantedCapability::kernel_srv(
                KernelContract::NotificationsHint,
            )) {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "process lacks kernel.notifications.hint@1 capability",
                ));
            }

            let domain = p.domain_id.into_inner();

            // 2. Process must hold a writable mount for the target domain (prevents spoofing into
            //    unmounted or read-only Spaces / child domains).
            if !proc_ref.has_domain_mount(domain, true) {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "process lacks writable access to target domainId",
                ));
            }

            // 3. Local user must be an active member with edit permissions in target domain.
            let local_user = fabric
                .local_user()
                .await
                .map_err(|e| ClientError::from_fabric("notifications.send_hint local_user", &e))?;
            let info = fabric
                .domain_info(domain)
                .await
                .map_err(|e| ClientError::from_fabric("notifications.send_hint domain_info", &e))?
                .ok_or_else(|| ClientError::not_found("unknown target domainId"))?;
            if info.parent_access_blocked
                || !info.crypto_ready
                || !info.local_role.is_some_and(Role::can_edit)
            {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "local user lacks active cryptographic write permissions in target domainId",
                ));
            }

            // 4. Validate optional route_ref strictly before accepting the hint.
            let validated_route_ref = match p.route_ref.as_deref().map(str::trim) {
                None | Some("") => None,
                Some(raw_route) => {
                    validate_route_ref(raw_route).map_err(|err| {
                        ClientError::invalid_input(format!("invalid notification routeRef: {err}"))
                    })?;
                    Some(raw_route.to_owned())
                }
            };

            // 5. Skip local sender's own UserId, deduplicate, bound batch size, and verify every
            //    recipient is an active member of `domainId`.
            if p.recipients.len() > MAX_NOTIFICATION_HINT_RECIPIENTS.saturating_mul(4) {
                return Err(ClientError::invalid_input(format!(
                    "notification hint recipients exceed maximum batch size ({MAX_NOTIFICATION_HINT_RECIPIENTS})"
                )));
            }
            let members: BTreeSet<UserId> = info.members.into_iter().map(|(u, _)| u).collect();
            let mut skipped_self = false;
            let mut seen = BTreeSet::new();
            let mut target_recipients = Vec::new();
            for raw_recipient in p.recipients {
                let recipient = raw_recipient.into_inner();
                if recipient == local_user {
                    skipped_self = true;
                    continue;
                }
                if !seen.insert(recipient) {
                    continue;
                }
                if target_recipients.len() >= MAX_NOTIFICATION_HINT_RECIPIENTS {
                    return Err(ClientError::invalid_input(format!(
                        "notification hint recipients exceed maximum batch size ({MAX_NOTIFICATION_HINT_RECIPIENTS})"
                    )));
                }
                target_recipients.push(recipient);
            }
            for recipient in &target_recipients {
                if !members.contains(recipient) {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "notification recipient is not an active member of target domainId",
                    ));
                }
            }

            if target_recipients.is_empty() {
                return ok_typed(&SendHintResultWire {
                    sent_count: 0,
                    skipped_self,
                });
            }

            // 6. Construct canonical clamped `NotificationHintV1` with CSPRNG `hint_id`.
            let mut hint_id = [0u8; 16];
            fabric.fill_random(&mut hint_id);
            let hint = NotificationHintV1::new_clamped(
                hint_id,
                *domain.as_bytes(),
                p.kind.into(),
                &p.space_title,
                p.channel_title.as_deref(),
                &p.sender_label,
                &p.excerpt,
                validated_route_ref.as_deref(),
            );
            let hint_bytes = hint.to_canonical_bytes();
            let ttl = DropTtlMs::default_ttl();

            // 7. Deposit concurrently with bounded fanout; best-effort per recipient so one
            //    unreachable recipient never fails others.
            let mut sent_count = 0usize;
            for chunk in target_recipients.chunks(MAX_CONCURRENT_HINT_DEPOSITS) {
                let futs = chunk.iter().copied().map(|recipient| {
                    let bytes = hint_bytes.clone();
                    async move {
                        matches!(
                            fabric
                                .deposit_notify_hint_blind(domain, recipient, bytes, ttl)
                                .await,
                            Ok(accepted) if accepted > 0
                        )
                    }
                });
                for delivered in join_all(futs).await {
                    if delivered {
                        sent_count = sent_count.saturating_add(1);
                    }
                }
            }

            ok_typed(&SendHintResultWire {
                sent_count,
                skipped_self,
            })
        }
        other => Err(ClientError::not_found(format!(
            "unknown kernel.notifications.hint@1 method '{other}'"
        ))),
    }
}
