use std::cmp::Reverse;
use std::collections::BTreeSet;

use peer_workflows::ProductError;
use protocol_crypto::{blind_bucket_routing_key, blind_envelope_routing_key};
use protocol_types::blind_mailbox::StorageClass;
use protocol_types::{AccessDomainId, DeviceId, EndpointId, UserId};
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use replica_kernel::{RuleError, Subject};
use sha2::{Digest, Sha256};

use super::super::state::RuntimeState;
use super::super::types::{RuntimeError, current_unix_ms};
use super::propagation::BLIND_CUSTODIAN_REPLICATION_FACTOR;

const HRW_CUSTODIAN_SALT: &[u8] = b"noosalt/blind-hrw/v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CustodianCandidate {
    pub(crate) device_id: DeviceId,
    pub(crate) subject: Subject,
    pub(crate) endpoint: EndpointId,
    pub(crate) user: UserId,
    pub(crate) storage_class: StorageClass,
}

pub(crate) type DirectTargetsAndCustodians = (
    Subject,
    Vec<UserId>,
    Vec<(UserId, Vec<(Subject, EndpointId)>)>,
    Vec<CustodianCandidate>,
);

/// Gather content-authorized recipients, their active device endpoints, and non-ephemeral
/// custodian candidates for `parent_domain` without mutating or leaking state.
pub(crate) fn collect_domain_custodian_candidates<
    R: InstallationRepository,
    O: ObjectRepository,
>(
    state: &mut RuntimeState<R, O>,
    parent_domain: AccessDomainId,
    recipient_users: &[UserId],
) -> Result<DirectTargetsAndCustodians, RuntimeError> {
    let peer_caps = state.peer_caps.clone();
    let host = state.host_mut()?;
    host.with_session_and_objects(|session, _, caller| {
        let kernel = session.kernel()?;
        let local = kernel.caller_subject(caller)?;
        let parent_auth = kernel.authority(parent_domain)?;
        parent_auth.can_read_content(local.user)?;

        let mut unique_recipients = BTreeSet::new();
        for &user in recipient_users {
            parent_auth.can_read_content(user)?;
            unique_recipients.insert(user);
        }

        let mut authorized_recipients = Vec::new();
        let mut user_targets = Vec::new();
        for &user in &unique_recipients {
            if user == local.user {
                continue;
            }
            let identity = kernel.identity(user)?;
            let mut devs = Vec::new();
            for dev in identity.active_devices()? {
                let subj = dev.registration().subject;
                if subj.device != local.device {
                    devs.push((subj, dev.registration().endpoint));
                }
            }
            if devs.is_empty() {
                return Err(ProductError::Rule(RuleError::NotAuthorized));
            }
            authorized_recipients.push(user);
            user_targets.push((user, devs));
        }

        let members = parent_auth.member_roles()?;
        let mut all_custodians = Vec::new();
        for &user in members.keys() {
            if parent_auth.can_read_content(user).is_err() {
                continue;
            }
            let Ok(identity) = kernel.identity(user) else {
                continue;
            };
            let Ok(devs) = identity.active_devices() else {
                continue;
            };
            for dev in devs {
                let reg = dev.registration();
                if reg.subject.device == local.device {
                    continue;
                }
                let storage_class = peer_caps
                    .get(&reg.endpoint)
                    .map_or(StorageClass::Durable, |caps| caps.storage_class);
                if storage_class == StorageClass::Ephemeral {
                    continue;
                }
                all_custodians.push(CustodianCandidate {
                    device_id: reg.subject.device,
                    subject: reg.subject,
                    endpoint: reg.endpoint,
                    user,
                    storage_class,
                });
            }
        }

        Ok((local, authorized_recipients, user_targets, all_custodians))
    })
    .map_err(RuntimeError::from)
}

pub(crate) fn hrw_custodian_digest(routing_key: &[u8; 32], device_id: DeviceId) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(HRW_CUSTODIAN_SALT);
    hasher.update(routing_key);
    hasher.update(device_id.as_bytes());
    hasher.finalize().into()
}

/// Rank non-ephemeral custodians using the single LayeredKernel sort key:
/// `(is_in_audience ASC, Reverse(storage_class as u8) ASC, hrw_hash ASC)`.
pub(crate) fn rank_custodians(
    routing_key: &[u8; 32],
    candidates: &[CustodianCandidate],
    audience_users: &[UserId],
) -> Vec<CustodianCandidate> {
    type RankedCustodianEntry = ((bool, Reverse<u8>, [u8; 32], DeviceId), CustodianCandidate);
    let mut ranked: Vec<RankedCustodianEntry> = candidates
        .iter()
        .copied()
        .filter(|cand| cand.storage_class != StorageClass::Ephemeral)
        .map(|cand| {
            let is_in_audience = audience_users.contains(&cand.user);
            let class_rank = Reverse(cand.storage_class as u8);
            let hrw = hrw_custodian_digest(routing_key, cand.device_id);
            ((is_in_audience, class_rank, hrw, cand.device_id), cand)
        })
        .collect();
    ranked.sort_unstable_by_key(|(key, _)| *key);
    ranked.into_iter().map(|(_, cand)| cand).collect()
}

/// Prioritize HRW Top-K durable custodians for our user & active conversation buckets
/// within `parent_domain` before falling back to remaining durable members.
pub(crate) fn select_pull_custodians<R: InstallationRepository, O: ObjectRepository>(
    state: &mut RuntimeState<R, O>,
    parent_domain: AccessDomainId,
) -> Vec<(Subject, EndpointId)> {
    let peer_caps = state.peer_caps.clone();
    let now_ms = current_unix_ms();
    let Ok(host) = state.host_mut() else {
        return Vec::new();
    };
    let bucket_lookup = host
        .active_blind_bucket_lookup(parent_domain, now_ms)
        .unwrap_or_default();

    let Ok((local, candidates)) = host.with_session_and_objects(|session, _, caller| {
        let kernel = session.kernel()?;
        let local = kernel.caller_subject(caller)?;
        let parent_auth = kernel.authority(parent_domain)?;
        if parent_auth.can_read_content(local.user).is_err() {
            return Ok::<_, ProductError>((local, Vec::new()));
        }
        let members = parent_auth.member_roles()?;
        let mut all = Vec::new();
        for &user in members.keys() {
            if parent_auth.can_read_content(user).is_err() {
                continue;
            }
            let Ok(identity) = kernel.identity(user) else {
                continue;
            };
            let Ok(devs) = identity.active_devices() else {
                continue;
            };
            for dev in devs {
                let reg = dev.registration();
                if reg.subject.device == local.device {
                    continue;
                }
                let storage_class = peer_caps
                    .get(&reg.endpoint)
                    .map_or(StorageClass::Durable, |caps| caps.storage_class);
                if storage_class == StorageClass::Ephemeral {
                    continue;
                }
                all.push(CustodianCandidate {
                    device_id: reg.subject.device,
                    subject: reg.subject,
                    endpoint: reg.endpoint,
                    user,
                    storage_class,
                });
            }
        }
        Ok((local, all))
    }) else {
        return Vec::new();
    };

    if candidates.is_empty() {
        return Vec::new();
    }

    let mut ordered = Vec::new();
    let mut seen_eps = BTreeSet::new();
    let user_key = blind_envelope_routing_key(parent_domain, local.user);
    for cand in rank_custodians(&user_key, &candidates, &[local.user])
        .into_iter()
        .take(BLIND_CUSTODIAN_REPLICATION_FACTOR)
    {
        if seen_eps.insert(cand.endpoint) {
            ordered.push((cand.subject, cand.endpoint));
        }
    }

    for tag in bucket_lookup.keys() {
        let bucket_key = blind_bucket_routing_key(parent_domain, *tag);
        for cand in rank_custodians(&bucket_key, &candidates, &[local.user])
            .into_iter()
            .take(BLIND_CUSTODIAN_REPLICATION_FACTOR)
        {
            if seen_eps.insert(cand.endpoint) {
                ordered.push((cand.subject, cand.endpoint));
            }
        }
    }

    let mut remaining: Vec<CustodianCandidate> = candidates
        .into_iter()
        .filter(|c| !seen_eps.contains(&c.endpoint))
        .collect();
    remaining.sort_unstable_by_key(|c| (Reverse(c.storage_class as u8), c.endpoint));
    for cand in remaining {
        if seen_eps.insert(cand.endpoint) {
            ordered.push((cand.subject, cand.endpoint));
        }
    }
    ordered
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_cand(tag: u8, storage_class: StorageClass) -> CustodianCandidate {
        CustodianCandidate {
            device_id: DeviceId::from_bytes([tag; 32]),
            subject: Subject {
                user: UserId::from_bytes([tag; 32]),
                device: DeviceId::from_bytes([tag; 32]),
            },
            endpoint: EndpointId::from_bytes([tag; 32]),
            user: UserId::from_bytes([tag; 32]),
            storage_class,
        }
    }

    #[test]
    fn rank_custodians_orders_outsiders_then_storage_class_and_excludes_ephemeral() {
        let routing_key = [0x42; 32];
        let in_aud_always_on = mk_cand(1, StorageClass::AlwaysOn);
        let in_aud_durable = mk_cand(2, StorageClass::Durable);
        let out_intermittent = mk_cand(3, StorageClass::Intermittent);
        let out_durable = mk_cand(4, StorageClass::Durable);
        let out_always_on = mk_cand(5, StorageClass::AlwaysOn);
        let ephemeral = mk_cand(6, StorageClass::Ephemeral);

        let ranked = rank_custodians(
            &routing_key,
            &[
                in_aud_always_on,
                in_aud_durable,
                out_intermittent,
                out_durable,
                out_always_on,
                ephemeral,
            ],
            &[in_aud_always_on.user, in_aud_durable.user],
        );

        assert_eq!(ranked.len(), 5, "Ephemeral must be excluded");
        assert_eq!(ranked[0].device_id, out_always_on.device_id);
        assert_eq!(ranked[1].device_id, out_durable.device_id);
        assert_eq!(ranked[2].device_id, out_intermittent.device_id);
        assert_eq!(ranked[3].device_id, in_aud_always_on.device_id);
        assert_eq!(ranked[4].device_id, in_aud_durable.device_id);
    }

    #[test]
    fn rank_custodians_allows_three_member_group_with_zero_outsiders() {
        let routing_key = [0x99; 32];
        let bob = mk_cand(0x11, StorageClass::Durable);
        let charlie = mk_cand(0x22, StorageClass::Durable);
        let dave_web = mk_cand(0x33, StorageClass::Ephemeral);

        // When all remaining space members are in the 3-member group, non-ephemeral members
        // still rank deterministically rather than starving with an empty list.
        let ranked = rank_custodians(
            &routing_key,
            &[bob, charlie, dave_web],
            &[bob.user, charlie.user, dave_web.user],
        );
        assert_eq!(ranked.len(), 2);
        assert!(ranked.iter().all(|c| c.device_id != dave_web.device_id));
    }
}
