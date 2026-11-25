use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use peer_workflows::{ControlEvidence, IntentError, OutboxPhase, ProductError, VerifiedBlindScope};
use protocol_types::blind_mailbox::{
    BlindBucketTag, BlindEnvelopeAccessV1, BlindEnvelopeHeaderV1, BlindEnvelopeId, BlindEnvelopeV1,
    BlindMailboxRequestV1, BlindMailboxResponseV1, BlindNamespaceV1, BlindPayloadV1,
    BlindRejectReason, DomainDeltaCapsuleV1, MAX_BLIND_PULL_BATCH, ManagementDecisionOutcomeV1,
    ManagementDecisionPayloadV1, SYS_TOPIC_DOMAIN_DELTA_CAPSULE, SYS_TOPIC_MANAGEMENT_DECISION,
};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::conversation::{
    ConversationInvitePayloadV1, ConversationReceiptPayloadV1, SYS_TOPIC_CONVERSATION_INVITE,
    SYS_TOPIC_CONVERSATION_RECEIPT, SYS_TOPIC_MANAGEMENT_PROPOSAL, SYS_TOPIC_WRITE_GRANT,
};
use protocol_types::seal::{HistorySeal, HistorySealIndex};
use protocol_types::{
    AccessDomainId, CanonicalSet, DeviceId, DomainControlId, EndpointId, FactId, ResourceId,
    ResourceRef, Subject, UserId,
};
use replica_kernel::replication::ManagementSubmitResponse;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use replica_kernel::{RuleError, SignedGrantV1};

use super::super::state::{RuntimeInner, RuntimeState};
use super::super::types::{RuntimeError, current_unix_ms, current_unix_secs};
use super::{
    BlindManagementProposalWireV1, cursor_store, outbox, propagation::call_blind_depot_peer,
    routing::select_pull_custodians,
};
use crate::cursor::ProductEvent;
use crate::gossip::SyncHintKind;
use crate::sync;

const MAX_PULL_PAGES_PER_CALL: usize = 64;
const MAX_CAPSULE_SEAL_CANDIDATE_CHECKS: usize = 512;
type BlindBucketEntry = (AccessDomainId, [u8; 32], u64);

struct SealPrefixSearch<'a> {
    kernel: &'a replica_kernel::Kernel,
    target_domain: AccessDomainId,
    expected_seal: HistorySeal,
    resources: Vec<&'a [FactId]>,
    suffix_max: Vec<usize>,
    chosen_lens: Vec<usize>,
    checks: usize,
}

impl<'a> SealPrefixSearch<'a> {
    fn new(
        kernel: &'a replica_kernel::Kernel,
        target_domain: AccessDomainId,
        expected_seal: HistorySeal,
        by_resource: &'a BTreeMap<ResourceId, Vec<FactId>>,
    ) -> Self {
        let resources: Vec<&'a [FactId]> = by_resource.values().map(Vec::as_slice).collect();
        let mut suffix_max = vec![0_usize; resources.len()];
        let mut acc = 0_usize;
        for idx in (0..resources.len()).rev() {
            suffix_max[idx] = acc;
            acc = acc.saturating_add(resources[idx].len());
        }
        let chosen_lens = vec![0_usize; resources.len()];
        Self {
            kernel,
            target_domain,
            expected_seal,
            resources,
            suffix_max,
            chosen_lens,
            checks: 0,
        }
    }

    fn find_match(&mut self) -> Option<HistorySealIndex> {
        let total_facts: usize = self.resources.iter().map(|s| s.len()).sum();
        if total_facts == 0 {
            return None;
        }
        for total_drops in 0..total_facts {
            if self.checks >= MAX_CAPSULE_SEAL_CANDIDATE_CHECKS {
                break;
            }
            if let Some(found) = self.dfs(0, total_drops) {
                return Some(found);
            }
        }
        None
    }

    fn dfs(&mut self, idx: usize, remaining_drops: usize) -> Option<HistorySealIndex> {
        if self.checks >= MAX_CAPSULE_SEAL_CANDIDATE_CHECKS {
            return None;
        }
        if idx == self.resources.len() {
            if remaining_drops != 0 {
                return None;
            }
            self.checks += 1;
            let mut ids = Vec::new();
            for (res_idx, slice) in self.resources.iter().enumerate() {
                let take = self.chosen_lens[res_idx];
                ids.extend_from_slice(&slice[..take]);
            }
            if ids.is_empty() {
                return None;
            }
            let set = CanonicalSet::new(ids);
            let Ok(index) = self.kernel.history_seal_index(self.target_domain, &set) else {
                return None;
            };
            return (index.commitment() == self.expected_seal).then_some(index);
        }
        let res_len = self.resources[idx].len();
        let max_after = self.suffix_max[idx];
        let min_drop = remaining_drops.saturating_sub(max_after);
        let max_drop = remaining_drops.min(res_len);
        for drop_count in min_drop..=max_drop {
            self.chosen_lens[idx] = res_len - drop_count;
            if let Some(found) = self.dfs(idx + 1, remaining_drops - drop_count) {
                return Some(found);
            }
            if self.checks >= MAX_CAPSULE_SEAL_CANDIDATE_CHECKS {
                break;
            }
        }
        None
    }
}

fn settle_capsule_pending_seals<R: InstallationRepository, O: ObjectRepository>(
    host: &mut peer_workflows::Host<R, O>,
    capsule: &DomainDeltaCapsuleV1,
    entropy: &mut impl protocol_crypto::EntropySource,
) -> Result<bool, RuntimeError> {
    let target_domain = capsule.target_domain;
    let mut decoded_controls = Vec::new();
    let mut decoded_seen = BTreeSet::new();
    for raw in &capsule.domain_controls {
        let evidence = ControlEvidence::from_canonical_bytes(raw)
            .map_err(|_| RuntimeError::Product(ProductError::InvalidInput))?;
        if let ControlEvidence::DomainControl(record) = evidence
            && record.request.body.scope == ControlScope::Domain(target_domain)
        {
            let ctrl_id = DomainControlId::from_object_id(record.object_id());
            if decoded_seen.insert(ctrl_id) {
                decoded_controls.push(ctrl_id);
            }
        }
    }

    let empty_seal = HistorySealIndex::empty(target_domain);
    let mut settled_any = false;
    loop {
        let pass_settled = host.with_session_and_objects(|session, _, caller| {
            let pending_controls: Vec<(DomainControlId, HistorySeal)> = {
                let kernel = session.kernel()?;
                let Ok(auth) = kernel.authority(target_domain) else {
                    return Ok(false);
                };
                let mut seen = BTreeSet::new();
                let mut pending = Vec::new();
                for &ctrl_id in &decoded_controls {
                    if seen.insert(ctrl_id)
                        && let Some(rec) = auth.pending(ctrl_id)
                    {
                        pending.push((ctrl_id, rec.request.body.action.seal));
                    }
                }
                for &head_id in auth.heads().as_slice() {
                    if seen.insert(head_id)
                        && let Some(rec) = auth.pending(head_id)
                    {
                        pending.push((head_id, rec.request.body.action.seal));
                    }
                }
                pending
            };
            if pending_controls.is_empty() {
                return Ok(false);
            }

            let mut settled_this_pass = false;
            for (control_id, expected_seal) in pending_controls {
                let candidate_seal = if expected_seal == empty_seal.commitment() {
                    Some(empty_seal.clone())
                } else {
                    let kernel = session.kernel()?;
                    let Ok(auth) = kernel.authority(target_domain) else {
                        continue;
                    };
                    let mut by_resource: BTreeMap<ResourceId, Vec<FactId>> = BTreeMap::new();
                    let mut seen_facts = BTreeSet::new();
                    for fact in &capsule.facts {
                        let ctx = &fact.encrypted.header.context;
                        if ctx.domain != target_domain {
                            continue;
                        }
                        let fid = fact.id();
                        if !seen_facts.insert(fid) {
                            continue;
                        }
                        if kernel.has_resource_fact(target_domain, ctx.resource, fid)?
                            && !auth.is_confirmed(fid)
                        {
                            by_resource.entry(ctx.resource).or_default().push(fid);
                        }
                    }
                    SealPrefixSearch::new(kernel, target_domain, expected_seal, &by_resource)
                        .find_match()
                };
                if let Some(seal_index) = candidate_seal {
                    match session.finish_domain(target_domain, control_id, &seal_index, entropy) {
                        Ok(()) => {
                            settled_this_pass = true;
                        }
                        Err(IntentError::Rule(
                            RuleError::NonClosedSeal
                            | RuleError::MissingFact(_)
                            | RuleError::WaitingSeal
                            | RuleError::MissingControl(_)
                            | RuleError::ClosedPhase,
                        )) => {}
                        Err(err) => return Err(err.into()),
                    }
                }
            }
            if settled_this_pass {
                match session.reconcile_domain_materials(caller, target_domain, entropy) {
                    Ok(_) => {}
                    Err(
                        IntentError::Rule(
                            RuleError::NotAuthorized
                            | RuleError::ClosedPhase
                            | RuleError::MissingControl(_),
                        )
                        | IntentError::UnknownPhaseSecret
                        | IntentError::UnknownDomainIndexKey,
                    ) => {}
                    Err(err) => return Err(err.into()),
                }
            }
            Ok(settled_this_pass)
        })?;
        if !pass_settled {
            break;
        }
        settled_any = true;
    }
    Ok(settled_any)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InboundApplyOutcome {
    AlreadySeen,
    NotForUs,
    AppliedInvite,
    AppliedOther,
    Deferred,
}

#[derive(Debug)]
pub(crate) enum InboundApplyError {
    Reject(BlindRejectReason),
    Transient(RuntimeError),
}

impl From<RuntimeError> for InboundApplyError {
    fn from(err: RuntimeError) -> Self {
        match err {
            RuntimeError::Product(ProductError::Rule(replica_kernel::RuleError::NotAuthorized))
            | RuntimeError::Rule(replica_kernel::RuleError::NotAuthorized) => {
                Self::Reject(BlindRejectReason::UnauthorizedPeer)
            }
            RuntimeError::Product(ProductError::InvalidInput | ProductError::Crypto(_)) => {
                Self::Reject(BlindRejectReason::InvalidEnvelope)
            }
            other => Self::Transient(other),
        }
    }
}

pub(crate) async fn ingest_blind_broadcast_envelope<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    envelope: BlindEnvelopeV1,
) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "gossip BlindBroadcast ingestion is best-effort; depot custody and anti-entropy catch up any error"
    )]
    let _ = Box::pin(process_blind_envelope(inner, &envelope, None, None, true)).await;
}

pub(crate) async fn pull_blind_mailbox_for_peer_best_effort<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    peer_subject: Subject,
) -> bool {
    let Ok((peer_ep, is_ephemeral, domains)) = inner
        .with_committed_state(|state| {
            let ep = {
                let kernel = state.session()?.kernel()?;
                kernel
                    .identity(peer_subject.user)?
                    .current_device(peer_subject.device)?
                    .registration()
                    .endpoint
            };
            let is_ephemeral = state.peer_caps.get(&ep).is_some_and(|c| {
                c.storage_class == protocol_types::blind_mailbox::StorageClass::Ephemeral
            });
            if is_ephemeral {
                return Ok((ep, true, Vec::new()));
            }
            let domains = collect_shared_custody_domains(state, peer_subject.user);
            Ok((ep, false, domains))
        })
        .await
    else {
        return false;
    };
    if is_ephemeral || domains.is_empty() {
        return false;
    }

    let mut applied = 0_usize;
    for domain in domains {
        if let Ok(n) = Box::pin(pull_blind_mailbox_for_custodian_domain(
            inner,
            peer_subject,
            peer_ep,
            domain,
        ))
        .await
        {
            applied += n;
        }
    }
    applied > 0
}

pub(crate) async fn pull_blind_mailbox_now_inner<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
) -> Result<usize, RuntimeError> {
    let pull_plan: Vec<(AccessDomainId, Vec<(Subject, EndpointId)>)> = inner
        .with_committed_state_blocking(|state| {
            let mut domain_set = BTreeSet::new();
            {
                let kernel = state.session()?.kernel()?;
                let local_user = state
                    .host()?
                    .status()
                    .subject
                    .ok_or(RuntimeError::NoHost)?
                    .user;
                for dom in kernel.domain_ids() {
                    if kernel
                        .authority(dom)
                        .is_ok_and(|auth| auth.can_read_content(local_user).is_ok())
                    {
                        domain_set.insert(dom);
                    }
                }
            }
            if let Ok(links) = state.host_mut()?.list_conversation_links(None) {
                for link in links {
                    domain_set.insert(link.parent_domain);
                }
            }
            let mut plan = Vec::new();
            for dom in domain_set {
                let custodians = select_pull_custodians(state, dom);
                if !custodians.is_empty() {
                    plan.push((dom, custodians));
                }
            }
            Ok(plan)
        })
        .await?;

    let mut applied = 0_usize;
    for (domain, custodians) in pull_plan {
        for (cust_subject, cust_ep) in custodians {
            if inner.peer_addrs_for(cust_ep).is_empty() {
                continue;
            }
            if let Ok(count) = Box::pin(pull_blind_mailbox_for_custodian_domain(
                inner,
                cust_subject,
                cust_ep,
                domain,
            ))
            .await
            {
                applied += count;
            }
        }
    }
    Ok(applied)
}

pub(crate) async fn pull_blind_mailbox_for_custodian_domain<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    custodian_subject: Subject,
    custodian_ep: EndpointId,
    parent_domain: AccessDomainId,
) -> Result<usize, RuntimeError> {
    let custodian_dev = custodian_subject.device;
    let prev_cursor = cursor_store::current_cursor(inner, custodian_dev, parent_domain).await;
    let mut after_seq = prev_cursor.map_or(0, |c| c.last_seq);
    let mut expected_boot_epoch = prev_cursor.map_or(0, |c| c.boot_epoch);
    let mut gap_reset_done = false;
    let mut applied = 0_usize;
    let limit = u16::try_from(MAX_BLIND_PULL_BATCH).unwrap_or(128);

    for _ in 0..MAX_PULL_PAGES_PER_CALL {
        let resp = call_blind_depot_peer(
            inner,
            custodian_subject,
            custodian_ep,
            &BlindMailboxRequestV1::ListPendingHeaders {
                parent_domain,
                after_seq,
                limit,
            },
        )
        .await?;

        let BlindMailboxResponseV1::PendingHeaders {
            headers,
            boot_epoch,
            earliest_available_seq,
            next_seq,
            has_more,
        } = resp
        else {
            break;
        };

        let epoch_changed = expected_boot_epoch != 0 && boot_epoch != expected_boot_epoch;
        let evicted_gap = earliest_available_seq > after_seq.saturating_add(1);
        if (epoch_changed || evicted_gap) && !gap_reset_done {
            gap_reset_done = true;
            cursor_store::reset_cursor_on_gap_and_trigger_rbsr(
                inner,
                custodian_dev,
                parent_domain,
                boot_epoch,
            )
            .await?;
            after_seq = 0;
            expected_boot_epoch = boot_epoch;
            continue;
        }
        if expected_boot_epoch == 0 {
            expected_boot_epoch = boot_epoch;
        }

        if headers.is_empty() {
            if next_seq > after_seq || (prev_cursor.is_none() && next_seq > 0) {
                cursor_store::advance_pulled_cursor_only(
                    inner,
                    custodian_dev,
                    parent_domain,
                    boot_epoch,
                    next_seq,
                    None,
                )
                .await?;
            }
            break;
        }

        let mut bucket_lookup = load_active_buckets(inner, parent_domain).await;
        let mut buckets_dirty = false;
        let mut saw_invite = false;
        let mut any_deferred_apply = false;
        let mut deferred_buckets: Vec<BlindEnvelopeHeaderV1> = Vec::new();
        let mut processed_ids: BTreeSet<BlindEnvelopeId> = BTreeSet::new();

        for header in &headers {
            let now_ms = current_unix_ms();
            if header.expires_at_ms <= now_ms {
                continue;
            }
            if buckets_dirty {
                bucket_lookup = load_active_buckets(inner, parent_domain).await;
                buckets_dirty = false;
            }
            let is_match =
                check_header_match(inner, parent_domain, header, &bucket_lookup, now_ms).await;

            if !is_match {
                if matches!(header.access, BlindEnvelopeAccessV1::Bucket { .. }) {
                    deferred_buckets.push(header.clone());
                }
                continue;
            }

            let resp = call_blind_depot_peer(
                inner,
                custodian_subject,
                custodian_ep,
                &BlindMailboxRequestV1::FetchEnvelope {
                    envelope_id: header.envelope_id,
                },
            )
            .await?;
            let BlindMailboxResponseV1::Envelope(Some(envelope)) = resp else {
                continue;
            };
            let cursor_arg = if deferred_buckets.is_empty() && !any_deferred_apply {
                Some((custodian_dev, parent_domain, boot_epoch, header.seq))
            } else {
                None
            };
            match Box::pin(process_blind_envelope(
                inner, &envelope, None, cursor_arg, true,
            ))
            .await
            {
                Ok(InboundApplyOutcome::AppliedInvite) => {
                    applied += 1;
                    saw_invite = true;
                    buckets_dirty = true;
                    processed_ids.insert(header.envelope_id);
                }
                Ok(InboundApplyOutcome::AppliedOther) => {
                    applied += 1;
                    processed_ids.insert(header.envelope_id);
                }
                Ok(InboundApplyOutcome::AlreadySeen | InboundApplyOutcome::NotForUs) => {
                    processed_ids.insert(header.envelope_id);
                }
                Ok(InboundApplyOutcome::Deferred) => {
                    any_deferred_apply = true;
                }
                Err(InboundApplyError::Reject(_)) => {
                    processed_ids.insert(header.envelope_id);
                }
                Err(InboundApplyError::Transient(err)) => {
                    return Err(err);
                }
            }
        }

        // Two-pass catch-up for any bucket headers that appeared earlier in the page than
        // their unlocking conversation invite or concurrent domain key rotation.
        if !deferred_buckets.is_empty() {
            let refreshed_buckets = load_active_buckets(inner, parent_domain).await;
            if saw_invite || refreshed_buckets != bucket_lookup {
                for header in &deferred_buckets {
                    if processed_ids.contains(&header.envelope_id) {
                        continue;
                    }
                    let BlindEnvelopeAccessV1::Bucket {
                        bucket_tag,
                        key_epoch,
                    } = header.access
                    else {
                        continue;
                    };
                    if !refreshed_buckets
                        .get(&bucket_tag)
                        .is_some_and(|(_, _, epoch)| *epoch == key_epoch)
                    {
                        continue;
                    }
                    let resp = call_blind_depot_peer(
                        inner,
                        custodian_subject,
                        custodian_ep,
                        &BlindMailboxRequestV1::FetchEnvelope {
                            envelope_id: header.envelope_id,
                        },
                    )
                    .await?;
                    let BlindMailboxResponseV1::Envelope(Some(envelope)) = resp else {
                        continue;
                    };
                    match Box::pin(process_blind_envelope(inner, &envelope, None, None, true)).await
                    {
                        Ok(
                            InboundApplyOutcome::AppliedInvite | InboundApplyOutcome::AppliedOther,
                        ) => {
                            applied += 1;
                        }
                        Ok(InboundApplyOutcome::AlreadySeen | InboundApplyOutcome::NotForUs)
                        | Err(InboundApplyError::Reject(_)) => {}
                        Ok(InboundApplyOutcome::Deferred) => {
                            any_deferred_apply = true;
                        }
                        Err(InboundApplyError::Transient(err)) => return Err(err),
                    }
                }
                bucket_lookup = refreshed_buckets;
            }
        }

        if !any_deferred_apply {
            let expected_buckets =
                (!deferred_buckets.is_empty()).then(|| bucket_lookup.keys().copied().collect());
            cursor_store::advance_pulled_cursor_only(
                inner,
                custodian_dev,
                parent_domain,
                boot_epoch,
                next_seq,
                expected_buckets,
            )
            .await?;
        }
        after_seq = next_seq;
        if !has_more || next_seq == 0 {
            break;
        }
    }

    Ok(applied)
}

async fn load_active_buckets<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    parent_domain: AccessDomainId,
) -> BTreeMap<BlindBucketTag, BlindBucketEntry> {
    let now_ms = current_unix_ms();
    inner
        .with_committed_state(move |state| {
            let host = state.host_mut()?;
            Ok(host
                .active_blind_bucket_lookup(parent_domain, now_ms)
                .unwrap_or_default())
        })
        .await
        .unwrap_or_default()
}

async fn check_header_match<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    parent_domain: AccessDomainId,
    header: &BlindEnvelopeHeaderV1,
    bucket_lookup: &BTreeMap<BlindBucketTag, BlindBucketEntry>,
    now_ms: u64,
) -> bool {
    let header = header.clone();
    let bucket_match = if let BlindEnvelopeAccessV1::Bucket {
        bucket_tag,
        key_epoch,
    } = header.access
    {
        bucket_lookup
            .get(&bucket_tag)
            .is_some_and(|(_, _, epoch)| *epoch == key_epoch)
    } else {
        false
    };
    inner
        .with_committed_state(move |state| {
            state.hydrate_blind_cursor_state();
            if state
                .blind_cursor_state
                .is_seen(&header.envelope_id, now_ms)
            {
                return Ok(false);
            }
            match &header.access {
                BlindEnvelopeAccessV1::KeySlots(slots) => Ok(state
                    .host_mut()?
                    .try_open_blind_envelope_key_slots(
                        header.envelope_id,
                        parent_domain,
                        header.expires_at_ms,
                        slots,
                    )
                    .unwrap_or(false)),
                BlindEnvelopeAccessV1::Bucket { .. } => Ok(bucket_match),
            }
        })
        .await
        .unwrap_or(false)
}

pub(crate) async fn process_blind_envelope<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    envelope: &BlindEnvelopeV1,
    expected_direct_sender: Option<Subject>,
    cursor: Option<(DeviceId, AccessDomainId, u64, u64)>,
    persist_seen: bool,
) -> Result<InboundApplyOutcome, InboundApplyError> {
    let now_ms = current_unix_ms();
    let envelope_id = envelope.envelope_id;
    let expires_at_ms = envelope.expires_at_ms;
    let env_clone = envelope.clone();

    let (local_user, verified) = inner
        .with_committed_state(move |state| {
            state.hydrate_blind_cursor_state();
            if state.blind_cursor_state.is_seen(&envelope_id, now_ms) {
                return Ok((None, None));
            }
            let host = state.host_mut()?;
            let local_user = host.with_session_and_objects(|session, _, caller| {
                Ok(session.kernel()?.caller_subject(caller)?.user)
            })?;
            let opened = host.open_and_verify_blind_envelope(&env_clone)?;
            Ok((Some(local_user), opened))
        })
        .await?;

    let Some(local_user) = local_user else {
        return Ok(InboundApplyOutcome::AlreadySeen);
    };
    let Some(verified) = verified else {
        return Ok(InboundApplyOutcome::NotForUs);
    };

    let sender_subject = Subject {
        user: verified.inner.body.sender_user,
        device: verified.inner.body.sender_device,
    };
    if let Some(expected) = expected_direct_sender
        && sender_subject != expected
    {
        return Err(InboundApplyError::Reject(
            BlindRejectReason::UnauthorizedPeer,
        ));
    }

    let parent_domain = verified.inner.body.parent_domain;
    let scope = verified.scope;
    let seen_cursor = persist_seen.then_some(cursor).flatten();

    let BlindPayloadV1::Inline {
        namespace,
        topic,
        data,
    } = verified.inner.body.payload;

    match namespace {
        BlindNamespaceV1::System => match topic.as_str() {
            SYS_TOPIC_DOMAIN_DELTA_CAPSULE => {
                let capsule = DomainDeltaCapsuleV1::from_canonical_bytes(&data)
                    .map_err(|_| InboundApplyError::Reject(BlindRejectReason::InvalidEnvelope))?;
                if capsule.parent_space_domain != parent_domain {
                    return Err(InboundApplyError::Reject(
                        BlindRejectReason::InvalidEnvelope,
                    ));
                }
                match scope {
                    VerifiedBlindScope::User(u) if u == local_user => {}
                    VerifiedBlindScope::Conversation {
                        conversation_domain,
                    } if capsule.target_domain == conversation_domain => {}
                    _ => {
                        return Err(InboundApplyError::Reject(
                            BlindRejectReason::UnauthorizedPeer,
                        ));
                    }
                }
                let local_ep = inner.endpoint.id();
                let capsule_target = capsule.target_domain;
                let expected_direct = expected_direct_sender.is_some();
                let fact_resources: Vec<(ResourceRef, protocol_types::FactId)> = capsule
                    .facts
                    .iter()
                    .map(|f| {
                        (
                            ResourceRef {
                                domain: capsule_target,
                                resource: f.encrypted.header.context.resource,
                            },
                            f.id(),
                        )
                    })
                    .collect();

                let (report, has_deferred) = inner
                    .with_durable_transition(move |state| {
                        state.invalidate_authoritative_peers();
                        let (report, settled_any, genesis_anchor) = {
                            let RuntimeState { host, entropy, .. } = state;
                            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                            let mut settled_any = false;
                            let report = match host.accept_domain_delta_capsule(&capsule, entropy) {
                                Ok(mut report) => {
                                    if settle_capsule_pending_seals(host, &capsule, entropy)? {
                                        settled_any = true;
                                        let second =
                                            host.accept_domain_delta_capsule(&capsule, entropy)?;
                                        report.controls_applied += second.controls_applied;
                                        report.facts_retained += second.facts_retained;
                                        report.objects_cached += second.objects_cached;
                                        report.deferred_controls = second.deferred_controls;
                                        report.deferred_facts = second.deferred_facts;
                                        report.missing_objects = second.missing_objects;
                                    }
                                    report
                                }
                                Err(ProductError::Rule(RuleError::WaitingSeal)) => {
                                    if settle_capsule_pending_seals(host, &capsule, entropy)? {
                                        settled_any = true;
                                        host.accept_domain_delta_capsule(&capsule, entropy)?
                                    } else {
                                        return Err(RuntimeError::Product(ProductError::Rule(
                                            RuleError::WaitingSeal,
                                        )));
                                    }
                                }
                                Err(err) => return Err(err.into()),
                            };
                            let genesis_anchor = host
                                .host()
                                .session()
                                .ok()
                                .and_then(|s| s.kernel().ok())
                                .and_then(|k| k.authority(capsule_target).ok())
                                .map(|a| a.domain_index_binding().genesis);
                            (report, settled_any, genesis_anchor)
                        };
                        if let Some(genesis) = genesis_anchor {
                            state
                                .domain_anchors
                                .entry(capsule_target)
                                .or_insert(genesis);
                        }
                        if report.controls_applied > 0
                            || report.facts_retained > 0
                            || report.objects_cached > 0
                            || settled_any
                        {
                            state.emit(ProductEvent::DomainConverged {
                                domain: capsule_target,
                                deferred_seals: Vec::new(),
                            });
                            if report.facts_retained > 0 || settled_any {
                                for (target, fact_id) in fact_resources {
                                    state.emit(ProductEvent::ResourceUpdated {
                                        target,
                                        version: Some(fact_id),
                                    });
                                }
                            }
                            state.collect_sync_peers(local_ep);
                        }
                        if report.controls_applied > 0 || settled_any {
                            let conv_parent = state
                                .host_mut()
                                .ok()
                                .and_then(|h| h.conversation_link(capsule_target).ok().flatten())
                                .map(|l| l.parent_domain);
                            if let Some(conv_parent) = conv_parent {
                                cursor_store::reset_parent_domain_cursors_for_key_update_in_state(
                                    state,
                                    conv_parent,
                                )?;
                            }
                        }
                        let has_deferred =
                            report.deferred_controls > 0 || report.deferred_facts > 0;
                        if !has_deferred {
                            cursor_store::commit_seen_and_optional_cursor_in_state(
                                state,
                                envelope_id,
                                expires_at_ms,
                                now_ms,
                                seen_cursor,
                            )?;
                        }
                        Ok((report, has_deferred))
                    })
                    .await??;

                inner.reconcile_gossip_topics();
                if report.deferred_controls > 0
                    || report.deferred_facts > 0
                    || !report.missing_objects.is_empty()
                {
                    inner.notify_sync_work();
                }
                if has_deferred {
                    if expected_direct {
                        return Err(InboundApplyError::Transient(RuntimeError::Rule(
                            replica_kernel::RuleError::WaitingSeal,
                        )));
                    }
                    return Ok(InboundApplyOutcome::Deferred);
                }
                Ok(InboundApplyOutcome::AppliedOther)
            }
            SYS_TOPIC_CONVERSATION_INVITE => {
                if !matches!(scope, VerifiedBlindScope::User(u) if u == local_user) {
                    return Err(InboundApplyError::Reject(
                        BlindRejectReason::UnauthorizedPeer,
                    ));
                }
                let invite = ConversationInvitePayloadV1::from_canonical_bytes(&data)
                    .map_err(|_| InboundApplyError::Reject(BlindRejectReason::InvalidEnvelope))?;
                if invite.parent_domain != parent_domain {
                    return Err(InboundApplyError::Reject(
                        BlindRejectReason::InvalidEnvelope,
                    ));
                }
                let local_ep = inner.endpoint.id();
                let conv_domain = inner
                    .with_durable_transition(move |state| {
                        state.invalidate_authoritative_peers();
                        let (link, entrypoints) = {
                            let RuntimeState { host, entropy, .. } = state;
                            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                            host.accept_verified_conversation_invite(
                                sender_subject,
                                invite,
                                now_ms,
                                entropy,
                            )?
                        };
                        state
                            .domain_anchors
                            .entry(link.conversation_domain)
                            .or_insert(link.conversation_genesis);
                        for (ep, raw_addrs) in entrypoints {
                            for raw in raw_addrs {
                                if let Some(addr) = sync::parse_transport_addr(&raw) {
                                    state.insert_peer_addr(ep, addr);
                                }
                            }
                        }
                        state.collect_sync_peers(local_ep);
                        state.emit(ProductEvent::DomainConverged {
                            domain: link.conversation_domain,
                            deferred_seals: Vec::new(),
                        });
                        state.emit(ProductEvent::SpaceChanged {
                            space: link.parent_space,
                            domain: link.parent_domain,
                        });
                        cursor_store::reset_parent_domain_cursors_for_key_update_in_state(
                            state,
                            link.parent_domain,
                        )?;
                        cursor_store::commit_seen_and_optional_cursor_in_state(
                            state,
                            envelope_id,
                            expires_at_ms,
                            now_ms,
                            seen_cursor,
                        )?;
                        Ok(link.conversation_domain)
                    })
                    .await??;

                inner.reconcile_gossip_topics();
                inner.notify_domain_gossip(conv_domain, SyncHintKind::DomainControlUpdated);
                inner.notify_sync_work();
                Ok(InboundApplyOutcome::AppliedInvite)
            }
            SYS_TOPIC_CONVERSATION_RECEIPT => {
                let VerifiedBlindScope::Conversation {
                    conversation_domain,
                } = scope
                else {
                    return Err(InboundApplyError::Reject(
                        BlindRejectReason::UnauthorizedPeer,
                    ));
                };
                let receipt = ConversationReceiptPayloadV1::from_canonical_bytes(&data)
                    .map_err(|_| InboundApplyError::Reject(BlindRejectReason::InvalidEnvelope))?;
                if receipt.parent_space_domain != parent_domain
                    || receipt.conversation_domain != conversation_domain
                {
                    return Err(InboundApplyError::Reject(
                        BlindRejectReason::UnauthorizedPeer,
                    ));
                }
                inner
                    .with_durable_transition(move |state| {
                        let link_space = {
                            let RuntimeState { host, entropy, .. } = state;
                            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                            let _ = host.record_conversation_receipt(
                                conversation_domain,
                                sender_subject.user,
                                receipt.kind,
                                &receipt.up_to_message_id,
                                receipt.up_to_created_at_ms,
                                entropy,
                            )?;
                            host.conversation_link(conversation_domain)?
                                .map(|l| (l.parent_space, l.parent_domain))
                        };
                        state.emit(ProductEvent::DomainConverged {
                            domain: conversation_domain,
                            deferred_seals: Vec::new(),
                        });
                        if let Some((space, domain)) = link_space {
                            state.emit(ProductEvent::SpaceChanged { space, domain });
                        } else {
                            state.emit(ProductEvent::DomainConverged {
                                domain: parent_domain,
                                deferred_seals: Vec::new(),
                            });
                        }
                        cursor_store::commit_seen_and_optional_cursor_in_state(
                            state,
                            envelope_id,
                            expires_at_ms,
                            now_ms,
                            seen_cursor,
                        )?;
                        Ok(())
                    })
                    .await??;
                Ok(InboundApplyOutcome::AppliedOther)
            }
            SYS_TOPIC_WRITE_GRANT => {
                if !matches!(scope, VerifiedBlindScope::User(u) if u == local_user) {
                    return Err(InboundApplyError::Reject(
                        BlindRejectReason::UnauthorizedPeer,
                    ));
                }
                let grant = SignedGrantV1::from_canonical_bytes(&data)
                    .map_err(|_| InboundApplyError::Reject(BlindRejectReason::InvalidEnvelope))?;
                if grant.verify_signature().is_err() {
                    return Err(InboundApplyError::Reject(
                        BlindRejectReason::InvalidEnvelope,
                    ));
                }
                let Some(action) = grant.write_resource() else {
                    return Err(InboundApplyError::Reject(
                        BlindRejectReason::InvalidEnvelope,
                    ));
                };
                if action.domain != parent_domain
                    || action.grantee != local_user
                    || grant.issuer.subject != sender_subject
                {
                    return Err(InboundApplyError::Reject(
                        BlindRejectReason::UnauthorizedPeer,
                    ));
                }
                inner
                    .with_durable_transition(move |state| {
                        {
                            let RuntimeState { host, entropy, .. } = state;
                            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                            let _ = host.import_write_resource_grant(grant, entropy)?;
                        }
                        state.emit(ProductEvent::DomainConverged {
                            domain: parent_domain,
                            deferred_seals: Vec::new(),
                        });
                        cursor_store::commit_seen_and_optional_cursor_in_state(
                            state,
                            envelope_id,
                            expires_at_ms,
                            now_ms,
                            seen_cursor,
                        )?;
                        Ok(())
                    })
                    .await??;
                Ok(InboundApplyOutcome::AppliedOther)
            }
            SYS_TOPIC_MANAGEMENT_PROPOSAL => {
                if !matches!(scope, VerifiedBlindScope::User(u) if u == local_user) {
                    return Err(InboundApplyError::Reject(
                        BlindRejectReason::UnauthorizedPeer,
                    ));
                }
                let proposal = BlindManagementProposalWireV1::from_canonical_bytes(&data)
                    .map_err(|_| InboundApplyError::Reject(BlindRejectReason::InvalidEnvelope))?;
                match &proposal.request {
                    replica_kernel::replication::ManagementSubmitRequest::Domain {
                        request,
                        ..
                    } if request.body.scope == ControlScope::Domain(parent_domain)
                        && request.body.requester.subject == sender_subject => {}
                    _ => {
                        return Err(InboundApplyError::Reject(
                            BlindRejectReason::UnauthorizedPeer,
                        ));
                    }
                }
                let now_secs = current_unix_secs();
                let local_ep = inner.endpoint.id();
                let operation_id = proposal.operation_id;
                let request = proposal.request;
                let (accepted_domain, decision_outbox_id) = inner
                    .with_durable_transition(move |state| {
                        let identity_profile = state.identity_profile;
                        let protocol_profile = state.protocol_profile;
                        let resp = {
                            let RuntimeState { host, entropy, .. } = state;
                            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                            host.receive_domain_management_request_from_verified_peer(
                                sender_subject,
                                identity_profile,
                                protocol_profile,
                                request,
                                now_secs,
                                entropy,
                            )?
                        };
                        let mut accepted_domain = None;
                        let mut queued_decision = None;
                        let current_head = || {
                            state
                                .session()
                                .ok()
                                .and_then(|s| s.kernel().ok())
                                .and_then(|k| k.authority(parent_domain).ok())
                                .and_then(|a| a.current_control().ok())
                        };
                        let decision_info = match resp {
                            ManagementSubmitResponse::AcceptedDomain(_) => {
                                state.invalidate_authoritative_peers();
                                state.collect_sync_peers(local_ep);
                                state.emit(ProductEvent::DomainConverged {
                                    domain: parent_domain,
                                    deferred_seals: Vec::new(),
                                });
                                accepted_domain = Some(parent_domain);
                                None
                            }
                            ManagementSubmitResponse::Rejected => Some((
                                ManagementDecisionOutcomeV1::Rejected {
                                    reason: "management proposal rejected by domain host"
                                        .to_owned(),
                                },
                                current_head(),
                            )),
                            ManagementSubmitResponse::StaleDomain { head, .. } => {
                                Some((ManagementDecisionOutcomeV1::StaleDomain, Some(head)))
                            }
                            ManagementSubmitResponse::NotHost { .. } => {
                                Some((ManagementDecisionOutcomeV1::NotHost, current_head()))
                            }
                            ManagementSubmitResponse::AcceptedUser(_)
                            | ManagementSubmitResponse::StaleUser { .. } => None,
                        };
                        if let Some((outcome, head_hint)) = decision_info {
                            let decision = ManagementDecisionPayloadV1 {
                                parent_space_domain: parent_domain,
                                target_domain: parent_domain,
                                operation_id,
                                outcome,
                                head_hint,
                            };
                            let entry_id = format!(
                                "mgmt-decision:{:02x}{:02x}{:02x}{:02x}:{now_ms}",
                                operation_id.as_bytes()[0],
                                operation_id.as_bytes()[1],
                                operation_id.as_bytes()[2],
                                operation_id.as_bytes()[3],
                            );
                            let entry = peer_workflows::LocalBlindOutboxEntryV1 {
                                entry_id: entry_id.clone(),
                                parent_domain,
                                target_domain: parent_domain,
                                payload:
                                    peer_workflows::LocalBlindOutboxPayloadV1::ManagementDecision {
                                        decision: Box::new(decision),
                                        recipient: sender_subject,
                                    },
                                created_at_ms: now_ms,
                            };
                            let RuntimeState { host, entropy, .. } = state;
                            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                            host.upsert_blind_outbox_entry(entry, entropy)?;
                            queued_decision = Some(entry_id);
                        }
                        cursor_store::commit_seen_and_optional_cursor_in_state(
                            state,
                            envelope_id,
                            expires_at_ms,
                            now_ms,
                            seen_cursor,
                        )?;
                        Ok((accepted_domain, queued_decision))
                    })
                    .await??;

                if let Some(domain) = accepted_domain {
                    inner.reconcile_gossip_topics();
                    inner.evict_unauthorized_peers(domain);
                    Box::pin(inner.reconcile_private_conversations_for_parent(domain)).await;
                    inner.notify_domain_gossip(domain, SyncHintKind::DomainControlUpdated);
                    inner.notify_sync_work();
                }
                if let Some(_entry_id) = decision_outbox_id {
                    let _ = Box::pin(outbox::flush_blind_outbox_best_effort(inner)).await;
                }
                Ok(InboundApplyOutcome::AppliedOther)
            }
            SYS_TOPIC_MANAGEMENT_DECISION => {
                if !matches!(scope, VerifiedBlindScope::User(u) if u == local_user) {
                    return Err(InboundApplyError::Reject(
                        BlindRejectReason::UnauthorizedPeer,
                    ));
                }
                let decision = ManagementDecisionPayloadV1::from_canonical_bytes(&data)
                    .map_err(|_| InboundApplyError::Reject(BlindRejectReason::InvalidEnvelope))?;
                if decision.parent_space_domain != parent_domain {
                    return Err(InboundApplyError::Reject(
                        BlindRejectReason::InvalidEnvelope,
                    ));
                }
                let needs_resync = inner
                    .with_durable_transition(move |state| {
                        let applied = {
                            let RuntimeState { host, entropy, .. } = state;
                            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                            host.apply_management_decision(sender_subject, &decision, entropy)?
                        };
                        let mut needs_resync = false;
                        state.hydrate_blind_cursor_state();
                        if applied.as_ref().is_some_and(|st| st.phase.is_terminal()) {
                            let _ = state
                                .blind_cursor_state
                                .clear_blind_relayed_outbox(decision.operation_id);
                        }
                        if let Some(st) = applied {
                            needs_resync = st.phase == OutboxPhase::NeedsResync;
                            state.emit(ProductEvent::OutboxUpdated {
                                operation: decision.operation_id,
                                phase: st.phase,
                            });
                            state.emit(ProductEvent::OperationUpdated {
                                operation: decision.operation_id,
                                domain: Some(decision.target_domain),
                                space: None,
                                resource: None,
                            });
                        }
                        cursor_store::commit_seen_and_optional_cursor_in_state(
                            state,
                            envelope_id,
                            expires_at_ms,
                            now_ms,
                            seen_cursor,
                        )?;
                        Ok(needs_resync)
                    })
                    .await??;

                if needs_resync {
                    inner.notify_sync_work();
                }
                Ok(InboundApplyOutcome::AppliedOther)
            }
            _ => Err(InboundApplyError::Reject(
                BlindRejectReason::InvalidEnvelope,
            )),
        },
        BlindNamespaceV1::App(app_id) => {
            if !matches!(scope, VerifiedBlindScope::User(u) if u == local_user) {
                return Err(InboundApplyError::Reject(
                    BlindRejectReason::UnauthorizedPeer,
                ));
            }
            inner
                .with_durable_transition(move |state| {
                    state.emit(ProductEvent::MemberChannelMessageReceived {
                        parent_domain,
                        app_id,
                        channel: topic,
                        sender_subject,
                        payload: data,
                    });
                    cursor_store::commit_seen_and_optional_cursor_in_state(
                        state,
                        envelope_id,
                        expires_at_ms,
                        now_ms,
                        seen_cursor,
                    )?;
                    Ok(())
                })
                .await??;
            Ok(InboundApplyOutcome::AppliedOther)
        }
    }
}

fn collect_shared_custody_domains<R: InstallationRepository, O: ObjectRepository>(
    state: &mut RuntimeState<R, O>,
    peer_user: UserId,
) -> Vec<AccessDomainId> {
    let mut domains = BTreeSet::new();
    let Ok(host) = state.host_mut() else {
        return Vec::new();
    };
    if let Some(local) = host.status().subject
        && let Ok(session) = host.host().session()
        && let Ok(kernel) = session.kernel()
    {
        for dom in kernel.domain_ids() {
            if let Ok(auth) = kernel.authority(dom)
                && auth.can_read_content(local.user).is_ok()
                && auth.can_read_content(peer_user).is_ok()
            {
                domains.insert(dom);
            }
        }
    }
    if let Ok(links) = host.list_conversation_links(None) {
        for link in links {
            domains.insert(link.parent_domain);
        }
    }
    domains.into_iter().collect()
}
