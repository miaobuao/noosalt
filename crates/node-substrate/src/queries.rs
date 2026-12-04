//! Bounded paginated queries over hot control state and LRU-accelerated normalized KV rows,
//! plus `NS_KEY_SHARDS` sharded HPKE storage and O(log S) user-range lookup.

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU16, NonZeroU32};

use bytes::Bytes;
use replica_kernel::{
    AccessDomainId, BlobChunkId, CanonicalSet, CipherObjectV1, DeviceEndpointBeaconV1, DeviceId,
    DeviceRef, DeviceStatus, DomainControlId, DomainControlOp, DomainControlRecordV1, DomainState,
    EndpointId, HpkePublicKey, KernelError, KeyShardInclusionProofV1, KeyShardV1, LocalWorkEntry,
    MAX_RECONCILE_OFFER_IDS_PER_STEP, ManifestBranchNodeV1, ManifestBranchRef, ObjectFrontierTipV1,
    ObjectGenesisV1, ObjectHeadStateV1, ObjectId, PhaseSecret, RECONCILE_ID_LIST_THRESHOLD,
    RECONCILE_SPLIT_FACTOR, RangeFingerprint, ReconcileAccumulator, ReconcileBound, ReconcileIndex,
    ReconcileMessageV1, ReconcileRangePayload, ReconcileStore, RecordId, RecordMetaV1,
    RecordPlaintextV1, RefScope, Role, SignedRecordV1, SubkeyId, UserControlRecordV1, UserId,
    WireValue, can_user_edit_object, open_manifest_branch,
};

use crate::hal::{HalError, KeyRange, KvWriteOp, PageCursor, ScanDirection};
use crate::lifecycle::{CachedObjectHead, LocalNode, MAX_CACHED_TIPS_PER_OBJECT, NodeError};
use crate::store_schema::{
    NS_BLOB_REFCOUNTS, NS_KEY_SHARDS, NS_OBJECT_TIPS, NS_PENDING_MANIFEST_INDEX, NS_PHASE_RECORDS,
    NS_RECONCILE_INDEX, NS_RECORD_INDEX, NS_RECORD_SCOPE_INDEX, NS_RECORDS, NS_REJECTED_RECORDS,
    NS_SCOPE_ORIGIN_INDEX, NS_TREE_BLOB_OWNERS, StoredRecordRowV1, blob_refcount_key,
    decode_and_verify_scope_origin_value, decode_key_shard_bundle, decode_reconcile_accumulator,
    encode_key_shard_bundle, key_shard_key, key_shard_prefix, parse_phase_record_key,
    parse_record_scope_index_key, parse_scope_origin_index_key, phase_record_prefix,
    reconcile_bucket_prefix, reconcile_domain_total_key, reconcile_object_key,
    record_index_bucket_prefix, record_index_key, record_object_prefix, record_row_key,
    record_scope_index_key, record_scope_prefix, scope_origin_index_key, tree_blob_owner_key,
    unseal_pending_manifest_row, verify_object_tip_mac,
};

/// Bounded pagination limit (`1..=256`, default `64`) for `LocalNode::read_tips`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TipsPageLimit(NonZeroU16);

impl TipsPageLimit {
    pub const MAX: u16 = 256;
    pub const DEFAULT: Self = Self(NonZeroU16::MIN.saturating_add(63));

    pub const fn new(raw: u16) -> Option<Self> {
        let Some(nz) = NonZeroU16::new(raw) else {
            return None;
        };
        if nz.get() > Self::MAX {
            return None;
        }
        Some(Self(nz))
    }

    pub const fn clamped(raw: u16) -> Self {
        let clamped = if raw == 0 {
            1
        } else if raw > Self::MAX {
            Self::MAX
        } else {
            raw
        };
        match NonZeroU16::new(clamped) {
            Some(nz) => Self(nz),
            None => Self::DEFAULT,
        }
    }

    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

impl Default for TipsPageLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TipsQuery {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub cursor: Option<RecordId>,
    pub limit: TipsPageLimit,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordSummary {
    pub record_id: RecordId,
    pub causal_height: u64,
    pub scope: RefScope,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordSummaryPage {
    items: Vec<RecordSummary>,
    next_cursor: Option<RecordId>,
    snapshot_rev: u64,
}

impl RecordSummaryPage {
    pub fn new(items: Vec<RecordSummary>, has_more: bool, snapshot_rev: u64) -> Self {
        let next_cursor = if has_more {
            items.last().map(|s| s.record_id)
        } else {
            None
        };
        Self {
            items,
            next_cursor,
            snapshot_rev,
        }
    }

    pub fn items(&self) -> &[RecordSummary] {
        &self.items
    }

    pub const fn next_cursor(&self) -> Option<RecordId> {
        self.next_cursor
    }

    pub const fn snapshot_rev(&self) -> u64 {
        self.snapshot_rev
    }

    pub fn into_parts(self) -> (Vec<RecordSummary>, Option<RecordId>, u64) {
        (self.items, self.next_cursor, self.snapshot_rev)
    }
}

/// Hard-capped page limit for `query_object_records_async` (`1..=256`, default `64`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ObjectRecordPageLimit(NonZeroU16);

impl ObjectRecordPageLimit {
    pub const MAX: u16 = 256;
    pub const DEFAULT: Self = Self(NonZeroU16::MIN.saturating_add(63));

    pub const fn new(raw: u16) -> Option<Self> {
        let Some(nz) = NonZeroU16::new(raw) else {
            return None;
        };
        if nz.get() > Self::MAX {
            return None;
        }
        Some(Self(nz))
    }

    pub const fn clamped(raw: u16) -> Self {
        let clamped = if raw == 0 {
            1
        } else if raw > Self::MAX {
            Self::MAX
        } else {
            raw
        };
        match NonZeroU16::new(clamped) {
            Some(nz) => Self(nz),
            None => Self::DEFAULT,
        }
    }

    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

impl Default for ObjectRecordPageLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectHeadSummary {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub genesis: ObjectGenesisV1,
    pub canonical_genesis_id: RecordId,
    pub genesis_policy_phase: DomainControlId,
    pub admitted_count: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ObjectRecordCursor {
    pub causal_height: u64,
    pub record_id: RecordId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectRecordQuery {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub scope: RefScope,
    pub direction: ScanDirection,
    pub cursor: Option<ObjectRecordCursor>,
    pub limit: ObjectRecordPageLimit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubkeyOriginSummary {
    pub subkey_id: SubkeyId,
    pub origin_causal_height: u64,
    pub origin_record_id: RecordId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubkeyOriginQuery {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub direction: ScanDirection,
    pub cursor: Option<ObjectRecordCursor>,
    pub limit: ObjectRecordPageLimit,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubkeyOriginPage {
    items: Vec<SubkeyOriginSummary>,
    next_cursor: Option<ObjectRecordCursor>,
    snapshot_rev: u64,
}

impl SubkeyOriginPage {
    pub fn new(items: Vec<SubkeyOriginSummary>, has_more: bool, snapshot_rev: u64) -> Self {
        let next_cursor = if has_more {
            items.last().map(|s| ObjectRecordCursor {
                causal_height: s.origin_causal_height,
                record_id: s.origin_record_id,
            })
        } else {
            None
        };
        Self {
            items,
            next_cursor,
            snapshot_rev,
        }
    }

    pub fn items(&self) -> &[SubkeyOriginSummary] {
        &self.items
    }

    pub const fn next_cursor(&self) -> Option<ObjectRecordCursor> {
        self.next_cursor
    }

    pub const fn snapshot_rev(&self) -> u64 {
        self.snapshot_rev
    }

    pub fn into_parts(self) -> (Vec<SubkeyOriginSummary>, Option<ObjectRecordCursor>, u64) {
        (self.items, self.next_cursor, self.snapshot_rev)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedObjectRecordPage {
    items: Vec<AdmittedObjectRecord>,
    next_cursor: Option<ObjectRecordCursor>,
    snapshot_rev: u64,
}

impl AdmittedObjectRecordPage {
    pub fn new(items: Vec<AdmittedObjectRecord>, has_more: bool, snapshot_rev: u64) -> Self {
        let next_cursor = if has_more {
            items.last().map(|r| ObjectRecordCursor {
                causal_height: r.causal_height,
                record_id: r.record_id,
            })
        } else {
            None
        };
        Self {
            items,
            next_cursor,
            snapshot_rev,
        }
    }

    pub fn items(&self) -> &[AdmittedObjectRecord] {
        &self.items
    }

    pub const fn next_cursor(&self) -> Option<ObjectRecordCursor> {
        self.next_cursor
    }

    pub const fn snapshot_rev(&self) -> u64 {
        self.snapshot_rev
    }

    pub fn into_parts(self) -> (Vec<AdmittedObjectRecord>, Option<ObjectRecordCursor>, u64) {
        (self.items, self.next_cursor, self.snapshot_rev)
    }
}

/// Hard-capped page limit for `query_domain_members` (`1..=256`, default `64`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct RosterPageLimit(NonZeroU16);

impl RosterPageLimit {
    pub const MAX: u16 = 256;
    pub const DEFAULT: Self = Self(NonZeroU16::MIN.saturating_add(63));

    pub const fn new(raw: u16) -> Option<Self> {
        let Some(nz) = NonZeroU16::new(raw) else {
            return None;
        };
        if nz.get() > Self::MAX {
            return None;
        }
        Some(Self(nz))
    }

    pub const fn clamped(raw: u16) -> Self {
        let clamped = if raw == 0 {
            1
        } else if raw > Self::MAX {
            Self::MAX
        } else {
            raw
        };
        match NonZeroU16::new(clamped) {
            Some(nz) => Self(nz),
            None => Self::DEFAULT,
        }
    }

    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

impl Default for RosterPageLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RosterPageQuery {
    pub domain: AccessDomainId,
    pub cursor: Option<UserId>,
    pub limit: RosterPageLimit,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainRosterPage {
    items: Vec<(UserId, Role)>,
    next_cursor: Option<UserId>,
    snapshot_rev: u64,
}

impl DomainRosterPage {
    pub fn new(items: Vec<(UserId, Role)>, has_more: bool, snapshot_rev: u64) -> Self {
        let next_cursor = if has_more {
            items.last().map(|(u, _)| *u)
        } else {
            None
        };
        Self {
            items,
            next_cursor,
            snapshot_rev,
        }
    }

    pub fn items(&self) -> &[(UserId, Role)] {
        &self.items
    }

    pub const fn next_cursor(&self) -> Option<UserId> {
        self.next_cursor
    }

    pub const fn snapshot_rev(&self) -> u64 {
        self.snapshot_rev
    }

    pub fn into_parts(self) -> (Vec<(UserId, Role)>, Option<UserId>, u64) {
        (self.items, self.next_cursor, self.snapshot_rev)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserDeviceStatus {
    ManagementHost,
    Active,
    Retired,
}

impl UserDeviceStatus {
    pub const fn is_management_host(self) -> bool {
        matches!(self, Self::ManagementHost)
    }

    pub const fn is_retired(self) -> bool {
        matches!(self, Self::Retired)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserDeviceSummary {
    pub device: DeviceId,
    pub endpoint: Option<EndpointId>,
    pub status: UserDeviceStatus,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedObjectRecord {
    pub record_id: RecordId,
    pub signed: SignedRecordV1,
    pub plaintext: RecordPlaintextV1,
    pub causal_height: u64,
    pub scope: RefScope,
}

impl LocalNode {
    // ==================== Hot Control-Plane Queries ====================

    pub fn user_devices(&self, user: UserId) -> Result<Vec<UserDeviceSummary>, NodeError> {
        let guard = self.lock_inner()?;
        let Some(st) = guard.users.get(&user) else {
            return Ok(Vec::new());
        };
        let mgmt_host = st.management_host();
        Ok(st
            .devices()
            .iter()
            .map(|(&device, dev_status)| match dev_status {
                DeviceStatus::Active { .. } => UserDeviceSummary {
                    device,
                    endpoint: guard
                        .device_endpoints
                        .endpoint_for(DeviceRef { user, device }, st),
                    status: if mgmt_host == Some(device) {
                        UserDeviceStatus::ManagementHost
                    } else {
                        UserDeviceStatus::Active
                    },
                },
                DeviceStatus::Retired => UserDeviceSummary {
                    device,
                    endpoint: None,
                    status: UserDeviceStatus::Retired,
                },
            })
            .collect())
    }

    pub fn device_endpoint(&self, device: DeviceRef) -> Result<Option<EndpointId>, NodeError> {
        let guard = self.lock_inner()?;
        let Some(st) = guard.users.get(&device.user) else {
            return Ok(None);
        };
        Ok(guard.device_endpoints.endpoint_for(device, st))
    }

    pub fn device_endpoint_beacon(
        &self,
        device: DeviceRef,
    ) -> Result<Option<DeviceEndpointBeaconV1>, NodeError> {
        let guard = self.lock_inner()?;
        let Some(st) = guard.users.get(&device.user) else {
            return Ok(None);
        };
        Ok(guard.device_endpoints.beacon_for(device, st).cloned())
    }

    pub fn user_endpoint_beacons(
        &self,
        user: UserId,
    ) -> Result<Vec<DeviceEndpointBeaconV1>, NodeError> {
        let guard = self.lock_inner()?;
        let Some(st) = guard.users.get(&user) else {
            return Ok(Vec::new());
        };
        Ok(guard.device_endpoints.beacons_for_user(st))
    }

    pub fn endpoint_beacons_for_users(
        &self,
        users: &BTreeSet<UserId>,
    ) -> Result<Vec<DeviceEndpointBeaconV1>, NodeError> {
        let guard = self.lock_inner()?;
        let mut out = Vec::new();
        for &user in users {
            let Some(st) = guard.users.get(&user) else {
                continue;
            };
            out.extend(guard.device_endpoints.beacons_for_user(st));
        }
        Ok(out)
    }

    pub fn all_endpoint_beacons(&self) -> Result<Vec<DeviceEndpointBeaconV1>, NodeError> {
        let guard = self.lock_inner()?;
        Ok(guard
            .device_endpoints
            .all_beacons()
            .filter(|b| {
                guard
                    .users
                    .get(&b.user)
                    .is_some_and(|st| st.is_device_active(b.device))
            })
            .cloned()
            .collect())
    }

    pub fn user_control_records(
        &self,
        user: UserId,
    ) -> Result<Vec<UserControlRecordV1>, NodeError> {
        let guard = self.lock_inner()?;
        Ok(guard
            .users
            .get(&user)
            .map(|st| st.records().to_vec())
            .unwrap_or_default())
    }

    pub fn all_user_controls(&self) -> Result<Vec<UserControlRecordV1>, NodeError> {
        let guard = self.lock_inner()?;
        let mut out = Vec::new();
        for st in guard.users.values() {
            out.extend(st.records().iter().cloned());
        }
        Ok(out)
    }

    pub fn is_device_active(&self, device: DeviceRef) -> Result<bool, NodeError> {
        let guard = self.lock_inner()?;
        Ok(guard
            .users
            .get(&device.user)
            .is_some_and(|st| st.is_device_active(device.device)))
    }

    pub fn user_active_device_hpke_keys(
        &self,
        user: UserId,
    ) -> Result<Vec<(DeviceId, HpkePublicKey)>, NodeError> {
        let guard = self.lock_inner()?;
        let Some(st) = guard.users.get(&user) else {
            return Ok(Vec::new());
        };
        Ok(st
            .devices()
            .iter()
            .filter_map(|(&dev_id, &status)| match status {
                DeviceStatus::Active { hpke_pubkey, .. } => Some((dev_id, hpke_pubkey)),
                DeviceStatus::Retired => None,
            })
            .collect())
    }

    pub fn active_device_hpke_key(
        &self,
        dev: DeviceRef,
    ) -> Result<Option<HpkePublicKey>, NodeError> {
        let guard = self.lock_inner()?;
        let Some(st) = guard.users.get(&dev.user) else {
            return Ok(None);
        };
        Ok(st.active_device_hpke_key(dev.device))
    }

    pub fn domain_state(&self, domain: AccessDomainId) -> Result<Option<DomainState>, NodeError> {
        let guard = self.lock_inner()?;
        Ok(guard.domains.get(&domain).cloned())
    }

    pub fn list_domains(&self) -> Result<Vec<AccessDomainId>, NodeError> {
        let guard = self.lock_inner()?;
        Ok(guard.domains.keys().copied().collect())
    }

    /// Returns every joined domain paired with its optional parent domain without cloning `DomainState`.
    pub fn domain_parent_map(
        &self,
    ) -> Result<BTreeMap<AccessDomainId, Option<AccessDomainId>>, NodeError> {
        let guard = self.lock_inner()?;
        Ok(guard
            .domains
            .iter()
            .map(|(&dom, st)| (dom, st.genesis().parent_domain()))
            .collect())
    }

    pub fn domain_control_records(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<DomainControlRecordV1>, NodeError> {
        let guard = self.lock_inner()?;
        Ok(guard
            .domains
            .get(&domain)
            .map(|d| d.control_records_topo().into_iter().cloned().collect())
            .unwrap_or_default())
    }

    pub fn domain_phase_secret(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
    ) -> Result<Option<PhaseSecret>, NodeError> {
        let guard = self.lock_inner()?;
        let _ = guard.unlocked()?;
        Ok(guard.resolve_phase_secret(domain, phase).cloned())
    }

    /// Returns all locally held non-preempted `PhaseSecret`s for `domain`, deduplicated by
    /// cryptographic `phase_secret_commit` in deterministic topological control order.
    pub fn domain_all_phase_secrets(
        &self,
        domain: AccessDomainId,
    ) -> Result<BTreeMap<DomainControlId, PhaseSecret>, NodeError> {
        let guard = self.lock_inner()?;
        let _ = guard.unlocked()?;
        let Some(dom) = guard.domains.get(&domain) else {
            return Ok(BTreeMap::new());
        };
        let mut out = BTreeMap::new();
        let mut seen_commits = BTreeSet::new();
        for dc in dom.control_records_topo() {
            let cid = dc.control_id();
            if dom.is_phase_preempted(cid) {
                continue;
            }
            let Some(sec) = guard.resolve_phase_secret(domain, cid) else {
                continue;
            };
            if let Some(commit) = dom.effective_phase_secret_commit(cid)
                && !seen_commits.insert(commit)
            {
                continue;
            }
            out.insert(cid, sec.clone());
        }
        Ok(out)
    }

    pub fn effective_role(
        &self,
        domain: AccessDomainId,
        user: UserId,
    ) -> Result<Option<Role>, NodeError> {
        let guard = self.lock_inner()?;
        let Some(dom) = guard.domains.get(&domain) else {
            return Ok(None);
        };
        let parent = guard.parent_domain_of(dom);
        Ok(dom.effective_role(user, parent))
    }

    /// Evaluates `user`'s historical effective role at `policy_phase` in `domain` (including
    /// parent-domain authority intersection for managed child domains).
    pub fn effective_role_at_phase(
        &self,
        domain: AccessDomainId,
        user: UserId,
        phase: DomainControlId,
    ) -> Result<Option<Role>, NodeError> {
        let guard = self.lock_inner()?;
        let Some(dom) = guard.domains.get(&domain) else {
            return Ok(None);
        };
        let parent = guard.parent_domain_of(dom);
        Ok(dom.effective_role_at_phase(user, phase, parent))
    }

    pub fn is_publish_blocked_by_barrier(&self, domain: AccessDomainId) -> Result<bool, NodeError> {
        let guard = self.lock_inner()?;
        let Some(dom) = guard.domains.get(&domain) else {
            return Ok(false);
        };
        let parent = guard.parent_domain_of(dom);
        Ok(dom.has_unrotated_parent_revocation(parent))
    }

    pub fn query_domain_members(
        &self,
        query: RosterPageQuery,
    ) -> Result<DomainRosterPage, NodeError> {
        let guard = self.lock_inner()?;
        let _ = guard.unlocked()?;
        let Some(dom) = guard.domains.get(&query.domain) else {
            return Err(KernelError::UnknownDomain.into());
        };
        let parent_state = guard.parent_domain_of(dom);
        let limit = usize::from(query.limit.get());
        let mut items = Vec::with_capacity(limit.min(dom.members().len()));
        let mut has_more = false;
        let range = match query.cursor {
            Some(cur) => (std::ops::Bound::Excluded(cur), std::ops::Bound::Unbounded),
            None => (std::ops::Bound::Unbounded, std::ops::Bound::Unbounded),
        };
        for (&u, _) in dom.members().range(range) {
            let Some(eff) = dom.effective_role(u, parent_state) else {
                continue;
            };
            if items.len() == limit {
                has_more = true;
                break;
            }
            items.push((u, eff));
        }
        Ok(DomainRosterPage::new(items, has_more, guard.snapshot_rev))
    }

    pub fn list_local_works(&self) -> Result<Vec<LocalWorkEntry>, NodeError> {
        let guard = self.lock_inner()?;
        Ok(guard.local_works.clone())
    }

    fn collect_domain_control_chain_users(dom: &DomainState, out_users: &mut BTreeSet<UserId>) {
        out_users.insert(dom.genesis().founder);
        out_users.insert(dom.current_owner());
        for rec in dom.control_records_topo() {
            out_users.insert(rec.author.user);
            if let Some(replica_kernel::KeyDistributionPayloadV1::Inline { shard, .. }) =
                rec.key_distribution()
            {
                for entry in shard.entries() {
                    out_users.insert(entry.recipient.user);
                }
            }
            match &rec.op {
                DomainControlOp::TransferOwnership { new_owner } => {
                    out_users.insert(*new_owner);
                }
                DomainControlOp::GrantPhaseAccess { recipient, .. } => {
                    out_users.insert(recipient.user);
                }
                _ => {}
            }
        }
    }

    pub fn domain_member_user_controls(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<UserControlRecordV1>, NodeError> {
        let guard = self.lock_inner()?;
        let unlocked = guard.unlocked()?;
        let mut users = BTreeSet::new();
        users.insert(unlocked.local_device.user_id());
        if let Some(dom) = guard.domains.get(&domain) {
            Self::collect_domain_control_chain_users(dom, &mut users);
            for &u in dom.members().keys() {
                users.insert(u);
            }
            if let Some(pdom) = guard.parent_domain_of(dom) {
                Self::collect_domain_control_chain_users(pdom, &mut users);
            }
        }
        let mut out = Vec::new();
        for u in users {
            if let Some(st) = guard.users.get(&u) {
                out.extend(st.records().iter().cloned());
            }
        }
        Ok(out)
    }

    pub fn domain_essential_bootstrap_user_controls(
        &self,
        domain: AccessDomainId,
        extra_users: &[UserId],
    ) -> Result<Vec<UserControlRecordV1>, NodeError> {
        let guard = self.lock_inner()?;
        let unlocked = guard.unlocked()?;
        let mut users = BTreeSet::new();
        users.insert(unlocked.local_device.user_id());
        for &u in extra_users {
            users.insert(u);
        }
        if let Some(dom) = guard.domains.get(&domain) {
            Self::collect_domain_control_chain_users(dom, &mut users);
            if let Some(pdom) = guard.parent_domain_of(dom) {
                Self::collect_domain_control_chain_users(pdom, &mut users);
            }
        }
        let mut out = Vec::new();
        for u in users {
            if let Some(st) = guard.users.get(&u) {
                out.extend(st.records().iter().cloned());
            }
        }
        Ok(out)
    }

    /// Paginated slice of `(parent_domain_controls? ++ domain_controls?)` cloning ONLY the
    /// requested page `[offset..offset + limit)` without cloning the full control chain on every page.
    pub fn domain_sync_controls_page(
        &self,
        domain: AccessDomainId,
        include_parent: bool,
        include_domain: bool,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<DomainControlRecordV1>, bool), NodeError> {
        if !include_parent && !include_domain {
            return Ok((Vec::new(), false));
        }
        let guard = self.lock_inner()?;
        let _ = guard.unlocked()?;
        let Some(dom) = guard.domains.get(&domain) else {
            return Ok((Vec::new(), false));
        };
        let parent_refs: Vec<&DomainControlRecordV1> = if include_parent {
            guard
                .parent_domain_of(dom)
                .map(DomainState::control_records_topo)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let dom_refs: Vec<&DomainControlRecordV1> = if include_domain {
            dom.control_records_topo()
        } else {
            Vec::new()
        };
        let total = parent_refs.len().saturating_add(dom_refs.len());
        if offset >= total || limit == 0 {
            return Ok((Vec::new(), false));
        }
        let end = offset.saturating_add(limit).min(total);
        let has_more = end < total;
        let mut page = Vec::with_capacity(end - offset);
        for rec in parent_refs
            .into_iter()
            .chain(dom_refs)
            .skip(offset)
            .take(limit)
        {
            page.push(rec.clone());
        }
        Ok((page, has_more))
    }

    /// Paginated slice of `(essential_bootstrap_uc ++ remaining_member_uc)` cloning ONLY the
    /// requested page `[offset..offset + limit)` so 10,000-member syncs avoid $O(P \cdot N)$ clones.
    pub fn domain_sync_user_controls_page(
        &self,
        domain: AccessDomainId,
        extra_essential_users: &[UserId],
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<UserControlRecordV1>, bool), NodeError> {
        let guard = self.lock_inner()?;
        let unlocked = guard.unlocked()?;
        let mut essential_users = BTreeSet::new();
        essential_users.insert(unlocked.local_device.user_id());
        for &u in extra_essential_users {
            essential_users.insert(u);
        }
        let mut member_users = BTreeSet::new();
        if let Some(dom) = guard.domains.get(&domain) {
            Self::collect_domain_control_chain_users(dom, &mut essential_users);
            if let Some(pdom) = guard.parent_domain_of(dom) {
                Self::collect_domain_control_chain_users(pdom, &mut essential_users);
            }
            for &u in dom.members().keys() {
                if !essential_users.contains(&u) {
                    member_users.insert(u);
                }
            }
        }
        let mut skipped = 0usize;
        let mut page = Vec::with_capacity(limit);
        let mut has_more = false;
        for u in essential_users.into_iter().chain(member_users) {
            let Some(st) = guard.users.get(&u) else {
                continue;
            };
            let recs = st.records();
            if skipped.saturating_add(recs.len()) <= offset {
                skipped = skipped.saturating_add(recs.len());
                continue;
            }
            let start_in_user = offset.saturating_sub(skipped);
            skipped = offset;
            for rec in &recs[start_in_user..] {
                if page.len() < limit {
                    page.push(rec.clone());
                } else {
                    has_more = true;
                    return Ok((page, has_more));
                }
            }
        }
        Ok((page, has_more))
    }

    /// Precomputed ordered roster + prefix record counts for O(log N + limit) paginated user-control
    /// streaming across multi-page `SyncControls` without rebuilding user sets per page.
    pub fn build_domain_sync_user_controls_index(
        &self,
        domain: AccessDomainId,
        extra_essential_users: &[UserId],
    ) -> Result<(Vec<UserId>, Vec<usize>), NodeError> {
        let guard = self.lock_inner()?;
        let unlocked = guard.unlocked()?;
        let mut essential_users = BTreeSet::new();
        essential_users.insert(unlocked.local_device.user_id());
        for &u in extra_essential_users {
            essential_users.insert(u);
        }
        let mut member_users = BTreeSet::new();
        if let Some(dom) = guard.domains.get(&domain) {
            Self::collect_domain_control_chain_users(dom, &mut essential_users);
            if let Some(pdom) = guard.parent_domain_of(dom) {
                Self::collect_domain_control_chain_users(pdom, &mut essential_users);
            }
            for &u in dom.members().keys() {
                if !essential_users.contains(&u) {
                    member_users.insert(u);
                }
            }
        }
        let mut users = Vec::with_capacity(essential_users.len() + member_users.len());
        let mut prefix_counts = Vec::with_capacity(essential_users.len() + member_users.len());
        let mut running = 0usize;
        for u in essential_users.into_iter().chain(member_users) {
            let count = guard.users.get(&u).map_or(0, |st| st.records().len());
            if count == 0 {
                continue;
            }
            running = running.saturating_add(count);
            users.push(u);
            prefix_counts.push(running);
        }
        Ok((users, prefix_counts))
    }

    /// Reads one page of `UserControlRecordV1`s from a prebuilt `(users, prefix_counts)` index
    /// in O(log N + limit) time under the inner lock.
    pub fn domain_sync_user_controls_page_indexed(
        &self,
        users: &[UserId],
        prefix_counts: &[usize],
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<UserControlRecordV1>, bool), NodeError> {
        if users.is_empty() || users.len() != prefix_counts.len() {
            return Ok((Vec::new(), false));
        }
        let guard = self.lock_inner()?;
        let _ = guard.unlocked()?;
        let start_idx = prefix_counts.partition_point(|&cum| cum <= offset);
        if start_idx >= users.len() {
            return Ok((Vec::new(), false));
        }
        let mut skipped = if start_idx == 0 {
            0
        } else {
            prefix_counts[start_idx - 1]
        };
        let mut page = Vec::with_capacity(limit);
        for &u in &users[start_idx..] {
            let Some(st) = guard.users.get(&u) else {
                continue;
            };
            let recs = st.records();
            if skipped.saturating_add(recs.len()) <= offset {
                skipped = skipped.saturating_add(recs.len());
                continue;
            }
            let start_in_user = offset.saturating_sub(skipped);
            skipped = offset;
            for rec in &recs[start_in_user..] {
                if page.len() < limit {
                    page.push(rec.clone());
                } else {
                    return Ok((page, true));
                }
            }
        }
        Ok((page, false))
    }

    /// Returns `true` if `domain` currently lists at least one member whose `UserControlState`
    /// has not yet been hydrated locally (e.g. immediately after slim invitation admission).
    pub fn domain_has_missing_member_user_controls(
        &self,
        domain: AccessDomainId,
    ) -> Result<bool, NodeError> {
        let guard = self.lock_inner()?;
        let _ = guard.unlocked()?;
        let Some(dom) = guard.domains.get(&domain) else {
            return Ok(false);
        };
        Ok(dom.members().keys().any(|u| !guard.users.contains_key(u)))
    }

    /// Reads bounded `UserControlRecordV1`s only for the local user, explicitly specified
    /// peer users, and up to 16 recently updated members of `domain` (O(1) steady-state
    /// converged-head `SyncControls` without dumping full rosters).
    pub fn domain_sync_user_controls_for_users(
        &self,
        domain: AccessDomainId,
        users: &[UserId],
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<UserControlRecordV1>, bool), NodeError> {
        let guard = self.lock_inner()?;
        let unlocked = guard.unlocked()?;
        let mut unique = BTreeSet::new();
        unique.insert(unlocked.local_device.user_id());
        for &u in users {
            unique.insert(u);
        }
        if let Some(dom) = guard.domains.get(&domain) {
            for &u in &guard.recent_uc_users {
                if dom.members().contains_key(&u) {
                    unique.insert(u);
                }
            }
        }
        let mut skipped = 0usize;
        let mut page = Vec::with_capacity(limit);
        for u in unique {
            let Some(st) = guard.users.get(&u) else {
                continue;
            };
            let recs = st.records();
            if skipped.saturating_add(recs.len()) <= offset {
                skipped = skipped.saturating_add(recs.len());
                continue;
            }
            let start_in_user = offset.saturating_sub(skipped);
            skipped = offset;
            for rec in &recs[start_in_user..] {
                if page.len() < limit {
                    page.push(rec.clone());
                } else {
                    return Ok((page, true));
                }
            }
        }
        Ok((page, false))
    }

    /// Collects active `DeviceEndpointBeaconV1` entries for `domain`'s essential & member users
    /// (up to `limit` beacons) for control-sync and ceremony bootstrap propagation.
    pub fn domain_sync_endpoint_beacons(
        &self,
        domain: AccessDomainId,
        extra_essential_users: &[UserId],
        limit: usize,
    ) -> Result<Vec<DeviceEndpointBeaconV1>, NodeError> {
        let guard = self.lock_inner()?;
        let unlocked = guard.unlocked()?;
        let mut users = BTreeSet::new();
        users.insert(unlocked.local_device.user_id());
        for &u in extra_essential_users {
            users.insert(u);
        }
        if let Some(dom) = guard.domains.get(&domain) {
            Self::collect_domain_control_chain_users(dom, &mut users);
            if let Some(pdom) = guard.parent_domain_of(dom) {
                Self::collect_domain_control_chain_users(pdom, &mut users);
            }
            for &u in dom.members().keys() {
                users.insert(u);
            }
        }
        let mut out = Vec::new();
        for u in users {
            let Some(st) = guard.users.get(&u) else {
                continue;
            };
            for beacon in guard.device_endpoints.beacons_for_user(st) {
                if out.len() >= limit {
                    return Ok(out);
                }
                out.push(beacon);
            }
        }
        Ok(out)
    }

    /// Returns whether every offered UCR is already stored identically locally (by content hash).
    pub fn has_all_user_controls(
        &self,
        records: &[UserControlRecordV1],
    ) -> Result<bool, NodeError> {
        let guard = self.lock_inner()?;
        Ok(records.iter().all(|r| {
            guard
                .users
                .get(&r.user)
                .is_some_and(|st| st.has_record(r.record_hash()))
        }))
    }

    /// Returns whether every offered domain control for `domain` / `parent_domain` is already stored locally.
    pub fn has_all_domain_controls(
        &self,
        domain: AccessDomainId,
        parent_domain: Option<AccessDomainId>,
        records: &[DomainControlRecordV1],
    ) -> Result<bool, NodeError> {
        let guard = self.lock_inner()?;
        let dom = guard.domains.get(&domain);
        let pdom = parent_domain.and_then(|pid| guard.domains.get(&pid));
        Ok(records.iter().all(|r| {
            if r.domain == domain {
                dom.is_some_and(|d| d.has_control(r.control_id()))
            } else if Some(r.domain) == parent_domain {
                pdom.is_some_and(|d| d.has_control(r.control_id()))
            } else {
                true
            }
        }))
    }

    /// Lightweight zero-clone metadata snapshot of a domain's control frontier for hot sync paths.
    pub fn domain_sync_summary(
        &self,
        domain: AccessDomainId,
    ) -> Result<Option<DomainSyncSummary>, NodeError> {
        let guard = self.lock_inner()?;
        let Some(dom) = guard.domains.get(&domain) else {
            return Ok(None);
        };
        let parent_domain = dom.genesis().parent_domain();
        let parent_tips = parent_domain
            .and_then(|pid| guard.domains.get(&pid))
            .map(|p| p.tips().iter().copied().collect());
        let head = dom.head();
        let head_key_dist = dom
            .control_record_by_id(head)
            .and_then(|dc| dc.key_distribution())
            .map(|kd| match kd {
                replica_kernel::KeyDistributionPayloadV1::Inline { .. } => HeadKeyDistKind::Inline,
                replica_kernel::KeyDistributionPayloadV1::External { .. } => {
                    HeadKeyDistKind::External
                }
            });
        Ok(Some(DomainSyncSummary {
            parent_domain,
            head,
            tips: dom.tips().iter().copied().collect(),
            parent_tips,
            head_key_dist,
        }))
    }

    /// Collects the set of allowed UCR owners (`peer_user` plus current domain/parent members &
    /// founders/owners) without cloning the full `DomainState` DAG.
    pub fn domain_allowed_uc_users(
        &self,
        domain: AccessDomainId,
        peer_user: UserId,
        include_members: bool,
    ) -> Result<BTreeSet<UserId>, NodeError> {
        let guard = self.lock_inner()?;
        let mut allowed = BTreeSet::new();
        allowed.insert(peer_user);
        if include_members && let Some(dom) = guard.domains.get(&domain) {
            allowed.insert(dom.genesis().founder);
            allowed.insert(dom.current_owner());
            for &u in dom.members().keys() {
                allowed.insert(u);
            }
            if let Some(pdom) = guard.parent_domain_of(dom) {
                allowed.insert(pdom.genesis().founder);
                allowed.insert(pdom.current_owner());
            }
        }
        Ok(allowed)
    }

    pub fn active_domain_recipient_devices(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<(DeviceRef, HpkePublicKey)>, NodeError> {
        let guard = self.lock_inner()?;
        let _ = guard.unlocked()?;
        let Some(dom) = guard.domains.get(&domain) else {
            return Ok(Vec::new());
        };
        let parent = guard.parent_domain_of(dom);
        let mut recipients = Vec::new();
        for &user in dom.members().keys() {
            if dom.effective_role(user, parent).is_none() {
                continue;
            }
            if let Some(ustate) = guard.users.get(&user) {
                for (&dev_id, &status) in ustate.devices() {
                    if let DeviceStatus::Active { hpke_pubkey, .. } = status {
                        recipients.push((
                            DeviceRef {
                                user,
                                device: dev_id,
                            },
                            hpke_pubkey,
                        ));
                    }
                }
            }
        }
        recipients.sort_by_key(|(d, _)| *d);
        Ok(recipients)
    }

    // ==================== Sharded HPKE Key Distribution Storage ====================

    pub async fn store_key_distribution_shards(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
        shards: &[(KeyShardV1, KeyShardInclusionProofV1)],
    ) -> Result<(), NodeError> {
        if shards.is_empty() {
            return Ok(());
        }
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let mut ops = Vec::with_capacity(shards.len());
        let mut ranges = Vec::with_capacity(shards.len());
        for (shard, proof) in shards {
            ops.push(KvWriteOp::Put {
                ns: NS_KEY_SHARDS,
                key: key_shard_key(domain, phase, shard.shard_index()),
                value: Bytes::from(encode_key_shard_bundle(shard, proof)),
            });
            ranges.push((shard.first_user(), shard.last_user(), shard.shard_index()));
        }
        self.persist_batch_durable(ops).await?;

        ranges.sort_by_key(|(first, _, _)| *first);
        let mut guard = self.lock_inner()?;
        if let Ok(unlocked) = guard.unlocked_mut() {
            unlocked.key_shard_ranges.insert((domain, phase), ranges);
        }
        Ok(())
    }

    async fn ensure_key_shard_ranges_cached(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
    ) -> Result<Vec<(UserId, UserId, u32)>, NodeError> {
        {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            if let Some(ranges) = unlocked.key_shard_ranges.get(&(domain, phase)) {
                return Ok(ranges.clone());
            }
        }
        let rows =
            Self::scan_prefix_all(&self.store, NS_KEY_SHARDS, key_shard_prefix(domain, phase))
                .await?;
        let mut rebuilt_ranges = Vec::with_capacity(rows.len());
        for (_, raw) in rows {
            let (shard, _proof) = decode_key_shard_bundle(&raw)?;
            rebuilt_ranges.push((shard.first_user(), shard.last_user(), shard.shard_index()));
        }
        rebuilt_ranges.sort_by_key(|(first, _, _)| *first);
        let mut guard = self.lock_inner()?;
        if let Ok(unlocked) = guard.unlocked_mut() {
            unlocked
                .key_shard_ranges
                .insert((domain, phase), rebuilt_ranges.clone());
        }
        Ok(rebuilt_ranges)
    }

    pub async fn has_key_shards_for_phase(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
    ) -> Result<bool, NodeError> {
        let ranges = self.ensure_key_shard_ranges_cached(domain, phase).await?;
        Ok(!ranges.is_empty())
    }

    pub async fn find_key_shard_for_user(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
        user: UserId,
    ) -> Result<Option<(KeyShardV1, KeyShardInclusionProofV1)>, NodeError> {
        let ranges = self.ensure_key_shard_ranges_cached(domain, phase).await?;
        let pos = ranges.partition_point(|(_, last, _)| *last < user);
        let Some(&(_, _, shard_idx)) = ranges
            .get(pos)
            .filter(|(first, last, _)| *first <= user && user <= *last)
        else {
            return Ok(None);
        };
        let key = key_shard_key(domain, phase, shard_idx);
        let Some(raw) = self.store.get(NS_KEY_SHARDS, &key).await? else {
            return Ok(None);
        };
        Ok(Some(decode_key_shard_bundle(&raw)?))
    }

    // ==================== LRU-Accelerated Normalized KV Object & Record Queries ====================

    pub async fn can_user_edit_object(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        user: UserId,
    ) -> Result<bool, NodeError> {
        let Some(core) = self.load_object_core_cached(domain, object).await? else {
            return Ok(false);
        };
        let guard = self.lock_inner()?;
        let _ = guard.unlocked()?;
        let Some(dom) = guard.domains.get(&domain) else {
            return Ok(false);
        };
        let parent = guard.parent_domain_of(dom);
        Ok(can_user_edit_object(dom, parent, &core.genesis, user))
    }

    pub async fn read_tips(&self, query: TipsQuery) -> Result<RecordSummaryPage, NodeError> {
        let (snapshot_rev, store_id, master_key, cached_small_tips) = {
            let mut guard = self.lock_inner()?;
            let snapshot_rev = guard.snapshot_rev;
            let store_id = guard.store_id;
            let unlocked = guard.unlocked_mut()?;
            let cached = unlocked
                .object_cache
                .get(&(query.domain, query.object))
                .and_then(|c| c.small_tips.clone());
            (snapshot_rev, store_id, unlocked.master_key.clone(), cached)
        };
        if let Some(tips) = cached_small_tips {
            let limit = usize::from(query.limit.get());
            let tip_range = match query.cursor {
                Some(cur) => (std::ops::Bound::Excluded(cur), std::ops::Bound::Unbounded),
                None => (std::ops::Bound::Unbounded, std::ops::Bound::Unbounded),
            };
            let mut selected = Vec::with_capacity(limit.min(tips.len()));
            let mut has_more = false;
            for &rid in tips.range(tip_range) {
                if selected.len() == limit {
                    has_more = true;
                    break;
                }
                selected.push(rid);
            }
            let mut items = Vec::with_capacity(selected.len());
            for rid in selected {
                let (height, scope) = match self
                    .load_record_meta_cached(query.domain, query.object, rid)
                    .await?
                {
                    Some(meta) => (meta.causal_height, meta.scope),
                    None => (0, RefScope::Object),
                };
                items.push(RecordSummary {
                    record_id: rid,
                    causal_height: height,
                    scope,
                });
            }
            return Ok(RecordSummaryPage::new(items, has_more, snapshot_rev));
        }

        let Some(core) = self
            .load_object_core_cached(query.domain, query.object)
            .await?
        else {
            return Ok(RecordSummaryPage::new(Vec::new(), false, snapshot_rev));
        };
        let prefix = record_object_prefix(query.domain, query.object);
        let cursor = query
            .cursor
            .map(|cur| PageCursor(record_row_key(query.domain, query.object, cur)));
        let page_limit = NonZeroU32::new(u32::from(query.limit.get())).unwrap_or(NonZeroU32::MIN);
        let (entries, next_cursor) = self
            .store
            .scan_range(NS_OBJECT_TIPS, KeyRange { prefix }, cursor, page_limit)
            .await?
            .into_parts();
        let has_more = next_cursor.is_some();
        let mut items = Vec::with_capacity(entries.len());
        let mut verified_tips =
            if query.cursor.is_none() && !has_more && entries.len() <= MAX_CACHED_TIPS_PER_OBJECT {
                Some(BTreeSet::new())
            } else {
                None
            };
        for (key, raw_mac) in entries {
            if key.len() != 96 {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "corrupt object tip key length".into(),
                )));
            }
            let mut rid_bytes = [0u8; 32];
            rid_bytes.copy_from_slice(&key[64..96]);
            let rid = RecordId::from_bytes(rid_bytes);
            verify_object_tip_mac(
                &master_key,
                &store_id,
                query.domain,
                query.object,
                rid,
                &raw_mac,
            )?;
            if let Some(set) = &mut verified_tips {
                set.insert(rid);
            }
            let (height, scope) = match self
                .load_record_meta_cached(query.domain, query.object, rid)
                .await?
            {
                Some(meta) => (meta.causal_height, meta.scope),
                None => (0, RefScope::Object),
            };
            items.push(RecordSummary {
                record_id: rid,
                causal_height: height,
                scope,
            });
        }
        if let Some(small_tips) = verified_tips {
            let mut guard = self.lock_inner()?;
            if let Ok(unlocked) = guard.unlocked_mut() {
                unlocked.object_cache.insert(
                    (query.domain, query.object),
                    CachedObjectHead {
                        core,
                        small_tips: Some(small_tips),
                    },
                );
            }
        }
        Ok(RecordSummaryPage::new(items, has_more, snapshot_rev))
    }

    pub async fn get_record_async(
        &self,
        domain: AccessDomainId,
        record_id: RecordId,
    ) -> Result<Option<(SignedRecordV1, RecordPlaintextV1, RefScope, u64)>, NodeError> {
        if self
            .store
            .get(NS_REJECTED_RECORDS, record_id.as_bytes())
            .await?
            .is_some()
        {
            return Ok(None);
        }
        let Some(oid_raw) = self
            .store
            .get(NS_RECORD_INDEX, &record_index_key(domain, record_id))
            .await?
        else {
            return Ok(None);
        };
        let oid_bytes: [u8; 32] = oid_raw.as_ref().try_into().map_err(|_| {
            NodeError::Hal(HalError::Corrupt(
                "corrupt record index object length".into(),
            ))
        })?;
        let object = ObjectId::from_bytes(oid_bytes);
        let Some(row) = self
            .load_record_row_verified(domain, object, record_id)
            .await?
        else {
            return Ok(None);
        };
        let secret = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            guard
                .resolve_phase_secret(domain, row.signed.context.policy_phase)
                .cloned()
                .ok_or(KernelError::MissingPhaseSecret)?
        };
        let pt = row.signed.open_plaintext(&secret)?;
        Ok(Some((
            row.signed,
            pt,
            row.meta.scope,
            row.meta.causal_height,
        )))
    }

    pub async fn object_records_async(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> Result<Vec<AdmittedObjectRecord>, NodeError> {
        let (store_id, master_key, mut phase_secrets) = {
            let guard = self.lock_inner()?;
            let mk = guard.unlocked()?.master_key.clone();
            let start = (domain, DomainControlId::from_bytes([0u8; 32]));
            let end = (domain, DomainControlId::from_bytes([0xFF; 32]));
            let secrets: BTreeMap<DomainControlId, PhaseSecret> = guard
                .phase_secrets
                .range(start..=end)
                .map(|(&(_, p), s)| (p, s.clone()))
                .collect();
            (guard.store_id, mk, secrets)
        };
        let raw_rows = Self::scan_prefix_all(
            &self.store,
            NS_RECORDS,
            record_object_prefix(domain, object),
        )
        .await?;
        let mut out = Vec::with_capacity(raw_rows.len());
        for (key, raw) in raw_rows {
            if key.len() != 96 {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "corrupt record row key length".into(),
                )));
            }
            let mut rid_bytes = [0u8; 32];
            rid_bytes.copy_from_slice(&key[64..96]);
            let rid = RecordId::from_bytes(rid_bytes);
            let row = StoredRecordRowV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
            row.verify_authenticated(&master_key, &store_id, domain, object, rid)?;
            let phase = row.signed.context.policy_phase;
            let secret = match phase_secrets.get(&phase) {
                Some(sec) => sec,
                None => {
                    let resolved = self
                        .domain_phase_secret(domain, phase)?
                        .ok_or(KernelError::MissingPhaseSecret)?;
                    phase_secrets.entry(phase).or_insert(resolved)
                }
            };
            let pt = row.signed.open_plaintext(secret)?;
            out.push(AdmittedObjectRecord {
                record_id: rid,
                signed: row.signed,
                plaintext: pt,
                causal_height: row.meta.causal_height,
                scope: row.meta.scope,
            });
        }
        out.sort_by_key(|r| (r.causal_height, r.record_id));
        Ok(out)
    }

    pub async fn object_head_async(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> Result<Option<ObjectHeadSummary>, NodeError> {
        let Some(core) = self.load_object_core_cached(domain, object).await? else {
            return Ok(None);
        };
        let Some(gen_meta) = self
            .load_record_meta_cached(domain, object, core.canonical_genesis_id)
            .await?
        else {
            return Err(NodeError::Hal(HalError::Corrupt(
                "object head references missing canonical genesis record".into(),
            )));
        };
        Ok(Some(ObjectHeadSummary {
            domain: core.domain,
            object: core.object,
            genesis: core.genesis,
            canonical_genesis_id: core.canonical_genesis_id,
            genesis_policy_phase: gen_meta.policy_phase,
            admitted_count: core.admitted_count,
        }))
    }

    pub async fn query_object_records_async(
        &self,
        query: ObjectRecordQuery,
    ) -> Result<AdmittedObjectRecordPage, NodeError> {
        let (snapshot_rev, store_id, master_key, mut phase_secrets) = {
            let guard = self.lock_inner()?;
            let mk = guard.unlocked()?.master_key.clone();
            let start = (query.domain, DomainControlId::from_bytes([0u8; 32]));
            let end = (query.domain, DomainControlId::from_bytes([0xFF; 32]));
            let secrets: BTreeMap<DomainControlId, PhaseSecret> = guard
                .phase_secrets
                .range(start..=end)
                .map(|(&(_, p), s)| (p, s.clone()))
                .collect();
            (guard.snapshot_rev, guard.store_id, mk, secrets)
        };
        let prefix = record_scope_prefix(query.domain, query.object, query.scope);
        let cursor = query.cursor.map(|cur| {
            PageCursor(record_scope_index_key(
                query.domain,
                query.object,
                query.scope,
                cur.causal_height,
                cur.record_id,
            ))
        });
        let page_limit = NonZeroU32::new(u32::from(query.limit.get())).unwrap_or(NonZeroU32::MIN);
        let (entries, next_cursor) = self
            .store
            .scan_range_dir(
                NS_RECORD_SCOPE_INDEX,
                KeyRange { prefix },
                query.direction,
                cursor,
                page_limit,
            )
            .await?
            .into_parts();
        let has_more = next_cursor.is_some();
        if entries.is_empty() {
            return Ok(AdmittedObjectRecordPage::new(
                Vec::new(),
                false,
                snapshot_rev,
            ));
        }

        let mut indexed: Vec<(u64, RecordId)> = Vec::with_capacity(entries.len());
        let mut row_keys: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
        for (key, _) in entries {
            let (d, o, sc, height, rid) = parse_record_scope_index_key(&key)?;
            if d != query.domain || o != query.object || sc != query.scope {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "corrupt record scope index prefix binding".into(),
                )));
            }
            indexed.push((height, rid));
            row_keys.push(record_row_key(query.domain, query.object, rid));
        }

        let raw_rows = self.store.multi_get(NS_RECORDS, &row_keys).await?;
        let mut items = Vec::with_capacity(indexed.len());
        for ((expected_height, rid), raw_opt) in indexed.into_iter().zip(raw_rows) {
            let Some(raw) = raw_opt else {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "record scope index references missing record row".into(),
                )));
            };
            let row = StoredRecordRowV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
            row.verify_authenticated(&master_key, &store_id, query.domain, query.object, rid)?;
            if row.meta.causal_height != expected_height || row.meta.scope != query.scope {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "record scope index metadata mismatch".into(),
                )));
            }
            let phase = row.signed.context.policy_phase;
            let secret = match phase_secrets.get(&phase) {
                Some(sec) => sec,
                None => {
                    let resolved = self
                        .domain_phase_secret(query.domain, phase)?
                        .ok_or(KernelError::MissingPhaseSecret)?;
                    phase_secrets.entry(phase).or_insert(resolved)
                }
            };
            let pt = row.signed.open_plaintext(secret)?;
            items.push(AdmittedObjectRecord {
                record_id: rid,
                signed: row.signed,
                plaintext: pt,
                causal_height: row.meta.causal_height,
                scope: row.meta.scope,
            });
        }
        Ok(AdmittedObjectRecordPage::new(items, has_more, snapshot_rev))
    }

    pub async fn query_subkey_origins_async(
        &self,
        query: SubkeyOriginQuery,
    ) -> Result<SubkeyOriginPage, NodeError> {
        let (snapshot_rev, store_id, master_key) = {
            let guard = self.lock_inner()?;
            let mk = guard.unlocked()?.master_key.clone();
            (guard.snapshot_rev, guard.store_id, mk)
        };
        let prefix = record_object_prefix(query.domain, query.object);
        let cursor = query.cursor.map(|cur| {
            PageCursor(scope_origin_index_key(
                query.domain,
                query.object,
                cur.causal_height,
                cur.record_id,
            ))
        });
        let page_limit = NonZeroU32::new(u32::from(query.limit.get())).unwrap_or(NonZeroU32::MIN);
        let (entries, next_cursor) = self
            .store
            .scan_range_dir(
                NS_SCOPE_ORIGIN_INDEX,
                KeyRange { prefix },
                query.direction,
                cursor,
                page_limit,
            )
            .await?
            .into_parts();
        let has_more = next_cursor.is_some();
        let mut items = Vec::with_capacity(entries.len());
        for (key, raw_val) in entries {
            let (d, o, origin_height, origin_rid) = parse_scope_origin_index_key(&key)?;
            if d != query.domain || o != query.object {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "corrupt scope origin index prefix binding".into(),
                )));
            }
            let subkey_id = decode_and_verify_scope_origin_value(
                &master_key,
                &store_id,
                query.domain,
                query.object,
                origin_height,
                origin_rid,
                &raw_val,
            )?;
            items.push(SubkeyOriginSummary {
                subkey_id,
                origin_causal_height: origin_height,
                origin_record_id: origin_rid,
            });
        }
        Ok(SubkeyOriginPage::new(items, has_more, snapshot_rev))
    }

    pub async fn domain_records_async(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<SignedRecordV1>, NodeError> {
        let (store_id, master_key) = {
            let guard = self.lock_inner()?;
            let mk = guard.unlocked()?.master_key.clone();
            (guard.store_id, mk)
        };
        let raw_rows =
            Self::scan_prefix_all(&self.store, NS_RECORDS, domain.as_bytes().to_vec()).await?;
        let mut recs = Vec::with_capacity(raw_rows.len());
        for (key, raw) in raw_rows {
            if key.len() != 96 {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "corrupt record row key length".into(),
                )));
            }
            let mut oid_bytes = [0u8; 32];
            let mut rid_bytes = [0u8; 32];
            oid_bytes.copy_from_slice(&key[32..64]);
            rid_bytes.copy_from_slice(&key[64..96]);
            let object = ObjectId::from_bytes(oid_bytes);
            let rid = RecordId::from_bytes(rid_bytes);
            let row = StoredRecordRowV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
            row.verify_authenticated(&master_key, &store_id, domain, object, rid)?;
            recs.push((row.meta.causal_height, rid, row.signed));
        }
        recs.sort_by_key(|(h, rid, _)| (*h, *rid));
        Ok(recs.into_iter().map(|(_, _, r)| r).collect())
    }

    pub async fn domain_record_ids_in_scope_async(
        &self,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<BTreeSet<RecordId>, NodeError> {
        {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
        }
        let mut ids = BTreeSet::new();
        match scope_objects {
            None => {
                let rows =
                    Self::scan_prefix_all(&self.store, NS_RECORD_INDEX, domain.as_bytes().to_vec())
                        .await?;
                for (key, _) in rows {
                    if key.len() != 64 {
                        return Err(NodeError::Hal(HalError::Corrupt(
                            "corrupt record index key length".into(),
                        )));
                    }
                    let mut rid_bytes = [0u8; 32];
                    rid_bytes.copy_from_slice(&key[32..64]);
                    ids.insert(RecordId::from_bytes(rid_bytes));
                }
            }
            Some(subset) => {
                for &obj_id in subset.iter() {
                    let rows = Self::scan_prefix_all(
                        &self.store,
                        NS_RECORDS,
                        record_object_prefix(domain, obj_id),
                    )
                    .await?;
                    for (key, _) in rows {
                        if key.len() != 96 {
                            return Err(NodeError::Hal(HalError::Corrupt(
                                "corrupt record row key length".into(),
                            )));
                        }
                        let mut rid_bytes = [0u8; 32];
                        rid_bytes.copy_from_slice(&key[64..96]);
                        ids.insert(RecordId::from_bytes(rid_bytes));
                    }
                }
            }
        }
        Ok(ids)
    }

    pub async fn admitted_records_in_phase_async(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
    ) -> Result<CanonicalSet<RecordId>, NodeError> {
        {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
        }
        let rows = Self::scan_prefix_all(
            &self.store,
            NS_PHASE_RECORDS,
            phase_record_prefix(domain, phase),
        )
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for (key, _) in rows {
            let (d, p, _oid, rid) = parse_phase_record_key(&key)?;
            if d == domain && p == phase {
                out.push(rid);
            }
        }
        Ok(CanonicalSet::new(out))
    }

    /// Enumerates every admitted record in unsealed phases of `domain` (either across all
    /// currently unsealed phases when `up_to_parents` is empty/None, or restricted to the exact
    /// unsealed ancestor cone of `up_to_parents`).
    pub async fn admitted_records_in_unsealed_phases_async(
        &self,
        domain: AccessDomainId,
        up_to_parents: Option<&[DomainControlId]>,
    ) -> Result<Vec<RecordId>, NodeError> {
        let target_phases: Vec<DomainControlId> = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            let Some(dom) = guard.domains.get(&domain) else {
                return Ok(Vec::new());
            };
            match up_to_parents {
                Some(parents) if !parents.is_empty() => {
                    dom.unsealed_ancestor_phases(parents).into_iter().collect()
                }
                _ => dom
                    .control_ids_topo()
                    .into_iter()
                    .filter(|cid| {
                        !dom.sealed_phases().contains_key(cid) && !dom.is_phase_preempted(*cid)
                    })
                    .collect(),
            }
        };
        let mut rids = BTreeSet::new();
        for phase in target_phases {
            let rows = Self::scan_prefix_all(
                &self.store,
                NS_PHASE_RECORDS,
                phase_record_prefix(domain, phase),
            )
            .await?;
            for (key, _) in rows {
                let (d, p, _oid, rid) = parse_phase_record_key(&key)?;
                if d == domain && p == phase {
                    rids.insert(rid);
                }
            }
        }
        Ok(rids.into_iter().collect())
    }

    /// Computes minimal per-object causal frontier tips covering all admitted records in unsealed
    /// phases of `domain` (either across all currently unsealed phases when `up_to_parents` is
    /// empty/None, or restricted to the exact unsealed ancestor cone of `up_to_parents`).
    pub async fn admitted_frontier_tips_in_unsealed_phases_async(
        &self,
        domain: AccessDomainId,
        up_to_parents: Option<&[DomainControlId]>,
    ) -> Result<Vec<ObjectFrontierTipV1>, NodeError> {
        let (store_id, master_key, target_phases) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            let Some(dom) = guard.domains.get(&domain) else {
                return Ok(Vec::new());
            };
            let phases: Vec<DomainControlId> = match up_to_parents {
                Some(parents) if !parents.is_empty() => {
                    dom.unsealed_ancestor_phases(parents).into_iter().collect()
                }
                _ => dom
                    .control_ids_topo()
                    .into_iter()
                    .filter(|cid| {
                        !dom.sealed_phases().contains_key(cid) && !dom.is_phase_preempted(*cid)
                    })
                    .collect(),
            };
            (guard.store_id, unlocked.master_key.clone(), phases)
        };
        let mut by_obj: BTreeMap<ObjectId, BTreeSet<RecordId>> = BTreeMap::new();
        for phase in target_phases {
            let rows = Self::scan_prefix_all(
                &self.store,
                NS_PHASE_RECORDS,
                phase_record_prefix(domain, phase),
            )
            .await?;
            for (key, _) in rows {
                let (d, p, oid, rid) = parse_phase_record_key(&key)?;
                if d == domain && p == phase {
                    by_obj.entry(oid).or_default().insert(rid);
                }
            }
        }
        let mut out = Vec::new();
        for (oid, rids) in by_obj {
            let mut metas: BTreeMap<RecordId, RecordMetaV1> = BTreeMap::new();
            let mut missing = Vec::new();
            {
                let mut guard = self.lock_inner()?;
                let unlocked = guard.unlocked_mut()?;
                for &rid in &rids {
                    if let Some(m) = unlocked.record_meta_cache.get(&(domain, oid, rid)) {
                        metas.insert(rid, m.clone());
                    } else {
                        missing.push(rid);
                    }
                }
            }
            if !missing.is_empty() {
                let keys: Vec<Vec<u8>> = missing
                    .iter()
                    .map(|&rid| record_row_key(domain, oid, rid))
                    .collect();
                let vals = self.store.multi_get(NS_RECORDS, &keys).await?;
                for (rid, raw_opt) in missing.into_iter().zip(vals) {
                    if let Some(raw) = raw_opt {
                        let row = StoredRecordRowV1::from_canonical_bytes(&raw)
                            .map_err(KernelError::from)?;
                        row.verify_authenticated(&master_key, &store_id, domain, oid, rid)?;
                        metas.insert(rid, row.meta);
                    }
                }
            }
            let mut referenced_parents = BTreeSet::new();
            for meta in metas.values() {
                for &p in meta.parents.iter() {
                    referenced_parents.insert(p);
                }
            }
            for rid in rids {
                if !referenced_parents.contains(&rid) {
                    out.push(ObjectFrontierTipV1 {
                        object: oid,
                        tip: rid,
                    });
                }
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    pub async fn domain_owns_blob_chunk_async(
        &self,
        domain: AccessDomainId,
        chunk: BlobChunkId,
    ) -> Result<bool, NodeError> {
        let (store_id, master_key) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            (guard.store_id, unlocked.master_key.clone())
        };
        // 1. O(1) lookup for inline chunks and tree roots via `NS_BLOB_REFCOUNTS`.
        if self
            .store
            .get(NS_BLOB_REFCOUNTS, &blob_refcount_key(domain, chunk))
            .await?
            .is_some()
        {
            return Ok(true);
        }
        // 2. O(1) lookup for indexed Merkle B-tree branch & leaf chunks via `NS_TREE_BLOB_OWNERS`.
        if self
            .store
            .get(NS_TREE_BLOB_OWNERS, &tree_blob_owner_key(domain, chunk))
            .await?
            .is_some()
        {
            return Ok(true);
        }
        // 3. O(1) fast-exit when `NS_PENDING_MANIFEST_INDEX` has no unexpanded branches for `domain`.
        let first_pending = self
            .store
            .scan_range(
                NS_PENDING_MANIFEST_INDEX,
                KeyRange {
                    prefix: domain.as_bytes().to_vec(),
                },
                None,
                NonZeroU32::MIN,
            )
            .await?;
        if first_pending.entries().is_empty() {
            return Ok(false);
        }

        // Only when unexpanded branches exist (e.g. mid-backfill before `put_raw_blob_chunk`
        // indexed them), check whether any pending branch subtree now present in storage owns `chunk`.
        let pending_rows = Self::scan_prefix_all(
            &self.store,
            NS_PENDING_MANIFEST_INDEX,
            domain.as_bytes().to_vec(),
        )
        .await?;
        let mut stack: Vec<ManifestBranchRef> = Vec::with_capacity(pending_rows.len());
        for (key, raw) in pending_rows {
            if key.len() != 64 {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "corrupt pending manifest index key length".into(),
                )));
            }
            let mut cid_bytes = [0u8; 32];
            cid_bytes.copy_from_slice(&key[32..64]);
            let cid = BlobChunkId::from_bytes(cid_bytes);
            stack.push(unseal_pending_manifest_row(
                &master_key,
                &store_id,
                domain,
                cid,
                &raw,
            )?);
        }
        let mut visited = BTreeSet::new();
        while let Some(branch_ref) = stack.pop() {
            if branch_ref.chunk_id() == chunk {
                return Ok(true);
            }
            if !visited.insert(branch_ref.chunk_id()) {
                continue;
            }
            let Some(raw) = self.store.get_blob_chunk(branch_ref.chunk_id()).await? else {
                continue;
            };
            let Ok(obj) = CipherObjectV1::from_canonical_bytes(&raw) else {
                continue;
            };
            let Ok(node) = open_manifest_branch(domain, &branch_ref, &obj) else {
                continue;
            };
            match node {
                ManifestBranchNodeV1::Leaf(chunks) => {
                    if chunks.iter().any(|c| c.chunk_id() == chunk) {
                        return Ok(true);
                    }
                }
                ManifestBranchNodeV1::Internal(children) => {
                    for child in children {
                        if child.chunk_id() == chunk {
                            return Ok(true);
                        }
                        if !visited.contains(&child.chunk_id()) {
                            stack.push(child);
                        }
                    }
                }
            }
        }
        Ok(false)
    }

    async fn resolve_domain_object_ids_in_scope(
        &self,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<Vec<ObjectId>, NodeError> {
        match scope_objects {
            Some(set) => Ok(set.iter().copied().collect()),
            None => self.list_domain_object_ids_from_store(domain).await,
        }
    }

    pub async fn domain_live_blob_closure_async(
        &self,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<Option<BTreeSet<BlobChunkId>>, NodeError> {
        let obj_ids = self
            .resolve_domain_object_ids_in_scope(domain, scope_objects)
            .await?;
        let mut closure = BTreeSet::new();
        let mut roots = Vec::new();
        let mut seen_roots = BTreeSet::new();
        for oid in obj_ids {
            if let Some((live_chunks, live_roots, _)) =
                self.load_object_live_refs_for_gc(domain, oid).await?
            {
                closure.extend(live_chunks);
                for root in live_roots {
                    if seen_roots.insert(root.chunk_id()) {
                        roots.push(root);
                    }
                }
            }
        }
        if !roots.is_empty() {
            let Some(expanded) = self.expand_manifest_roots_for_gc(&roots).await? else {
                return Ok(None);
            };
            closure.extend(expanded);
        }
        Ok(Some(closure))
    }
}

/// Maximum logical size of an inline blob eagerly fetched during background gossip or
/// `StorageClass::Intermittent` / `Ephemeral` sync (`4 MiB`). Larger blobs remain lazy/on-demand
/// (fetching at most a `Tree` root branch header) until read via range-selective pull.
pub const EAGER_INLINE_BLOB_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Kind of key distribution payload carried on a domain's current head control record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeadKeyDistKind {
    Inline,
    External,
}

/// Zero-clone control frontier metadata snapshot used by high-scale control sync pagination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainSyncSummary {
    pub parent_domain: Option<AccessDomainId>,
    pub head: DomainControlId,
    pub tips: Vec<DomainControlId>,
    pub parent_tips: Option<Vec<DomainControlId>>,
    pub head_key_dist: Option<HeadKeyDistKind>,
}

/// Controls whether domain blob-closure scanning expands multi-level Merkle B-tree manifests
/// and large inline blobs or only collects small inline blob chunks (`<= EAGER_INLINE_BLOB_MAX_BYTES`)
/// and tree root branch headers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobSyncMode {
    /// Recursively expand `BlobManifestV1::Tree` branches and collect every missing leaf chunk
    /// across all blobs regardless of size.
    FullClosure,
    /// Collect only small inline blobs (`<= EAGER_INLINE_BLOB_MAX_BYTES`) and the single root
    /// `ManifestBranch` header of `Tree` blobs; large blobs pull range-selectively on read.
    SmallInlineAndRootsOnly,
}

impl BlobSyncMode {
    /// Selects immediate chunk IDs to eagerly prefetch for `blob` under this sync mode.
    pub fn eager_chunk_ids(self, blob: &replica_kernel::BlobRef) -> Vec<BlobChunkId> {
        match self {
            Self::FullClosure => blob.chunk_ids(),
            Self::SmallInlineAndRootsOnly => {
                if let Some(root) = blob.tree_root() {
                    vec![root.chunk_id()]
                } else if blob.total_logical_length() <= EAGER_INLINE_BLOB_MAX_BYTES {
                    blob.chunk_ids()
                } else {
                    Vec::new()
                }
            }
        }
    }
}

impl LocalNode {
    pub async fn missing_blob_chunks_for_domain(
        &self,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<BTreeSet<BlobChunkId>, NodeError> {
        self.missing_blob_chunks_for_domain_with_mode(
            domain,
            scope_objects,
            BlobSyncMode::FullClosure,
        )
        .await
    }

    pub async fn missing_blob_chunks_for_domain_with_mode(
        &self,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
        mode: BlobSyncMode,
    ) -> Result<BTreeSet<BlobChunkId>, NodeError> {
        let obj_ids = self
            .resolve_domain_object_ids_in_scope(domain, scope_objects)
            .await?;
        let mut immediate_ids = BTreeSet::new();
        let mut roots = Vec::new();
        let mut seen_roots = BTreeSet::new();
        let max_inline = match mode {
            BlobSyncMode::FullClosure => None,
            BlobSyncMode::SmallInlineAndRootsOnly => Some(EAGER_INLINE_BLOB_MAX_BYTES),
        };
        for oid in obj_ids {
            if let Some((live_chunks, live_roots, _)) = self
                .load_object_live_refs_filtered(domain, oid, max_inline)
                .await?
            {
                immediate_ids.extend(live_chunks);
                if mode == BlobSyncMode::FullClosure {
                    for root in live_roots {
                        if seen_roots.insert(root.chunk_id()) {
                            roots.push(root);
                        }
                    }
                }
            }
        }

        let mut missing = BTreeSet::new();
        if !immediate_ids.is_empty() {
            let id_vec: Vec<BlobChunkId> = immediate_ids.iter().copied().collect();
            let present = self.store.has_blob_chunks(&id_vec).await?;
            for cid in immediate_ids {
                if !present.contains(&cid) {
                    missing.insert(cid);
                }
            }
        }

        if mode == BlobSyncMode::SmallInlineAndRootsOnly {
            return Ok(missing);
        }

        let mut stack = roots;
        let mut visited = BTreeSet::new();
        while let Some(branch_ref) = stack.pop() {
            if !visited.insert(branch_ref.chunk_id()) {
                continue;
            }
            let Some(raw) = self.store.get_blob_chunk(branch_ref.chunk_id()).await? else {
                missing.insert(branch_ref.chunk_id());
                continue;
            };
            let Ok(obj) = CipherObjectV1::from_canonical_bytes(&raw) else {
                missing.insert(branch_ref.chunk_id());
                continue;
            };
            let Ok(node) = open_manifest_branch(domain, &branch_ref, &obj) else {
                missing.insert(branch_ref.chunk_id());
                continue;
            };
            match node {
                ManifestBranchNodeV1::Leaf(chunks) => {
                    let leaf_ids: Vec<BlobChunkId> = chunks.iter().map(|c| c.chunk_id()).collect();
                    let present = self.store.has_blob_chunks(&leaf_ids).await?;
                    for cid in leaf_ids {
                        if !present.contains(&cid) {
                            missing.insert(cid);
                        }
                    }
                }
                ManifestBranchNodeV1::Internal(children) => {
                    for child in children {
                        if !visited.contains(&child.chunk_id()) {
                            stack.push(child);
                        }
                    }
                }
            }
        }
        Ok(missing)
    }

    pub async fn load_object_head_async(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> Result<Option<ObjectHeadStateV1>, NodeError> {
        self.load_object_head_cached(domain, object).await
    }

    /// Lightweight O(1) index existence probe for a single record in `domain` (avoids reading or
    /// decrypting the full `NS_RECORDS` row).
    pub async fn has_record_async(
        &self,
        domain: AccessDomainId,
        record_id: RecordId,
    ) -> Result<bool, NodeError> {
        {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
        }
        Ok(self
            .store
            .get(NS_RECORD_INDEX, &record_index_key(domain, record_id))
            .await?
            .is_some())
    }

    /// Batched O(|record_ids|) `multi_get` existence probe against `NS_RECORD_INDEX`, returning
    /// the subset of `record_ids` currently admitted in `domain`.
    pub async fn domain_has_records_batch_async(
        &self,
        domain: AccessDomainId,
        record_ids: &[RecordId],
    ) -> Result<BTreeSet<RecordId>, NodeError> {
        {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
        }
        if record_ids.is_empty() {
            return Ok(BTreeSet::new());
        }
        let keys: Vec<Vec<u8>> = record_ids
            .iter()
            .map(|&rid| record_index_key(domain, rid))
            .collect();
        let vals = self.store.multi_get(NS_RECORD_INDEX, &keys).await?;
        let mut present = BTreeSet::new();
        for (&rid, val_opt) in record_ids.iter().zip(vals) {
            if val_opt.is_some() {
                present.insert(rid);
            }
        }
        Ok(present)
    }

    /// Reads the persisted incremental range-fingerprint accumulator for `domain` in O(1) time
    /// when `scope_objects` is `None` (full domain), or O(|scope_objects|) via a single `multi_get`
    /// when `scope_objects` is `Some(subset)`.
    pub async fn domain_scoped_reconcile_accumulator(
        &self,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<ReconcileAccumulator, NodeError> {
        {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
        }
        match scope_objects {
            None => match self
                .store
                .get(NS_RECONCILE_INDEX, &reconcile_domain_total_key(domain))
                .await?
            {
                Some(raw) => decode_reconcile_accumulator(&raw),
                None => Ok(ReconcileAccumulator::ZERO),
            },
            Some(subset) => {
                if subset.is_empty() {
                    return Ok(ReconcileAccumulator::ZERO);
                }
                let keys: Vec<Vec<u8>> = subset
                    .iter()
                    .map(|&oid| reconcile_object_key(domain, oid))
                    .collect();
                let vals = self.store.multi_get(NS_RECONCILE_INDEX, &keys).await?;
                let mut total = ReconcileAccumulator::ZERO;
                for raw in vals.into_iter().flatten() {
                    total = total.add_acc(decode_reconcile_accumulator(&raw)?);
                }
                Ok(total)
            }
        }
    }

    /// Loads a [`DomainReconcileStore`] backed by persisted incremental bucket accumulators
    /// (`NS_RECONCILE_INDEX`) for full-domain reconciliation (O(256) startup, lazy narrow-bucket
    /// loading on mismatch) or a scoped `ReconcileIndex` for subset AOIs.
    pub async fn load_domain_reconcile_store(
        &self,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<DomainReconcileStore, NodeError> {
        {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
        }
        match scope_objects {
            None => {
                let rows = Self::scan_prefix_all(
                    &self.store,
                    NS_RECONCILE_INDEX,
                    reconcile_bucket_prefix(domain),
                )
                .await?;
                let mut buckets = [ReconcileAccumulator::ZERO; 256];
                for (key, raw) in rows {
                    if key.len() != 34 {
                        return Err(NodeError::Hal(HalError::Corrupt(
                            "corrupt reconcile bucket key length".into(),
                        )));
                    }
                    let b = usize::from(key[33]);
                    buckets[b] = decode_reconcile_accumulator(&raw)?;
                }
                Ok(DomainReconcileStore::Incremental(Box::new(
                    IncrementalReconcileStore::new(domain, buckets),
                )))
            }
            Some(subset) => {
                let ids = self
                    .domain_record_ids_in_scope_async(domain, Some(subset))
                    .await?;
                Ok(DomainReconcileStore::Subset(ReconcileIndex::from_ids(
                    ids.into_iter().collect(),
                )))
            }
        }
    }

    pub(crate) async fn load_record_index_bucket(
        &self,
        domain: AccessDomainId,
        bucket: u8,
    ) -> Result<Vec<RecordId>, NodeError> {
        let rows = Self::scan_prefix_all(
            &self.store,
            NS_RECORD_INDEX,
            record_index_bucket_prefix(domain, bucket),
        )
        .await?;
        let mut ids = Vec::with_capacity(rows.len());
        for (key, _) in rows {
            if key.len() != 64 {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "corrupt record index key length".into(),
                )));
            }
            let mut rid_bytes = [0u8; 32];
            rid_bytes.copy_from_slice(&key[32..64]);
            ids.push(RecordId::from_bytes(rid_bytes));
        }
        Ok(ids)
    }
}

fn bucket_start_bound(bucket: u8) -> ReconcileBound {
    let mut raw = [0u8; 32];
    raw[0] = bucket;
    ReconcileBound::Finite(RecordId::from_bytes(raw))
}

fn bucket_aligned_index(bound: ReconcileBound) -> Option<usize> {
    match bound {
        ReconcileBound::Infinity => Some(256),
        ReconcileBound::Finite(id) => {
            if id.as_bytes()[1..].iter().all(|&x| x == 0) {
                Some(usize::from(id.as_bytes()[0]))
            } else {
                None
            }
        }
    }
}

fn bound_bucket_index(bound: ReconcileBound) -> usize {
    match bound {
        ReconcileBound::Infinity => 256,
        ReconcileBound::Finite(id) => usize::from(id.as_bytes()[0]),
    }
}

fn slice_in_bounds(ids: &[RecordId], lower: ReconcileBound, upper: ReconcileBound) -> &[RecordId] {
    let lo = match lower {
        ReconcileBound::Finite(id) => ids.partition_point(|x| *x < id),
        ReconcileBound::Infinity => ids.len(),
    };
    let hi = match upper {
        ReconcileBound::Finite(id) => ids.partition_point(|x| *x < id),
        ReconcileBound::Infinity => ids.len(),
    };
    &ids[lo..hi.max(lo)]
}

fn acc_of_slice(ids: &[RecordId]) -> ReconcileAccumulator {
    let mut acc = ReconcileAccumulator::ZERO;
    for &id in ids {
        acc.add_id(id);
    }
    acc
}

/// Persisted 256-bucket incremental range-fingerprint store with lazy narrow-bucket loading
/// from `NS_RECORD_INDEX` on mismatch.
#[derive(Clone, Debug)]
pub struct IncrementalReconcileStore {
    domain: AccessDomainId,
    buckets: [ReconcileAccumulator; 256],
    bucket_prefix: [ReconcileAccumulator; 257],
    loaded_buckets: BTreeMap<u8, Vec<RecordId>>,
}

impl IncrementalReconcileStore {
    fn new(domain: AccessDomainId, buckets: [ReconcileAccumulator; 256]) -> Self {
        let mut bucket_prefix = [ReconcileAccumulator::ZERO; 257];
        let mut acc = ReconcileAccumulator::ZERO;
        for i in 0..256 {
            acc = acc.add_acc(buckets[i]);
            bucket_prefix[i + 1] = acc;
        }
        Self {
            domain,
            buckets,
            bucket_prefix,
            loaded_buckets: BTreeMap::new(),
        }
    }

    async fn ensure_bucket_loaded(
        &mut self,
        node: &LocalNode,
        bucket: u8,
    ) -> Result<(), NodeError> {
        if self.buckets[usize::from(bucket)].count() == 0
            || self.loaded_buckets.contains_key(&bucket)
        {
            return Ok(());
        }
        let ids = node.load_record_index_bucket(self.domain, bucket).await?;
        self.loaded_buckets.insert(bucket, ids);
        Ok(())
    }

    fn bucket_span_inclusive(
        &self,
        lower: ReconcileBound,
        upper: ReconcileBound,
    ) -> Option<(usize, usize)> {
        if lower >= upper {
            return None;
        }
        let b_lo = bound_bucket_index(lower);
        if b_lo >= 256 {
            return None;
        }
        let b_hi_incl = match upper {
            ReconcileBound::Infinity => 255usize,
            ReconcileBound::Finite(id) => {
                if id.as_bytes()[1..].iter().all(|&x| x == 0) {
                    usize::from(id.as_bytes()[0]).checked_sub(1)?
                } else {
                    usize::from(id.as_bytes()[0])
                }
            }
        };
        (b_lo <= b_hi_incl).then_some((b_lo, b_hi_incl))
    }

    fn bucket_count_in_range(
        &self,
        bucket: usize,
        lower: ReconcileBound,
        upper: ReconcileBound,
    ) -> u64 {
        let full_count = self.buckets[bucket].count();
        if full_count == 0 {
            return 0;
        }
        let b_u8 = u8::try_from(bucket).unwrap_or(u8::MAX);
        let b_start = bucket_start_bound(b_u8);
        let b_end = if bucket == 255 {
            ReconcileBound::Infinity
        } else {
            bucket_start_bound(b_u8.saturating_add(1))
        };
        if lower <= b_start && upper >= b_end {
            return full_count;
        }
        self.loaded_buckets
            .get(&b_u8)
            .map_or(0, |ids| slice_in_bounds(ids, lower, upper).len() as u64)
    }

    fn range_acc(&self, lower: ReconcileBound, upper: ReconcileBound) -> ReconcileAccumulator {
        if lower >= upper {
            return ReconcileAccumulator::ZERO;
        }
        if let (Some(b_lo), Some(b_hi)) = (bucket_aligned_index(lower), bucket_aligned_index(upper))
        {
            return self.bucket_prefix[b_hi].sub_acc(self.bucket_prefix[b_lo]);
        }
        let b_lo = bound_bucket_index(lower);
        let b_hi = bound_bucket_index(upper);
        if b_lo >= 256 {
            return ReconcileAccumulator::ZERO;
        }
        if b_lo == b_hi {
            let b_u8 = u8::try_from(b_lo).unwrap_or(u8::MAX);
            return self
                .loaded_buckets
                .get(&b_u8)
                .map_or(ReconcileAccumulator::ZERO, |ids| {
                    acc_of_slice(slice_in_bounds(ids, lower, upper))
                });
        }
        let mut acc = ReconcileAccumulator::ZERO;
        let mid_start = if bucket_aligned_index(lower).is_some() {
            b_lo
        } else {
            let b_u8 = u8::try_from(b_lo).unwrap_or(u8::MAX);
            if let Some(ids) = self.loaded_buckets.get(&b_u8) {
                acc = acc.add_acc(acc_of_slice(slice_in_bounds(
                    ids,
                    lower,
                    ReconcileBound::Infinity,
                )));
            }
            b_lo.saturating_add(1)
        };
        let mid_end = b_hi.min(256);
        if mid_start < mid_end {
            acc = acc.add_acc(self.bucket_prefix[mid_end].sub_acc(self.bucket_prefix[mid_start]));
        }
        if b_hi < 256 && bucket_aligned_index(upper).is_none() {
            let b_u8 = u8::try_from(b_hi).unwrap_or(u8::MAX);
            if let Some(ids) = self.loaded_buckets.get(&b_u8) {
                acc = acc.add_acc(acc_of_slice(slice_in_bounds(
                    ids,
                    ReconcileBound::ZERO,
                    upper,
                )));
            }
        }
        acc
    }

    async fn load_non_empty_buckets_in_range(
        &mut self,
        node: &LocalNode,
        lower: ReconcileBound,
        upper: ReconcileBound,
    ) -> Result<(), NodeError> {
        let Some((b_lo, b_hi_incl)) = self.bucket_span_inclusive(lower, upper) else {
            return Ok(());
        };
        for b in b_lo..=b_hi_incl {
            if self.buckets[b].count() > 0 {
                let b_u8 = u8::try_from(b).unwrap_or(u8::MAX);
                self.ensure_bucket_loaded(node, b_u8).await?;
            }
        }
        Ok(())
    }

    async fn prepare_initial(&mut self, node: &LocalNode) -> Result<(), NodeError> {
        if self.bucket_prefix[256].count() <= RECONCILE_ID_LIST_THRESHOLD as u64 {
            self.load_non_empty_buckets_in_range(
                node,
                ReconcileBound::ZERO,
                ReconcileBound::Infinity,
            )
            .await?;
        }
        Ok(())
    }

    async fn prepare_for_incoming(
        &mut self,
        node: &LocalNode,
        incoming: &ReconcileMessageV1,
    ) -> Result<(), NodeError> {
        let mut lower = ReconcileBound::ZERO;
        for range in incoming.ranges() {
            let upper = range.upper;
            if bucket_aligned_index(lower).is_none() {
                let b = bound_bucket_index(lower);
                if b < 256 {
                    let b_u8 = u8::try_from(b).unwrap_or(u8::MAX);
                    self.ensure_bucket_loaded(node, b_u8).await?;
                }
            }
            if bucket_aligned_index(upper).is_none() {
                let b = bound_bucket_index(upper);
                if b < 256 {
                    let b_u8 = u8::try_from(b).unwrap_or(u8::MAX);
                    self.ensure_bucket_loaded(node, b_u8).await?;
                }
            }
            match &range.payload {
                ReconcileRangePayload::Skip => {}
                ReconcileRangePayload::Fingerprint(remote_fp) => {
                    let (local_count, local_fp) = self.range_summary(lower, upper);
                    if local_fp != *remote_fp {
                        if local_count <= RECONCILE_ID_LIST_THRESHOLD as u64 {
                            self.load_non_empty_buckets_in_range(node, lower, upper)
                                .await?;
                        } else if let Some((b_lo, b_hi_incl)) =
                            self.bucket_span_inclusive(lower, upper)
                        {
                            let mut non_empty = Vec::new();
                            for b in b_lo..=b_hi_incl {
                                if self.bucket_count_in_range(b, lower, upper) > 0 {
                                    non_empty.push(b);
                                }
                            }
                            if non_empty.len() == 1 {
                                let b_u8 = u8::try_from(non_empty[0]).unwrap_or(u8::MAX);
                                self.ensure_bucket_loaded(node, b_u8).await?;
                            } else if non_empty.len() >= 2 {
                                for parts in 2..=RECONCILE_SPLIT_FACTOR {
                                    let splits = self.split_points(lower, upper, parts);
                                    let mut sub_lo = lower;
                                    for sub_hi in splits.into_iter().chain(std::iter::once(upper)) {
                                        if self.range_summary(sub_lo, sub_hi).0
                                            <= RECONCILE_ID_LIST_THRESHOLD as u64
                                        {
                                            self.load_non_empty_buckets_in_range(
                                                node, sub_lo, sub_hi,
                                            )
                                            .await?;
                                        }
                                        sub_lo = sub_hi;
                                    }
                                }
                            }
                        }
                    }
                }
                ReconcileRangePayload::IdList(_) => {
                    if let Some((b_lo, b_hi_incl)) = self.bucket_span_inclusive(lower, upper) {
                        let need_ids = (MAX_RECONCILE_OFFER_IDS_PER_STEP as u64).saturating_add(1);
                        let mut loaded_count = 0u64;
                        for b in b_lo..=b_hi_incl {
                            if self.buckets[b].count() == 0 {
                                continue;
                            }
                            let b_u8 = u8::try_from(b).unwrap_or(u8::MAX);
                            self.ensure_bucket_loaded(node, b_u8).await?;
                            loaded_count = loaded_count
                                .saturating_add(self.bucket_count_in_range(b, lower, upper));
                            if loaded_count >= need_ids {
                                break;
                            }
                        }
                    }
                }
            }
            lower = upper;
        }
        Ok(())
    }
}

impl ReconcileStore for IncrementalReconcileStore {
    fn range_summary(
        &self,
        lower: ReconcileBound,
        upper: ReconcileBound,
    ) -> (u64, RangeFingerprint) {
        let acc = self.range_acc(lower, upper);
        (acc.count(), acc.finalize())
    }

    fn split_points(
        &self,
        lower: ReconcileBound,
        upper: ReconcileBound,
        parts: usize,
    ) -> Vec<ReconcileBound> {
        if parts < 2 || lower >= upper {
            return Vec::new();
        }
        let Some((b_lo, b_hi_incl)) = self.bucket_span_inclusive(lower, upper) else {
            return Vec::new();
        };
        let mut non_empty: Vec<(u8, u64)> = Vec::new();
        for b in b_lo..=b_hi_incl {
            let c = self.bucket_count_in_range(b, lower, upper);
            if c > 0 {
                non_empty.push((u8::try_from(b).unwrap_or(u8::MAX), c));
            }
        }
        if non_empty.len() >= 2 {
            let effective_parts = parts.min(non_empty.len());
            let total_items: u64 = non_empty.iter().map(|(_, c)| *c).sum();
            let mut splits = Vec::with_capacity(effective_parts - 1);
            let mut idx = 0usize;
            let mut remaining_items = total_items;
            for remaining_groups in (2..=effective_parts).rev() {
                let target = remaining_items / (remaining_groups as u64);
                let max_end = non_empty.len().saturating_sub(remaining_groups - 1);
                let mut acc = 0u64;
                while idx < max_end {
                    acc = acc.saturating_add(non_empty[idx].1);
                    idx = idx.saturating_add(1);
                    if acc >= target {
                        break;
                    }
                }
                remaining_items = remaining_items.saturating_sub(acc);
                let bound = bucket_start_bound(non_empty[idx].0);
                if bound > lower && bound < upper {
                    splits.push(bound);
                }
            }
            return splits;
        }
        if let Some(&(single_bucket, _)) = non_empty.first()
            && let Some(ids) = self.loaded_buckets.get(&single_bucket)
        {
            let slice = slice_in_bounds(ids, lower, upper);
            let effective_parts = parts.min(slice.len());
            if effective_parts < 2 {
                return Vec::new();
            }
            let base_step = slice.len() / effective_parts;
            let extra = slice.len() % effective_parts;
            let mut cur_lo = 0usize;
            let mut splits = Vec::with_capacity(effective_parts - 1);
            for p in 0..(effective_parts - 1) {
                let part_len = base_step + usize::from(p < extra);
                let cur_hi = cur_lo + part_len;
                let bound = ReconcileBound::Finite(slice[cur_hi]);
                if bound > lower && bound < upper {
                    splits.push(bound);
                }
                cur_lo = cur_hi;
            }
            return splits;
        }
        Vec::new()
    }

    fn range_ids(
        &self,
        lower: ReconcileBound,
        upper: ReconcileBound,
        limit: usize,
    ) -> Vec<RecordId> {
        if limit == 0 || lower >= upper {
            return Vec::new();
        }
        let Some((b_lo, b_hi_incl)) = self.bucket_span_inclusive(lower, upper) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for b in b_lo..=b_hi_incl {
            if self.buckets[b].count() == 0 {
                continue;
            }
            let b_u8 = u8::try_from(b).unwrap_or(u8::MAX);
            if let Some(ids) = self.loaded_buckets.get(&b_u8) {
                let slice = slice_in_bounds(ids, lower, upper);
                let rem = limit.saturating_sub(out.len());
                if rem == 0 {
                    break;
                }
                let take = slice.len().min(rem);
                out.extend_from_slice(&slice[..take]);
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }
}

/// Domain reconciliation store supporting both O(256)-startup incremental bucket indexes for full
/// domains and exact in-memory `ReconcileIndex`es for narrow object-subset AOIs.
#[derive(Clone, Debug)]
pub enum DomainReconcileStore {
    Incremental(Box<IncrementalReconcileStore>),
    Subset(ReconcileIndex),
}

impl DomainReconcileStore {
    pub async fn prepare_initial(&mut self, node: &LocalNode) -> Result<(), NodeError> {
        match self {
            Self::Incremental(store) => store.prepare_initial(node).await,
            Self::Subset(_) => Ok(()),
        }
    }

    pub async fn prepare_for_incoming(
        &mut self,
        node: &LocalNode,
        incoming: &ReconcileMessageV1,
    ) -> Result<(), NodeError> {
        match self {
            Self::Incremental(store) => store.prepare_for_incoming(node, incoming).await,
            Self::Subset(_) => Ok(()),
        }
    }
}

impl ReconcileStore for DomainReconcileStore {
    fn range_summary(
        &self,
        lower: ReconcileBound,
        upper: ReconcileBound,
    ) -> (u64, RangeFingerprint) {
        match self {
            Self::Incremental(s) => s.range_summary(lower, upper),
            Self::Subset(s) => s.range_summary(lower, upper),
        }
    }

    fn split_points(
        &self,
        lower: ReconcileBound,
        upper: ReconcileBound,
        parts: usize,
    ) -> Vec<ReconcileBound> {
        match self {
            Self::Incremental(s) => s.split_points(lower, upper, parts),
            Self::Subset(s) => s.split_points(lower, upper, parts),
        }
    }

    fn range_ids(
        &self,
        lower: ReconcileBound,
        upper: ReconcileBound,
        limit: usize,
    ) -> Vec<RecordId> {
        match self {
            Self::Incremental(s) => s.range_ids(lower, upper, limit),
            Self::Subset(s) => s.range_ids(lower, upper, limit),
        }
    }
}
