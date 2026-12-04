//! Concrete `space_fs::FsBackend` implementations backed strictly by [`FabricDataPlane`]
//! and `crate::projectors` (`SpaceFsBackend`, `SpaceResourceBackend`).
//! Strictly isolated: MUST NOT import `crate::runtime_services`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use peer_fabric::{
    AccessDomainId, AppendRecordRequest, BaseWritePolicy, BlobCompressionPolicy, BlobRef,
    BlobWriteSessionId, BoundedCanonicalSet, DEFAULT_LOG_MERGEABLE_PARENTS, DagPolicy,
    DomainControlId, FabricDataPlane, FabricError, GroupId, InlinePayload, MAX_INLINE_RECORD_BYTES,
    MAX_MERGEABLE_PARENTS, MAX_RETAINED_REFS_PER_RECORD, ObjectGenesisV1, ObjectId,
    ObjectRecordCursor, ObjectRecordPageLimit, ObjectRecordQuery, OpenedRecord, RecordId,
    RecordPayloadV1, RefScope, RetentionRef, Role, ScanDirection, SpaceId, SubkeyClaimV1, SubkeyId,
    SubkeyOriginQuery, SubkeyOriginSummary, TipsPageLimit, TipsQuery, TypeId, UserId, WireValue,
    WritePolicy,
};
use space_fs::{
    FsBackend, FsDirEntry, FsError, FsFileTip, FsFileVersion, FsLogEvent, FsLogEventContent,
    FsLogFlags, FsLogMutationOp, FsLogReadDirection, FsLogReadPage, FsNodeKind, FsPath,
    FsReadChunk, FsSegment, FsStat, FsWatchCallback, FsWatchGuard, FsWritePolicy, FsWriteStream,
    ScopedFuture,
};

use crate::fs::watch_hub::{SpaceControlWatchPolicy, SpaceWatchHub};

use crate::projectors::{
    DirEntryName, DirEntryView, DirOpV1, DirProjection, FileContentView, FileProjection,
    LogEventContent, LogEventView, LogPayloadV1, LogSubkeyReducer, NodeFlags, NodeKind,
    TYPE_CORE_DIR, TYPE_CORE_FILE, TYPE_CORE_LOG, extract_base_write_policy,
    extract_object_genesis, extract_object_genesis_with_phase, extract_record_file_content,
    file_content_len, project_dir, project_file, project_file_history, record_content_len,
};

/// Top-level Space directory reserved exclusively for kernel-owned state (such as
/// cross-device synced dedicated blind custodian configuration). Userland mounts, portals,
/// host space-FS primitives, and Space exports fail closed on this namespace.
pub const KERNEL_RESERVED_ROOT_DIR: &str = ".spacekernel";

pub fn is_kernel_reserved_segment(segment: &str) -> bool {
    segment.eq_ignore_ascii_case(KERNEL_RESERVED_ROOT_DIR)
}

pub fn is_kernel_reserved_path(path: &FsPath) -> bool {
    path.segments()
        .next()
        .is_some_and(is_kernel_reserved_segment)
}

pub fn map_fabric_err(err: FabricError) -> FsError {
    match err {
        FabricError::Unauthorized => FsError::PermissionDenied,
        FabricError::Rejected(k) => match k {
            peer_fabric::KernelError::Unauthorized
            | peer_fabric::KernelError::SubkeyUnauthorized
            | peer_fabric::KernelError::DeviceRetired => FsError::PermissionDenied,
            peer_fabric::KernelError::UnknownDomain | peer_fabric::KernelError::UnknownObject => {
                FsError::NotFound
            }
            peer_fabric::KernelError::MissingPhaseSecret
            | peer_fabric::KernelError::MissingBlobChunk => FsError::MissingObject,
            other => FsError::Backend(format!("{other:?}")),
        },
        FabricError::RoutedToLocalWork(reason) => {
            map_fabric_err(FabricError::Rejected(reason.as_kernel_error()))
        }
        FabricError::Node(n) => match n {
            peer_fabric::NodeError::Locked => FsError::PermissionDenied,
            peer_fabric::NodeError::Kernel(k) => map_fabric_err(FabricError::Rejected(k)),
            peer_fabric::NodeError::Hal(peer_fabric::HalError::VersionTooNew {
                found,
                supported,
            }) => FsError::VersionTooNew { found, supported },
            other => FsError::Backend(format!("{other:?}")),
        },
        FabricError::Transport(s) => FsError::Backend(s),
        FabricError::VersionMismatch(_) => FsError::Unsupported,
    }
}

pub fn base_policy_to_fs(policy: BaseWritePolicy) -> FsWritePolicy {
    match policy {
        BaseWritePolicy::ManagersOnly => FsWritePolicy::ManagersOnly,
        BaseWritePolicy::AuthorOnly => FsWritePolicy::AuthorOnly,
        BaseWritePolicy::DomainEditors => FsWritePolicy::DomainEditors,
        BaseWritePolicy::Group(g) => FsWritePolicy::Group(*g.as_bytes()),
    }
}

pub fn fs_policy_to_base(policy: FsWritePolicy) -> BaseWritePolicy {
    match policy {
        FsWritePolicy::ManagersOnly => BaseWritePolicy::ManagersOnly,
        FsWritePolicy::AuthorOnly => BaseWritePolicy::AuthorOnly,
        FsWritePolicy::DomainEditors => BaseWritePolicy::DomainEditors,
        FsWritePolicy::Group(bytes) => BaseWritePolicy::Group(GroupId::from_bytes(bytes)),
    }
}

pub fn node_kind_to_fs(kind: NodeKind) -> FsNodeKind {
    match kind {
        NodeKind::File => FsNodeKind::File,
        NodeKind::Dir => FsNodeKind::Directory,
        NodeKind::AppendLog => FsNodeKind::AppendLog,
    }
}

fn parse_record_id_hex(raw: &str) -> Result<RecordId, FsError> {
    RecordId::from_hex(raw).map_err(|_| FsError::InvalidInput("invalid 32-byte record hex".into()))
}

fn map_log_event(ev: &LogEventView) -> FsLogEvent {
    let content = match &ev.content {
        LogEventContent::Active { body, .. } => FsLogEventContent::Active(body.clone()),
        LogEventContent::Redacted => FsLogEventContent::Redacted,
    };
    FsLogEvent {
        subkey_owner_hex: hex::encode(ev.event_subkey.owner_user.as_bytes()),
        subkey_nonce_hex: hex::encode(ev.event_subkey.nonce),
        subkey_id_hex: hex::encode(ev.subkey_id.as_bytes()),
        author_user_hex: hex::encode(ev.author.as_bytes()),
        latest_causal_height: ev.latest_causal_height,
        latest_record_hex: hex::encode(ev.latest_record.as_bytes()),
        active_record_hexes: ev
            .active_records
            .as_slice()
            .iter()
            .map(|r| hex::encode(r.as_bytes()))
            .collect(),
        content,
    }
}

fn encode_log_cursor(causal_height: u64, record_id: RecordId) -> String {
    format!("{causal_height:016x}:{}", hex::encode(record_id.as_bytes()))
}

fn parse_log_cursor(raw: &str) -> Result<ObjectRecordCursor, FsError> {
    let Some((h_hex, r_hex)) = raw.split_once(':') else {
        return Err(FsError::InvalidInput("invalid log cursor format".into()));
    };
    if h_hex.len() != 16 {
        return Err(FsError::InvalidInput("invalid log cursor height".into()));
    }
    let causal_height = u64::from_str_radix(h_hex, 16)
        .map_err(|_| FsError::InvalidInput("invalid log cursor height".into()))?;
    let record_id = RecordId::from_hex(r_hex)
        .map_err(|_| FsError::InvalidInput("invalid log cursor record id".into()))?;
    Ok(ObjectRecordCursor {
        causal_height,
        record_id,
    })
}

struct SiblingOriginStream {
    domain: AccessDomainId,
    object: ObjectId,
    next_cursor: Option<ObjectRecordCursor>,
    buffer: VecDeque<SubkeyOriginSummary>,
    exhausted: bool,
}

impl SiblingOriginStream {
    fn new(
        domain: AccessDomainId,
        object: ObjectId,
        start_cursor: Option<ObjectRecordCursor>,
    ) -> Self {
        Self {
            domain,
            object,
            next_cursor: start_cursor,
            buffer: VecDeque::new(),
            exhausted: false,
        }
    }

    async fn peek(
        &mut self,
        fabric: &Arc<dyn FabricDataPlane>,
        direction: ScanDirection,
        batch_limit: ObjectRecordPageLimit,
    ) -> Result<Option<SubkeyOriginSummary>, FsError> {
        if self.buffer.is_empty() && !self.exhausted {
            let page = fabric
                .query_subkey_origins(SubkeyOriginQuery {
                    domain: self.domain,
                    object: self.object,
                    direction,
                    cursor: self.next_cursor,
                    limit: batch_limit,
                })
                .await
                .map_err(map_fabric_err)?;
            let (items, next_cursor, _) = page.into_parts();
            if items.is_empty() || next_cursor.is_none() {
                self.exhausted = true;
            }
            self.next_cursor = next_cursor;
            self.buffer.extend(items);
        }
        Ok(self.buffer.front().copied())
    }

    fn pop(&mut self) -> Option<SubkeyOriginSummary> {
        self.buffer.pop_front()
    }
}

async fn project_log_subkey_incremental(
    fabric: &Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
    object: ObjectId,
    subkey_id: SubkeyId,
) -> Result<Option<LogEventView>, FsError> {
    let mut reducer = LogSubkeyReducer::new(domain, object, subkey_id);
    let mut cursor = None;
    loop {
        let page = fabric
            .query_object_records(ObjectRecordQuery {
                domain,
                object,
                scope: RefScope::Subkey(subkey_id),
                direction: ScanDirection::Backward,
                cursor,
                limit: ObjectRecordPageLimit::clamped(ObjectRecordPageLimit::MAX),
            })
            .await
            .map_err(map_fabric_err)?;
        for rec in page.items() {
            reducer.feed_desc(rec);
        }
        match page.next_cursor() {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(reducer.finish())
}

const MAX_CACHED_PROJECTIONS: usize = 256;

/// Reason why a directory entry is hidden/quarantined from ordinary `walk` / `readdir` projections.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuarantineReason {
    /// Partial replica lacks the target object's immutable genesis record (fail-closed).
    MissingGenesis,
    /// Target object's immutable `TypeId` does not match the directory entry's declared `NodeKind`.
    TypeMismatch,
    /// A `Dir` or `AppendLog` entry targets an object whose `WritePolicy` is not `SubkeyAuthorOnly`.
    InvalidContainerWritePolicy,
    /// A container under a `DomainEditors` parent tightened its base write policy without
    /// historical `Owner | Manager` authority at creation/linking time.
    UnauthorizedPolicyTightening,
}

/// Governance view of a quarantined directory entry exposed exclusively to `Owner | Manager`
/// cleanup routines so malicious squatting entries can be inspected and removed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuarantinedDirEntry {
    pub name: String,
    pub kind: FsNodeKind,
    pub target_object_hex: String,
    pub entry_subkey_owner_hex: String,
    pub entry_subkey_nonce_hex: String,
    pub entry_hex: String,
    pub reason: QuarantineReason,
}

/// Enforces directory-tree container write-policy monotonicity: under a `DomainEditors` parent
/// directory, only `Owner | Manager` may tighten a child container (`Dir` / `AppendLog`) away from
/// `BaseWritePolicy::DomainEditors`.
pub(crate) fn allows_container_write_policy(
    parent_policy: Option<BaseWritePolicy>,
    target_policy: BaseWritePolicy,
    actor_role: Option<Role>,
) -> bool {
    if parent_policy == Some(BaseWritePolicy::DomainEditors)
        && target_policy != BaseWritePolicy::DomainEditors
    {
        return matches!(actor_role, Some(Role::Owner | Role::Manager));
    }
    true
}

#[derive(Clone, Debug)]
enum EntryVerdict {
    Visible,
    Quarantined(QuarantineReason),
    Forbidden,
}

struct CachedProjection<T> {
    tips_digest: [u8; 32],
    last_access: u64,
    proj: Arc<T>,
    genesis: Option<(ObjectGenesisV1, DomainControlId)>,
}

impl<T> CachedProjection<T> {
    fn write_policy(&self) -> Option<FsWritePolicy> {
        self.genesis
            .as_ref()
            .map(|(g, _)| base_policy_to_fs(extract_base_write_policy(g.write_policy)))
    }

    fn creator_user_hex(&self) -> Option<String> {
        self.genesis
            .as_ref()
            .map(|(g, _)| hex::encode(g.creator_user.as_bytes()))
    }
}

struct CachedTopologyGuards {
    domain_roots: BTreeSet<ObjectId>,
    watched_dir_tips: Vec<(ObjectId, [u8; 32])>,
    last_access: u64,
    guards: Arc<TopologyGuards>,
}

#[derive(Default)]
struct ProjectionCache {
    access_clock: u64,
    dirs: BTreeMap<(AccessDomainId, ObjectId), CachedProjection<DirProjection>>,
    files: BTreeMap<(AccessDomainId, ObjectId), CachedProjection<FileProjection>>,
    topology: BTreeMap<(AccessDomainId, Option<ObjectId>), CachedTopologyGuards>,
}

impl ProjectionCache {
    fn next_tick(&mut self) -> u64 {
        self.access_clock = self.access_clock.wrapping_add(1);
        self.access_clock
    }

    fn evict_lru_projection<T>(
        map: &mut BTreeMap<(AccessDomainId, ObjectId), CachedProjection<T>>,
        incoming_key: &(AccessDomainId, ObjectId),
    ) {
        if map.len() < MAX_CACHED_PROJECTIONS || map.contains_key(incoming_key) {
            return;
        }
        if let Some(victim_key) = map
            .iter()
            .min_by_key(|(_, entry)| entry.last_access)
            .map(|(k, _)| *k)
        {
            map.remove(&victim_key);
        }
    }

    fn evict_lru_topology(&mut self, incoming_key: &(AccessDomainId, Option<ObjectId>)) {
        const MAX_CACHED_TOPOLOGIES: usize = 64;
        if self.topology.len() < MAX_CACHED_TOPOLOGIES || self.topology.contains_key(incoming_key) {
            return;
        }
        if let Some(victim_key) = self
            .topology
            .iter()
            .min_by_key(|(_, entry)| entry.last_access)
            .map(|(k, _)| *k)
        {
            self.topology.remove(&victim_key);
        }
    }
}

#[derive(Clone, Debug)]
pub struct ResolvedObjectRef {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub kind: NodeKind,
    pub flags: NodeFlags,
    pub entry_id_hex: Option<String>,
}

struct TopologyGuards {
    domain_roots: BTreeSet<ObjectId>,
    top_level_children: BTreeSet<ObjectId>,
    managed_child_parents: BTreeMap<ObjectId, BTreeSet<ObjectId>>,
    kernel_reserved_objects: BTreeSet<ObjectId>,
}

#[derive(Debug)]
enum StreamingWriteDestination {
    CreateNew {
        path: FsPath,
        write_policy: Option<FsWritePolicy>,
        flags: NodeFlags,
    },
    UpdateExisting {
        object: ObjectId,
        expected_version: Option<RecordId>,
    },
}

/// Linear, non-`Clone` handle representing an active blob streaming write bound to either
/// creating a new file or updating an existing file object. Consumed by value on `commit`/`abort`.
#[derive(Debug)]
pub struct SpaceStreamingWriteTarget {
    domain: AccessDomainId,
    session_id: BlobWriteSessionId,
    destination: StreamingWriteDestination,
}

impl SpaceStreamingWriteTarget {
    pub const fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub const fn session_id(&self) -> BlobWriteSessionId {
        self.session_id
    }
}

/// `space_fs::FsBackend` bound to a single `AccessDomain` (root Space or managed child domain).
#[derive(Clone)]
pub struct SpaceFsBackend {
    fabric: Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
    explicit_root: Option<ObjectId>,
    nonce_counter: Arc<AtomicU64>,
    cache: Arc<Mutex<ProjectionCache>>,
    watch_hub: Option<Arc<SpaceWatchHub>>,
    control_watch_policy: SpaceControlWatchPolicy,
    allow_kernel_reserved: bool,
}

impl SpaceFsBackend {
    pub fn new(
        fabric: Arc<dyn FabricDataPlane>,
        domain: AccessDomainId,
        root_dir: ObjectId,
    ) -> Self {
        Self {
            fabric,
            domain,
            explicit_root: Some(root_dir),
            nonce_counter: Arc::new(AtomicU64::new(1)),
            cache: Arc::new(Mutex::new(ProjectionCache::default())),
            watch_hub: None,
            control_watch_policy: SpaceControlWatchPolicy::Deny,
            allow_kernel_reserved: false,
        }
    }

    pub fn for_domain(fabric: Arc<dyn FabricDataPlane>, domain: AccessDomainId) -> Self {
        Self {
            fabric,
            domain,
            explicit_root: None,
            nonce_counter: Arc::new(AtomicU64::new(1)),
            cache: Arc::new(Mutex::new(ProjectionCache::default())),
            watch_hub: None,
            control_watch_policy: SpaceControlWatchPolicy::Deny,
            allow_kernel_reserved: false,
        }
    }

    pub fn for_space(fabric: Arc<dyn FabricDataPlane>, space: SpaceId) -> Self {
        Self::for_domain(fabric, space.default_domain())
    }

    /// Kernel-only constructor granting access to the reserved `/.spacekernel` namespace.
    /// MUST ONLY be used by trusted kernel storage modules (never userland mounts, portals,
    /// host space-FS primitives, or Space export).
    pub(crate) fn for_space_kernel_reserved(
        fabric: Arc<dyn FabricDataPlane>,
        space: SpaceId,
    ) -> Self {
        let mut backend = Self::for_space(fabric, space);
        backend.allow_kernel_reserved = true;
        backend
    }

    pub(crate) const fn allows_kernel_reserved(&self) -> bool {
        self.allow_kernel_reserved
    }

    fn ensure_path_allowed(&self, path: &FsPath) -> Result<(), FsError> {
        if !self.allow_kernel_reserved && is_kernel_reserved_path(path) {
            return Err(FsError::PermissionDenied);
        }
        Ok(())
    }

    pub(crate) async fn kernel_reserved_object_ids(&self) -> Result<BTreeSet<ObjectId>, FsError> {
        Ok(self
            .collect_topology_guards()
            .await?
            .kernel_reserved_objects
            .clone())
    }

    pub(crate) async fn is_kernel_reserved_object(
        &self,
        object: ObjectId,
    ) -> Result<bool, FsError> {
        Ok(self
            .collect_topology_guards()
            .await?
            .kernel_reserved_objects
            .contains(&object))
    }

    pub fn with_watch_hub(
        mut self,
        hub: Arc<SpaceWatchHub>,
        control_watch_policy: SpaceControlWatchPolicy,
    ) -> Self {
        self.watch_hub = Some(hub);
        self.control_watch_policy = control_watch_policy;
        self
    }

    pub fn watch_hub(&self) -> Option<&Arc<SpaceWatchHub>> {
        self.watch_hub.as_ref()
    }

    pub(crate) fn clone_without_watch_hub(&self) -> Self {
        Self {
            fabric: Arc::clone(&self.fabric),
            domain: self.domain,
            explicit_root: self.explicit_root,
            nonce_counter: Arc::clone(&self.nonce_counter),
            cache: Arc::clone(&self.cache),
            watch_hub: None,
            control_watch_policy: SpaceControlWatchPolicy::Deny,
            allow_kernel_reserved: self.allow_kernel_reserved,
        }
    }

    pub(crate) fn explicit_root(&self) -> Option<ObjectId> {
        self.explicit_root
    }

    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn fabric(&self) -> &Arc<dyn FabricDataPlane> {
        &self.fabric
    }

    fn next_nonce(&self, salt: &[u8]) -> [u8; 32] {
        let mut rand_buf = [0u8; 16];
        self.fabric.fill_random(&mut rand_buf);
        let seq = self.nonce_counter.fetch_add(1, Ordering::Relaxed);
        let mut enc = peer_fabric::Encoder::default();
        enc.unsigned(seq);
        enc.bytes(&rand_buf);
        enc.bytes(salt);
        *peer_fabric::derive_content_hash(&enc.into_bytes()).as_bytes()
    }

    async fn fetch_tips_digest(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> Result<Option<[u8; 32]>, FsError> {
        const MAX_TIPS_PAGES: usize = 16_384;
        let limit = TipsPageLimit::new(TipsPageLimit::MAX).unwrap_or(TipsPageLimit::DEFAULT);
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"space-os/tips-digest/v1\0");
        let mut cursor = None;
        let mut total_tips: u64 = 0;

        for _ in 0..MAX_TIPS_PAGES {
            let page = self
                .fabric
                .read_tips(TipsQuery {
                    domain,
                    object,
                    cursor,
                    limit,
                })
                .await
                .map_err(map_fabric_err)?;
            for tip in page.items() {
                hasher.update(tip.record_id.as_bytes());
                total_tips = total_tips.saturating_add(1);
            }
            let next = page.next_cursor();
            if next.is_none() {
                if total_tips == 0 {
                    return Ok(None);
                }
                hasher.update(&total_tips.to_le_bytes());
                return Ok(Some(*hasher.finalize().as_bytes()));
            }
            if next == cursor {
                return Ok(None);
            }
            cursor = next;
        }
        Ok(None)
    }

    async fn load_dir_cached(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> Result<
        (
            Arc<DirProjection>,
            Option<FsWritePolicy>,
            Option<String>,
            Option<(ObjectGenesisV1, DomainControlId)>,
        ),
        FsError,
    > {
        let tips_digest = self.fetch_tips_digest(domain, object).await?;
        if let Some(digest) = tips_digest
            && let Ok(mut guard) = self.cache.lock()
        {
            let hit = guard
                .dirs
                .get(&(domain, object))
                .is_some_and(|cached| cached.tips_digest == digest);
            if hit {
                let tick = guard.next_tick();
                if let Some(cached) = guard.dirs.get_mut(&(domain, object)) {
                    cached.last_access = tick;
                    return Ok((
                        Arc::clone(&cached.proj),
                        cached.write_policy(),
                        cached.creator_user_hex(),
                        cached.genesis.clone(),
                    ));
                }
            }
        }
        let recs = self
            .fabric
            .list_object_records(domain, object)
            .await
            .map_err(map_fabric_err)?;
        let genesis = extract_object_genesis_with_phase(&recs);
        let write_policy = genesis
            .as_ref()
            .map(|(g, _)| base_policy_to_fs(extract_base_write_policy(g.write_policy)));
        let creator_user_hex = genesis
            .as_ref()
            .map(|(g, _)| hex::encode(g.creator_user.as_bytes()));
        let proj = Arc::new(project_dir(domain, object, &recs));
        if let Some(digest) = tips_digest
            && let Ok(mut guard) = self.cache.lock()
        {
            let key = (domain, object);
            let tick = guard.next_tick();
            ProjectionCache::evict_lru_projection(&mut guard.dirs, &key);
            guard.dirs.insert(
                key,
                CachedProjection {
                    tips_digest: digest,
                    last_access: tick,
                    proj: Arc::clone(&proj),
                    genesis: genesis.clone(),
                },
            );
        }
        Ok((proj, write_policy, creator_user_hex, genesis))
    }

    async fn load_file_cached(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> Result<
        (
            Arc<FileProjection>,
            Option<FsWritePolicy>,
            Option<String>,
            Option<(ObjectGenesisV1, DomainControlId)>,
        ),
        FsError,
    > {
        let tips_digest = self.fetch_tips_digest(domain, object).await?;
        if let Some(digest) = tips_digest
            && let Ok(mut guard) = self.cache.lock()
        {
            let hit = guard
                .files
                .get(&(domain, object))
                .is_some_and(|cached| cached.tips_digest == digest);
            if hit {
                let tick = guard.next_tick();
                if let Some(cached) = guard.files.get_mut(&(domain, object)) {
                    cached.last_access = tick;
                    return Ok((
                        Arc::clone(&cached.proj),
                        cached.write_policy(),
                        cached.creator_user_hex(),
                        cached.genesis.clone(),
                    ));
                }
            }
        }
        let recs = self
            .fabric
            .list_object_records(domain, object)
            .await
            .map_err(map_fabric_err)?;
        let genesis = extract_object_genesis_with_phase(&recs);
        let write_policy = genesis
            .as_ref()
            .map(|(g, _)| base_policy_to_fs(extract_base_write_policy(g.write_policy)));
        let creator_user_hex = genesis
            .as_ref()
            .map(|(g, _)| hex::encode(g.creator_user.as_bytes()));
        let proj = Arc::new(project_file(&recs));
        if let Some(digest) = tips_digest
            && let Ok(mut guard) = self.cache.lock()
        {
            let key = (domain, object);
            let tick = guard.next_tick();
            ProjectionCache::evict_lru_projection(&mut guard.files, &key);
            guard.files.insert(
                key,
                CachedProjection {
                    tips_digest: digest,
                    last_access: tick,
                    proj: Arc::clone(&proj),
                    genesis: genesis.clone(),
                },
            );
        }
        Ok((proj, write_policy, creator_user_hex, genesis))
    }

    async fn resolve_root_dir(&self) -> Result<ObjectId, FsError> {
        if let Some(root) = self.explicit_root {
            return Ok(root);
        }
        let info = self
            .fabric
            .domain_info(self.domain)
            .await
            .map_err(map_fabric_err)?
            .ok_or(FsError::NotFound)?;
        info.domain_roots
            .first()
            .copied()
            .ok_or(FsError::MissingObject)
    }

    async fn is_domain_readonly(&self, domain: AccessDomainId) -> bool {
        match self.fabric.domain_info(domain).await {
            Ok(Some(info)) => {
                info.parent_access_blocked || matches!(info.local_role, None | Some(Role::Viewer))
            }
            _ => true,
        }
    }

    async fn load_object_genesis_for_entry(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        _kind: NodeKind,
    ) -> Result<Option<(ObjectGenesisV1, DomainControlId)>, FsError> {
        match self.fabric.get_object_head(domain, object).await {
            Ok(Some(head)) => Ok(Some((head.genesis, head.genesis_policy_phase))),
            Ok(None) => Ok(None),
            Err(err) => match map_fabric_err(err) {
                // Partial replica missing the child object or its records MUST fail closed as missing genesis.
                FsError::NotFound | FsError::MissingObject => Ok(None),
                other => Err(other),
            },
        }
    }

    async fn classify_genesis_for_entry(
        &self,
        parent_policy: Option<BaseWritePolicy>,
        entry: &DirEntryView,
        genesis_opt: Option<&(ObjectGenesisV1, DomainControlId)>,
    ) -> Result<EntryVerdict, FsError> {
        if entry.target_domain != self.domain {
            return Ok(EntryVerdict::Forbidden);
        }
        let Some((genesis, genesis_phase)) = genesis_opt else {
            return Ok(EntryVerdict::Quarantined(QuarantineReason::MissingGenesis));
        };
        let expected_type = match entry.kind {
            NodeKind::File => TYPE_CORE_FILE,
            NodeKind::Dir => TYPE_CORE_DIR,
            NodeKind::AppendLog => TYPE_CORE_LOG,
        };
        if genesis.type_id.as_str() != expected_type {
            return if parent_policy == Some(BaseWritePolicy::DomainEditors) {
                Ok(EntryVerdict::Quarantined(QuarantineReason::TypeMismatch))
            } else {
                Ok(EntryVerdict::Forbidden)
            };
        }
        let is_container = matches!(entry.kind, NodeKind::Dir | NodeKind::AppendLog);
        if is_container && !matches!(genesis.write_policy, WritePolicy::SubkeyAuthorOnly { .. }) {
            return if parent_policy == Some(BaseWritePolicy::DomainEditors) {
                Ok(EntryVerdict::Quarantined(
                    QuarantineReason::InvalidContainerWritePolicy,
                ))
            } else {
                Ok(EntryVerdict::Forbidden)
            };
        }
        let target_base = extract_base_write_policy(genesis.write_policy);
        if parent_policy == Some(BaseWritePolicy::DomainEditors) {
            if is_container && target_base != BaseWritePolicy::DomainEditors {
                let creator_role = self
                    .fabric
                    .effective_role_at_phase(
                        entry.target_domain,
                        genesis.creator_user,
                        *genesis_phase,
                    )
                    .await
                    .map_err(map_fabric_err)?;
                let linker_role = self
                    .fabric
                    .effective_role_at_phase(
                        self.domain,
                        entry.entry_subkey.owner_user,
                        entry.origin_policy_phase,
                    )
                    .await
                    .map_err(map_fabric_err)?;
                if !(allows_container_write_policy(parent_policy, target_base, creator_role)
                    && allows_container_write_policy(parent_policy, target_base, linker_role))
                {
                    return Ok(EntryVerdict::Quarantined(
                        QuarantineReason::UnauthorizedPolicyTightening,
                    ));
                }
            } else if entry.kind == NodeKind::File && target_base == BaseWritePolicy::ManagersOnly {
                let linker_role = self
                    .fabric
                    .effective_role_at_phase(
                        self.domain,
                        entry.entry_subkey.owner_user,
                        entry.origin_policy_phase,
                    )
                    .await
                    .map_err(map_fabric_err)?;
                if !matches!(linker_role, Some(Role::Owner | Role::Manager)) {
                    return Ok(EntryVerdict::Forbidden);
                }
            }
        }
        Ok(EntryVerdict::Visible)
    }

    async fn classify_dir_entry(
        &self,
        parent_policy: Option<BaseWritePolicy>,
        entry: &DirEntryView,
    ) -> Result<EntryVerdict, FsError> {
        if entry.target_domain != self.domain {
            return Ok(EntryVerdict::Forbidden);
        }
        let genesis = self
            .load_object_genesis_for_entry(entry.target_domain, entry.target_object, entry.kind)
            .await?;
        self.classify_genesis_for_entry(parent_policy, entry, genesis.as_ref())
            .await
    }

    async fn has_visible_entry_named(
        &self,
        parent_domain: AccessDomainId,
        parent_obj: ObjectId,
        parent_recs: &[OpenedRecord],
        name: &DirEntryName,
    ) -> Result<bool, FsError> {
        let parent_policy =
            extract_object_genesis(parent_recs).map(|g| extract_base_write_policy(g.write_policy));
        let parent_proj = project_dir(parent_domain, parent_obj, parent_recs);
        for entry in &parent_proj.entries {
            if entry.name != *name {
                continue;
            }
            if matches!(
                self.classify_dir_entry(parent_policy, entry).await?,
                EntryVerdict::Visible
            ) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn walk(
        &self,
        path: &FsPath,
    ) -> Result<
        (
            ResolvedObjectRef,
            Option<(AccessDomainId, ObjectId, DirEntryView)>,
        ),
        FsError,
    > {
        let (primary, parent_info, _) = self.walk_with_siblings(path).await?;
        Ok((primary, parent_info))
    }

    async fn collect_topology_guards(&self) -> Result<Arc<TopologyGuards>, FsError> {
        let domain_info = self
            .fabric
            .domain_info(self.domain)
            .await
            .map_err(map_fabric_err)?;
        let mut domain_roots: BTreeSet<ObjectId> = domain_info
            .as_ref()
            .map(|i| i.domain_roots.iter().copied().collect())
            .unwrap_or_default();
        if let Some(explicit) = self.explicit_root {
            domain_roots.insert(explicit);
        }
        let mut roots_to_scan: Vec<ObjectId> = domain_info
            .as_ref()
            .map(|i| i.domain_roots.clone())
            .unwrap_or_default();
        if roots_to_scan.is_empty()
            && let Some(explicit) = self.explicit_root
        {
            roots_to_scan.push(explicit);
        }

        let cache_key = (self.domain, self.explicit_root);
        let candidate = self.cache.lock().ok().and_then(|guard| {
            let entry = guard.topology.get(&cache_key)?;
            if entry.domain_roots == domain_roots {
                Some((entry.watched_dir_tips.clone(), Arc::clone(&entry.guards)))
            } else {
                None
            }
        });
        if let Some((watched_tips, cached_guards)) = candidate {
            let mut valid = true;
            for (dir_id, expected_digest) in &watched_tips {
                match self.fetch_tips_digest(self.domain, *dir_id).await? {
                    Some(cur_digest) if cur_digest == *expected_digest => {}
                    _ => {
                        valid = false;
                        break;
                    }
                }
            }
            if valid {
                if let Ok(mut guard) = self.cache.lock() {
                    let tick = guard.next_tick();
                    if let Some(entry) = guard.topology.get_mut(&cache_key) {
                        entry.last_access = tick;
                    }
                }
                return Ok(cached_guards);
            }
        }

        let mut top_level_children: BTreeSet<ObjectId> = BTreeSet::new();
        let mut managed_child_parents: BTreeMap<ObjectId, BTreeSet<ObjectId>> = BTreeMap::new();
        let mut kernel_reserved_objects: BTreeSet<ObjectId> = BTreeSet::new();
        let mut watched_dir_tips: Vec<(ObjectId, [u8; 32])> = Vec::new();
        let mut watched_tip_dirs: BTreeSet<ObjectId> = BTreeSet::new();
        let mut cacheable = true;
        let mut visited_reserved: BTreeSet<ObjectId> = BTreeSet::new();
        let mut visited_managed: BTreeSet<ObjectId> = BTreeSet::new();

        for root_id in roots_to_scan {
            if let Some(root_digest) = self.fetch_tips_digest(self.domain, root_id).await? {
                if watched_tip_dirs.insert(root_id) {
                    watched_dir_tips.push((root_id, root_digest));
                }
            } else {
                cacheable = false;
            }
            let Ok((root_proj, root_policy, _, _)) =
                self.load_dir_cached(self.domain, root_id).await
            else {
                cacheable = false;
                continue;
            };
            // Always index the kernel-reserved `/.spacekernel` subtree regardless of write
            // policy so non-kernel callers can never reach or observe its objects even via
            // crafted cross-links or unindexed recursive watch fallbacks.
            let mut reserved_queue: Vec<ObjectId> = Vec::new();
            visited_reserved.insert(root_id);
            for e in &root_proj.entries {
                if e.target_domain != self.domain || !is_kernel_reserved_segment(e.name.as_str()) {
                    continue;
                }
                kernel_reserved_objects.insert(e.target_object);
                if e.kind == NodeKind::Dir && visited_reserved.insert(e.target_object) {
                    reserved_queue.push(e.target_object);
                }
            }
            while let Some(dir_id) = reserved_queue.pop() {
                let Ok((dir_proj, _, _, _)) = self.load_dir_cached(self.domain, dir_id).await
                else {
                    cacheable = false;
                    continue;
                };
                if watched_tip_dirs.insert(dir_id) {
                    if let Some(dir_digest) = self.fetch_tips_digest(self.domain, dir_id).await? {
                        watched_dir_tips.push((dir_id, dir_digest));
                    } else {
                        cacheable = false;
                    }
                }
                for e in &dir_proj.entries {
                    if e.target_domain != self.domain {
                        continue;
                    }
                    kernel_reserved_objects.insert(e.target_object);
                    if e.kind == NodeKind::Dir && visited_reserved.insert(e.target_object) {
                        reserved_queue.push(e.target_object);
                    }
                }
            }

            if root_policy == Some(FsWritePolicy::ManagersOnly) {
                let mut managed_queue: Vec<ObjectId> = Vec::new();
                visited_managed.insert(root_id);
                for e in &root_proj.entries {
                    if e.target_domain != self.domain {
                        continue;
                    }
                    top_level_children.insert(e.target_object);
                    if e.kind == NodeKind::Dir && visited_managed.insert(e.target_object) {
                        managed_queue.push(e.target_object);
                    }
                }
                while let Some(dir_id) = managed_queue.pop() {
                    let Ok((dir_proj, dir_policy, _, _)) =
                        self.load_dir_cached(self.domain, dir_id).await
                    else {
                        cacheable = false;
                        continue;
                    };
                    if dir_policy != Some(FsWritePolicy::ManagersOnly) {
                        continue;
                    }
                    if watched_tip_dirs.insert(dir_id) {
                        if let Some(dir_digest) =
                            self.fetch_tips_digest(self.domain, dir_id).await?
                        {
                            watched_dir_tips.push((dir_id, dir_digest));
                        } else {
                            cacheable = false;
                        }
                    }
                    for e in &dir_proj.entries {
                        if e.target_domain != self.domain {
                            continue;
                        }
                        managed_child_parents
                            .entry(e.target_object)
                            .or_default()
                            .insert(dir_id);
                        if e.kind == NodeKind::Dir && visited_managed.insert(e.target_object) {
                            managed_queue.push(e.target_object);
                        }
                    }
                }
            }
        }
        let guards = Arc::new(TopologyGuards {
            domain_roots: domain_roots.clone(),
            top_level_children,
            managed_child_parents,
            kernel_reserved_objects,
        });
        if cacheable && let Ok(mut guard) = self.cache.lock() {
            let tick = guard.next_tick();
            guard.evict_lru_topology(&cache_key);
            guard.topology.insert(
                cache_key,
                CachedTopologyGuards {
                    domain_roots,
                    watched_dir_tips,
                    last_access: tick,
                    guards: Arc::clone(&guards),
                },
            );
        }
        Ok(guards)
    }

    async fn walk_with_siblings(
        &self,
        path: &FsPath,
    ) -> Result<
        (
            ResolvedObjectRef,
            Option<(AccessDomainId, ObjectId, DirEntryView)>,
            Vec<ResolvedObjectRef>,
        ),
        FsError,
    > {
        const MAX_SIBLING_FRONTIER: usize = 32;
        self.ensure_path_allowed(path)?;
        let root_obj = self.resolve_root_dir().await?;
        let mut frontier: Vec<ResolvedObjectRef> = vec![ResolvedObjectRef {
            domain: self.domain,
            object: root_obj,
            kind: NodeKind::Dir,
            flags: NodeFlags::NONE,
            entry_id_hex: None,
        }];
        let mut parent_info: Option<(AccessDomainId, ObjectId, DirEntryView)> = None;
        let mut visited: BTreeSet<ObjectId> = BTreeSet::new();
        visited.insert(root_obj);

        let guards = self.collect_topology_guards().await?;
        if !self.allow_kernel_reserved && guards.kernel_reserved_objects.contains(&root_obj) {
            return Err(FsError::PermissionDenied);
        }

        for seg in path.segments() {
            let dir_frontier: Vec<ResolvedObjectRef> = frontier
                .iter()
                .filter(|n| n.kind == NodeKind::Dir)
                .cloned()
                .collect();
            if dir_frontier.is_empty() {
                return Err(FsError::NotADirectory);
            }

            let mut next_frontier: Vec<ResolvedObjectRef> = Vec::new();
            let mut next_seen: BTreeSet<(AccessDomainId, ObjectId)> = BTreeSet::new();
            let mut primary_parent_info: Option<(AccessDomainId, ObjectId, DirEntryView)> = None;
            let mut primary_kind: Option<NodeKind> = None;

            for dir_node in &dir_frontier {
                let (proj, cur_policy, _, _) = self
                    .load_dir_cached(dir_node.domain, dir_node.object)
                    .await?;
                let cur_base_policy = cur_policy.map(fs_policy_to_base);
                let mut visible_matches: Vec<&DirEntryView> = Vec::new();
                for entry in &proj.entries {
                    if entry.name != seg {
                        continue;
                    }
                    // Never silently hop into a foreign AccessDomain without explicit PID domain mount authorization!
                    if entry.target_domain != self.domain {
                        return Err(FsError::PermissionDenied);
                    }
                    // Fail closed on any access into the kernel-reserved `/.spacekernel` namespace
                    // or crafted links targeting objects inside it.
                    if !self.allow_kernel_reserved
                        && (guards
                            .kernel_reserved_objects
                            .contains(&entry.target_object)
                            || (guards.domain_roots.contains(&dir_node.object)
                                && is_kernel_reserved_segment(entry.name.as_str())))
                    {
                        return Err(FsError::PermissionDenied);
                    }
                    // Reject directory cycles and links targeting DomainRoot.
                    if visited.contains(&entry.target_object)
                        || guards.domain_roots.contains(&entry.target_object)
                    {
                        return Err(FsError::PermissionDenied);
                    }
                    // Direct children of a ManagersOnly DomainRoot are reachable ONLY from DomainRoot.
                    if guards.top_level_children.contains(&entry.target_object)
                        && !guards.domain_roots.contains(&dir_node.object)
                    {
                        return Err(FsError::PermissionDenied);
                    }
                    // Entries inside a top-level ManagersOnly administrative subtree are reachable
                    // ONLY from their authorized ManagersOnly parent directory.
                    if let Some(allowed_parents) =
                        guards.managed_child_parents.get(&entry.target_object)
                        && !allowed_parents.contains(&dir_node.object)
                    {
                        return Err(FsError::PermissionDenied);
                    }
                    match self.classify_dir_entry(cur_base_policy, entry).await? {
                        EntryVerdict::Visible => {
                            visible_matches.push(entry);
                        }
                        EntryVerdict::Quarantined(_) => {
                            // Deterministically ignore quarantined squatting/partial entries so they
                            // cannot lock out or conflict with valid sibling entries.
                            continue;
                        }
                        EntryVerdict::Forbidden => {
                            return Err(FsError::PermissionDenied);
                        }
                    }
                }
                if visible_matches.is_empty() {
                    continue;
                }
                if visible_matches.len() > 1 {
                    if visible_matches.iter().all(|e| e.kind == NodeKind::Dir)
                        || visible_matches
                            .iter()
                            .all(|e| e.kind == NodeKind::AppendLog)
                    {
                        // Concurrent offline creation of identically named directories (e.g.
                        // `/data/Chats` or `/data/.config`) or append-only logs (e.g.
                        // `/data/Chats/general/messages` or reaction shards) elects an
                        // arrival-order-independent primary node instead of bricking access
                        // with `Conflict`. Sibling directories are carried through the walk
                        // frontier so nested `AppendLog`s and channels created before
                        // convergence remain readable and mutable.
                        visible_matches.sort_by_key(|e| {
                            (e.origin_causal_height, e.origin_record_id, e.subkey_id)
                        });
                    } else {
                        return Err(FsError::Conflict);
                    }
                }

                if primary_parent_info.is_none() {
                    let primary_entry = visible_matches[0].clone();
                    primary_kind = Some(primary_entry.kind);
                    primary_parent_info = Some((dir_node.domain, dir_node.object, primary_entry));
                }

                let expected_kind = primary_kind.unwrap_or(visible_matches[0].kind);
                for matched in visible_matches {
                    if matched.kind != expected_kind {
                        continue;
                    }
                    if next_frontier.len() >= MAX_SIBLING_FRONTIER {
                        break;
                    }
                    if next_seen.insert((matched.target_domain, matched.target_object)) {
                        next_frontier.push(ResolvedObjectRef {
                            domain: matched.target_domain,
                            object: matched.target_object,
                            kind: matched.kind,
                            flags: matched.flags,
                            entry_id_hex: Some(hex::encode(matched.subkey_id.as_bytes())),
                        });
                    }
                    // Regular files across distinct concurrent sibling directories resolve
                    // to the winning primary directory's file without merging file siblings.
                    if expected_kind == NodeKind::File {
                        break;
                    }
                }
                if primary_kind == Some(NodeKind::File) {
                    break;
                }
            }

            if next_frontier.is_empty() {
                return Err(FsError::NotFound);
            }
            for node in &next_frontier {
                if !visited.insert(node.object) {
                    return Err(FsError::PermissionDenied);
                }
            }
            parent_info = primary_parent_info;
            frontier = next_frontier;
        }

        let primary = frontier[0].clone();
        Ok((primary, parent_info, frontier))
    }

    /// Governance inspection for `Owner | Manager`: lists quarantined directory entries under
    /// `path` (entries hidden from ordinary `walk` / `readdir` due to unauthorized tightening,
    /// invalid container policy, type mismatch, or missing genesis) for explicit cleanup.
    pub async fn list_quarantined_entries(
        &self,
        path: &FsPath,
    ) -> Result<Vec<QuarantinedDirEntry>, FsError> {
        let local_role = self
            .fabric
            .domain_info(self.domain)
            .await
            .map_err(map_fabric_err)?
            .and_then(|i| i.local_role);
        if !matches!(local_role, Some(Role::Owner | Role::Manager)) {
            return Err(FsError::PermissionDenied);
        }
        let (node, _) = self.walk(path).await?;
        if node.kind != NodeKind::Dir {
            return Err(FsError::NotADirectory);
        }
        let (proj, dir_policy, _, _) = self.load_dir_cached(node.domain, node.object).await?;
        let guards = self.collect_topology_guards().await?;
        let parent_base = dir_policy.map(fs_policy_to_base);
        let mut out = Vec::new();
        for entry in &proj.entries {
            if entry.target_domain != self.domain {
                continue;
            }
            if !self.allow_kernel_reserved
                && (guards
                    .kernel_reserved_objects
                    .contains(&entry.target_object)
                    || (guards.domain_roots.contains(&node.object)
                        && is_kernel_reserved_segment(entry.name.as_str())))
            {
                continue;
            }
            if let EntryVerdict::Quarantined(reason) =
                self.classify_dir_entry(parent_base, entry).await?
            {
                out.push(QuarantinedDirEntry {
                    name: entry.name.as_str().to_owned(),
                    kind: node_kind_to_fs(entry.kind),
                    target_object_hex: hex::encode(entry.target_object.as_bytes()),
                    entry_subkey_owner_hex: hex::encode(entry.entry_subkey.owner_user.as_bytes()),
                    entry_subkey_nonce_hex: hex::encode(entry.entry_subkey.nonce),
                    entry_hex: hex::encode(entry.subkey_id.as_bytes()),
                    reason,
                });
            }
        }
        Ok(out)
    }

    /// Governance cleanup for `Owner | Manager`: removes a quarantined directory entry by its
    /// `entry_hex` (`SubkeyId`) directly from `parent_path`.
    #[expect(
        clippy::too_many_arguments,
        reason = "grouped fan-in parent reduction mirrors AppendRecordRequest fields plus max_parents cap"
    )]
    async fn append_with_parent_reduction(
        fabric: &Arc<dyn FabricDataPlane>,
        domain: AccessDomainId,
        object: ObjectId,
        raw_parents: Vec<RecordId>,
        max_parents: usize,
        subkey: Option<SubkeyClaimV1>,
        payload: RecordPayloadV1,
        retained_refs: BoundedCanonicalSet<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>,
    ) -> Result<RecordId, FsError> {
        let mut frontier: Vec<RecordId> = raw_parents
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if frontier.is_empty() {
            return Err(FsError::InvalidInput("parents must not be empty".into()));
        }
        let cap = max_parents.clamp(1, MAX_MERGEABLE_PARENTS as usize);
        while frontier.len() > cap {
            if cap < 2 {
                return Err(FsError::InvalidInput(
                    "object dag policy max_parents=1 cannot reduce multiple parents".into(),
                ));
            }
            let full_chunks = frontier.len() / cap;
            let rem = frontier.len() % cap;
            let reduce_tail = rem >= 2 && full_chunks.saturating_add(rem) > cap;
            let mut next_frontier = Vec::new();
            for chunk in frontier.chunks(cap) {
                if chunk.len() == cap || (chunk.len() >= 2 && reduce_tail) {
                    let chunk_parents =
                        BoundedCanonicalSet::try_new(chunk.to_vec()).map_err(|_| {
                            FsError::Backend("reduction chunk exceeds record parent cap".into())
                        })?;
                    let reduced_id = fabric
                        .append_record(AppendRecordRequest {
                            domain,
                            object,
                            parents: chunk_parents,
                            subkey,
                            payload: payload.clone(),
                            retained_refs: retained_refs.clone(),
                        })
                        .await
                        .map_err(map_fabric_err)?;
                    next_frontier.push(reduced_id);
                } else {
                    next_frontier.extend_from_slice(chunk);
                }
            }
            frontier = next_frontier;
        }
        let parents = BoundedCanonicalSet::try_new(frontier)
            .map_err(|_| FsError::Backend("parent cap error".into()))?;
        fabric
            .append_record(AppendRecordRequest {
                domain,
                object,
                parents,
                subkey,
                payload,
                retained_refs,
            })
            .await
            .map_err(map_fabric_err)
    }

    async fn resolve_object_max_parents(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        known_genesis: Option<&ObjectGenesisV1>,
        default_cap: u16,
    ) -> Result<usize, FsError> {
        if let Some(g) = known_genesis {
            return Ok(g.dag_policy.max_parents());
        }
        let head = self
            .fabric
            .get_object_head(domain, object)
            .await
            .map_err(map_fabric_err)?;
        Ok(head
            .map(|h| h.genesis.dag_policy.max_parents())
            .unwrap_or(default_cap as usize))
    }

    pub async fn remove_quarantined_entry(
        &self,
        parent_path: &FsPath,
        entry_hex: &str,
    ) -> Result<(), FsError> {
        let local_role = self
            .fabric
            .domain_info(self.domain)
            .await
            .map_err(map_fabric_err)?
            .and_then(|i| i.local_role);
        if !matches!(local_role, Some(Role::Owner | Role::Manager)) {
            return Err(FsError::PermissionDenied);
        }
        let target_sid = SubkeyId::from_hex(entry_hex)
            .map_err(|_| FsError::InvalidInput("invalid entry_hex".into()))?;
        let (node, _) = self.walk(parent_path).await?;
        if node.kind != NodeKind::Dir {
            return Err(FsError::NotADirectory);
        }
        let (proj, _, _, genesis) = self.load_dir_cached(node.domain, node.object).await?;
        let entry = proj
            .entries
            .iter()
            .find(|e| e.subkey_id == target_sid)
            .ok_or(FsError::NotFound)?;
        if !self.allow_kernel_reserved {
            let guards = self.collect_topology_guards().await?;
            if guards
                .kernel_reserved_objects
                .contains(&entry.target_object)
                || (guards.domain_roots.contains(&node.object)
                    && is_kernel_reserved_segment(entry.name.as_str()))
            {
                return Err(FsError::PermissionDenied);
            }
        }
        let dir_max_parents = genesis
            .as_ref()
            .map(|(g, _)| g.dag_policy.max_parents())
            .unwrap_or(MAX_MERGEABLE_PARENTS as usize);
        let op = DirOpV1::RemoveEntry {
            entry_subkey: entry.entry_subkey,
        };
        let payload = RecordPayloadV1::Inline(
            InlinePayload::new(op.to_canonical_bytes())
                .map_err(|e| FsError::Backend(format!("{e:?}")))?,
        );
        let _ = Self::append_with_parent_reduction(
            &self.fabric,
            node.domain,
            node.object,
            entry.active_records.as_slice().to_vec(),
            dir_max_parents,
            Some(entry.entry_subkey),
            payload,
            BoundedCanonicalSet::empty(),
        )
        .await?;
        Ok(())
    }

    pub async fn resolve_object_ref(&self, path: &FsPath) -> Result<ResolvedObjectRef, FsError> {
        self.walk(path).await.map(|(r, _)| r)
    }

    /// Resolves `path` to its canonical primary object AND all concurrent offline sibling objects
    /// (for identically-named concurrent `Dir` or `AppendLog` nodes).
    pub async fn resolve_object_refs_with_siblings(
        &self,
        path: &FsPath,
    ) -> Result<(ResolvedObjectRef, Vec<ObjectId>), FsError> {
        let (primary, _, siblings) = self.walk_with_siblings(path).await?;
        let mut ids: Vec<ObjectId> = Vec::with_capacity(siblings.len().max(1));
        ids.push(primary.object);
        for sib in siblings {
            if !ids.contains(&sib.object) {
                ids.push(sib.object);
            }
        }
        Ok((primary, ids))
    }

    /// Lists authorized direct child `(target_object, kind)` entries inside `dir_obj` (same domain
    /// only) for lightweight FS subtree watch indexing. Returns `Ok(None)` when `dir_obj` is not
    /// a `core.dir@1` object, and applies the exact same Byzantine structural-root and quarantine
    /// filters as `walk_with_siblings` so unauthorized hard-links can never leak watch activity.
    pub async fn dir_child_objects(
        &self,
        dir_obj: ObjectId,
    ) -> Result<Option<Vec<(ObjectId, NodeKind)>>, FsError> {
        let (proj, cur_policy, _, genesis) = self.load_dir_cached(self.domain, dir_obj).await?;
        let Some((spec, _)) = genesis else {
            return Ok(None);
        };
        if spec.type_id.as_str() != TYPE_CORE_DIR {
            return Ok(None);
        }
        let guards = self.collect_topology_guards().await?;
        if !self.allow_kernel_reserved && guards.kernel_reserved_objects.contains(&dir_obj) {
            return Ok(Some(Vec::new()));
        }

        let cur_base_policy = cur_policy.map(fs_policy_to_base);
        let mut out = Vec::with_capacity(proj.entries.len());
        for entry in &proj.entries {
            if entry.target_domain != self.domain {
                continue;
            }
            if !self.allow_kernel_reserved
                && (guards
                    .kernel_reserved_objects
                    .contains(&entry.target_object)
                    || (guards.domain_roots.contains(&dir_obj)
                        && is_kernel_reserved_segment(entry.name.as_str())))
            {
                continue;
            }
            if entry.target_object == dir_obj || guards.domain_roots.contains(&entry.target_object)
            {
                continue;
            }
            if guards.top_level_children.contains(&entry.target_object)
                && !guards.domain_roots.contains(&dir_obj)
            {
                continue;
            }
            if let Some(allowed_parents) = guards.managed_child_parents.get(&entry.target_object)
                && !allowed_parents.contains(&dir_obj)
            {
                continue;
            }
            if matches!(
                self.classify_dir_entry(cur_base_policy, entry).await,
                Ok(EntryVerdict::Visible)
            ) {
                out.push((entry.target_object, entry.kind));
            }
        }
        Ok(Some(out))
    }

    async fn resolve_parent(
        &self,
        path: &FsPath,
    ) -> Result<(ResolvedObjectRef, DirEntryName), FsError> {
        self.ensure_path_allowed(path)?;
        let parent_path = path.parent().ok_or(FsError::InvalidPath)?;
        let raw_name = path.file_name().ok_or(FsError::InvalidPath)?;
        let name = DirEntryName::parse(raw_name).map_err(|_| FsError::InvalidPath)?;
        let (parent, _) = self.walk(&parent_path).await?;
        if parent.kind != NodeKind::Dir {
            return Err(FsError::NotADirectory);
        }
        if !self.allow_kernel_reserved {
            let guards = self.collect_topology_guards().await?;
            if guards.kernel_reserved_objects.contains(&parent.object)
                || (guards.domain_roots.contains(&parent.object)
                    && is_kernel_reserved_segment(name.as_str()))
            {
                return Err(FsError::PermissionDenied);
            }
        }
        Ok((parent, name))
    }

    async fn object_meta(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        kind: NodeKind,
    ) -> Result<(u64, Option<String>, Option<FsWritePolicy>, Option<String>), FsError> {
        let (size, version_hex, write_policy, creator_user_hex, _) =
            self.object_meta_with_genesis(domain, object, kind).await?;
        Ok((size, version_hex, write_policy, creator_user_hex))
    }

    async fn object_meta_with_genesis(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        kind: NodeKind,
    ) -> Result<
        (
            u64,
            Option<String>,
            Option<FsWritePolicy>,
            Option<String>,
            Option<(ObjectGenesisV1, DomainControlId)>,
        ),
        FsError,
    > {
        match kind {
            NodeKind::Dir => {
                let Some(head) = self
                    .fabric
                    .get_object_head(domain, object)
                    .await
                    .map_err(map_fabric_err)?
                else {
                    return Err(FsError::MissingObject);
                };
                let write_policy = Some(base_policy_to_fs(extract_base_write_policy(
                    head.genesis.write_policy,
                )));
                let creator_user_hex = Some(hex::encode(head.genesis.creator_user.as_bytes()));
                Ok((
                    0,
                    None,
                    write_policy,
                    creator_user_hex,
                    Some((head.genesis, head.genesis_policy_phase)),
                ))
            }
            NodeKind::File => {
                let (proj, write_policy, creator_user_hex, genesis) =
                    self.load_file_cached(domain, object).await?;
                let size = file_content_len(proj.content());
                let version_hex = proj.current_record().map(|r| hex::encode(r.as_bytes()));
                Ok((size, version_hex, write_policy, creator_user_hex, genesis))
            }
            NodeKind::AppendLog => {
                let Some(head) = self
                    .fabric
                    .get_object_head(domain, object)
                    .await
                    .map_err(map_fabric_err)?
                else {
                    return Err(FsError::MissingObject);
                };
                let write_policy = Some(base_policy_to_fs(extract_base_write_policy(
                    head.genesis.write_policy,
                )));
                let creator_user_hex = Some(hex::encode(head.genesis.creator_user.as_bytes()));
                let latest = self
                    .fabric
                    .query_subkey_origins(SubkeyOriginQuery {
                        domain,
                        object,
                        direction: ScanDirection::Backward,
                        cursor: None,
                        limit: ObjectRecordPageLimit::clamped(1),
                    })
                    .await
                    .map_err(map_fabric_err)?;
                let version_hex = latest
                    .items()
                    .first()
                    .map(|o| hex::encode(o.origin_record_id.as_bytes()));
                Ok((
                    0,
                    version_hex,
                    write_policy,
                    creator_user_hex,
                    Some((head.genesis, head.genesis_policy_phase)),
                ))
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal directory entry linking helper"
    )]
    pub(crate) async fn link_child_in_dir(
        &self,
        dir_domain: AccessDomainId,
        dir_obj: ObjectId,
        name: DirEntryName,
        target_domain: AccessDomainId,
        target_object: ObjectId,
        kind: NodeKind,
        flags: NodeFlags,
    ) -> Result<RecordId, FsError> {
        let user = self.fabric.local_user().await.map_err(map_fabric_err)?;
        let dir_max_parents = self
            .resolve_object_max_parents(dir_domain, dir_obj, None, MAX_MERGEABLE_PARENTS)
            .await?;
        let page_limit = u16::try_from(dir_max_parents)
            .ok()
            .and_then(TipsPageLimit::new)
            .unwrap_or(TipsPageLimit::DEFAULT);
        let tips_page = self
            .fabric
            .read_tips(TipsQuery {
                domain: dir_domain,
                object: dir_obj,
                cursor: None,
                limit: page_limit,
            })
            .await
            .map_err(map_fabric_err)?;
        let mut tip_ids: Vec<RecordId> = tips_page.items().iter().map(|s| s.record_id).collect();
        tip_ids.truncate(dir_max_parents.clamp(1, MAX_MERGEABLE_PARENTS as usize));
        let parents = BoundedCanonicalSet::try_new(tip_ids)
            .map_err(|_| FsError::Backend("parent cap error".into()))?;
        let entry_subkey = SubkeyClaimV1 {
            owner_user: user,
            nonce: self.next_nonce(name.as_bytes()),
        };
        let op = DirOpV1::CreateEntry {
            entry_subkey,
            name,
            target_domain,
            target_object,
            kind,
            flags,
        };
        let payload = RecordPayloadV1::Inline(
            InlinePayload::new(op.to_canonical_bytes())
                .map_err(|e| FsError::Backend(format!("{e:?}")))?,
        );
        let retained = BoundedCanonicalSet::singleton(RetentionRef::Object {
            domain: target_domain,
            object: target_object,
        })
        .map_err(|_| FsError::Backend("retention ref limit exceeded".into()))?;
        self.fabric
            .append_record(AppendRecordRequest {
                domain: dir_domain,
                object: dir_obj,
                parents,
                subkey: Some(entry_subkey),
                payload,
                retained_refs: retained,
            })
            .await
            .map_err(map_fabric_err)
    }

    async fn encode_file_payload(
        &self,
        domain: AccessDomainId,
        data: &[u8],
        compression: BlobCompressionPolicy,
    ) -> Result<
        (
            RecordPayloadV1,
            BoundedCanonicalSet<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>,
        ),
        FsError,
    > {
        if !data.is_empty()
            && data.len() <= MAX_INLINE_RECORD_BYTES
            && compression == BlobCompressionPolicy::default()
        {
            let inline =
                InlinePayload::from_slice(data).map_err(|e| FsError::Backend(format!("{e:?}")))?;
            return Ok((
                RecordPayloadV1::Inline(inline),
                BoundedCanonicalSet::empty(),
            ));
        }
        if data.is_empty() {
            let blob =
                BlobRef::new(domain, Vec::new()).map_err(|e| FsError::Backend(format!("{e:?}")))?;
            let retained = BoundedCanonicalSet::singleton(RetentionRef::Blob(blob.clone()))
                .map_err(|_| FsError::Backend("retention ref limit exceeded".into()))?;
            return Ok((RecordPayloadV1::External(blob), retained));
        }
        let sid = self
            .fabric
            .begin_blob_write(domain, compression)
            .await
            .map_err(map_fabric_err)?;
        self.fabric
            .write_blob_chunk(sid, Bytes::copy_from_slice(data))
            .await
            .map_err(map_fabric_err)?;
        let blob = self
            .fabric
            .commit_blob_write(sid)
            .await
            .map_err(map_fabric_err)?;
        let retained = BoundedCanonicalSet::singleton(RetentionRef::Blob(blob.clone()))
            .map_err(|_| FsError::Backend("retention ref limit exceeded".into()))?;
        Ok((RecordPayloadV1::External(blob), retained))
    }

    async fn read_file_content(&self, content: FileContentView) -> Result<Vec<u8>, FsError> {
        match content {
            FileContentView::Empty => Ok(Vec::new()),
            FileContentView::Inline(bytes) => Ok(bytes),
            FileContentView::External(blob) => {
                if blob.total_logical_length() == 0 {
                    return Ok(Vec::new());
                }
                self.fabric
                    .read_blob_range(&blob, 0, blob.total_logical_length())
                    .await
                    .map_err(map_fabric_err)
            }
        }
    }

    async fn read_file_content_range(
        &self,
        content: FileContentView,
        offset: u64,
        len: u64,
    ) -> Result<FsReadChunk, FsError> {
        match content {
            FileContentView::Empty => FsReadChunk::new(Vec::new(), 0, true),
            FileContentView::Inline(bytes) => {
                let total_size = bytes.len() as u64;
                let start = usize::try_from(offset)
                    .unwrap_or(bytes.len())
                    .min(bytes.len());
                let end = if len == 0 {
                    bytes.len()
                } else {
                    start
                        .saturating_add(usize::try_from(len).unwrap_or(usize::MAX))
                        .min(bytes.len())
                };
                FsReadChunk::new(bytes[start..end].to_vec(), total_size, end >= bytes.len())
            }
            FileContentView::External(blob) => {
                let total_size = blob.total_logical_length();
                if offset >= total_size {
                    return FsReadChunk::new(Vec::new(), total_size, true);
                }
                let avail = total_size.saturating_sub(offset);
                let req_len = if len == 0 { avail } else { len.min(avail) };
                let data = self
                    .fabric
                    .read_blob_range(&blob, offset, req_len)
                    .await
                    .map_err(map_fabric_err)?;
                let eof = offset.saturating_add(data.len() as u64) >= total_size;
                FsReadChunk::new(data, total_size, eof)
            }
        }
    }

    async fn write_file_internal(
        &self,
        path: &FsPath,
        data: &[u8],
        expected_version_hex: Option<&str>,
        requested_policy: Option<FsWritePolicy>,
        explicit_parents: Option<&[String]>,
    ) -> Result<String, FsError> {
        self.ensure_path_allowed(path)?;
        match self.walk(path).await {
            Ok((existing, _)) => {
                if existing.kind == NodeKind::Dir {
                    return Err(FsError::IsADirectory);
                }
                if existing.kind != NodeKind::File {
                    return Err(FsError::Unsupported);
                }
                let recs = self
                    .fabric
                    .list_object_records(existing.domain, existing.object)
                    .await
                    .map_err(map_fabric_err)?;
                let genesis = extract_object_genesis(&recs);
                if let Some(req_pol) = requested_policy
                    && let Some(genesis) = genesis.as_ref()
                {
                    let cur_pol =
                        base_policy_to_fs(extract_base_write_policy(genesis.write_policy));
                    if req_pol != cur_pol {
                        return Err(FsError::PermissionDenied);
                    }
                }
                let file_max_parents = genesis
                    .as_ref()
                    .map(|g| g.dag_policy.max_parents())
                    .unwrap_or(MAX_MERGEABLE_PARENTS as usize);
                let proj = project_file(&recs);
                let tips = proj.tips();
                let target_parents: Vec<RecordId> = match explicit_parents {
                    Some(list) => {
                        let mut rids = Vec::with_capacity(list.len());
                        for h in list {
                            rids.push(parse_record_id_hex(h)?);
                        }
                        rids
                    }
                    None => match expected_version_hex {
                        Some(exp_hex) => {
                            // D4: Strict CAS MUST reject unresolved concurrent branches (`tips.len() != 1`)
                            // and ONLY consume the explicitly observed parent tip!
                            if tips.len() != 1 {
                                return Err(FsError::Conflict);
                            }
                            let observed_tip = tips[0];
                            if hex::encode(observed_tip.as_bytes()) != exp_hex {
                                return Err(FsError::Conflict);
                            }
                            vec![observed_tip]
                        }
                        None => tips.to_vec(),
                    },
                };
                let compression = if existing.flags.is_no_compress() {
                    BlobCompressionPolicy::Off
                } else {
                    BlobCompressionPolicy::default()
                };
                let (payload, retained) = self
                    .encode_file_payload(existing.domain, data, compression)
                    .await?;
                let rid = Self::append_with_parent_reduction(
                    &self.fabric,
                    existing.domain,
                    existing.object,
                    target_parents,
                    file_max_parents,
                    None,
                    payload,
                    retained,
                )
                .await?;
                Ok(hex::encode(rid.as_bytes()))
            }
            Err(FsError::NotFound) => {
                if expected_version_hex.is_some() || explicit_parents.is_some() {
                    return Err(FsError::Conflict);
                }
                let (parent, name) = self.resolve_parent(path).await?;
                let (_, _, parent_policy, _) = self
                    .object_meta(parent.domain, parent.object, NodeKind::Dir)
                    .await?;
                let effective_policy = requested_policy
                    .or(parent_policy)
                    .unwrap_or(FsWritePolicy::DomainEditors);
                let user = self.fabric.local_user().await.map_err(map_fabric_err)?;
                let (payload, retained) = self
                    .encode_file_payload(parent.domain, data, BlobCompressionPolicy::default())
                    .await?;
                let file_type =
                    TypeId::new(TYPE_CORE_FILE).map_err(|e| FsError::Backend(e.to_string()))?;
                let dag_policy = DagPolicy::mergeable(MAX_MERGEABLE_PARENTS)
                    .map_err(|e| FsError::Backend(e.to_string()))?;
                let spec = ObjectGenesisV1 {
                    type_id: file_type,
                    write_policy: WritePolicy::Direct(fs_policy_to_base(effective_policy)),
                    dag_policy,
                    flags: NodeFlags::NONE.to_object_flags(),
                    creator_user: user,
                    creation_nonce: self.next_nonce(path.as_str().as_bytes()),
                    initial_content_root: Some(payload.content_root()),
                };
                let (file_obj, rid) = self
                    .fabric
                    .create_object(parent.domain, spec, Some(payload), retained)
                    .await
                    .map_err(map_fabric_err)?;
                self.link_child_in_dir(
                    parent.domain,
                    parent.object,
                    name,
                    parent.domain,
                    file_obj,
                    NodeKind::File,
                    NodeFlags::NONE,
                )
                .await?;
                Ok(hex::encode(rid.as_bytes()))
            }
            Err(other) => Err(other),
        }
    }

    async fn mkdir_internal(
        &self,
        path: &FsPath,
        requested_policy: Option<FsWritePolicy>,
    ) -> Result<(), FsError> {
        if path.is_root() {
            return Err(FsError::AlreadyExists);
        }
        let (parent, name) = self.resolve_parent(path).await?;
        let parent_recs = self
            .fabric
            .list_object_records(parent.domain, parent.object)
            .await
            .map_err(map_fabric_err)?;
        if self
            .has_visible_entry_named(parent.domain, parent.object, &parent_recs, &name)
            .await?
        {
            return Err(FsError::AlreadyExists);
        }
        let parent_base = extract_object_genesis(&parent_recs)
            .map(|g| extract_base_write_policy(g.write_policy))
            .ok_or(FsError::PermissionDenied)?;
        let effective_base = requested_policy
            .map(fs_policy_to_base)
            .unwrap_or(parent_base);
        let local_role = self
            .fabric
            .domain_info(parent.domain)
            .await
            .map_err(map_fabric_err)?
            .and_then(|i| i.local_role);
        if !allows_container_write_policy(Some(parent_base), effective_base, local_role) {
            return Err(FsError::PermissionDenied);
        }
        let user = self.fabric.local_user().await.map_err(map_fabric_err)?;
        let dir_type = TypeId::new(TYPE_CORE_DIR).map_err(|e| FsError::Backend(e.to_string()))?;
        let dag_policy = DagPolicy::mergeable(MAX_MERGEABLE_PARENTS)
            .map_err(|e| FsError::Backend(e.to_string()))?;
        let spec = ObjectGenesisV1 {
            type_id: dir_type,
            write_policy: WritePolicy::SubkeyAuthorOnly {
                base: effective_base,
            },
            dag_policy,
            flags: NodeFlags::NONE.to_object_flags(),
            creator_user: user,
            creation_nonce: self.next_nonce(path.as_str().as_bytes()),
            initial_content_root: None,
        };
        let (dir_obj, _) = self
            .fabric
            .create_object(parent.domain, spec, None, BoundedCanonicalSet::empty())
            .await
            .map_err(map_fabric_err)?;
        self.link_child_in_dir(
            parent.domain,
            parent.object,
            name,
            parent.domain,
            dir_obj,
            NodeKind::Dir,
            NodeFlags::NONE,
        )
        .await?;
        Ok(())
    }

    pub async fn create_log_with_policy(
        &self,
        path: &FsPath,
        flags: FsLogFlags,
        policy: FsWritePolicy,
    ) -> Result<(), FsError> {
        self.create_log_internal(path, flags, Some(policy)).await
    }

    async fn create_log_internal(
        &self,
        path: &FsPath,
        flags: FsLogFlags,
        requested_policy: Option<FsWritePolicy>,
    ) -> Result<(), FsError> {
        if path.is_root() {
            return Err(FsError::AlreadyExists);
        }
        let (parent, name) = self.resolve_parent(path).await?;
        let parent_recs = self
            .fabric
            .list_object_records(parent.domain, parent.object)
            .await
            .map_err(map_fabric_err)?;
        if self
            .has_visible_entry_named(parent.domain, parent.object, &parent_recs, &name)
            .await?
        {
            return Err(FsError::AlreadyExists);
        }
        let parent_base = extract_object_genesis(&parent_recs)
            .map(|g| extract_base_write_policy(g.write_policy))
            .ok_or(FsError::PermissionDenied)?;
        let effective_base = requested_policy
            .map(fs_policy_to_base)
            .unwrap_or(parent_base);
        let local_role = self
            .fabric
            .domain_info(parent.domain)
            .await
            .map_err(map_fabric_err)?
            .and_then(|i| i.local_role);
        if !allows_container_write_policy(Some(parent_base), effective_base, local_role) {
            return Err(FsError::PermissionDenied);
        }
        let user = self.fabric.local_user().await.map_err(map_fabric_err)?;
        let log_type = TypeId::new(TYPE_CORE_LOG).map_err(|e| FsError::Backend(e.to_string()))?;
        let node_flags = NodeFlags::from_bits(flags.bits()).map_err(|_| FsError::Unsupported)?;
        let dag_policy = DagPolicy::mergeable(DEFAULT_LOG_MERGEABLE_PARENTS)
            .map_err(|e| FsError::Backend(e.to_string()))?;
        let spec = ObjectGenesisV1 {
            type_id: log_type,
            write_policy: WritePolicy::SubkeyAuthorOnly {
                base: effective_base,
            },
            dag_policy,
            flags: node_flags.to_object_flags(),
            creator_user: user,
            creation_nonce: self.next_nonce(path.as_str().as_bytes()),
            initial_content_root: None,
        };
        let (log_obj, _) = self
            .fabric
            .create_object(parent.domain, spec, None, BoundedCanonicalSet::empty())
            .await
            .map_err(map_fabric_err)?;
        self.link_child_in_dir(
            parent.domain,
            parent.object,
            name,
            parent.domain,
            log_obj,
            NodeKind::AppendLog,
            node_flags,
        )
        .await?;
        Ok(())
    }

    pub async fn begin_streaming_write(
        &self,
        path: &FsPath,
        expected_version_hex: Option<&str>,
        compression: BlobCompressionPolicy,
    ) -> Result<SpaceStreamingWriteTarget, FsError> {
        self.ensure_path_allowed(path)?;
        let expected_version = expected_version_hex.map(parse_record_id_hex).transpose()?;
        let (domain, destination, flags) = match self.walk(path).await {
            Ok((existing, _)) => {
                if existing.kind == NodeKind::Dir {
                    return Err(FsError::IsADirectory);
                }
                if existing.kind != NodeKind::File {
                    return Err(FsError::Unsupported);
                }
                if let Some(exp_rid) = expected_version {
                    let recs = self
                        .fabric
                        .list_object_records(existing.domain, existing.object)
                        .await
                        .map_err(map_fabric_err)?;
                    let proj = project_file(&recs);
                    let tips = proj.tips();
                    if tips.len() != 1 || tips[0] != exp_rid {
                        return Err(FsError::Conflict);
                    }
                }
                (
                    existing.domain,
                    StreamingWriteDestination::UpdateExisting {
                        object: existing.object,
                        expected_version,
                    },
                    existing.flags,
                )
            }
            Err(FsError::NotFound) => {
                if expected_version.is_some() {
                    return Err(FsError::Conflict);
                }
                let (parent, _) = self.resolve_parent(path).await?;
                (
                    parent.domain,
                    StreamingWriteDestination::CreateNew {
                        path: path.clone(),
                        write_policy: None,
                        flags: NodeFlags::NONE,
                    },
                    NodeFlags::NONE,
                )
            }
            Err(other) => return Err(other),
        };
        if self.is_domain_readonly(domain).await {
            return Err(FsError::ReadOnly);
        }
        let effective_compression = if flags.is_no_compress() {
            BlobCompressionPolicy::Off
        } else {
            compression
        };
        let session_id = self
            .fabric
            .begin_blob_write(domain, effective_compression)
            .await
            .map_err(map_fabric_err)?;
        Ok(SpaceStreamingWriteTarget {
            domain,
            session_id,
            destination,
        })
    }

    pub async fn feed_streaming_write_chunk(
        &self,
        target: &SpaceStreamingWriteTarget,
        data: &[u8],
    ) -> Result<(), FsError> {
        self.fabric
            .write_blob_chunk(target.session_id, Bytes::copy_from_slice(data))
            .await
            .map_err(map_fabric_err)
    }

    pub async fn commit_streaming_write(
        &self,
        target: SpaceStreamingWriteTarget,
    ) -> Result<String, FsError> {
        let SpaceStreamingWriteTarget {
            domain,
            session_id,
            destination,
        } = target;
        let blob = match self.fabric.commit_blob_write(session_id).await {
            Ok(blob) => blob,
            Err(err) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort abort of failed streaming blob commit"
                )]
                let _ = self.fabric.abort_blob_write(session_id).await;
                return Err(map_fabric_err(err));
            }
        };
        let retained = BoundedCanonicalSet::singleton(RetentionRef::Blob(blob.clone()))
            .map_err(|_| FsError::Backend("retention ref limit exceeded".into()))?;
        let payload = RecordPayloadV1::External(blob);

        match destination {
            StreamingWriteDestination::UpdateExisting {
                object,
                expected_version,
            } => {
                let recs = self
                    .fabric
                    .list_object_records(domain, object)
                    .await
                    .map_err(map_fabric_err)?;
                let file_max_parents = extract_object_genesis(&recs)
                    .map(|g| g.dag_policy.max_parents())
                    .unwrap_or(MAX_MERGEABLE_PARENTS as usize);
                let proj = project_file(&recs);
                let tips = proj.tips();
                let target_parents = match expected_version {
                    Some(exp_rid) => {
                        if tips.len() != 1 || tips[0] != exp_rid {
                            return Err(FsError::Conflict);
                        }
                        vec![exp_rid]
                    }
                    None => tips.to_vec(),
                };
                let rid = Self::append_with_parent_reduction(
                    &self.fabric,
                    domain,
                    object,
                    target_parents,
                    file_max_parents,
                    None,
                    payload,
                    retained,
                )
                .await?;
                Ok(hex::encode(rid.as_bytes()))
            }
            StreamingWriteDestination::CreateNew {
                path,
                write_policy,
                flags,
            } => {
                let (parent, name) = self.resolve_parent(&path).await?;
                let parent_recs = self
                    .fabric
                    .list_object_records(parent.domain, parent.object)
                    .await
                    .map_err(map_fabric_err)?;
                if self
                    .has_visible_entry_named(parent.domain, parent.object, &parent_recs, &name)
                    .await?
                {
                    return Err(FsError::AlreadyExists);
                }
                let (_, _, parent_policy, _) = self
                    .object_meta(parent.domain, parent.object, NodeKind::Dir)
                    .await?;
                let effective_policy = write_policy
                    .or(parent_policy)
                    .unwrap_or(FsWritePolicy::DomainEditors);
                let user = self.fabric.local_user().await.map_err(map_fabric_err)?;
                let file_type =
                    TypeId::new(TYPE_CORE_FILE).map_err(|e| FsError::Backend(e.to_string()))?;
                let dag_policy = DagPolicy::mergeable(MAX_MERGEABLE_PARENTS)
                    .map_err(|e| FsError::Backend(e.to_string()))?;
                let spec = ObjectGenesisV1 {
                    type_id: file_type,
                    write_policy: WritePolicy::Direct(fs_policy_to_base(effective_policy)),
                    dag_policy,
                    flags: flags.to_object_flags(),
                    creator_user: user,
                    creation_nonce: self.next_nonce(path.as_str().as_bytes()),
                    initial_content_root: Some(payload.content_root()),
                };
                let (file_obj, rid) = self
                    .fabric
                    .create_object(parent.domain, spec, Some(payload), retained)
                    .await
                    .map_err(map_fabric_err)?;
                self.link_child_in_dir(
                    parent.domain,
                    parent.object,
                    name,
                    parent.domain,
                    file_obj,
                    NodeKind::File,
                    flags,
                )
                .await?;
                Ok(hex::encode(rid.as_bytes()))
            }
        }
    }

    pub async fn abort_streaming_write(
        &self,
        target: SpaceStreamingWriteTarget,
    ) -> Result<(), FsError> {
        self.fabric
            .abort_blob_write(target.session_id)
            .await
            .map_err(map_fabric_err)
    }
}

struct SpaceWriteStreamHandle {
    backend: SpaceFsBackend,
    target: Option<SpaceStreamingWriteTarget>,
    written_bytes: u64,
}

impl FsWriteStream for SpaceWriteStreamHandle {
    fn write_chunk<'a>(
        &'a mut self,
        offset: u64,
        chunk: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if offset != self.written_bytes {
                return Err(FsError::Conflict);
            }
            let next_total = self
                .written_bytes
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| FsError::InvalidInput("write offset overflow".into()))?;
            let target = self
                .target
                .as_mut()
                .ok_or_else(|| FsError::Backend("space write stream already closed".into()))?;
            self.backend
                .feed_streaming_write_chunk(target, chunk)
                .await?;
            self.written_bytes = next_total;
            Ok(())
        })
    }

    fn commit(mut self: Box<Self>) -> ScopedFuture<'static, Result<Option<String>, FsError>> {
        Box::pin(async move {
            let target = self
                .target
                .take()
                .ok_or_else(|| FsError::Backend("space write stream already closed".into()))?;
            self.backend.commit_streaming_write(target).await.map(Some)
        })
    }

    fn abort(mut self: Box<Self>) -> ScopedFuture<'static, Result<(), FsError>> {
        Box::pin(async move {
            if let Some(target) = self.target.take() {
                self.backend.abort_streaming_write(target).await?;
            }
            Ok(())
        })
    }
}

impl FsBackend for SpaceFsBackend {
    fn stat<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<FsStat, FsError>> {
        Box::pin(async move {
            let (node, _) = self.walk(path).await?;
            let (size, version_hex, write_policy, creator_user_hex) = self
                .object_meta(node.domain, node.object, node.kind)
                .await?;
            let readonly = self.is_domain_readonly(node.domain).await;
            Ok(FsStat {
                path: path.clone(),
                kind: node_kind_to_fs(node.kind),
                size,
                readonly,
                version_hex,
                resource_hex: Some(hex::encode(node.object.as_bytes())),
                entry_hex: node.entry_id_hex,
                write_policy,
                creator_user_hex,
            })
        })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsDirEntry>, FsError>> {
        Box::pin(async move {
            let (primary, _, siblings) = self.walk_with_siblings(path).await?;
            if primary.kind != NodeKind::Dir {
                return Err(FsError::NotADirectory);
            }
            let guards = self.collect_topology_guards().await?;
            let domain_readonly = self.is_domain_readonly(self.domain).await;
            let mut out = Vec::new();
            let mut seen_in_prior_siblings: BTreeSet<String> = BTreeSet::new();
            let multiple_siblings = siblings.len() > 1;
            for node in siblings.into_iter().filter(|n| n.kind == NodeKind::Dir) {
                let (proj, parent_policy, _, _) =
                    self.load_dir_cached(node.domain, node.object).await?;
                let parent_base_policy = parent_policy.map(fs_policy_to_base);
                let mut current_sibling_names: Vec<String> = Vec::new();
                for entry in &proj.entries {
                    if multiple_siblings && seen_in_prior_siblings.contains(entry.name.as_str()) {
                        continue;
                    }
                    if !self.allow_kernel_reserved
                        && ((guards.domain_roots.contains(&node.object)
                            && is_kernel_reserved_segment(entry.name.as_str()))
                            || (entry.target_domain == self.domain
                                && guards
                                    .kernel_reserved_objects
                                    .contains(&entry.target_object)))
                    {
                        continue;
                    }
                    if entry.target_domain == self.domain {
                        if entry.target_object == node.object
                            || guards.domain_roots.contains(&entry.target_object)
                        {
                            continue;
                        }
                        if guards.top_level_children.contains(&entry.target_object)
                            && !guards.domain_roots.contains(&node.object)
                        {
                            continue;
                        }
                        if let Some(allowed_parents) =
                            guards.managed_child_parents.get(&entry.target_object)
                            && !allowed_parents.contains(&node.object)
                        {
                            continue;
                        }
                    }
                    // Do not dereference or query metadata of cross-domain entries!
                    let (size, version_hex, write_policy, creator_user_hex, readonly) = if entry
                        .target_domain
                        != self.domain
                    {
                        (0, None, None, None, true)
                    } else {
                        let meta_res = self
                            .object_meta_with_genesis(
                                entry.target_domain,
                                entry.target_object,
                                entry.kind,
                            )
                            .await;
                        let (sz, vh, wp, cr, genesis) = match meta_res {
                            Ok(meta) => meta,
                            Err(FsError::NotFound | FsError::MissingObject) => {
                                (0, None, None, None, None)
                            }
                            Err(err) => return Err(err),
                        };
                        match self
                            .classify_genesis_for_entry(parent_base_policy, entry, genesis.as_ref())
                            .await?
                        {
                            EntryVerdict::Visible => (sz, vh, wp, cr, domain_readonly),
                            EntryVerdict::Quarantined(_) | EntryVerdict::Forbidden => continue,
                        }
                    };
                    let name = FsSegment::parse(entry.name.as_str())?;
                    if multiple_siblings {
                        current_sibling_names.push(entry.name.as_str().to_owned());
                    }
                    out.push(FsDirEntry {
                        name,
                        kind: node_kind_to_fs(entry.kind),
                        size,
                        readonly,
                        version_hex,
                        resource_hex: Some(hex::encode(entry.target_object.as_bytes())),
                        entry_hex: Some(hex::encode(entry.subkey_id.as_bytes())),
                        write_policy,
                        creator_user_hex,
                    });
                }
                if multiple_siblings {
                    seen_in_prior_siblings.extend(current_sibling_names);
                }
            }
            Ok(out)
        })
    }

    fn read<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        Box::pin(async move {
            let (node, _) = self.walk(path).await?;
            if node.kind == NodeKind::Dir {
                return Err(FsError::IsADirectory);
            }
            if node.kind != NodeKind::File {
                return Err(FsError::Unsupported);
            }
            let (proj, _, _, _) = self.load_file_cached(node.domain, node.object).await?;
            self.read_file_content(proj.content().clone()).await
        })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a FsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        Box::pin(async move {
            let (node, _) = self.walk(path).await?;
            if node.kind == NodeKind::Dir {
                return Err(FsError::IsADirectory);
            }
            if node.kind != NodeKind::File {
                return Err(FsError::Unsupported);
            }
            let (proj, _, _, _) = self.load_file_cached(node.domain, node.object).await?;
            self.read_file_content_range(proj.content().clone(), offset, len)
                .await
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            self.write_file_internal(path, data, None, None, None)
                .await?;
            Ok(())
        })
    }

    fn begin_write_stream<'a>(
        &'a self,
        path: &'a FsPath,
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<Box<dyn FsWriteStream>>, FsError>> {
        Box::pin(async move {
            let target = self
                .begin_streaming_write(path, expected_version_hex, BlobCompressionPolicy::default())
                .await?;
            Ok(Some(Box::new(SpaceWriteStreamHandle {
                backend: self.clone(),
                target: Some(target),
                written_bytes: 0,
            }) as Box<dyn FsWriteStream>))
        })
    }

    fn write_cas<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async move {
            let ver = self
                .write_file_internal(path, data, expected_version_hex, None, None)
                .await?;
            Ok(Some(ver))
        })
    }

    fn mkdir<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move { self.mkdir_internal(path, None).await })
    }

    fn mkdir_with_policy<'a>(
        &'a self,
        path: &'a FsPath,
        policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move { self.mkdir_internal(path, Some(policy)).await })
    }

    fn write_with_policy<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
        policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async move {
            let ver = self
                .write_file_internal(path, data, None, Some(policy), None)
                .await?;
            Ok(Some(ver))
        })
    }

    fn remove<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let (node, parent_info) = self.walk(path).await?;
            let Some((dir_domain, dir_obj, entry)) = parent_info else {
                return Err(FsError::PermissionDenied);
            };
            if node.kind == NodeKind::Dir {
                let child_recs = self
                    .fabric
                    .list_object_records(node.domain, node.object)
                    .await
                    .map_err(map_fabric_err)?;
                if !project_dir(node.domain, node.object, &child_recs)
                    .entries
                    .is_empty()
                {
                    return Err(FsError::InvalidInput("directory not empty".into()));
                }
            }
            let dir_max_parents = self
                .resolve_object_max_parents(dir_domain, dir_obj, None, MAX_MERGEABLE_PARENTS)
                .await?;
            let op = DirOpV1::RemoveEntry {
                entry_subkey: entry.entry_subkey,
            };
            let payload = RecordPayloadV1::Inline(
                InlinePayload::new(op.to_canonical_bytes())
                    .map_err(|e| FsError::Backend(format!("{e:?}")))?,
            );
            let _ = Self::append_with_parent_reduction(
                &self.fabric,
                dir_domain,
                dir_obj,
                entry.active_records.as_slice().to_vec(),
                dir_max_parents,
                Some(entry.entry_subkey),
                payload,
                BoundedCanonicalSet::empty(),
            )
            .await?;
            Ok(())
        })
    }

    fn rename<'a>(
        &'a self,
        from: &'a FsPath,
        to: &'a FsPath,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if from.is_root() || to.is_root() {
                return Err(FsError::InvalidPath);
            }
            self.ensure_path_allowed(from)?;
            self.ensure_path_allowed(to)?;
            if from == to {
                return Ok(());
            }
            if to.strip_prefix(from).is_some() {
                return Err(FsError::InvalidPath);
            }
            let (_, src_parent_info) = self.walk(from).await?;
            let Some((src_dir_domain, src_dir_obj, entry)) = src_parent_info else {
                return Err(FsError::InvalidPath);
            };
            let (dst_parent, new_name) = self.resolve_parent(to).await?;
            let dst_recs = self
                .fabric
                .list_object_records(dst_parent.domain, dst_parent.object)
                .await
                .map_err(map_fabric_err)?;
            if self
                .has_visible_entry_named(dst_parent.domain, dst_parent.object, &dst_recs, &new_name)
                .await?
            {
                return Err(FsError::AlreadyExists);
            }
            let src_max_parents = self
                .resolve_object_max_parents(
                    src_dir_domain,
                    src_dir_obj,
                    None,
                    MAX_MERGEABLE_PARENTS,
                )
                .await?;
            let entry_parents = entry.active_records.as_slice().to_vec();
            if src_dir_domain == dst_parent.domain && src_dir_obj == dst_parent.object {
                let op = DirOpV1::RenameEntry {
                    entry_subkey: entry.entry_subkey,
                    name: new_name,
                };
                let payload = RecordPayloadV1::Inline(
                    InlinePayload::new(op.to_canonical_bytes())
                        .map_err(|e| FsError::Backend(format!("{e:?}")))?,
                );
                let retained = BoundedCanonicalSet::singleton(RetentionRef::Object {
                    domain: entry.target_domain,
                    object: entry.target_object,
                })
                .map_err(|_| FsError::Backend("retention ref limit exceeded".into()))?;
                let _ = Self::append_with_parent_reduction(
                    &self.fabric,
                    src_dir_domain,
                    src_dir_obj,
                    entry_parents,
                    src_max_parents,
                    Some(entry.entry_subkey),
                    payload,
                    retained,
                )
                .await?;
                return Ok(());
            }
            // Cross-directory move within the domain: link first (preserving GC liveness!), then unlink.
            self.link_child_in_dir(
                dst_parent.domain,
                dst_parent.object,
                new_name,
                entry.target_domain,
                entry.target_object,
                entry.kind,
                entry.flags,
            )
            .await?;
            let rem = DirOpV1::RemoveEntry {
                entry_subkey: entry.entry_subkey,
            };
            let payload = RecordPayloadV1::Inline(
                InlinePayload::new(rem.to_canonical_bytes())
                    .map_err(|e| FsError::Backend(format!("{e:?}")))?,
            );
            let _ = Self::append_with_parent_reduction(
                &self.fabric,
                src_dir_domain,
                src_dir_obj,
                entry_parents,
                src_max_parents,
                Some(entry.entry_subkey),
                payload,
                BoundedCanonicalSet::empty(),
            )
            .await?;
            Ok(())
        })
    }

    fn file_history<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsFileVersion>, FsError>> {
        Box::pin(async move {
            let (node, _) = self.walk(path).await?;
            if node.kind != NodeKind::File {
                return Err(FsError::IsADirectory);
            }
            let recs = self
                .fabric
                .list_object_records(node.domain, node.object)
                .await
                .map_err(map_fabric_err)?;
            Ok(project_file_history(&recs)
                .into_iter()
                .map(|v| FsFileVersion {
                    version_hex: hex::encode(v.record_id.as_bytes()),
                    author_user_hex: hex::encode(v.author_user.as_bytes()),
                    author_device_hex: hex::encode(v.author_device.as_bytes()),
                    total_length: v.total_length(),
                    parent_count: v.parent_count,
                    parent_version_hexes: v
                        .parents
                        .iter()
                        .map(|p| hex::encode(p.as_bytes()))
                        .collect(),
                })
                .collect())
        })
    }

    fn read_tips<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsFileTip>, FsError>> {
        Box::pin(async move {
            let (node, _) = self.walk(path).await?;
            if node.kind != NodeKind::File {
                return Err(FsError::IsADirectory);
            }
            let recs = self
                .fabric
                .list_object_records(node.domain, node.object)
                .await
                .map_err(map_fabric_err)?;
            let proj = project_file(&recs);
            let tips = proj.tips();
            let mut out = Vec::with_capacity(tips.len());
            for &tip in tips {
                let size = recs
                    .iter()
                    .find(|r| r.record_id == tip)
                    .map(record_content_len)
                    .unwrap_or(0);
                out.push(FsFileTip {
                    version_hex: hex::encode(tip.as_bytes()),
                    size,
                });
            }
            Ok(out)
        })
    }

    fn read_version<'a>(
        &'a self,
        path: &'a FsPath,
        version_hex: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        Box::pin(async move {
            let (node, _) = self.walk(path).await?;
            if node.kind != NodeKind::File {
                return Err(FsError::IsADirectory);
            }
            let target_rid = parse_record_id_hex(version_hex)?;
            let rec = self
                .fabric
                .get_record(node.domain, target_rid)
                .await
                .map_err(map_fabric_err)?
                .ok_or(FsError::NotFound)?;
            if rec.signed.context.object != node.object {
                return Err(FsError::NotFound);
            }
            self.read_file_content(extract_record_file_content(&rec))
                .await
        })
    }

    fn read_version_range<'a>(
        &'a self,
        path: &'a FsPath,
        version_hex: &'a str,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        Box::pin(async move {
            let (node, _) = self.walk(path).await?;
            if node.kind != NodeKind::File {
                return Err(FsError::IsADirectory);
            }
            let target_rid = parse_record_id_hex(version_hex)?;
            let rec = self
                .fabric
                .get_record(node.domain, target_rid)
                .await
                .map_err(map_fabric_err)?
                .ok_or(FsError::NotFound)?;
            if rec.signed.context.object != node.object {
                return Err(FsError::NotFound);
            }
            self.read_file_content_range(extract_record_file_content(&rec), offset, len)
                .await
        })
    }

    fn merge_write<'a>(
        &'a self,
        path: &'a FsPath,
        parent_version_hexes: &'a [String],
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async move {
            let ver = self
                .write_file_internal(path, data, None, None, Some(parent_version_hexes))
                .await?;
            Ok(Some(ver))
        })
    }

    fn create_log<'a>(
        &'a self,
        path: &'a FsPath,
        flags: FsLogFlags,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move { self.create_log_internal(path, flags, None).await })
    }

    fn create_log_with_policy<'a>(
        &'a self,
        path: &'a FsPath,
        flags: FsLogFlags,
        policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move { self.create_log_internal(path, flags, Some(policy)).await })
    }

    fn append_log<'a>(
        &'a self,
        path: &'a FsPath,
        body: &'a [u8],
    ) -> ScopedFuture<'a, Result<FsLogEvent, FsError>> {
        Box::pin(async move {
            let (node, _) = self.walk(path).await?;
            if node.kind != NodeKind::AppendLog {
                return Err(FsError::Unsupported);
            }
            let user = self.fabric.local_user().await.map_err(map_fabric_err)?;
            let log_max_parents = self
                .resolve_object_max_parents(
                    node.domain,
                    node.object,
                    None,
                    DEFAULT_LOG_MERGEABLE_PARENTS,
                )
                .await?
                .clamp(1, MAX_MERGEABLE_PARENTS as usize);
            let tips_limit = u16::try_from(log_max_parents)
                .ok()
                .and_then(TipsPageLimit::new)
                .unwrap_or(TipsPageLimit::DEFAULT);
            let tips_page = self
                .fabric
                .read_tips(TipsQuery {
                    domain: node.domain,
                    object: node.object,
                    cursor: None,
                    limit: tips_limit,
                })
                .await
                .map_err(map_fabric_err)?;
            let mut chosen_parents: Vec<RecordId> = Vec::with_capacity(log_max_parents);
            if tips_page.next_cursor().is_some() {
                let tail = self
                    .fabric
                    .query_subkey_origins(SubkeyOriginQuery {
                        domain: node.domain,
                        object: node.object,
                        direction: ScanDirection::Backward,
                        cursor: None,
                        limit: ObjectRecordPageLimit::clamped(1),
                    })
                    .await
                    .map_err(map_fabric_err)?;
                if let Some(latest_origin) = tail.items().first() {
                    chosen_parents.push(latest_origin.origin_record_id);
                }
            }
            for item in tips_page.items() {
                if chosen_parents.len() >= log_max_parents {
                    break;
                }
                if !chosen_parents.contains(&item.record_id) {
                    chosen_parents.push(item.record_id);
                }
            }
            if chosen_parents.is_empty() {
                return Err(FsError::MissingObject);
            }
            let event_subkey = SubkeyClaimV1 {
                owner_user: user,
                nonce: self.next_nonce(body),
            };
            let payload = LogPayloadV1::Put(body.to_vec());
            let inline = InlinePayload::new(payload.to_canonical_bytes())
                .map_err(|e| FsError::InvalidInput(format!("log payload invalid: {e:?}")))?;
            let parents = BoundedCanonicalSet::try_new(chosen_parents)
                .map_err(|_| FsError::Backend("parent cap error".into()))?;
            let rid = self
                .fabric
                .append_record(AppendRecordRequest {
                    domain: node.domain,
                    object: node.object,
                    parents,
                    subkey: Some(event_subkey),
                    payload: RecordPayloadV1::Inline(inline),
                    retained_refs: BoundedCanonicalSet::empty(),
                })
                .await
                .map_err(map_fabric_err)?;
            let latest_causal_height = self
                .fabric
                .get_record(node.domain, rid)
                .await
                .map_err(map_fabric_err)?
                .map(|r| r.causal_height)
                .unwrap_or(0);
            let sid = event_subkey.subkey_id(node.domain, node.object);
            let rid_hex = hex::encode(rid.as_bytes());
            Ok(FsLogEvent {
                subkey_owner_hex: hex::encode(user.as_bytes()),
                subkey_nonce_hex: hex::encode(event_subkey.nonce),
                subkey_id_hex: hex::encode(sid.as_bytes()),
                author_user_hex: hex::encode(user.as_bytes()),
                latest_causal_height,
                latest_record_hex: rid_hex.clone(),
                active_record_hexes: vec![rid_hex],
                content: FsLogEventContent::Active(body.to_vec()),
            })
        })
    }

    fn mutate_log<'a>(
        &'a self,
        path: &'a FsPath,
        owner_hex: &'a str,
        nonce_hex: &'a str,
        parent_record_hexes: &'a [String],
        op: FsLogMutationOp,
    ) -> ScopedFuture<'a, Result<String, FsError>> {
        Box::pin(async move {
            let (primary, _, siblings) = self.walk_with_siblings(path).await?;
            if primary.kind != NodeKind::AppendLog {
                return Err(FsError::Unsupported);
            }
            let target_subkey = SubkeyClaimV1 {
                owner_user: UserId::from_hex(owner_hex)
                    .map_err(|_| FsError::InvalidInput("invalid owner_hex".into()))?,
                nonce: *SubkeyId::from_hex(nonce_hex)
                    .map_err(|_| FsError::InvalidInput("invalid nonce_hex".into()))?
                    .as_bytes(),
            };
            let mut node = primary;
            if siblings.len() > 1 {
                for sib in &siblings {
                    let expected_sid = target_subkey.subkey_id(sib.domain, sib.object);
                    if let Ok(page) = self
                        .fabric
                        .query_object_records(ObjectRecordQuery {
                            domain: sib.domain,
                            object: sib.object,
                            scope: RefScope::Subkey(expected_sid),
                            direction: ScanDirection::Backward,
                            cursor: None,
                            limit: ObjectRecordPageLimit::clamped(1),
                        })
                        .await
                        && !page.items().is_empty()
                    {
                        node = sib.clone();
                        break;
                    }
                }
            }
            let mut parents_vec = Vec::with_capacity(parent_record_hexes.len());
            for h in parent_record_hexes {
                parents_vec.push(parse_record_id_hex(h)?);
            }
            let log_max_parents = self
                .resolve_object_max_parents(
                    node.domain,
                    node.object,
                    None,
                    DEFAULT_LOG_MERGEABLE_PARENTS,
                )
                .await?;
            let payload = match op {
                FsLogMutationOp::Edit(bytes) => LogPayloadV1::Put(bytes),
                FsLogMutationOp::Redact => LogPayloadV1::Redact,
            };
            let inline = InlinePayload::new(payload.to_canonical_bytes()).map_err(|e| {
                FsError::InvalidInput(format!("log mutation payload invalid: {e:?}"))
            })?;
            let rid = Self::append_with_parent_reduction(
                &self.fabric,
                node.domain,
                node.object,
                parents_vec,
                log_max_parents,
                Some(target_subkey),
                RecordPayloadV1::Inline(inline),
                BoundedCanonicalSet::empty(),
            )
            .await?;
            Ok(hex::encode(rid.as_bytes()))
        })
    }

    fn read_log<'a>(
        &'a self,
        path: &'a FsPath,
        cursor: Option<&'a str>,
        limit: u32,
        direction: FsLogReadDirection,
    ) -> ScopedFuture<'a, Result<FsLogReadPage, FsError>> {
        Box::pin(async move {
            let (primary, _, siblings) = self.walk_with_siblings(path).await?;
            if primary.kind != NodeKind::AppendLog {
                return Err(FsError::Unsupported);
            }
            let start_cursor = match cursor.map(str::trim).filter(|c| !c.is_empty()) {
                Some(raw) => Some(parse_log_cursor(raw)?),
                None => None,
            };
            let scan_dir = match direction {
                FsLogReadDirection::Forward => ScanDirection::Forward,
                FsLogReadDirection::Backward => ScanDirection::Backward,
            };
            let lim = usize::try_from(limit).unwrap_or(usize::MAX).max(1);
            let batch_limit = ObjectRecordPageLimit::clamped(
                u16::try_from(lim.saturating_add(1)).unwrap_or(ObjectRecordPageLimit::MAX),
            );

            let mut seen_objects: BTreeSet<(AccessDomainId, ObjectId)> = BTreeSet::new();
            let mut streams: Vec<SiblingOriginStream> = Vec::new();
            if seen_objects.insert((primary.domain, primary.object)) {
                streams.push(SiblingOriginStream::new(
                    primary.domain,
                    primary.object,
                    start_cursor,
                ));
            }
            for sib in &siblings {
                if seen_objects.insert((sib.domain, sib.object)) {
                    streams.push(SiblingOriginStream::new(
                        sib.domain,
                        sib.object,
                        start_cursor,
                    ));
                }
            }

            let max_corrupt_skips = lim.saturating_mul(4).max(256);
            let mut skipped_corrupt = 0usize;
            let mut page_events: Vec<FsLogEvent> = Vec::with_capacity(lim.min(256));
            let mut last_origin: Option<(u64, RecordId)> = None;
            let mut has_more = false;

            loop {
                let mut best: Option<(usize, SubkeyOriginSummary)> = None;
                for (idx, stream) in streams.iter_mut().enumerate() {
                    if let Some(cand) = stream.peek(&self.fabric, scan_dir, batch_limit).await? {
                        let cand_key = (cand.origin_causal_height, cand.origin_record_id);
                        let is_better = match best {
                            None => true,
                            Some((_, cur)) => {
                                let cur_key = (cur.origin_causal_height, cur.origin_record_id);
                                match scan_dir {
                                    ScanDirection::Forward => cand_key < cur_key,
                                    ScanDirection::Backward => cand_key > cur_key,
                                }
                            }
                        };
                        if is_better {
                            best = Some((idx, cand));
                        }
                    }
                }
                let Some((best_idx, cand)) = best else {
                    break;
                };
                let (dom, obj) = {
                    let stream = &mut streams[best_idx];
                    let _ = stream.pop();
                    (stream.domain, stream.object)
                };
                if let Some(ev) =
                    project_log_subkey_incremental(&self.fabric, dom, obj, cand.subkey_id).await?
                {
                    if page_events.len() < lim {
                        last_origin = Some((cand.origin_causal_height, cand.origin_record_id));
                        page_events.push(map_log_event(&ev));
                    } else {
                        has_more = true;
                        break;
                    }
                } else {
                    skipped_corrupt = skipped_corrupt.saturating_add(1);
                    if skipped_corrupt >= max_corrupt_skips {
                        let mut any_remaining = false;
                        for stream in &mut streams {
                            if stream
                                .peek(&self.fabric, scan_dir, batch_limit)
                                .await?
                                .is_some()
                            {
                                any_remaining = true;
                                break;
                            }
                        }
                        if any_remaining {
                            has_more = true;
                            if last_origin.is_none() {
                                last_origin =
                                    Some((cand.origin_causal_height, cand.origin_record_id));
                            }
                        }
                        break;
                    }
                }
            }

            let next_cursor = if has_more {
                last_origin.map(|(h, r)| encode_log_cursor(h, r))
            } else {
                None
            };
            Ok(FsLogReadPage {
                events: page_events,
                next_cursor,
            })
        })
    }

    fn watch<'a>(
        &'a self,
        path: &'a FsPath,
        recursive: bool,
        on_event: FsWatchCallback,
    ) -> ScopedFuture<'a, Result<Box<dyn FsWatchGuard>, FsError>> {
        Box::pin(async move {
            self.ensure_path_allowed(path)?;
            let Some(hub) = &self.watch_hub else {
                return Err(FsError::Unsupported);
            };
            hub.register_path_watch(
                self,
                path,
                recursive,
                self.control_watch_policy.clone(),
                on_event,
            )
            .await
        })
    }
}

/// Rename-resilient single-object capability directory mountable at `/open/<handle_id>`.
pub struct SpaceResourceBackend {
    fabric: Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
    object: ObjectId,
    file_name: FsSegment,
    writable: bool,
    cache: Arc<Mutex<ProjectionCache>>,
    watch_hub: Option<Arc<SpaceWatchHub>>,
}

impl SpaceResourceBackend {
    pub fn new(
        fabric: Arc<dyn FabricDataPlane>,
        domain: AccessDomainId,
        object: ObjectId,
        file_name: FsSegment,
        writable: bool,
    ) -> Self {
        Self {
            fabric,
            domain,
            object,
            file_name,
            writable,
            cache: Arc::new(Mutex::new(ProjectionCache::default())),
            watch_hub: None,
        }
    }

    pub fn with_watch_hub(mut self, hub: Arc<SpaceWatchHub>) -> Self {
        self.watch_hub = Some(hub);
        self
    }

    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn object(&self) -> ObjectId {
        self.object
    }

    fn matches_file(&self, rel: &FsPath) -> bool {
        !rel.is_root()
            && rel.segments().count() == 1
            && rel.segments().next() == Some(self.file_name.as_str())
    }

    fn helper_backend(&self) -> SpaceFsBackend {
        SpaceFsBackend {
            fabric: Arc::clone(&self.fabric),
            domain: self.domain,
            explicit_root: None,
            nonce_counter: Arc::new(AtomicU64::new(1)),
            cache: Arc::clone(&self.cache),
            watch_hub: None,
            control_watch_policy: SpaceControlWatchPolicy::Deny,
            allow_kernel_reserved: false,
        }
    }

    pub(crate) async fn ensure_not_kernel_reserved(&self) -> Result<(), FsError> {
        if self
            .helper_backend()
            .is_kernel_reserved_object(self.object)
            .await?
        {
            return Err(FsError::PermissionDenied);
        }
        Ok(())
    }

    pub async fn begin_streaming_write(
        &self,
        expected_version_hex: Option<&str>,
        compression: BlobCompressionPolicy,
    ) -> Result<SpaceStreamingWriteTarget, FsError> {
        self.ensure_not_kernel_reserved().await?;
        if !self.writable {
            return Err(FsError::ReadOnly);
        }
        let expected_version = expected_version_hex.map(parse_record_id_hex).transpose()?;
        let helper = self.helper_backend();
        let (proj, _, _, genesis) = helper.load_file_cached(self.domain, self.object).await?;
        let tips = proj.tips();
        if let Some(exp_rid) = expected_version
            && (tips.len() != 1 || tips[0] != exp_rid)
        {
            return Err(FsError::Conflict);
        }
        let flags = genesis
            .map(|(g, _)| NodeFlags::from_object_flags(g.flags))
            .unwrap_or(NodeFlags::NONE);
        let eff = if flags.is_no_compress() {
            BlobCompressionPolicy::Off
        } else {
            compression
        };
        let session_id = self
            .fabric
            .begin_blob_write(self.domain, eff)
            .await
            .map_err(map_fabric_err)?;
        Ok(SpaceStreamingWriteTarget {
            domain: self.domain,
            session_id,
            destination: StreamingWriteDestination::UpdateExisting {
                object: self.object,
                expected_version,
            },
        })
    }
}

impl FsBackend for SpaceResourceBackend {
    fn stat<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<FsStat, FsError>> {
        Box::pin(async move {
            self.ensure_not_kernel_reserved().await?;
            if path.is_root() {
                return Ok(FsStat {
                    path: FsPath::root(),
                    kind: FsNodeKind::Directory,
                    size: 0,
                    readonly: true,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                });
            }
            if !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            let helper = self.helper_backend();
            let (size, version_hex, write_policy, creator_user_hex) = helper
                .object_meta(self.domain, self.object, NodeKind::File)
                .await?;
            let dom_ro = helper.is_domain_readonly(self.domain).await;
            Ok(FsStat {
                path: path.clone(),
                kind: FsNodeKind::File,
                size,
                readonly: !self.writable || dom_ro,
                version_hex,
                resource_hex: Some(hex::encode(self.object.as_bytes())),
                entry_hex: None,
                write_policy,
                creator_user_hex,
            })
        })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsDirEntry>, FsError>> {
        Box::pin(async move {
            self.ensure_not_kernel_reserved().await?;
            if self.matches_file(path) {
                return Err(FsError::NotADirectory);
            }
            if !path.is_root() {
                return Err(FsError::NotFound);
            }
            let st = self
                .stat(&FsPath::root().join_validated_segment(&self.file_name))
                .await?;
            Ok(vec![FsDirEntry {
                name: self.file_name.clone(),
                kind: st.kind,
                size: st.size,
                readonly: st.readonly,
                version_hex: st.version_hex,
                resource_hex: st.resource_hex,
                entry_hex: None,
                write_policy: st.write_policy,
                creator_user_hex: st.creator_user_hex,
            }])
        })
    }

    fn read<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        Box::pin(async move {
            self.ensure_not_kernel_reserved().await?;
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            let helper = self.helper_backend();
            let (proj, _, _, _) = helper.load_file_cached(self.domain, self.object).await?;
            helper.read_file_content(proj.content().clone()).await
        })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a FsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        Box::pin(async move {
            self.ensure_not_kernel_reserved().await?;
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            let helper = self.helper_backend();
            let (proj, _, _, _) = helper.load_file_cached(self.domain, self.object).await?;
            helper
                .read_file_content_range(proj.content().clone(), offset, len)
                .await
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            self.write_cas(path, data, None).await?;
            Ok(())
        })
    }

    fn begin_write_stream<'a>(
        &'a self,
        path: &'a FsPath,
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<Box<dyn FsWriteStream>>, FsError>> {
        Box::pin(async move {
            self.ensure_not_kernel_reserved().await?;
            if !self.writable {
                return Err(FsError::ReadOnly);
            }
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::PermissionDenied);
            }
            let target = self
                .begin_streaming_write(expected_version_hex, BlobCompressionPolicy::default())
                .await?;
            Ok(Some(Box::new(SpaceWriteStreamHandle {
                backend: self.helper_backend(),
                target: Some(target),
                written_bytes: 0,
            }) as Box<dyn FsWriteStream>))
        })
    }

    fn write_cas<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async move {
            self.ensure_not_kernel_reserved().await?;
            if !self.writable {
                return Err(FsError::ReadOnly);
            }
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::PermissionDenied);
            }
            let helper = self.helper_backend();
            let (proj, _, _, genesis) = helper.load_file_cached(self.domain, self.object).await?;
            let file_max_parents = genesis
                .as_ref()
                .map(|(g, _)| g.dag_policy.max_parents())
                .unwrap_or(MAX_MERGEABLE_PARENTS as usize);
            let tips = proj.tips();
            let target_parents = match expected_version_hex {
                Some(exp_hex) => {
                    if tips.len() != 1 {
                        return Err(FsError::Conflict);
                    }
                    let observed_tip = tips[0];
                    if hex::encode(observed_tip.as_bytes()) != exp_hex {
                        return Err(FsError::Conflict);
                    }
                    vec![observed_tip]
                }
                None => tips.to_vec(),
            };
            let flags = genesis
                .map(|(g, _)| NodeFlags::from_object_flags(g.flags))
                .unwrap_or(NodeFlags::NONE);
            let compression = if flags.is_no_compress() {
                BlobCompressionPolicy::Off
            } else {
                BlobCompressionPolicy::default()
            };
            let (payload, retained) = helper
                .encode_file_payload(self.domain, data, compression)
                .await?;
            let rid = SpaceFsBackend::append_with_parent_reduction(
                &self.fabric,
                self.domain,
                self.object,
                target_parents,
                file_max_parents,
                None,
                payload,
                retained,
            )
            .await?;
            Ok(Some(hex::encode(rid.as_bytes())))
        })
    }

    fn mkdir<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    fn remove<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    fn rename<'a>(
        &'a self,
        _from: &'a FsPath,
        _to: &'a FsPath,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    fn file_history<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsFileVersion>, FsError>> {
        Box::pin(async move {
            self.ensure_not_kernel_reserved().await?;
            if !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            let recs = self
                .fabric
                .list_object_records(self.domain, self.object)
                .await
                .map_err(map_fabric_err)?;
            Ok(project_file_history(&recs)
                .into_iter()
                .map(|v| FsFileVersion {
                    version_hex: hex::encode(v.record_id.as_bytes()),
                    author_user_hex: hex::encode(v.author_user.as_bytes()),
                    author_device_hex: hex::encode(v.author_device.as_bytes()),
                    total_length: v.total_length(),
                    parent_count: v.parent_count,
                    parent_version_hexes: v
                        .parents
                        .iter()
                        .map(|p| hex::encode(p.as_bytes()))
                        .collect(),
                })
                .collect())
        })
    }

    fn read_tips<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsFileTip>, FsError>> {
        Box::pin(async move {
            self.ensure_not_kernel_reserved().await?;
            if !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            let recs = self
                .fabric
                .list_object_records(self.domain, self.object)
                .await
                .map_err(map_fabric_err)?;
            let proj = project_file(&recs);
            let tips = proj.tips();
            let mut out = Vec::with_capacity(tips.len());
            for &tip in tips {
                let size = recs
                    .iter()
                    .find(|r| r.record_id == tip)
                    .map(record_content_len)
                    .unwrap_or(0);
                out.push(FsFileTip {
                    version_hex: hex::encode(tip.as_bytes()),
                    size,
                });
            }
            Ok(out)
        })
    }

    fn read_version<'a>(
        &'a self,
        path: &'a FsPath,
        version_hex: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        Box::pin(async move {
            self.ensure_not_kernel_reserved().await?;
            if !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            let target_rid = parse_record_id_hex(version_hex)?;
            let rec = self
                .fabric
                .get_record(self.domain, target_rid)
                .await
                .map_err(map_fabric_err)?
                .ok_or(FsError::NotFound)?;
            if rec.signed.context.object != self.object {
                return Err(FsError::NotFound);
            }
            self.helper_backend()
                .read_file_content(extract_record_file_content(&rec))
                .await
        })
    }

    fn read_version_range<'a>(
        &'a self,
        path: &'a FsPath,
        version_hex: &'a str,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        Box::pin(async move {
            self.ensure_not_kernel_reserved().await?;
            if !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            let target_rid = parse_record_id_hex(version_hex)?;
            let rec = self
                .fabric
                .get_record(self.domain, target_rid)
                .await
                .map_err(map_fabric_err)?
                .ok_or(FsError::NotFound)?;
            if rec.signed.context.object != self.object {
                return Err(FsError::NotFound);
            }
            self.helper_backend()
                .read_file_content_range(extract_record_file_content(&rec), offset, len)
                .await
        })
    }

    fn merge_write<'a>(
        &'a self,
        path: &'a FsPath,
        parent_version_hexes: &'a [String],
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async move {
            self.ensure_not_kernel_reserved().await?;
            if !self.writable {
                return Err(FsError::ReadOnly);
            }
            if !self.matches_file(path) {
                return Err(FsError::PermissionDenied);
            }
            let mut parents_vec = Vec::with_capacity(parent_version_hexes.len());
            for h in parent_version_hexes {
                parents_vec.push(parse_record_id_hex(h)?);
            }
            let recs = self
                .fabric
                .list_object_records(self.domain, self.object)
                .await
                .map_err(map_fabric_err)?;
            let genesis = extract_object_genesis(&recs);
            let file_max_parents = genesis
                .as_ref()
                .map(|g| g.dag_policy.max_parents())
                .unwrap_or(MAX_MERGEABLE_PARENTS as usize);
            let flags = genesis
                .map(|g| NodeFlags::from_object_flags(g.flags))
                .unwrap_or(NodeFlags::NONE);
            let compression = if flags.is_no_compress() {
                BlobCompressionPolicy::Off
            } else {
                BlobCompressionPolicy::default()
            };
            let (payload, retained) = self
                .helper_backend()
                .encode_file_payload(self.domain, data, compression)
                .await?;
            let rid = SpaceFsBackend::append_with_parent_reduction(
                &self.fabric,
                self.domain,
                self.object,
                parents_vec,
                file_max_parents,
                None,
                payload,
                retained,
            )
            .await?;
            Ok(Some(hex::encode(rid.as_bytes())))
        })
    }

    fn watch<'a>(
        &'a self,
        path: &'a FsPath,
        _recursive: bool,
        on_event: FsWatchCallback,
    ) -> ScopedFuture<'a, Result<Box<dyn FsWatchGuard>, FsError>> {
        Box::pin(async move {
            self.ensure_not_kernel_reserved().await?;
            let Some(hub) = &self.watch_hub else {
                return Err(FsError::Unsupported);
            };
            if !path.is_root() && !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            hub.register_fixed_object_watch(self.domain, self.object, path.clone(), on_event)
        })
    }
}
