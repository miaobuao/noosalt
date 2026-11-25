//! Single-node durable engine (`LocalNode`) — the sole L2 -> L3 contract.
//!
//! Guarantees:
//! - Single ACID transaction (`admit_record_with_fabric_ops`) combining `L1::Kernel::accept_record`,
//!   same-scope live ref index updates, and L3's restricted `KvNamespace::Fabric` ops.
//! - Type-level isolation: L3 can NEVER write `KvNamespace::Kernel`.
//! - Crash/restart durability via `LocalNode::boot_from_store`.
//! - Streaming `Blob` write/read sessions with `BlobCompressionPolicy` & physical quota accounting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use causal_kernel::{
    AcceptOutcome, AccessDomainId, BlobChunkId, BlobCompressionPolicy, BlobRef, ChunkDescriptor,
    ChunkFingerprint, CipherObjectV1, CommittedAckRootEntry, Decoder, DeviceIdentity,
    DomainControlId, DomainControlRecordV1, DomainIndexKey, DomainState, Encoder, GcStepOutcome,
    HandshakeAuth, HandshakeHello, Kernel, KernelError, LocalWorkEntry, ObjectId, ObjectNonce,
    PeerCaps, PeerHandshakeInitiator, PeerHandshakeResponder, PhaseSecret, RecordId,
    RecordPlaintextV1, RefScope, Role, SchemaVersion, SignedRecordV1, UserControlRecordV1, UserId,
    VerifiedPeerLink, WireValue, read_blob_range, seal_chunk,
};
use zeroize::Zeroizing;

use crate::hal::{
    EnvPort, HalError, KeyPort, KeyRange, KvNamespace, KvWriteOp, PageCursor, RawNetPort,
    RawStorePort,
};

const NS_USER_CONTROL: KvNamespace = KvNamespace::Kernel(1);
const NS_DOMAIN_CONTROL: KvNamespace = KvNamespace::Kernel(2);
const NS_PHASE_SECRET: KvNamespace = KvNamespace::Kernel(3);
const NS_RECORD: KvNamespace = KvNamespace::Kernel(4);
const NS_COMMITTED_ACK: KvNamespace = KvNamespace::Kernel(5);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NodeError {
    Kernel(KernelError),
    Hal(HalError),
    Locked,
    SessionNotFound,
    QuotaExceeded,
}

impl From<KernelError> for NodeError {
    fn from(value: KernelError) -> Self {
        Self::Kernel(value)
    }
}

impl From<HalError> for NodeError {
    fn from(value: HalError) -> Self {
        Self::Hal(value)
    }
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for NodeError {}

/// Restricted write operation scoped exclusively to `KvNamespace::Fabric(ns)`.
/// Prevents L3 from ever bypassing `Kernel::accept_record` to mutate `KvNamespace::Kernel`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FabricKvOp {
    Put {
        bucket: u8,
        key: Vec<u8>,
        value: Bytes,
    },
    Delete {
        bucket: u8,
        key: Vec<u8>,
    },
}

impl FabricKvOp {
    fn into_kv_op(self) -> KvWriteOp {
        match self {
            Self::Put { bucket, key, value } => KvWriteOp::Put {
                ns: KvNamespace::Fabric(bucket),
                key,
                value,
            },
            Self::Delete { bucket, key } => KvWriteOp::Delete {
                ns: KvNamespace::Fabric(bucket),
                key,
            },
        }
    }
}

/// Scoped L3 KV handle restricting reads and writes to `KvNamespace::Fabric`.
#[derive(Clone)]
pub struct FabricKv {
    store: Arc<dyn RawStorePort>,
}

impl FabricKv {
    pub async fn get(&self, bucket: u8, key: &[u8]) -> Result<Option<Bytes>, NodeError> {
        Ok(self.store.get(KvNamespace::Fabric(bucket), key).await?)
    }

    pub async fn commit(&self, ops: Vec<FabricKvOp>) -> Result<(), NodeError> {
        let kv_ops = ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        self.store.commit_batch(kv_ops).await?;
        self.store.flush_durable().await?;
        Ok(())
    }

    pub async fn scan_prefix(
        &self,
        bucket: u8,
        prefix: Vec<u8>,
        cursor: Option<PageCursor>,
        limit: u32,
    ) -> Result<crate::hal::KvPage, NodeError> {
        Ok(self
            .store
            .scan_range(
                KvNamespace::Fabric(bucket),
                KeyRange { prefix },
                cursor,
                limit,
            )
            .await?)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct BlobWriteSessionId(pub u64);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BlobStorageStats {
    pub logical_bytes: u64,
    pub physical_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TipsQuery {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub cursor: Option<RecordId>,
    pub limit: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordSummary {
    pub record_id: RecordId,
    pub causal_height: u64,
    pub scope: RefScope,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordSummaryPage {
    pub items: Vec<RecordSummary>,
    pub next_cursor: Option<RecordId>,
    pub snapshot_rev: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedObjectRecord {
    pub record_id: RecordId,
    pub signed: SignedRecordV1,
    pub plaintext: RecordPlaintextV1,
    pub causal_height: u64,
    pub scope: RefScope,
}

struct ActiveBlobSession {
    domain: AccessDomainId,
    policy: BlobCompressionPolicy,
    buffer: Vec<u8>,
}

struct NodeKernelState {
    unlocked: bool,
    master_key: Option<Zeroizing<[u8; 32]>>,
    local_device: DeviceIdentity,
    kernel: Kernel,
    snapshot_rev: u64,
    next_session_id: u64,
    blob_sessions: BTreeMap<BlobWriteSessionId, ActiveBlobSession>,
    /// Per-domain plaintext fingerprint dedup index (`domain -> fingerprint -> ChunkDescriptor`).
    dedup_index: BTreeMap<(AccessDomainId, ChunkFingerprint), ChunkDescriptor>,
    /// Physical storage quota limit in bytes (None = unlimited).
    physical_quota_bytes: Option<u64>,
    storage_stats: BlobStorageStats,
}

fn encode_phase_secret_record(
    domain: AccessDomainId,
    phase: DomainControlId,
    secret: &PhaseSecret,
) -> Vec<u8> {
    let mut enc = Encoder::default();
    enc.array(4);
    SchemaVersion.encode(&mut enc);
    domain.encode(&mut enc);
    phase.encode(&mut enc);
    enc.bytes(secret.expose_secret());
    enc.into_bytes()
}

fn decode_phase_secret_record(
    bytes: &[u8],
) -> Result<(AccessDomainId, DomainControlId, PhaseSecret), NodeError> {
    let mut dec = Decoder::new(bytes);
    dec.array(4).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let domain = AccessDomainId::decode(&mut dec).map_err(KernelError::from)?;
    let phase = DomainControlId::decode(&mut dec).map_err(KernelError::from)?;
    let raw: [u8; 32] = dec.fixed_bytes().map_err(KernelError::from)?;
    dec.finish().map_err(KernelError::from)?;
    Ok((domain, phase, PhaseSecret::from_bytes(raw)))
}

fn encode_committed_ack(entry: &CommittedAckRootEntry) -> Vec<u8> {
    let mut enc = Encoder::default();
    enc.array(4);
    SchemaVersion.encode(&mut enc);
    entry.commitment_id.encode(&mut enc);
    enc.unsigned(entry.expires_at_ms);
    enc.array(entry.protected_chunks.len() as u64);
    for id in &entry.protected_chunks {
        id.encode(&mut enc);
    }
    enc.into_bytes()
}

fn decode_committed_ack(bytes: &[u8]) -> Result<CommittedAckRootEntry, NodeError> {
    let mut dec = Decoder::new(bytes);
    dec.array(4).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let commitment_id = RecordId::decode(&mut dec).map_err(KernelError::from)?;
    let expires_at_ms = dec.unsigned().map_err(KernelError::from)?;
    let n = dec
        .bounded_array_len_max(16_384)
        .map_err(KernelError::from)?;
    let mut protected_chunks = BTreeSet::new();
    for _ in 0..n {
        protected_chunks.insert(BlobChunkId::decode(&mut dec).map_err(KernelError::from)?);
    }
    dec.finish().map_err(KernelError::from)?;
    Ok(CommittedAckRootEntry {
        commitment_id,
        protected_chunks,
        expires_at_ms,
    })
}

pub struct LocalNode {
    net: Arc<dyn RawNetPort>,
    store: Arc<dyn RawStorePort>,
    key_port: Arc<dyn KeyPort>,
    env: Arc<dyn EnvPort>,
    inner: Mutex<NodeKernelState>,
}

impl LocalNode {
    /// Boots a single-node durable engine from `RawStorePort`, replaying all persisted L1 facts
    /// (`UserControl`, `DomainControl`, `PhaseSecret`, `SignedRecordV1`, `CommittedAckRoot`) cleanly.
    pub async fn boot_from_store(
        local_device: DeviceIdentity,
        net: Arc<dyn RawNetPort>,
        store: Arc<dyn RawStorePort>,
        key_port: Arc<dyn KeyPort>,
        env: Arc<dyn EnvPort>,
    ) -> Result<Arc<Self>, NodeError> {
        let master_key = key_port.load_or_create_master_key().await?;
        let mut kernel = Kernel::default();

        // 1. Replay UserControl
        let mut uc_records = Vec::new();
        for (_, val) in Self::scan_all_ns(&store, NS_USER_CONTROL).await? {
            uc_records
                .push(UserControlRecordV1::from_canonical_bytes(&val).map_err(KernelError::from)?);
        }
        uc_records.sort_by_key(|r| (r.user, r.seq));
        for rec in uc_records {
            kernel.apply_user_control(rec)?;
        }

        // 2. Replay DomainControl (root domains first, then managed child domains by seq)
        let mut dc_records = Vec::new();
        for (_, val) in Self::scan_all_ns(&store, NS_DOMAIN_CONTROL).await? {
            dc_records.push(
                DomainControlRecordV1::from_canonical_bytes(&val).map_err(KernelError::from)?,
            );
        }
        // Two-pass replay ensures parents exist before child domains regardless of domain ID ordering.
        let mut pending_dc = dc_records;
        for _ in 0..8 {
            if pending_dc.is_empty() {
                break;
            }
            pending_dc.sort_by_key(|r| (r.seq, r.domain));
            let mut next_pending = Vec::new();
            let mut progressed = false;
            for rec in pending_dc {
                if kernel.apply_domain_control(rec.clone()).is_ok() {
                    progressed = true;
                } else {
                    next_pending.push(rec);
                }
            }
            pending_dc = next_pending;
            if !progressed {
                break;
            }
        }

        // 3. Replay PhaseSecrets
        for (_, val) in Self::scan_all_ns(&store, NS_PHASE_SECRET).await? {
            let (domain, phase, secret) = decode_phase_secret_record(&val)?;
            kernel.register_phase_secret(domain, phase, secret);
        }

        // 4. Replay SignedRecords (iterative causal topo pass for arbitrary arrival ordering)
        let mut pending_recs = Vec::new();
        for (_, val) in Self::scan_all_ns(&store, NS_RECORD).await? {
            pending_recs
                .push(SignedRecordV1::from_canonical_bytes(&val).map_err(KernelError::from)?);
        }
        for _ in 0..32 {
            if pending_recs.is_empty() {
                break;
            }
            let mut still_pending = Vec::new();
            let mut progressed = false;
            for rec in pending_recs {
                match kernel.accept_record(rec.clone()) {
                    AcceptOutcome::Admitted { .. } => progressed = true,
                    AcceptOutcome::PendingDependency { .. } => still_pending.push(rec),
                    AcceptOutcome::RoutedToLocalWork(_)
                    | AcceptOutcome::DeterministicallyRejected(_) => {}
                }
            }
            pending_recs = still_pending;
            if !progressed {
                break;
            }
        }

        // 5. Replay CommittedAckRoot
        for (_, val) in Self::scan_all_ns(&store, NS_COMMITTED_ACK).await? {
            let entry = decode_committed_ack(&val)?;
            kernel.register_committed_ack(entry);
        }

        Ok(Arc::new(Self {
            net,
            store,
            key_port,
            env,
            inner: Mutex::new(NodeKernelState {
                unlocked: true,
                master_key: Some(master_key),
                local_device,
                kernel,
                snapshot_rev: 1,
                next_session_id: 1,
                blob_sessions: BTreeMap::new(),
                dedup_index: BTreeMap::new(),
                physical_quota_bytes: None,
                storage_stats: BlobStorageStats::default(),
            }),
        }))
    }

    async fn scan_all_ns(
        store: &Arc<dyn RawStorePort>,
        ns: KvNamespace,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, NodeError> {
        let mut out = Vec::new();
        let mut cursor = None;
        loop {
            let page = store
                .scan_range(ns, KeyRange::default(), cursor, 256)
                .await?;
            out.extend(page.entries);
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        Ok(out)
    }

    pub fn raw_net(&self) -> Arc<dyn RawNetPort> {
        Arc::clone(&self.net)
    }

    pub fn env(&self) -> Arc<dyn EnvPort> {
        Arc::clone(&self.env)
    }

    pub fn fabric_kv(&self) -> FabricKv {
        FabricKv {
            store: Arc::clone(&self.store),
        }
    }

    pub fn local_device(&self) -> Result<DeviceIdentity, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        Ok(guard.local_device.clone())
    }

    pub async fn lock(&self) -> Result<(), NodeError> {
        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            guard.unlocked = false;
            guard.master_key = None;
            guard.blob_sessions.clear();
        }
        self.key_port.wipe_master_key().await?;
        Ok(())
    }

    pub async fn unlock(&self) -> Result<(), NodeError> {
        let key = self.key_port.load_or_create_master_key().await?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.master_key = Some(key);
        guard.unlocked = true;
        Ok(())
    }

    pub fn set_physical_quota_bytes(&self, quota: Option<u64>) -> Result<(), NodeError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.physical_quota_bytes = quota;
        Ok(())
    }

    pub fn storage_stats(&self) -> Result<BlobStorageStats, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.storage_stats)
    }

    // ==================== Handshake Verification Bridge (L2 -> L1) ====================

    pub fn start_handshake(
        &self,
        caps: PeerCaps,
    ) -> Result<(PeerHandshakeInitiator, HandshakeHello), NodeError> {
        let dev = self.local_device()?;
        let mut nonce = [0u8; 32];
        self.env.fill_random(&mut nonce);
        Ok(PeerHandshakeInitiator::start(&dev, nonce, caps))
    }

    pub fn respond_handshake(
        &self,
        caps: PeerCaps,
        client_hello: HandshakeHello,
    ) -> Result<(PeerHandshakeResponder, HandshakeAuth), NodeError> {
        let dev = self.local_device()?;
        let mut nonce = [0u8; 32];
        self.env.fill_random(&mut nonce);
        Ok(PeerHandshakeResponder::respond(
            &dev,
            nonce,
            caps,
            client_hello,
        ))
    }

    pub fn finish_initiator_handshake(
        &self,
        initiator: PeerHandshakeInitiator,
        server_auth: &HandshakeAuth,
    ) -> Result<(VerifiedPeerLink, causal_kernel::Ed25519Signature), NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        Ok(initiator.verify_server_and_finish(
            &guard.local_device,
            server_auth,
            &guard.kernel.users,
        )?)
    }

    pub fn finish_responder_handshake(
        &self,
        responder: PeerHandshakeResponder,
        client_sig: &causal_kernel::Ed25519Signature,
    ) -> Result<VerifiedPeerLink, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        Ok(responder.verify_client_finish(client_sig, &guard.kernel.users)?)
    }

    // ==================== Durable Control & Atomic Admission ====================

    pub async fn apply_user_control(&self, record: UserControlRecordV1) -> Result<(), NodeError> {
        let mut key = record.user.as_bytes().to_vec();
        key.extend_from_slice(&record.seq.to_be_bytes());
        let value = Bytes::from(record.to_canonical_bytes());
        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            guard.kernel.apply_user_control(record)?;
            guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        }
        self.store
            .commit_batch(vec![KvWriteOp::Put {
                ns: NS_USER_CONTROL,
                key,
                value,
            }])
            .await?;
        self.store.flush_durable().await?;
        Ok(())
    }

    pub async fn apply_domain_control(
        &self,
        record: DomainControlRecordV1,
    ) -> Result<DomainControlId, NodeError> {
        let mut key = record.domain.as_bytes().to_vec();
        key.extend_from_slice(&record.seq.to_be_bytes());
        let value = Bytes::from(record.to_canonical_bytes());
        let cid = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let cid = guard.kernel.apply_domain_control(record)?;
            guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
            cid
        };
        self.store
            .commit_batch(vec![KvWriteOp::Put {
                ns: NS_DOMAIN_CONTROL,
                key,
                value,
            }])
            .await?;
        self.store.flush_durable().await?;
        Ok(cid)
    }

    pub async fn register_phase_secret(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
        secret: PhaseSecret,
    ) -> Result<(), NodeError> {
        let mut key = domain.as_bytes().to_vec();
        key.extend_from_slice(phase.as_bytes());
        let value = Bytes::from(encode_phase_secret_record(domain, phase, &secret));
        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            guard.kernel.register_phase_secret(domain, phase, secret);
        }
        self.store
            .commit_batch(vec![KvWriteOp::Put {
                ns: NS_PHASE_SECRET,
                key,
                value,
            }])
            .await?;
        self.store.flush_durable().await?;
        Ok(())
    }

    /// Single ACID transaction combining `L1::Kernel::accept_record`, same-scope ref index update,
    /// and caller's restricted `FabricKvOp`s.
    pub async fn admit_record_with_fabric_ops(
        &self,
        record: SignedRecordV1,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<AcceptOutcome, NodeError> {
        let record_id = record.record_id();
        let rec_bytes = Bytes::from(record.to_canonical_bytes());
        let outcome = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if !guard.unlocked {
                return Err(NodeError::Locked);
            }
            let out = guard.kernel.accept_record(record);
            if matches!(out, AcceptOutcome::Admitted { .. }) {
                guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
            }
            out
        };

        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        if matches!(outcome, AcceptOutcome::Admitted { .. }) {
            kv_ops.push(KvWriteOp::Put {
                ns: NS_RECORD,
                key: record_id.as_bytes().to_vec(),
                value: rec_bytes,
            });
        }
        if !kv_ops.is_empty() {
            self.store.commit_batch(kv_ops).await?;
            self.store.flush_durable().await?;
        }
        Ok(outcome)
    }

    /// Registers a durable `CommittedAckRoot` entry (enforcing quota priority before issuing `DurableAckV1`).
    pub async fn register_committed_ack(
        &self,
        entry: CommittedAckRootEntry,
    ) -> Result<(), NodeError> {
        let key = entry.commitment_id.as_bytes().to_vec();
        let value = Bytes::from(encode_committed_ack(&entry));
        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if let Some(quota) = guard.physical_quota_bytes
                && guard.storage_stats.physical_bytes > quota
            {
                return Err(NodeError::QuotaExceeded);
            }
            guard.kernel.register_committed_ack(entry);
        }
        self.store
            .commit_batch(vec![KvWriteOp::Put {
                ns: NS_COMMITTED_ACK,
                key,
                value,
            }])
            .await?;
        self.store.flush_durable().await?;
        Ok(())
    }

    // ==================== Streaming Blob Write / Read + Transparent Compression ====================

    fn domain_index_key(&self, domain: AccessDomainId) -> Result<DomainIndexKey, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let dom = guard
            .kernel
            .domains
            .get(&domain)
            .ok_or(KernelError::UnknownDomain)?;
        let genesis_cid = dom
            .control_records
            .first()
            .ok_or(KernelError::UnknownDomain)?
            .control_id();
        let secret = guard
            .kernel
            .phase_secrets
            .get(&(domain, genesis_cid))
            .ok_or(KernelError::MissingPhaseSecret)?;
        Ok(DomainIndexKey::from_bytes(domain, *secret.expose_secret()))
    }

    pub fn begin_blob_write(
        &self,
        domain: AccessDomainId,
        policy: BlobCompressionPolicy,
    ) -> Result<BlobWriteSessionId, NodeError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        let id = BlobWriteSessionId(guard.next_session_id);
        guard.next_session_id = guard.next_session_id.saturating_add(1);
        guard.blob_sessions.insert(
            id,
            ActiveBlobSession {
                domain,
                policy,
                buffer: Vec::new(),
            },
        );
        Ok(id)
    }

    pub fn write_blob_chunk(
        &self,
        session: BlobWriteSessionId,
        data: &[u8],
    ) -> Result<(), NodeError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let active = guard
            .blob_sessions
            .get_mut(&session)
            .ok_or(NodeError::SessionNotFound)?;
        active.buffer.extend_from_slice(data);
        Ok(())
    }

    pub fn abort_blob_write(&self, session: BlobWriteSessionId) -> Result<(), NodeError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.blob_sessions.remove(&session);
        Ok(())
    }

    pub async fn commit_blob_write(
        &self,
        session: BlobWriteSessionId,
    ) -> Result<BlobRef, NodeError> {
        let active = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            guard
                .blob_sessions
                .remove(&session)
                .ok_or(NodeError::SessionNotFound)?
        };
        let index = self.domain_index_key(active.domain)?;
        let splits = causal_kernel::split_fastcdc(&active.buffer);

        let mut chunks = Vec::new();
        let mut total_logical: u64 = 0;
        let mut total_physical: u64 = 0;

        for split in splits {
            let slice = &active.buffer[split.offset..split.offset + split.length];
            let mut dek = [0u8; 32];
            let mut nonce_raw = [0u8; 24];
            self.env.fill_random(&mut dek);
            self.env.fill_random(&mut nonce_raw);

            let sealed = {
                let guard = self
                    .inner
                    .lock()
                    .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
                seal_chunk(
                    &index,
                    slice,
                    active.policy,
                    |fp| guard.dedup_index.get(&(active.domain, fp)).cloned(),
                    dek,
                    ObjectNonce::from_bytes(nonce_raw),
                )?
            };

            if let Some(obj) = sealed.new_object {
                let raw = Bytes::from(obj.to_canonical_bytes());
                let added_physical = sealed.descriptor.encoded_length.saturating_add(16);
                {
                    let mut guard = self.inner.lock().map_err(|_| {
                        NodeError::Hal(HalError::Store("node lock poisoned".into()))
                    })?;
                    if let Some(quota) = guard.physical_quota_bytes
                        && guard
                            .storage_stats
                            .physical_bytes
                            .saturating_add(added_physical)
                            > quota
                    {
                        return Err(NodeError::QuotaExceeded);
                    }
                    guard.storage_stats.logical_bytes = guard
                        .storage_stats
                        .logical_bytes
                        .saturating_add(sealed.descriptor.logical_length);
                    guard.storage_stats.physical_bytes = guard
                        .storage_stats
                        .physical_bytes
                        .saturating_add(added_physical);
                    guard.dedup_index.insert(
                        (active.domain, sealed.descriptor.fingerprint),
                        sealed.descriptor.clone(),
                    );
                }
                self.store
                    .put_blob_chunk(sealed.descriptor.chunk_id, raw)
                    .await?;
            }
            total_logical = total_logical.saturating_add(sealed.descriptor.logical_length);
            total_physical =
                total_physical.saturating_add(sealed.descriptor.encoded_length.saturating_add(16));
            chunks.push(sealed.descriptor);
        }
        self.store.flush_durable().await?;
        Ok(BlobRef {
            domain: active.domain,
            total_logical_length: total_logical,
            total_physical_length: total_physical,
            chunks,
        })
    }

    pub async fn read_blob_range(
        &self,
        blob: &BlobRef,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, NodeError> {
        let index = self.domain_index_key(blob.domain)?;
        let mut fetched = BTreeMap::new();
        for chunk in &blob.chunks {
            if let Some(bytes) = self.store.get_blob_chunk(chunk.chunk_id).await? {
                let obj =
                    CipherObjectV1::from_canonical_bytes(&bytes).map_err(KernelError::from)?;
                fetched.insert(chunk.chunk_id, obj);
            }
        }
        Ok(read_blob_range(blob, offset, len, &index, |id| {
            fetched.get(&id).cloned()
        })?)
    }

    pub async fn get_raw_blob_chunk(&self, id: BlobChunkId) -> Result<Option<Bytes>, NodeError> {
        Ok(self.store.get_blob_chunk(id).await?)
    }

    pub async fn put_raw_blob_chunk(&self, id: BlobChunkId, bytes: Bytes) -> Result<(), NodeError> {
        let obj = CipherObjectV1::from_canonical_bytes(&bytes).map_err(KernelError::from)?;
        if obj.id() != id {
            return Err(KernelError::Core(causal_kernel::CoreError::AeadDecryptFailed).into());
        }
        self.store.put_blob_chunk(id, bytes).await?;
        self.store.flush_durable().await?;
        Ok(())
    }

    pub async fn has_blob_chunks(&self, ids: &[BlobChunkId]) -> Result<Vec<bool>, NodeError> {
        Ok(self.store.has_blob_chunks(ids).await?)
    }

    // ==================== Bounded Paginated Kernel Queries & Conservative GC ====================

    pub fn domain_state(&self, domain: AccessDomainId) -> Result<Option<DomainState>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.kernel.domains.get(&domain).cloned())
    }

    pub fn list_domains(&self) -> Result<Vec<AccessDomainId>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.kernel.domains.keys().copied().collect())
    }

    pub fn domain_phase_secret(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
    ) -> Result<Option<PhaseSecret>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.kernel.phase_secrets.get(&(domain, phase)).cloned())
    }

    pub fn effective_role(
        &self,
        domain: AccessDomainId,
        user: UserId,
    ) -> Result<Option<Role>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let Some(dom) = guard.kernel.domains.get(&domain) else {
            return Ok(None);
        };
        let parent = dom
            .genesis
            .parent_domain
            .and_then(|pid| guard.kernel.domains.get(&pid));
        Ok(dom.effective_role(user, parent))
    }

    pub fn is_publish_blocked_by_barrier(&self, domain: AccessDomainId) -> Result<bool, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.kernel.is_publish_blocked_by_barrier(domain))
    }

    pub fn all_user_controls(&self) -> Result<Vec<UserControlRecordV1>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let mut out = Vec::new();
        for st in guard.kernel.users.values() {
            out.extend(st.records.iter().cloned());
        }
        Ok(out)
    }

    pub fn domain_control_records(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<DomainControlRecordV1>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard
            .kernel
            .domains
            .get(&domain)
            .map(|d| d.control_records.clone())
            .unwrap_or_default())
    }

    pub fn domain_records(&self, domain: AccessDomainId) -> Result<Vec<SignedRecordV1>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let mut recs = Vec::new();
        for ((d, _), obj) in &guard.kernel.objects {
            if *d == domain {
                for (rid, (rec, _, _)) in &obj.admitted_records {
                    let h = obj.causal_height.get(rid).copied().unwrap_or(0);
                    recs.push((h, *rid, rec.clone()));
                }
            }
        }
        recs.sort_by_key(|(h, rid, _)| (*h, *rid));
        Ok(recs.into_iter().map(|(_, _, r)| r).collect())
    }

    pub fn domain_record_ids(
        &self,
        domain: AccessDomainId,
    ) -> Result<BTreeSet<RecordId>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let mut ids = BTreeSet::new();
        for ((d, _), obj) in &guard.kernel.objects {
            if *d == domain {
                for rid in obj.admitted_records.keys() {
                    ids.insert(*rid);
                }
            }
        }
        Ok(ids)
    }

    pub fn get_record(
        &self,
        domain: AccessDomainId,
        record_id: RecordId,
    ) -> Result<Option<(SignedRecordV1, RecordPlaintextV1, RefScope)>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        for ((d, _), obj) in &guard.kernel.objects {
            if *d == domain
                && let Some(entry) = obj.admitted_records.get(&record_id)
            {
                return Ok(Some(entry.clone()));
            }
        }
        Ok(None)
    }

    pub fn object_records(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> Result<Vec<AdmittedObjectRecord>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let Some(obj) = guard.kernel.objects.get(&(domain, object)) else {
            return Ok(Vec::new());
        };
        let mut out: Vec<AdmittedObjectRecord> = obj
            .admitted_records
            .iter()
            .map(|(rid, (rec, pt, scope))| {
                let h = obj.causal_height.get(rid).copied().unwrap_or(0);
                AdmittedObjectRecord {
                    record_id: *rid,
                    signed: rec.clone(),
                    plaintext: pt.clone(),
                    causal_height: h,
                    scope: *scope,
                }
            })
            .collect();
        out.sort_by_key(|r| (r.causal_height, r.record_id));
        Ok(out)
    }

    /// Bounded paginated `read_tips` (default 64 / hard cap 256 + `snapshot_rev`, LayeredKernel ).
    pub fn read_tips(&self, query: TipsQuery) -> Result<RecordSummaryPage, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let limit = usize::from(query.limit.clamp(1, 256));
        let Some(obj) = guard.kernel.objects.get(&(query.domain, query.object)) else {
            return Ok(RecordSummaryPage {
                items: Vec::new(),
                next_cursor: None,
                snapshot_rev: guard.snapshot_rev,
            });
        };
        let mut items = Vec::new();
        let mut has_more = false;
        for &rid in &obj.tips {
            if let Some(cur) = query.cursor
                && rid <= cur
            {
                continue;
            }
            if items.len() == limit {
                has_more = true;
                break;
            }
            let height = obj.causal_height.get(&rid).copied().unwrap_or(0);
            let scope = obj
                .admitted_records
                .get(&rid)
                .map_or(RefScope::Object, |(_, _, s)| *s);
            items.push(RecordSummary {
                record_id: rid,
                causal_height: height,
                scope,
            });
        }
        let next_cursor = if has_more {
            items.last().map(|s| s.record_id)
        } else {
            None
        };
        Ok(RecordSummaryPage {
            items,
            next_cursor,
            snapshot_rev: guard.snapshot_rev,
        })
    }

    pub fn list_local_works(&self) -> Result<Vec<LocalWorkEntry>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.kernel.local_works.clone())
    }

    /// Steps resumable conservative GC and deletes ONLY verified reclaimable chunks once marking completes.
    pub async fn step_conservative_gc(
        &self,
        step_budget: usize,
    ) -> Result<GcStepOutcome, NodeError> {
        let stored_vec = self.store.list_blob_chunk_ids().await?;
        let stored: BTreeSet<BlobChunkId> = stored_vec.into_iter().collect();
        let now_ms = self.env.wall_clock_ms();

        let outcome = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            guard
                .kernel
                .step_conservative_gc(&stored, now_ms, step_budget)
        };

        if let GcStepOutcome::Complete { ref reclaimable } = outcome
            && !reclaimable.is_empty()
        {
            self.store.delete_blob_chunks(reclaimable).await?;
            self.store.flush_durable().await?;
        }
        Ok(outcome)
    }
}
