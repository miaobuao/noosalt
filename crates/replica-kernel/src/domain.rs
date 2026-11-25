//! L1 AccessDomain primitive with single-level managed `parent_domain`,
//! interval continuous membership check `(P_old, P_new]`, deterministic `Frozen`,
//! two-tier seamless takeover (`DesignatedSuccessor` + parent blind single-seat
//! `AuthorizeChildTakeover`), explicit `HistorySeal` record sets, permanent `DomainRoot`s,
//! and fail-closed pre-rotation barrier.

use std::collections::{BTreeMap, BTreeSet};

use protocol_core::{
    AccessDomainId, CanonicalSet, ContentHash, DecodeError, Decoder, DeviceRef, DomainControlId,
    Ed25519Signature, Encoder, GroupId, InvitationId, ObjectId, RecordId, SchemaVersion, UserId,
    WireValue, WriteGrantId, derive_content_hash, domain_separated_hash, verify_ed25519,
};

use crate::ceremony::{GrantAudience, JoinGrantSpec, JoinGrantState};
use crate::error::KernelError;
use crate::identity::{DeviceIdentity, UserControlState};

const PURPOSE_DOMAIN_CONTROL: &[u8] = b"noosalt/domain-control/v1";
const PURPOSE_HISTORY_SEAL_ROOT: &[u8] = b"noosalt/history-seal-root/v1";

/// Maximum `RecordId` entries encoded inline in a single `DomainControlRecordV1` or
/// `SealHistoryChunk` frame (matches `CanonicalSet` decode bound so no persisted control
/// record can ever fail cold-boot replay — D3).
pub const MAX_INLINE_SEAL_RECORDS: usize = 4096;
/// Hard bound on number of seal chunks in one sharded `HistorySealV1::Chunked` commitment.
pub const MAX_HISTORY_SEAL_CHUNKS: u32 = 1024;

/// Computes the deterministic commitment root over ordered `SealHistoryChunk` slices.
pub fn derive_history_seal_root(chunks: &[Vec<RecordId>]) -> ContentHash {
    let mut enc = Encoder::default();
    enc.array(chunks.len() as u64);
    for chunk in chunks {
        enc.array(chunk.len() as u64);
        for rid in chunk {
            rid.encode(&mut enc);
        }
    }
    let bytes = enc.into_bytes();
    ContentHash::from_bytes(domain_separated_hash(PURPOSE_HISTORY_SEAL_ROOT, &[&bytes]))
}

/// Verifiable, strictly bounded historical record seal attached to a `DomainControlRecordV1` (S2/D3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HistorySealV1 {
    /// Small-phase fast path (`<= MAX_INLINE_SEAL_RECORDS` inline).
    Inline(CanonicalSet<RecordId>),
    /// Large-phase sharded seal (`> MAX_INLINE_SEAL_RECORDS`): commits to `total_chunks`
    /// preceding `DomainControlOp::SealHistoryChunk` control records whose root equals `seal_root`.
    Chunked {
        seal_root: ContentHash,
        total_chunks: u32,
    },
}

impl WireValue for HistorySealV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Inline(set) => {
                encoder.array(2);
                encoder.unsigned(0);
                set.encode(encoder);
            }
            Self::Chunked {
                seal_root,
                total_chunks,
            } => {
                encoder.array(3);
                encoder.unsigned(1);
                seal_root.encode(encoder);
                encoder.unsigned(u64::from(*total_chunks));
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        match (decoder.unsigned()?, len) {
            (0, 2) => Ok(Self::Inline(CanonicalSet::decode_bounded(
                decoder,
                MAX_INLINE_SEAL_RECORDS,
            )?)),
            (1, 3) => {
                let seal_root = ContentHash::decode(decoder)?;
                let raw_chunks = decoder.unsigned()?;
                let total_chunks =
                    u32::try_from(raw_chunks).map_err(|_| DecodeError::InvalidValue)?;
                if total_chunks == 0 || total_chunks > MAX_HISTORY_SEAL_CHUNKS {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Chunked {
                    seal_root,
                    total_chunks,
                })
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Role {
    Viewer = 0,
    Editor = 1,
    Manager = 2,
    Owner = 3,
}

impl Role {
    pub const fn can_edit(self) -> bool {
        !matches!(self, Self::Viewer)
    }

    pub const fn is_manager_or_owner(self) -> bool {
        matches!(self, Self::Manager | Self::Owner)
    }

    pub const fn intersect(self, other: Self) -> Self {
        if (self as u8) <= (other as u8) {
            self
        } else {
            other
        }
    }
}

impl WireValue for Role {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Viewer),
            1 => Ok(Self::Editor),
            2 => Ok(Self::Manager),
            3 => Ok(Self::Owner),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DomainVisibility {
    PrivateEncrypted = 0,
    PublicRead = 1,
}

impl WireValue for DomainVisibility {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::PrivateEncrypted),
            1 => Ok(Self::PublicRead),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainGenesisV1 {
    pub domain: AccessDomainId,
    pub visibility: DomainVisibility,
    pub parent_domain: Option<AccessDomainId>,
    pub parent_control_anchor: Option<DomainControlId>,
    pub founder: UserId,
}

impl WireValue for DomainGenesisV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.visibility.encode(encoder);
        encoder.option(self.parent_domain.as_ref());
        encoder.option(self.parent_control_anchor.as_ref());
        self.founder.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            domain: AccessDomainId::decode(decoder)?,
            visibility: DomainVisibility::decode(decoder)?,
            parent_domain: decoder.option()?,
            parent_control_anchor: decoder.option()?,
            founder: UserId::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WriteGrantSpec {
    pub grant_id: WriteGrantId,
    pub object: ObjectId,
    pub grantee: UserId,
}

impl WireValue for WriteGrantSpec {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        self.grant_id.encode(encoder);
        self.object.encode(encoder);
        self.grantee.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        Ok(Self {
            grant_id: WriteGrantId::decode(decoder)?,
            object: ObjectId::decode(decoder)?,
            grantee: UserId::decode(decoder)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TakeoverProof {
    /// Path A: Pre-authorized unique successor `DeviceRef` designated by previous child Owner.
    DesignatedSuccessor,
    /// Path B: Parent single-writer blind arbitration grant locked to `(child_domain, owner_epoch, base_control, successor)`.
    ParentArbitration {
        parent_grant_control: DomainControlId,
    },
}

impl WireValue for TakeoverProof {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::DesignatedSuccessor => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::ParentArbitration {
                parent_grant_control,
            } => {
                encoder.array(2);
                encoder.unsigned(1);
                parent_grant_control.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(2)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 1) => Ok(Self::DesignatedSuccessor),
            (1, 2) => Ok(Self::ParentArbitration {
                parent_grant_control: DomainControlId::decode(decoder)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChildTakeoverGrant {
    pub grant_control_id: DomainControlId,
    pub base_control: DomainControlId,
    pub successor: DeviceRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DomainControlOp {
    Genesis {
        spec: DomainGenesisV1,
        initial_members: Vec<(UserId, Role)>,
    },
    SetMemberRole {
        user: UserId,
        role: Role,
    },
    RemoveMember {
        user: UserId,
        seal_prev_phase: bool,
        sealed_records: CanonicalSet<RecordId>,
    },
    AdvanceParentAnchor {
        seal_prev_phase: bool,
        sealed_records: CanonicalSet<RecordId>,
    },
    SetGroupMember {
        group: GroupId,
        user: UserId,
        present: bool,
    },
    IssueWriteGrant {
        grant: WriteGrantSpec,
    },
    RevokeWriteGrant {
        grant_id: WriteGrantId,
    },
    /// Optional pre-authorized unique successor device for seamless child takeover (Path A).
    SetDesignatedSuccessor {
        successor: Option<DeviceRef>,
    },
    /// Executed on ROOT parent domain: single-seat blind arbitration for a managed child domain (Path B).
    AuthorizeChildTakeover {
        child_domain: AccessDomainId,
        target_owner_epoch: u64,
        base_control: DomainControlId,
        successor: DeviceRef,
    },
    /// Executed on MANAGED child domain by the exact authorized successor `DeviceRef`.
    ClaimTakeover {
        proof: TakeoverProof,
        sealed_records: CanonicalSet<RecordId>,
    },
    /// Registers a permanent `DomainRoot` object anchor for GC reachability (P1-4.1).
    SetDomainRoot {
        root_object: ObjectId,
    },
    /// Registers an invitation join grant on a Space domain.
    IssueJoinGrant {
        grant: JoinGrantSpec,
    },
    /// Revokes a previously issued join grant.
    RevokeJoinGrant {
        grant_id: InvitationId,
    },
    /// Admits a member under a valid join grant (incrementing use count).
    AdmitByGrant {
        grant_id: InvitationId,
        user: UserId,
    },
    /// Sets optional human label and app tag on a domain (used by `com.noosalt.domains@1`).
    SetDomainMeta {
        label: Option<String>,
        app_tag: Option<String>,
    },
    /// Bounded shard of a large `HistorySealV1::Chunked` commitment (`<= MAX_INLINE_SEAL_RECORDS`, D3).
    SealHistoryChunk {
        seal_root: ContentHash,
        chunk_index: u32,
        total_chunks: u32,
        records: CanonicalSet<RecordId>,
    },
    /// Explicit phase rotation & history seal (used on device retirement / manual key rotation, S3).
    RotatePhase,
}

impl WireValue for DomainControlOp {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Genesis {
                spec,
                initial_members,
            } => {
                encoder.array(3);
                encoder.unsigned(0);
                spec.encode(encoder);
                encoder.array(initial_members.len() as u64);
                for (u, r) in initial_members {
                    encoder.array(2);
                    u.encode(encoder);
                    r.encode(encoder);
                }
            }
            Self::SetMemberRole { user, role } => {
                encoder.array(3);
                encoder.unsigned(1);
                user.encode(encoder);
                role.encode(encoder);
            }
            Self::RemoveMember {
                user,
                seal_prev_phase,
                sealed_records,
            } => {
                encoder.array(4);
                encoder.unsigned(2);
                user.encode(encoder);
                encoder.boolean(*seal_prev_phase);
                sealed_records.encode(encoder);
            }
            Self::AdvanceParentAnchor {
                seal_prev_phase,
                sealed_records,
            } => {
                encoder.array(3);
                encoder.unsigned(3);
                encoder.boolean(*seal_prev_phase);
                sealed_records.encode(encoder);
            }
            Self::SetGroupMember {
                group,
                user,
                present,
            } => {
                encoder.array(4);
                encoder.unsigned(4);
                group.encode(encoder);
                user.encode(encoder);
                encoder.boolean(*present);
            }
            Self::IssueWriteGrant { grant } => {
                encoder.array(2);
                encoder.unsigned(5);
                grant.encode(encoder);
            }
            Self::RevokeWriteGrant { grant_id } => {
                encoder.array(2);
                encoder.unsigned(6);
                grant_id.encode(encoder);
            }
            Self::SetDesignatedSuccessor { successor } => {
                encoder.array(2);
                encoder.unsigned(7);
                encoder.option(successor.as_ref());
            }
            Self::AuthorizeChildTakeover {
                child_domain,
                target_owner_epoch,
                base_control,
                successor,
            } => {
                encoder.array(5);
                encoder.unsigned(8);
                child_domain.encode(encoder);
                encoder.unsigned(*target_owner_epoch);
                base_control.encode(encoder);
                successor.encode(encoder);
            }
            Self::ClaimTakeover {
                proof,
                sealed_records,
            } => {
                encoder.array(3);
                encoder.unsigned(9);
                proof.encode(encoder);
                sealed_records.encode(encoder);
            }
            Self::SetDomainRoot { root_object } => {
                encoder.array(2);
                encoder.unsigned(10);
                root_object.encode(encoder);
            }
            Self::IssueJoinGrant { grant } => {
                encoder.array(2);
                encoder.unsigned(11);
                grant.encode(encoder);
            }
            Self::RevokeJoinGrant { grant_id } => {
                encoder.array(2);
                encoder.unsigned(12);
                grant_id.encode(encoder);
            }
            Self::AdmitByGrant { grant_id, user } => {
                encoder.array(3);
                encoder.unsigned(13);
                grant_id.encode(encoder);
                user.encode(encoder);
            }
            Self::SetDomainMeta { label, app_tag } => {
                encoder.array(3);
                encoder.unsigned(14);
                match label {
                    Some(s) => encoder.text(s),
                    None => encoder.null(),
                }
                match app_tag {
                    Some(s) => encoder.text(s),
                    None => encoder.null(),
                }
            }
            Self::SealHistoryChunk {
                seal_root,
                chunk_index,
                total_chunks,
                records,
            } => {
                encoder.array(5);
                encoder.unsigned(15);
                seal_root.encode(encoder);
                encoder.unsigned(u64::from(*chunk_index));
                encoder.unsigned(u64::from(*total_chunks));
                records.encode(encoder);
            }
            Self::RotatePhase => {
                encoder.array(1);
                encoder.unsigned(16);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(5)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 3) => {
                let spec = DomainGenesisV1::decode(decoder)?;
                let n = decoder.bounded_array_len_max(256)?;
                let mut initial_members = Vec::new();
                for _ in 0..n {
                    decoder.array(2)?;
                    let u = UserId::decode(decoder)?;
                    let r = Role::decode(decoder)?;
                    initial_members.push((u, r));
                }
                Ok(Self::Genesis {
                    spec,
                    initial_members,
                })
            }
            (1, 3) => Ok(Self::SetMemberRole {
                user: UserId::decode(decoder)?,
                role: Role::decode(decoder)?,
            }),
            (2, 4) => Ok(Self::RemoveMember {
                user: UserId::decode(decoder)?,
                seal_prev_phase: decoder.boolean()?,
                sealed_records: CanonicalSet::decode_bounded(decoder, MAX_INLINE_SEAL_RECORDS)?,
            }),
            (3, 3) => Ok(Self::AdvanceParentAnchor {
                seal_prev_phase: decoder.boolean()?,
                sealed_records: CanonicalSet::decode_bounded(decoder, MAX_INLINE_SEAL_RECORDS)?,
            }),
            (4, 4) => Ok(Self::SetGroupMember {
                group: GroupId::decode(decoder)?,
                user: UserId::decode(decoder)?,
                present: decoder.boolean()?,
            }),
            (5, 2) => Ok(Self::IssueWriteGrant {
                grant: WriteGrantSpec::decode(decoder)?,
            }),
            (6, 2) => Ok(Self::RevokeWriteGrant {
                grant_id: WriteGrantId::decode(decoder)?,
            }),
            (7, 2) => Ok(Self::SetDesignatedSuccessor {
                successor: decoder.option()?,
            }),
            (8, 5) => Ok(Self::AuthorizeChildTakeover {
                child_domain: AccessDomainId::decode(decoder)?,
                target_owner_epoch: decoder.unsigned()?,
                base_control: DomainControlId::decode(decoder)?,
                successor: DeviceRef::decode(decoder)?,
            }),
            (9, 3) => Ok(Self::ClaimTakeover {
                proof: TakeoverProof::decode(decoder)?,
                sealed_records: CanonicalSet::decode_bounded(decoder, MAX_INLINE_SEAL_RECORDS)?,
            }),
            (10, 2) => Ok(Self::SetDomainRoot {
                root_object: ObjectId::decode(decoder)?,
            }),
            (11, 2) => Ok(Self::IssueJoinGrant {
                grant: JoinGrantSpec::decode(decoder)?,
            }),
            (12, 2) => Ok(Self::RevokeJoinGrant {
                grant_id: InvitationId::decode(decoder)?,
            }),
            (13, 3) => Ok(Self::AdmitByGrant {
                grant_id: InvitationId::decode(decoder)?,
                user: UserId::decode(decoder)?,
            }),
            (14, 3) => Ok(Self::SetDomainMeta {
                label: decoder.optional_text(256)?,
                app_tag: decoder.optional_text(128)?,
            }),
            (15, 5) => {
                let seal_root = ContentHash::decode(decoder)?;
                let chunk_index =
                    u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
                let total_chunks =
                    u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
                if total_chunks == 0
                    || total_chunks > MAX_HISTORY_SEAL_CHUNKS
                    || chunk_index >= total_chunks
                {
                    return Err(DecodeError::InvalidValue);
                }
                let records = CanonicalSet::decode_bounded(decoder, MAX_INLINE_SEAL_RECORDS)?;
                Ok(Self::SealHistoryChunk {
                    seal_root,
                    chunk_index,
                    total_chunks,
                    records,
                })
            }
            (16, 1) => Ok(Self::RotatePhase),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainControlRecordV1 {
    pub domain: AccessDomainId,
    pub prev: Option<DomainControlId>,
    pub seq: u64,
    pub owner_epoch: u64,
    pub parent_control_anchor: Option<DomainControlId>,
    pub op: DomainControlOp,
    pub history_seal: Option<HistorySealV1>,
    pub author: DeviceRef,
    pub signature: Ed25519Signature,
}

impl DomainControlRecordV1 {
    #[allow(
        clippy::too_many_arguments,
        reason = "domain control signable payload takes full canonical header"
    )]
    fn signable_bytes(
        domain: AccessDomainId,
        prev: Option<DomainControlId>,
        seq: u64,
        owner_epoch: u64,
        parent_control_anchor: Option<DomainControlId>,
        op: &DomainControlOp,
        history_seal: Option<&HistorySealV1>,
        author: DeviceRef,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(9);
        SchemaVersion.encode(&mut enc);
        domain.encode(&mut enc);
        enc.option(prev.as_ref());
        enc.unsigned(seq);
        enc.unsigned(owner_epoch);
        enc.option(parent_control_anchor.as_ref());
        op.encode(&mut enc);
        enc.option(history_seal);
        author.encode(&mut enc);
        enc.into_bytes()
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "domain control record signing takes full canonical header"
    )]
    pub fn sign(
        domain: AccessDomainId,
        prev: Option<DomainControlId>,
        seq: u64,
        owner_epoch: u64,
        parent_control_anchor: Option<DomainControlId>,
        op: DomainControlOp,
        signer: &DeviceIdentity,
    ) -> Self {
        Self::sign_with_seal(
            domain,
            prev,
            seq,
            owner_epoch,
            parent_control_anchor,
            op,
            None,
            signer,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "domain control record signing takes full canonical header plus optional HistorySealV1"
    )]
    pub fn sign_with_seal(
        domain: AccessDomainId,
        prev: Option<DomainControlId>,
        seq: u64,
        owner_epoch: u64,
        parent_control_anchor: Option<DomainControlId>,
        op: DomainControlOp,
        history_seal: Option<HistorySealV1>,
        signer: &DeviceIdentity,
    ) -> Self {
        let author = signer.device_ref();
        let bytes = Self::signable_bytes(
            domain,
            prev,
            seq,
            owner_epoch,
            parent_control_anchor,
            &op,
            history_seal.as_ref(),
            author,
        );
        let signature = signer.signing_key.sign(PURPOSE_DOMAIN_CONTROL, &bytes);
        Self {
            domain,
            prev,
            seq,
            owner_epoch,
            parent_control_anchor,
            op,
            history_seal,
            author,
            signature,
        }
    }

    pub fn control_id(&self) -> DomainControlId {
        let bytes = self.to_canonical_bytes();
        let content = derive_content_hash(&bytes);
        DomainControlId::from_bytes(*content.as_bytes())
    }

    pub fn verify_signature(&self) -> Result<(), KernelError> {
        let bytes = Self::signable_bytes(
            self.domain,
            self.prev,
            self.seq,
            self.owner_epoch,
            self.parent_control_anchor,
            &self.op,
            self.history_seal.as_ref(),
            self.author,
        );
        verify_ed25519(
            self.author.device.as_bytes(),
            PURPOSE_DOMAIN_CONTROL,
            &bytes,
            &self.signature,
        )?;
        Ok(())
    }
}

impl WireValue for DomainControlRecordV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(10);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        encoder.option(self.prev.as_ref());
        encoder.unsigned(self.seq);
        encoder.unsigned(self.owner_epoch);
        encoder.option(self.parent_control_anchor.as_ref());
        self.op.encode(encoder);
        encoder.option(self.history_seal.as_ref());
        self.author.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(10)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            domain: AccessDomainId::decode(decoder)?,
            prev: decoder.option()?,
            seq: decoder.unsigned()?,
            owner_epoch: decoder.unsigned()?,
            parent_control_anchor: decoder.option()?,
            op: DomainControlOp::decode(decoder)?,
            history_seal: decoder.option()?,
            author: DeviceRef::decode(decoder)?,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainState {
    pub genesis: DomainGenesisV1,
    pub head: DomainControlId,
    pub owner_epoch: u64,
    pub locked_parent_anchor: Option<DomainControlId>,
    pub current_owner: UserId,
    pub frozen: bool,
    pub designated_successor: Option<DeviceRef>,
    /// On root parent domains: single-seat blind takeover grants keyed by `(child_domain, target_owner_epoch)`.
    pub child_takeover_grants: BTreeMap<(AccessDomainId, u64), ChildTakeoverGrant>,
    /// Permanent `DomainRoot` objects protected as GC roots (P1-4.1).
    pub domain_roots: BTreeSet<ObjectId>,
    pub members: BTreeMap<UserId, Role>,
    pub groups: BTreeMap<GroupId, BTreeSet<UserId>>,
    pub write_grants: BTreeMap<WriteGrantId, WriteGrantSpec>,
    pub join_grants: BTreeMap<InvitationId, JoinGrantState>,
    pub label: Option<String>,
    pub app_tag: Option<String>,
    /// Explicit `HistorySeal` record sets: `sealed_phase -> allowed historical RecordIds`.
    pub sealed_phases: BTreeMap<DomainControlId, BTreeSet<RecordId>>,
    /// Staged verifiable `SealHistoryChunk` shards keyed by `seal_root` until consumed by a seal (D3).
    pub pending_seal_chunks: BTreeMap<ContentHash, BTreeMap<u32, Vec<RecordId>>>,
    /// Proof type of the takeover that established `owner_epoch` (for deterministic Path B > Path A precedence, D6).
    pub last_takeover_proof: Option<TakeoverProof>,
    pub control_records: Vec<DomainControlRecordV1>,
    /// Historical member snapshot after each control_id, enabling exact interval checks `(P_old, P_new]`.
    pub members_by_control: BTreeMap<DomainControlId, BTreeMap<UserId, Role>>,
    pub parent_anchor_by_control: BTreeMap<DomainControlId, Option<DomainControlId>>,
    pub epoch_by_control: BTreeMap<DomainControlId, u64>,
    pub designated_successor_by_control: BTreeMap<DomainControlId, Option<DeviceRef>>,
    pub seq_by_control: BTreeMap<DomainControlId, usize>,
}

impl DomainState {
    pub fn from_genesis(
        record: DomainControlRecordV1,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
    ) -> Result<Self, KernelError> {
        record.verify_signature()?;
        if record.prev.is_some() || record.seq != 0 || record.owner_epoch != 0 {
            return Err(KernelError::InvalidControlChain);
        }
        let user_state = users
            .get(&record.author.user)
            .ok_or(KernelError::UnknownUser)?;
        if !user_state.is_device_active(record.author.device) {
            return Err(KernelError::DeviceRetired);
        }
        let DomainControlOp::Genesis {
            spec,
            initial_members,
        } = &record.op
        else {
            return Err(KernelError::InvalidControlChain);
        };
        if spec.domain != record.domain || spec.founder != record.author.user {
            return Err(KernelError::InvalidControlChain);
        }
        if record.parent_control_anchor != spec.parent_control_anchor {
            return Err(KernelError::ParentDomainInvalid);
        }

        // Enforce single-level managed topology.
        match (spec.parent_domain, spec.parent_control_anchor, parent) {
            (None, None, None) => {}
            (Some(pid), Some(anchor), Some(parent_state)) => {
                if parent_state.genesis.domain != pid
                    || parent_state.genesis.parent_domain.is_some()
                {
                    return Err(KernelError::ParentDomainInvalid);
                }
                let Some(parent_members) = parent_state.members_by_control.get(&anchor) else {
                    return Err(KernelError::MissingParentControlAnchor);
                };
                if !parent_members.contains_key(&spec.founder) {
                    return Err(KernelError::Unauthorized);
                }
            }
            (Some(_), Some(_), None) => return Err(KernelError::MissingParentControlAnchor),
            _ => return Err(KernelError::ParentDomainInvalid),
        }

        let mut members = BTreeMap::new();
        members.insert(spec.founder, Role::Owner);
        for &(u, r) in initial_members {
            if u == spec.founder {
                continue;
            }
            if r == Role::Owner {
                return Err(KernelError::Unauthorized);
            }
            if let (Some(parent_state), Some(anchor)) = (parent, spec.parent_control_anchor) {
                let Some(pm) = parent_state.members_by_control.get(&anchor) else {
                    return Err(KernelError::MissingParentControlAnchor);
                };
                if !pm.contains_key(&u) {
                    return Err(KernelError::Unauthorized);
                }
            }
            members.insert(u, r);
        }

        let cid = record.control_id();
        let mut members_by_control = BTreeMap::new();
        members_by_control.insert(cid, members.clone());
        let mut parent_anchor_by_control = BTreeMap::new();
        parent_anchor_by_control.insert(cid, spec.parent_control_anchor);
        let mut epoch_by_control = BTreeMap::new();
        epoch_by_control.insert(cid, 0);
        let mut designated_successor_by_control = BTreeMap::new();
        designated_successor_by_control.insert(cid, None);
        let mut seq_by_control = BTreeMap::new();
        seq_by_control.insert(cid, 0);

        Ok(Self {
            genesis: spec.clone(),
            head: cid,
            owner_epoch: 0,
            locked_parent_anchor: spec.parent_control_anchor,
            current_owner: spec.founder,
            frozen: false,
            designated_successor: None,
            child_takeover_grants: BTreeMap::new(),
            domain_roots: BTreeSet::new(),
            members,
            groups: BTreeMap::new(),
            write_grants: BTreeMap::new(),
            join_grants: BTreeMap::new(),
            label: None,
            app_tag: None,
            sealed_phases: BTreeMap::new(),
            pending_seal_chunks: BTreeMap::new(),
            last_takeover_proof: None,
            control_records: vec![record],
            members_by_control,
            parent_anchor_by_control,
            epoch_by_control,
            designated_successor_by_control,
            seq_by_control,
        })
    }

    /// Checks continuous parent membership over the exact half-open interval `(old_anchor, new_anchor]`.
    pub fn is_continuously_member_in_interval(
        &self,
        user: UserId,
        old_anchor: DomainControlId,
        new_anchor: DomainControlId,
    ) -> Result<bool, KernelError> {
        let Some(&old_idx) = self.seq_by_control.get(&old_anchor) else {
            return Err(KernelError::MissingParentControlAnchor);
        };
        let Some(&new_idx) = self.seq_by_control.get(&new_anchor) else {
            return Err(KernelError::MissingParentControlAnchor);
        };
        if new_idx < old_idx {
            return Err(KernelError::InvalidControlChain);
        }
        for idx in (old_idx + 1)..=new_idx {
            let cid = self.control_records[idx].control_id();
            let Some(snapshot) = self.members_by_control.get(&cid) else {
                return Err(KernelError::InvalidControlChain);
            };
            if !snapshot.contains_key(&user) {
                return Ok(false);
            }
        }
        let Some(end_snap) = self.members_by_control.get(&new_anchor) else {
            return Err(KernelError::MissingParentControlAnchor);
        };
        Ok(end_snap.contains_key(&user))
    }

    /// Refreshes deterministic `Frozen` state if sole child owner lost continuous membership in parent.
    pub fn evaluate_parent_freeze(&mut self, parent: Option<&DomainState>) -> bool {
        let (Some(parent_state), Some(old_anchor)) = (parent, self.locked_parent_anchor) else {
            return self.frozen;
        };
        let latest = parent_state.head;
        if let Ok(owner_continuous) =
            parent_state.is_continuously_member_in_interval(self.current_owner, old_anchor, latest)
            && !owner_continuous
        {
            self.frozen = true;
        }
        self.frozen
    }

    /// True if local node observed parent revoking ANY current child member after `locked_parent_anchor`
    ///.
    pub fn has_unrotated_parent_revocation(&self, parent: Option<&DomainState>) -> bool {
        let (Some(parent_state), Some(old_anchor)) = (parent, self.locked_parent_anchor) else {
            return false;
        };
        let latest = parent_state.head;
        for &member in self.members.keys() {
            match parent_state.is_continuously_member_in_interval(member, old_anchor, latest) {
                Ok(true) => {}
                Ok(false) => return true,
                Err(_) => return true,
            }
        }
        false
    }

    pub fn effective_role(&self, user: UserId, parent: Option<&DomainState>) -> Option<Role> {
        self.effective_role_at_phase(user, self.head, parent)
    }

    /// Evaluates `EffectiveAuth(child) = LocalAuth(child) ∩ EffectiveAuth(parent)` strictly
    /// at the historical `policy_phase` and its locked `parent_control_anchor`.
    pub fn effective_role_at_phase(
        &self,
        user: UserId,
        phase: DomainControlId,
        parent: Option<&DomainState>,
    ) -> Option<Role> {
        let local_role = *self.members_by_control.get(&phase)?.get(&user)?;
        let phase_parent_anchor = self.parent_anchor_by_control.get(&phase).copied().flatten();
        match (parent, phase_parent_anchor) {
            (Some(parent_state), Some(anchor)) => {
                let parent_role = *parent_state.members_by_control.get(&anchor)?.get(&user)?;
                Some(local_role.intersect(parent_role))
            }
            (None, None) => Some(local_role),
            _ => None,
        }
    }

    fn resolve_history_seal(
        &mut self,
        record_seal: Option<&HistorySealV1>,
        op_sealed: Option<&CanonicalSet<RecordId>>,
    ) -> Result<BTreeSet<RecordId>, KernelError> {
        if let Some(seal) = record_seal {
            match seal {
                HistorySealV1::Inline(set) => {
                    if set.len() > MAX_INLINE_SEAL_RECORDS {
                        return Err(KernelError::InvalidControlChain);
                    }
                    return Ok(set.iter().copied().collect());
                }
                HistorySealV1::Chunked {
                    seal_root,
                    total_chunks,
                } => {
                    if *total_chunks == 0 || *total_chunks > MAX_HISTORY_SEAL_CHUNKS {
                        return Err(KernelError::InvalidControlChain);
                    }
                    let Some(map) = self.pending_seal_chunks.get(seal_root) else {
                        return Err(KernelError::InvalidControlChain);
                    };
                    let cap = usize::try_from(*total_chunks).unwrap_or(0);
                    let mut ordered_chunks = Vec::with_capacity(cap);
                    for idx in 0..*total_chunks {
                        let Some(c) = map.get(&idx) else {
                            return Err(KernelError::InvalidControlChain);
                        };
                        ordered_chunks.push(c.clone());
                    }
                    if derive_history_seal_root(&ordered_chunks) != *seal_root {
                        return Err(KernelError::InvalidControlChain);
                    }
                    self.pending_seal_chunks.remove(seal_root);
                    let mut union = BTreeSet::new();
                    for chunk in ordered_chunks {
                        union.extend(chunk);
                    }
                    return Ok(union);
                }
            }
        }
        if let Some(set) = op_sealed {
            if set.len() > MAX_INLINE_SEAL_RECORDS {
                return Err(KernelError::InvalidControlChain);
            }
            return Ok(set.iter().copied().collect());
        }
        Ok(BTreeSet::new())
    }

    fn seal_all_prior_unsealed_phases(&mut self, seal_set: &BTreeSet<RecordId>) {
        for ctrl in &self.control_records {
            let old_cid = ctrl.control_id();
            self.sealed_phases
                .entry(old_cid)
                .or_insert_with(|| seal_set.clone());
        }
    }

    pub fn apply_control(
        &mut self,
        record: DomainControlRecordV1,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
    ) -> Result<DomainControlId, KernelError> {
        record.verify_signature()?;
        let cid = record.control_id();
        if self.seq_by_control.contains_key(&cid) {
            return Ok(cid);
        }
        if record.domain != self.genesis.domain {
            return Err(KernelError::InvalidControlChain);
        }

        // Check signer device is active in UserControl.
        let user_state = users
            .get(&record.author.user)
            .ok_or(KernelError::UnknownUser)?;
        if !user_state.is_device_active(record.author.device) {
            return Err(KernelError::DeviceRetired);
        }

        // Two-tier seamless child takeover path (`ClaimTakeover`, LayeredKernel Rule 5).
        if let DomainControlOp::ClaimTakeover {
            proof,
            ref sealed_records,
        } = record.op
        {
            return self.apply_claim_takeover(record.clone(), cid, proof, sealed_records, parent);
        }

        if record.prev != Some(self.head)
            || record.seq != self.control_records.len() as u64
            || record.owner_epoch != self.owner_epoch
        {
            return Err(KernelError::InvalidControlChain);
        }

        // Evaluate deterministic Frozen if sole child Owner was revoked in parent.
        if self.evaluate_parent_freeze(parent) {
            return Err(KernelError::DomainFrozen);
        }

        // Single-writer control check: managed child domains strictly require `current_owner`;
        // on root domains, `Owner` may apply any control op, and `Manager` may manage join grants.
        let is_owner = record.author.user == self.current_owner;
        let is_root_manager_grant_op = self.genesis.parent_domain.is_none()
            && self
                .members
                .get(&record.author.user)
                .is_some_and(|r| r.is_manager_or_owner())
            && matches!(
                record.op,
                DomainControlOp::IssueJoinGrant { .. }
                    | DomainControlOp::RevokeJoinGrant { .. }
                    | DomainControlOp::AdmitByGrant { .. }
            );
        if !is_owner && !is_root_manager_grant_op {
            return Err(KernelError::Unauthorized);
        }

        // For managed child domains, enforce monotonic parent_control_anchor & continuous interval membership!
        let mut next_members = self.members.clone();
        let mut next_anchor = self.locked_parent_anchor;
        let mut seal_old = false;
        let mut removed_users: BTreeSet<UserId> = BTreeSet::new();

        if self.genesis.parent_domain.is_some() {
            let Some(new_anchor) = record.parent_control_anchor else {
                return Err(KernelError::ParentDomainInvalid);
            };
            let Some(parent_state) = parent else {
                return Err(KernelError::MissingParentControlAnchor);
            };
            let Some(old_anchor) = self.locked_parent_anchor else {
                return Err(KernelError::ParentDomainInvalid);
            };
            let owner_ok = parent_state.is_continuously_member_in_interval(
                self.current_owner,
                old_anchor,
                new_anchor,
            )?;
            if !owner_ok {
                self.frozen = true;
                return Err(KernelError::DomainFrozen);
            }
            if new_anchor != old_anchor {
                let mut stripped = false;
                let existing: Vec<UserId> = next_members.keys().copied().collect();
                for u in existing {
                    if !parent_state
                        .is_continuously_member_in_interval(u, old_anchor, new_anchor)?
                    {
                        next_members.remove(&u);
                        removed_users.insert(u);
                        stripped = true;
                    }
                }
                if stripped {
                    seal_old = true;
                }
                next_anchor = Some(new_anchor);
            }
        } else if record.parent_control_anchor.is_some() {
            return Err(KernelError::ParentDomainInvalid);
        }

        let mut next_designated = self.designated_successor;
        let mut op_sealed_ref: Option<CanonicalSet<RecordId>> = None;
        match &record.op {
            DomainControlOp::Genesis { .. } | DomainControlOp::ClaimTakeover { .. } => {
                return Err(KernelError::InvalidControlChain);
            }
            DomainControlOp::SetMemberRole { user, role } => {
                if *role == Role::Owner && *user != self.current_owner {
                    return Err(KernelError::Unauthorized);
                }
                if let (Some(parent_state), Some(anchor)) = (parent, next_anchor) {
                    let Some(pm) = parent_state.members_by_control.get(&anchor) else {
                        return Err(KernelError::MissingParentControlAnchor);
                    };
                    if !pm.contains_key(user) {
                        return Err(KernelError::Unauthorized);
                    }
                }
                // S2: any role downgrade is a permission tightening and MUST seal all prior unsealed phases!
                if self.members.get(user).is_some_and(|old| *old > *role) {
                    seal_old = true;
                }
                next_members.insert(*user, *role);
            }
            DomainControlOp::RemoveMember {
                user,
                seal_prev_phase: _,
                sealed_records,
            } => {
                if *user == self.current_owner {
                    return Err(KernelError::Unauthorized);
                }
                if sealed_records.len() > MAX_INLINE_SEAL_RECORDS {
                    return Err(KernelError::InvalidControlChain);
                }
                next_members.remove(user);
                removed_users.insert(*user);
                if next_designated.is_some_and(|d| d.user == *user) {
                    next_designated = None;
                }
                // S2: removing a member ALWAYS seals all prior unsealed phases so old-phase writes are closed.
                seal_old = true;
                op_sealed_ref = Some(sealed_records.clone());
            }
            DomainControlOp::AdvanceParentAnchor {
                seal_prev_phase,
                sealed_records,
            } => {
                if sealed_records.len() > MAX_INLINE_SEAL_RECORDS {
                    return Err(KernelError::InvalidControlChain);
                }
                if *seal_prev_phase || seal_old {
                    seal_old = true;
                    op_sealed_ref = Some(sealed_records.clone());
                }
            }
            DomainControlOp::SetGroupMember {
                group,
                user,
                present,
            } => {
                let set = self.groups.entry(*group).or_default();
                if *present {
                    set.insert(*user);
                } else {
                    if set.remove(user) {
                        seal_old = true;
                    }
                }
            }
            DomainControlOp::IssueWriteGrant { grant } => {
                self.write_grants.insert(grant.grant_id, grant.clone());
            }
            DomainControlOp::RevokeWriteGrant { grant_id } => {
                if self.write_grants.remove(grant_id).is_some() {
                    seal_old = true;
                }
            }
            DomainControlOp::SetDesignatedSuccessor { successor } => {
                if let Some(dev) = successor {
                    if dev.user == self.current_owner || !next_members.contains_key(&dev.user) {
                        return Err(KernelError::TakeoverUnauthorized);
                    }
                    let succ_user = users.get(&dev.user).ok_or(KernelError::UnknownUser)?;
                    if !succ_user.was_device_ever_authorized(dev.device) {
                        return Err(KernelError::DeviceRetired);
                    }
                }
                next_designated = *successor;
            }
            DomainControlOp::AuthorizeChildTakeover {
                child_domain,
                target_owner_epoch,
                base_control,
                successor,
            } => {
                // Must be a root parent domain; enforces single-seat uniqueness per (child_domain, target_owner_epoch).
                if self.genesis.parent_domain.is_some() || *child_domain == self.genesis.domain {
                    return Err(KernelError::ParentDomainInvalid);
                }
                if *target_owner_epoch == 0 {
                    return Err(KernelError::InvalidControlChain);
                }
                if self
                    .child_takeover_grants
                    .contains_key(&(*child_domain, *target_owner_epoch))
                {
                    return Err(KernelError::TakeoverAlreadyAuthorized);
                }
                if !next_members.contains_key(&successor.user) {
                    return Err(KernelError::TakeoverUnauthorized);
                }
                let succ_user = users.get(&successor.user).ok_or(KernelError::UnknownUser)?;
                if !succ_user.is_device_active(successor.device) {
                    return Err(KernelError::DeviceRetired);
                }
                self.child_takeover_grants.insert(
                    (*child_domain, *target_owner_epoch),
                    ChildTakeoverGrant {
                        grant_control_id: cid,
                        base_control: *base_control,
                        successor: *successor,
                    },
                );
            }
            DomainControlOp::SetDomainRoot { root_object } => {
                self.domain_roots.insert(*root_object);
            }
            DomainControlOp::IssueJoinGrant { grant } => {
                if grant.role == Role::Owner {
                    return Err(KernelError::Unauthorized);
                }
                self.join_grants.insert(
                    grant.grant_id,
                    JoinGrantState {
                        spec: grant.clone(),
                        uses: 0,
                        revoked: false,
                    },
                );
            }
            DomainControlOp::RevokeJoinGrant { grant_id } => {
                let state = self
                    .join_grants
                    .get_mut(grant_id)
                    .ok_or(KernelError::UnknownObject)?;
                state.revoked = true;
            }
            DomainControlOp::AdmitByGrant { grant_id, user } => {
                let state = self
                    .join_grants
                    .get_mut(grant_id)
                    .ok_or(KernelError::Unauthorized)?;
                if state.revoked {
                    return Err(KernelError::Unauthorized);
                }
                match state.spec.audience {
                    GrantAudience::Targeted(expected) if expected != *user || state.uses >= 1 => {
                        return Err(KernelError::Unauthorized);
                    }
                    GrantAudience::Open {
                        max_uses: Some(cap),
                    } if state.uses >= cap => {
                        return Err(KernelError::Unauthorized);
                    }
                    _ => {}
                }
                if *user == self.current_owner {
                    return Err(KernelError::Unauthorized);
                }
                if !state.spec.include_history {
                    seal_old = true;
                }
                state.uses = state.uses.saturating_add(1);
                next_members.insert(*user, state.spec.role);
            }
            DomainControlOp::SetDomainMeta { label, app_tag } => {
                self.label = label.clone();
                self.app_tag = app_tag.clone();
            }
            DomainControlOp::SealHistoryChunk {
                seal_root,
                chunk_index,
                total_chunks,
                records,
            } => {
                if *total_chunks == 0
                    || *total_chunks > MAX_HISTORY_SEAL_CHUNKS
                    || *chunk_index >= *total_chunks
                    || records.len() > MAX_INLINE_SEAL_RECORDS
                {
                    return Err(KernelError::InvalidControlChain);
                }
                self.pending_seal_chunks
                    .entry(*seal_root)
                    .or_default()
                    .insert(*chunk_index, records.as_slice().to_vec());
            }
            DomainControlOp::RotatePhase => {
                seal_old = true;
            }
        }

        if !removed_users.is_empty() {
            self.write_grants
                .retain(|_, g| !removed_users.contains(&g.grantee));
        }
        if let Some(dev) = next_designated
            && !next_members.contains_key(&dev.user)
        {
            next_designated = None;
        }

        if seal_old || record.history_seal.is_some() {
            let resolved =
                self.resolve_history_seal(record.history_seal.as_ref(), op_sealed_ref.as_ref())?;
            self.seal_all_prior_unsealed_phases(&resolved);
        }
        let next_idx = self.control_records.len();
        self.members = next_members;
        self.locked_parent_anchor = next_anchor;
        self.designated_successor = next_designated;
        self.head = cid;
        self.members_by_control.insert(cid, self.members.clone());
        self.parent_anchor_by_control
            .insert(cid, self.locked_parent_anchor);
        self.epoch_by_control.insert(cid, self.owner_epoch);
        self.designated_successor_by_control
            .insert(cid, self.designated_successor);
        self.seq_by_control.insert(cid, next_idx);
        self.control_records.push(record);
        Ok(cid)
    }

    fn apply_claim_takeover(
        &mut self,
        record: DomainControlRecordV1,
        cid: DomainControlId,
        proof: TakeoverProof,
        sealed_records: &CanonicalSet<RecordId>,
        parent: Option<&DomainState>,
    ) -> Result<DomainControlId, KernelError> {
        if self.genesis.parent_domain.is_none() {
            return Err(KernelError::ParentDomainInvalid);
        }
        let Some(parent_state) = parent else {
            return Err(KernelError::MissingParentControlAnchor);
        };
        let Some(new_anchor) = record.parent_control_anchor else {
            return Err(KernelError::ParentDomainInvalid);
        };
        let Some(base_cid) = record.prev else {
            return Err(KernelError::InvalidControlChain);
        };
        let Some(&base_idx) = self.seq_by_control.get(&base_cid) else {
            return Err(KernelError::InvalidControlChain);
        };
        let base_epoch = self.epoch_by_control.get(&base_cid).copied().unwrap_or(0);
        if record.owner_epoch != base_epoch.saturating_add(1)
            || record.seq != (base_idx as u64).saturating_add(1)
        {
            return Err(KernelError::InvalidControlChain);
        }
        // D6c: Deterministic exclusivity between Path A (`DesignatedSuccessor`) and Path B
        // (`ParentArbitration`) for the exact same `owner_epoch`:
        // - If `record.owner_epoch > self.owner_epoch`: normal epoch advance.
        // - If `record.owner_epoch == self.owner_epoch`: `ParentArbitration` deterministically
        //   supersedes `DesignatedSuccessor` regardless of arrival order; never the reverse!
        let superseding_designated_same_epoch = record.owner_epoch == self.owner_epoch
            && self.last_takeover_proof == Some(TakeoverProof::DesignatedSuccessor)
            && matches!(proof, TakeoverProof::ParentArbitration { .. });
        if record.owner_epoch <= self.owner_epoch && !superseding_designated_same_epoch {
            return Err(KernelError::InvalidControlChain);
        }
        let Some(base_anchor) = self
            .parent_anchor_by_control
            .get(&base_cid)
            .copied()
            .flatten()
        else {
            return Err(KernelError::ParentDomainInvalid);
        };
        let Some(base_members) = self.members_by_control.get(&base_cid).cloned() else {
            return Err(KernelError::InvalidControlChain);
        };
        let Some(base_owner) = base_members
            .iter()
            .find_map(|(&u, &r)| (r == Role::Owner).then_some(u))
        else {
            return Err(KernelError::InvalidControlChain);
        };

        // Anti-hijack check 1: Old Owner MUST have lost continuous parent membership over (base_anchor, new_anchor].
        let old_owner_still_ok =
            parent_state.is_continuously_member_in_interval(base_owner, base_anchor, new_anchor)?;
        if old_owner_still_ok {
            return Err(KernelError::TakeoverOwnerStillActive);
        }

        // Anti-hijack check 2: Claiming successor MUST ALREADY be an existing child member at `base_cid`
        // AND continuously a member of parent over `(base_anchor, new_anchor]`.
        if !base_members.contains_key(&record.author.user) {
            return Err(KernelError::TakeoverUnauthorized);
        }
        let successor_parent_ok = parent_state.is_continuously_member_in_interval(
            record.author.user,
            base_anchor,
            new_anchor,
        )?;
        if !successor_parent_ok {
            return Err(KernelError::TakeoverUnauthorized);
        }

        // Single-seat exact `DeviceRef` proof verification.
        match proof {
            TakeoverProof::DesignatedSuccessor => {
                let expected = self
                    .designated_successor_by_control
                    .get(&base_cid)
                    .copied()
                    .flatten();
                if expected != Some(record.author) {
                    return Err(KernelError::TakeoverUnauthorized);
                }
            }
            TakeoverProof::ParentArbitration {
                parent_grant_control,
            } => {
                let Some(grant) = parent_state
                    .child_takeover_grants
                    .get(&(self.genesis.domain, record.owner_epoch))
                else {
                    return Err(KernelError::TakeoverUnauthorized);
                };
                if grant.grant_control_id != parent_grant_control
                    || grant.base_control != base_cid
                    || grant.successor != record.author
                {
                    return Err(KernelError::TakeoverUnauthorized);
                }
                let Some(&grant_seq) = parent_state.seq_by_control.get(&parent_grant_control)
                else {
                    return Err(KernelError::MissingParentControlAnchor);
                };
                let Some(&anchor_seq) = parent_state.seq_by_control.get(&new_anchor) else {
                    return Err(KernelError::MissingParentControlAnchor);
                };
                if grant_seq > anchor_seq {
                    return Err(KernelError::TakeoverUnauthorized);
                }
            }
        }

        // Resolve and verify bounded inline or chunked HistorySeal BEFORE mutating state (D3).
        let seal_set =
            self.resolve_history_seal(record.history_seal.as_ref(), Some(sealed_records))?;

        // Deterministically truncate any unsynced old-epoch orphan suffix after `base_cid`
        // (sealing orphaned phases as empty so orphaned writes are ClosedPhase across all nodes).
        if base_idx + 1 < self.control_records.len() {
            for orphan in &self.control_records[base_idx + 1..] {
                let ocid = orphan.control_id();
                self.seq_by_control.remove(&ocid);
                self.sealed_phases.insert(ocid, BTreeSet::new());
            }
            self.control_records.truncate(base_idx + 1);
        }

        // S2: Seal ALL prior unsealed phases `<= base_cid` with the verified HistorySeal set.
        self.seal_all_prior_unsealed_phases(&seal_set);

        // Compute surviving members: strip old owner and anyone not continuously in parent over (base_anchor, new_anchor].
        let mut next_members = BTreeMap::new();
        for (u, role) in base_members {
            if parent_state.is_continuously_member_in_interval(u, base_anchor, new_anchor)? {
                let mapped = if u == record.author.user {
                    Role::Owner
                } else if role == Role::Owner {
                    Role::Editor
                } else {
                    role
                };
                next_members.insert(u, mapped);
            }
        }
        next_members.insert(record.author.user, Role::Owner);

        let next_idx = self.control_records.len();
        self.current_owner = record.author.user;
        self.owner_epoch = record.owner_epoch;
        self.last_takeover_proof = Some(proof);
        self.frozen = false;
        self.designated_successor = None;
        self.locked_parent_anchor = Some(new_anchor);
        self.members = next_members;
        self.head = cid;
        self.members_by_control.insert(cid, self.members.clone());
        self.parent_anchor_by_control.insert(cid, Some(new_anchor));
        self.epoch_by_control.insert(cid, self.owner_epoch);
        self.designated_successor_by_control.insert(cid, None);
        self.seq_by_control.insert(cid, next_idx);
        self.control_records.push(record);
        Ok(cid)
    }
}
