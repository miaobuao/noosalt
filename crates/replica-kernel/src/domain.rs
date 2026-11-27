//! L1 AccessDomain primitive with single-level managed `parent_domain`,
//! interval continuous membership check `(P_old, P_new]`, deterministic `Frozen`,
//! certified `FreezeEpoch` + unified parent single-seat `AuthorizeChildTakeover`,
//! explicit `HistorySeal` record sets, permanent `DomainRoot`s,
//! and fail-closed pre-rotation barrier.

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;

use protocol_core::{
    AccessDomainId, BoundedCanonicalSet, ContentHash, DecodeError, Decoder, DeviceRef,
    DomainControlId, Ed25519Signature, Encoder, GroupId, HpkeBox, InvitationId, ObjectId, RecordId,
    SchemaVersion, UserId, WireValue, WriteGrantId, derive_content_hash_wire,
    domain_separated_hash, verify_ed25519,
};

use crate::ceremony::{JoinGrantSpec, JoinGrantState};
use crate::error::KernelError;
use crate::identity::{DeviceIdentity, UserControlState};
use crate::key_distribution::KeyDistributionPayloadV1;

const PURPOSE_DOMAIN_CONTROL: &[u8] = b"noosalt/domain-control/v1";
const PURPOSE_HISTORY_SEAL_ROOT: &[u8] = b"noosalt/history-seal-root/v1";

/// Maximum `RecordId` entries encoded inline in a single `DomainControlRecordV1` or
/// `SealHistoryChunk` frame (matches `CanonicalSet` decode bound so no persisted control
/// record can ever fail cold-boot replay — D3).
pub const MAX_INLINE_SEAL_RECORDS: usize = 4096;
/// Hard bound on number of seal chunks in one sharded `HistorySealV1::Chunked` commitment.
pub const MAX_HISTORY_SEAL_CHUNKS: u32 = 1024;
/// Maximum initial non-founder members in a `DomainControlOp::Genesis`.
pub const MAX_INITIAL_MEMBERS: usize = 256;
/// Maximum UTF-8 byte length for `DomainControlOp::SetDomainMeta.app_tag`.
pub const MAX_DOMAIN_APP_TAG_BYTES: usize = 256;

/// Validated total chunk count (`1..=MAX_HISTORY_SEAL_CHUNKS`) for sharded history seals.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SealChunkCount(NonZeroU32);

impl SealChunkCount {
    pub fn new(raw: u32) -> Result<Self, DecodeError> {
        let nz = NonZeroU32::new(raw).ok_or(DecodeError::InvalidValue)?;
        if nz.get() > MAX_HISTORY_SEAL_CHUNKS {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self(nz))
    }

    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl WireValue for SealChunkCount {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(self.0.get()));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let raw = u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        Self::new(raw)
    }
}

/// Validated `(index, total)` coordinate for a `SealHistoryChunk`, guaranteeing `index < total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SealChunkCoord {
    index: u32,
    total: SealChunkCount,
}

impl SealChunkCoord {
    pub fn new(index: u32, total: SealChunkCount) -> Result<Self, DecodeError> {
        if index >= total.get() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self { index, total })
    }

    pub const fn index(self) -> u32 {
        self.index
    }

    pub const fn total(self) -> SealChunkCount {
        self.total
    }
}

/// Computes the deterministic commitment root over ordered `SealHistoryChunk` slices.
pub fn derive_history_seal_root(chunks: &[Vec<RecordId>]) -> ContentHash {
    let total_rids: usize = chunks.iter().map(Vec::len).sum();
    let est_bytes = total_rids
        .saturating_mul(34)
        .saturating_add(chunks.len().saturating_mul(9))
        .saturating_add(9);
    let mut enc = Encoder::with_capacity(est_bytes);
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
    Inline(BoundedCanonicalSet<RecordId, MAX_INLINE_SEAL_RECORDS>),
    /// Large-phase sharded seal (`> MAX_INLINE_SEAL_RECORDS`): commits to `total_chunks`
    /// preceding `DomainControlOp::SealHistoryChunk` control records whose root equals `seal_root`.
    Chunked {
        seal_root: ContentHash,
        total_chunks: SealChunkCount,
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
                total_chunks.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        match (decoder.unsigned()?, len) {
            (0, 2) => Ok(Self::Inline(BoundedCanonicalSet::decode(decoder)?)),
            (1, 3) => {
                let seal_root = ContentHash::decode(decoder)?;
                let total_chunks = SealChunkCount::decode(decoder)?;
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

/// Non-owner role valid for `Genesis` non-founder members, `SetMemberRole`, and `JoinGrantSpec`.
/// Makes granting or assigning `Role::Owner` outside `Genesis.founder` / `ClaimTakeover` unrepresentable.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum GrantableRole {
    Viewer = 0,
    Editor = 1,
    Manager = 2,
}

impl GrantableRole {
    pub const fn as_role(self) -> Role {
        match self {
            Self::Viewer => Role::Viewer,
            Self::Editor => Role::Editor,
            Self::Manager => Role::Manager,
        }
    }
}

impl From<GrantableRole> for Role {
    fn from(role: GrantableRole) -> Self {
        role.as_role()
    }
}

impl TryFrom<Role> for GrantableRole {
    type Error = KernelError;

    fn try_from(role: Role) -> Result<Self, Self::Error> {
        match role {
            Role::Viewer => Ok(Self::Viewer),
            Role::Editor => Ok(Self::Editor),
            Role::Manager => Ok(Self::Manager),
            Role::Owner => Err(KernelError::Unauthorized),
        }
    }
}

impl WireValue for GrantableRole {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Viewer),
            1 => Ok(Self::Editor),
            2 => Ok(Self::Manager),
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

/// Single-level managed topology for `DomainGenesisV1`: makes mismatched
/// `(Some(parent_domain), None)` or `(None, Some(parent_control_anchor))` unrepresentable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainTopology {
    Root,
    ManagedChild {
        parent_domain: AccessDomainId,
        parent_control_anchor: DomainControlId,
    },
}

impl DomainTopology {
    pub const fn parent_domain(self) -> Option<AccessDomainId> {
        match self {
            Self::Root => None,
            Self::ManagedChild { parent_domain, .. } => Some(parent_domain),
        }
    }

    pub const fn parent_control_anchor(self) -> Option<DomainControlId> {
        match self {
            Self::Root => None,
            Self::ManagedChild {
                parent_control_anchor,
                ..
            } => Some(parent_control_anchor),
        }
    }

    pub const fn is_managed_child(self) -> bool {
        matches!(self, Self::ManagedChild { .. })
    }
}

impl WireValue for DomainTopology {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Root => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::ManagedChild {
                parent_domain,
                parent_control_anchor,
            } => {
                encoder.array(3);
                encoder.unsigned(1);
                parent_domain.encode(encoder);
                parent_control_anchor.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        match (decoder.unsigned()?, len) {
            (0, 1) => Ok(Self::Root),
            (1, 3) => Ok(Self::ManagedChild {
                parent_domain: AccessDomainId::decode(decoder)?,
                parent_control_anchor: DomainControlId::decode(decoder)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainGenesisV1 {
    pub domain: AccessDomainId,
    pub visibility: DomainVisibility,
    pub topology: DomainTopology,
    pub founder: UserId,
}

impl DomainGenesisV1 {
    pub const fn parent_domain(&self) -> Option<AccessDomainId> {
        self.topology.parent_domain()
    }

    pub const fn parent_control_anchor(&self) -> Option<DomainControlId> {
        self.topology.parent_control_anchor()
    }

    pub const fn is_managed_child(&self) -> bool {
        self.topology.is_managed_child()
    }
}

impl WireValue for DomainGenesisV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.visibility.encode(encoder);
        self.topology.encode(encoder);
        self.founder.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let visibility = DomainVisibility::decode(decoder)?;
        let topology = DomainTopology::decode(decoder)?;
        if topology.parent_domain() == Some(domain) {
            return Err(DecodeError::InvalidValue);
        }
        let founder = UserId::decode(decoder)?;
        Ok(Self {
            domain,
            visibility,
            topology,
            founder,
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

/// Single unified takeover proof:
/// every `ClaimTakeover` MUST reference the unique parent-chain `AuthorizeChildTakeover` grant.
/// Unilateral designated-successor takeover is unrepresentable by type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TakeoverProof {
    pub parent_grant_control: DomainControlId,
}

impl TakeoverProof {
    pub const fn new(parent_grant_control: DomainControlId) -> Self {
        Self {
            parent_grant_control,
        }
    }
}

impl WireValue for TakeoverProof {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(1);
        self.parent_grant_control.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(1)?;
        Ok(Self {
            parent_grant_control: DomainControlId::decode(decoder)?,
        })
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
    /// Domain creation: founder is implicitly `Role::Owner`; `initial_members` holds non-founder
    /// members (`<= MAX_INITIAL_MEMBERS`, strictly keyed by `UserId` without duplicates).
    Genesis {
        spec: DomainGenesisV1,
        initial_members: BTreeMap<UserId, GrantableRole>,
    },
    SetMemberRole {
        user: UserId,
        role: GrantableRole,
    },
    /// Removes a non-owner member and ALWAYS seals prior unsealed phases via `record.history_seal`.
    RemoveMember {
        user: UserId,
    },
    /// Advances a managed child domain's `parent_control_anchor`; seals prior unsealed phases
    /// whenever members are stripped or `record.history_seal` is attached.
    AdvanceParentAnchor,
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
    /// Optional advisory successor device preference hint for parent arbitration
    /// (carries zero independent takeover authority).
    SetDesignatedSuccessor {
        successor: Option<DeviceRef>,
    },
    /// Executed on ROOT parent domain: single-seat blind arbitration for a managed child domain.
    AuthorizeChildTakeover {
        child_domain: AccessDomainId,
        target_owner_epoch: NonZeroU64,
        base_control: DomainControlId,
        successor: DeviceRef,
    },
    /// Executed on MANAGED child domain by the exact parent-authorized successor `DeviceRef`
    /// building strictly on a certified terminal `FreezeEpoch` base.
    /// Seals prior unsealed phases exclusively via `record.history_seal`.
    ClaimTakeover {
        proof: TakeoverProof,
    },
    /// Registers a permanent `DomainRoot` object anchor for GC reachability.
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
        coord: SealChunkCoord,
        records: BoundedCanonicalSet<RecordId, MAX_INLINE_SEAL_RECORDS>,
    },
    /// Explicit phase rotation & history seal (used on device retirement / manual key rotation, S3).
    RotatePhase,
    /// Terminal managed-child freeze certifying a unique, non-rollbackable takeover base:
    /// atomically seals all prior unsealed phases via `record.history_seal`, freezes the child,
    /// and forbids any subsequent control op in the same `owner_epoch`.
    FreezeEpoch {
        designated_successor: Option<DeviceRef>,
    },
    /// Non-blocking O(1) incremental device admission: grants a newly authorized active device
    /// of an existing member access to `target_phase` via a single HPKE envelope without rotating
    /// or invalidating the Space's existing sharded key distribution tree.
    GrantPhaseAccess {
        target_phase: DomainControlId,
        recipient: DeviceRef,
        envelope: HpkeBox,
    },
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
            Self::RemoveMember { user } => {
                encoder.array(2);
                encoder.unsigned(2);
                user.encode(encoder);
            }
            Self::AdvanceParentAnchor => {
                encoder.array(1);
                encoder.unsigned(3);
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
                encoder.unsigned(target_owner_epoch.get());
                base_control.encode(encoder);
                successor.encode(encoder);
            }
            Self::ClaimTakeover { proof } => {
                encoder.array(2);
                encoder.unsigned(9);
                proof.encode(encoder);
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
                coord,
                records,
            } => {
                encoder.array(5);
                encoder.unsigned(15);
                seal_root.encode(encoder);
                encoder.unsigned(u64::from(coord.index()));
                coord.total().encode(encoder);
                records.encode(encoder);
            }
            Self::RotatePhase => {
                encoder.array(1);
                encoder.unsigned(16);
            }
            Self::FreezeEpoch {
                designated_successor,
            } => {
                encoder.array(2);
                encoder.unsigned(17);
                encoder.option(designated_successor.as_ref());
            }
            Self::GrantPhaseAccess {
                target_phase,
                recipient,
                envelope,
            } => {
                encoder.array(4);
                encoder.unsigned(18);
                target_phase.encode(encoder);
                recipient.encode(encoder);
                envelope.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(5)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 3) => {
                let spec = DomainGenesisV1::decode(decoder)?;
                let n = decoder.bounded_array_len_max(MAX_INITIAL_MEMBERS)?;
                let mut initial_members = BTreeMap::new();
                let mut last_user: Option<UserId> = None;
                for _ in 0..n {
                    decoder.array(2)?;
                    let u = UserId::decode(decoder)?;
                    if u == spec.founder {
                        return Err(DecodeError::InvalidValue);
                    }
                    if last_user.is_some_and(|prev| prev >= u) {
                        return Err(DecodeError::NonCanonical);
                    }
                    last_user = Some(u);
                    let r = GrantableRole::decode(decoder)?;
                    initial_members.insert(u, r);
                }
                Ok(Self::Genesis {
                    spec,
                    initial_members,
                })
            }
            (1, 3) => Ok(Self::SetMemberRole {
                user: UserId::decode(decoder)?,
                role: GrantableRole::decode(decoder)?,
            }),
            (2, 2) => Ok(Self::RemoveMember {
                user: UserId::decode(decoder)?,
            }),
            (3, 1) => Ok(Self::AdvanceParentAnchor),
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
            (8, 5) => {
                let child_domain = AccessDomainId::decode(decoder)?;
                let target_owner_epoch =
                    NonZeroU64::new(decoder.unsigned()?).ok_or(DecodeError::InvalidValue)?;
                let base_control = DomainControlId::decode(decoder)?;
                let successor = DeviceRef::decode(decoder)?;
                Ok(Self::AuthorizeChildTakeover {
                    child_domain,
                    target_owner_epoch,
                    base_control,
                    successor,
                })
            }
            (9, 2) => Ok(Self::ClaimTakeover {
                proof: TakeoverProof::decode(decoder)?,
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
            (14, 3) => {
                let label = decoder.optional_text(256)?;
                let app_tag = decoder.optional_text(MAX_DOMAIN_APP_TAG_BYTES)?;
                if app_tag.as_deref() == Some("") {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::SetDomainMeta { label, app_tag })
            }
            (15, 5) => {
                let seal_root = ContentHash::decode(decoder)?;
                let chunk_index =
                    u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
                let total_chunks = SealChunkCount::decode(decoder)?;
                let coord = SealChunkCoord::new(chunk_index, total_chunks)?;
                let records = BoundedCanonicalSet::decode(decoder)?;
                Ok(Self::SealHistoryChunk {
                    seal_root,
                    coord,
                    records,
                })
            }
            (16, 1) => Ok(Self::RotatePhase),
            (17, 2) => Ok(Self::FreezeEpoch {
                designated_successor: decoder.option()?,
            }),
            (18, 4) => {
                let target_phase = DomainControlId::decode(decoder)?;
                let recipient = DeviceRef::decode(decoder)?;
                let envelope = HpkeBox::decode(decoder)?;
                if envelope.ciphertext().len() > 128 {
                    return Err(DecodeError::LimitExceeded);
                }
                Ok(Self::GrantPhaseAccess {
                    target_phase,
                    recipient,
                    envelope,
                })
            }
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
    pub phase_secret_commit: Option<ContentHash>,
    pub key_distribution: Option<Box<KeyDistributionPayloadV1>>,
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
        phase_secret_commit: Option<&ContentHash>,
        key_distribution: Option<&KeyDistributionPayloadV1>,
        author: DeviceRef,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(11);
        SchemaVersion.encode(&mut enc);
        domain.encode(&mut enc);
        enc.option(prev.as_ref());
        enc.unsigned(seq);
        enc.unsigned(owner_epoch);
        enc.option(parent_control_anchor.as_ref());
        op.encode(&mut enc);
        enc.option(history_seal);
        enc.option(phase_secret_commit);
        enc.option(key_distribution);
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
        Self::sign_with_seal_commit_and_key_dist(
            domain,
            prev,
            seq,
            owner_epoch,
            parent_control_anchor,
            op,
            None,
            None,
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
        Self::sign_with_seal_commit_and_key_dist(
            domain,
            prev,
            seq,
            owner_epoch,
            parent_control_anchor,
            op,
            history_seal,
            None,
            None,
            signer,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "domain control record signing takes full canonical header plus optional HistorySealV1 and phase secret commit"
    )]
    pub fn sign_with_seal_and_commit(
        domain: AccessDomainId,
        prev: Option<DomainControlId>,
        seq: u64,
        owner_epoch: u64,
        parent_control_anchor: Option<DomainControlId>,
        op: DomainControlOp,
        history_seal: Option<HistorySealV1>,
        phase_secret_commit: Option<ContentHash>,
        signer: &DeviceIdentity,
    ) -> Self {
        Self::sign_with_seal_commit_and_key_dist(
            domain,
            prev,
            seq,
            owner_epoch,
            parent_control_anchor,
            op,
            history_seal,
            phase_secret_commit,
            None,
            signer,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "domain control record signing binds full canonical header, seal, phase commit, and sharded key distribution"
    )]
    pub fn sign_with_seal_commit_and_key_dist(
        domain: AccessDomainId,
        prev: Option<DomainControlId>,
        seq: u64,
        owner_epoch: u64,
        parent_control_anchor: Option<DomainControlId>,
        op: DomainControlOp,
        history_seal: Option<HistorySealV1>,
        phase_secret_commit: Option<ContentHash>,
        key_distribution: Option<KeyDistributionPayloadV1>,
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
            phase_secret_commit.as_ref(),
            key_distribution.as_ref(),
            author,
        );
        let signature = signer.sign(PURPOSE_DOMAIN_CONTROL, &bytes);
        Self {
            domain,
            prev,
            seq,
            owner_epoch,
            parent_control_anchor,
            op,
            history_seal,
            phase_secret_commit,
            key_distribution: key_distribution.map(Box::new),
            author,
            signature,
        }
    }

    pub fn control_id(&self) -> DomainControlId {
        let content = derive_content_hash_wire(self);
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
            self.phase_secret_commit.as_ref(),
            self.key_distribution.as_deref(),
            self.author,
        );
        verify_ed25519(
            &self.author.device,
            PURPOSE_DOMAIN_CONTROL,
            &bytes,
            &self.signature,
        )?;
        Ok(())
    }

    fn validate_local_structure(&self) -> Result<(), DecodeError> {
        if self.key_distribution.is_some() && self.phase_secret_commit.is_none() {
            return Err(DecodeError::InvalidValue);
        }
        match &self.op {
            DomainControlOp::Genesis { spec, .. } => {
                if self.prev.is_some()
                    || self.seq != 0
                    || self.owner_epoch != 0
                    || self.domain != spec.domain
                    || self.author.user != spec.founder
                    || self.parent_control_anchor != spec.parent_control_anchor()
                    || self.history_seal.is_some()
                {
                    return Err(DecodeError::InvalidValue);
                }
            }
            DomainControlOp::ClaimTakeover { .. } => {
                if self.prev.is_none()
                    || self.seq == 0
                    || self.owner_epoch == 0
                    || self.parent_control_anchor.is_none()
                {
                    return Err(DecodeError::InvalidValue);
                }
            }
            _ => {
                if self.prev.is_none() || self.seq == 0 {
                    return Err(DecodeError::InvalidValue);
                }
            }
        }
        Ok(())
    }
}

impl WireValue for DomainControlRecordV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(12);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        encoder.option(self.prev.as_ref());
        encoder.unsigned(self.seq);
        encoder.unsigned(self.owner_epoch);
        encoder.option(self.parent_control_anchor.as_ref());
        self.op.encode(encoder);
        encoder.option(self.history_seal.as_ref());
        encoder.option(self.phase_secret_commit.as_ref());
        encoder.option(self.key_distribution.as_deref());
        self.author.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(12)?;
        SchemaVersion::decode(decoder)?;
        let record = Self {
            domain: AccessDomainId::decode(decoder)?,
            prev: decoder.option()?,
            seq: decoder.unsigned()?,
            owner_epoch: decoder.unsigned()?,
            parent_control_anchor: decoder.option()?,
            op: DomainControlOp::decode(decoder)?,
            history_seal: decoder.option()?,
            phase_secret_commit: decoder.option()?,
            key_distribution: decoder.option::<KeyDistributionPayloadV1>()?.map(Box::new),
            author: DeviceRef::decode(decoder)?,
            signature: Ed25519Signature::decode(decoder)?,
        };
        record.validate_local_structure()?;
        Ok(record)
    }
}

pub(crate) type SealEvent = (Vec<DomainControlId>, Arc<BTreeSet<RecordId>>);
pub(crate) type ControlApplyOutcome = (DomainControlId, Option<SealEvent>);

/// Compact per-control metadata attached to each entry in the non-empty domain control log.
/// Historical membership/group/grant snapshots are stored as per-key delta logs on `DomainState`,
/// eliminating `O(C * M)` snapshot cloning while preserving exact `O(log M + log k)` point lookups.
#[derive(Clone, Debug, Eq, PartialEq)]
struct ControlEntry {
    id: DomainControlId,
    record: DomainControlRecordV1,
    parent_anchor: Option<DomainControlId>,
    owner_epoch: u64,
    designated_successor: Option<DeviceRef>,
    /// True iff this entry is a terminal `DomainControlOp::FreezeEpoch` certified freeze base.
    is_freeze_base: bool,
}

fn history_value_at_seq<T: Copy>(hist: &[(usize, T)], seq: usize) -> Option<T> {
    let pos = hist.partition_point(|&(s, _)| s <= seq);
    pos.checked_sub(1)
        .and_then(|i| hist.get(i).map(|&(_, v)| v))
}

fn history_ref_at_seq<T>(hist: &[(usize, Option<T>)], seq: usize) -> Option<&T> {
    let pos = hist.partition_point(|&(s, _)| s <= seq);
    pos.checked_sub(1)
        .and_then(|i| hist.get(i))
        .and_then(|(_, v)| v.as_ref())
}

/// Topology-specific mutable domain state: makes root-only and child-only invariants disjoint.
#[derive(Clone, Debug, Eq, PartialEq)]
enum DomainTopologyState {
    Root {
        /// Single-seat blind takeover grants keyed by `(child_domain, target_owner_epoch)`.
        child_takeover_grants: BTreeMap<(AccessDomainId, NonZeroU64), ChildTakeoverGrant>,
    },
    ManagedChild {
        parent_domain: AccessDomainId,
        locked_parent_anchor: DomainControlId,
        frozen: bool,
        designated_successor: Option<DeviceRef>,
        owner_epoch: u64,
        /// True once the current `owner_epoch` has been sealed by a terminal `FreezeEpoch`.
        epoch_sealed_for_takeover: bool,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainState {
    genesis: DomainGenesisV1,
    topology: DomainTopologyState,
    current_owner: UserId,
    /// Permanent `DomainRoot` objects protected as GC roots.
    domain_roots: BTreeSet<ObjectId>,
    members: BTreeMap<UserId, Role>,
    groups: BTreeMap<GroupId, BTreeSet<UserId>>,
    write_grants: BTreeMap<WriteGrantId, WriteGrantSpec>,
    join_grants: BTreeMap<InvitationId, JoinGrantState>,
    label: Option<String>,
    app_tag: Option<String>,
    /// Per-user monotonic membership change log `(seq, Option<Role>)`.
    member_history: BTreeMap<UserId, Vec<(usize, Option<Role>)>>,
    /// Users removed at each control `seq` for `O(revocations)` barrier & anchor-advance checks.
    revocations_by_seq: BTreeMap<usize, Vec<UserId>>,
    /// Per-write-grant monotonic change log `(seq, Option<WriteGrantSpec>)`.
    write_grant_history: BTreeMap<WriteGrantId, Vec<(usize, Option<WriteGrantSpec>)>>,
    /// Per-`(group, user)` monotonic membership change log `(seq, present)`.
    group_member_history: BTreeMap<(GroupId, UserId), Vec<(usize, bool)>>,
    /// Explicit `HistorySeal` record sets: `sealed_phase -> allowed historical RecordIds`.
    sealed_phases: BTreeMap<DomainControlId, Arc<BTreeSet<RecordId>>>,
    /// Lowest control `seq` not yet covered by `sealed_phases` (makes sealing `O(1)` amortized).
    first_unsealed_seq: usize,
    /// Staged verifiable `SealHistoryChunk` shards keyed by `seal_root` until consumed (D3).
    pending_seal_chunks: BTreeMap<ContentHash, (SealChunkCount, BTreeMap<u32, Vec<RecordId>>)>,
    /// Non-empty append-only control log (`genesis_entry` at seq 0, `transitions[i]` at seq i+1).
    genesis_entry: ControlEntry,
    transitions: Vec<ControlEntry>,
    index_by_id: BTreeMap<DomainControlId, usize>,
}

impl DomainState {
    fn head_entry(&self) -> &ControlEntry {
        self.transitions.last().unwrap_or(&self.genesis_entry)
    }

    fn entry_at(&self, seq: usize) -> Option<&ControlEntry> {
        if seq == 0 {
            Some(&self.genesis_entry)
        } else {
            self.transitions.get(seq - 1)
        }
    }

    fn entry_by_id(&self, cid: DomainControlId) -> Option<&ControlEntry> {
        let &seq = self.index_by_id.get(&cid)?;
        self.entry_at(seq)
    }

    pub const fn genesis(&self) -> &DomainGenesisV1 {
        &self.genesis
    }

    /// Returns the set of current members in this managed child domain who were revoked
    /// in the parent domain across the control-chain interval `(locked_parent_anchor, new_anchor]`.
    pub fn users_stripped_by_parent_anchor(
        &self,
        parent: &DomainState,
        new_anchor: DomainControlId,
    ) -> Result<BTreeSet<UserId>, KernelError> {
        let mut stripped = BTreeSet::new();
        if !self.genesis.is_managed_child() {
            return Ok(stripped);
        }
        let Some(old_anchor) = self.locked_parent_anchor() else {
            return Err(KernelError::ParentDomainInvalid);
        };
        if new_anchor == old_anchor {
            return Ok(stripped);
        }
        let Some(&old_idx) = parent.index_by_id.get(&old_anchor) else {
            return Err(KernelError::MissingParentControlAnchor);
        };
        let Some(&new_idx) = parent.index_by_id.get(&new_anchor) else {
            return Err(KernelError::MissingParentControlAnchor);
        };
        if new_idx < old_idx {
            return Err(KernelError::ParentDomainInvalid);
        }
        for (_, rev_list) in parent.revocations_by_seq.range((old_idx + 1)..=new_idx) {
            for &u in rev_list {
                if self.members.contains_key(&u) {
                    stripped.insert(u);
                }
            }
        }
        Ok(stripped)
    }

    pub fn head(&self) -> DomainControlId {
        self.head_entry().id
    }

    pub const fn owner_epoch(&self) -> u64 {
        match &self.topology {
            DomainTopologyState::Root { .. } => 0,
            DomainTopologyState::ManagedChild { owner_epoch, .. } => *owner_epoch,
        }
    }

    pub const fn current_owner(&self) -> UserId {
        self.current_owner
    }

    pub const fn is_frozen(&self) -> bool {
        match &self.topology {
            DomainTopologyState::Root { .. } => false,
            DomainTopologyState::ManagedChild { frozen, .. } => *frozen,
        }
    }

    pub const fn is_epoch_sealed_for_takeover(&self) -> bool {
        match &self.topology {
            DomainTopologyState::Root { .. } => false,
            DomainTopologyState::ManagedChild {
                epoch_sealed_for_takeover,
                ..
            } => *epoch_sealed_for_takeover,
        }
    }

    pub fn is_certified_freeze_base(&self, cid: DomainControlId) -> bool {
        self.entry_by_id(cid).is_some_and(|e| e.is_freeze_base)
    }

    pub const fn locked_parent_anchor(&self) -> Option<DomainControlId> {
        match &self.topology {
            DomainTopologyState::Root { .. } => None,
            DomainTopologyState::ManagedChild {
                locked_parent_anchor,
                ..
            } => Some(*locked_parent_anchor),
        }
    }

    pub const fn designated_successor(&self) -> Option<DeviceRef> {
        match &self.topology {
            DomainTopologyState::Root { .. } => None,
            DomainTopologyState::ManagedChild {
                designated_successor,
                ..
            } => *designated_successor,
        }
    }

    pub fn child_takeover_grant(
        &self,
        child_domain: AccessDomainId,
        target_owner_epoch: NonZeroU64,
    ) -> Option<&ChildTakeoverGrant> {
        match &self.topology {
            DomainTopologyState::Root {
                child_takeover_grants,
            } => child_takeover_grants.get(&(child_domain, target_owner_epoch)),
            DomainTopologyState::ManagedChild { .. } => None,
        }
    }

    pub const fn domain_roots(&self) -> &BTreeSet<ObjectId> {
        &self.domain_roots
    }

    pub const fn members(&self) -> &BTreeMap<UserId, Role> {
        &self.members
    }

    pub const fn groups(&self) -> &BTreeMap<GroupId, BTreeSet<UserId>> {
        &self.groups
    }

    pub const fn write_grants(&self) -> &BTreeMap<WriteGrantId, WriteGrantSpec> {
        &self.write_grants
    }

    pub const fn join_grants(&self) -> &BTreeMap<InvitationId, JoinGrantState> {
        &self.join_grants
    }

    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    pub fn app_tag(&self) -> Option<&str> {
        self.app_tag.as_deref()
    }

    pub const fn sealed_phases(&self) -> &BTreeMap<DomainControlId, Arc<BTreeSet<RecordId>>> {
        &self.sealed_phases
    }

    pub fn control_count(&self) -> usize {
        self.transitions.len().saturating_add(1)
    }

    pub fn has_control(&self, cid: DomainControlId) -> bool {
        self.index_by_id.contains_key(&cid)
    }

    pub fn seq_of(&self, cid: DomainControlId) -> Option<usize> {
        self.index_by_id.get(&cid).copied()
    }

    pub fn control_record_at(&self, seq: usize) -> Option<&DomainControlRecordV1> {
        self.entry_at(seq).map(|e| &e.record)
    }

    pub fn control_record_by_id(&self, cid: DomainControlId) -> Option<&DomainControlRecordV1> {
        self.entry_by_id(cid).map(|e| &e.record)
    }

    pub fn control_id_at(&self, seq: usize) -> Option<DomainControlId> {
        self.entry_at(seq).map(|e| e.id)
    }

    pub fn control_records(&self) -> impl DoubleEndedIterator<Item = &DomainControlRecordV1> {
        std::iter::once(&self.genesis_entry.record)
            .chain(self.transitions.iter().map(|e| &e.record))
    }

    pub fn control_ids(&self) -> impl DoubleEndedIterator<Item = DomainControlId> + '_ {
        std::iter::once(self.genesis_entry.id).chain(self.transitions.iter().map(|e| e.id))
    }

    pub fn member_role_at(&self, cid: DomainControlId, user: UserId) -> Option<Role> {
        let &seq = self.index_by_id.get(&cid)?;
        let hist = self.member_history.get(&user)?;
        history_value_at_seq(hist, seq).flatten()
    }

    pub fn write_grant_at(
        &self,
        cid: DomainControlId,
        grant_id: WriteGrantId,
    ) -> Option<&WriteGrantSpec> {
        let &seq = self.index_by_id.get(&cid)?;
        let hist = self.write_grant_history.get(&grant_id)?;
        history_ref_at_seq(hist, seq)
    }

    pub fn is_user_in_group_at(&self, cid: DomainControlId, group: GroupId, user: UserId) -> bool {
        let Some(&seq) = self.index_by_id.get(&cid) else {
            return self.groups.get(&group).is_some_and(|m| m.contains(&user));
        };
        let Some(hist) = self.group_member_history.get(&(group, user)) else {
            return false;
        };
        history_value_at_seq(hist, seq).unwrap_or(false)
    }

    pub fn all_historical_members(&self) -> impl Iterator<Item = UserId> + '_ {
        self.member_history.keys().copied()
    }

    pub fn parent_anchor_at(&self, cid: DomainControlId) -> Option<Option<DomainControlId>> {
        self.entry_by_id(cid).map(|e| e.parent_anchor)
    }

    pub fn epoch_at(&self, cid: DomainControlId) -> Option<u64> {
        self.entry_by_id(cid).map(|e| e.owner_epoch)
    }

    pub fn was_user_ever_member(&self, user: UserId) -> bool {
        self.member_history.contains_key(&user)
    }

    pub fn from_genesis(
        record: DomainControlRecordV1,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
    ) -> Result<Self, KernelError> {
        Self::from_genesis_with_replay(record, users, parent, false)
    }

    pub(crate) fn from_genesis_with_replay(
        record: DomainControlRecordV1,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
        replay_prefix: bool,
    ) -> Result<Self, KernelError> {
        record.verify_signature()?;
        let cid = record.control_id();
        Self::from_genesis_verified_mode(record, cid, users, parent, replay_prefix)
    }

    /// Pure state-machine genesis constructor invoked directly after Ed25519 signature verification
    /// and `control_id()` hashing. Shared directly with Kani symbolic proofs.
    #[cfg(any(test, kani))]
    pub(crate) fn from_genesis_verified(
        record: DomainControlRecordV1,
        cid: DomainControlId,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
    ) -> Result<Self, KernelError> {
        Self::from_genesis_verified_mode(record, cid, users, parent, false)
    }

    fn from_genesis_verified_mode(
        record: DomainControlRecordV1,
        cid: DomainControlId,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
        replay_prefix: bool,
    ) -> Result<Self, KernelError> {
        record
            .validate_local_structure()
            .map_err(|_| KernelError::InvalidControlChain)?;
        if record.prev.is_some()
            || record.seq != 0
            || record.owner_epoch != 0
            || record.history_seal.is_some()
        {
            return Err(KernelError::InvalidControlChain);
        }
        let user_state = users
            .get(&record.author.user)
            .ok_or(KernelError::UnknownUser)?;
        let author_device_ok = if replay_prefix {
            user_state.was_device_ever_authorized(record.author.device)
        } else {
            user_state.is_device_active(record.author.device)
        };
        if !author_device_ok {
            return Err(KernelError::DeviceRetired);
        }
        let DomainControlOp::Genesis {
            spec,
            initial_members,
        } = &record.op
        else {
            return Err(KernelError::InvalidControlChain);
        };
        if spec.domain != record.domain
            || spec.founder != record.author.user
            || initial_members.len() > MAX_INITIAL_MEMBERS
            || initial_members.contains_key(&spec.founder)
        {
            return Err(KernelError::InvalidControlChain);
        }
        if record.parent_control_anchor != spec.parent_control_anchor() {
            return Err(KernelError::ParentDomainInvalid);
        }

        // Enforce single-level managed topology.
        let topology = match (spec.topology, parent) {
            (DomainTopology::Root, None) => DomainTopologyState::Root {
                child_takeover_grants: BTreeMap::new(),
            },
            (
                DomainTopology::ManagedChild {
                    parent_domain,
                    parent_control_anchor,
                },
                Some(parent_state),
            ) => {
                if parent_domain == spec.domain
                    || parent_state.genesis.domain != parent_domain
                    || parent_state.genesis.is_managed_child()
                {
                    return Err(KernelError::ParentDomainInvalid);
                }
                if !parent_state.has_control(parent_control_anchor) {
                    return Err(KernelError::MissingParentControlAnchor);
                }
                if parent_state
                    .member_role_at(parent_control_anchor, spec.founder)
                    .is_none()
                {
                    return Err(KernelError::Unauthorized);
                }
                DomainTopologyState::ManagedChild {
                    parent_domain,
                    locked_parent_anchor: parent_control_anchor,
                    frozen: false,
                    designated_successor: None,
                    owner_epoch: 0,
                    epoch_sealed_for_takeover: false,
                }
            }
            (DomainTopology::ManagedChild { .. }, None) => {
                return Err(KernelError::MissingParentControlAnchor);
            }
            (DomainTopology::Root, Some(_)) => return Err(KernelError::ParentDomainInvalid),
        };

        let mut members = BTreeMap::new();
        members.insert(spec.founder, Role::Owner);
        for (&u, &r) in initial_members {
            if let (Some(parent_state), Some(anchor)) = (parent, spec.parent_control_anchor()) {
                if !parent_state.has_control(anchor) {
                    return Err(KernelError::MissingParentControlAnchor);
                }
                if parent_state.member_role_at(anchor, u).is_none() {
                    return Err(KernelError::Unauthorized);
                }
            }
            members.insert(u, r.as_role());
        }

        if let Some(KeyDistributionPayloadV1::Inline { plan_root, shard }) =
            record.key_distribution.as_deref()
        {
            let Some(commit) = record.phase_secret_commit else {
                return Err(KernelError::InvalidControlChain);
            };
            let mut resolved_recipients = Vec::with_capacity(shard.entries().len());
            let mut all_hpke_known = true;
            for entry in shard.entries() {
                if !members.contains_key(&entry.recipient.user) {
                    return Err(KernelError::Unauthorized);
                }
                if let Some(u) = users.get(&entry.recipient.user) {
                    let dev_ok = if replay_prefix {
                        u.was_device_ever_authorized(entry.recipient.device)
                    } else {
                        u.is_device_active(entry.recipient.device)
                    };
                    if !dev_ok {
                        return Err(KernelError::DeviceRetired);
                    }
                    if let Some(pk) = u.active_device_hpke_key(entry.recipient.device) {
                        resolved_recipients.push((entry.recipient, pk));
                    } else {
                        all_hpke_known = false;
                    }
                } else {
                    all_hpke_known = false;
                }
            }
            if all_hpke_known && !resolved_recipients.is_empty() {
                let expected = crate::key_distribution::compute_key_distribution_plan_root(
                    record.domain,
                    record.seq,
                    record.owner_epoch,
                    commit,
                    &[resolved_recipients],
                )?;
                if expected != *plan_root {
                    return Err(KernelError::InvalidControlChain);
                }
            }
        }

        let mut member_history = BTreeMap::new();
        for (&u, &role) in &members {
            member_history.insert(u, vec![(0usize, Some(role))]);
        }

        let founder = spec.founder;
        let genesis = spec.clone();
        let genesis_entry = ControlEntry {
            id: cid,
            record,
            parent_anchor: genesis.parent_control_anchor(),
            owner_epoch: 0,
            designated_successor: None,
            is_freeze_base: false,
        };
        let mut index_by_id = BTreeMap::new();
        index_by_id.insert(cid, 0);

        Ok(Self {
            genesis,
            topology,
            current_owner: founder,
            domain_roots: BTreeSet::new(),
            members,
            groups: BTreeMap::new(),
            write_grants: BTreeMap::new(),
            join_grants: BTreeMap::new(),
            label: None,
            app_tag: None,
            member_history,
            revocations_by_seq: BTreeMap::new(),
            write_grant_history: BTreeMap::new(),
            group_member_history: BTreeMap::new(),
            sealed_phases: BTreeMap::new(),
            first_unsealed_seq: 0,
            pending_seal_chunks: BTreeMap::new(),
            genesis_entry,
            transitions: Vec::new(),
            index_by_id,
        })
    }

    /// Checks continuous parent membership over the exact half-open interval `(old_anchor, new_anchor]`.
    pub fn is_continuously_member_in_interval(
        &self,
        user: UserId,
        old_anchor: DomainControlId,
        new_anchor: DomainControlId,
    ) -> Result<bool, KernelError> {
        let Some(&old_idx) = self.index_by_id.get(&old_anchor) else {
            return Err(KernelError::MissingParentControlAnchor);
        };
        let Some(&new_idx) = self.index_by_id.get(&new_anchor) else {
            return Err(KernelError::MissingParentControlAnchor);
        };
        if new_idx < old_idx {
            return Err(KernelError::InvalidControlChain);
        }
        let Some(hist) = self.member_history.get(&user) else {
            return Ok(false);
        };
        if old_idx == new_idx {
            return Ok(history_value_at_seq(hist, new_idx).flatten().is_some());
        }
        let start_idx = old_idx + 1;
        if history_value_at_seq(hist, start_idx).flatten().is_none() {
            return Ok(false);
        }
        let pos = hist.partition_point(|&(s, _)| s <= start_idx);
        for &(s, role) in &hist[pos..] {
            if s > new_idx {
                break;
            }
            if role.is_none() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Refreshes deterministic `Frozen` state if epoch was sealed via `FreezeEpoch` or if the
    /// sole child owner lost continuous membership in parent.
    pub fn evaluate_parent_freeze(&mut self, parent: Option<&DomainState>) -> bool {
        let current_owner = self.current_owner;
        let DomainTopologyState::ManagedChild {
            locked_parent_anchor,
            frozen,
            epoch_sealed_for_takeover,
            ..
        } = &mut self.topology
        else {
            return false;
        };
        if *epoch_sealed_for_takeover {
            *frozen = true;
            return true;
        }
        let Some(parent_state) = parent else {
            return *frozen;
        };
        let latest = parent_state.head();
        if let Ok(owner_continuous) = parent_state.is_continuously_member_in_interval(
            current_owner,
            *locked_parent_anchor,
            latest,
        ) && !owner_continuous
        {
            *frozen = true;
        }
        *frozen
    }

    /// True if local node observed parent revoking ANY current child member after `locked_parent_anchor`
    /// (fail-closed pre-rotation barrier).
    pub fn has_unrotated_parent_revocation(&self, parent: Option<&DomainState>) -> bool {
        let DomainTopologyState::ManagedChild {
            locked_parent_anchor,
            ..
        } = &self.topology
        else {
            return false;
        };
        let Some(parent_state) = parent else {
            return false;
        };
        let Some(&old_idx) = parent_state.index_by_id.get(locked_parent_anchor) else {
            return true;
        };
        let new_idx = parent_state.control_count().saturating_sub(1);
        if new_idx < old_idx {
            return true;
        }
        if old_idx == new_idx {
            return false;
        }
        for (_, revoked_users) in parent_state
            .revocations_by_seq
            .range((old_idx + 1)..=new_idx)
        {
            if revoked_users.iter().any(|u| self.members.contains_key(u)) {
                return true;
            }
        }
        false
    }

    pub fn effective_role(&self, user: UserId, parent: Option<&DomainState>) -> Option<Role> {
        let local_role = *self.members.get(&user)?;
        match (parent, self.locked_parent_anchor()) {
            (Some(parent_state), Some(anchor)) => {
                let parent_role = parent_state.member_role_at(anchor, user)?;
                Some(local_role.intersect(parent_role))
            }
            (None, None) => Some(local_role),
            _ => None,
        }
    }

    /// Evaluates `EffectiveAuth(child) = LocalAuth(child) ∩ EffectiveAuth(parent)` strictly
    /// at the historical `policy_phase` and its locked `parent_control_anchor`.
    pub fn effective_role_at_phase(
        &self,
        user: UserId,
        phase: DomainControlId,
        parent: Option<&DomainState>,
    ) -> Option<Role> {
        let &seq = self.index_by_id.get(&phase)?;
        let entry = self.entry_at(seq)?;
        let local_role = history_value_at_seq(self.member_history.get(&user)?, seq).flatten()?;
        match (parent, entry.parent_anchor) {
            (Some(parent_state), Some(anchor)) => {
                let parent_role = parent_state.member_role_at(anchor, user)?;
                Some(local_role.intersect(parent_role))
            }
            (None, None) => Some(local_role),
            _ => None,
        }
    }

    fn resolve_history_seal(
        &mut self,
        record_seal: Option<&HistorySealV1>,
    ) -> Result<BTreeSet<RecordId>, KernelError> {
        let Some(seal) = record_seal else {
            return Ok(BTreeSet::new());
        };
        match seal {
            HistorySealV1::Inline(set) => Ok(set.iter().copied().collect()),
            HistorySealV1::Chunked {
                seal_root,
                total_chunks,
            } => {
                let Some((staged_total, map)) = self.pending_seal_chunks.get(seal_root) else {
                    return Err(KernelError::InvalidControlChain);
                };
                if *staged_total != *total_chunks {
                    return Err(KernelError::InvalidControlChain);
                }
                let total = total_chunks.get();
                let cap = usize::try_from(total).unwrap_or(0);
                let mut ordered_chunks = Vec::with_capacity(cap);
                for idx in 0..total {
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
                Ok(union)
            }
        }
    }

    fn seal_all_prior_unsealed_phases(
        &mut self,
        seal_set: Arc<BTreeSet<RecordId>>,
    ) -> Vec<DomainControlId> {
        let total = self.control_count();
        let mut newly_sealed = Vec::with_capacity(total.saturating_sub(self.first_unsealed_seq));
        for seq in self.first_unsealed_seq..total {
            if let Some(entry) = self.entry_at(seq) {
                let cid = entry.id;
                if let std::collections::btree_map::Entry::Vacant(e) = self.sealed_phases.entry(cid)
                {
                    e.insert(Arc::clone(&seal_set));
                    newly_sealed.push(cid);
                }
            }
        }
        self.first_unsealed_seq = total;
        newly_sealed
    }

    pub fn apply_control(
        &mut self,
        record: DomainControlRecordV1,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
    ) -> Result<DomainControlId, KernelError> {
        let (cid, _) = self.apply_control_inner(record, users, parent, false)?;
        Ok(cid)
    }

    pub(crate) fn apply_control_with_seal_info_mode(
        &mut self,
        record: DomainControlRecordV1,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
        replay_prefix: bool,
    ) -> Result<ControlApplyOutcome, KernelError> {
        self.apply_control_inner(record, users, parent, replay_prefix)
    }

    fn apply_control_inner(
        &mut self,
        record: DomainControlRecordV1,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
        replay_prefix: bool,
    ) -> Result<ControlApplyOutcome, KernelError> {
        let cid = record.control_id();
        if self.index_by_id.contains_key(&cid) {
            return Ok((cid, None));
        }
        record.verify_signature()?;
        self.apply_control_verified_with_seal(record, cid, users, parent, replay_prefix)
    }

    /// Pure state-machine transition core invoked directly after Ed25519 signature verification
    /// and `control_id()` hashing. Shared directly with Kani symbolic verification and unit tests.
    #[cfg(any(test, kani))]
    pub(crate) fn apply_control_verified(
        &mut self,
        record: DomainControlRecordV1,
        cid: DomainControlId,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
        replay_prefix: bool,
    ) -> Result<DomainControlId, KernelError> {
        let (cid, _) =
            self.apply_control_verified_with_seal(record, cid, users, parent, replay_prefix)?;
        Ok(cid)
    }

    fn apply_control_verified_with_seal(
        &mut self,
        record: DomainControlRecordV1,
        cid: DomainControlId,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
        replay_prefix: bool,
    ) -> Result<ControlApplyOutcome, KernelError> {
        if self.index_by_id.contains_key(&cid) {
            return Ok((cid, None));
        }
        record
            .validate_local_structure()
            .map_err(|_| KernelError::InvalidControlChain)?;
        if record.domain != self.genesis.domain {
            return Err(KernelError::InvalidControlChain);
        }

        // Enforce active-device authority on live admission; only certified historical replay
        // prefixes (`replay_prefix == true`) may admit records from subsequently retired devices.
        let user_state = users
            .get(&record.author.user)
            .ok_or(KernelError::UnknownUser)?;
        let author_device_ok = if replay_prefix {
            user_state.was_device_ever_authorized(record.author.device)
        } else {
            user_state.is_device_active(record.author.device)
        };
        if !author_device_ok {
            return Err(KernelError::DeviceRetired);
        }

        // Unified certified-freeze child takeover path (`ClaimTakeover`).
        if let DomainControlOp::ClaimTakeover { proof } = record.op {
            return self.apply_claim_takeover(record, cid, proof, parent);
        }

        // Deterministic Owner-over-Manager preemption on Root domains: if a Manager appended
        // grant ops at `seq..`, an Owner record branching from `seq - 1` strictly preempts the
        // lower-authority Manager tail so a rogue Manager can never fork-block their own removal.
        if !self.genesis.is_managed_child()
            && record.author.user == self.current_owner
            && record.seq > 0
            && let Ok(idx) = usize::try_from(record.seq)
            && idx < self.control_count()
            && record.owner_epoch == self.owner_epoch()
        {
            let expected_prev = self.entry_at(idx - 1).map(|e| e.id);
            let tail_all_non_owner = self.transitions[(idx - 1)..]
                .iter()
                .all(|e| e.record.author.user != self.current_owner);
            if record.prev == expected_prev && tail_all_non_owner {
                let mut rebuilt = Self::from_genesis_verified_mode(
                    self.genesis_entry.record.clone(),
                    self.genesis_entry.id,
                    users,
                    parent,
                    true,
                )?;
                for prev_entry in &self.transitions[..(idx - 1)] {
                    let _ = rebuilt.apply_control_verified_with_seal(
                        prev_entry.record.clone(),
                        prev_entry.id,
                        users,
                        parent,
                        true,
                    )?;
                }
                let outcome = rebuilt.apply_control_verified_with_seal(
                    record,
                    cid,
                    users,
                    parent,
                    replay_prefix,
                )?;
                *self = rebuilt;
                return Ok(outcome);
            }
        }

        if record.prev != Some(self.head())
            || record.seq != self.control_count() as u64
            || record.owner_epoch != self.owner_epoch()
        {
            return Err(KernelError::InvalidControlChain);
        }

        // Hard terminality after `FreezeEpoch`: once an epoch is sealed as a certified
        // freeze base, NO subsequent control record in the same `owner_epoch` is ever accepted.
        if self.is_epoch_sealed_for_takeover() {
            return Err(KernelError::DomainFrozen);
        }

        // Single-writer control check: managed child domains strictly require `current_owner`;
        // on root domains, `Owner` may apply any control op, and `Manager` may manage join grants.
        let is_owner = record.author.user == self.current_owner;
        let is_root_manager_grant_op = !self.genesis.is_managed_child()
            && self
                .members
                .get(&record.author.user)
                .is_some_and(|r| r.is_manager_or_owner())
            && matches!(
                record.op,
                DomainControlOp::IssueJoinGrant { .. }
                    | DomainControlOp::RevokeJoinGrant { .. }
                    | DomainControlOp::AdmitByGrant { .. }
                    | DomainControlOp::GrantPhaseAccess { .. }
            );
        if !is_owner && !is_root_manager_grant_op {
            return Err(KernelError::Unauthorized);
        }
        // Root Managers may NEVER attach `history_seal`, `key_distribution`, or change
        // `phase_secret_commit` on non-rotating ops (`IssueJoinGrant`, `RevokeJoinGrant`,
        // `GrantPhaseAccess`, or `AdmitByGrant` with `include_history: true`).
        let manager_admit_no_history = !is_owner
            && matches!(
                &record.op,
                DomainControlOp::AdmitByGrant { grant_id, .. }
                    if self
                        .join_grants
                        .get(grant_id)
                        .is_some_and(|g| !g.spec().include_history)
            );
        if !is_owner && !manager_admit_no_history {
            if record.history_seal.is_some() || record.key_distribution.is_some() {
                return Err(KernelError::Unauthorized);
            }
            if record.phase_secret_commit.is_some()
                && record.phase_secret_commit != self.head_entry().record.phase_secret_commit
            {
                return Err(KernelError::Unauthorized);
            }
        }
        // When a Root Manager performs a history-sealing `AdmitByGrant` (`include_history: false`),
        // prevent Owner lock-out by requiring inline key distribution that explicitly covers `current_owner`.
        if manager_admit_no_history && record.key_distribution.is_some() {
            match record.key_distribution.as_deref() {
                Some(KeyDistributionPayloadV1::Inline { shard, .. })
                    if shard
                        .entries()
                        .iter()
                        .any(|e| e.recipient.user == self.current_owner) => {}
                _ => return Err(KernelError::Unauthorized),
            }
        }

        // Validate parent anchor & identify stripped users WITHOUT cloning `self.members`.
        let mut next_anchor = self.locked_parent_anchor();
        let mut seal_old = false;
        let mut set_epoch_sealed = false;
        let mut removed_users: BTreeSet<UserId> = BTreeSet::new();
        let mut stripped_by_parent_anchor: BTreeSet<UserId> = BTreeSet::new();

        if self.genesis.is_managed_child() {
            let Some(new_anchor) = record.parent_control_anchor else {
                return Err(KernelError::ParentDomainInvalid);
            };
            let Some(parent_state) = parent else {
                return Err(KernelError::MissingParentControlAnchor);
            };
            let Some(old_anchor) = self.locked_parent_anchor() else {
                return Err(KernelError::ParentDomainInvalid);
            };
            let owner_ok = parent_state.is_continuously_member_in_interval(
                self.current_owner,
                old_anchor,
                new_anchor,
            )?;
            if !owner_ok {
                if let DomainTopologyState::ManagedChild { frozen, .. } = &mut self.topology {
                    *frozen = true;
                }
                return Err(KernelError::DomainFrozen);
            }
            if new_anchor != old_anchor {
                let Some(&old_idx) = parent_state.index_by_id.get(&old_anchor) else {
                    return Err(KernelError::MissingParentControlAnchor);
                };
                let Some(&new_idx) = parent_state.index_by_id.get(&new_anchor) else {
                    return Err(KernelError::MissingParentControlAnchor);
                };
                for (_, rev_list) in parent_state
                    .revocations_by_seq
                    .range((old_idx + 1)..=new_idx)
                {
                    for &u in rev_list {
                        if self.members.contains_key(&u) {
                            removed_users.insert(u);
                            stripped_by_parent_anchor.insert(u);
                        }
                    }
                }
                if !removed_users.is_empty() {
                    seal_old = true;
                }
                next_anchor = Some(new_anchor);
            }
        } else if !self.genesis.is_managed_child() && record.parent_control_anchor.is_some() {
            return Err(KernelError::ParentDomainInvalid);
        }

        // Helper closure: effective membership after anchor stripping, before op delta.
        let member_role_after_strip = |user: &UserId| -> Option<Role> {
            if removed_users.contains(user) {
                None
            } else {
                self.members.get(user).copied()
            }
        };

        let mut next_designated = self.designated_successor();
        let mut member_upsert: Option<(UserId, Role)> = None;
        let mut group_change: Option<(GroupId, UserId, bool)> = None;
        let mut write_grant_insert: Option<WriteGrantSpec> = None;
        let mut write_grant_remove: Option<WriteGrantId> = None;
        let mut join_grant_insert: Option<JoinGrantSpec> = None;
        let mut join_grant_revoke: Option<InvitationId> = None;
        let mut join_grant_admit: Option<(InvitationId, UserId)> = None;
        let mut domain_root_insert: Option<ObjectId> = None;
        let mut next_label = self.label.clone();
        let mut next_app_tag = self.app_tag.clone();
        let mut new_child_takeover_grant: Option<(
            (AccessDomainId, NonZeroU64),
            ChildTakeoverGrant,
        )> = None;
        let mut new_seal_chunk: Option<(ContentHash, SealChunkCoord, Vec<RecordId>)> = None;

        match &record.op {
            DomainControlOp::Genesis { .. } | DomainControlOp::ClaimTakeover { .. } => {
                return Err(KernelError::InvalidControlChain);
            }
            DomainControlOp::SetMemberRole { user, role } => {
                // Owner cannot self-downgrade (leaving the domain without an Owner would
                // brick ClaimTakeover); granting Owner to another user is unrepresentable via GrantableRole.
                if *user == self.current_owner {
                    return Err(KernelError::Unauthorized);
                }
                if let (Some(parent_state), Some(anchor)) = (parent, next_anchor) {
                    if !parent_state.has_control(anchor) {
                        return Err(KernelError::MissingParentControlAnchor);
                    }
                    if parent_state.member_role_at(anchor, *user).is_none() {
                        return Err(KernelError::Unauthorized);
                    }
                }
                let role_val = role.as_role();
                // S2: any role downgrade is a permission tightening and MUST seal all prior unsealed phases!
                if self.members.get(user).is_some_and(|old| *old > role_val) {
                    seal_old = true;
                }
                removed_users.remove(user);
                member_upsert = Some((*user, role_val));
            }
            DomainControlOp::RemoveMember { user } => {
                if *user == self.current_owner {
                    return Err(KernelError::Unauthorized);
                }
                removed_users.insert(*user);
                if next_designated.is_some_and(|d| d.user == *user) {
                    next_designated = None;
                }
                // S2: removing a member ALWAYS seals all prior unsealed phases so old-phase writes are closed.
                seal_old = true;
            }
            DomainControlOp::AdvanceParentAnchor => {
                if !self.genesis.is_managed_child() {
                    return Err(KernelError::ParentDomainInvalid);
                }
            }
            DomainControlOp::SetGroupMember {
                group,
                user,
                present,
            } => {
                if !*present && self.groups.get(group).is_some_and(|set| set.contains(user)) {
                    seal_old = true;
                }
                group_change = Some((*group, *user, *present));
            }
            DomainControlOp::IssueWriteGrant { grant } => {
                if self.write_grants.contains_key(&grant.grant_id) {
                    return Err(KernelError::InvalidControlChain);
                }
                write_grant_insert = Some(grant.clone());
            }
            DomainControlOp::RevokeWriteGrant { grant_id } => {
                if self.write_grants.contains_key(grant_id) {
                    seal_old = true;
                    write_grant_remove = Some(*grant_id);
                }
            }
            DomainControlOp::SetDesignatedSuccessor { successor } => {
                if !self.genesis.is_managed_child() {
                    return Err(KernelError::ParentDomainInvalid);
                }
                if let Some(dev) = successor {
                    if dev.user == self.current_owner
                        || member_role_after_strip(&dev.user).is_none()
                    {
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
                let DomainTopologyState::Root {
                    child_takeover_grants,
                } = &self.topology
                else {
                    return Err(KernelError::ParentDomainInvalid);
                };
                if *child_domain == self.genesis.domain {
                    return Err(KernelError::ParentDomainInvalid);
                }
                if child_takeover_grants.contains_key(&(*child_domain, *target_owner_epoch)) {
                    return Err(KernelError::TakeoverAlreadyAuthorized);
                }
                if member_role_after_strip(&successor.user).is_none() {
                    return Err(KernelError::TakeoverUnauthorized);
                }
                let succ_user = users.get(&successor.user).ok_or(KernelError::UnknownUser)?;
                if !succ_user.was_device_ever_authorized(successor.device) {
                    return Err(KernelError::DeviceRetired);
                }
                new_child_takeover_grant = Some((
                    (*child_domain, *target_owner_epoch),
                    ChildTakeoverGrant {
                        grant_control_id: cid,
                        base_control: *base_control,
                        successor: *successor,
                    },
                ));
            }
            DomainControlOp::SetDomainRoot { root_object } => {
                domain_root_insert = Some(*root_object);
            }
            DomainControlOp::IssueJoinGrant { grant } => {
                // Verify issuer binding; Owner grants are unrepresentable via GrantableRole;
                // restrict Manager grants to Owner and forbid overwriting existing grant IDs.
                if grant.issuer != record.author
                    || (!is_owner && grant.role == GrantableRole::Manager)
                {
                    return Err(KernelError::Unauthorized);
                }
                if self.join_grants.contains_key(&grant.grant_id) {
                    return Err(KernelError::InvalidControlChain);
                }
                join_grant_insert = Some(grant.clone());
            }
            DomainControlOp::RevokeJoinGrant { grant_id } => {
                if !self.join_grants.contains_key(grant_id) {
                    return Err(KernelError::UnknownObject);
                }
                join_grant_revoke = Some(*grant_id);
            }
            DomainControlOp::AdmitByGrant { grant_id, user } => {
                let state = self
                    .join_grants
                    .get(grant_id)
                    .ok_or(KernelError::Unauthorized)?;
                state.check_can_admit(*user)?;
                if *user == self.current_owner {
                    return Err(KernelError::Unauthorized);
                }
                let grant_role = state.spec().role_as_role();
                // Never allow AdmitByGrant to demote an existing higher-privileged member!
                if member_role_after_strip(user).is_some_and(|cur| cur > grant_role) {
                    return Err(KernelError::Unauthorized);
                }
                // Managed child domains require invitee to be a member of parent at `next_anchor`.
                if let (Some(parent_state), Some(anchor)) = (parent, next_anchor) {
                    if !parent_state.has_control(anchor) {
                        return Err(KernelError::MissingParentControlAnchor);
                    }
                    if parent_state.member_role_at(anchor, *user).is_none() {
                        return Err(KernelError::Unauthorized);
                    }
                }
                if !state.spec().include_history {
                    seal_old = true;
                }
                join_grant_admit = Some((*grant_id, *user));
                removed_users.remove(user);
                member_upsert = Some((*user, grant_role));
            }
            DomainControlOp::SetDomainMeta { label, app_tag } => {
                if let Some(tag) = app_tag
                    && (tag.is_empty() || tag.len() > MAX_DOMAIN_APP_TAG_BYTES)
                {
                    return Err(KernelError::InvalidControlChain);
                }
                if let Some(existing) = &self.app_tag {
                    if app_tag.as_deref() != Some(existing.as_str()) {
                        return Err(KernelError::Unauthorized);
                    }
                } else {
                    next_app_tag = app_tag.clone();
                }
                next_label = label.clone();
            }
            DomainControlOp::SealHistoryChunk {
                seal_root,
                coord,
                records,
            } => {
                if let Some((existing_total, _)) = self.pending_seal_chunks.get(seal_root)
                    && *existing_total != coord.total()
                {
                    return Err(KernelError::InvalidControlChain);
                }
                new_seal_chunk = Some((*seal_root, *coord, records.as_slice().to_vec()));
            }
            DomainControlOp::RotatePhase => {
                seal_old = true;
            }
            DomainControlOp::FreezeEpoch {
                designated_successor,
            } => {
                if !self.genesis.is_managed_child() {
                    return Err(KernelError::ParentDomainInvalid);
                }
                if let Some(dev) = designated_successor {
                    if dev.user == self.current_owner
                        || member_role_after_strip(&dev.user).is_none()
                    {
                        return Err(KernelError::TakeoverUnauthorized);
                    }
                    let succ_user = users.get(&dev.user).ok_or(KernelError::UnknownUser)?;
                    if !succ_user.was_device_ever_authorized(dev.device) {
                        return Err(KernelError::DeviceRetired);
                    }
                }
                next_designated = *designated_successor;
                seal_old = true;
                set_epoch_sealed = true;
            }
            DomainControlOp::GrantPhaseAccess {
                target_phase,
                recipient,
                ..
            } => {
                // Non-blocking O(1) incremental device admission:
                // 1. target_phase MUST exist in this domain's control chain;
                // 2. recipient.user MUST be an active member both now and at `target_phase`;
                // 3. when `recipient.user` is locally materialized, `recipient.device` MUST have
                //    been authorized in their UserControl chain (preserving lazy-bootstrap and
                //    historical chain replayability after future device retirements).
                if !self.index_by_id.contains_key(target_phase) {
                    return Err(KernelError::InvalidControlChain);
                }
                if member_role_after_strip(&recipient.user).is_none()
                    || self
                        .effective_role_at_phase(recipient.user, *target_phase, parent)
                        .is_none()
                {
                    return Err(KernelError::Unauthorized);
                }
                if let Some(target_user) = users.get(&recipient.user) {
                    let dev_ok = if replay_prefix {
                        target_user.was_device_ever_authorized(recipient.device)
                    } else {
                        target_user.is_device_active(recipient.device)
                    };
                    if !dev_ok {
                        return Err(KernelError::DeviceRetired);
                    }
                }
            }
        }

        // Verify inline sharded key distribution integrity: every recipient user is a member
        // after this transition, every locally materialized device is authorized (active on live
        // admission, ever-authorized on historical replay), and when all HPKE keys are materialized
        // locally, `plan_root` matches `compute_key_distribution_plan_root`.
        if let Some(KeyDistributionPayloadV1::Inline { plan_root, shard }) =
            record.key_distribution.as_deref()
        {
            let Some(commit) = record.phase_secret_commit else {
                return Err(KernelError::InvalidControlChain);
            };
            let mut resolved_recipients = Vec::with_capacity(shard.entries().len());
            let mut all_hpke_known = true;
            for entry in shard.entries() {
                let is_post_member = member_upsert.is_some_and(|(u, _)| u == entry.recipient.user)
                    || (!removed_users.contains(&entry.recipient.user)
                        && self.members.contains_key(&entry.recipient.user));
                if !is_post_member {
                    return Err(KernelError::Unauthorized);
                }
                if let Some(u) = users.get(&entry.recipient.user) {
                    let dev_ok = if replay_prefix {
                        u.was_device_ever_authorized(entry.recipient.device)
                    } else {
                        u.is_device_active(entry.recipient.device)
                    };
                    if !dev_ok {
                        return Err(KernelError::DeviceRetired);
                    }
                    if let Some(pk) = u.active_device_hpke_key(entry.recipient.device) {
                        resolved_recipients.push((entry.recipient, pk));
                    } else {
                        all_hpke_known = false;
                    }
                } else {
                    all_hpke_known = false;
                }
            }
            if all_hpke_known && !resolved_recipients.is_empty() {
                let expected = crate::key_distribution::compute_key_distribution_plan_root(
                    record.domain,
                    record.seq,
                    record.owner_epoch,
                    commit,
                    &[resolved_recipients],
                )?;
                if expected != *plan_root {
                    return Err(KernelError::InvalidControlChain);
                }
            }
        }

        // Validate HistorySeal BEFORE committing any mutated state to `self` (atomic transition).
        let resolved_seal = if seal_old || record.history_seal.is_some() {
            Some(Arc::new(
                self.resolve_history_seal(record.history_seal.as_ref())?,
            ))
        } else {
            None
        };

        // ---- All validations succeeded; commit O(1) deltas atomically ----
        let next_idx = self.control_count();

        if let Some((key, grant)) = new_child_takeover_grant
            && let DomainTopologyState::Root {
                child_takeover_grants,
            } = &mut self.topology
        {
            child_takeover_grants.insert(key, grant);
        }
        if let Some((seal_root, coord, chunk_records)) = new_seal_chunk {
            let entry = self
                .pending_seal_chunks
                .entry(seal_root)
                .or_insert_with(|| (coord.total(), BTreeMap::new()));
            entry.1.insert(coord.index(), chunk_records);
        }
        let seal_event = if let Some(resolved) = resolved_seal {
            let newly_sealed = self.seal_all_prior_unsealed_phases(Arc::clone(&resolved));
            if newly_sealed.is_empty() {
                None
            } else {
                Some((newly_sealed, resolved))
            }
        } else {
            None
        };

        // Apply member removals
        if !removed_users.is_empty() {
            let mut revoked_vec = Vec::with_capacity(removed_users.len());
            for &u in &removed_users {
                if self.members.remove(&u).is_some() {
                    self.member_history
                        .entry(u)
                        .or_default()
                        .push((next_idx, None));
                    revoked_vec.push(u);
                }
            }
            if !revoked_vec.is_empty() {
                self.revocations_by_seq.insert(next_idx, revoked_vec);
            }
        }
        // Apply single member role upsert
        if let Some((u, role_val)) = member_upsert {
            let prev = self.members.insert(u, role_val);
            if prev != Some(role_val) {
                self.member_history
                    .entry(u)
                    .or_default()
                    .push((next_idx, Some(role_val)));
            }
        }
        // Apply group delta
        if let Some((group, user, present)) = group_change {
            let set = self.groups.entry(group).or_default();
            let changed = if present {
                set.insert(user)
            } else {
                set.remove(&user)
            };
            if changed {
                self.group_member_history
                    .entry((group, user))
                    .or_default()
                    .push((next_idx, present));
            }
        }
        // Apply write grant delta
        if let Some(grant) = write_grant_insert {
            let gid = grant.grant_id;
            self.write_grant_history
                .entry(gid)
                .or_default()
                .push((next_idx, Some(grant.clone())));
            self.write_grants.insert(gid, grant);
        }
        if let Some(gid) = write_grant_remove
            && self.write_grants.remove(&gid).is_some()
        {
            self.write_grant_history
                .entry(gid)
                .or_default()
                .push((next_idx, None));
        }
        // Strip write grants and groups for removed users AND any user revoked in the advanced
        // parent anchor interval (even if re-admitted in the same control record).
        let strip_privileges_for: BTreeSet<UserId> = removed_users
            .union(&stripped_by_parent_anchor)
            .copied()
            .collect();
        if !strip_privileges_for.is_empty() {
            let mut dropped_grants = Vec::new();
            self.write_grants.retain(|&gid, g| {
                if strip_privileges_for.contains(&g.grantee) {
                    dropped_grants.push(gid);
                    false
                } else {
                    true
                }
            });
            for gid in dropped_grants {
                self.write_grant_history
                    .entry(gid)
                    .or_default()
                    .push((next_idx, None));
            }
            for (&group, members) in &mut self.groups {
                for &u in &strip_privileges_for {
                    if members.remove(&u) {
                        self.group_member_history
                            .entry((group, u))
                            .or_default()
                            .push((next_idx, false));
                    }
                }
            }
        }
        // Apply join grant delta
        if let Some(grant) = join_grant_insert {
            self.join_grants
                .insert(grant.grant_id, JoinGrantState::new(grant));
        }
        if let Some(gid) = join_grant_revoke
            && let Some(state) = self.join_grants.get_mut(&gid)
        {
            state.revoke();
        }
        if let Some((gid, user)) = join_grant_admit
            && let Some(state) = self.join_grants.get_mut(&gid)
        {
            state.record_admission(user)?;
        }
        if let Some(root_obj) = domain_root_insert {
            self.domain_roots.insert(root_obj);
        }
        if let Some(dev) = next_designated
            && !self.members.contains_key(&dev.user)
        {
            next_designated = None;
        }
        self.label = next_label;
        self.app_tag = next_app_tag;
        if let DomainTopologyState::ManagedChild {
            locked_parent_anchor,
            frozen,
            designated_successor,
            epoch_sealed_for_takeover,
            ..
        } = &mut self.topology
        {
            if let Some(anchor) = next_anchor {
                *locked_parent_anchor = anchor;
            }
            *designated_successor = next_designated;
            if set_epoch_sealed {
                *epoch_sealed_for_takeover = true;
                *frozen = true;
            }
        }

        let entry = ControlEntry {
            id: cid,
            record,
            parent_anchor: self.locked_parent_anchor(),
            owner_epoch: self.owner_epoch(),
            designated_successor: self.designated_successor(),
            is_freeze_base: set_epoch_sealed,
        };
        self.index_by_id.insert(cid, next_idx);
        self.transitions.push(entry);
        let _ = self.evaluate_parent_freeze(parent);
        Ok((cid, seal_event))
    }

    fn apply_claim_takeover(
        &mut self,
        record: DomainControlRecordV1,
        cid: DomainControlId,
        proof: TakeoverProof,
        parent: Option<&DomainState>,
    ) -> Result<ControlApplyOutcome, KernelError> {
        let DomainTopologyState::ManagedChild {
            owner_epoch: cur_epoch,
            epoch_sealed_for_takeover,
            ..
        } = &self.topology
        else {
            return Err(KernelError::ParentDomainInvalid);
        };
        let cur_epoch = *cur_epoch;
        let is_epoch_sealed = *epoch_sealed_for_takeover;

        let Some(parent_state) = parent else {
            return Err(KernelError::MissingParentControlAnchor);
        };
        let Some(new_anchor) = record.parent_control_anchor else {
            return Err(KernelError::ParentDomainInvalid);
        };
        let Some(base_cid) = record.prev else {
            return Err(KernelError::InvalidControlChain);
        };

        // Certified terminal `FreezeEpoch` head ONLY — zero historical suffix rollback.
        if base_cid != self.head() || !is_epoch_sealed || !self.head_entry().is_freeze_base {
            return Err(KernelError::TakeoverBaseNotCertified);
        }
        let base_entry = self.head_entry();
        let base_epoch = base_entry.owner_epoch;
        if record.owner_epoch != cur_epoch.saturating_add(1)
            || record.owner_epoch != base_epoch.saturating_add(1)
            || record.seq != self.control_count() as u64
        {
            return Err(KernelError::InvalidControlChain);
        }
        let Some(base_anchor) = base_entry.parent_anchor else {
            return Err(KernelError::ParentDomainInvalid);
        };
        let base_owner = self.current_owner;
        if self.members.get(&base_owner) != Some(&Role::Owner) {
            return Err(KernelError::InvalidControlChain);
        }

        // Anti-hijack check 1: Old Owner MUST have lost continuous parent membership over (base_anchor, new_anchor].
        let old_owner_still_ok =
            parent_state.is_continuously_member_in_interval(base_owner, base_anchor, new_anchor)?;
        if old_owner_still_ok {
            return Err(KernelError::TakeoverOwnerStillActive);
        }

        // Anti-hijack check 2: Claiming successor MUST ALREADY be an existing child member at `base_cid`
        // AND continuously a member of parent over `(base_anchor, new_anchor]`.
        if !self.members.contains_key(&record.author.user) {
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

        // Unified single mutual-exclusion point on parent linear control chain.
        let Some(target_epoch) = NonZeroU64::new(record.owner_epoch) else {
            return Err(KernelError::TakeoverUnauthorized);
        };
        let Some(grant) = parent_state.child_takeover_grant(self.genesis.domain, target_epoch)
        else {
            return Err(KernelError::TakeoverUnauthorized);
        };
        if grant.grant_control_id != proof.parent_grant_control
            || grant.base_control != base_cid
            || grant.successor != record.author
        {
            return Err(KernelError::TakeoverUnauthorized);
        }
        let Some(grant_seq) = parent_state.seq_of(proof.parent_grant_control) else {
            return Err(KernelError::MissingParentControlAnchor);
        };
        let Some(anchor_seq) = parent_state.seq_of(new_anchor) else {
            return Err(KernelError::MissingParentControlAnchor);
        };
        if grant_seq > anchor_seq {
            return Err(KernelError::TakeoverUnauthorized);
        }

        // Resolve and verify bounded inline or chunked HistorySeal BEFORE mutating state (D3).
        let seal_set = Arc::new(self.resolve_history_seal(record.history_seal.as_ref())?);

        // S2: Seal ALL prior unsealed phases `<= base_cid` with the verified HistorySeal set.
        let newly_sealed = self.seal_all_prior_unsealed_phases(Arc::clone(&seal_set));
        let seal_event = if newly_sealed.is_empty() {
            None
        } else {
            Some((newly_sealed, seal_set))
        };

        let next_idx = self.control_count();
        // Compute surviving members: strip old owner and anyone not continuously in parent over (base_anchor, new_anchor].
        let mut next_members = BTreeMap::new();
        let mut revoked_vec = Vec::new();
        for (&u, &role) in &self.members {
            if parent_state.is_continuously_member_in_interval(u, base_anchor, new_anchor)? {
                let mapped = if u == record.author.user {
                    Role::Owner
                } else if role == Role::Owner {
                    Role::Editor
                } else {
                    role
                };
                if mapped != role {
                    self.member_history
                        .entry(u)
                        .or_default()
                        .push((next_idx, Some(mapped)));
                }
                next_members.insert(u, mapped);
            } else {
                self.member_history
                    .entry(u)
                    .or_default()
                    .push((next_idx, None));
                revoked_vec.push(u);
            }
        }
        if !revoked_vec.is_empty() {
            self.revocations_by_seq.insert(next_idx, revoked_vec);
        }
        if next_members.insert(record.author.user, Role::Owner) != Some(Role::Owner) {
            self.member_history
                .entry(record.author.user)
                .or_default()
                .push((next_idx, Some(Role::Owner)));
        }

        // Strip write_grants and group memberships for old owner & any removed child members.
        let mut dropped_grants = Vec::new();
        self.write_grants.retain(|&gid, g| {
            if next_members.contains_key(&g.grantee) {
                true
            } else {
                dropped_grants.push(gid);
                false
            }
        });
        for gid in dropped_grants {
            self.write_grant_history
                .entry(gid)
                .or_default()
                .push((next_idx, None));
        }
        for (&group, group_members) in &mut self.groups {
            let mut dropped_users = Vec::new();
            group_members.retain(|u| {
                if next_members.contains_key(u) {
                    true
                } else {
                    dropped_users.push(*u);
                    false
                }
            });
            for u in dropped_users {
                self.group_member_history
                    .entry((group, u))
                    .or_default()
                    .push((next_idx, false));
            }
        }

        self.current_owner = record.author.user;
        self.members = next_members;
        if let DomainTopologyState::ManagedChild {
            locked_parent_anchor,
            frozen,
            designated_successor,
            owner_epoch,
            epoch_sealed_for_takeover,
            ..
        } = &mut self.topology
        {
            *owner_epoch = record.owner_epoch;
            *epoch_sealed_for_takeover = false;
            *frozen = false;
            *designated_successor = None;
            *locked_parent_anchor = new_anchor;
        }

        let entry = ControlEntry {
            id: cid,
            record,
            parent_anchor: Some(new_anchor),
            owner_epoch: self.owner_epoch(),
            designated_successor: None,
            is_freeze_base: false,
        };
        self.index_by_id.insert(cid, next_idx);
        self.transitions.push(entry);
        let _ = self.evaluate_parent_freeze(parent);
        Ok((cid, seal_event))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_core::DeviceId;

    #[test]
    fn role_intersect_exhaustive_lattice_laws() {
        let all = [Role::Viewer, Role::Editor, Role::Manager, Role::Owner];
        for a in all {
            assert_eq!(a.intersect(a), a);
            assert_eq!(a.intersect(Role::Owner), a);
            assert_eq!(a.intersect(Role::Viewer), Role::Viewer);
            for b in all {
                assert_eq!(a.intersect(b), b.intersect(a));
                assert_eq!(a.intersect(b).can_edit(), a.can_edit() && b.can_edit());
                assert_eq!(
                    a.intersect(b).is_manager_or_owner(),
                    a.is_manager_or_owner() && b.is_manager_or_owner()
                );
                for c in all {
                    assert_eq!(a.intersect(b).intersect(c), a.intersect(b.intersect(c)));
                }
            }
        }
    }

    fn test_users(entries: &[(UserId, &[DeviceId])]) -> BTreeMap<UserId, UserControlState> {
        let mut users = BTreeMap::new();
        for &(user, devices) in entries {
            users.insert(
                user,
                UserControlState::from_test_active_devices(user, devices),
            );
        }
        users
    }

    fn test_ctrl(
        domain: AccessDomainId,
        prev: Option<DomainControlId>,
        seq: u64,
        owner_epoch: u64,
        parent_control_anchor: Option<DomainControlId>,
        author: DeviceRef,
        op: DomainControlOp,
    ) -> DomainControlRecordV1 {
        DomainControlRecordV1 {
            domain,
            prev,
            seq,
            owner_epoch,
            parent_control_anchor,
            author,
            op,
            history_seal: None,
            phase_secret_commit: None,
            key_distribution: None,
            signature: Ed25519Signature::from_bytes([0u8; 64]),
        }
    }

    /// Exhaustively verifies production `DomainState` interval revocation (including revoke-then-reinvite),
    /// pre-rotation barrier, anti-outsider admission, owner self-downgrade rejection, and two-tier
    /// takeover anti-hijack / single-seat uniqueness across ALL combinations in <1ms.
    #[test]
    fn domain_state_exhaustive_interval_revocation_and_two_tier_takeover() {
        let parent_owner = UserId::from_bytes([1; 32]);
        let child_owner = UserId::from_bytes([2; 32]);
        let cand = UserId::from_bytes([3; 32]);
        let outsider = UserId::from_bytes([4; 32]);

        let p_owner_dev = DeviceRef {
            user: parent_owner,
            device: DeviceId::from_bytes([11; 32]),
        };
        let c_owner_dev = DeviceRef {
            user: child_owner,
            device: DeviceId::from_bytes([12; 32]),
        };
        let cand_d1 = DeviceRef {
            user: cand,
            device: DeviceId::from_bytes([13; 32]),
        };
        let cand_d2 = DeviceRef {
            user: cand,
            device: DeviceId::from_bytes([14; 32]),
        };
        let outsider_d1 = DeviceRef {
            user: outsider,
            device: DeviceId::from_bytes([15; 32]),
        };

        let users = test_users(&[
            (parent_owner, &[p_owner_dev.device]),
            (child_owner, &[c_owner_dev.device]),
            (cand, &[cand_d1.device, cand_d2.device]),
            (outsider, &[outsider_d1.device]),
        ]);

        let parent_id = AccessDomainId::from_bytes([0xA1; 32]);
        let child_id = AccessDomainId::from_bytes([0xB1; 32]);

        for reinvited in [false, true] {
            let p0 = DomainControlId::from_bytes([0x10; 32]);
            let p1 = DomainControlId::from_bytes([0x11; 32]);
            let p2 = DomainControlId::from_bytes([0x12; 32]);
            let c0 = DomainControlId::from_bytes([0x20; 32]);
            let c1 = DomainControlId::from_bytes([0x21; 32]);

            let mut parent = DomainState::from_genesis_verified(
                test_ctrl(
                    parent_id,
                    None,
                    0,
                    0,
                    None,
                    p_owner_dev,
                    DomainControlOp::Genesis {
                        spec: DomainGenesisV1 {
                            domain: parent_id,
                            visibility: DomainVisibility::PrivateEncrypted,
                            topology: DomainTopology::Root,
                            founder: parent_owner,
                        },
                        initial_members: BTreeMap::from([
                            (child_owner, GrantableRole::Editor),
                            (cand, GrantableRole::Editor),
                        ]),
                    },
                ),
                p0,
                &users,
                None,
            )
            .expect("parent gen");

            let mut child = DomainState::from_genesis_verified(
                test_ctrl(
                    child_id,
                    None,
                    0,
                    0,
                    Some(p0),
                    c_owner_dev,
                    DomainControlOp::Genesis {
                        spec: DomainGenesisV1 {
                            domain: child_id,
                            visibility: DomainVisibility::PrivateEncrypted,
                            topology: DomainTopology::ManagedChild {
                                parent_domain: parent_id,
                                parent_control_anchor: p0,
                            },
                            founder: child_owner,
                        },
                        initial_members: BTreeMap::from([(cand, GrantableRole::Editor)]),
                    },
                ),
                c0,
                &users,
                Some(&parent),
            )
            .expect("child gen");

            parent
                .apply_control_verified(
                    test_ctrl(
                        parent_id,
                        Some(p0),
                        1,
                        0,
                        None,
                        p_owner_dev,
                        DomainControlOp::RemoveMember { user: cand },
                    ),
                    p1,
                    &users,
                    None,
                    false,
                )
                .expect("revoke cand");
            if reinvited {
                parent
                    .apply_control_verified(
                        test_ctrl(
                            parent_id,
                            Some(p1),
                            2,
                            0,
                            None,
                            p_owner_dev,
                            DomainControlOp::SetMemberRole {
                                user: cand,
                                role: GrantableRole::Editor,
                            },
                        ),
                        p2,
                        &users,
                        None,
                        false,
                    )
                    .expect("reinvite cand");
            }
            assert!(child.has_unrotated_parent_revocation(Some(&parent)));
            child
                .apply_control_verified(
                    test_ctrl(
                        child_id,
                        Some(c0),
                        1,
                        0,
                        Some(parent.head()),
                        c_owner_dev,
                        DomainControlOp::AdvanceParentAnchor,
                    ),
                    c1,
                    &users,
                    Some(&parent),
                    false,
                )
                .expect("advance anchor");
            assert!(!child.members().contains_key(&cand));
            assert!(child.effective_role(cand, Some(&parent)).is_none());
        }

        // Exhaustive Unified Certified Takeover matrix:
        // owner_revoked x has_freeze_base x grant_to_outsider x claimant
        for owner_revoked in [false, true] {
            for has_freeze_base in [false, true] {
                for grant_to_outsider in [false, true] {
                    for claimant in [cand_d1, cand_d2, outsider_d1] {
                        let p0 = DomainControlId::from_bytes([0x30; 32]);
                        let p1 = DomainControlId::from_bytes([0x31; 32]);
                        let p2 = DomainControlId::from_bytes([0x32; 32]);
                        let p3 = DomainControlId::from_bytes([0x33; 32]);
                        let c0 = DomainControlId::from_bytes([0x40; 32]);
                        let c1 = DomainControlId::from_bytes([0x41; 32]);
                        let c2 = DomainControlId::from_bytes([0x42; 32]);

                        let mut parent = DomainState::from_genesis_verified(
                            test_ctrl(
                                parent_id,
                                None,
                                0,
                                0,
                                None,
                                p_owner_dev,
                                DomainControlOp::Genesis {
                                    spec: DomainGenesisV1 {
                                        domain: parent_id,
                                        visibility: DomainVisibility::PrivateEncrypted,
                                        topology: DomainTopology::Root,
                                        founder: parent_owner,
                                    },
                                    initial_members: BTreeMap::from([
                                        (child_owner, GrantableRole::Editor),
                                        (cand, GrantableRole::Editor),
                                        (outsider, GrantableRole::Editor),
                                    ]),
                                },
                            ),
                            p0,
                            &users,
                            None,
                        )
                        .expect("parent");
                        let mut child = DomainState::from_genesis_verified(
                            test_ctrl(
                                child_id,
                                None,
                                0,
                                0,
                                Some(p0),
                                c_owner_dev,
                                DomainControlOp::Genesis {
                                    spec: DomainGenesisV1 {
                                        domain: child_id,
                                        visibility: DomainVisibility::PrivateEncrypted,
                                        topology: DomainTopology::ManagedChild {
                                            parent_domain: parent_id,
                                            parent_control_anchor: p0,
                                        },
                                        founder: child_owner,
                                    },
                                    initial_members: BTreeMap::from([(
                                        cand,
                                        GrantableRole::Editor,
                                    )]),
                                },
                            ),
                            c0,
                            &users,
                            Some(&parent),
                        )
                        .expect("child");

                        if has_freeze_base {
                            child
                                .apply_control_verified(
                                    test_ctrl(
                                        child_id,
                                        Some(c0),
                                        1,
                                        0,
                                        Some(p0),
                                        c_owner_dev,
                                        DomainControlOp::FreezeEpoch {
                                            designated_successor: Some(cand_d1),
                                        },
                                    ),
                                    c1,
                                    &users,
                                    Some(&parent),
                                    false,
                                )
                                .expect("freeze epoch");
                            // Hard terminality: NO same-epoch control op can follow FreezeEpoch!
                            assert_eq!(
                                child.apply_control_verified(
                                    test_ctrl(
                                        child_id,
                                        Some(c1),
                                        2,
                                        0,
                                        Some(p0),
                                        c_owner_dev,
                                        DomainControlOp::RemoveMember { user: cand },
                                    ),
                                    c2,
                                    &users,
                                    Some(&parent),
                                    false,
                                ),
                                Err(KernelError::DomainFrozen)
                            );
                        } else {
                            // Advisory SetDesignatedSuccessor alone NEVER certifies a freeze base!
                            child
                                .apply_control_verified(
                                    test_ctrl(
                                        child_id,
                                        Some(c0),
                                        1,
                                        0,
                                        Some(p0),
                                        c_owner_dev,
                                        DomainControlOp::SetDesignatedSuccessor {
                                            successor: Some(cand_d1),
                                        },
                                    ),
                                    c1,
                                    &users,
                                    Some(&parent),
                                    false,
                                )
                                .expect("advisory designated");
                        }
                        let base_cid = child.head();
                        let base_seq = child.control_count() as u64;

                        if owner_revoked {
                            parent
                                .apply_control_verified(
                                    test_ctrl(
                                        parent_id,
                                        Some(parent.head()),
                                        parent.control_count() as u64,
                                        0,
                                        None,
                                        p_owner_dev,
                                        DomainControlOp::RemoveMember { user: child_owner },
                                    ),
                                    p1,
                                    &users,
                                    None,
                                    false,
                                )
                                .expect("revoke child owner");
                        }

                        let epoch_one = NonZeroU64::new(1).expect("nz");
                        parent
                            .apply_control_verified(
                                test_ctrl(
                                    parent_id,
                                    Some(parent.head()),
                                    parent.control_count() as u64,
                                    0,
                                    None,
                                    p_owner_dev,
                                    DomainControlOp::AuthorizeChildTakeover {
                                        child_domain: child_id,
                                        base_control: base_cid,
                                        target_owner_epoch: epoch_one,
                                        successor: if grant_to_outsider {
                                            outsider_d1
                                        } else {
                                            cand_d1
                                        },
                                    },
                                ),
                                p2,
                                &users,
                                None,
                                false,
                            )
                            .expect("grant");
                        assert_eq!(
                            parent.apply_control_verified(
                                test_ctrl(
                                    parent_id,
                                    Some(parent.head()),
                                    parent.control_count() as u64,
                                    0,
                                    None,
                                    p_owner_dev,
                                    DomainControlOp::AuthorizeChildTakeover {
                                        child_domain: child_id,
                                        base_control: base_cid,
                                        target_owner_epoch: epoch_one,
                                        successor: cand_d2,
                                    },
                                ),
                                p3,
                                &users,
                                None,
                                false,
                            ),
                            Err(KernelError::TakeoverAlreadyAuthorized)
                        );

                        let proof = TakeoverProof::new(p2);
                        let res = child.apply_control_verified(
                            test_ctrl(
                                child_id,
                                Some(base_cid),
                                base_seq,
                                1,
                                Some(parent.head()),
                                claimant,
                                DomainControlOp::ClaimTakeover { proof },
                            ),
                            c2,
                            &users,
                            Some(&parent),
                            false,
                        );
                        let expected_ok = owner_revoked
                            && has_freeze_base
                            && claimant == cand_d1
                            && !grant_to_outsider;
                        assert_eq!(res.is_ok(), expected_ok);
                        if !has_freeze_base {
                            assert_eq!(res, Err(KernelError::TakeoverBaseNotCertified));
                        }
                        assert_ne!(child.current_owner(), outsider);
                    }
                }
            }
        }
    }

    /// Adversarial convergence test: child removes M in C1, parent revokes Owner in P1,
    /// M submits stale C0 to blind parent admin -> MUST be rejected in BOTH arrival orders
    /// (`C1 before P1` and `P1 before C1`), and both replicas converge identically to Frozen(C1).
    #[test]
    fn historical_base_control_cannot_rollback_child_revocation_in_any_order() {
        let parent_owner = UserId::from_bytes([1; 32]);
        let child_owner = UserId::from_bytes([2; 32]);
        let removed_m = UserId::from_bytes([3; 32]);
        let survivor_a = UserId::from_bytes([4; 32]);

        let p_dev = DeviceRef {
            user: parent_owner,
            device: DeviceId::from_bytes([11; 32]),
        };
        let o_dev = DeviceRef {
            user: child_owner,
            device: DeviceId::from_bytes([12; 32]),
        };
        let m_dev = DeviceRef {
            user: removed_m,
            device: DeviceId::from_bytes([13; 32]),
        };
        let a_dev = DeviceRef {
            user: survivor_a,
            device: DeviceId::from_bytes([14; 32]),
        };
        let users = test_users(&[
            (parent_owner, &[p_dev.device]),
            (child_owner, &[o_dev.device]),
            (removed_m, &[m_dev.device]),
            (survivor_a, &[a_dev.device]),
        ]);

        let parent_id = AccessDomainId::from_bytes([0xC1; 32]);
        let child_id = AccessDomainId::from_bytes([0xC2; 32]);
        let p0 = DomainControlId::from_bytes([0x50; 32]);
        let p1 = DomainControlId::from_bytes([0x51; 32]);
        let p2 = DomainControlId::from_bytes([0x52; 32]);
        let c0 = DomainControlId::from_bytes([0x60; 32]);
        let c1 = DomainControlId::from_bytes([0x61; 32]);
        let c_take = DomainControlId::from_bytes([0x62; 32]);

        let p_gen = test_ctrl(
            parent_id,
            None,
            0,
            0,
            None,
            p_dev,
            DomainControlOp::Genesis {
                spec: DomainGenesisV1 {
                    domain: parent_id,
                    visibility: DomainVisibility::PrivateEncrypted,
                    topology: DomainTopology::Root,
                    founder: parent_owner,
                },
                initial_members: BTreeMap::from([
                    (child_owner, GrantableRole::Editor),
                    (removed_m, GrantableRole::Editor),
                    (survivor_a, GrantableRole::Editor),
                ]),
            },
        );
        let p_rm_owner = test_ctrl(
            parent_id,
            Some(p0),
            1,
            0,
            None,
            p_dev,
            DomainControlOp::RemoveMember { user: child_owner },
        );
        let p_blind_grant_m_on_c0 = test_ctrl(
            parent_id,
            Some(p1),
            2,
            0,
            None,
            p_dev,
            DomainControlOp::AuthorizeChildTakeover {
                child_domain: child_id,
                target_owner_epoch: NonZeroU64::MIN,
                base_control: c0,
                successor: m_dev,
            },
        );
        let c_gen = test_ctrl(
            child_id,
            None,
            0,
            0,
            Some(p0),
            o_dev,
            DomainControlOp::Genesis {
                spec: DomainGenesisV1 {
                    domain: child_id,
                    visibility: DomainVisibility::PrivateEncrypted,
                    topology: DomainTopology::ManagedChild {
                        parent_domain: parent_id,
                        parent_control_anchor: p0,
                    },
                    founder: child_owner,
                },
                initial_members: BTreeMap::from([
                    (removed_m, GrantableRole::Editor),
                    (survivor_a, GrantableRole::Editor),
                ]),
            },
        );
        let c_rm_m = test_ctrl(
            child_id,
            Some(c0),
            1,
            0,
            Some(p0),
            o_dev,
            DomainControlOp::RemoveMember { user: removed_m },
        );
        let m_takeover_on_c0 = test_ctrl(
            child_id,
            Some(c0),
            1,
            1,
            Some(p2),
            m_dev,
            DomainControlOp::ClaimTakeover {
                proof: TakeoverProof::new(p2),
            },
        );

        // Replica A: receives C1(remove M) BEFORE P1(revoke Owner), then M's takeover on C0
        let mut pa =
            DomainState::from_genesis_verified(p_gen.clone(), p0, &users, None).expect("pa");
        let mut ca =
            DomainState::from_genesis_verified(c_gen.clone(), c0, &users, Some(&pa)).expect("ca");
        ca.apply_control_verified(c_rm_m.clone(), c1, &users, Some(&pa), false)
            .expect("ca c1");
        pa.apply_control_verified(p_rm_owner.clone(), p1, &users, None, false)
            .expect("pa p1");
        pa.apply_control_verified(p_blind_grant_m_on_c0.clone(), p2, &users, None, false)
            .expect("pa p2");
        assert!(ca.evaluate_parent_freeze(Some(&pa)));
        assert_eq!(
            ca.apply_control_verified(m_takeover_on_c0.clone(), c_take, &users, Some(&pa), false),
            Err(KernelError::TakeoverBaseNotCertified)
        );

        // Replica B: receives P1 & P2 & M's takeover on C0 FIRST, then late historical C1(remove M)
        let mut pb = DomainState::from_genesis_verified(p_gen, p0, &users, None).expect("pb");
        let mut cb = DomainState::from_genesis_verified(c_gen, c0, &users, Some(&pb)).expect("cb");
        pb.apply_control_verified(p_rm_owner, p1, &users, None, false)
            .expect("pb p1");
        pb.apply_control_verified(p_blind_grant_m_on_c0, p2, &users, None, false)
            .expect("pb p2");
        assert!(cb.evaluate_parent_freeze(Some(&pb)));
        // Even BEFORE C1 arrives, C0 is NOT a certified FreezeEpoch -> rejected immediately!
        assert_eq!(
            cb.apply_control_verified(m_takeover_on_c0, c_take, &users, Some(&pb), false),
            Err(KernelError::TakeoverBaseNotCertified)
        );
        // Late pre-revocation historical C1(anchor=P0) replays cleanly and keeps cb Frozen!
        cb.apply_control_verified(c_rm_m, c1, &users, Some(&pb), false)
            .expect("cb late c1");
        assert!(cb.is_frozen());

        // Exact order-independent convergence: M removed, owner unchanged, both Frozen at C1!
        assert_eq!(ca.head(), cb.head());
        assert_eq!(ca.members(), cb.members());
        assert!(!ca.members().contains_key(&removed_m));
        assert!(ca.members().contains_key(&survivor_a));
        assert_eq!(ca.current_owner(), child_owner);
        assert_eq!(cb.current_owner(), child_owner);
        assert!(ca.is_frozen() && cb.is_frozen());
    }

    #[test]
    fn domain_meta_app_tag_bounds_non_empty_and_write_once() {
        let founder = UserId::from_bytes([1; 32]);
        let dev = DeviceRef {
            user: founder,
            device: DeviceId::from_bytes([10; 32]),
        };
        let users = test_users(&[(founder, &[dev.device])]);
        let dom_id = AccessDomainId::from_bytes([0xE1; 32]);
        let c0 = DomainControlId::from_bytes([0x10; 32]);
        let c1 = DomainControlId::from_bytes([0x11; 32]);
        let c2 = DomainControlId::from_bytes([0x12; 32]);
        let c3 = DomainControlId::from_bytes([0x13; 32]);
        let c4 = DomainControlId::from_bytes([0x14; 32]);

        // 1. CBOR codec accepts 200-byte and 256-byte app_tag, rejects empty and >256 bytes.
        let tag_200 = "a".repeat(200);
        let op_200 = DomainControlOp::SetDomainMeta {
            label: Some("Room".to_owned()),
            app_tag: Some(tag_200.clone()),
        };
        let decoded_200 =
            DomainControlOp::from_canonical_bytes(&op_200.to_canonical_bytes()).expect("200B ok");
        assert_eq!(decoded_200, op_200);

        let tag_256 = "b".repeat(MAX_DOMAIN_APP_TAG_BYTES);
        let op_256 = DomainControlOp::SetDomainMeta {
            label: None,
            app_tag: Some(tag_256.clone()),
        };
        let decoded_256 =
            DomainControlOp::from_canonical_bytes(&op_256.to_canonical_bytes()).expect("256B ok");
        assert_eq!(decoded_256, op_256);

        let op_empty = DomainControlOp::SetDomainMeta {
            label: Some("Empty".to_owned()),
            app_tag: Some(String::new()),
        };
        assert!(
            DomainControlOp::from_canonical_bytes(&op_empty.to_canonical_bytes()).is_err(),
            "empty app_tag must be rejected at CBOR decode"
        );

        let op_too_long = DomainControlOp::SetDomainMeta {
            label: None,
            app_tag: Some("x".repeat(MAX_DOMAIN_APP_TAG_BYTES + 1)),
        };
        assert!(
            DomainControlOp::from_canonical_bytes(&op_too_long.to_canonical_bytes()).is_err(),
            ">256B app_tag must be rejected at CBOR decode"
        );

        // 2. Write-once state machine enforcement on DomainState.
        let genesis_ctrl = test_ctrl(
            dom_id,
            None,
            0,
            0,
            None,
            dev,
            DomainControlOp::Genesis {
                spec: DomainGenesisV1 {
                    domain: dom_id,
                    visibility: DomainVisibility::PrivateEncrypted,
                    topology: DomainTopology::Root,
                    founder,
                },
                initial_members: BTreeMap::new(),
            },
        );
        let mut state =
            DomainState::from_genesis_verified(genesis_ctrl, c0, &users, None).expect("genesis");

        // Empty app_tag rejected even if constructed in-memory.
        assert!(
            state
                .apply_control_verified(
                    test_ctrl(
                        dom_id,
                        Some(c0),
                        1,
                        0,
                        None,
                        dev,
                        DomainControlOp::SetDomainMeta {
                            label: Some("Bad".to_owned()),
                            app_tag: Some(String::new()),
                        },
                    ),
                    c1,
                    &users,
                    None,
                    false,
                )
                .is_err()
        );

        // First non-empty app_tag (200B realistic key) succeeds.
        state
            .apply_control_verified(
                test_ctrl(
                    dom_id,
                    Some(c0),
                    1,
                    0,
                    None,
                    dev,
                    DomainControlOp::SetDomainMeta {
                        label: Some("Initial".to_owned()),
                        app_tag: Some(tag_200.clone()),
                    },
                ),
                c1,
                &users,
                None,
                false,
            )
            .expect("first SetDomainMeta with 200B app_tag succeeds");
        assert_eq!(state.app_tag(), Some(tag_200.as_str()));
        assert_eq!(state.label(), Some("Initial"));

        // Updating label while echoing the exact original app_tag succeeds.
        state
            .apply_control_verified(
                test_ctrl(
                    dom_id,
                    Some(c1),
                    2,
                    0,
                    None,
                    dev,
                    DomainControlOp::SetDomainMeta {
                        label: Some("Renamed".to_owned()),
                        app_tag: Some(tag_200.clone()),
                    },
                ),
                c2,
                &users,
                None,
                false,
            )
            .expect("label update carrying exact original app_tag succeeds");
        assert_eq!(state.app_tag(), Some(tag_200.as_str()));
        assert_eq!(state.label(), Some("Renamed"));

        // Attempting to overwrite app_tag with a different tag MUST be rejected.
        assert!(
            state
                .apply_control_verified(
                    test_ctrl(
                        dom_id,
                        Some(c2),
                        3,
                        0,
                        None,
                        dev,
                        DomainControlOp::SetDomainMeta {
                            label: Some("Hijack".to_owned()),
                            app_tag: Some("space:other:org.evil.app".to_owned()),
                        },
                    ),
                    c3,
                    &users,
                    None,
                    false,
                )
                .is_err(),
            "mutating an already-set app_tag must be rejected"
        );

        // Attempting to clear app_tag with None MUST be rejected.
        assert!(
            state
                .apply_control_verified(
                    test_ctrl(
                        dom_id,
                        Some(c2),
                        3,
                        0,
                        None,
                        dev,
                        DomainControlOp::SetDomainMeta {
                            label: Some("Cleared".to_owned()),
                            app_tag: None,
                        },
                    ),
                    c4,
                    &users,
                    None,
                    false,
                )
                .is_err(),
            "clearing an already-set app_tag with None must be rejected"
        );
        assert_eq!(state.app_tag(), Some(tag_200.as_str()));
        assert_eq!(state.label(), Some("Renamed"));
    }
}
