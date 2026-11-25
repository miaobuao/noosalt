//! L1 AccessDomain primitive with single-level managed `parent_domain`,
//! interval continuous membership check `(P_old, P_new]`, deterministic `Frozen`,
//! two-tier seamless takeover (`DesignatedSuccessor` + parent blind single-seat
//! `AuthorizeChildTakeover`), explicit `HistorySeal` record sets, permanent `DomainRoot`s,
//! and fail-closed pre-rotation barrier.

use std::collections::{BTreeMap, BTreeSet};

use protocol_core::{
    AccessDomainId, CanonicalSet, DecodeError, Decoder, DeviceRef, DomainControlId,
    Ed25519Signature, Encoder, GroupId, InvitationId, ObjectId, RecordId, SchemaVersion, UserId,
    WireValue, WriteGrantId, verify_ed25519,
};

use crate::ceremony::{GrantAudience, JoinGrantSpec, JoinGrantState};
use crate::error::KernelError;
use crate::identity::{DeviceIdentity, UserControlState};

const PURPOSE_DOMAIN_CONTROL: &[u8] = b"noosalt/domain-control/v1";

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
                sealed_records: CanonicalSet::decode(decoder)?,
            }),
            (3, 3) => Ok(Self::AdvanceParentAnchor {
                seal_prev_phase: decoder.boolean()?,
                sealed_records: CanonicalSet::decode(decoder)?,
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
                sealed_records: CanonicalSet::decode(decoder)?,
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
    pub author: DeviceRef,
    pub signature: Ed25519Signature,
}

impl DomainControlRecordV1 {
    fn signable_bytes(
        domain: AccessDomainId,
        prev: Option<DomainControlId>,
        seq: u64,
        owner_epoch: u64,
        parent_control_anchor: Option<DomainControlId>,
        op: &DomainControlOp,
        author: DeviceRef,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(8);
        SchemaVersion.encode(&mut enc);
        domain.encode(&mut enc);
        enc.option(prev.as_ref());
        enc.unsigned(seq);
        enc.unsigned(owner_epoch);
        enc.option(parent_control_anchor.as_ref());
        op.encode(&mut enc);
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
        let author = signer.device_ref();
        let bytes = Self::signable_bytes(
            domain,
            prev,
            seq,
            owner_epoch,
            parent_control_anchor,
            &op,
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
            author,
            signature,
        }
    }

    pub fn control_id(&self) -> DomainControlId {
        let bytes = self.to_canonical_bytes();
        let content = protocol_core::derive_content_hash(&bytes);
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
        encoder.array(9);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        encoder.option(self.prev.as_ref());
        encoder.unsigned(self.seq);
        encoder.unsigned(self.owner_epoch);
        encoder.option(self.parent_control_anchor.as_ref());
        self.op.encode(encoder);
        self.author.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(9)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            domain: AccessDomainId::decode(decoder)?,
            prev: decoder.option()?,
            seq: decoder.unsigned()?,
            owner_epoch: decoder.unsigned()?,
            parent_control_anchor: decoder.option()?,
            op: DomainControlOp::decode(decoder)?,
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
        let mut seal_record_set: Option<BTreeSet<RecordId>> = None;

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
                next_members.insert(*user, *role);
            }
            DomainControlOp::RemoveMember {
                user,
                seal_prev_phase,
                sealed_records,
            } => {
                if *user == self.current_owner {
                    return Err(KernelError::Unauthorized);
                }
                next_members.remove(user);
                if next_designated.is_some_and(|d| d.user == *user) {
                    next_designated = None;
                }
                if *seal_prev_phase {
                    seal_old = true;
                    seal_record_set = Some(sealed_records.iter().copied().collect());
                }
            }
            DomainControlOp::AdvanceParentAnchor {
                seal_prev_phase,
                sealed_records,
            } => {
                if *seal_prev_phase || seal_old {
                    seal_old = true;
                    seal_record_set = Some(sealed_records.iter().copied().collect());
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
                    set.remove(user);
                }
            }
            DomainControlOp::IssueWriteGrant { grant } => {
                self.write_grants.insert(grant.grant_id, grant.clone());
            }
            DomainControlOp::RevokeWriteGrant { grant_id } => {
                self.write_grants.remove(grant_id);
            }
            DomainControlOp::SetDesignatedSuccessor { successor } => {
                if let Some(dev) = successor {
                    if dev.user == self.current_owner || !next_members.contains_key(&dev.user) {
                        return Err(KernelError::TakeoverUnauthorized);
                    }
                    let succ_user = users.get(&dev.user).ok_or(KernelError::UnknownUser)?;
                    if !succ_user.is_device_active(dev.device) {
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
                    GrantAudience::Targeted(expected) if expected != *user => {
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
                state.uses = state.uses.saturating_add(1);
                next_members.insert(*user, state.spec.role);
            }
            DomainControlOp::SetDomainMeta { label, app_tag } => {
                self.label = label.clone();
                self.app_tag = app_tag.clone();
            }
        }

        if let Some(dev) = next_designated
            && !next_members.contains_key(&dev.user)
        {
            next_designated = None;
        }

        if seal_old {
            self.sealed_phases
                .insert(self.head, seal_record_set.unwrap_or_default());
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
            || record.owner_epoch <= self.owner_epoch
            || record.seq != (base_idx as u64).saturating_add(1)
        {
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

        // Seal `base_cid` with the explicit `HistorySeal` record set.
        self.sealed_phases
            .insert(base_cid, sealed_records.iter().copied().collect());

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
