//! L1 AccessDomain primitive with single-level managed `parent_domain`,
//! interval continuous membership check `(P_old, P_new]`, deterministic `Frozen`,
//! `HistorySeal`, and fail-closed pre-rotation barrier.

use std::collections::{BTreeMap, BTreeSet};

use protocol_core::{
    AccessDomainId, DecodeError, Decoder, DeviceRef, DomainControlId, Ed25519Signature, Encoder,
    GroupId, ObjectId, SchemaVersion, UserId, WireValue, WriteGrantId, verify_ed25519,
};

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
    },
    AdvanceParentAnchor {
        seal_prev_phase: bool,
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
            } => {
                encoder.array(3);
                encoder.unsigned(2);
                user.encode(encoder);
                encoder.boolean(*seal_prev_phase);
            }
            Self::AdvanceParentAnchor { seal_prev_phase } => {
                encoder.array(2);
                encoder.unsigned(3);
                encoder.boolean(*seal_prev_phase);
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
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(4)?;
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
            (2, 3) => Ok(Self::RemoveMember {
                user: UserId::decode(decoder)?,
                seal_prev_phase: decoder.boolean()?,
            }),
            (3, 2) => Ok(Self::AdvanceParentAnchor {
                seal_prev_phase: decoder.boolean()?,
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
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainControlRecordV1 {
    pub domain: AccessDomainId,
    pub prev: Option<DomainControlId>,
    pub seq: u64,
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
        parent_control_anchor: Option<DomainControlId>,
        op: &DomainControlOp,
        author: DeviceRef,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(7);
        SchemaVersion.encode(&mut enc);
        domain.encode(&mut enc);
        enc.option(prev.as_ref());
        enc.unsigned(seq);
        enc.option(parent_control_anchor.as_ref());
        op.encode(&mut enc);
        author.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn sign(
        domain: AccessDomainId,
        prev: Option<DomainControlId>,
        seq: u64,
        parent_control_anchor: Option<DomainControlId>,
        op: DomainControlOp,
        signer: &DeviceIdentity,
    ) -> Self {
        let author = signer.device_ref();
        let bytes = Self::signable_bytes(domain, prev, seq, parent_control_anchor, &op, author);
        let signature = signer.signing_key.sign(PURPOSE_DOMAIN_CONTROL, &bytes);
        Self {
            domain,
            prev,
            seq,
            parent_control_anchor,
            op,
            author,
            signature,
        }
    }

    pub fn control_id(&self) -> DomainControlId {
        let bytes = self.to_canonical_bytes();
        // Reuse deterministic BLAKE3 hash via protocol_core::derive_content_hash tag separation
        let content = protocol_core::derive_content_hash(&bytes);
        DomainControlId::from_bytes(*content.as_bytes())
    }

    pub fn verify_signature(&self) -> Result<(), KernelError> {
        let bytes = Self::signable_bytes(
            self.domain,
            self.prev,
            self.seq,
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
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        encoder.option(self.prev.as_ref());
        encoder.unsigned(self.seq);
        encoder.option(self.parent_control_anchor.as_ref());
        self.op.encode(encoder);
        self.author.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            domain: AccessDomainId::decode(decoder)?,
            prev: decoder.option()?,
            seq: decoder.unsigned()?,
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
    pub locked_parent_anchor: Option<DomainControlId>,
    pub current_owner: UserId,
    pub frozen: bool,
    pub members: BTreeMap<UserId, Role>,
    pub groups: BTreeMap<GroupId, BTreeSet<UserId>>,
    pub write_grants: BTreeMap<WriteGrantId, WriteGrantSpec>,
    pub sealed_phases: BTreeSet<DomainControlId>,
    pub control_records: Vec<DomainControlRecordV1>,
    /// Historical member snapshot after each control_id, enabling exact interval checks `(P_old, P_new]`.
    pub members_by_control: BTreeMap<DomainControlId, BTreeMap<UserId, Role>>,
    pub seq_by_control: BTreeMap<DomainControlId, usize>,
}

impl DomainState {
    pub fn from_genesis(
        record: DomainControlRecordV1,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
    ) -> Result<Self, KernelError> {
        record.verify_signature()?;
        if record.prev.is_some() || record.seq != 0 {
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
        let mut seq_by_control = BTreeMap::new();
        seq_by_control.insert(cid, 0);

        Ok(Self {
            genesis: spec.clone(),
            head: cid,
            locked_parent_anchor: spec.parent_control_anchor,
            current_owner: spec.founder,
            frozen: false,
            members,
            groups: BTreeMap::new(),
            write_grants: BTreeMap::new(),
            sealed_phases: BTreeSet::new(),
            control_records: vec![record],
            members_by_control,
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
        // Also ensure present at new_anchor (covers old_idx == new_idx).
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
        let local_role = *self.members.get(&user)?;
        match (parent, self.locked_parent_anchor) {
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
        if record.domain != self.genesis.domain
            || record.prev != Some(self.head)
            || record.seq != self.control_records.len() as u64
        {
            return Err(KernelError::InvalidControlChain);
        }

        // Check device is active in UserControl.
        let user_state = users
            .get(&record.author.user)
            .ok_or(KernelError::UnknownUser)?;
        if !user_state.is_device_active(record.author.device) {
            return Err(KernelError::DeviceRetired);
        }

        // Evaluate deterministic Frozen if sole child Owner was revoked in parent.
        if self.evaluate_parent_freeze(parent) {
            return Err(KernelError::DomainFrozen);
        }

        // Single-writer control check: ONLY current_owner may extend DomainControl (prevents competing takeovers!).
        if record.author.user != self.current_owner {
            return Err(KernelError::Unauthorized);
        }

        // For managed child domains, enforce monotonic parent_control_anchor & continuous interval membership!
        let mut next_members = self.members.clone();
        let mut next_anchor = self.locked_parent_anchor;
        let mut seal_old = false;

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

        match &record.op {
            DomainControlOp::Genesis { .. } => return Err(KernelError::InvalidControlChain),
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
            } => {
                if *user == self.current_owner {
                    return Err(KernelError::Unauthorized);
                }
                next_members.remove(user);
                if *seal_prev_phase {
                    seal_old = true;
                }
            }
            DomainControlOp::AdvanceParentAnchor { seal_prev_phase } => {
                if *seal_prev_phase {
                    seal_old = true;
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
        }

        if seal_old {
            self.sealed_phases.insert(self.head);
        }
        let next_idx = self.control_records.len();
        self.members = next_members;
        self.locked_parent_anchor = next_anchor;
        self.head = cid;
        self.members_by_control.insert(cid, self.members.clone());
        self.seq_by_control.insert(cid, next_idx);
        self.control_records.push(record);
        Ok(cid)
    }
}
