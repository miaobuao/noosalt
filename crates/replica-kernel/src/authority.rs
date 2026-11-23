use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use protocol_crypto::{
    DeviceSigner, DeviceSigningPurpose, RecoverySigner, RecoverySigningPurpose, SigningDomain,
    verify_ed25519_signature,
};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::control::ControlScope;
use protocol_types::envelope::DomainIndexCommitment;
use protocol_types::seal::HistorySeal;
use protocol_types::{
    AccessDomainId, CanonicalSet, DomainControlId, DomainVisibility, Ed25519Signature, FactId,
    GroupId, IntentNonce, InvitationId, ManagementKeyId, ObjectId, ResourceId, ResourceWritePolicy,
    UserControlId, UserId,
};

use crate::control::{ControlAction, next};
use crate::files::ValidatedSeal;
use crate::grants::{GrantAudience, SignedGrantV1};
use crate::identity::VerifiedDevice;
use crate::journal::{Entry, Journal};
use crate::keys::{
    DomainIndexBinding, HistoryGrantSource, HistoryKeyGrant, KeyDistribution,
    KeyDistributionPayload, PhaseAccessGrant, PhaseAccessGrantSource, PhaseKeySource,
    PhaseSecretBinding,
};
use crate::persistent_map::{PersistentMap, PersistentSet};
use crate::{
    Appointment, ControlRecord, ControlStatus, DeviceRef, Request, RuleError, SignedRequest,
    Subject,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Owner,
    Manager { editors: bool, viewers: bool },
    Editor,
    Viewer,
}

impl Role {
    pub fn can_edit(self) -> bool {
        self != Self::Viewer
    }

    pub fn is_manager_or_owner(self) -> bool {
        matches!(self, Self::Owner | Self::Manager { .. })
    }

    fn can_host(self) -> bool {
        matches!(self, Self::Owner | Self::Manager { .. })
    }

    pub fn can_manage(self, target: Self) -> bool {
        match (self, target) {
            (Self::Owner, _) => true,
            (Self::Manager { editors, .. }, Self::Editor) => editors,
            (Self::Manager { viewers, .. }, Self::Viewer) => viewers,
            _ => false,
        }
    }

    fn intersect(self, other: Self) -> Self {
        match (self, other) {
            (Self::Viewer, _) | (_, Self::Viewer) => Self::Viewer,
            (Self::Editor, _) | (_, Self::Editor) => Self::Editor,
            (
                Self::Manager {
                    editors: a,
                    viewers: b,
                },
                Self::Manager {
                    editors: c,
                    viewers: d,
                },
            ) => Self::Manager {
                editors: a && c,
                viewers: b && d,
            },
            (role, Self::Owner) | (Self::Owner, role) => role,
        }
    }
}

impl WireValue for Role {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Owner => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::Manager { editors, viewers } => {
                encoder.array(3);
                encoder.unsigned(1);
                encoder.boolean(*editors);
                encoder.boolean(*viewers);
            }
            Self::Editor => {
                encoder.array(1);
                encoder.unsigned(2);
            }
            Self::Viewer => {
                encoder.array(1);
                encoder.unsigned(3);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        match (fields, decoder.unsigned()?) {
            (1, 0) => Ok(Self::Owner),
            (3, 1) => Ok(Self::Manager {
                editors: decoder.boolean()?,
                viewers: decoder.boolean()?,
            }),
            (1, 2) => Ok(Self::Editor),
            (1, 3) => Ok(Self::Viewer),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DomainChange {
    Seal,
    /// Also rotates after device changes without inventing a membership change.
    RotateSecret {
        distribution: Box<KeyDistribution>,
    },
    GrantHistory {
        grant: Box<HistoryKeyGrant>,
    },
    SetMember {
        user: UserId,
        role: Option<Role>,
    },
    Handoff {
        manager: Appointment,
        host: DeviceRef,
    },
    TransferOwnership {
        to: UserId,
        manager: Appointment,
        host: DeviceRef,
    },
    AdmitMemberWithGrant {
        grant: Box<SignedGrantV1>,
        user: UserId,
        phase_grant: Option<Box<PhaseAccessGrant>>,
    },
    RevokeGrant {
        grant_id: InvitationId,
    },
    SetGroupMember {
        group: GroupId,
        user: UserId,
        active: bool,
    },
    RevokeWriteGrant {
        grant: InvitationId,
    },
    GrantPhaseAccess {
        grant: Box<PhaseAccessGrant>,
    },
}

impl DomainChange {
    pub fn next_host(&self) -> Option<DeviceRef> {
        match self {
            Self::Handoff { host, .. } | Self::TransferOwnership { host, .. } => Some(*host),
            _ => None,
        }
    }
}

impl WireValue for DomainChange {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Seal => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::RotateSecret { distribution } => {
                encoder.array(2);
                encoder.unsigned(4);
                distribution.encode(encoder);
            }
            Self::GrantHistory { grant } => {
                encoder.array(2);
                encoder.unsigned(5);
                grant.encode(encoder);
            }
            Self::SetMember { user, role } => {
                encoder.array(3);
                encoder.unsigned(1);
                user.encode(encoder);
                match role {
                    Some(role) => role.encode(encoder),
                    None => encoder.null(),
                }
            }
            Self::Handoff { manager, host } => {
                encoder.array(3);
                encoder.unsigned(2);
                manager.encode(encoder);
                host.encode(encoder);
            }
            Self::TransferOwnership { to, manager, host } => {
                encoder.array(4);
                encoder.unsigned(3);
                to.encode(encoder);
                manager.encode(encoder);
                host.encode(encoder);
            }
            Self::AdmitMemberWithGrant {
                grant,
                user,
                phase_grant,
            } => {
                encoder.array(4);
                encoder.unsigned(6);
                grant.encode(encoder);
                user.encode(encoder);
                match phase_grant {
                    Some(pg) => pg.encode(encoder),
                    None => encoder.null(),
                }
            }
            Self::RevokeGrant { grant_id } => {
                encoder.array(2);
                encoder.unsigned(7);
                grant_id.encode(encoder);
            }
            Self::GrantPhaseAccess { grant } => {
                encoder.array(2);
                encoder.unsigned(8);
                grant.encode(encoder);
            }
            Self::SetGroupMember {
                group,
                user,
                active,
            } => {
                encoder.array(4);
                encoder.unsigned(9);
                group.encode(encoder);
                user.encode(encoder);
                encoder.boolean(*active);
            }
            Self::RevokeWriteGrant { grant } => {
                encoder.array(2);
                encoder.unsigned(10);
                grant.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        match (fields, decoder.unsigned()?) {
            (1, 0) => Ok(Self::Seal),
            (3, 1) => Ok(Self::SetMember {
                user: UserId::decode(decoder)?,
                role: decoder.optional()?,
            }),
            (3, 2) => Ok(Self::Handoff {
                manager: Appointment::decode(decoder)?,
                host: DeviceRef::decode(decoder)?,
            }),
            (4, 3) => Ok(Self::TransferOwnership {
                to: UserId::decode(decoder)?,
                manager: Appointment::decode(decoder)?,
                host: DeviceRef::decode(decoder)?,
            }),
            (2, 4) => Ok(Self::RotateSecret {
                distribution: Box::new(KeyDistribution::decode(decoder)?),
            }),
            (2, 5) => Ok(Self::GrantHistory {
                grant: Box::new(HistoryKeyGrant::decode(decoder)?),
            }),
            (4, 6) => Ok(Self::AdmitMemberWithGrant {
                grant: Box::new(SignedGrantV1::decode(decoder)?),
                user: UserId::decode(decoder)?,
                phase_grant: decoder.optional()?.map(Box::new),
            }),
            (2, 7) => Ok(Self::RevokeGrant {
                grant_id: InvitationId::decode(decoder)?,
            }),
            (4, 9) => Ok(Self::SetGroupMember {
                group: GroupId::decode(decoder)?,
                user: UserId::decode(decoder)?,
                active: decoder.boolean()?,
            }),
            (2, 10) => Ok(Self::RevokeWriteGrant {
                grant: InvitationId::decode(decoder)?,
            }),
            (2, 8) => Ok(Self::GrantPhaseAccess {
                grant: Box::new(PhaseAccessGrant::decode(decoder)?),
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainProposal {
    pub change: DomainChange,
    /// Additions only. There is deliberately no replacement or removal field.
    pub seal: HistorySeal,
}

impl ControlAction for DomainProposal {
    type Predecessor = DomainControlId;
    fn predecessor_object_id(id: DomainControlId) -> ObjectId {
        id.object_id()
    }
}

impl WireValue for DomainProposal {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.change.encode(encoder);
        self.seal.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            change: DomainChange::decode(decoder)?,
            seal: HistorySeal::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainGenesis {
    pub domain: AccessDomainId,
    pub owner: DeviceRef,
    pub manager: Appointment,
    pub host: DeviceRef,
    pub index_commitment: DomainIndexCommitment,
    pub visibility: DomainVisibility,
    pub nonce: IntentNonce,
    pub signature: Ed25519Signature,
}

impl DomainGenesis {
    pub fn sign(
        domain: AccessDomainId,
        owner: DeviceRef,
        manager: Appointment,
        host: DeviceRef,
        index_commitment: DomainIndexCommitment,
        nonce: IntentNonce,
        signer: &impl DeviceSigner,
    ) -> Result<Self, RuleError> {
        Self::sign_with_visibility(
            domain,
            owner,
            manager,
            host,
            index_commitment,
            DomainVisibility::PrivateEncrypted,
            nonce,
            signer,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn sign_with_visibility(
        domain: AccessDomainId,
        owner: DeviceRef,
        manager: Appointment,
        host: DeviceRef,
        index_commitment: DomainIndexCommitment,
        visibility: DomainVisibility,
        nonce: IntentNonce,
        signer: &impl DeviceSigner,
    ) -> Result<Self, RuleError> {
        if signer.device_id() != owner.subject.device {
            return Err(RuleError::WrongSubject);
        }
        let mut genesis = Self {
            domain,
            owner,
            manager,
            host,
            index_commitment,
            visibility,
            nonce,
            signature: Ed25519Signature::from_bytes([0; 64]),
        };
        genesis.signature =
            signer.sign_device(DeviceSigningPurpose::DomainRequest, &genesis.body_bytes())?;
        Ok(genesis)
    }

    fn body_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.array(if self.visibility == DomainVisibility::PublicRead {
            8
        } else {
            7
        });
        SchemaVersion.encode(&mut encoder);
        self.domain.encode(&mut encoder);
        self.owner.encode(&mut encoder);
        self.manager.encode(&mut encoder);
        self.host.encode(&mut encoder);
        self.index_commitment.encode(&mut encoder);
        self.nonce.encode(&mut encoder);
        if self.visibility == DomainVisibility::PublicRead {
            self.visibility.encode(&mut encoder);
        }
        encoder.into_bytes()
    }

    pub fn id(&self) -> DomainControlId {
        DomainControlId::from_object_id(ObjectId::for_stored_object(&self.to_canonical_bytes()))
    }

    pub fn user_control_dependencies(&self) -> [(UserId, UserControlId); 2] {
        [
            (self.owner.subject.user, self.owner.control),
            (self.host.subject.user, self.host.control),
        ]
    }
}

impl ControlRecord<DomainProposal> {
    /// Identity controls explicitly referenced by this signed domain control,
    /// in intake dependency order. Callers may deduplicate repeated pairs.
    pub fn user_control_dependencies(&self) -> Vec<(UserId, UserControlId)> {
        let request = &self.request.body;
        let mut required = vec![
            (request.requester.subject.user, request.requester.control),
            (self.host.subject.user, self.host.control),
        ];
        if let Some(host) = request.action.change.next_host() {
            required.push((host.subject.user, host.control));
        }
        match &request.action.change {
            DomainChange::RotateSecret { distribution } => {
                if let Some(shard) = distribution.inline_shard() {
                    required.extend(shard.identities.iter().map(|(&u, &c)| (u, c)));
                }
            }
            DomainChange::GrantHistory { grant } => {
                required.extend(
                    grant
                        .plan
                        .recipients
                        .identities
                        .iter()
                        .map(|(&u, &c)| (u, c)),
                );
            }
            DomainChange::AdmitMemberWithGrant {
                grant, phase_grant, ..
            } => {
                required.push((grant.issuer.subject.user, grant.issuer.control));
                if let Some(pg) = phase_grant {
                    required.extend(pg.plan.identities.iter().map(|(&u, &c)| (u, c)));
                }
            }
            DomainChange::GrantPhaseAccess { grant } => {
                required.extend(grant.plan.identities.iter().map(|(&u, &c)| (u, c)));
            }
            DomainChange::Seal
            | DomainChange::SetMember { .. }
            | DomainChange::RevokeGrant { .. }
            | DomainChange::SetGroupMember { .. }
            | DomainChange::RevokeWriteGrant { .. }
            | DomainChange::Handoff { .. }
            | DomainChange::TransferOwnership { .. } => {}
        }
        required
    }
}

impl WireValue for DomainGenesis {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.bytes(&self.body_bytes());
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let mut body = Decoder::new(decoder.bytes()?);
        let len = body.array_len()?;
        if len != 7 && len != 8 {
            return Err(DecodeError::UnsupportedProfile);
        }
        SchemaVersion::decode(&mut body)?;
        let domain = AccessDomainId::decode(&mut body)?;
        let owner = DeviceRef::decode(&mut body)?;
        let manager = Appointment::decode(&mut body)?;
        let host = DeviceRef::decode(&mut body)?;
        let index_commitment = DomainIndexCommitment::decode(&mut body)?;
        let nonce = IntentNonce::decode(&mut body)?;
        let visibility = if len == 8 {
            let vis = DomainVisibility::decode(&mut body)?;
            if vis != DomainVisibility::PublicRead {
                return Err(DecodeError::NonCanonical);
            }
            vis
        } else {
            DomainVisibility::PrivateEncrypted
        };
        let value = Self {
            domain,
            owner,
            manager,
            host,
            index_commitment,
            visibility,
            nonce,
            signature: Ed25519Signature::decode(decoder)?,
        };
        body.finish()?;
        Ok(value)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainRecovery {
    pub domain: AccessDomainId,
    pub owner: UserId,
    pub parents: CanonicalSet<DomainControlId>,
    pub selected: DomainControlId,
    pub manager: Appointment,
    pub host: DeviceRef,
    pub nonce: IntentNonce,
    pub signature: Ed25519Signature,
}

impl DomainRecovery {
    pub fn sign(mut body: Self, signer: &impl RecoverySigner) -> Result<Self, RuleError> {
        if body.owner != signer.user_id() {
            return Err(RuleError::WrongSubject);
        }
        body.signature =
            signer.sign_recovery(RecoverySigningPurpose::RecoverDomain, &body.body_bytes())?;
        Ok(body)
    }

    fn body_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.array(8);
        SchemaVersion.encode(&mut encoder);
        self.domain.encode(&mut encoder);
        self.owner.encode(&mut encoder);
        self.parents.encode(&mut encoder);
        self.selected.encode(&mut encoder);
        self.manager.encode(&mut encoder);
        self.host.encode(&mut encoder);
        self.nonce.encode(&mut encoder);
        encoder.into_bytes()
    }

    pub fn id(&self) -> DomainControlId {
        DomainControlId::from_object_id(ObjectId::for_stored_object(&self.to_canonical_bytes()))
    }

    pub fn user_control_dependencies(&self) -> [(UserId, UserControlId); 1] {
        [(self.host.subject.user, self.host.control)]
    }
}

impl WireValue for DomainRecovery {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.bytes(&self.body_bytes());
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let mut body = Decoder::new(decoder.bytes()?);
        body.array(8)?;
        SchemaVersion::decode(&mut body)?;
        let value = Self {
            domain: AccessDomainId::decode(&mut body)?,
            owner: UserId::decode(&mut body)?,
            parents: CanonicalSet::decode(&mut body)?,
            selected: DomainControlId::decode(&mut body)?,
            manager: Appointment::decode(&mut body)?,
            host: DeviceRef::decode(&mut body)?,
            nonce: IntentNonce::decode(&mut body)?,
            signature: Ed25519Signature::decode(decoder)?,
        };
        body.finish()?;
        Ok(value)
    }
}

#[derive(Clone, Copy)]
struct DomainMember {
    role: Role,
    // Control that introduced this uninterrupted membership tenure.
    // Admitted once that control is ready in the journal; removal and
    // re-addition record the new introducing control.
    introduced_by: DomainControlId,
}

#[derive(Clone)]
struct DomainState {
    visibility: DomainVisibility,
    members: PersistentMap<UserId, DomainMember>,
    owner: UserId,
    manager: Appointment,
    management_keys: PersistentSet<ManagementKeyId>,
    phase: u64,
    phase_policies: PersistentSet<DomainControlId>,
    keys: Option<Arc<PhaseKeySource>>,
    revoked_grants: PersistentSet<InvitationId>,
    grant_uses: PersistentMap<InvitationId, u32>,
    groups: PersistentMap<GroupId, DomainGroupState>,
    revoked_write_grants: PersistentSet<InvitationId>,
}

/// Exact policy evidence for historical validation, not current service access.
/// Active membership and revocation barrier for one scoped write group.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct DomainGroupState {
    pub(crate) members: PersistentSet<UserId>,
    pub(crate) epoch: u64,
    pub(crate) epoch_start: Option<DomainControlId>,
}

pub struct WriterAuthorization {
    pub(crate) domain: AccessDomainId,
    pub(crate) domain_genesis: DomainControlId,
    pub(crate) policy: DomainControlId,
    pub(crate) phase: u64,
    pub(crate) device: DeviceRef,
    pub(crate) role: Role,
    pub(crate) groups: BTreeSet<GroupId>,
    pub(crate) manager_users: BTreeSet<UserId>,
    pub(crate) revoked_write_grants: PersistentSet<InvitationId>,
}

impl WriterAuthorization {
    pub(crate) fn in_write_group(&self, policy: ResourceWritePolicy) -> bool {
        match policy {
            ResourceWritePolicy::Group(group) => self.groups.contains(&group),
            _ => false,
        }
    }

    /// Verify syntactic signature, scope, revocation status, and issuer domain role
    /// for an off-chain `GrantAction::WriteResource`. Caller (`Kernel`) must also
    /// verify the issuer device identity and live head revocation/role when admitting.
    pub(crate) fn has_valid_write_grant(
        &self,
        fact: &crate::files::ResourceFact,
    ) -> Result<bool, RuleError> {
        let Some(grant) = fact.write_grant.as_deref() else {
            return Ok(false);
        };
        grant.verify_signature()?;
        let Some(action) = grant.write_resource() else {
            return Err(RuleError::InvalidChange);
        };
        if action.domain != fact.domain
            || action.domain != self.domain
            || action.domain_genesis != self.domain_genesis
            || action.resource != fact.resource
        {
            return Err(RuleError::WrongScope);
        }
        if action.grantee != fact.author.subject.user || action.grantee != self.device.subject.user
        {
            return Err(RuleError::WrongSubject);
        }
        if self.revoked_write_grants.contains(&grant.grant_id)
            || !self.manager_users.contains(&grant.issuer.subject.user)
        {
            return Err(RuleError::NotAuthorized);
        }
        Ok(true)
    }
}

pub struct Authority {
    domain: AccessDomainId,
    visibility: DomainVisibility,
    index: DomainIndexBinding,
    journal: Journal<DomainState>,
    domain_control: crate::lifetime::Lifetime,
    participants: PersistentSet<UserId>,
    pending: PersistentMap<ObjectId, Arc<ControlRecord<DomainProposal>>>,
    non_empty_seals: PersistentSet<DomainControlId>,
    selected_history: history::SelectedHistory,
    history_grants: PersistentMap<DomainControlId, Arc<HistoryGrantSource>>,
    // Derived from completed grants on the selected branch, never persisted or
    // accepted independently of their original signed control evidence.
    history_readers: Arc<BTreeSet<(ObjectId, UserId)>>,
    phase_grants: PersistentMap<DomainControlId, Arc<PhaseAccessGrantSource>>,
    phase_grant_readers: Arc<BTreeSet<(ObjectId, UserId)>>,
    key_sources: PersistentMap<ObjectId, Arc<PhaseKeySource>>,
    known_grants: PersistentMap<InvitationId, Arc<SignedGrantV1>>,
    confirmations: seals::Confirmations,
    management_suspended: bool,
}

/// A unique, live control projection, not completed metadata or key readiness.
pub(crate) struct QualifiedDomainHead<'a> {
    domain: AccessDomainId,
    control: DomainControlId,
    state: &'a DomainState,
}

impl<'a> QualifiedDomainHead<'a> {
    pub(crate) fn control(&self) -> DomainControlId {
        self.control
    }

    pub(crate) fn resource_scope(&self, resource: ResourceId) -> ResourceSealValidationScope<'a> {
        ResourceSealValidationScope {
            domain: self.domain,
            resource,
            phase: self.state.phase,
            policies: &self.state.phase_policies,
        }
    }
}

impl Authority {
    pub fn initialize(
        genesis: &DomainGenesis,
        owner: &VerifiedDevice,
        host: &VerifiedDevice,
    ) -> Result<Self, RuleError> {
        if genesis.owner != owner.reference()
            || genesis.host != host.reference()
            || genesis.manager.host != host.reference().subject
            || genesis.owner.subject.user != genesis.host.subject.user
        {
            return Err(RuleError::WrongSubject);
        }
        genesis
            .manager
            .verify(ControlScope::Domain(genesis.domain), 0)?;
        verify_ed25519_signature(
            genesis.owner.subject.device.as_bytes(),
            SigningDomain::DomainRequest,
            &genesis.body_bytes(),
            &genesis.signature,
        )?;
        let genesis_id = genesis.id();
        let state = DomainState {
            visibility: genesis.visibility,
            members: PersistentMap::from([(
                genesis.owner.subject.user,
                DomainMember {
                    role: Role::Owner,
                    introduced_by: genesis_id,
                },
            )]),
            owner: genesis.owner.subject.user,
            manager: genesis.manager.clone(),
            management_keys: PersistentSet::from([genesis.manager.public_key]),
            phase: 0,
            phase_policies: PersistentSet::from([genesis_id]),
            keys: None,
            revoked_grants: PersistentSet::new(),
            grant_uses: PersistentMap::new(),
            groups: PersistentMap::new(),
            revoked_write_grants: PersistentSet::new(),
        };
        Ok(Self {
            domain: genesis.domain,
            visibility: genesis.visibility,
            index: DomainIndexBinding {
                domain: genesis.domain,
                genesis: genesis_id,
                commitment: genesis.index_commitment,
            },
            journal: Journal::new(genesis_id.object_id(), state),
            domain_control: crate::lifetime::Lifetime::default(),
            participants: PersistentSet::from([genesis.owner.subject.user]),
            pending: PersistentMap::new(),
            non_empty_seals: PersistentSet::new(),
            selected_history: history::SelectedHistory::new(genesis_id),
            history_grants: PersistentMap::new(),
            history_readers: Arc::new(BTreeSet::new()),
            phase_grants: PersistentMap::new(),
            phase_grant_readers: Arc::new(BTreeSet::new()),
            key_sources: PersistentMap::new(),
            known_grants: PersistentMap::new(),
            confirmations: seals::Confirmations::default(),
            management_suspended: false,
        })
    }

    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }
    pub fn visibility(&self) -> DomainVisibility {
        self.visibility
    }
    pub fn domain_index_binding(&self) -> &DomainIndexBinding {
        &self.index
    }
    pub fn generation(&self) -> u64 {
        self.journal.generation()
    }
    pub(crate) fn revision(&self) -> &crate::lifetime::Revision {
        self.journal.revision()
    }
    pub(crate) fn control_revision(&self) -> &crate::lifetime::Revision {
        self.domain_control.revision()
    }
    pub(crate) fn management_suspended(&self) -> bool {
        self.management_suspended
    }
    pub(crate) fn clear_management_suspension_for_anchored_import(&mut self) {
        self.management_suspended = false;
    }
    pub(crate) fn has_non_empty_seal(&self, id: DomainControlId) -> bool {
        self.non_empty_seals.contains(&id)
    }
    pub fn has_control(&self, id: DomainControlId) -> bool {
        self.journal.contains(id.object_id())
    }
    /// Users ever introduced by genesis or a committed/pending member grant.
    /// Retained even after removal so historical authors remain verifiable.
    pub fn has_participant(&self, user: UserId) -> bool {
        self.participants.contains(&user)
    }
    pub fn is_control_ready(&self, id: DomainControlId) -> Result<bool, RuleError> {
        Ok(self.journal.get(id.object_id())?.ready)
    }

    /// Ready controls need no further seal settlement, regardless of their
    /// original commitment. Closed or unknown controls cannot be planned.
    pub fn is_seal_empty(&self, id: DomainControlId) -> Result<bool, RuleError> {
        if self
            .journal
            .get(id.object_id())
            .is_ok_and(|entry| entry.ready)
        {
            return Ok(true);
        }
        self.pending(id).ok_or(RuleError::ClosedPhase)?;
        Ok(!self.non_empty_seals.contains(&id))
    }

    /// Unique live head, including a head whose metadata seal is pending.
    pub fn qualified_control(&self) -> Result<DomainControlId, RuleError> {
        Ok(self.qualified_head()?.control())
    }
    /// Includes retained fork branches; not necessarily the current seal basis.
    pub fn is_confirmed(&self, id: FactId) -> bool {
        self.confirmations.contains(id)
    }
    pub(crate) fn management_hosts(&self) -> BTreeSet<Subject> {
        let mut hosts = BTreeSet::new();
        for head in self.journal.heads() {
            if let Ok(entry) = self.journal.get(*head) {
                hosts.insert(entry.state.manager.host);
            }
        }
        for record in self.pending.values() {
            hosts.insert(record.host.subject);
            hosts.extend(
                record
                    .request
                    .body
                    .action
                    .change
                    .next_host()
                    .map(|h| h.subject),
            );
        }
        hosts
    }
    pub(crate) fn suspend_management(&mut self) -> Result<(), RuleError> {
        if !self.management_suspended {
            self.management_suspended = true;
            self.journal.invalidate()?;
        }
        Ok(())
    }
    fn require_management(&self) -> Result<(), RuleError> {
        if self.management_suspended {
            Err(RuleError::ManagementHostUnavailable)
        } else {
            Ok(())
        }
    }
    pub(crate) fn scope_users(&self) -> BTreeSet<UserId> {
        let mut users = BTreeSet::new();
        for head in self.journal.heads() {
            if let Ok(entry) = self.journal.get(*head) {
                users.extend(entry.state.members.keys());
            }
        }
        // Only removal drops a branch member. Its pending record retains that
        // dependency without rescanning every predecessor's complete member map.
        for record in self.pending.values() {
            if let DomainChange::SetMember { user, role: None } = &record.request.body.action.change
            {
                users.insert(*user);
            }
        }
        users
    }
    pub(crate) fn is_user_in_scope(&self, user: UserId) -> bool {
        if self.journal.heads().iter().any(|head| {
            self.journal
                .get(*head)
                .is_ok_and(|entry| entry.state.members.contains_key(&user))
        }) {
            return true;
        }
        self.pending.values().any(|record| {
            matches!(
                record.request.body.action.change,
                DomainChange::SetMember {
                    user: pending_user,
                    role: None,
                } if pending_user == user
            )
        })
    }

    fn is_member_admitted(&self, member: &DomainMember) -> bool {
        self.journal.all_ready()
            || self
                .journal
                .get(member.introduced_by.object_id())
                .is_ok_and(|entry| entry.ready)
    }

    pub fn status(&self) -> ControlStatus {
        self.journal.status()
    }
    pub fn heads(&self) -> CanonicalSet<DomainControlId> {
        CanonicalSet::new(
            self.journal
                .heads()
                .iter()
                .copied()
                .map(DomainControlId::from_object_id)
                .collect(),
        )
    }
    pub fn current_control(&self) -> Result<DomainControlId, RuleError> {
        Ok(DomainControlId::from_object_id(self.journal.current()?.0))
    }
    pub fn manager(&self) -> Result<&Appointment, RuleError> {
        self.require_management()?;
        Ok(&self.journal.current()?.1.manager)
    }
    pub fn current_phase(&self) -> Result<u64, RuleError> {
        Ok(self.journal.current()?.1.phase)
    }

    pub fn qualified_phase(&self) -> Result<u64, RuleError> {
        Ok(self.qualified_head()?.state.phase)
    }

    pub fn can_read(&self, user: UserId) -> Result<(), RuleError> {
        self.qualified_head()?
            .state
            .members
            .get(&user)
            .filter(|member| self.is_member_admitted(member))
            .map(|_| ())
            .ok_or(RuleError::NotAuthorized)
    }

    /// Read authorization for encrypted domain payloads: `PublicRead` allows
    /// non-member reads while `PrivateEncrypted` remains member-only.
    pub fn can_read_content(&self, user: UserId) -> Result<(), RuleError> {
        let head = self.qualified_head()?;
        if head.state.visibility == DomainVisibility::PublicRead {
            return Ok(());
        }
        self.can_read(user)
    }

    pub fn is_group_member(&self, group: GroupId, user: UserId) -> Result<bool, RuleError> {
        let head = self.qualified_head()?;
        Ok(head
            .state
            .groups
            .get(&group)
            .is_some_and(|state| state.members.contains(&user)))
    }

    pub fn group_epoch(&self, group: GroupId) -> Result<(u64, Option<DomainControlId>), RuleError> {
        let head = self.qualified_head()?;
        Ok(head
            .state
            .groups
            .get(&group)
            .map_or((0, None), |state| (state.epoch, state.epoch_start)))
    }

    pub fn is_write_grant_revoked(&self, grant: InvitationId) -> Result<bool, RuleError> {
        Ok(self
            .qualified_head()?
            .state
            .revoked_write_grants
            .contains(&grant))
    }

    /// Enforce per-group scoped write barrier: if a group removed a member after
    /// `cited_policy` (bumping `epoch` and setting `epoch_start`), writes to that
    /// group's resources citing controls before the barrier fail with `ClosedPhase`
    /// without disrupting other groups or policies.
    pub fn check_group_write_barrier(
        &self,
        group: GroupId,
        cited_policy: DomainControlId,
    ) -> Result<(), RuleError> {
        let head = self.qualified_head()?;
        let (head_epoch, head_start) = head
            .state
            .groups
            .get(&group)
            .map_or((0, None), |state| (state.epoch, state.epoch_start));
        let cited_entry = self.control_entry(cited_policy.object_id())?;
        let cited_epoch = cited_entry
            .state
            .groups
            .get(&group)
            .map_or(0, |state| state.epoch);
        if cited_epoch != head_epoch
            || head_start.is_some_and(|start| !self.selected_history.contains(cited_policy, start))
        {
            return Err(RuleError::ClosedPhase);
        }
        Ok(())
    }

    pub(crate) fn qualified_head(&self) -> Result<QualifiedDomainHead<'_>, RuleError> {
        self.require_management()?;
        if self.status() == ControlStatus::Fork {
            return Err(RuleError::ControlFork);
        }
        let &id = self.journal.heads().first().ok_or(RuleError::ControlFork)?;
        Ok(QualifiedDomainHead {
            domain: self.domain,
            control: DomainControlId::from_object_id(id),
            state: &self.journal.get(id)?.state,
        })
    }

    pub fn can_edit(&self, user: UserId) -> Result<(), RuleError> {
        self.require_management()?;
        if self
            .journal
            .current()?
            .1
            .members
            .get(&user)
            .is_some_and(|member| member.role.can_edit())
        {
            Ok(())
        } else {
            Err(RuleError::NotAuthorized)
        }
    }

    pub fn current_role(&self, user: UserId) -> Result<Role, RuleError> {
        self.require_management()?;
        self.journal
            .current()?
            .1
            .members
            .get(&user)
            .map(|member| member.role)
            .ok_or(RuleError::NotAuthorized)
    }

    pub fn members(&self) -> Result<Vec<UserId>, RuleError> {
        Ok(self.journal.current()?.1.members.keys().copied().collect())
    }

    pub fn has_non_empty_seals(&self) -> bool {
        !self.non_empty_seals.is_empty()
    }

    pub fn is_grant_revoked(&self, grant_id: InvitationId) -> Result<bool, RuleError> {
        Ok(self.journal.current()?.1.revoked_grants.contains(&grant_id))
    }

    pub fn grant_use_count(&self, grant_id: InvitationId) -> Result<u32, RuleError> {
        Ok(self
            .journal
            .current()?
            .1
            .grant_uses
            .get(&grant_id)
            .copied()
            .unwrap_or(0))
    }

    pub fn revoked_grants(&self) -> Result<BTreeSet<InvitationId>, RuleError> {
        Ok(self
            .journal
            .current()?
            .1
            .revoked_grants
            .iter()
            .copied()
            .collect())
    }

    pub fn groups(&self) -> Result<BTreeMap<GroupId, BTreeSet<UserId>>, RuleError> {
        Ok(self
            .qualified_head()?
            .state
            .groups
            .iter()
            .map(|(&group, state)| (group, state.members.iter().copied().collect()))
            .collect())
    }

    pub fn revoked_write_grants(&self) -> Result<BTreeSet<InvitationId>, RuleError> {
        Ok(self
            .qualified_head()?
            .state
            .revoked_write_grants
            .iter()
            .copied()
            .collect())
    }

    pub fn grant_uses(&self) -> Result<BTreeMap<InvitationId, u32>, RuleError> {
        Ok(self
            .journal
            .current()?
            .1
            .grant_uses
            .iter()
            .map(|(&id, &count)| (id, count))
            .collect())
    }

    pub fn known_grants(&self) -> Vec<SignedGrantV1> {
        self.known_grants.values().map(|g| (**g).clone()).collect()
    }

    pub fn has_phase_grant_for(&self, subject: Subject, distribution: ObjectId) -> bool {
        self.phase_grant_for(subject, distribution).is_some()
    }

    pub(crate) fn phase_grant_for(
        &self,
        subject: Subject,
        distribution: ObjectId,
    ) -> Option<&Arc<PhaseAccessGrantSource>> {
        if self.status() == ControlStatus::Fork {
            return None;
        }
        let head = DomainControlId::from_object_id(*self.journal.heads().first()?);
        self.phase_grants
            .iter()
            .filter(|(grant_control, grant_source)| {
                self.control_entry(grant_control.object_id()).is_ok()
                    && self.selected_history.contains(head, **grant_control)
                    && grant_source.grant.source_binding.distribution == distribution
                    && crate::kernel::envelope_for_slice(&grant_source.grant.envelopes, subject)
                        .is_ok()
            })
            .max_by_key(|(grant_control, _)| {
                self.selected_history.depth(**grant_control).unwrap_or(0)
            })
            .map(|(_, source)| source)
    }

    pub(crate) fn is_current_key_source(&self, source: &PhaseKeySource) -> bool {
        self.qualified_head()
            .ok()
            .and_then(|head| head.state.keys.as_ref())
            .is_some_and(|keys| std::ptr::eq(keys.as_ref(), source))
    }

    pub(crate) fn matching_phase_grants(
        &self,
        distribution: ObjectId,
    ) -> Vec<Arc<PhaseAccessGrantSource>> {
        if self.status() == ControlStatus::Fork {
            return Vec::new();
        }
        let Some(&head_obj) = self.journal.heads().first() else {
            return Vec::new();
        };
        let head = DomainControlId::from_object_id(head_obj);
        self.phase_grants
            .iter()
            .filter(|(grant_control, grant_source)| {
                self.control_entry(grant_control.object_id()).is_ok()
                    && self.selected_history.contains(head, **grant_control)
                    && grant_source.grant.source_binding.distribution == distribution
            })
            .map(|(_, source)| Arc::clone(source))
            .collect()
    }

    pub fn member_count(&self) -> Result<usize, RuleError> {
        let head = self.qualified_head()?;
        if self.journal.all_ready() {
            return Ok(head.state.members.len());
        }
        Ok(head
            .state
            .members
            .values()
            .filter(|member| self.is_member_admitted(member))
            .count())
    }

    pub fn member_role(&self, user: UserId) -> Result<Option<Role>, RuleError> {
        let head = self.qualified_head()?;
        Ok(head
            .state
            .members
            .get(&user)
            .filter(|member| self.is_member_admitted(member))
            .map(|member| member.role))
    }

    pub fn member_roles(&self) -> Result<BTreeMap<UserId, Role>, RuleError> {
        let head = self.qualified_head()?;
        Ok(head
            .state
            .members
            .iter()
            .filter(|(_, member)| self.is_member_admitted(member))
            .map(|(user, member)| (*user, member.role))
            .collect())
    }

    pub fn owner(&self) -> Result<UserId, RuleError> {
        Ok(self.qualified_head()?.state.owner)
    }

    /// Public control projection for checking signed recipient evidence only.
    /// It does not establish membership, a seal basis or secret access.
    pub(crate) fn control_members_at(&self, id: DomainControlId) -> Result<Vec<UserId>, RuleError> {
        let entry = self.control_entry(id.object_id())?;
        Ok(entry.state.members.keys().copied().collect())
    }

    pub(crate) fn control_member_count_at(&self, id: DomainControlId) -> Result<usize, RuleError> {
        Ok(self.control_entry(id.object_id())?.state.members.len())
    }

    pub(crate) fn key_source_by_distribution(
        &self,
        distribution: ObjectId,
    ) -> Option<&Arc<PhaseKeySource>> {
        self.key_sources.get(&distribution)
    }

    pub(crate) fn control_key_source(
        &self,
        policy: DomainControlId,
    ) -> Result<&Arc<PhaseKeySource>, RuleError> {
        self.control_entry(policy.object_id())?
            .state
            .keys
            .as_ref()
            .ok_or(RuleError::WaitingKeys)
    }

    pub fn key_distribution_by_id(&self, distribution: ObjectId) -> Option<&KeyDistribution> {
        self.key_sources
            .get(&distribution)
            .map(|source| &source.distribution)
    }

    pub fn qualified_key_distribution(&self) -> Option<(ObjectId, &KeyDistribution)> {
        let head = self.qualified_head().ok()?;
        let source = head.state.keys.as_ref()?;
        Some((source.binding().distribution, &source.distribution))
    }

    pub fn has_member_at_control(
        &self,
        policy: DomainControlId,
        user: UserId,
    ) -> Result<bool, RuleError> {
        self.has_member_at(policy, user)
    }

    pub fn installed_shard_index_for_user(
        &self,
        distribution: ObjectId,
        user: UserId,
    ) -> Option<u32> {
        self.key_sources
            .get(&distribution)?
            .shard_for_user(user)
            .map(|shard| shard.shard_index)
    }

    /// Public material for a current signed recipient, without completing the
    /// head's metadata or admitting a proposed member. Output uses key_source.
    pub(crate) fn material_key_source(
        &self,
        user: UserId,
    ) -> Result<&Arc<PhaseKeySource>, RuleError> {
        let head = self.qualified_head()?;
        if head.state.visibility != DomainVisibility::PublicRead
            && !head.state.members.contains_key(&user)
        {
            return Err(RuleError::NotAuthorized);
        }
        head.state.keys.as_ref().ok_or(RuleError::WaitingKeys)
    }

    /// Explicit selected-ancestor evidence, not historical output authority.
    pub(crate) fn material_key_source_at(
        &self,
        user: UserId,
        policy: DomainControlId,
    ) -> Result<&Arc<PhaseKeySource>, RuleError> {
        let head = self.qualified_head()?;
        if (head.state.visibility != DomainVisibility::PublicRead
            && !head.state.members.contains_key(&user))
            || !self.selected_history.contains(head.control, policy)
        {
            return Err(RuleError::NotAuthorized);
        }
        let source = self
            .control_entry(policy.object_id())?
            .state
            .keys
            .as_ref()
            .ok_or(RuleError::WaitingKeys)?;
        match &source.distribution.payload {
            KeyDistributionPayload::Inline(shard) => {
                if shard
                    .identities
                    .keys()
                    .any(|member| !head.state.members.contains_key(member))
                {
                    return Err(RuleError::NotAuthorized);
                }
            }
            KeyDistributionPayload::External => {
                if !self.has_member_at(source.distribution.base, user)? {
                    return Err(RuleError::NotAuthorized);
                }
            }
            KeyDistributionPayload::PublicRead(_) => {}
        }
        Ok(source)
    }

    pub(crate) fn key_source(&self) -> Result<&Arc<PhaseKeySource>, RuleError> {
        self.require_management()?;
        self.journal
            .current()?
            .1
            .keys
            .as_ref()
            .ok_or(RuleError::WaitingKeys)
    }

    pub(crate) fn historical_phase_secret_source(
        &self,
        policy: DomainControlId,
    ) -> Result<&PhaseSecretBinding, RuleError> {
        let entry = self.journal.get(policy.object_id())?;
        if !entry.ready {
            return Err(RuleError::WaitingSeal);
        }
        self.control_phase_secret_source(policy)
    }

    pub(crate) fn control_phase_secret_source(
        &self,
        policy: DomainControlId,
    ) -> Result<&PhaseSecretBinding, RuleError> {
        let entry = self.control_entry(policy.object_id())?;
        Ok(entry
            .state
            .keys
            .as_ref()
            .ok_or(RuleError::WaitingKeys)?
            .binding())
    }

    /// Past author qualification from signed control evidence, not admission
    /// of that policy's metadata or current membership of the author.
    pub fn historical_writer(
        &self,
        policy: DomainControlId,
        device: &VerifiedDevice,
    ) -> Result<WriterAuthorization, RuleError> {
        let entry = self.control_entry(policy.object_id())?;
        let user = device.reference().subject.user;
        let Some(member) = entry.state.members.get(&user) else {
            return Err(RuleError::NotAuthorized);
        };
        let groups = entry
            .state
            .groups
            .iter()
            .filter_map(|(&group, state)| state.members.contains(&user).then_some(group))
            .collect();
        let manager_users = entry
            .state
            .members
            .iter()
            .filter_map(|(&uid, m)| m.role.is_manager_or_owner().then_some(uid))
            .collect();
        Ok(WriterAuthorization {
            domain: self.domain,
            domain_genesis: self.index.genesis,
            policy,
            phase: entry.state.phase,
            device: device.reference(),
            role: member.role,
            groups,
            manager_users,
            revoked_write_grants: entry.state.revoked_write_grants.clone(),
        })
    }

    /// Validate policy and install its deny barrier before content is available.
    pub fn observe(
        &mut self,
        record: &ControlRecord<DomainProposal>,
        requester: &VerifiedDevice,
        host: &VerifiedDevice,
        next_host: Option<&VerifiedDevice>,
    ) -> Result<DomainControlId, RuleError> {
        let id = record.object_id();
        let control = DomainControlId::from_object_id(id);
        if self.journal.contains(id) {
            return Ok(control);
        }
        let request = &record.request.body;
        let previous = self.control_predecessor(request)?;
        record.verify(&previous.state.manager)?;
        let mut state =
            self.control_state(control, request, record.host, requester, host, next_host)?;
        if state.phase != previous.state.phase {
            state.phase_policies.clear();
        }
        state.phase_policies.insert(control);
        let selected = self.selected_history.successor(request.predecessor)?;
        let rotated_source = matches!(request.action.change, DomainChange::RotateSecret { .. })
            .then(|| state.keys.clone())
            .flatten();
        self.journal.insert(
            id,
            BTreeSet::from([request.predecessor_id()]),
            state,
            false,
            false,
        )?;
        if let Some(source) = rotated_source {
            self.key_sources
                .insert(source.binding().distribution, source);
        }
        self.domain_control = crate::lifetime::Lifetime::default();
        if let DomainChange::SetMember {
            user,
            role: Some(_),
        } = &request.action.change
        {
            self.participants.insert(*user);
        } else if let DomainChange::AdmitMemberWithGrant { grant, user, .. } =
            &request.action.change
        {
            self.participants.insert(*user);
            if !self.known_grants.contains_key(&grant.grant_id) {
                self.known_grants
                    .insert(grant.grant_id, Arc::new((**grant).clone()));
            }
        }
        self.pending.insert(id, Arc::new(record.clone()));
        if !request.action.seal.is_empty(self.domain) {
            self.non_empty_seals.insert(control);
        }
        self.selected_history.insert(control, selected);
        if let DomainChange::GrantHistory { grant } = &request.action.change {
            self.history_grants
                .insert(control, Arc::new(HistoryGrantSource::new(*grant.clone())));
        } else if let DomainChange::AdmitMemberWithGrant {
            phase_grant: Some(pg),
            ..
        } = &request.action.change
        {
            self.phase_grants
                .insert(control, Arc::new(PhaseAccessGrantSource::new(*pg.clone())));
        } else if let DomainChange::GrantPhaseAccess { grant } = &request.action.change {
            self.phase_grants.insert(
                control,
                Arc::new(PhaseAccessGrantSource::new(*grant.clone())),
            );
        }
        Ok(control)
    }

    pub(crate) fn is_admitted_member_at(
        &self,
        settled_policy: DomainControlId,
        user: UserId,
    ) -> Result<bool, RuleError> {
        let entry = self.journal.get(settled_policy.object_id())?;
        Ok(entry.ready
            && entry
                .state
                .members
                .get(&user)
                .is_some_and(|member| self.is_member_admitted(member)))
    }

    pub(crate) fn has_member_at(
        &self,
        policy: DomainControlId,
        user: UserId,
    ) -> Result<bool, RuleError> {
        Ok(self
            .control_entry(policy.object_id())?
            .state
            .members
            .contains_key(&user))
    }

    pub(crate) fn validation_scope_at(
        &self,
        policy: DomainControlId,
        resource: ResourceId,
    ) -> Result<ResourceSealValidationScope<'_>, RuleError> {
        let state = &self.control_entry(policy.object_id())?.state;
        Ok(ResourceSealValidationScope {
            domain: self.domain,
            resource,
            phase: state.phase,
            policies: &state.phase_policies,
        })
    }

    /// Settle one historical control in an isolated single-resource verification
    /// Authority. Callers on the selected chain must still independently verify
    /// every non-empty resource seal leaf and record its confirmations.
    pub(crate) fn settle_historical_control_for_recovery(
        &mut self,
        id: DomainControlId,
    ) -> Result<(), RuleError> {
        if self.pending.remove(&id.object_id()).is_some() {
            self.journal.mark_ready(id.object_id())?;
            self.index_completed_history_grant(id);
            self.index_completed_phase_grant(id);
            return Ok(());
        }
        if self.journal.get(id.object_id())?.ready {
            Ok(())
        } else {
            Err(RuleError::WaitingSeal)
        }
    }

    pub(crate) fn validate_control_request(
        &self,
        request: &SignedRequest<DomainProposal>,
        reference: DeviceRef,
        requester: &VerifiedDevice,
        host: &VerifiedDevice,
        next_host: Option<&VerifiedDevice>,
    ) -> Result<(), RuleError> {
        request.verify()?;
        self.control_state(
            request.body.predecessor,
            &request.body,
            reference,
            requester,
            host,
            next_host,
        )
        .map(|_| ())
    }

    fn control_state(
        &self,
        control_id: DomainControlId,
        request: &Request<DomainProposal>,
        reference: DeviceRef,
        requester: &VerifiedDevice,
        host: &VerifiedDevice,
        next_host: Option<&VerifiedDevice>,
    ) -> Result<DomainState, RuleError> {
        let previous = self.check_domain_request_structure(request)?;
        if requester.reference() != request.requester || host.reference() != reference {
            return Err(RuleError::WrongSubject);
        }
        self.apply_transition(
            control_id,
            &previous.state,
            request.requester.subject.user,
            &request.action,
            HostVerification::Verified(next_host),
        )
    }

    fn check_domain_request_structure(
        &self,
        request: &Request<DomainProposal>,
    ) -> Result<&Entry<DomainState>, RuleError> {
        let previous = self.control_predecessor(request)?;
        if let DomainChange::RotateSecret { distribution } = &request.action.change
            && (distribution.base != request.predecessor
                || distribution.domain != self.domain
                || distribution.phase != next(previous.state.phase)?)
        {
            return Err(RuleError::WrongScope);
        }
        if previous.state.visibility == DomainVisibility::PublicRead
            && matches!(
                &request.action.change,
                DomainChange::GrantHistory { .. }
                    | DomainChange::GrantPhaseAccess { .. }
                    | DomainChange::SetMember {
                        role: Some(Role::Viewer),
                        ..
                    }
            )
        {
            return Err(RuleError::InvalidChange);
        }
        if let DomainChange::GrantHistory { grant } = &request.action.change {
            self.check_history_grant_requester(request.requester.subject.user, &grant.plan)?;
            if grant.plan.recipients.base != request.predecessor {
                return Err(RuleError::WrongScope);
            }
        }
        if let DomainChange::AdmitMemberWithGrant {
            grant,
            user,
            phase_grant,
        } = &request.action.change
        {
            grant.verify_signature()?;
            let Some(admit) = grant.admit_member() else {
                return Err(RuleError::InvalidChange);
            };
            if admit.domain != self.domain || admit.domain_genesis != self.index.genesis {
                return Err(RuleError::WrongScope);
            }
            if admit.role == Role::Owner
                || (previous.state.visibility == DomainVisibility::PublicRead
                    && admit.role == Role::Viewer)
            {
                return Err(RuleError::InvalidChange);
            }
            if let GrantAudience::Targeted(expected) = admit.audience
                && *expected != *user
            {
                return Err(RuleError::WrongSubject);
            }
            if previous.state.visibility == DomainVisibility::PublicRead && phase_grant.is_some() {
                return Err(RuleError::InvalidChange);
            }
            if let Some(pg) = phase_grant {
                if !admit.include_history {
                    return Err(RuleError::InvalidChange);
                }
                let Some(source) = previous.state.keys.as_ref() else {
                    return Err(RuleError::WaitingKeys);
                };
                if pg.plan.domain != self.domain
                    || pg.plan.base != request.predecessor
                    || pg.plan.phase != previous.state.phase
                    || pg.plan.profile != source.distribution.profile
                    || &pg.source_binding != source.binding()
                    || pg.plan.identities.len() != 1
                    || !pg.plan.identities.contains_key(user)
                {
                    return Err(RuleError::WrongScope);
                }
                if !pg
                    .plan
                    .recipients
                    .iter()
                    .eq(pg.envelopes.iter().map(|e| &e.recipient))
                    || !pg
                        .plan
                        .recipients
                        .iter()
                        .eq(pg.index_envelopes.iter().map(|e| &e.recipient))
                {
                    return Err(RuleError::RecipientsMismatch);
                }
            }
        }
        if let DomainChange::GrantPhaseAccess { grant } = &request.action.change {
            let Some(source) = previous.state.keys.as_ref() else {
                return Err(RuleError::WaitingKeys);
            };
            if grant.plan.domain != self.domain
                || grant.plan.base != request.predecessor
                || grant.plan.phase != previous.state.phase
                || grant.plan.profile != source.distribution.profile
                || &grant.source_binding != source.binding()
                || grant.plan.identities.len() != 1
            {
                return Err(RuleError::WrongScope);
            }
            let Some((&target_user, _)) = grant.plan.identities.iter().next() else {
                return Err(RuleError::WrongScope);
            };
            if !previous.state.members.contains_key(&target_user) {
                return Err(RuleError::NotAuthorized);
            }
            if !grant
                .plan
                .recipients
                .iter()
                .eq(grant.envelopes.iter().map(|e| &e.recipient))
                || !grant
                    .plan
                    .recipients
                    .iter()
                    .eq(grant.index_envelopes.iter().map(|e| &e.recipient))
            {
                return Err(RuleError::RecipientsMismatch);
            }
        }
        Ok(previous)
    }

    fn control_predecessor(
        &self,
        request: &Request<DomainProposal>,
    ) -> Result<&Entry<DomainState>, RuleError> {
        self.require_management()?;
        if request.scope != ControlScope::Domain(self.domain) {
            return Err(RuleError::WrongScope);
        }
        self.control_entry(request.predecessor_id())
    }

    fn control_entry(&self, id: ObjectId) -> Result<&Entry<DomainState>, RuleError> {
        let entry = self.journal.get(id)?;
        if entry.ready || self.pending.contains_key(&id) {
            Ok(entry)
        } else {
            Err(RuleError::ClosedPhase)
        }
    }

    pub fn pending(&self, id: DomainControlId) -> Option<&ControlRecord<DomainProposal>> {
        self.pending.get(&id.object_id()).map(Arc::as_ref)
    }

    pub fn finish(
        &mut self,
        id: DomainControlId,
        validated: &ValidatedSeal,
    ) -> Result<(), RuleError> {
        let Some(record) = self.pending.get(&id.object_id()) else {
            return if self.journal.get(id.object_id())?.ready {
                Ok(())
            } else {
                Err(RuleError::WaitingSeal)
            };
        };
        if !validated.matches(
            self.domain,
            record.request.body.predecessor,
            record.request.body.action.seal,
        ) {
            return Err(RuleError::NonClosedSeal);
        }
        self.confirmations.check(validated)?;
        self.journal.mark_ready(id.object_id())?;
        self.domain_control = crate::lifetime::Lifetime::default();
        self.confirmations
            .record(id, validated, &self.selected_history);
        self.pending.remove(&id.object_id());
        self.index_completed_history_grant(id);
        self.index_completed_phase_grant(id);
        Ok(())
    }

    pub fn recover(
        &mut self,
        recovery: &DomainRecovery,
        host: &VerifiedDevice,
    ) -> Result<DomainControlId, RuleError> {
        let id = recovery.id();
        if self.journal.contains(id.object_id()) {
            return Ok(id);
        }
        let (parents, cut, state) =
            self.prepare_recovery(recovery, HostVerification::Verified(Some(host)))?;
        let selected = self.selected_history.successor(recovery.selected)?;
        self.journal
            .insert(id.object_id(), parents, state, true, true)?;
        self.domain_control = crate::lifetime::Lifetime::default();
        self.selected_history.insert(id, selected);
        for parent in &cut {
            self.pending.remove(parent);
        }
        self.management_suspended = false;
        self.rebuild_history_readers();
        Ok(id)
    }

    fn prepare_recovery(
        &self,
        recovery: &DomainRecovery,
        host_check: HostVerification<'_>,
    ) -> Result<(BTreeSet<ObjectId>, BTreeSet<ObjectId>, DomainState), RuleError> {
        let id = recovery.id();
        if recovery.domain != self.domain {
            return Err(RuleError::WrongScope);
        }
        verify_ed25519_signature(
            recovery.owner.as_bytes(),
            SigningDomain::DomainRecovery,
            &recovery.body_bytes(),
            &recovery.signature,
        )?;
        let parents = recovery
            .parents
            .as_slice()
            .iter()
            .map(|id| id.object_id())
            .collect();
        self.journal
            .verify_recovery_with_pending(&parents, recovery.selected.object_id())?;
        let cut = self.journal.pending_cut(&parents)?;
        // A previous owner cannot revive authority using an old backup/frontier.
        for point in self.journal.heads().iter().chain(cut.iter()) {
            if owner_of(&self.journal.get(*point)?.state) != recovery.owner {
                return Err(RuleError::OwnershipUnproven);
            }
        }
        let mut state = self
            .journal
            .get(recovery.selected.object_id())?
            .state
            .clone();
        if owner_of(&state) != recovery.owner {
            return Err(RuleError::OwnershipUnproven);
        }
        let mut all_groups: BTreeSet<GroupId> = state.groups.keys().copied().collect();
        let mut phase = state.phase;
        for parent in &cut {
            let parent_state = &self.journal.get(*parent)?.state;
            if recovery.manager.term <= parent_state.manager.term {
                return Err(RuleError::WrongTerm);
            }
            state.management_keys.extend(&parent_state.management_keys);
            state.revoked_grants.extend(&parent_state.revoked_grants);
            state
                .revoked_write_grants
                .extend(&parent_state.revoked_write_grants);
            all_groups.extend(parent_state.groups.keys().copied());
            for (&grant_id, &uses) in &parent_state.grant_uses {
                if let Some(entry) = state.grant_uses.get_mut(&grant_id) {
                    *entry = (*entry).max(uses);
                } else {
                    state.grant_uses.insert(grant_id, uses);
                }
            }
            phase = phase.max(parent_state.phase);
            // Recovery appoints a writer, not a hidden permission expansion.
            // Preserve every known narrowing, including uncompleted controls;
            // unverified seal additions never enter the selected trusted base.
            state.members.retain(|user, member| {
                if let Some(other) = parent_state.members.get(user) {
                    member.role = member.role.intersect(other.role);
                    true
                } else {
                    false
                }
            });
        }
        let selected_state = &self.journal.get(recovery.selected.object_id())?.state;
        let mut recovered_groups = PersistentMap::new();
        for gid in all_groups {
            let mut max_epoch = selected_state.groups.get(&gid).map_or(0, |g| g.epoch);
            let mut intersection: BTreeSet<UserId> = selected_state
                .groups
                .get(&gid)
                .map_or_else(BTreeSet::new, |g| g.members.iter().copied().collect());
            let mut branch_sizes = vec![intersection.len()];
            for parent in &cut {
                let bg = self.journal.get(*parent)?.state.groups.get(&gid);
                max_epoch = max_epoch.max(bg.map_or(0, |g| g.epoch));
                let b_members: BTreeSet<UserId> =
                    bg.map_or_else(BTreeSet::new, |g| g.members.iter().copied().collect());
                branch_sizes.push(b_members.len());
                intersection.retain(|user| b_members.contains(user));
            }
            intersection.retain(|user| {
                state
                    .members
                    .get(user)
                    .is_some_and(|member| member.role.can_edit())
            });
            let narrowed = branch_sizes.into_iter().any(|len| len > intersection.len());
            let (epoch, epoch_start) = if narrowed {
                (
                    max_epoch
                        .checked_add(1)
                        .ok_or(RuleError::CounterExhausted)?,
                    Some(id),
                )
            } else if max_epoch > 0 {
                (max_epoch, Some(id))
            } else {
                (0, None)
            };
            if !intersection.is_empty() || epoch > 0 {
                recovered_groups.insert(
                    gid,
                    DomainGroupState {
                        members: intersection.into_iter().collect(),
                        epoch,
                        epoch_start,
                    },
                );
            }
        }
        state.groups = recovered_groups;
        debug_assert!(
            state
                .members
                .get(&state.owner)
                .is_some_and(|member| member.role == Role::Owner)
        );
        self.verify_host_checked(
            &state,
            &recovery.manager,
            recovery.host,
            host_check,
            recovery.manager.term,
        )?;
        if !state.management_keys.insert(recovery.manager.public_key) {
            return Err(RuleError::InvalidChange);
        }
        state.manager = recovery.manager.clone();
        state.phase = next(phase)?;
        state.keys = None;
        state.phase_policies = PersistentSet::from([id]);
        Ok((parents, cut, state))
    }

    fn apply_transition(
        &self,
        control_id: DomainControlId,
        previous: &DomainState,
        requester: UserId,
        proposal: &DomainProposal,
        host_check: HostVerification<'_>,
    ) -> Result<DomainState, RuleError> {
        let role = previous
            .members
            .get(&requester)
            .map(|member| member.role)
            .ok_or(RuleError::NotAuthorized)?;
        let mut state = previous.clone();
        match &proposal.change {
            DomainChange::Seal => {
                if !role.can_edit() || proposal.seal.is_empty(self.domain) {
                    return Err(RuleError::NotAuthorized);
                }
            }
            DomainChange::RotateSecret { distribution } => {
                if !role.can_host() {
                    return Err(RuleError::NotAuthorized);
                }
                match (previous.visibility, &distribution.payload) {
                    (
                        DomainVisibility::PrivateEncrypted,
                        KeyDistributionPayload::Inline(_) | KeyDistributionPayload::External,
                    ) => {}
                    (
                        DomainVisibility::PublicRead,
                        KeyDistributionPayload::PublicRead(material),
                    ) => {
                        if distribution.member_count != 0
                            || distribution.recipient_count != 0
                            || distribution.shard_count != 0
                            || distribution.plan_root != ObjectId::from_bytes([0; 32])
                            || distribution.shards_root != ObjectId::from_bytes([0; 32])
                        {
                            return Err(RuleError::RecipientsMismatch);
                        }
                        distribution
                            .verify_public_read_material(material, self.index.commitment)?;
                    }
                    _ => return Err(RuleError::InvalidChange),
                }
                state.phase = next(state.phase)?;
                let dist_id = distribution.id();
                let source = self
                    .key_sources
                    .get(&dist_id)
                    .cloned()
                    .unwrap_or_else(|| Arc::new(PhaseKeySource::new(*distribution.clone())));
                state.keys = Some(source);
            }
            DomainChange::GrantHistory { .. } => {
                if previous.visibility == DomainVisibility::PublicRead {
                    return Err(RuleError::InvalidChange);
                }
            }
            DomainChange::SetMember {
                user,
                role: next_role,
            } => {
                let old = previous.members.get(user).map(|member| member.role);
                if old == Some(Role::Owner) || *next_role == Some(Role::Owner) || old == *next_role
                {
                    return Err(RuleError::InvalidChange);
                }
                if previous.visibility == DomainVisibility::PublicRead
                    && *next_role == Some(Role::Viewer)
                {
                    return Err(RuleError::InvalidChange);
                }
                if old.is_some_and(|target| !role.can_manage(target))
                    || next_role.is_some_and(|target| !role.can_manage(target))
                {
                    return Err(RuleError::NotAuthorized);
                }
                match next_role {
                    Some(role) => {
                        if let Some(member) = state.members.get_mut(user) {
                            member.role = *role;
                        } else {
                            state.members.insert(
                                *user,
                                DomainMember {
                                    role: *role,
                                    introduced_by: control_id,
                                },
                            );
                        }
                    }
                    None => {
                        state.members.remove(user);
                    }
                }
                if next_role.is_none() || next_role.is_some_and(|target| !target.can_edit()) {
                    let group_ids: Vec<GroupId> = state.groups.keys().copied().collect();
                    for gid in group_ids {
                        if let Some(group_state) = state.groups.get_mut(&gid)
                            && group_state.members.remove(user)
                        {
                            group_state.epoch = group_state
                                .epoch
                                .checked_add(1)
                                .ok_or(RuleError::CounterExhausted)?;
                            group_state.epoch_start = Some(control_id);
                        }
                    }
                }
                state.phase = next(state.phase)?;
                state.keys = None;
            }
            DomainChange::Handoff { manager, host } => {
                if role != Role::Owner {
                    return Err(RuleError::NotAuthorized);
                }
                self.verify_host_checked(
                    &state,
                    manager,
                    *host,
                    host_check,
                    next(previous.manager.term)?,
                )?;
                if !state.management_keys.insert(manager.public_key) {
                    return Err(RuleError::InvalidChange);
                }
                state.manager = manager.clone();
            }
            DomainChange::TransferOwnership { to, manager, host } => {
                if role != Role::Owner
                    || *to == requester
                    || host.subject.user != *to
                    || !state.members.contains_key(to)
                {
                    return Err(RuleError::NotAuthorized);
                }
                state
                    .members
                    .get_mut(&requester)
                    .ok_or(RuleError::NotAuthorized)?
                    .role = Role::Editor;
                state
                    .members
                    .get_mut(to)
                    .ok_or(RuleError::NotAuthorized)?
                    .role = Role::Owner;
                state.owner = *to;
                self.verify_host_checked(
                    &state,
                    manager,
                    *host,
                    host_check,
                    next(previous.manager.term)?,
                )?;
                if !state.management_keys.insert(manager.public_key) {
                    return Err(RuleError::InvalidChange);
                }
                state.manager = manager.clone();
                state.phase = next(state.phase)?;
                state.keys = None;
            }
            DomainChange::AdmitMemberWithGrant {
                grant,
                user,
                phase_grant,
            } => {
                let Some(admit) = grant.admit_member() else {
                    return Err(RuleError::InvalidChange);
                };
                if !role.can_host() {
                    return Err(RuleError::NotAuthorized);
                }
                let issuer_role = previous
                    .members
                    .get(&grant.issuer.subject.user)
                    .map(|member| member.role)
                    .ok_or(RuleError::NotAuthorized)?;
                if !issuer_role.can_manage(admit.role) {
                    return Err(RuleError::NotAuthorized);
                }
                if previous.revoked_grants.contains(&grant.grant_id) {
                    return Err(RuleError::NotAuthorized);
                }
                if previous.members.contains_key(user) {
                    return Err(RuleError::InvalidChange);
                }
                let current_uses = previous
                    .grant_uses
                    .get(&grant.grant_id)
                    .copied()
                    .unwrap_or(0);
                match admit.audience {
                    GrantAudience::Targeted(expected) => {
                        if *expected != *user || current_uses != 0 {
                            return Err(RuleError::InvalidChange);
                        }
                    }
                    GrantAudience::Open { max_uses } => {
                        if max_uses.is_some_and(|max| current_uses >= max) {
                            return Err(RuleError::InvalidChange);
                        }
                    }
                }
                let next_uses = current_uses
                    .checked_add(1)
                    .ok_or(RuleError::InvalidChange)?;
                state.grant_uses.insert(grant.grant_id, next_uses);
                state.members.insert(
                    *user,
                    DomainMember {
                        role: admit.role,
                        introduced_by: control_id,
                    },
                );
                if let Some(pg) = phase_grant {
                    if !admit.include_history {
                        return Err(RuleError::InvalidChange);
                    }
                    let Some(source) = &previous.keys else {
                        return Err(RuleError::WaitingKeys);
                    };
                    if pg.plan.phase != previous.phase
                        || &pg.source_binding != source.binding()
                        || pg.plan.identities.len() != 1
                        || !pg.plan.identities.contains_key(user)
                    {
                        return Err(RuleError::WrongScope);
                    }
                } else if previous.visibility != DomainVisibility::PublicRead {
                    state.phase = next(state.phase)?;
                    state.keys = None;
                }
            }
            DomainChange::RevokeGrant { grant_id } => {
                if !role.can_host() {
                    return Err(RuleError::NotAuthorized);
                }
                if !state.revoked_grants.insert(*grant_id) {
                    return Err(RuleError::InvalidChange);
                }
            }
            DomainChange::SetGroupMember {
                group,
                user,
                active,
            } => {
                if !role.can_host() {
                    return Err(RuleError::NotAuthorized);
                }
                if *active {
                    let Some(member) = previous.members.get(user) else {
                        return Err(RuleError::NotAuthorized);
                    };
                    if !member.role.can_edit() {
                        return Err(RuleError::InvalidChange);
                    }
                    let mut group_state = state.groups.get(group).cloned().unwrap_or_default();
                    group_state.members.insert(*user);
                    state.groups.insert(*group, group_state);
                } else {
                    let mut group_state = state.groups.get(group).cloned().unwrap_or_default();
                    if !group_state.members.remove(user) {
                        return Err(RuleError::InvalidChange);
                    }
                    group_state.epoch = group_state
                        .epoch
                        .checked_add(1)
                        .ok_or(RuleError::CounterExhausted)?;
                    group_state.epoch_start = Some(control_id);
                    state.groups.insert(*group, group_state);
                }
            }
            DomainChange::RevokeWriteGrant { grant } => {
                if !role.can_host() {
                    return Err(RuleError::NotAuthorized);
                }
                if !state.revoked_write_grants.insert(*grant) {
                    return Err(RuleError::InvalidChange);
                }
            }
            DomainChange::GrantPhaseAccess { grant } => {
                if !role.can_host() {
                    return Err(RuleError::NotAuthorized);
                }
                let Some(source) = &previous.keys else {
                    return Err(RuleError::WaitingKeys);
                };
                if grant.plan.domain != self.domain
                    || grant.plan.phase != previous.phase
                    || grant.plan.profile != source.distribution.profile
                    || &grant.source_binding != source.binding()
                    || grant.plan.identities.len() != 1
                {
                    return Err(RuleError::WrongScope);
                }
                let Some((&target_user, _)) = grant.plan.identities.iter().next() else {
                    return Err(RuleError::WrongScope);
                };
                if !previous.members.contains_key(&target_user) {
                    return Err(RuleError::NotAuthorized);
                }
            }
        }
        // Demoting/removing the management host needs an atomic handoff instead.
        if !state
            .members
            .get(&state.manager.host.user)
            .is_some_and(|member| member.role.can_host())
        {
            return Err(RuleError::ManagementHostUnavailable);
        }
        Ok(state)
    }

    fn verify_host_checked(
        &self,
        state: &DomainState,
        appointment: &Appointment,
        reference: DeviceRef,
        host_check: HostVerification<'_>,
        term: u64,
    ) -> Result<(), RuleError> {
        appointment.verify(ControlScope::Domain(self.domain), term)?;
        if appointment.host != reference.subject {
            return Err(RuleError::WrongSubject);
        }
        if let HostVerification::Verified(verified) = host_check
            && verified.map(VerifiedDevice::reference) != Some(reference)
        {
            return Err(RuleError::WrongSubject);
        }
        if !state
            .members
            .get(&reference.subject.user)
            .is_some_and(|member| member.role.can_host())
        {
            return Err(RuleError::ManagementHostUnavailable);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum HostVerification<'a> {
    Precheck,
    Verified(Option<&'a VerifiedDevice>),
}

fn owner_of(state: &DomainState) -> UserId {
    state.owner
}

mod history;
#[cfg(kani)]
mod kani_proofs;
mod precheck;
mod seals;
#[cfg(test)]
pub(crate) use seals::TestSealBasis;
pub(crate) use seals::{DomainSealBasis, ResourceSealValidationPath, ResourceSealValidationScope};
pub use seals::{SealBasis, SealBoundaryPlan};
