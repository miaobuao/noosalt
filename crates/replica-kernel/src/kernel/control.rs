use std::collections::{BTreeMap, BTreeSet};

use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::seal::HistorySealIndex;
use protocol_types::{
    AccessDomainId, CanonicalSet, DomainControlId, IdentityProfileId, ObjectId, UserControlId,
    UserId,
};

use super::Kernel;
use crate::authority::{DomainGenesis, DomainProposal, DomainRecovery};
use crate::files::SignedResourceFact;
use crate::identity::{DeviceChanges, Identity, UserGenesis, UserRecovery};
use crate::{ControlRecord, RuleError};

/// Signed evidence and explicit seal completion, never a serialized capability.
/// Trust anchors originate in the host's approved bootstrap, not discovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlTransition {
    InitializeUser {
        genesis: Box<UserGenesis>,
        expected_user: UserId,
        expected_profile: IdentityProfileId,
    },
    ObserveUser(Box<ControlRecord<DeviceChanges>>),
    RecoverUser(Box<UserRecovery>),
    CreateDomain(Box<DomainGenesis>),
    ObserveDomain(Box<ControlRecord<DomainProposal>>),
    RecoverDomain(Box<DomainRecovery>),
    FinishDomain {
        domain: AccessDomainId,
        control: DomainControlId,
        /// Only the signed metadata needed to revalidate these seal additions.
        facts: Vec<SignedResourceFact>,
    },
}

impl ControlTransition {
    /// Identity controls explicitly referenced by domain originals, in intake
    /// dependency order. This describes signed claims, not their qualification.
    /// Repeated references are retained; callers may deduplicate scoped IDs.
    pub fn user_control_dependencies(&self) -> Vec<(UserId, UserControlId)> {
        match self {
            Self::CreateDomain(genesis) => genesis.user_control_dependencies().to_vec(),
            Self::ObserveDomain(record) => record.user_control_dependencies(),
            Self::RecoverDomain(recovery) => recovery.user_control_dependencies().to_vec(),
            Self::InitializeUser { .. }
            | Self::ObserveUser(_)
            | Self::RecoverUser(_)
            | Self::FinishDomain { .. } => Vec::new(),
        }
    }
}

impl WireValue for ControlTransition {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::InitializeUser {
                genesis,
                expected_user,
                expected_profile,
            } => {
                encoder.array(4);
                encoder.unsigned(0);
                genesis.encode(encoder);
                expected_user.encode(encoder);
                expected_profile.encode(encoder);
            }
            Self::ObserveUser(value) => {
                encoder.array(2);
                encoder.unsigned(1);
                value.encode(encoder);
            }
            Self::RecoverUser(value) => {
                encoder.array(2);
                encoder.unsigned(2);
                value.encode(encoder);
            }
            Self::CreateDomain(value) => {
                encoder.array(2);
                encoder.unsigned(3);
                value.encode(encoder);
            }
            Self::ObserveDomain(value) => {
                encoder.array(2);
                encoder.unsigned(4);
                value.encode(encoder);
            }
            Self::RecoverDomain(value) => {
                encoder.array(2);
                encoder.unsigned(5);
                value.encode(encoder);
            }
            Self::FinishDomain {
                domain,
                control,
                facts,
            } => {
                encoder.array(4);
                encoder.unsigned(6);
                domain.encode(encoder);
                control.encode(encoder);
                encoder.array(facts.len() as u64);
                for fact in facts {
                    fact.encode(encoder);
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        match (fields, decoder.unsigned()?) {
            (4, 0) => Ok(Self::InitializeUser {
                genesis: Box::new(UserGenesis::decode(decoder)?),
                expected_user: UserId::decode(decoder)?,
                expected_profile: IdentityProfileId::decode(decoder)?,
            }),
            (2, 1) => Ok(Self::ObserveUser(Box::new(ControlRecord::decode(decoder)?))),
            (2, 2) => Ok(Self::RecoverUser(Box::new(UserRecovery::decode(decoder)?))),
            (2, 3) => Ok(Self::CreateDomain(Box::new(DomainGenesis::decode(
                decoder,
            )?))),
            (2, 4) => Ok(Self::ObserveDomain(Box::new(ControlRecord::decode(
                decoder,
            )?))),
            (2, 5) => Ok(Self::RecoverDomain(Box::new(DomainRecovery::decode(
                decoder,
            )?))),
            (4, 6) => {
                let domain = AccessDomainId::decode(decoder)?;
                let control = DomainControlId::decode(decoder)?;
                let mut facts = Vec::new();
                for _ in 0..decoder.array_len()? {
                    facts.push(SignedResourceFact::decode(decoder)?);
                }
                Ok(Self::FinishDomain {
                    domain,
                    control,
                    facts,
                })
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Checked against rule replay. Counters alone never establish qualification.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ControlCheckpoint {
    identities: Vec<(UserId, u64, CanonicalSet<UserControlId>)>,
    domains: Vec<(AccessDomainId, u64, CanonicalSet<DomainControlId>, bool)>,
}

impl WireValue for ControlCheckpoint {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.array(self.identities.len() as u64);
        for (user, generation, heads) in &self.identities {
            encoder.array(3);
            user.encode(encoder);
            encoder.unsigned(*generation);
            heads.encode(encoder);
        }
        encoder.array(self.domains.len() as u64);
        for (domain, generation, heads, suspended) in &self.domains {
            encoder.array(4);
            domain.encode(encoder);
            encoder.unsigned(*generation);
            heads.encode(encoder);
            encoder.boolean(*suspended);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let mut identities = Vec::new();
        for _ in 0..decoder.array_len()? {
            decoder.array(3)?;
            let user = UserId::decode(decoder)?;
            if identities.last().is_some_and(|(last, _, _)| *last >= user) {
                return Err(DecodeError::NonCanonical);
            }
            identities.push((user, decoder.unsigned()?, CanonicalSet::decode(decoder)?));
        }
        let mut domains = Vec::new();
        for _ in 0..decoder.array_len()? {
            decoder.array(4)?;
            let domain = AccessDomainId::decode(decoder)?;
            if domains
                .last()
                .is_some_and(|(last, _, _, _)| *last >= domain)
            {
                return Err(DecodeError::NonCanonical);
            }
            domains.push((
                domain,
                decoder.unsigned()?,
                CanonicalSet::decode(decoder)?,
                decoder.boolean()?,
            ));
        }
        Ok(Self {
            identities,
            domains,
        })
    }
}

impl Kernel {
    /// Live admission and local recovery share this exact evidence path. Replay
    /// preserves observation order, so later retirement does not erase history.
    pub fn apply_control(&mut self, transition: &ControlTransition) -> Result<(), RuleError> {
        match transition {
            ControlTransition::InitializeUser {
                genesis,
                expected_user,
                expected_profile,
            } => self.add_identity(Identity::initialize(
                genesis,
                *expected_user,
                *expected_profile,
            )?),
            ControlTransition::ObserveUser(record) => self.observe_user(record).map(|_| ()),
            ControlTransition::RecoverUser(recovery) => self.recover_user(recovery).map(|_| ()),
            ControlTransition::CreateDomain(genesis) => self.install_domain(genesis),
            ControlTransition::ObserveDomain(record) => {
                let protocol_types::control::ControlScope::Domain(domain) =
                    record.request.body.scope
                else {
                    return Err(RuleError::WrongScope);
                };
                self.observe_domain(domain, record).map(|_| ())
            }
            ControlTransition::RecoverDomain(recovery) => self.recover_domain(recovery).map(|_| ()),
            ControlTransition::FinishDomain {
                domain,
                control,
                facts,
            } => {
                let seal = self.check_domain_completion_evidence(*domain, *control, facts)?;
                for original in facts {
                    let fact = self
                        .files
                        .fact(original.id())
                        .ok_or(RuleError::MissingFact(original.id()))?;
                    if fact.original() != original {
                        return Err(RuleError::InvalidResourceMetadata);
                    }
                    self.validate_historical(fact)?;
                }
                self.finish_domain(*domain, *control, &seal)
            }
        }
    }

    pub fn control_checkpoint_digest(&self) -> ObjectId {
        *self.control_checkpoint_digest.get_or_init(|| {
            ObjectId::for_stored_object(&self.control_checkpoint().to_canonical_bytes())
        })
    }

    pub fn control_checkpoint(&self) -> ControlCheckpoint {
        ControlCheckpoint {
            identities: self
                .identities
                .iter()
                .map(|(user, identity)| (*user, identity.generation(), identity.heads()))
                .collect(),
            domains: self
                .domains
                .iter()
                .map(|(domain, authority)| {
                    (
                        *domain,
                        authority.generation(),
                        authority.heads(),
                        authority.management_suspended(),
                    )
                })
                .collect(),
        }
    }

    /// Authenticate exact public claims before decrypting any original. This
    /// does not validate metadata, complete a control or establish a seal basis.
    pub fn check_domain_completion_evidence(
        &self,
        domain: AccessDomainId,
        control: DomainControlId,
        facts: &[SignedResourceFact],
    ) -> Result<HistorySealIndex, RuleError> {
        let authority = self.authority(domain)?;
        let Some(record) = authority.pending(control) else {
            return if facts.is_empty() && authority.is_control_ready(control)? {
                Ok(HistorySealIndex::empty(domain))
            } else {
                Err(RuleError::InvalidChange)
            };
        };
        let mut seen = BTreeSet::new();
        let mut claims: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for fact in facts {
            let context = &fact.encrypted.header.context;
            if context.domain != domain {
                return Err(RuleError::WrongScope);
            }
            let id = fact.id();
            if !seen.insert(id) {
                return Err(RuleError::NonClosedSeal);
            }
            claims.entry(context.resource).or_default().push(id);
        }
        let seal = HistorySealIndex::new(
            domain,
            claims
                .into_iter()
                .map(|(resource, ids)| (resource, CanonicalSet::new(ids)))
                .collect(),
        )
        .map_err(|_| RuleError::NonClosedSeal)?;
        if seal.commitment() != record.request.body.action.seal {
            return Err(RuleError::NonClosedSeal);
        }
        Ok(seal)
    }

    pub fn plan_domain_completion(
        &self,
        domain: AccessDomainId,
        control: DomainControlId,
        additions: &HistorySealIndex,
    ) -> Result<ControlTransition, RuleError> {
        let authority = self.authority(domain)?;
        let mut facts = Vec::new();
        if let Some(record) = authority.pending(control) {
            if additions.domain() != domain
                || additions.commitment() != record.request.body.action.seal
            {
                return Err(RuleError::NonClosedSeal);
            }
            let seal = CanonicalSet::new(additions.facts().collect());
            self.files.validate_seal(
                authority.domain_seal_basis(record.request.body.predecessor)?,
                additions,
            )?;
            let mut visited = BTreeSet::new();
            for id in seal.as_slice() {
                let mut pending = vec![(*id, false)];
                while let Some((id, expanded)) = pending.pop() {
                    if expanded {
                        facts.push(
                            self.files
                                .fact(id)
                                .ok_or(RuleError::MissingFact(id))?
                                .original()
                                .clone(),
                        );
                    } else if visited.insert(id) {
                        let fact = self.files.fact(id).ok_or(RuleError::MissingFact(id))?;
                        pending.push((id, true));
                        for parent in fact.body().parents.as_slice() {
                            if seal.as_slice().binary_search(parent).is_ok() {
                                pending.push((*parent, false));
                            }
                        }
                    }
                }
            }
        } else if !authority.is_control_ready(control)? {
            return Err(RuleError::ClosedPhase);
        }
        Ok(ControlTransition::FinishDomain {
            domain,
            control,
            facts,
        })
    }
}
