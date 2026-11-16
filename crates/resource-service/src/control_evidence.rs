use std::collections::BTreeMap;

use resource_core::authority::{DomainGenesis, DomainProposal, DomainRecovery};
use resource_core::identity::{DeviceChanges, UserGenesis, UserRecovery};
use resource_core::{ControlRecord, ControlTransition};
use resource_types::control::ControlScope;
use resource_types::{AccessDomainId, DomainControlId, ObjectId, UserControlId, UserId};

use crate::journal::SessionEvent;

/// A scoped address for an original, not permission to disclose it to a peer.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ControlEvidenceKey {
    User(UserId, UserControlId),
    Domain(AccessDomainId, DomainControlId),
}

/// Signed originals from the local journal. Bootstrap approval and local seal
/// completion are deliberately absent. Recipients must verify the originals
/// through the kernel under independently approved trust anchors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlEvidence {
    UserGenesis(Box<UserGenesis>),
    UserControl(Box<ControlRecord<DeviceChanges>>),
    UserRecovery(Box<UserRecovery>),
    DomainGenesis(Box<DomainGenesis>),
    DomainControl(Box<ControlRecord<DomainProposal>>),
    DomainRecovery(Box<DomainRecovery>),
}

impl ControlEvidence {
    pub(crate) fn from_transition(transition: ControlTransition) -> Option<Self> {
        match transition {
            ControlTransition::InitializeUser { genesis, .. } => Some(Self::UserGenesis(genesis)),
            ControlTransition::ObserveUser(value) => Some(Self::UserControl(value)),
            ControlTransition::RecoverUser(value) => Some(Self::UserRecovery(value)),
            ControlTransition::CreateDomain(value) => Some(Self::DomainGenesis(value)),
            ControlTransition::ObserveDomain(value) => Some(Self::DomainControl(value)),
            ControlTransition::RecoverDomain(value) => Some(Self::DomainRecovery(value)),
            ControlTransition::FinishDomain { .. } => None,
        }
    }
}

fn transition_key(transition: &ControlTransition) -> Option<ControlEvidenceKey> {
    match transition {
        ControlTransition::InitializeUser { genesis, .. } => {
            Some(ControlEvidenceKey::User(genesis.user, genesis.id()))
        }
        ControlTransition::ObserveUser(value) => {
            let ControlScope::User(user) = value.request.body.scope else {
                return None;
            };
            Some(ControlEvidenceKey::User(
                user,
                UserControlId::from_object_id(value.object_id()),
            ))
        }
        ControlTransition::RecoverUser(value) => {
            Some(ControlEvidenceKey::User(value.user, value.id()))
        }
        ControlTransition::CreateDomain(value) => {
            Some(ControlEvidenceKey::Domain(value.domain, value.id()))
        }
        ControlTransition::ObserveDomain(value) => {
            let ControlScope::Domain(domain) = value.request.body.scope else {
                return None;
            };
            Some(ControlEvidenceKey::Domain(
                domain,
                DomainControlId::from_object_id(value.object_id()),
            ))
        }
        ControlTransition::RecoverDomain(value) => {
            Some(ControlEvidenceKey::Domain(value.domain, value.id()))
        }
        ControlTransition::FinishDomain { .. } => None,
    }
}

#[derive(Clone, Copy)]
pub(crate) struct EvidenceLocation {
    pub sequence: u64,
    pub entry: ObjectId,
}

/// Derived only from committed, replay-verified entries. No control state,
/// membership, completion, trust anchor or decrypted original is cached here.
#[derive(Default)]
pub(crate) struct ControlEvidenceIndex {
    originals: BTreeMap<ControlEvidenceKey, EvidenceLocation>,
    seals: BTreeMap<(AccessDomainId, DomainControlId), EvidenceLocation>,
}

impl ControlEvidenceIndex {
    pub fn observe(&mut self, sequence: u64, entry: ObjectId, event: &SessionEvent) {
        let SessionEvent::Control(transition) = event else {
            return;
        };
        if let Some(key) = transition_key(transition) {
            // Exact retries retain the first authenticated location.
            self.originals
                .entry(key)
                .or_insert(EvidenceLocation { sequence, entry });
        }
        if let ControlTransition::FinishDomain {
            domain, control, ..
        } = transition
        {
            // A ready retry carries no additions; retain the original completion.
            self.seals
                .entry((*domain, *control))
                .or_insert(EvidenceLocation { sequence, entry });
        }
    }

    pub fn get(&self, key: ControlEvidenceKey) -> Option<EvidenceLocation> {
        self.originals.get(&key).copied()
    }

    pub fn seal(
        &self,
        domain: AccessDomainId,
        control: DomainControlId,
    ) -> Option<EvidenceLocation> {
        self.seals.get(&(domain, control)).copied()
    }

    pub fn matches(key: ControlEvidenceKey, transition: &ControlTransition) -> bool {
        transition_key(transition) == Some(key)
    }
}
