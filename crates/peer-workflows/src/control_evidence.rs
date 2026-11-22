use std::collections::{BTreeMap, BTreeSet};

use protocol_types::control::ControlScope;
use protocol_types::{AccessDomainId, DomainControlId, ObjectId, UserControlId};
use replica_kernel::ControlTransition;
pub use replica_kernel::{ControlEvidence, ControlEvidenceKey};

use crate::journal::SessionEvent;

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
        self.observe_transition(sequence, entry, transition);
    }

    pub fn observe_transition(
        &mut self,
        sequence: u64,
        entry: ObjectId,
        transition: &ControlTransition,
    ) {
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

    pub fn retained_sequences(&self) -> BTreeSet<u64> {
        self.originals
            .values()
            .chain(self.seals.values())
            .map(|location| location.sequence)
            .collect()
    }
}
