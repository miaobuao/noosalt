use std::sync::{Arc, Weak};

use resource_types::seal::ResourceSealProof;
use resource_types::{CanonicalSet, DomainControlId, FactId, ResourceRef};

use super::ReplicaFileIntake;
use super::sessions::SessionGuard;
use crate::files::SignedResourceFact;
use crate::kernel::reading::ReadQualification;
use crate::replication::AuthenticatedConnection;
use crate::{DeviceSession, Kernel, RuleError, Subject};

/// One ordinary reader's incoming metadata scope, not an output capability.
/// Unlike a ReplicaView it requires no already complete resource metadata.
/// Originals still need historical author, decryption and metadata validation.
///
/// ```compile_fail
/// use resource_core::ReplicaIntake;
/// fn copy(intake: &ReplicaIntake) -> ReplicaIntake { intake.clone() }
/// ```
pub struct ReplicaIntake {
    session: Weak<SessionGuard>,
    qualification: ReadQualification,
}

impl ReplicaIntake {
    /// Bound local receiver, not authority. The original kernel check remains
    /// required before associating private work or accepting any original.
    pub fn subject(&self) -> Subject {
        self.qualification.caller
    }

    pub fn target(&self) -> ResourceRef {
        ResourceRef {
            domain: self.qualification.domain,
            resource: self.qualification.resource,
        }
    }
}

/// Retention status only, never metadata validity or shared confirmation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicaCandidateStatus {
    Missing,
    Retained,
}

impl Kernel {
    /// Pin the receiving member's exact metadata version through the same
    /// local ancestry and source-disclosure gate, without inventing a Caller
    /// or treating the forwarding member's rights as the receiver's rights.
    pub fn open_replica_file_intake(
        &self,
        intake: ReplicaIntake,
        connection: &AuthenticatedConnection,
        version: FactId,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<ReplicaFileIntake, RuleError> {
        self.check_replica_intake(&intake, connection)?;
        let target = intake.target();
        let read = self.open_subject_read(
            intake.qualification.caller,
            target.domain,
            target.resource,
            proofs,
        )?;
        let file = self
            .pin_file_read(read, version)
            .map_err(|_| RuleError::NotAuthorized)?;
        let intake = ReplicaFileIntake { intake, file };
        self.replica_file_intake_content(&intake, connection)?;
        Ok(intake)
    }

    /// Authenticate both current members without requiring the metadata which
    /// this intake is meant to fetch. No source, seal or output is granted.
    pub fn open_replica_intake(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        target: ResourceRef,
    ) -> Result<ReplicaIntake, RuleError> {
        let peer = self.check_device_session(session, connection)?;
        self.authority(target.domain)?.can_read(peer.user)?;
        Ok(ReplicaIntake {
            session: Arc::downgrade(&session.guard),
            qualification: self.qualify_subject_read(
                session.local_subject(),
                target.domain,
                target.resource,
            )?,
        })
    }

    /// Diff an untrusted scoped inventory against retained metadata only.
    /// IDs are fetch hints, not proof of a complete inventory, authority to
    /// download, a valid resource history or an accepted current version.
    pub fn missing_replica_facts(
        &self,
        intake: &ReplicaIntake,
        connection: &AuthenticatedConnection,
        inventory: &CanonicalSet<FactId>,
    ) -> Result<CanonicalSet<FactId>, RuleError> {
        self.check_replica_intake(intake, connection)?;
        let target = intake.target();
        self.missing_resource_facts(
            target.domain,
            target.resource,
            inventory.as_slice().iter().copied(),
        )
    }

    /// Preflight the exact requested original before material IO. Public
    /// context, matching hash and retained status do not validate a new fact.
    /// The receiver's source rights are independent of the forwarding device;
    /// the historical author need not be that device or currently enrolled.
    pub fn check_replica_candidate(
        &self,
        intake: &ReplicaIntake,
        connection: &AuthenticatedConnection,
        expected: FactId,
        original: &SignedResourceFact,
    ) -> Result<ReplicaCandidateStatus, RuleError> {
        self.check_replica_intake(intake, connection)?;
        let target = intake.target();
        let context = &original.encrypted.header.context;
        if context.domain != target.domain
            || context.resource != target.resource
            || original.id() != expected
        {
            return Err(RuleError::WrongScope);
        }
        self.authority(target.domain)?
            .can_disclose_source(intake.qualification.caller.user, context.policy)?;
        Ok(
            if self.has_resource_fact(target.domain, target.resource, expected)? {
                ReplicaCandidateStatus::Retained
            } else {
                ReplicaCandidateStatus::Missing
            },
        )
    }

    /// Recheck runtime membership and binding only, even for an empty or
    /// completed fetch round. This grants neither a source nor output access.
    pub fn check_replica_intake(
        &self,
        intake: &ReplicaIntake,
        connection: &AuthenticatedConnection,
    ) -> Result<(), RuleError> {
        let session = intake.session.upgrade().ok_or(RuleError::StaleGeneration)?;
        let peer = self.check_bound_device_session(&session, connection)?;
        self.check_read_qualification(&intake.qualification)?;
        self.authority(intake.qualification.domain)?
            .can_read(peer.user)?;
        Ok(())
    }
}
