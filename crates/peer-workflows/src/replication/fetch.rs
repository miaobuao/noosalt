use protocol_crypto::{DomainIndexKey, EntropySource};
use protocol_types::cipher::CipherObjectV1;
use protocol_types::replication::ReplicaBodyRequest;
use protocol_types::{FactId, ObjectId, ResourceRef};
use replica_kernel::objects::ObjectError;
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::repository::{ObjectRepository, Repository};
use replica_kernel::retention::{ObjectLease, ObjectState, RetentionError};
use replica_kernel::{ReplicaFileIntake, ReplicaInvalidated, RuleError, Subject};

use crate::{IntentError, ResourceSession};

use super::demands::{BodyInterest, ReplicaBodyTransfer, ReplicaBodyWait};
use super::traversal::{ReplicaBodySelection, ReplicaBodyTraversal};

/// One receiver-qualified file selection. At most one authenticated ciphertext
/// waits in memory for ordinary object publication and its original index
/// transaction. This is not a durable task, saved file or backup receipt.
/// Cancel/finish explicitly; dropping schedules cleanup of an acquired lease
/// before new leases or collection.
///
/// ```compile_fail
/// use peer_workflows::ReplicaBodyRound;
/// fn copy<'a>(round: &ReplicaBodyRound<'a>) -> ReplicaBodyRound<'a> { round.clone() }
/// ```
#[must_use = "finish or cancel the round to release its runtime lease"]
pub struct ReplicaBodyRound<'a> {
    intake: ReplicaFileIntake,
    traversal: ReplicaBodyTraversal<'a>,
    lease: Option<ObjectLease>,
    requested: Option<ObjectId>,
    pending: Option<CipherObjectV1>,
    retained: Option<ObjectId>,
    interest: Option<BodyInterest>,
}

impl ReplicaBodyRound<'_> {
    pub(crate) fn subject(&self) -> Subject {
        self.intake.subject()
    }

    pub fn target(&self) -> ResourceRef {
        self.intake.target()
    }

    pub fn version(&self) -> FactId {
        self.intake.version()
    }

    pub fn selection(&self) -> ReplicaBodySelection {
        self.traversal.selection()
    }

    /// Disposable scheduling hint for the current missing context, not a
    /// capability or retained-progress receipt. Staged publication fences it.
    /// A new round derives its position by authenticating the actual cache.
    pub fn request(&self) -> Option<ReplicaBodyRequest> {
        (self.pending.is_none() && self.requested.is_some()).then(|| ReplicaBodyRequest::At {
            ordinal: self.traversal.ordinal(),
        })
    }

    /// Original kernel qualification only, including the pinned genesis.
    /// Not a storage/namespace watch, progress or publication receipt.
    pub fn invalidated(&self) -> ReplicaInvalidated {
        self.intake.invalidated()
    }

    fn transfer_interest(&self) -> Result<&BodyInterest, IntentError> {
        if self.pending.is_some() || self.requested.is_none() {
            return Err(RuleError::WrongScope.into());
        }
        self.interest.as_ref().ok_or(RuleError::WrongScope.into())
    }
}

/// One scheduler step reads one cached object or publishes one supplied object.
/// Retained acknowledges only that object. Complete covers only this selection,
/// not other ranges or durable saving/protection. Empty intervals require no
/// objects or lease; nonempty/full selections hold a collection lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ReplicaBodyFetchStep {
    Fetch(ObjectId),
    Retained(ObjectId),
    Complete,
}

/// WaitingPublication is authenticated ciphertext in disposable memory, never
/// a durable acknowledgement. Only the most recent retained response retries
/// idempotently; older or unsolicited responses are rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ReplicaBodyInput {
    WaitingPublication,
    Retained,
}

impl<R: Repository> ResourceSession<R> {
    pub fn begin_replica_body<'a>(
        &mut self,
        objects: &mut impl ObjectRepository,
        intake: ReplicaFileIntake,
        connection: &AuthenticatedConnection,
        index: &'a DomainIndexKey,
        selection: ReplicaBodySelection,
    ) -> Result<ReplicaBodyRound<'a>, IntentError> {
        let kernel = self.kernel()?;
        let content = kernel.replica_file_intake_content(&intake, connection)?;
        kernel.check_domain_index_key(intake.target().domain, index)?;
        let root = content.root_id();
        let traversal = ReplicaBodyTraversal::new(content.clone(), index, selection)?;
        self.check_object_repository(objects)?;
        if traversal.requires_lease() {
            if self.retention()?.object_state(root) == ObjectState::Deleting {
                return Err(RetentionError::ObjectDeleting(root).into());
            }
            let recovered = objects.recover();
            self.kernel()?
                .replica_file_intake_content(&intake, connection)?;
            recovered?;
        }
        let mut round = ReplicaBodyRound {
            intake,
            traversal,
            lease: None,
            requested: None,
            pending: None,
            retained: None,
            interest: None,
        };
        self.lease_replica_body(&mut round, connection)?;
        Ok(round)
    }

    /// Staged bytes cannot be mistaken for a completed traversal. Publication
    /// rechecks qualification across object recovery, publication and the
    /// original retention transaction; an uncertain result requires recovery.
    pub fn advance_replica_body(
        &mut self,
        objects: &mut impl ObjectRepository,
        connection: &AuthenticatedConnection,
        round: &mut ReplicaBodyRound<'_>,
        entropy: &mut impl EntropySource,
    ) -> Result<ReplicaBodyFetchStep, IntentError> {
        self.check_replica_body_round(objects, connection, round)?;
        self.lease_replica_body(round, connection)?;
        if let Some(object) = &round.pending {
            let id = self.cache_replica_body_object(
                objects,
                &round.intake,
                connection,
                object,
                entropy,
            )?;
            // A missing root cannot be leased before its first publication.
            // No collection can interleave with this mutable session step.
            self.lease_replica_body(round, connection)?;
            round.pending = None;
            round.requested = None;
            round.retained = Some(id);
            round.interest = None;
            return Ok(ReplicaBodyFetchStep::Retained(id));
        }
        if let Some(interest) = &mut round.interest {
            interest.observe();
        }
        let Some(binding) = round.traversal.next_object() else {
            if round.traversal.requires_lease() && round.lease.is_none() {
                return Err(ObjectError::IncompleteValidation.into());
            }
            return Ok(ReplicaBodyFetchStep::Complete);
        };
        let id = binding.object_id;
        match self.retention()?.object_state(id) {
            ObjectState::Deleting => return Err(RetentionError::ObjectDeleting(id).into()),
            ObjectState::Present => {
                let object = self.read_indexed_object(objects, id);
                self.check_replica_body_round(objects, connection, round)?;
                match object {
                    Ok(object) => {
                        round.traversal.supply(&object)?;
                        self.check_replica_body_round(objects, connection, round)?;
                        round.requested = None;
                        round.retained = Some(id);
                        round.interest = None;
                        return Ok(ReplicaBodyFetchStep::Retained(id));
                    }
                    Err(IntentError::MissingFileObject(_)) => {}
                    Err(error) => return Err(error),
                }
            }
            ObjectState::Missing => {}
        }
        round.requested = Some(id);
        if round.interest.is_none() {
            round.interest = Some(self.body_demands.subscribe(id));
        }
        Ok(ReplicaBodyFetchStep::Fetch(id))
    }

    /// Claim at most one transport job for all rounds requesting this exact
    /// object in this installation session. None joins existing work; callers
    /// keep driving their own round from the ordinary authenticated cache.
    /// A cancelled leader does not cancel another consumer's shared request.
    pub fn claim_replica_body_transfer(
        &self,
        connection: &AuthenticatedConnection,
        round: &ReplicaBodyRound<'_>,
    ) -> Result<Option<ReplicaBodyTransfer>, IntentError> {
        self.check_replica_body_intake(connection, round)?;
        let transfer = round.transfer_interest()?.claim();
        self.check_replica_body_intake(connection, round)?;
        Ok(transfer)
    }

    /// Register before yielding after a failed claim. Publication by this
    /// serialized session, transfer release and registry invalidation notify
    /// even before the first poll. The owned future borrows no session/round;
    /// waking requires the caller to recheck and advance the original round.
    pub fn wait_replica_body_transfer(
        &self,
        connection: &AuthenticatedConnection,
        round: &ReplicaBodyRound<'_>,
    ) -> Result<ReplicaBodyWait, IntentError> {
        self.check_replica_body_intake(connection, round)?;
        let wait = round.transfer_interest()?.wait();
        self.check_replica_body_intake(connection, round)?;
        Ok(wait)
    }

    /// Take ownership of one ciphertext frame and authenticate only the exact
    /// requested context before any storage IO, without copying a chunk buffer.
    /// Validation may advance the private walker, but pending publication
    /// fences all further requests, retention receipts and completion.
    pub fn supply_replica_body(
        &self,
        connection: &AuthenticatedConnection,
        round: &mut ReplicaBodyRound<'_>,
        expected: ObjectId,
        object: CipherObjectV1,
    ) -> Result<ReplicaBodyInput, IntentError> {
        self.check_replica_body_intake(connection, round)?;
        if object.id() != expected {
            return Err(RuleError::WrongScope.into());
        }
        if round.pending.is_some() {
            return if round.requested == Some(expected) {
                Ok(ReplicaBodyInput::WaitingPublication)
            } else if round.retained == Some(expected) {
                Ok(ReplicaBodyInput::Retained)
            } else {
                Err(RuleError::WrongScope.into())
            };
        }
        if round.requested == Some(expected) {
            round.traversal.supply(&object)?;
            self.check_replica_body_intake(connection, round)?;
            round.pending = Some(object);
            return Ok(ReplicaBodyInput::WaitingPublication);
        }
        if round.retained == Some(expected) {
            return Ok(ReplicaBodyInput::Retained);
        }
        Err(RuleError::WrongScope.into())
    }

    pub fn finish_replica_body_fetch(
        &mut self,
        objects: &impl ObjectRepository,
        connection: &AuthenticatedConnection,
        round: ReplicaBodyRound<'_>,
    ) -> Result<(), IntentError> {
        let result = self
            .check_replica_body_round(objects, connection, &round)
            .and_then(|()| {
                if round.pending.is_some()
                    || round.requested.is_some()
                    || (round.traversal.requires_lease() && round.lease.is_none())
                {
                    return Err(ObjectError::IncompleteValidation.into());
                }
                round.traversal.finish().map_err(IntentError::from)
            });
        let released = match round.lease {
            Some(lease) => self.release_object_lease(lease),
            None => Ok(()),
        };
        result.and(released)
    }

    pub fn cancel_replica_body_fetch(
        &mut self,
        round: ReplicaBodyRound<'_>,
    ) -> Result<(), IntentError> {
        self.kernel()?;
        match round.lease {
            Some(lease) => self.release_object_lease(lease),
            None => Ok(()),
        }
    }

    fn check_replica_body_intake(
        &self,
        connection: &AuthenticatedConnection,
        round: &ReplicaBodyRound<'_>,
    ) -> Result<(), IntentError> {
        self.kernel()?
            .replica_file_intake_content(&round.intake, connection)?;
        if let Some(lease) = &round.lease {
            self.retention()?.check_lease(lease)?;
        }
        Ok(())
    }

    /// Cheap current-qualification barrier for a transport holding a decoded
    /// reply. It performs no object IO, publication or traversal advancement.
    pub fn check_replica_body_round(
        &self,
        objects: &impl ObjectRepository,
        connection: &AuthenticatedConnection,
        round: &ReplicaBodyRound<'_>,
    ) -> Result<(), IntentError> {
        self.check_replica_body_intake(connection, round)?;
        self.check_object_repository(objects)
    }

    fn lease_replica_body(
        &mut self,
        round: &mut ReplicaBodyRound<'_>,
        connection: &AuthenticatedConnection,
    ) -> Result<(), IntentError> {
        if round.lease.is_none() && round.traversal.requires_lease() {
            let root = self
                .kernel()?
                .replica_file_intake_content(&round.intake, connection)?
                .root_id();
            if self.retention()?.object_state(root) != ObjectState::Missing {
                round.lease = Some(self.acquire_replica_intake_lease(&round.intake, connection)?);
            }
        }
        Ok(())
    }
}
