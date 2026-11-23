use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use protocol_crypto::EntropySource;
use protocol_types::cipher::CipherObjectV1;
use protocol_types::replication::DomainSyncKey;
use protocol_types::{AccessDomainId, FactId, ObjectId, ResourceId, ResourceRef};
use replica_kernel::files::SignedResourceFact;
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::repository::{ObjectRepository, Repository, RepositoryError};
use replica_kernel::retention::{ObjectDescriptor, ObjectState, Retention};
use replica_kernel::{DeviceSession, Kernel, ReplicaCandidateStatus, ReplicaIntake, RuleError};

use super::{ResourceSession, SessionEvent};
use crate::IntentError;
use crate::replication::DomainFactBatchOutcome;

impl<R: Repository> ResourceSession<R> {
    /// Receive one requested original in a live resource scope, using the
    /// ordinary historical validation and candidate transaction. Missing
    /// parents or material remain retryable dependencies, not acceptance.
    /// A retained retry performs no material IO, journal write or entropy.
    /// This acknowledges durable metadata, never shared confirmation, body
    /// availability, a saved file, or an independently protected replica.
    pub fn receive_replica_candidate(
        &mut self,
        intake: &ReplicaIntake,
        connection: &AuthenticatedConnection,
        expected: FactId,
        original: &SignedResourceFact,
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, IntentError> {
        self.check_ready()?;
        if self
            .kernel
            .check_replica_candidate(intake, connection, expected, original)?
            == ReplicaCandidateStatus::Retained
        {
            return Ok(expected);
        }
        let opened = crate::facts::open_original(&self.kernel, &self.store, original)?;
        // Material IO is an external callback; a connection or issuing session
        // may have closed while it ran. Recheck before mutating the candidate DAG.
        self.kernel.check_replica_intake(intake, connection)?;
        self.retain_opened_history_candidate(&opened, entropy)
    }

    pub(crate) fn commit_replica_candidates_batch(
        &mut self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        ordered_facts: Vec<Arc<SignedResourceFact>>,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainFactBatchOutcome, IntentError> {
        self.check_ready()?;
        self.kernel
            .check_replica_domain_sync_scope(session, connection, domain)?;

        let mut retained_originals: Vec<Arc<SignedResourceFact>> = Vec::new();
        let res = self.apply_replica_candidates_batch(
            session,
            connection,
            domain,
            ordered_facts,
            &mut retained_originals,
        );
        let flush_res = self.flush_retained_replica_batch(retained_originals, entropy);
        match (res, flush_res) {
            (Ok(outcome), Ok(())) => Ok(outcome),
            (Err(err), _) => Err(err),
            (Ok(_), Err(err)) => Err(err),
        }
    }

    fn apply_replica_candidates_batch(
        &mut self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        ordered_facts: Vec<Arc<SignedResourceFact>>,
        retained_originals: &mut Vec<Arc<SignedResourceFact>>,
    ) -> Result<DomainFactBatchOutcome, IntentError> {
        let mut intakes: BTreeMap<ResourceId, ReplicaIntake> = BTreeMap::new();
        let mut phase_cache = crate::facts::PhaseSecretCache::new();
        let mut retained_keys: Vec<DomainSyncKey> = Vec::new();
        let mut deferred: Vec<SignedResourceFact> = Vec::new();
        let mut missing_dependencies: Vec<DomainSyncKey> = Vec::new();
        let mut missing_seen: BTreeSet<DomainSyncKey> = BTreeSet::new();

        for fact in ordered_facts {
            let context = &fact.encrypted.header.context;
            if context.domain != domain {
                return Err(RuleError::WrongScope.into());
            }
            let resource = context.resource;
            let expected = fact.id();
            let intake = match intakes.entry(resource) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let target = ResourceRef { domain, resource };
                    entry.insert(
                        self.kernel
                            .open_replica_intake(session, connection, target)?,
                    )
                }
            };

            if self
                .kernel
                .check_replica_candidate(intake, connection, expected, &fact)?
                == ReplicaCandidateStatus::Retained
            {
                continue;
            }

            let opened = match crate::facts::open_original_arc_cached(
                &self.kernel,
                &self.store,
                &fact,
                &mut phase_cache,
            ) {
                Ok(opened) => opened,
                Err(IntentError::Rule(RuleError::MissingFact(dep_id))) => {
                    Self::record_missing_deps(
                        &self.kernel,
                        intake,
                        connection,
                        resource,
                        dep_id,
                        &context.parents,
                        &mut missing_seen,
                        &mut missing_dependencies,
                    )?;
                    deferred.push((*fact).clone());
                    continue;
                }
                Err(err) => return Err(err),
            };

            self.kernel.check_replica_intake(intake, connection)?;

            match self.kernel.retain_history_candidate(&opened) {
                Ok(id) => {
                    retained_keys.push(DomainSyncKey { resource, fact: id });
                    retained_originals.push(fact);
                }
                Err(RuleError::MissingFact(dep_id)) => {
                    Self::record_missing_deps(
                        &self.kernel,
                        intake,
                        connection,
                        resource,
                        dep_id,
                        &context.parents,
                        &mut missing_seen,
                        &mut missing_dependencies,
                    )?;
                    deferred.push((*fact).clone());
                }
                Err(err) => return Err(err.into()),
            }
        }

        Ok(DomainFactBatchOutcome {
            retained: retained_keys,
            deferred,
            missing_dependencies,
        })
    }

    fn flush_retained_replica_batch(
        &mut self,
        retained_originals: Vec<Arc<SignedResourceFact>>,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        if retained_originals.is_empty() {
            return Ok(());
        }
        self.blocked = true;
        self.persist_event(
            SessionEvent::RetainReplicaBatch(retained_originals),
            Vec::new(),
            entropy,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    fn record_missing_deps(
        kernel: &Kernel,
        intake: &ReplicaIntake,
        connection: &AuthenticatedConnection,
        resource: ResourceId,
        dep_id: FactId,
        parents: &protocol_types::CanonicalSet<FactId>,
        seen: &mut BTreeSet<DomainSyncKey>,
        out: &mut Vec<DomainSyncKey>,
    ) -> Result<(), IntentError> {
        let missing = kernel.missing_replica_facts(intake, connection, parents)?;
        for &parent in missing.as_slice() {
            let key = DomainSyncKey {
                resource,
                fact: parent,
            };
            if seen.insert(key) {
                out.push(key);
            }
        }
        let dep_key = DomainSyncKey {
            resource,
            fact: dep_id,
        };
        if seen.insert(dep_key) {
            out.push(dep_key);
        }
        Ok(())
    }

    pub(crate) fn commit_replica_body_batch(
        &mut self,
        objects: &mut impl ObjectRepository,
        pending_objects: Vec<(ObjectDescriptor, CipherObjectV1)>,
        verify_intakes: impl Fn(&Kernel, &Retention) -> Result<(), IntentError>,
        entropy: &mut impl EntropySource,
    ) -> Result<Vec<ObjectId>, IntentError> {
        self.check_ready()?;
        self.check_object_repository(objects)?;
        verify_intakes(&self.kernel, &self.retention)?;

        let mut seen = BTreeSet::new();
        let mut to_publish = Vec::new();
        for (descriptor, object) in pending_objects {
            let id = descriptor.id();
            self.retention.check_publication(&descriptor)?;
            if self.retention.object_state(id) != ObjectState::Missing {
                continue;
            }
            if seen.insert(id) {
                to_publish.push((descriptor, object));
            }
        }
        if to_publish.is_empty() {
            return Ok(Vec::new());
        }

        let recovered = objects.recover();
        verify_intakes(&self.kernel, &self.retention)?;
        recovered?;

        let refs: Vec<&CipherObjectV1> = to_publish.iter().map(|(_, obj)| obj).collect();
        let published = objects.publish_batch(&refs);
        verify_intakes(&self.kernel, &self.retention)?;
        let published = published?;
        if published.len() != to_publish.len()
            || published
                .iter()
                .zip(&to_publish)
                .any(|(id, (desc, _))| *id != desc.id())
        {
            return Err(RepositoryError::Corrupt.into());
        }

        self.blocked = true;
        let mut descriptors = Vec::with_capacity(to_publish.len());
        for (descriptor, _) in to_publish {
            self.retention.record_descriptor(&descriptor)?;
            descriptors.push(descriptor);
        }
        let result = self.persist_event(
            SessionEvent::CommitBundle {
                objects: descriptors.clone(),
                admitted: Vec::new(),
            },
            Vec::new(),
            entropy,
        );
        for descriptor in &descriptors {
            self.body_demands.published(descriptor.id());
        }
        result?;
        Ok(published)
    }
}
