use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use protocol_crypto::{DomainIndexKey, EntropySource};
use protocol_types::cipher::CipherObjectV1;
use protocol_types::replication::{
    DomainSyncBodyChunk, DomainSyncBodyCursor, DomainSyncIndex, DomainSyncKey, DomainSyncResponse,
    ReplicaBodySelection,
};
use protocol_types::{AccessDomainId, FactId, ObjectId, ResourceId, ResourceRef};
use replica_kernel::files::SignedResourceFact;
use replica_kernel::objects::ObjectError;
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::repository::{ObjectRepository, Repository};
use replica_kernel::retention::{ObjectDescriptor, ObjectLease, ObjectState, RetentionError};
use replica_kernel::{DeviceSession, ReplicaFileIntake, RuleError};

use super::traversal::ReplicaBodyTraversal;
use crate::{IntentError, ResourceSession};

const BODY_CHUNK_WIRE_OVERHEAD: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainFactBatchOutcome {
    pub retained: Vec<DomainSyncKey>,
    pub deferred: Vec<SignedResourceFact>,
    pub missing_dependencies: Vec<DomainSyncKey>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainBodyBatchOutcome {
    pub completed: Vec<DomainSyncKey>,
    pub incomplete_claimed: Vec<DomainSyncKey>,
    pub objects_published: usize,
    pub progressed: bool,
}

struct DomainBodySlot<'a> {
    target: ResourceRef,
    version: FactId,
    root: ObjectId,
    intake: ReplicaFileIntake,
    traversal: ReplicaBodyTraversal<'a>,
    lease: Option<ObjectLease>,
}

/// Active receiver-side traversals and collection leases across one batched
/// RBSR body sync session. Always finish/cancel to release any held leases.
#[must_use = "cancel or finish domain body intake to release runtime leases"]
pub struct DomainBodyIntake<'a> {
    domain: AccessDomainId,
    slots: Vec<DomainBodySlot<'a>>,
}

impl<'a> DomainBodyIntake<'a> {
    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn active_len(&self) -> usize {
        self.slots.len()
    }

    pub fn cursor_for(
        &self,
        resource: ResourceId,
        version: FactId,
    ) -> Option<DomainSyncBodyCursor> {
        self.slots
            .iter()
            .find(|slot| slot.target.resource == resource && slot.version == version)
            .map(|slot| DomainSyncBodyCursor {
                target: slot.target.resource,
                version: slot.version,
                start_ordinal: slot.traversal.ordinal(),
            })
    }
}

enum CursorStreamStop {
    Completed,
    BudgetFull,
    Unavailable,
}

impl<R: Repository> ResourceSession<R> {
    pub fn build_replica_domain_sync_index(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
    ) -> Result<DomainSyncIndex, IntentError> {
        let kernel = self.kernel()?;
        let ctx = self.cached_seal_context(domain)?;
        Ok(kernel.build_domain_sync_index_with_proofs(
            session,
            connection,
            domain,
            &|resource| {
                ctx.as_ref()
                    .map(|c| c.cached_for_resource(resource))
                    .unwrap_or_default()
            },
        )?)
    }

    pub fn build_local_domain_sync_index(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
    ) -> Result<DomainSyncIndex, IntentError> {
        let kernel = self.kernel()?;
        let ctx = self.cached_seal_context(domain)?;
        Ok(kernel.build_local_domain_sync_index_with_proofs(
            session,
            connection,
            domain,
            &|resource| {
                ctx.as_ref()
                    .map(|c| c.cached_for_resource(resource))
                    .unwrap_or_default()
            },
        )?)
    }

    pub fn replica_domain_sync_facts(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        keys: &[DomainSyncKey],
        max_bytes: usize,
    ) -> Result<(Vec<SignedResourceFact>, bool), IntentError> {
        let kernel = self.kernel()?;
        let ctx = self.cached_seal_context(domain)?;
        let facts = kernel.domain_sync_fetch_facts_with_proofs(
            session,
            connection,
            domain,
            keys,
            &|resource| {
                ctx.as_ref()
                    .map(|c| c.cached_for_resource(resource))
                    .unwrap_or_default()
            },
        )?;
        let mut out = Vec::with_capacity(facts.len());
        let mut total_bytes = 64_usize;
        let mut has_more = false;
        for fact in facts {
            let encoded_len = fact.encrypted.header.context.parents.as_slice().len() * 34
                + fact.encrypted.ciphertext.len()
                + 256;
            if !out.is_empty() && total_bytes.saturating_add(encoded_len) > max_bytes {
                has_more = true;
                break;
            }
            total_bytes = total_bytes.saturating_add(encoded_len);
            out.push(fact);
        }
        Ok((out, has_more))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn replica_domain_sync_body_batch(
        &mut self,
        objects: &mut impl ObjectRepository,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        cursors: &[DomainSyncBodyCursor],
        index: &DomainIndexKey,
        max_bytes: usize,
        max_objects: usize,
    ) -> Result<DomainSyncResponse, IntentError> {
        {
            let kernel = self.kernel()?;
            kernel.check_replica_domain_sync_scope(session, connection, domain)?;
            kernel.check_domain_index_key(domain, index)?;
        }
        self.check_object_repository(objects)?;

        let mut chunks = Vec::new();
        let mut completed = Vec::new();
        let mut unavailable = Vec::new();
        let mut truncated = false;
        let mut total_bytes = 64_usize;
        let mut total_objects = 0_usize;
        let mut recovered = false;

        for cursor in cursors {
            if total_objects >= max_objects || (total_objects > 0 && total_bytes >= max_bytes) {
                truncated = true;
                break;
            }
            let key = DomainSyncKey {
                resource: cursor.target,
                fact: cursor.version,
            };
            let target = ResourceRef {
                domain,
                resource: cursor.target,
            };
            let proofs = self.cached_resource_seal_proofs(target)?;
            let prepared = {
                let kernel = self.kernel()?;
                let Ok(view) = kernel.open_replica_view(session, connection, target, &proofs)
                else {
                    unavailable.push(key);
                    continue;
                };
                let Ok(file_view) = kernel.open_replica_file_view(view, connection, cursor.version)
                else {
                    unavailable.push(key);
                    continue;
                };
                let Ok(content) = kernel.replica_file_content(&file_view, connection) else {
                    unavailable.push(key);
                    continue;
                };
                ReplicaBodyTraversal::new(content.clone(), index, ReplicaBodySelection::Full)
                    .map(|traversal| (file_view, traversal))
            };
            let (file_view, mut traversal) = match prepared {
                Ok(pair) => pair,
                Err(_) => {
                    unavailable.push(key);
                    continue;
                }
            };

            let lease = if traversal.requires_lease() {
                if !recovered {
                    let rec = objects.recover();
                    self.kernel()?
                        .replica_file_content(&file_view, connection)?;
                    rec?;
                    recovered = true;
                }
                match self.acquire_replica_file_lease(&file_view, connection) {
                    Ok(lease) => Some(lease),
                    Err(IntentError::Rule(_) | IntentError::Retention(_)) => {
                        unavailable.push(key);
                        continue;
                    }
                    Err(err) => return Err(err),
                }
            } else {
                None
            };

            let stream_res = self.stream_cursor_chunks(
                objects,
                connection,
                &file_view,
                &lease,
                &mut traversal,
                cursor,
                max_bytes,
                max_objects,
                &mut total_bytes,
                &mut total_objects,
                &mut chunks,
            );
            let release_res = match lease {
                Some(lease) => self.release_object_lease(lease),
                None => Ok(()),
            };
            let stop = stream_res?;
            release_res?;
            match stop {
                CursorStreamStop::Completed => {
                    traversal.finish()?;
                    completed.push(key);
                }
                CursorStreamStop::BudgetFull => {
                    truncated = true;
                    break;
                }
                CursorStreamStop::Unavailable => {
                    unavailable.push(key);
                }
            }
        }

        Ok(DomainSyncResponse::Bodies {
            chunks,
            completed,
            unavailable,
            truncated,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    fn stream_cursor_chunks(
        &self,
        objects: &impl ObjectRepository,
        connection: &AuthenticatedConnection,
        file_view: &replica_kernel::ReplicaFileView,
        lease: &Option<ObjectLease>,
        traversal: &mut ReplicaBodyTraversal<'_>,
        cursor: &DomainSyncBodyCursor,
        max_bytes: usize,
        max_objects: usize,
        total_bytes: &mut usize,
        total_objects: &mut usize,
        chunks: &mut Vec<DomainSyncBodyChunk>,
    ) -> Result<CursorStreamStop, IntentError> {
        loop {
            self.kernel()?.replica_file_content(file_view, connection)?;
            if let Some(lease) = lease {
                self.retention()?.check_lease(lease)?;
            }
            let Some(binding) = traversal.next_object() else {
                return Ok(CursorStreamStop::Completed);
            };
            let object = match self.read_indexed_object(objects, binding.object_id) {
                Ok(obj) => obj,
                Err(IntentError::MissingFileObject(_) | IntentError::Retention(_)) => {
                    return Ok(CursorStreamStop::Unavailable);
                }
                Err(err) => return Err(err),
            };
            self.kernel()?.replica_file_content(file_view, connection)?;
            if let Some(lease) = lease {
                self.retention()?.check_lease(lease)?;
            }
            let ordinal = traversal.ordinal();
            if ordinal < cursor.start_ordinal {
                if traversal.supply(&object).is_err() {
                    return Ok(CursorStreamStop::Unavailable);
                }
                continue;
            }
            let obj_len = object.ciphertext.len() + BODY_CHUNK_WIRE_OVERHEAD;
            if *total_objects >= max_objects
                || (*total_objects > 0 && total_bytes.saturating_add(obj_len) > max_bytes)
            {
                return Ok(CursorStreamStop::BudgetFull);
            }
            if traversal.supply(&object).is_err() {
                return Ok(CursorStreamStop::Unavailable);
            }
            *total_bytes = total_bytes.saturating_add(obj_len);
            *total_objects = total_objects.saturating_add(1);
            chunks.push(DomainSyncBodyChunk {
                target: cursor.target,
                version: cursor.version,
                ordinal,
                object: Box::new(object),
            });
        }
    }

    pub fn receive_replica_candidates_batch(
        &mut self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        facts: Vec<SignedResourceFact>,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainFactBatchOutcome, IntentError> {
        let ordered = topo_sort_facts(facts);
        self.commit_replica_candidates_batch(session, connection, domain, ordered, entropy)
    }

    pub fn begin_domain_body_intake<'a>(&self, domain: AccessDomainId) -> DomainBodyIntake<'a> {
        DomainBodyIntake {
            domain,
            slots: Vec::new(),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn prepare_domain_body_cursors<'a>(
        &mut self,
        objects: &mut impl ObjectRepository,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        index: &'a DomainIndexKey,
        domain: AccessDomainId,
        targets: &[(ResourceId, FactId)],
        max_cursors: usize,
        intake: &mut DomainBodyIntake<'a>,
    ) -> Result<(Vec<DomainSyncBodyCursor>, Vec<DomainSyncKey>), IntentError> {
        self.kernel()?;
        if intake.domain != domain {
            return Err(RuleError::WrongScope.into());
        }
        {
            let kernel = self.kernel()?;
            kernel.check_replica_domain_sync_scope(session, connection, domain)?;
            kernel.check_domain_index_key(domain, index)?;
        }
        self.check_object_repository(objects)?;

        let mut recovered = false;
        let mut cursors = Vec::new();
        let mut already_complete = Vec::new();
        let mut active_set: BTreeSet<(ResourceId, FactId)> = intake
            .slots
            .iter()
            .map(|s| (s.target.resource, s.version))
            .collect();

        for slot in &intake.slots {
            if cursors.len() >= max_cursors {
                return Ok((cursors, already_complete));
            }
            cursors.push(DomainSyncBodyCursor {
                target: slot.target.resource,
                version: slot.version,
                start_ordinal: slot.traversal.ordinal(),
            });
        }

        for &(resource, version) in targets {
            if cursors.len() >= max_cursors {
                break;
            }
            if !active_set.insert((resource, version)) {
                continue;
            }
            let target = ResourceRef { domain, resource };
            let proofs = self.cached_resource_seal_proofs(target)?;
            let (file_intake, content) = {
                let kernel = self.kernel()?;
                let raw_intake = kernel.open_replica_intake(session, connection, target)?;
                let file_intake =
                    kernel.open_replica_file_intake(raw_intake, connection, version, &proofs)?;
                let content = kernel
                    .replica_file_intake_content(&file_intake, connection)?
                    .clone();
                (file_intake, content)
            };
            let root = content.root_id();
            let mut traversal =
                ReplicaBodyTraversal::new(content, index, ReplicaBodySelection::Full)?;
            if traversal.requires_lease() {
                if self.retention()?.object_state(root) == ObjectState::Deleting {
                    return Err(RetentionError::ObjectDeleting(root).into());
                }
                if !recovered {
                    let rec = objects.recover();
                    self.kernel()?
                        .replica_file_intake_content(&file_intake, connection)?;
                    rec?;
                    recovered = true;
                }
            }

            let mut lease = if traversal.requires_lease()
                && self.retention()?.object_state(root) != ObjectState::Missing
            {
                Some(self.acquire_replica_intake_lease(&file_intake, connection)?)
            } else {
                None
            };

            let advance_res = self.advance_domain_slot_local(
                objects,
                connection,
                &file_intake,
                &lease,
                &mut traversal,
            );
            match advance_res {
                Ok(true) => {
                    let finish_res = traversal.finish().map_err(IntentError::from);
                    if let Some(lease) = lease.take() {
                        self.release_object_lease(lease)?;
                    }
                    finish_res?;
                    already_complete.push(DomainSyncKey {
                        resource,
                        fact: version,
                    });
                }
                Ok(false) => {
                    let cursor = DomainSyncBodyCursor {
                        target: resource,
                        version,
                        start_ordinal: traversal.ordinal(),
                    };
                    intake.slots.push(DomainBodySlot {
                        target,
                        version,
                        root,
                        intake: file_intake,
                        traversal,
                        lease,
                    });
                    cursors.push(cursor);
                }
                Err(err) => {
                    if let Some(lease) = lease.take() {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort object lease release while returning the primary intake error"
                        )]
                        let _ = self.release_object_lease(lease);
                    }
                    return Err(err);
                }
            }
        }

        Ok((cursors, already_complete))
    }

    fn advance_domain_slot_local(
        &self,
        objects: &impl ObjectRepository,
        connection: &AuthenticatedConnection,
        intake: &ReplicaFileIntake,
        lease: &Option<ObjectLease>,
        traversal: &mut ReplicaBodyTraversal<'_>,
    ) -> Result<bool, IntentError> {
        loop {
            self.kernel()?
                .replica_file_intake_content(intake, connection)?;
            if let Some(lease) = lease {
                self.retention()?.check_lease(lease)?;
            }
            let Some(binding) = traversal.next_object() else {
                return Ok(true);
            };
            match self.retention()?.object_state(binding.object_id) {
                ObjectState::Deleting => {
                    return Err(RetentionError::ObjectDeleting(binding.object_id).into());
                }
                ObjectState::Present => {
                    let obj = self.read_indexed_object(objects, binding.object_id);
                    self.kernel()?
                        .replica_file_intake_content(intake, connection)?;
                    if let Some(lease) = lease {
                        self.retention()?.check_lease(lease)?;
                    }
                    match obj {
                        Ok(object) => {
                            traversal.supply(&object)?;
                        }
                        Err(IntentError::MissingFileObject(_)) => return Ok(false),
                        Err(err) => return Err(err),
                    }
                }
                ObjectState::Missing => return Ok(false),
            }
        }
    }

    pub fn receive_domain_body_chunks(
        &mut self,
        objects: &mut impl ObjectRepository,
        connection: &AuthenticatedConnection,
        intake: &mut DomainBodyIntake<'_>,
        chunks: Vec<DomainSyncBodyChunk>,
        completed_by_peer: &[DomainSyncKey],
        entropy: &mut impl EntropySource,
    ) -> Result<DomainBodyBatchOutcome, IntentError> {
        self.kernel()?;
        self.check_domain_body_intake(objects, connection, intake)?;

        let mut progressed = !chunks.is_empty();
        let mut verified_objects: Vec<(ObjectDescriptor, CipherObjectV1)> =
            Vec::with_capacity(chunks.len());

        for chunk in chunks {
            let Some(slot_idx) = intake
                .slots
                .iter()
                .position(|s| s.target.resource == chunk.target && s.version == chunk.version)
            else {
                return Err(RuleError::WrongScope.into());
            };
            let slot = &mut intake.slots[slot_idx];
            if chunk.ordinal != slot.traversal.ordinal() {
                return Err(RuleError::WrongScope.into());
            }
            let Some(expected_binding) = slot.traversal.next_object() else {
                return Err(RuleError::WrongScope.into());
            };
            if chunk.object.id() != expected_binding.object_id {
                return Err(RuleError::WrongScope.into());
            }
            slot.traversal.supply(&chunk.object)?;
            self.kernel()?
                .replica_file_intake_content(&slot.intake, connection)?;
            let descriptor = ObjectDescriptor::of(&chunk.object)?;
            verified_objects.push((descriptor, *chunk.object));
        }

        let published_ids = self.commit_domain_body_objects(
            objects,
            connection,
            intake,
            verified_objects,
            entropy,
        )?;
        let objects_published = published_ids.len();

        let mut completed = Vec::new();
        let mut incomplete_claimed = Vec::new();
        let peer_claimed: BTreeSet<DomainSyncKey> = completed_by_peer.iter().copied().collect();

        let mut remaining_slots = Vec::with_capacity(intake.slots.len());
        let mut old_slots_iter = std::mem::take(&mut intake.slots).into_iter();
        while let Some(mut slot) = old_slots_iter.next() {
            let ord_before = slot.traversal.ordinal();
            if let Err(err) = self.advance_domain_slot_local(
                objects,
                connection,
                &slot.intake,
                &slot.lease,
                &mut slot.traversal,
            ) {
                remaining_slots.push(slot);
                remaining_slots.extend(old_slots_iter);
                intake.slots = remaining_slots;
                return Err(err);
            }
            if slot.traversal.ordinal() > ord_before {
                progressed = true;
            }

            let key = DomainSyncKey {
                resource: slot.target.resource,
                fact: slot.version,
            };
            if slot.traversal.next_object().is_none() {
                let valid = self
                    .kernel()?
                    .replica_file_intake_content(&slot.intake, connection)
                    .map_err(IntentError::from)
                    .and_then(|_| {
                        if slot.traversal.requires_lease()
                            && slot.lease.is_none()
                            && self.retention()?.object_state(slot.root) == ObjectState::Missing
                        {
                            return Err(ObjectError::IncompleteValidation.into());
                        }
                        slot.traversal.finish().map_err(IntentError::from)
                    });
                if let Some(lease) = slot.lease.take() {
                    self.release_object_lease(lease)?;
                }
                if let Err(err) = valid {
                    remaining_slots.extend(old_slots_iter);
                    intake.slots = remaining_slots;
                    return Err(err);
                }
                progressed = true;
                completed.push(key);
            } else {
                if slot.lease.is_none()
                    && slot.traversal.requires_lease()
                    && self.retention()?.object_state(slot.root) != ObjectState::Missing
                {
                    match self.acquire_replica_intake_lease(&slot.intake, connection) {
                        Ok(lease) => slot.lease = Some(lease),
                        Err(err) => {
                            remaining_slots.push(slot);
                            remaining_slots.extend(old_slots_iter);
                            intake.slots = remaining_slots;
                            return Err(err);
                        }
                    }
                }
                if peer_claimed.contains(&key) {
                    incomplete_claimed.push(key);
                }
                remaining_slots.push(slot);
            }
        }
        intake.slots = remaining_slots;

        Ok(DomainBodyBatchOutcome {
            completed,
            incomplete_claimed,
            objects_published,
            progressed,
        })
    }

    fn commit_domain_body_objects(
        &mut self,
        objects: &mut impl ObjectRepository,
        connection: &AuthenticatedConnection,
        intake: &DomainBodyIntake<'_>,
        verified_objects: Vec<(ObjectDescriptor, CipherObjectV1)>,
        entropy: &mut impl EntropySource,
    ) -> Result<Vec<ObjectId>, IntentError> {
        self.commit_replica_body_batch(
            objects,
            verified_objects,
            |kernel, retention| {
                for slot in &intake.slots {
                    kernel.replica_file_intake_content(&slot.intake, connection)?;
                    if let Some(lease) = &slot.lease {
                        retention.check_lease(lease)?;
                    }
                }
                Ok(())
            },
            entropy,
        )
    }

    pub fn drop_domain_body_slots(
        &mut self,
        intake: &mut DomainBodyIntake<'_>,
        keys: &[DomainSyncKey],
    ) -> Result<(), IntentError> {
        self.kernel()?;
        if keys.is_empty() {
            return Ok(());
        }
        let drop_set: BTreeSet<DomainSyncKey> = keys.iter().copied().collect();
        let old_slots = std::mem::take(&mut intake.slots);
        let mut keep = Vec::with_capacity(old_slots.len());
        let mut first_err: Option<IntentError> = None;
        for slot in old_slots {
            let key = DomainSyncKey {
                resource: slot.target.resource,
                fact: slot.version,
            };
            if drop_set.contains(&key) {
                if let Some(lease) = slot.lease
                    && let Err(err) = self.release_object_lease(lease)
                    && first_err.is_none()
                {
                    first_err = Some(err);
                }
            } else {
                keep.push(slot);
            }
        }
        intake.slots = keep;
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub fn check_domain_body_intake(
        &self,
        objects: &impl ObjectRepository,
        connection: &AuthenticatedConnection,
        intake: &DomainBodyIntake<'_>,
    ) -> Result<(), IntentError> {
        self.check_object_repository(objects)?;
        let kernel = self.kernel()?;
        let retention = self.retention()?;
        for slot in &intake.slots {
            kernel.replica_file_intake_content(&slot.intake, connection)?;
            if let Some(lease) = &slot.lease {
                retention.check_lease(lease)?;
            }
        }
        Ok(())
    }

    pub fn cancel_domain_body_intake(
        &mut self,
        intake: DomainBodyIntake<'_>,
    ) -> Result<(), IntentError> {
        self.kernel()?;
        let mut first_err: Option<IntentError> = None;
        for slot in intake.slots {
            if let Some(lease) = slot.lease
                && let Err(err) = self.release_object_lease(lease)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

fn topo_sort_facts(facts: Vec<SignedResourceFact>) -> Vec<Arc<SignedResourceFact>> {
    let mut unique: Vec<Arc<SignedResourceFact>> = Vec::with_capacity(facts.len());
    let mut seen_ids = BTreeSet::new();
    for fact in facts {
        let id = fact.id();
        if seen_ids.insert(id) {
            unique.push(Arc::new(fact));
        }
    }
    let n = unique.len();
    if n <= 1 {
        return unique;
    }

    let mut by_id = BTreeMap::new();
    for (idx, fact) in unique.iter().enumerate() {
        by_id.insert(fact.id(), idx);
    }

    let mut in_degree = vec![0_usize; n];
    let mut children = vec![Vec::new(); n];
    for (idx, fact) in unique.iter().enumerate() {
        for &parent in fact.encrypted.header.context.parents.as_slice() {
            if let Some(&p_idx) = by_id.get(&parent) {
                in_degree[idx] += 1;
                children[p_idx].push(idx);
            }
        }
    }

    let mut queue = VecDeque::new();
    for (idx, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            queue.push_back(idx);
        }
    }

    let mut visited = vec![false; n];
    let mut ordered = Vec::with_capacity(n);
    while let Some(u) = queue.pop_front() {
        visited[u] = true;
        ordered.push(Arc::clone(&unique[u]));
        for &v in &children[u] {
            in_degree[v] -= 1;
            if in_degree[v] == 0 {
                queue.push_back(v);
            }
        }
    }
    for (idx, fact) in unique.into_iter().enumerate() {
        if !visited[idx] {
            ordered.push(fact);
        }
    }
    ordered
}
