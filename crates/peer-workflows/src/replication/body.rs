use protocol_crypto::DomainIndexKey;
use protocol_types::cipher::CipherObjectV1;
use protocol_types::replication::ReplicaBodyRequest;
use protocol_types::{FactId, ResourceRef};
use replica_kernel::objects::ObjectError;
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::repository::{ObjectRepository, Repository};
use replica_kernel::retention::ObjectLease;
use replica_kernel::{ReplicaFileView, ReplicaInvalidated, ReplicaView, RuleError};

use crate::{IntentError, ResourceSession};

use super::traversal::{ReplicaBodySelection, ReplicaBodyTraversal};

/// Ciphertext output for one exact file version, selection and peer session.
/// Each object is authenticated by the existing object walkers before output.
/// Private manifests, keys and plaintext never become responses. No raw object
/// ID lookup is exposed. Finish/cancel releases the collection lease; dropping
/// the stream schedules cleanup before new leases or collection.
///
/// ```compile_fail
/// use peer_workflows::ReplicaBodyStream;
/// fn copy<'a>(stream: &ReplicaBodyStream<'a>) -> ReplicaBodyStream<'a> { stream.clone() }
/// ```
#[must_use = "finish or cancel the stream to release its runtime lease"]
pub struct ReplicaBodyStream<'a> {
    view: ReplicaFileView,
    lease: Option<ObjectLease>,
    traversal: ReplicaBodyTraversal<'a>,
}

impl ReplicaBodyStream<'_> {
    pub fn target(&self) -> ResourceRef {
        self.view.target()
    }

    pub fn version(&self) -> FactId {
        self.view.version()
    }

    pub fn selection(&self) -> ReplicaBodySelection {
        self.traversal.selection()
    }

    /// Original kernel qualification only, not a storage/namespace watch or
    /// output grant. No stream, lease or device session is held by this wait.
    pub fn invalidated(&self) -> ReplicaInvalidated {
        self.view.invalidated()
    }
}

/// A consuming output step, not a reliable transport queue or remote receipt.
/// Complete means only the selected local traversal is exhausted. Empty byte
/// intervals require no objects or lease, but still recheck qualification.
/// Failed object reads or authentication leave the pending context retryable.
/// A new connection requires fresh qualification and a new stream, never
/// revival of this one.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
pub enum ReplicaBodyStep {
    /// One prefix context authenticated without output. Continue the same
    /// request in a later host step; this never skips validation or object IO.
    Skipped,
    Object(CipherObjectV1),
    Complete,
}

impl<R: Repository> ResourceSession<R> {
    pub fn open_replica_body<'a>(
        &mut self,
        objects: &mut impl ObjectRepository,
        view: ReplicaView,
        connection: &AuthenticatedConnection,
        version: FactId,
        index: &'a DomainIndexKey,
        selection: ReplicaBodySelection,
    ) -> Result<ReplicaBodyStream<'a>, IntentError> {
        let kernel = self.kernel()?;
        let view = kernel.open_replica_file_view(view, connection, version)?;
        let content = kernel.replica_file_content(&view, connection)?;
        kernel.check_domain_index_key(view.target().domain, index)?;
        let traversal = ReplicaBodyTraversal::new(content.clone(), index, selection)?;
        self.check_object_repository(objects)?;
        let lease = if traversal.requires_lease() {
            let recovered = objects.recover();
            // A recovery callback may close the peer before lease creation.
            self.kernel()?.replica_file_content(&view, connection)?;
            recovered?;
            Some(self.acquire_replica_file_lease(&view, connection)?)
        } else {
            None
        };
        Ok(ReplicaBodyStream {
            view,
            lease,
            traversal,
        })
    }

    /// Read at most one indexed object. Recheck after external IO, including
    /// failures, before consuming traversal progress or returning ciphertext.
    /// Empty and completed files still require the original live qualification.
    pub fn read_replica_body(
        &self,
        objects: &impl ObjectRepository,
        connection: &AuthenticatedConnection,
        stream: &mut ReplicaBodyStream<'_>,
        request: ReplicaBodyRequest,
    ) -> Result<ReplicaBodyStep, IntentError> {
        self.check_replica_body_stream(objects, connection, stream)?;
        let skip = match request {
            ReplicaBodyRequest::Next => false,
            ReplicaBodyRequest::At { ordinal } => {
                if ordinal < stream.traversal.ordinal() {
                    return Err(RuleError::WrongScope.into());
                }
                ordinal > stream.traversal.ordinal()
            }
        };
        let Some(binding) = stream.traversal.next_object() else {
            return Ok(ReplicaBodyStep::Complete);
        };
        let object = self.read_indexed_object(objects, binding.object_id);
        self.check_replica_body_stream(objects, connection, stream)?;
        let object = object?;
        stream.traversal.supply(&object)?;
        self.check_replica_body_stream(objects, connection, stream)?;
        Ok(if skip {
            ReplicaBodyStep::Skipped
        } else {
            ReplicaBodyStep::Object(object)
        })
    }

    /// Check this local traversal and release its lease even on failure. This
    /// establishes no remote acceptance, body durability, saving or protection.
    pub fn finish_replica_body(
        &mut self,
        objects: &impl ObjectRepository,
        connection: &AuthenticatedConnection,
        stream: ReplicaBodyStream<'_>,
    ) -> Result<(), IntentError> {
        let result = self
            .check_replica_body_stream(objects, connection, &stream)
            .and_then(|()| stream.traversal.finish().map_err(IntentError::from));
        let released = match stream.lease {
            Some(lease) => self.release_object_lease(lease),
            None => Ok(()),
        };
        result.and(released)
    }

    pub fn cancel_replica_body(
        &mut self,
        stream: ReplicaBodyStream<'_>,
    ) -> Result<(), IntentError> {
        self.kernel()?;
        match stream.lease {
            Some(lease) => self.release_object_lease(lease),
            None => Ok(()),
        }
    }

    /// Cheap output barrier for transport backpressure. This performs no
    /// object IO or traversal, and does not issue a new read qualification.
    pub fn check_replica_body_stream(
        &self,
        objects: &impl ObjectRepository,
        connection: &AuthenticatedConnection,
        stream: &ReplicaBodyStream<'_>,
    ) -> Result<(), IntentError> {
        self.kernel()?
            .replica_file_content(&stream.view, connection)?;
        self.check_object_repository(objects)?;
        match &stream.lease {
            Some(lease) => self.retention()?.check_lease(lease)?,
            None if stream.traversal.requires_lease() => {
                return Err(ObjectError::IncompleteValidation.into());
            }
            None => {}
        }
        Ok(())
    }
}
