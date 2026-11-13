use resource_core::repository::{ObjectRepository, Repository, RepositoryError};
use resource_core::retention::{ObjectDescriptor, ProtectionRoot, Retention, RetentionTransition};
use resource_crypto::EntropySource;
use resource_types::cipher::CipherObjectV1;
use resource_types::{CanonicalSet, ObjectId, RetentionRootId};

use super::{IntentError, ResourceSession, SessionEvent};

impl<R: Repository> ResourceSession<R> {
    /// Host-only retention state, never a read capability or a backup receipt.
    pub fn retention(&self) -> Result<&Retention, IntentError> {
        self.check_ready()?;
        Ok(&self.retention)
    }

    pub fn protect_objects(
        &mut self,
        root: ProtectionRoot,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.apply_retention(RetentionTransition::Protect(root), entropy)
    }

    pub fn extend_protection(
        &mut self,
        root: RetentionRootId,
        objects: CanonicalSet<ObjectId>,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.apply_retention(RetentionTransition::Extend { root, objects }, entropy)
    }

    pub fn complete_work_protection(
        &mut self,
        root: RetentionRootId,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.apply_retention(RetentionTransition::CompleteOperation(root), entropy)
    }

    fn apply_retention(
        &mut self,
        transition: RetentionTransition,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        let generation = self.retention.generation();
        transition.apply(&mut self.retention)?;
        if self.retention.generation() == generation {
            return Ok(());
        }
        self.blocked = true;
        self.persist_event(SessionEvent::Retention(transition), Vec::new(), entropy)
    }

    /// Publish ciphertext only under a previously durable protection root.
    /// The caller retains the DEK in encrypted work; this is not a saved file.
    pub fn publish_object(
        &mut self,
        objects: &mut impl ObjectRepository,
        object: &CipherObjectV1,
        entropy: &mut impl EntropySource,
    ) -> Result<ObjectId, IntentError> {
        self.check_ready()?;
        let descriptor = ObjectDescriptor::of(object)?;
        let id = descriptor.id();
        if !self.retention.is_protected(id) {
            return Err(IntentError::UnprotectedObject);
        }
        objects.recover()?;
        if objects.publish(object)? != id {
            return Err(RepositoryError::Corrupt.into());
        }
        self.apply_retention(RetentionTransition::RecordObject(descriptor), entropy)?;
        Ok(id)
    }
}
