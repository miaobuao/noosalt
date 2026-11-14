use resource_core::files::SignedResourceFact;
use resource_core::replication::AuthenticatedConnection;
use resource_core::repository::Repository;
use resource_core::{ReplicaCandidateStatus, ReplicaIntake};
use resource_crypto::EntropySource;
use resource_types::FactId;

use super::ResourceSession;
use crate::IntentError;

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
        self.kernel
            .check_replica_candidate(intake, connection, expected, original)?;
        self.retain_opened_history_candidate(&opened, entropy)
    }
}
