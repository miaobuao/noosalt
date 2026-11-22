use protocol_crypto::EntropySource;
use protocol_types::envelope::KeyShardProofV1;
use protocol_types::replication::ReplicaKeyShardRequest;
use protocol_types::{AccessDomainId, ObjectId};
use replica_kernel::replication::{AuthenticatedConnection, ReplicaKeyShardResponse};
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, PreparedKeyDistribution, ReplicaDomainControlView, RuleError};

use super::ResourceSession;
use crate::IntentError;
use crate::journal::SessionEvent;
use crate::key_shards::{
    load_proof_for_user, load_proof_with_guard, prepare_proof_write, prepare_tree_writes,
};

impl<R: Repository> ResourceSession<R> {
    /// Persist the tree manifest and all leaf shards for an `External`
    /// `PreparedKeyDistribution` in the encrypted local store.
    pub fn store_key_distribution_shards(
        &mut self,
        prepared: &PreparedKeyDistribution,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        if !prepared.distribution().is_external() {
            return Ok(());
        }
        let Some(tree) = prepared.shards() else {
            return Err(RuleError::RecipientsMismatch.into());
        };
        let distribution_id = prepared.distribution().id();
        let writes = prepare_tree_writes(&self.store, distribution_id, tree, entropy)?;
        if !writes.is_empty()
            && let Err(error) = self.store.commit(writes)
        {
            self.blocked = true;
            return Err(error);
        }
        Ok(())
    }

    /// Verify, durably persist, and install a `KeyShardProofV1` into the kernel
    /// for `(domain, distribution)`. Returns `Ok(true)` if newly installed.
    pub fn install_key_shard_proof(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        distribution: ObjectId,
        proof: &KeyShardProofV1,
        entropy: &mut impl EntropySource,
    ) -> Result<bool, IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        self.kernel.caller_subject(caller)?;
        let shard_index = proof.shard.shard_index;
        let already_indexed = self.key_shards.contains(domain, distribution, shard_index);
        let write = prepare_proof_write(&self.store, distribution, proof, entropy)?;
        let installed = self
            .kernel
            .install_key_shard_proof(domain, distribution, proof)?;
        if !installed && already_indexed && write.is_none() {
            return Ok(false);
        }
        self.key_shards.record(domain, distribution, shard_index);
        let writes = write.into_iter().collect();
        self.persist_event(
            SessionEvent::InstallKeyShard {
                domain,
                distribution,
                shard_index,
            },
            writes,
            entropy,
        )?;
        Ok(installed || !already_indexed)
    }

    /// Answer an authenticated peer's `ReplicaKeyShardRequest`, strictly enforcing
    /// `view.peer().user == request.user` to prevent bulk member scraping.
    /// Serves from the local tree manifest + leaf (Management Host) or from a
    /// verified peer proof cached locally (P2P co-shard sharing), else `Unavailable`.
    pub fn replica_key_shard_response(
        &self,
        view: &ReplicaDomainControlView,
        connection: &AuthenticatedConnection,
        request: ReplicaKeyShardRequest,
    ) -> Result<ReplicaKeyShardResponse, IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let kernel = self.kernel()?;
        kernel.check_replica_domain_control_view(view, connection)?;
        if view.peer().user != request.user {
            return Err(RuleError::NotAuthorized.into());
        }
        let authority = kernel.authority(view.domain())?;
        let Some(distribution) = authority.key_distribution_by_id(request.distribution) else {
            return Ok(ReplicaKeyShardResponse::Unavailable);
        };
        if !authority
            .has_member_at_control(distribution.base, request.user)
            .unwrap_or(false)
        {
            return Ok(ReplicaKeyShardResponse::Unavailable);
        }
        let mut guard = || -> Result<(), IntentError> {
            self.kernel()?
                .check_replica_domain_control_view(view, connection)?;
            Ok(())
        };
        // 1. Producer / Management Host path: tree manifest + leaf shard.
        if let Some(proof) =
            load_proof_for_user(&self.store, request.distribution, request.user, &mut guard)?
            && distribution.verify_shard_proof(&proof)
            && proof.shard.identities.contains_key(&request.user)
        {
            return Ok(ReplicaKeyShardResponse::Proof(Box::new(proof)));
        }
        // 2. P2P co-shard sharing path: cached verified peer proof covering `request.user`.
        if let Some(shard_index) =
            authority.installed_shard_index_for_user(request.distribution, request.user)
            && let Some(proof) =
                load_proof_with_guard(&self.store, request.distribution, shard_index, &mut guard)?
            && distribution.verify_shard_proof(&proof)
            && proof.shard.identities.contains_key(&request.user)
        {
            return Ok(ReplicaKeyShardResponse::Proof(Box::new(proof)));
        }
        Ok(ReplicaKeyShardResponse::Unavailable)
    }
}
