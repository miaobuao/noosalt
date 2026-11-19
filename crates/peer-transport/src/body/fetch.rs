use peer_workflows::{FileFetchRound, FileFetchStatus, ReplicaBodyRound, ResourceSession};
use protocol_crypto::{DomainIndexKey, EntropySource};
use protocol_types::seal::ResourceSealProof;
use protocol_types::{DomainControlId, FactId, FileFetchId, ResourceRef};
use replica_kernel::repository::{ObjectRepository, Repository};
use replica_kernel::{LocalWorkHandle, ReplicaFileIntake, RuleError};

use super::BodyClient;
use crate::TransportError;

mod driver;
pub use driver::BodyFetchProgress;
use driver::FetchDriver;

/// Thin transport ownership around the original receiver round and shared
/// demand. There is no second authenticator, publication algorithm or ledger.
/// Network waits consume this owner without borrowing the session; cancellation
/// drops its pending bytes, demand and lease, never another consumer's work.
#[must_use = "finish or cancel the fetch to release its runtime work"]
pub struct BodyFetch<'c, 'k> {
    driver: FetchDriver<'c>,
    round: ReplicaBodyRound<'k>,
}

/// The same transport driver around one original persistent-wish round. Drop
/// or a failed network wait abandons this attempt, never the durable intent.
/// The host cancels that intent through ResourceSession and drops its owner;
/// neither cancellation revokes a different consumer's demand or lease.
#[must_use = "finish or drop the attempt; cancel the persistent intent separately"]
pub struct FileBodyFetch<'c, 'k> {
    driver: FetchDriver<'c>,
    round: FileFetchRound<'k>,
}

impl<'c> BodyClient<'c> {
    fn file_intake<R: Repository>(
        &self,
        session: &ResourceSession<R>,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<ReplicaFileIntake, TransportError> {
        let channel = &self.channel;
        let connection = channel.owner.observation();
        let kernel = session.kernel()?;
        let intake = kernel.open_replica_intake(
            channel.owner.session(),
            connection,
            channel.scope.target,
        )?;
        Ok(kernel.open_replica_file_intake(intake, connection, channel.scope.version, proofs)?)
    }

    /// Independently qualify the local receiver for this exact stream scope.
    /// A peer's output view or decoded reply is not a receiver qualification.
    pub fn begin_fetch<'k, R: Repository>(
        self,
        session: &mut ResourceSession<R>,
        objects: &mut impl ObjectRepository,
        index: &'k DomainIndexKey,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<BodyFetch<'c, 'k>, TransportError> {
        let intake = self.file_intake(session, proofs)?;
        let round = session.begin_replica_body(
            objects,
            intake,
            self.channel.owner.observation(),
            index,
            self.channel.scope.selection.clone(),
        )?;
        Ok(BodyFetch {
            driver: FetchDriver::new(self),
            round,
        })
    }

    /// Bind the wire selection to the exact original private wish before
    /// object IO, then reuse the service's receiver-subject and intake checks.
    pub fn begin_file_fetch<'k, R: Repository>(
        self,
        session: &mut ResourceSession<R>,
        objects: &mut impl ObjectRepository,
        handle: &LocalWorkHandle,
        id: FileFetchId,
        index: &'k DomainIndexKey,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<FileBodyFetch<'c, 'k>, TransportError> {
        let status = session.file_fetch_status(handle, id)?;
        let scope = &self.channel.scope;
        if status.intent.target != scope.target
            || status.intent.version != scope.version
            || status.intent.selection != scope.selection
        {
            return Err(RuleError::WrongScope.into());
        }
        let intake = self.file_intake(session, proofs)?;
        let round = session.begin_file_fetch(
            objects,
            handle,
            id,
            intake,
            self.channel.owner.observation(),
            index,
        )?;
        Ok(FileBodyFetch {
            driver: FetchDriver::new(self),
            round,
        })
    }
}

impl BodyFetch<'_, '_> {
    pub fn target(&self) -> ResourceRef {
        self.round.target()
    }
    pub fn version(&self) -> FactId {
        self.round.version()
    }

    /// At most one original service step or decoded input. Publication failure
    /// retains its pending bytes; cache arrival can supersede network work.
    pub fn advance<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
        objects: &mut impl ObjectRepository,
        entropy: &mut impl EntropySource,
    ) -> Result<BodyFetchProgress, TransportError> {
        self.driver
            .advance(session, objects, &mut self.round, entropy)
    }

    /// Owned network wait; no product-session or repository borrow crosses it.
    pub async fn exchange(mut self) -> Result<Self, TransportError> {
        let invalidated = self.driver.invalidated(&self.round)?;
        self.driver = self.driver.exchange(invalidated).await?;
        Ok(self)
    }

    /// Waking only asks the original round to recheck and authenticate cache.
    /// Known transport closure or original qualification invalidation ends
    /// this attempt; it never cancels other shared work.
    pub async fn wait_for_shared(mut self) -> Result<Self, TransportError> {
        let invalidated = self.driver.invalidated(&self.round)?;
        self.driver = self.driver.wait_for_shared(invalidated).await?;
        Ok(self)
    }

    /// Only the original receiver round can establish selected completion.
    /// Ending the stream adds no remote durability or protection claim.
    pub fn finish<R: Repository>(
        self,
        session: &mut ResourceSession<R>,
        objects: &impl ObjectRepository,
    ) -> Result<(), TransportError> {
        let client = self.driver.into_client()?;
        session.finish_replica_body_fetch(
            objects,
            client.channel.owner.observation(),
            self.round,
        )?;
        client.finish()
    }

    pub fn cancel<R: Repository>(
        self,
        session: &mut ResourceSession<R>,
    ) -> Result<(), TransportError> {
        session.cancel_replica_body_fetch(self.round)?;
        Ok(())
    }
}

impl FileBodyFetch<'_, '_> {
    pub(crate) fn invalidated(&self) -> Result<replica_kernel::ReplicaInvalidated, TransportError> {
        self.driver.invalidated(self.round.round())
    }

    pub fn id(&self) -> FileFetchId {
        self.round.id()
    }
    pub fn target(&self) -> ResourceRef {
        self.round.round().target()
    }
    pub fn version(&self) -> FactId {
        self.round.round().version()
    }

    /// Identical bounded receiver step; this does not end the durable intent.
    pub fn advance<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
        objects: &mut impl ObjectRepository,
        entropy: &mut impl EntropySource,
    ) -> Result<BodyFetchProgress, TransportError> {
        self.driver
            .advance(session, objects, self.round.round_mut(), entropy)
    }

    pub async fn exchange(mut self) -> Result<Self, TransportError> {
        let invalidated = self.invalidated()?;
        self.driver = self.driver.exchange(invalidated).await?;
        Ok(self)
    }

    /// Shared publication wakes this round; transport closure or original
    /// qualification invalidation ends only this attempt, preserving the wish.
    pub async fn wait_for_shared(mut self) -> Result<Self, TransportError> {
        let invalidated = self.invalidated()?;
        self.driver = self.driver.wait_for_shared(invalidated).await?;
        Ok(self)
    }

    /// End this stream before committing a local historical result. A failed
    /// FIN leaves the intent pending; neither FIN nor the peer's Complete is
    /// acquisition evidence. Original current qualification and body validation
    /// still run after FIN, through the sole service completion transaction.
    pub fn finish<R: Repository>(
        self,
        session: &mut ResourceSession<R>,
        objects: &impl ObjectRepository,
        handle: &LocalWorkHandle,
        entropy: &mut impl EntropySource,
    ) -> Result<FileFetchStatus, TransportError> {
        let client = self.driver.into_client()?;
        let owner = client.channel.owner.clone();
        client.finish()?;
        Ok(session.finish_file_fetch(objects, handle, owner.observation(), self.round, entropy)?)
    }
}
