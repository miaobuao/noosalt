use futures_util::future::Either;
use resource_core::repository::{ObjectRepository, Repository};
use resource_core::{DeviceSessionInvalidated, LocalWorkHandle, ReplicaInvalidated, RuleError};
use resource_crypto::{DomainIndexKey, EntropySource};
use resource_service::{FileFetchPhase, FileFetchStatus, IntentError, ResourceSession};
use resource_types::replication::{ReplicaBodyScope, ReplicaMetadataScope};
use resource_types::seal::ResourceSealProof;
use resource_types::{CanonicalSet, DomainControlId, FactId, FileFetchId};

use crate::streams::ConnectionOwner;
use crate::{
    BodyClient, BodyFetchProgress, BodyOpening, DeviceConnection, FileBodyFetch, MetadataClient,
    MetadataFetch, MetadataFetchProgress, MetadataOpening, ResourceSealFetch,
    ResourceSealFetchProgress, TransportError,
};

mod schedule;
pub use schedule::{FileFetchScan, FileFetchSchedule, FileFetchTurn};
mod attempts;
use attempts::AttemptSlot;
pub use attempts::FileFetchAttempts;
mod waits;
pub use waits::{FileFetchEvent, FileFetchReady, FileFetchWaits};
mod driver;
pub use driver::{FileFetchAction, FileFetchDriver};
mod dispatch;
pub use dispatch::{FileFetchDispatch, FileFetchOutcome};

enum Phase<'c, 'k> {
    ResourceSeal(Box<ResourceSealFetch<'c>>),
    MetadataOpening(MetadataOpening<'c>),
    MetadataClient(MetadataClient<'c>),
    Metadata(Box<MetadataFetch<'c>>),
    BodyOpening(BodyOpening<'c>),
    BodyClient(BodyClient<'c>),
    Body(Box<FileBodyFetch<'c, 'k>>),
}

/// Scheduling observations only. Complete still needs finish to record the
/// original validator's historical acquisition result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum FileFetchProgress {
    /// A local handoff completed; yield before advancing this attempt again.
    Progressed,
    NeedsNetwork,
    WaitingForShared,
    Metadata(MetadataFetchProgress),
    Body(BodyFetchProgress),
    Complete,
}

/// One source attempt composing the original metadata and body drivers around
/// one private wish. Metadata completion opens exactly that wish's body scope;
/// it grants no body qualification. Drop abandons only runtime work.
///
/// Pending local seals are fetched before opening metadata. Their exact missing
/// originals join the wish seed in the original causal receiver. The fetched
/// proofs remain fixed for this attempt and qualify no output by themselves.
/// The host selects the connection, supplies keys and schedules bounded
/// advance calls. Network waits own the attempt without borrowing its session
/// or repositories. Cancellation of the durable wish also requires the host
/// to drop this attempt. Source discovery, backoff and key bootstrap are host
/// prerequisites, not a second workflow in this adapter.
#[must_use = "finish or drop the attempt; cancel the persistent intent separately"]
pub struct FileFetchAttempt<'c, 'k> {
    owner: ConnectionOwner<'c>,
    handle: &'c LocalWorkHandle,
    id: FileFetchId,
    index: &'k DomainIndexKey,
    maximum_response: usize,
    proofs: Option<Vec<(DomainControlId, ResourceSealProof)>>,
    metadata_seeds: Option<CanonicalSet<FactId>>,
    phase: Option<Phase<'c, 'k>>,
    // Release admission after dropping the attempt's streams and driver work.
    slot: Option<AttemptSlot>,
}

impl DeviceConnection {
    /// Start from the original pending wish, even if its metadata is missing.
    /// The private task ID is never part of a transport scope.
    pub fn begin_file_fetch<'c, 'k, R: Repository>(
        &'c self,
        session: &ResourceSession<R>,
        handle: &'c LocalWorkHandle,
        id: FileFetchId,
        index: &'k DomainIndexKey,
        maximum_response_bytes: usize,
    ) -> Result<FileFetchAttempt<'c, 'k>, TransportError> {
        FileFetchAttempt::begin(
            ConnectionOwner::Borrowed(self),
            session,
            handle,
            id,
            index,
            maximum_response_bytes,
        )
    }
}

impl<'c, 'k> FileFetchAttempt<'c, 'k> {
    pub(super) fn begin<R: Repository>(
        owner: ConnectionOwner<'c>,
        session: &ResourceSession<R>,
        handle: &'c LocalWorkHandle,
        id: FileFetchId,
        index: &'k DomainIndexKey,
        maximum_response_bytes: usize,
    ) -> Result<Self, TransportError> {
        let status = session.file_fetch_status(handle, id)?;
        if status.phase != FileFetchPhase::Pending {
            return Err(IntentError::InvalidFileFetch.into());
        }
        let kernel = session.kernel()?;
        kernel.check_device_session(owner.session(), owner.observation())?;
        if owner.session().local_subject() != kernel.local_work_subject(handle)? {
            return Err(RuleError::WrongSubject.into());
        }
        let authority = kernel.authority(status.intent.target.domain)?;
        let heads = authority.heads();
        let [through] = heads.as_slice() else {
            return Err(RuleError::ControlFork.into());
        };
        let through = *through;
        let phase = if authority.seal_boundary_plan(through)?.controls().is_empty() {
            Phase::MetadataOpening(owner.clone().begin_metadata(
                kernel,
                ReplicaMetadataScope::Facts {
                    target: status.intent.target,
                },
                maximum_response_bytes,
            )?)
        } else {
            Phase::ResourceSeal(Box::new(ResourceSealFetch::begin(
                owner.clone(),
                kernel,
                status.intent.target,
                through,
                maximum_response_bytes,
            )?))
        };
        Ok(FileFetchAttempt {
            slot: None,
            owner,
            handle,
            id,
            index,
            maximum_response: maximum_response_bytes,
            proofs: None,
            metadata_seeds: None,
            phase: Some(phase),
        })
    }
}

impl FileFetchAttempt<'_, '_> {
    pub fn id(&self) -> FileFetchId {
        self.id
    }

    fn invalidated(
        &self,
    ) -> Result<Either<ReplicaInvalidated, DeviceSessionInvalidated>, TransportError> {
        match self.phase.as_ref().ok_or(TransportError::Finished)? {
            Phase::ResourceSeal(fetch) => Ok(Either::Left(fetch.invalidated())),
            Phase::Metadata(fetch) => fetch.invalidated().map(Either::Left),
            Phase::Body(fetch) => fetch.invalidated().map(Either::Left),
            Phase::MetadataOpening(_)
            | Phase::MetadataClient(_)
            | Phase::BodyOpening(_)
            | Phase::BodyClient(_) => Ok(Either::Right(self.owner.session().invalidated())),
        }
    }

    /// Locate a buffered metadata response's policy without reading secrets.
    /// This is only a source hint for the host's ordinary material receiver;
    /// it neither requests private keys nor qualifies output. Cancellation and
    /// the original intake are rechecked even after an advancement error.
    pub fn pending_phase_material_policy<R: Repository>(
        &self,
        session: &ResourceSession<R>,
    ) -> Result<Option<DomainControlId>, TransportError> {
        if session.file_fetch_status(self.handle, self.id)?.phase != FileFetchPhase::Pending {
            return Err(IntentError::InvalidFileFetch.into());
        }
        match self.phase.as_ref().ok_or(TransportError::Finished)? {
            Phase::Metadata(fetch) => fetch.pending_phase_material_policy(session),
            _ => Ok(None),
        }
    }

    /// One existing driver step or local phase handoff. For pending local seals,
    /// this attempt obtains and pins its own proofs. Otherwise the supplied
    /// proofs qualify the body receiver through the original validator.
    /// Retryable driver errors preserve its original buffered publication work;
    /// failed stream handoffs consume the attempt, leaving the wish unchanged.
    pub fn advance<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
        objects: &mut impl ObjectRepository,
        proofs: &[(DomainControlId, ResourceSealProof)],
        entropy: &mut impl EntropySource,
    ) -> Result<FileFetchProgress, TransportError> {
        let status = session.file_fetch_status(self.handle, self.id)?;
        if status.phase != FileFetchPhase::Pending {
            return Err(IntentError::InvalidFileFetch.into());
        }
        let target = status.intent.target;
        let version = status.intent.version;
        match self.phase.as_mut().ok_or(TransportError::Finished)? {
            Phase::ResourceSeal(fetch) => match fetch.advance(session)? {
                ResourceSealFetchProgress::NeedsNetwork(_) => {
                    return Ok(FileFetchProgress::NeedsNetwork);
                }
                ResourceSealFetchProgress::Authenticated(_) => {
                    return Ok(FileFetchProgress::Progressed);
                }
                ResourceSealFetchProgress::Complete => {}
            },
            Phase::MetadataOpening(_) | Phase::BodyOpening(_) => {
                return Ok(FileFetchProgress::NeedsNetwork);
            }
            Phase::Metadata(fetch) => {
                let progress = fetch.advance(session, entropy)?;
                match progress {
                    MetadataFetchProgress::NeedsNetwork(_) => {
                        return Ok(FileFetchProgress::NeedsNetwork);
                    }
                    MetadataFetchProgress::Complete => {}
                    _ => return Ok(FileFetchProgress::Metadata(progress)),
                }
            }
            Phase::Body(fetch) => {
                return Ok(match fetch.advance(session, objects, entropy)? {
                    BodyFetchProgress::NeedsNetwork => FileFetchProgress::NeedsNetwork,
                    BodyFetchProgress::WaitingForShared => FileFetchProgress::WaitingForShared,
                    BodyFetchProgress::Complete => FileFetchProgress::Complete,
                    progress => FileFetchProgress::Body(progress),
                });
            }
            Phase::MetadataClient(_) | Phase::BodyClient(_) => {}
        }
        self.phase = Some(match self.phase.take().ok_or(TransportError::Finished)? {
            Phase::ResourceSeal(fetch) => {
                let proofs = fetch.finish(session)?;
                let missing = session.kernel()?.missing_resource_seal_chain_facts(
                    target.domain,
                    target.resource,
                    &proofs,
                )?;
                let mut seeds = missing.as_slice().to_vec();
                seeds.push(version);
                self.metadata_seeds = Some(CanonicalSet::new(seeds));
                self.proofs = Some(proofs);
                Phase::MetadataOpening(self.owner.clone().begin_metadata(
                    session.kernel()?,
                    ReplicaMetadataScope::Facts { target },
                    self.maximum_response,
                )?)
            }
            Phase::MetadataClient(client) => {
                Phase::Metadata(Box::new(match self.metadata_seeds.take() {
                    Some(seeds) => client.begin_fetch(session, &seeds)?,
                    None => client.begin_file_fetch(session, self.handle, self.id)?,
                }))
            }
            Phase::Metadata(fetch) => {
                fetch.finish(session)?;
                let intent = &session.file_fetch_status(self.handle, self.id)?.intent;
                Phase::BodyOpening(self.owner.clone().begin_body(
                    session.kernel()?,
                    ReplicaBodyScope {
                        target: intent.target,
                        version: intent.version,
                        selection: intent.selection.clone(),
                    },
                    self.maximum_response,
                )?)
            }
            Phase::BodyClient(client) => Phase::Body(Box::new(client.begin_file_fetch(
                session,
                objects,
                self.handle,
                self.id,
                self.index,
                self.proofs.as_deref().unwrap_or(proofs),
            )?)),
            _ => unreachable!(),
        });
        Ok(FileFetchProgress::Progressed)
    }

    /// Open the next stream or exchange the original driver's pending request.
    /// Cancellation or error drops the stream; no half frame is reusable.
    pub async fn exchange(mut self) -> Result<Self, TransportError> {
        self.phase = Some(match self.phase.take().ok_or(TransportError::Finished)? {
            Phase::ResourceSeal(mut fetch) => {
                *fetch = fetch.exchange().await?;
                Phase::ResourceSeal(fetch)
            }
            Phase::MetadataOpening(opening) => Phase::MetadataClient(opening.open().await?),
            Phase::Metadata(mut fetch) => {
                // Reuse the driver's allocation across consuming network waits.
                *fetch = fetch.exchange().await?;
                Phase::Metadata(fetch)
            }
            Phase::BodyOpening(opening) => Phase::BodyClient(opening.open().await?),
            Phase::Body(mut fetch) => {
                *fetch = fetch.exchange().await?;
                Phase::Body(fetch)
            }
            _ => return Err(TransportError::WrongProtocol),
        });
        Ok(self)
    }

    pub async fn wait_for_shared(mut self) -> Result<Self, TransportError> {
        let Some(Phase::Body(mut fetch)) = self.phase.take() else {
            return Err(TransportError::WrongProtocol);
        };
        *fetch = fetch.wait_for_shared().await?;
        self.phase = Some(Phase::Body(fetch));
        Ok(self)
    }

    /// The host explicitly decides when to retry an unavailable metadata source.
    pub fn retry_unavailable(&mut self) -> Result<(), TransportError> {
        let Some(Phase::Metadata(fetch)) = self.phase.as_mut() else {
            return Err(TransportError::WrongProtocol);
        };
        fetch.retry_unavailable()
    }

    /// FIN and completion use the original body driver and service transaction.
    /// Metadata success alone can never record acquisition.
    pub fn finish<R: Repository>(
        self,
        session: &mut ResourceSession<R>,
        objects: &impl ObjectRepository,
        entropy: &mut impl EntropySource,
    ) -> Result<FileFetchStatus, TransportError> {
        let Some(Phase::Body(fetch)) = self.phase else {
            return Err(TransportError::WrongProtocol);
        };
        fetch.finish(session, objects, self.handle, entropy)
    }
}
