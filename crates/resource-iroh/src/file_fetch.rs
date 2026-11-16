use futures_util::future::Either;
use resource_core::repository::{ObjectRepository, Repository};
use resource_core::{DeviceSessionInvalidated, LocalWorkHandle, ReplicaInvalidated, RuleError};
use resource_crypto::{DomainIndexKey, EntropySource};
use resource_service::{FileFetchPhase, FileFetchStatus, IntentError, ResourceSession};
use resource_types::replication::{ReplicaBodyScope, ReplicaMetadataScope};
use resource_types::seal::ResourceSealProof;
use resource_types::{DomainControlId, FileFetchId};

use crate::resource::ConnectionOwner;
use crate::{
    BodyClient, BodyFetchProgress, BodyOpening, DeviceConnection, FileBodyFetch, MetadataClient,
    MetadataFetch, MetadataFetchProgress, MetadataOpening, TransportError,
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
/// The host selects the connection, supplies keys/proofs and schedules bounded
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
        let opening = owner.clone().begin_metadata(
            session.kernel()?,
            ReplicaMetadataScope::Facts {
                target: status.intent.target,
            },
            maximum_response_bytes,
        )?;
        // The opening has checked the device claim but has sent no scope.
        if owner.session().local_subject() != session.kernel()?.local_work_subject(handle)? {
            return Err(RuleError::WrongSubject.into());
        }
        Ok(FileFetchAttempt {
            slot: None,
            owner,
            handle,
            id,
            index,
            maximum_response: maximum_response_bytes,
            phase: Some(Phase::MetadataOpening(opening)),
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
            Phase::Metadata(fetch) => fetch.invalidated().map(Either::Left),
            Phase::Body(fetch) => fetch.invalidated().map(Either::Left),
            Phase::MetadataOpening(_)
            | Phase::MetadataClient(_)
            | Phase::BodyOpening(_)
            | Phase::BodyClient(_) => Ok(Either::Right(self.owner.session().invalidated())),
        }
    }

    /// One existing driver step or local phase handoff. Proofs are used only
    /// when independently qualifying the body receiver after opening its stream.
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
        match self.phase.as_mut().ok_or(TransportError::Finished)? {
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
        self.phase =
            Some(match self.phase.take().ok_or(TransportError::Finished)? {
                Phase::MetadataClient(client) => Phase::Metadata(Box::new(
                    client.begin_file_fetch(session, self.handle, self.id)?,
                )),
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
                    proofs,
                )?)),
                _ => unreachable!(),
            });
        Ok(FileFetchProgress::Progressed)
    }

    /// Open the next stream or exchange the original driver's pending request.
    /// Cancellation or error drops the stream; no half frame is reusable.
    pub async fn exchange(mut self) -> Result<Self, TransportError> {
        self.phase = Some(match self.phase.take().ok_or(TransportError::Finished)? {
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
