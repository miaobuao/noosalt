use resource_core::repository::{ObjectRepository, Repository};
use resource_crypto::EntropySource;
use resource_service::{FileFetchStatus, ResourceSession};
use resource_types::seal::ResourceSealProof;
use resource_types::{DomainControlId, FactId, FileFetchId};

use crate::resource::ConnectionOwner;
use crate::{DeviceConnection, MetadataFetchProgress, TransportError};

use super::{FileFetchAttempt, FileFetchProgress, FileFetchReady, FileFetchWaits};

/// The source of one bounded dispatch, including a failed consuming wait.
/// Keeping this report keeps its diagnostic connection owner alive.
#[must_use = "handle paused work and failures before dispatching again"]
pub struct FileFetchDispatch<'a> {
    pub id: FileFetchId,
    pub(super) connection: ConnectionOwner<'a>,
    pub(super) outcome: FileFetchOutcome<'a>,
}

impl<'a> FileFetchDispatch<'a> {
    pub fn connection(&self) -> &DeviceConnection {
        &self.connection
    }

    /// Consume the diagnostic connection owner with the dispatch wrapper.
    pub fn into_outcome(self) -> FileFetchOutcome<'a> {
        self.outcome
    }
}

/// Scheduling results, not another task phase or retry classification.
pub enum FileFetchOutcome<'a> {
    /// The original progress has already been routed to its next wait or
    /// local FIFO turn. Yield to independent host events before dispatching.
    Progressed(FileFetchProgress),
    /// The original finish transaction succeeded. Other attempts for this
    /// wish and exact work-handle instance in this container were cancelled.
    Acquired(FileFetchStatus),
    /// No retry is scheduled. The host can defer, explicitly retry, or drop
    /// this owner without cancelling its durable wish.
    Unavailable {
        fact: FactId,
        attempt: Box<FileFetchAttempt<'a, 'a>>,
    },
    /// Advancement errors retain their owner without promising retryability.
    /// Consuming wait/finish errors have no reusable owner. Recovery and
    /// source decisions remain the host's responsibility.
    Failed {
        error: TransportError,
        attempt: Option<Box<FileFetchAttempt<'a, 'a>>>,
    },
}

impl<'a> FileFetchWaits<'a> {
    /// Dispatch one ready owner through the original advance and, only on
    /// Complete, original finish. No session/repository borrow crosses a wait.
    /// Local work returns to the FIFO; network/shared work uses its original
    /// consuming wait. Unavailable and errors return to the host unscheduled.
    ///
    /// Successful acquisition cancels only this wish's remaining owners for
    /// the same work-handle instance in this container, including expired
    /// delays not yet dispatched. Failure never cancels another attempt.
    /// Durable cancellation, external wish
    /// changes, admission/scanning and platform retry policy stay with the host.
    pub fn dispatch<R: Repository>(
        &mut self,
        ready: FileFetchReady<'a>,
        session: &mut ResourceSession<R>,
        objects: &mut impl ObjectRepository,
        proofs: &[(DomainControlId, ResourceSealProof)],
        entropy: &mut impl EntropySource,
    ) -> FileFetchDispatch<'a> {
        let FileFetchReady {
            id,
            connection,
            result,
        } = ready;
        let outcome = match result {
            Err(error) => FileFetchOutcome::Failed {
                error,
                attempt: None,
            },
            Ok(mut attempt) => match attempt.advance(session, objects, proofs, entropy) {
                Err(error) => FileFetchOutcome::Failed {
                    error,
                    attempt: Some(Box::new(attempt)),
                },
                Ok(FileFetchProgress::Metadata(MetadataFetchProgress::Unavailable(fact))) => {
                    FileFetchOutcome::Unavailable {
                        fact,
                        attempt: Box::new(attempt),
                    }
                }
                Ok(FileFetchProgress::Complete) => {
                    let handle = attempt.handle;
                    match attempt.finish(session, objects, entropy) {
                        Ok(status) => {
                            self.cancel_for(handle, id);
                            FileFetchOutcome::Acquired(status)
                        }
                        Err(error) => FileFetchOutcome::Failed {
                            error,
                            attempt: None,
                        },
                    }
                }
                Ok(progress) => {
                    match progress {
                        FileFetchProgress::NeedsNetwork => self.exchange(attempt),
                        FileFetchProgress::WaitingForShared => self.wait_for_shared(attempt),
                        _ => self.resume(attempt),
                    }
                    FileFetchOutcome::Progressed(progress)
                }
            },
        };
        FileFetchDispatch {
            id,
            connection,
            outcome,
        }
    }
}
