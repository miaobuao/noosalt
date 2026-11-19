use std::future::Future;
use std::task::{Context, Poll};

use peer_workflows::{
    ColdCustodyBodyInput, ColdCustodyBodyRound, ColdCustodyBodyStep, ResourceSession,
};
use protocol_types::codec::WireValue;
use protocol_types::recovery::EncryptedRecoveryBundleV1;
use protocol_types::replication::{
    CustodyBackupInventory, RecoveryCustodyRequest, RecoveryCustodyResponse, RecoveryStreamScope,
};
use protocol_types::{BackupId, ObjectId, RecoveryTargetId};
use replica_kernel::repository::{ObjectRepository, Repository};
use replica_kernel::{
    OpenedFileRecoveryBundle, RecoverySessionInvalidated, VerifiedRecoveryBundleBody,
};

use super::{RecoveryProverConnection, RecoveryVerifierConnection};
use crate::TransportError;
use crate::framing::{FrameWrite, StreamPair, read_frame, write_frame};

#[must_use]
pub struct RecoveryCustodyOpening<'c> {
    connection: &'c RecoveryProverConnection,
    maximum_response: usize,
}

/// Root-authenticated disaster-recovery custody client. Retrieves encrypted
/// backup inventories, sealed recovery bundles, and encrypted body objects from
/// a peer device or external custodian when all registered devices are lost.
pub struct RecoveryCustodyClient<'c> {
    connection: &'c RecoveryProverConnection,
    streams: StreamPair,
    maximum_response: usize,
}

#[must_use]
pub struct RecoveryCustodyIncoming<'c> {
    connection: &'c RecoveryVerifierConnection,
    streams: StreamPair,
}

pub struct RecoveryCustodyServer<'c> {
    connection: &'c RecoveryVerifierConnection,
    streams: StreamPair,
}

#[must_use]
pub struct RecoveryCustodyQuery<'c> {
    server: RecoveryCustodyServer<'c>,
    request: RecoveryCustodyRequest,
}

struct ReplyState<'c> {
    server: RecoveryCustodyServer<'c>,
    frame: FrameWrite,
    invalidated: RecoverySessionInvalidated,
}

#[must_use]
pub struct RecoveryCustodyReply<'c> {
    state: Option<ReplyState<'c>>,
}

enum PendingColdBody {
    Local,
    Network(RecoveryCustodyRequest),
    Response(RecoveryCustodyResponse),
    Unavailable,
    Complete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum RecoveryCustodyFetchProgress {
    NeedsNetwork(RecoveryCustodyRequest),
    VerifiedObject(ObjectId),
    Unavailable(ObjectId),
    Complete,
}

/// Offline-verified body-object fetcher bound to an opened recovery bundle.
/// Never borrows `ObjectRepository` across `.await`.
#[must_use = "complete or drop the recovery custody fetch before replacing its stream"]
pub struct RecoveryCustodyFetch<'c, 'b> {
    client: RecoveryCustodyClient<'c>,
    round: ColdCustodyBodyRound<'b>,
    phase: PendingColdBody,
}

impl RecoveryProverConnection {
    pub fn begin_custody(
        &self,
        maximum_response_bytes: usize,
    ) -> Result<RecoveryCustodyOpening<'_>, TransportError> {
        self.ensure_open()?;
        Ok(RecoveryCustodyOpening {
            connection: self,
            maximum_response: maximum_response_bytes,
        })
    }
}

impl<'c> RecoveryCustodyOpening<'c> {
    pub async fn open(self) -> Result<RecoveryCustodyClient<'c>, TransportError> {
        let streams = self
            .connection
            .transport
            .while_current(std::future::pending(), async {
                let (send, recv) = self
                    .connection
                    .transport
                    .connection
                    .open_bi()
                    .await
                    .map_err(TransportError::Connection)?;
                let mut streams = StreamPair::new(send, recv);
                write_frame(
                    &mut streams.send,
                    &RecoveryStreamScope::Custody.to_canonical_bytes(),
                )
                .await?;
                Ok(streams)
            })
            .await?;
        Ok(RecoveryCustodyClient {
            connection: self.connection,
            streams,
            maximum_response: self.maximum_response,
        })
    }
}

impl<'c> RecoveryCustodyClient<'c> {
    pub async fn exchange(
        self,
        request: RecoveryCustodyRequest,
    ) -> Result<(Self, RecoveryCustodyResponse), TransportError> {
        self.exchange_while(request, std::future::pending()).await
    }

    async fn exchange_while(
        mut self,
        request: RecoveryCustodyRequest,
        invalidated: impl Future<Output = ()>,
    ) -> Result<(Self, RecoveryCustodyResponse), TransportError> {
        let bytes = self
            .connection
            .transport
            .while_current(invalidated, async {
                write_frame(&mut self.streams.send, &request.to_canonical_bytes()).await?;
                read_frame(&mut self.streams.recv, self.maximum_response)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)
            })
            .await?;
        let response = RecoveryCustodyResponse::from_canonical_bytes(&bytes)?;
        if !response.matches_request(&request, self.connection.user()) {
            return Err(TransportError::UnexpectedReply);
        }
        Ok((self, response))
    }

    pub async fn fetch_inventory(self) -> Result<(Self, CustodyBackupInventory), TransportError> {
        let (client, response) = self.exchange(RecoveryCustodyRequest::Inventory).await?;
        match response {
            RecoveryCustodyResponse::Inventory(inventory) => Ok((client, inventory)),
            _ => Err(TransportError::UnexpectedReply),
        }
    }

    pub async fn fetch_bundle(
        self,
        destination: RecoveryTargetId,
        backup: BackupId,
    ) -> Result<(Self, Option<EncryptedRecoveryBundleV1>), TransportError> {
        let (client, response) = self
            .exchange(RecoveryCustodyRequest::Bundle {
                destination,
                backup,
            })
            .await?;
        match response {
            RecoveryCustodyResponse::Bundle(bundle) => Ok((client, Some(*bundle))),
            RecoveryCustodyResponse::Unavailable => Ok((client, None)),
            _ => Err(TransportError::UnexpectedReply),
        }
    }

    pub fn begin_body_fetch<'b>(
        self,
        destination: RecoveryTargetId,
        backup: BackupId,
        opened: &'b OpenedFileRecoveryBundle,
    ) -> Result<RecoveryCustodyFetch<'c, 'b>, TransportError> {
        self.connection.ensure_open()?;
        let round = ColdCustodyBodyRound::new(destination, backup, opened)?;
        Ok(RecoveryCustodyFetch {
            client: self,
            round,
            phase: PendingColdBody::Local,
        })
    }

    pub fn finish(mut self) -> Result<(), TransportError> {
        self.streams.finish()
    }
}

impl<'c, 'b> RecoveryCustodyFetch<'c, 'b> {
    pub fn advance(
        &mut self,
        objects: &mut impl ObjectRepository,
    ) -> Result<RecoveryCustodyFetchProgress, TransportError> {
        self.client.connection.ensure_open()?;
        match &self.phase {
            PendingColdBody::Network(req) => {
                return Ok(RecoveryCustodyFetchProgress::NeedsNetwork(*req));
            }
            PendingColdBody::Complete => return Ok(RecoveryCustodyFetchProgress::Complete),
            PendingColdBody::Unavailable => return Err(TransportError::Finished),
            PendingColdBody::Local | PendingColdBody::Response(_) => {}
        }

        if let PendingColdBody::Response(response) =
            std::mem::replace(&mut self.phase, PendingColdBody::Local)
        {
            return match self.round.supply_response(objects, response)? {
                ColdCustodyBodyInput::Verified(id) => {
                    Ok(RecoveryCustodyFetchProgress::VerifiedObject(id))
                }
                ColdCustodyBodyInput::Unavailable(id) => {
                    self.phase = PendingColdBody::Unavailable;
                    Ok(RecoveryCustodyFetchProgress::Unavailable(id))
                }
            };
        }

        match self.round.next_step()? {
            ColdCustodyBodyStep::Request(request) => {
                self.phase = PendingColdBody::Network(request);
                Ok(RecoveryCustodyFetchProgress::NeedsNetwork(request))
            }
            ColdCustodyBodyStep::Complete => {
                self.phase = PendingColdBody::Complete;
                Ok(RecoveryCustodyFetchProgress::Complete)
            }
        }
    }

    pub async fn exchange(mut self) -> Result<Self, TransportError> {
        let PendingColdBody::Network(request) =
            std::mem::replace(&mut self.phase, PendingColdBody::Local)
        else {
            return Err(TransportError::WrongProtocol);
        };
        let (client, response) = self.client.exchange(request).await?;
        Ok(Self {
            client,
            round: self.round,
            phase: PendingColdBody::Response(response),
        })
    }

    pub fn finish(
        self,
    ) -> Result<(RecoveryCustodyClient<'c>, VerifiedRecoveryBundleBody), TransportError> {
        if !matches!(self.phase, PendingColdBody::Complete) {
            return Err(TransportError::WrongProtocol);
        }
        let body = self.round.finish()?;
        Ok((self.client, body))
    }
}

impl<'c> RecoveryCustodyIncoming<'c> {
    pub(super) fn new(connection: &'c RecoveryVerifierConnection, streams: StreamPair) -> Self {
        Self {
            connection,
            streams,
        }
    }

    pub fn qualify<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<RecoveryCustodyServer<'c>, TransportError> {
        session
            .kernel()?
            .check_recovery_session(self.connection.session(), self.connection.observation())?;
        Ok(RecoveryCustodyServer {
            connection: self.connection,
            streams: self.streams,
        })
    }
}

impl<'c> RecoveryCustodyServer<'c> {
    pub async fn receive(mut self) -> Result<Option<RecoveryCustodyQuery<'c>>, TransportError> {
        let Some(bytes) = self
            .connection
            .transport
            .while_current(
                self.connection.session().invalidated(),
                read_frame(
                    &mut self.streams.recv,
                    RecoveryCustodyRequest::MAX_ENCODED_LEN,
                ),
            )
            .await?
        else {
            self.streams.finish()?;
            return Ok(None);
        };
        Ok(Some(RecoveryCustodyQuery {
            request: RecoveryCustodyRequest::from_canonical_bytes(&bytes)?,
            server: self,
        }))
    }
}

impl<'c> RecoveryCustodyQuery<'c> {
    pub fn command(&self) -> RecoveryCustodyRequest {
        self.request
    }

    pub fn prepare_reply<R: Repository>(
        self,
        session: &ResourceSession<R>,
        objects: &mut impl ObjectRepository,
    ) -> Result<RecoveryCustodyReply<'c>, TransportError> {
        let response = session.serve_recovery_custody_request(
            self.server.connection.session(),
            self.server.connection.observation(),
            objects,
            self.request,
        )?;
        let invalidated = self.server.connection.session().invalidated();
        Ok(RecoveryCustodyReply {
            state: Some(ReplyState {
                server: self.server,
                frame: FrameWrite::new(response.to_canonical_bytes()),
                invalidated,
            }),
        })
    }
}

impl<'c> RecoveryCustodyReply<'c> {
    pub fn poll_send<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<RecoveryCustodyServer<'c>, TransportError>> {
        let Some(state) = self.state.as_mut() else {
            return Poll::Ready(Err(TransportError::Finished));
        };
        let connection = state.server.connection;
        let check = || -> Result<(), TransportError> {
            session
                .kernel()?
                .check_recovery_session(connection.session(), connection.observation())?;
            Ok(())
        };
        match state.frame.poll_checked_send(
            &mut state.server.streams.send,
            &mut state.invalidated,
            cx,
            check,
        ) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(self.state.take().unwrap().server)),
            Poll::Ready(Err(error)) => {
                self.state.take();
                Poll::Ready(Err(error))
            }
        }
    }
}
