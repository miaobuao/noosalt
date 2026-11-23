use std::future::Future;
use std::task::{Context, Poll};

use peer_workflows::{
    CustodyReceiptSigner, CustodyReplicaCheck, CustodyReplicaCheckStep, FileProtectionStatus,
    IntentError, ReplicaCustodyUploadInput, ReplicaCustodyUploadRound, ReplicaCustodyUploadStep,
    ResourceSession,
};
use protocol_crypto::{CustodianSigner, DeviceSigner, EntropySource};
use protocol_types::codec::WireValue;
use protocol_types::recovery::SignedCustodyReceiptV1;
use protocol_types::replication::{
    ReplicaCustodyRequest, ReplicaCustodyResponse, ReplicaCustodyScope,
};
use protocol_types::{FileVersionId, ObjectId, ResourceRef};
use replica_kernel::repository::{ObjectRepository, Repository};
use replica_kernel::{Caller, DeviceSessionInvalidated, Kernel, RuleError};

use crate::framing::{FrameWrite, read_frame, write_frame};
use crate::streams::{Channel, ConnectionOwner};
use crate::{DeviceConnection, TransportError};

/// Local receive policy and an untrusted custody stream selection.
#[must_use]
pub struct CustodyOpening<'c> {
    owner: ConnectionOwner<'c>,
    scope: ReplicaCustodyScope,
    maximum_response: usize,
}

/// Single-flight ciphertext custody upload or live replica-check client over a
/// qualified `DeviceConnection`.
pub struct CustodyClient<'c> {
    channel: Channel<'c, ReplicaCustodyScope>,
    maximum_response: usize,
}

#[must_use]
pub struct CustodyIncoming<'c> {
    channel: Channel<'c, ReplicaCustodyScope>,
}

pub struct CustodyServer<'c> {
    channel: Channel<'c, ReplicaCustodyScope>,
    maximum_request: usize,
}

#[must_use]
pub struct CustodyRequest<'c> {
    server: CustodyServer<'c>,
    request: ReplicaCustodyRequest,
}

struct ReplyState<'c> {
    server: CustodyServer<'c>,
    frame: FrameWrite,
    invalidated: DeviceSessionInvalidated,
}

/// Owned prepared custody reply frame. Every write poll rechecks the live
/// `DeviceSession` before emitting network bytes.
#[must_use]
pub struct CustodyReply<'c> {
    state: Option<ReplyState<'c>>,
}

enum PendingExchange<Req, Resp> {
    Local,
    Network(Req),
    Response { request: Req, response: Resp },
    Unavailable,
    Complete,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[must_use]
pub enum CustodyUploadProgress {
    NeedsNetwork,
    NeedBodyObject(ObjectId),
    ReceiptRecorded(Box<SignedCustodyReceiptV1>),
    Unavailable,
    Complete,
}

/// Single-flight upload driver over a `CustodyClient`. Never holds a
/// `ResourceSession` or `ObjectRepository` borrow across `.await`.
#[must_use = "finish or drop the custody upload before replacing its stream"]
pub struct CustodyUpload<'c> {
    client: CustodyClient<'c>,
    round: ReplicaCustodyUploadRound,
    phase: PendingExchange<ReplicaCustodyRequest, ReplicaCustodyResponse>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[must_use]
pub enum CustodyCheckProgress {
    NeedsNetwork,
    BundleVerified,
    ObjectVerified(ObjectId),
    Failed(FileProtectionStatus),
    Verified(FileProtectionStatus),
}

/// Live ciphertext replica-check driver over a `CustodyClient`. Borrows only
/// the `DomainIndexKey` inside `CustodyReplicaCheck<'k>` — never borrows
/// `ResourceSession` across `.await`.
#[must_use = "complete or drop the custody replica check before replacing its stream"]
pub struct CustodyCheckFetch<'c, 'k> {
    client: CustodyClient<'c>,
    check: Option<CustodyReplicaCheck<'k>>,
    phase: PendingExchange<ReplicaCustodyRequest, ReplicaCustodyResponse>,
}

impl DeviceConnection {
    pub fn begin_custody(
        &self,
        kernel: &Kernel,
        scope: ReplicaCustodyScope,
        maximum_response_bytes: usize,
    ) -> Result<CustodyOpening<'_>, TransportError> {
        CustodyOpening::begin_with_owner(
            ConnectionOwner::Borrowed(self),
            kernel,
            scope,
            maximum_response_bytes,
        )
    }
}

impl<'c> CustodyOpening<'c> {
    pub(crate) fn begin_with_owner(
        owner: ConnectionOwner<'c>,
        kernel: &Kernel,
        scope: ReplicaCustodyScope,
        maximum_response_bytes: usize,
    ) -> Result<Self, TransportError> {
        kernel.check_device_session(owner.session(), owner.observation())?;
        Ok(CustodyOpening {
            owner,
            scope,
            maximum_response: maximum_response_bytes,
        })
    }

    pub(crate) fn invalidated(&self) -> DeviceSessionInvalidated {
        self.owner.session().invalidated()
    }

    pub async fn open(self) -> Result<CustodyClient<'c>, TransportError> {
        Ok(CustodyClient {
            channel: Channel::open(self.owner, self.scope).await?,
            maximum_response: self.maximum_response,
        })
    }
}

impl<'c> CustodyClient<'c> {
    pub fn scope(&self) -> ReplicaCustodyScope {
        self.channel.scope
    }

    pub(crate) fn invalidated(&self) -> DeviceSessionInvalidated {
        self.channel.owner.session().invalidated()
    }

    pub async fn exchange(
        self,
        request: ReplicaCustodyRequest,
    ) -> Result<(Self, ReplicaCustodyResponse), TransportError> {
        let invalidated = self.channel.owner.session().invalidated();
        self.exchange_while(request, invalidated).await
    }

    async fn exchange_while(
        mut self,
        request: ReplicaCustodyRequest,
        invalidated: impl Future<Output = ()>,
    ) -> Result<(Self, ReplicaCustodyResponse), TransportError> {
        let owner = &self.channel.owner;
        let payload = request.to_canonical_bytes();
        let bytes = owner
            .while_current(invalidated, async {
                write_frame(&mut self.channel.streams.send, &payload).await?;
                read_frame(&mut self.channel.streams.recv, self.maximum_response)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)
            })
            .await?;
        let response = ReplicaCustodyResponse::from_canonical_bytes(&bytes)?;
        if !response.matches_request(
            &request,
            self.channel.scope,
            owner.session().local_subject().user,
        ) {
            return Err(TransportError::UnexpectedReply);
        }
        Ok((self, response))
    }

    pub fn finish(mut self) -> Result<(), TransportError> {
        self.channel.streams.finish()
    }

    pub fn begin_upload<R: Repository>(
        self,
        session: &ResourceSession<R>,
        caller: &Caller,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Result<CustodyUpload<'c>, TransportError> {
        let owner = &self.channel.owner;
        let round = session.begin_replica_custody_upload(
            caller,
            owner.session(),
            owner.observation(),
            self.channel.scope.destination,
            target,
            version,
        )?;
        if round.scope() != self.channel.scope {
            return Err(RuleError::WrongScope.into());
        }
        Ok(CustodyUpload {
            client: self,
            round,
            phase: PendingExchange::Local,
        })
    }

    pub fn begin_replica_check<'k, R: Repository>(
        self,
        session: &ResourceSession<R>,
        caller: &Caller,
        check: CustodyReplicaCheck<'k>,
    ) -> Result<CustodyCheckFetch<'c, 'k>, TransportError> {
        if check.destination() != self.channel.scope.destination
            || check.backup() != self.channel.scope.backup
        {
            return Err(RuleError::WrongScope.into());
        }
        let owner = &self.channel.owner;
        session.verify_replica_custody_check_session(
            caller,
            owner.session(),
            owner.observation(),
            check.destination(),
        )?;
        Ok(CustodyCheckFetch {
            client: self,
            check: Some(check),
            phase: PendingExchange::Local,
        })
    }
}

impl<'c> CustodyUpload<'c> {
    pub(crate) fn invalidated(&self) -> DeviceSessionInvalidated {
        self.client.invalidated()
    }

    pub fn advance<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
        caller: &Caller,
        objects: &mut impl ObjectRepository,
        entropy: &mut impl EntropySource,
    ) -> Result<CustodyUploadProgress, TransportError> {
        let owner = &self.client.channel.owner;
        match &self.phase {
            PendingExchange::Complete => return Ok(CustodyUploadProgress::Complete),
            PendingExchange::Unavailable => return Ok(CustodyUploadProgress::Unavailable),
            PendingExchange::Network(_) => return Ok(CustodyUploadProgress::NeedsNetwork),
            PendingExchange::Local | PendingExchange::Response { .. } => {}
        }
        if let PendingExchange::Response { response, .. } =
            std::mem::replace(&mut self.phase, PendingExchange::Local)
        {
            match session.supply_replica_custody_upload_response(
                caller,
                owner.session(),
                owner.observation(),
                &mut self.round,
                response,
                entropy,
            )? {
                ReplicaCustodyUploadInput::NeedBodyObject(id) => {
                    return Ok(CustodyUploadProgress::NeedBodyObject(id));
                }
                ReplicaCustodyUploadInput::ReceiptRecorded => {
                    let receipt = self
                        .round
                        .completed_receipt()
                        .cloned()
                        .ok_or(IntentError::InvalidSessionState)?;
                    self.phase = PendingExchange::Complete;
                    return Ok(CustodyUploadProgress::ReceiptRecorded(Box::new(receipt)));
                }
                ReplicaCustodyUploadInput::Unavailable => {
                    self.phase = PendingExchange::Unavailable;
                    return Ok(CustodyUploadProgress::Unavailable);
                }
            }
        }

        match session.next_replica_custody_upload_step(
            caller,
            owner.session(),
            owner.observation(),
            objects,
            &mut self.round,
        )? {
            ReplicaCustodyUploadStep::Request(request) => {
                self.phase = PendingExchange::Network(request);
                Ok(CustodyUploadProgress::NeedsNetwork)
            }
            ReplicaCustodyUploadStep::Complete => {
                self.phase = PendingExchange::Complete;
                Ok(CustodyUploadProgress::Complete)
            }
        }
    }

    pub async fn exchange(mut self) -> Result<Self, TransportError> {
        let PendingExchange::Network(request) =
            std::mem::replace(&mut self.phase, PendingExchange::Local)
        else {
            return Err(TransportError::WrongProtocol);
        };
        let invalidated = self.client.channel.owner.session().invalidated();
        let (client, response) = self
            .client
            .exchange_while(request.clone(), invalidated)
            .await?;
        Ok(Self {
            client,
            round: self.round,
            phase: PendingExchange::Response { request, response },
        })
    }

    pub fn finish(
        self,
    ) -> Result<(CustodyClient<'c>, Option<SignedCustodyReceiptV1>), TransportError> {
        if !matches!(
            self.phase,
            PendingExchange::Complete | PendingExchange::Unavailable
        ) {
            return Err(TransportError::WrongProtocol);
        }
        let receipt = self.round.completed_receipt().cloned();
        Ok((self.client, receipt))
    }
}

impl<'c, 'k> CustodyCheckFetch<'c, 'k> {
    pub(crate) fn invalidated(&self) -> DeviceSessionInvalidated {
        self.client.invalidated()
    }

    pub fn advance<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
        caller: &Caller,
        entropy: &mut impl EntropySource,
    ) -> Result<CustodyCheckProgress, TransportError> {
        let owner = &self.client.channel.owner;
        match &self.phase {
            PendingExchange::Network(_) => return Ok(CustodyCheckProgress::NeedsNetwork),
            PendingExchange::Complete | PendingExchange::Unavailable => {
                return Err(TransportError::Finished);
            }
            PendingExchange::Local | PendingExchange::Response { .. } => {}
        }

        session.verify_replica_custody_check_session(
            caller,
            owner.session(),
            owner.observation(),
            self.client.channel.scope.destination,
        )?;

        if let PendingExchange::Response { request, response } =
            std::mem::replace(&mut self.phase, PendingExchange::Local)
        {
            let check = self.check.as_mut().ok_or(TransportError::Finished)?;
            let target = check.target();
            let version = check.version();
            let destination = check.destination();

            let verify_result: Result<CustodyCheckProgress, IntentError> = match (request, response)
            {
                (_, ReplicaCustodyResponse::Unavailable) => {
                    Err(IntentError::InvalidCustodyReplicaCheck)
                }
                (ReplicaCustodyRequest::CheckBundle, ReplicaCustodyResponse::Bundle(bundle)) => {
                    session
                        .supply_custody_replica_bundle(caller, check, &bundle)
                        .map(|()| CustodyCheckProgress::BundleVerified)
                }
                (
                    ReplicaCustodyRequest::CheckBodyObject(expected_id),
                    ReplicaCustodyResponse::BodyObject(object),
                ) => {
                    if object.id() != expected_id {
                        Err(IntentError::InvalidCustodyReplicaCheck)
                    } else {
                        session
                            .supply_custody_replica_object(caller, check, &object)
                            .map(|()| CustodyCheckProgress::ObjectVerified(expected_id))
                    }
                }
                _ => return Err(TransportError::UnexpectedReply),
            };

            match verify_result {
                Ok(progress) => return Ok(progress),
                Err(
                    IntentError::InvalidCustodyReplicaCheck
                    | IntentError::Decode(_)
                    | IntentError::Object(_)
                    | IntentError::RecoveryBundle(_),
                ) => {
                    self.check = None;
                    self.phase = PendingExchange::Unavailable;
                    let status = session.report_custody_check_failure(
                        caller,
                        target,
                        version,
                        destination,
                        entropy,
                    )?;
                    return Ok(CustodyCheckProgress::Failed(status));
                }
                Err(other) => return Err(other.into()),
            }
        }

        let check = self.check.as_mut().ok_or(TransportError::Finished)?;
        match session.next_custody_replica_step(caller, check)? {
            CustodyReplicaCheckStep::NeedBundle(_) => {
                self.phase = PendingExchange::Network(ReplicaCustodyRequest::CheckBundle);
                Ok(CustodyCheckProgress::NeedsNetwork)
            }
            CustodyReplicaCheckStep::NeedBodyObject(id) => {
                self.phase = PendingExchange::Network(ReplicaCustodyRequest::CheckBodyObject(id));
                Ok(CustodyCheckProgress::NeedsNetwork)
            }
            CustodyReplicaCheckStep::Complete => {
                let finished_check = self.check.take().ok_or(TransportError::Finished)?;
                self.phase = PendingExchange::Complete;
                let status =
                    session.finish_custody_replica_check(caller, finished_check, entropy)?;
                Ok(CustodyCheckProgress::Verified(status))
            }
        }
    }

    pub async fn exchange(mut self) -> Result<Self, TransportError> {
        let PendingExchange::Network(request) =
            std::mem::replace(&mut self.phase, PendingExchange::Local)
        else {
            return Err(TransportError::WrongProtocol);
        };
        let invalidated = self.client.channel.owner.session().invalidated();
        let (client, response) = self
            .client
            .exchange_while(request.clone(), invalidated)
            .await?;
        Ok(Self {
            client,
            check: self.check,
            phase: PendingExchange::Response { request, response },
        })
    }

    pub fn into_client(self) -> Result<CustodyClient<'c>, TransportError> {
        if !matches!(
            self.phase,
            PendingExchange::Complete | PendingExchange::Unavailable
        ) {
            return Err(TransportError::WrongProtocol);
        }
        Ok(self.client)
    }
}

impl<'c> CustodyIncoming<'c> {
    pub(crate) fn new(channel: Channel<'c, ReplicaCustodyScope>) -> Self {
        Self { channel }
    }

    pub fn scope(&self) -> ReplicaCustodyScope {
        self.channel.scope
    }

    pub fn qualify<R: Repository>(
        self,
        session: &ResourceSession<R>,
        maximum_request_bytes: usize,
    ) -> Result<CustodyServer<'c>, TransportError> {
        let owner = &self.channel.owner;
        session
            .kernel()?
            .check_device_session(owner.session(), owner.observation())?;
        Ok(CustodyServer {
            channel: self.channel,
            maximum_request: maximum_request_bytes,
        })
    }
}

impl<'c> CustodyServer<'c> {
    pub fn scope(&self) -> ReplicaCustodyScope {
        self.channel.scope
    }

    pub async fn receive(mut self) -> Result<Option<CustodyRequest<'c>>, TransportError> {
        let invalidated = self.channel.owner.session().invalidated();
        let Some(bytes) = self
            .channel
            .receive_frame(self.maximum_request, invalidated)
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(CustodyRequest {
            request: ReplicaCustodyRequest::from_canonical_bytes(&bytes)?,
            server: self,
        }))
    }
}

impl<'c> CustodyRequest<'c> {
    pub fn command(&self) -> &ReplicaCustodyRequest {
        &self.request
    }

    pub fn peer_user(&self, kernel: &Kernel) -> Result<protocol_types::UserId, TransportError> {
        let owner = &self.server.channel.owner;
        let peer = kernel.check_device_session(owner.session(), owner.observation())?;
        Ok(peer.user)
    }

    pub fn prepare_reply<R: Repository, D: DeviceSigner, C: CustodianSigner>(
        self,
        session: &mut ResourceSession<R>,
        objects: &mut impl ObjectRepository,
        signer: CustodyReceiptSigner<'_, D, C>,
        entropy: &mut impl EntropySource,
    ) -> Result<CustodyReply<'c>, TransportError> {
        let owner = &self.server.channel.owner;
        let response = session.serve_replica_custody_request(
            owner.session(),
            owner.observation(),
            objects,
            signer,
            self.server.channel.scope,
            self.request,
            entropy,
        )?;
        let invalidated = owner.session().invalidated();
        Ok(CustodyReply {
            state: Some(ReplyState {
                server: self.server,
                frame: FrameWrite::new(response.to_canonical_bytes()),
                invalidated,
            }),
        })
    }
}

impl<'c> CustodyReply<'c> {
    pub fn poll_send<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<CustodyServer<'c>, TransportError>> {
        let Some(state) = self.state.as_mut() else {
            return Poll::Ready(Err(TransportError::Finished));
        };
        let owner = &state.server.channel.owner;
        let check = || -> Result<(), TransportError> {
            session
                .kernel()?
                .check_device_session(owner.session(), owner.observation())?;
            Ok(())
        };
        match state.frame.poll_checked_send(
            &mut state.server.channel.streams.send,
            &mut state.invalidated,
            cx,
            check,
        ) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(
                self.state
                    .take()
                    .map(|state| state.server)
                    .ok_or(TransportError::Finished),
            ),
            Poll::Ready(Err(error)) => {
                self.state.take();
                Poll::Ready(Err(error))
            }
        }
    }
}
