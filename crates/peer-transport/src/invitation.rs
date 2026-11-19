use peer_workflows::ResourceSession;
use protocol_crypto::EntropySource;
use protocol_types::codec::WireValue;
use protocol_types::replication::SessionRole;
use protocol_types::{IdentityProfileId, IntentNonce, InvitationId};
use replica_kernel::replication::{
    InvitationChallenge, InvitationClaimRequest, InvitationClaimResponse, InvitationHello,
};
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, RuleError};

use crate::framing::{StreamPair, read_frame, write_frame};
use crate::{TransportConnection, TransportError, TransportProtocol};

/// Initiator-side handle over `INVITATION_ALPN` holding an invitation hello
/// without borrowing a session or caller across network IO.
///
/// ```compile_fail
/// use peer_transport::InvitationInitiator;
/// fn copy(link: &InvitationInitiator) -> InvitationInitiator { link.clone() }
/// ```
#[must_use]
pub struct InvitationInitiator {
    transport: TransportConnection,
    invitation: InvitationId,
    hello: InvitationHello,
}

/// Received inviter challenge awaiting synchronous claimer proof construction.
#[must_use]
pub struct InvitationChallenged {
    transport: TransportConnection,
    streams: StreamPair,
    invitation: InvitationId,
    hello: InvitationHello,
    challenge: InvitationChallenge,
}

/// Signed claimer request ready to exchange for admission or rejection.
#[must_use]
pub struct InvitationProving {
    transport: TransportConnection,
    streams: StreamPair,
    invitation: InvitationId,
    claim: InvitationClaimRequest,
}

/// Received claim response awaiting synchronous application to session state.
#[must_use]
pub struct InvitationClaimed {
    transport: TransportConnection,
    invitation: InvitationId,
    response: InvitationClaimResponse,
}

/// Responder-side handle over `INVITATION_ALPN` for verifying and consuming
/// an issued invitation capability.
///
/// ```compile_fail
/// use peer_transport::InvitationResponder;
/// fn copy(link: &InvitationResponder) -> InvitationResponder { link.clone() }
/// ```
#[must_use]
pub struct InvitationResponder {
    transport: TransportConnection,
}

/// Received claimer hello awaiting synchronous challenge issuance.
#[must_use]
pub struct InvitationIncomingHello {
    transport: TransportConnection,
    streams: StreamPair,
    hello: InvitationHello,
}

/// Issued invitation challenge ready to exchange for the claimer's request.
#[must_use]
pub struct InvitationChallenging {
    transport: TransportConnection,
    streams: StreamPair,
    invitation: InvitationId,
    challenge: InvitationChallenge,
}

/// Received claimer request awaiting synchronous verification and admission.
#[must_use]
pub struct InvitationVerifying {
    transport: TransportConnection,
    streams: StreamPair,
    invitation: InvitationId,
    claim: InvitationClaimRequest,
}

/// Claim response ready to transmit back to the claimer.
#[must_use]
pub struct InvitationResponding {
    transport: TransportConnection,
    streams: StreamPair,
    invitation: InvitationId,
    response: InvitationClaimResponse,
}

impl TransportConnection {
    pub fn begin_invitation_claim<R: Repository>(
        self,
        session: &mut ResourceSession<R>,
        caller: &Caller,
        invitation: InvitationId,
        entropy: &mut impl EntropySource,
    ) -> Result<InvitationInitiator, TransportError> {
        if self.protocol() != TransportProtocol::Invitation || self.role() != SessionRole::Initiator
        {
            return Err(TransportError::WrongProtocol);
        }
        let hello = session.claimer_invitation_hello(caller, invitation, entropy)?;
        Ok(InvitationInitiator {
            transport: self,
            invitation,
            hello,
        })
    }

    pub fn accept_invitation_claim(self) -> Result<InvitationResponder, TransportError> {
        if self.protocol() != TransportProtocol::Invitation || self.role() != SessionRole::Responder
        {
            return Err(TransportError::WrongProtocol);
        }
        Ok(InvitationResponder { transport: self })
    }
}

impl InvitationInitiator {
    pub async fn exchange_hello(self) -> Result<InvitationChallenged, TransportError> {
        let hello_bytes = self.hello.to_canonical_bytes();
        let (streams, challenge) = self
            .transport
            .while_current(std::future::pending(), async {
                let (send, recv) = self
                    .transport
                    .connection
                    .open_bi()
                    .await
                    .map_err(TransportError::Connection)?;
                let mut streams = StreamPair::new(send, recv);
                write_frame(&mut streams.send, &hello_bytes).await?;
                let bytes = read_frame(&mut streams.recv, InvitationChallenge::ENCODED_LEN)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)?;
                let challenge = InvitationChallenge::from_canonical_bytes(&bytes)?;
                Ok((streams, challenge))
            })
            .await?;
        Ok(InvitationChallenged {
            transport: self.transport,
            streams,
            invitation: self.invitation,
            hello: self.hello,
            challenge,
        })
    }
}

impl InvitationChallenged {
    pub fn prove<R: Repository>(
        self,
        session: &ResourceSession<R>,
        caller: &Caller,
    ) -> Result<InvitationProving, TransportError> {
        let claim = session.prove_claimer_invitation(
            caller,
            self.transport.observation(),
            &self.hello,
            &self.challenge,
        )?;
        Ok(InvitationProving {
            transport: self.transport,
            streams: self.streams,
            invitation: self.invitation,
            claim,
        })
    }
}

impl InvitationProving {
    pub async fn exchange_claim(mut self) -> Result<InvitationClaimed, TransportError> {
        let claim_bytes = self.claim.to_canonical_bytes();
        let response = self
            .transport
            .while_current(std::future::pending(), async {
                write_frame(&mut self.streams.send, &claim_bytes).await?;
                self.streams.finish()?;
                let bytes = read_frame(
                    &mut self.streams.recv,
                    InvitationClaimResponse::MAX_ENCODED_LEN,
                )
                .await?
                .ok_or(TransportError::UnexpectedEnd)?;
                Ok(InvitationClaimResponse::from_canonical_bytes(&bytes)?)
            })
            .await?;
        Ok(InvitationClaimed {
            transport: self.transport,
            invitation: self.invitation,
            response,
        })
    }
}

impl InvitationClaimed {
    pub fn finish<R: Repository>(
        self,
        session: &mut ResourceSession<R>,
        caller: &Caller,
        entropy: &mut impl EntropySource,
    ) -> Result<(InvitationClaimResponse, TransportConnection), TransportError> {
        session.apply_claimer_invitation_response(
            caller,
            self.invitation,
            &self.response,
            entropy,
        )?;
        Ok((self.response, self.transport))
    }
}

impl InvitationResponder {
    pub async fn receive_hello(self) -> Result<InvitationIncomingHello, TransportError> {
        let (streams, hello) = self
            .transport
            .while_current(std::future::pending(), async {
                let (send, recv) = self
                    .transport
                    .connection
                    .accept_bi()
                    .await
                    .map_err(TransportError::Connection)?;
                let mut streams = StreamPair::new(send, recv);
                let bytes = read_frame(&mut streams.recv, InvitationHello::ENCODED_LEN)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)?;
                let hello = InvitationHello::from_canonical_bytes(&bytes)?;
                Ok((streams, hello))
            })
            .await?;
        Ok(InvitationIncomingHello {
            transport: self.transport,
            streams,
            hello,
        })
    }
}

impl InvitationIncomingHello {
    pub fn invitation(&self) -> InvitationId {
        self.hello.invitation
    }

    pub fn challenge<R: Repository>(
        self,
        session: &mut ResourceSession<R>,
        caller: &Caller,
        expected_invitation: Option<InvitationId>,
        entropy: &mut impl EntropySource,
    ) -> Result<InvitationChallenging, TransportError> {
        if expected_invitation.is_some_and(|exp| exp != self.hello.invitation) {
            return Err(TransportError::Rule(RuleError::WrongScope));
        }
        let invitation = self.hello.invitation;
        let challenge =
            session.begin_invitation_challenge(caller, invitation, &self.hello, entropy)?;
        Ok(InvitationChallenging {
            transport: self.transport,
            streams: self.streams,
            invitation,
            challenge,
        })
    }
}

impl InvitationChallenging {
    pub async fn exchange_challenge(
        mut self,
        maximum_request_bytes: usize,
    ) -> Result<InvitationVerifying, TransportError> {
        let challenge_bytes = self.challenge.to_canonical_bytes();
        let claim = self
            .transport
            .while_current(std::future::pending(), async {
                write_frame(&mut self.streams.send, &challenge_bytes).await?;
                let bytes = read_frame(&mut self.streams.recv, maximum_request_bytes)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)?;
                Ok(InvitationClaimRequest::from_canonical_bytes(&bytes)?)
            })
            .await?;
        Ok(InvitationVerifying {
            transport: self.transport,
            streams: self.streams,
            invitation: self.invitation,
            claim,
        })
    }
}

impl InvitationVerifying {
    pub fn verify_and_admit<R: Repository>(
        self,
        session: &mut ResourceSession<R>,
        caller: &Caller,
        expected_identity_profile: IdentityProfileId,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<InvitationResponding, TransportError> {
        let response = session.claim_domain_invitation(
            caller,
            self.transport.observation(),
            self.invitation,
            expected_identity_profile,
            &self.claim,
            nonce,
            entropy,
        )?;
        Ok(InvitationResponding {
            transport: self.transport,
            streams: self.streams,
            invitation: self.invitation,
            response,
        })
    }
}

impl InvitationResponding {
    pub async fn finish(
        mut self,
    ) -> Result<(InvitationId, InvitationClaimResponse, TransportConnection), TransportError> {
        let frame = self.response.to_canonical_bytes();
        self.transport
            .while_current(std::future::pending(), async {
                write_frame(&mut self.streams.send, &frame).await?;
                self.streams.finish()?;
                Ok(())
            })
            .await?;
        Ok((self.invitation, self.response, self.transport))
    }
}
