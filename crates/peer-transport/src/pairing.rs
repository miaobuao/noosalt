use peer_workflows::ResourceSession;
use protocol_crypto::EntropySource;
use protocol_types::PairingCeremonyId;
use protocol_types::codec::WireValue;
use protocol_types::replication::SessionRole;
use replica_kernel::replication::{
    AuthenticatedConnection, PairingApproverChallenge, PairingApproverProof, PairingEnrolleeHello,
    PairingEnrolleeProof, PairingPollRequest, PairingPollResponse, PairingTranscript,
};
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, RuleError};

use crate::framing::{StreamPair, read_frame, write_frame};
use crate::{TransportConnection, TransportError, TransportProtocol};

/// Initiator-side handle over `PAIRING_ALPN` carrying the enrollee's hello
/// without borrowing a session across network IO.
///
/// ```compile_fail
/// use peer_transport::PairingInitiator;
/// fn copy(link: &PairingInitiator) -> PairingInitiator { link.clone() }
/// ```
#[must_use]
pub struct PairingInitiator {
    transport: TransportConnection,
    hello: PairingEnrolleeHello,
}

/// Decoded approver challenge awaiting local `CeremonySecret`-bound proof.
#[must_use]
pub struct PairingEnrolleeChallenged {
    transport: TransportConnection,
    streams: StreamPair,
    challenge: PairingApproverChallenge,
}

/// Signed enrollee proof ready to transmit and exchange for approver proof.
#[must_use]
pub struct PairingEnrolleeProving {
    transport: TransportConnection,
    streams: StreamPair,
    transcript: PairingTranscript,
    proof: PairingEnrolleeProof,
}

/// Received approver proof awaiting synchronous verification against session state.
#[must_use]
pub struct PairingEnrolleeVerifying {
    transport: TransportConnection,
    transcript: PairingTranscript,
    approver_proof: PairingApproverProof,
}

/// Authenticated `Enrollee` pairing connection after mutually verifying the
/// `CeremonySecret`-bound transcript. Grants zero replication or read scopes.
///
/// ```compile_fail
/// use peer_transport::PairingEnrolleeConnection;
/// fn copy(link: &PairingEnrolleeConnection) -> PairingEnrolleeConnection { link.clone() }
/// ```
#[must_use]
pub struct PairingEnrolleeConnection {
    transport: TransportConnection,
}

/// Responder-side handle over `PAIRING_ALPN` awaiting the `Enrollee`'s hello.
///
/// ```compile_fail
/// use peer_transport::PairingResponder;
/// fn copy(link: &PairingResponder) -> PairingResponder { link.clone() }
/// ```
#[must_use]
pub struct PairingResponder {
    transport: TransportConnection,
}

/// Received enrollee hello awaiting synchronous challenge issuance.
#[must_use]
pub struct PairingApproverHello {
    transport: TransportConnection,
    streams: StreamPair,
    hello: PairingEnrolleeHello,
}

/// Issued approver challenge ready to exchange for the enrollee's proof.
#[must_use]
pub struct PairingApproverChallenging {
    transport: TransportConnection,
    streams: StreamPair,
    ceremony: PairingCeremonyId,
    challenge: PairingApproverChallenge,
}

/// Received enrollee proof awaiting synchronous verification.
#[must_use]
pub struct PairingApproverVerifying {
    transport: TransportConnection,
    streams: StreamPair,
    ceremony: PairingCeremonyId,
    proof: PairingEnrolleeProof,
}

/// Signed approver confirmation ready to transmit to the enrollee.
#[must_use]
pub struct PairingApproverConfirming {
    transport: TransportConnection,
    streams: StreamPair,
    ceremony: PairingCeremonyId,
    approver_proof: PairingApproverProof,
}

/// Authenticated `Approver` pairing connection after verifying the `Enrollee`'s
/// device registration and `CeremonySecret` proof.
///
/// ```compile_fail
/// use peer_transport::PairingApproverConnection;
/// fn copy(link: &PairingApproverConnection) -> PairingApproverConnection { link.clone() }
/// ```
#[must_use]
pub struct PairingApproverConnection {
    transport: TransportConnection,
    ceremony: PairingCeremonyId,
}

#[must_use]
pub struct PairingPollResponder<'c> {
    connection: &'c PairingApproverConnection,
    streams: StreamPair,
}

impl TransportConnection {
    pub fn begin_pairing_enrollee<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<PairingInitiator, TransportError> {
        if self.protocol() != TransportProtocol::Pairing || self.role() != SessionRole::Initiator {
            return Err(TransportError::WrongProtocol);
        }
        let hello = session.enrollee_pairing_hello()?;
        Ok(PairingInitiator {
            transport: self,
            hello,
        })
    }

    pub fn accept_pairing_approver(self) -> Result<PairingResponder, TransportError> {
        if self.protocol() != TransportProtocol::Pairing || self.role() != SessionRole::Responder {
            return Err(TransportError::WrongProtocol);
        }
        Ok(PairingResponder { transport: self })
    }
}

impl PairingInitiator {
    pub async fn exchange_hello(self) -> Result<PairingEnrolleeChallenged, TransportError> {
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
                let bytes = read_frame(&mut streams.recv, PairingApproverChallenge::ENCODED_LEN)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)?;
                let challenge = PairingApproverChallenge::from_canonical_bytes(&bytes)?;
                Ok((streams, challenge))
            })
            .await?;
        Ok(PairingEnrolleeChallenged {
            transport: self.transport,
            streams,
            challenge,
        })
    }
}

impl PairingEnrolleeChallenged {
    pub fn prove<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<PairingEnrolleeProving, TransportError> {
        let (transcript, proof) =
            session.prove_enrollee_pairing(self.transport.observation(), &self.challenge)?;
        Ok(PairingEnrolleeProving {
            transport: self.transport,
            streams: self.streams,
            transcript,
            proof,
        })
    }
}

impl PairingEnrolleeProving {
    pub async fn exchange_proof(mut self) -> Result<PairingEnrolleeVerifying, TransportError> {
        let proof_bytes = self.proof.to_canonical_bytes();
        let approver_proof = self
            .transport
            .while_current(std::future::pending(), async {
                write_frame(&mut self.streams.send, &proof_bytes).await?;
                self.streams.finish()?;
                let bytes = read_frame(
                    &mut self.streams.recv,
                    PairingApproverProof::MAX_ENCODED_LEN,
                )
                .await?
                .ok_or(TransportError::UnexpectedEnd)?;
                Ok(PairingApproverProof::from_canonical_bytes(&bytes)?)
            })
            .await?;
        Ok(PairingEnrolleeVerifying {
            transport: self.transport,
            transcript: self.transcript,
            approver_proof,
        })
    }
}

impl PairingEnrolleeVerifying {
    pub fn finish<R: Repository>(
        self,
        session: &mut ResourceSession<R>,
        entropy: &mut impl EntropySource,
    ) -> Result<PairingEnrolleeConnection, TransportError> {
        session.verify_enrollee_pairing_approver(
            self.transport.observation(),
            &self.transcript,
            &self.approver_proof,
            entropy,
        )?;
        Ok(PairingEnrolleeConnection {
            transport: self.transport,
        })
    }
}

impl PairingEnrolleeConnection {
    pub async fn poll(
        &self,
        maximum_response_bytes: usize,
    ) -> Result<PairingPollResponse, TransportError> {
        self.transport
            .while_current(std::future::pending(), async {
                let (send, recv) = self
                    .transport
                    .connection
                    .open_bi()
                    .await
                    .map_err(TransportError::Connection)?;
                let mut streams = StreamPair::new(send, recv);
                write_frame(
                    &mut streams.send,
                    &PairingPollRequest::Poll.to_canonical_bytes(),
                )
                .await?;
                streams.finish()?;
                let bytes = read_frame(&mut streams.recv, maximum_response_bytes)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)?;
                Ok(PairingPollResponse::from_canonical_bytes(&bytes)?)
            })
            .await
    }

    pub fn close(&mut self) {
        self.transport.close();
    }
}

impl PairingResponder {
    pub async fn receive_hello(self) -> Result<PairingApproverHello, TransportError> {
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
                let bytes = read_frame(&mut streams.recv, PairingEnrolleeHello::MAX_ENCODED_LEN)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)?;
                let hello = PairingEnrolleeHello::from_canonical_bytes(&bytes)?;
                Ok((streams, hello))
            })
            .await?;
        Ok(PairingApproverHello {
            transport: self.transport,
            streams,
            hello,
        })
    }
}

impl PairingApproverHello {
    pub fn ceremony(&self) -> PairingCeremonyId {
        self.hello.ceremony
    }

    pub fn challenge<R: Repository>(
        self,
        session: &mut ResourceSession<R>,
        caller: &Caller,
        expected_ceremony: Option<PairingCeremonyId>,
        entropy: &mut impl EntropySource,
    ) -> Result<PairingApproverChallenging, TransportError> {
        if expected_ceremony.is_some_and(|exp| exp != self.hello.ceremony) {
            return Err(TransportError::Rule(RuleError::WrongScope));
        }
        let ceremony = self.hello.ceremony;
        let challenge =
            session.begin_approver_pairing_challenge(caller, ceremony, &self.hello, entropy)?;
        Ok(PairingApproverChallenging {
            transport: self.transport,
            streams: self.streams,
            ceremony,
            challenge,
        })
    }
}

impl PairingApproverChallenging {
    pub async fn exchange_challenge(mut self) -> Result<PairingApproverVerifying, TransportError> {
        let challenge_bytes = self.challenge.to_canonical_bytes();
        let proof = self
            .transport
            .while_current(std::future::pending(), async {
                write_frame(&mut self.streams.send, &challenge_bytes).await?;
                let bytes = read_frame(
                    &mut self.streams.recv,
                    PairingEnrolleeProof::MAX_ENCODED_LEN,
                )
                .await?
                .ok_or(TransportError::UnexpectedEnd)?;
                Ok(PairingEnrolleeProof::from_canonical_bytes(&bytes)?)
            })
            .await?;
        Ok(PairingApproverVerifying {
            transport: self.transport,
            streams: self.streams,
            ceremony: self.ceremony,
            proof,
        })
    }
}

impl PairingApproverVerifying {
    pub fn verify<R: Repository>(
        self,
        session: &mut ResourceSession<R>,
        caller: &Caller,
        entropy: &mut impl EntropySource,
    ) -> Result<PairingApproverConfirming, TransportError> {
        let approver_proof = session.verify_approver_pairing_enrollee(
            caller,
            self.transport.observation(),
            self.ceremony,
            &self.proof,
            entropy,
        )?;
        Ok(PairingApproverConfirming {
            transport: self.transport,
            streams: self.streams,
            ceremony: self.ceremony,
            approver_proof,
        })
    }
}

impl PairingApproverConfirming {
    pub async fn finish(
        mut self,
    ) -> Result<(PairingCeremonyId, PairingApproverConnection), TransportError> {
        let frame = self.approver_proof.to_canonical_bytes();
        self.transport
            .while_current(std::future::pending(), async {
                write_frame(&mut self.streams.send, &frame).await?;
                self.streams.finish()?;
                Ok(())
            })
            .await?;
        Ok((
            self.ceremony,
            PairingApproverConnection {
                transport: self.transport,
                ceremony: self.ceremony,
            },
        ))
    }
}

impl PairingApproverConnection {
    pub fn ceremony(&self) -> PairingCeremonyId {
        self.ceremony
    }

    pub fn observation(&self) -> &AuthenticatedConnection {
        self.transport.observation()
    }

    pub async fn accept_poll(&self) -> Result<PairingPollResponder<'_>, TransportError> {
        let streams = self
            .transport
            .while_current(std::future::pending(), async {
                let (send, recv) = self
                    .transport
                    .connection
                    .accept_bi()
                    .await
                    .map_err(TransportError::Connection)?;
                let mut streams = StreamPair::new(send, recv);
                let bytes = read_frame(&mut streams.recv, PairingPollRequest::ENCODED_LEN)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)?;
                let _ = PairingPollRequest::from_canonical_bytes(&bytes)?;
                Ok(streams)
            })
            .await?;
        Ok(PairingPollResponder {
            connection: self,
            streams,
        })
    }

    pub fn close(&mut self) {
        self.transport.close();
    }
}

impl<'c> PairingPollResponder<'c> {
    pub fn ceremony(&self) -> PairingCeremonyId {
        self.connection.ceremony
    }

    pub async fn respond(mut self, response: &PairingPollResponse) -> Result<(), TransportError> {
        let frame = response.to_canonical_bytes();
        self.connection
            .transport
            .while_current(std::future::pending(), async {
                write_frame(&mut self.streams.send, &frame).await?;
                self.streams.finish()?;
                Ok(())
            })
            .await
    }
}
