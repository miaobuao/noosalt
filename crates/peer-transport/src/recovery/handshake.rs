use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use protocol_crypto::{EntropySource, RecoverySigner};
use protocol_types::codec::WireValue;
use protocol_types::replication::{
    RecoveryHelloV1, RecoverySessionChallenge, RecoverySessionProof,
};
use protocol_types::{ProtocolProfileId, UserId};
use replica_kernel::replication::{AuthenticatedConnection, prove_recovery_session};
use replica_kernel::{Kernel, RecoverySession, RecoverySessionStart, RuleError};

use crate::framing::StreamPair;
use crate::{TransportConnection, TransportError, TransportProtocol};

/// An unexchanged recovery challenge from a verifier's encrypted connection.
/// Every failure or dropped future closes the underlying transport observation.
///
/// ```compile_fail
/// use replica_kernel::Kernel;
/// use peer_transport::RecoveryVerifierHandshake;
/// fn skip_exchange(start: RecoveryVerifierHandshake, kernel: &Kernel) { start.finish(kernel); }
/// ```
#[must_use]
pub struct RecoveryVerifierHandshake {
    transport: TransportConnection,
    start: RecoverySessionStart,
}

/// The prover's decoded root signature claim, awaiting kernel verification.
#[must_use]
pub struct RecoveryPeerProof {
    transport: TransportConnection,
    start: RecoverySessionStart,
    peer: RecoverySessionProof,
}

/// Owns the verifier's transport and root recovery qualification. This never
/// becomes a DeviceSession, Caller, domain member or resource view.
///
/// ```compile_fail
/// use peer_transport::RecoveryVerifierConnection;
/// fn copy(link: &RecoveryVerifierConnection) -> RecoveryVerifierConnection { link.clone() }
/// ```
///
/// ```compile_fail
/// use peer_transport::{DeviceConnection, RecoveryVerifierConnection};
/// fn as_device(link: RecoveryVerifierConnection) -> DeviceConnection { link.into() }
/// ```
#[must_use = "keep this owner alive while serving root-qualified recovery streams"]
pub struct RecoveryVerifierConnection {
    pub(crate) transport: TransportConnection,
    session: RecoverySession,
    user: UserId,
}

/// Awaits the verifier's root recovery challenge over the encrypted link.
#[must_use]
pub struct RecoveryProverHandshake {
    transport: TransportConnection,
}

/// A decoded verifier challenge paired with the open bidirectional handshake
/// stream. Proving still validates local connection, profile and root user.
#[must_use]
pub struct RecoveryChallenge {
    transport: TransportConnection,
    challenge: RecoverySessionChallenge,
    streams: StreamPair,
}

/// A locally root-signed proof, ready to transmit to the verifier.
#[must_use]
pub struct RecoveryProverProof {
    transport: TransportConnection,
    proof: RecoverySessionProof,
    streams: StreamPair,
}

/// Owns the prover's root-authenticated transport connection without creating
/// any DeviceSession, Caller or local kernel authority.
///
/// ```compile_fail
/// use peer_transport::RecoveryProverConnection;
/// fn copy(link: &RecoveryProverConnection) -> RecoveryProverConnection { link.clone() }
/// ```
///
/// ```compile_fail
/// use peer_transport::{DeviceConnection, RecoveryProverConnection};
/// fn as_device(link: RecoveryProverConnection) -> DeviceConnection { link.into() }
/// ```
#[must_use = "keep this owner alive while querying root-qualified recovery streams"]
pub struct RecoveryProverConnection {
    pub(crate) transport: TransportConnection,
    profile: ProtocolProfileId,
    user: UserId,
}

impl TransportConnection {
    /// Verifier starts a root-possession challenge without requiring a device
    /// registration or a unique user-control head.
    pub fn begin_recovery_session(
        self,
        kernel: &Kernel,
        profile: ProtocolProfileId,
        user: UserId,
        entropy: &mut impl EntropySource,
    ) -> Result<RecoveryVerifierHandshake, TransportError> {
        if self.protocol() != TransportProtocol::Recovery {
            return Err(TransportError::WrongProtocol);
        }
        let start = kernel.begin_recovery_session(self.observation(), profile, user, entropy)?;
        Ok(RecoveryVerifierHandshake {
            transport: self,
            start,
        })
    }

    /// Prover awaits a verifier's recovery challenge without needing a kernel
    /// or an enrolled local device.
    pub fn accept_recovery_session(self) -> RecoveryProverHandshake {
        RecoveryProverHandshake { transport: self }
    }

    /// Cold prover identifies which user it intends to recover over `RECOVERY_ALPN`.
    pub async fn send_recovery_hello(
        self,
        user: UserId,
    ) -> Result<RecoveryProverHandshake, TransportError> {
        if self.protocol() != TransportProtocol::Recovery {
            return Err(TransportError::WrongProtocol);
        }
        self.while_current(std::future::pending(), async {
            let (send, recv) = self.open_bi().await?;
            let mut streams = StreamPair::new(send, recv);
            let encoded = RecoveryHelloV1 { user }.to_canonical_bytes();
            streams
                .send
                .write_all(&encoded)
                .await
                .map_err(TransportError::Write)?;
            streams.finish()?;
            let ack = streams
                .recv
                .read_to_end(1)
                .await
                .map_err(TransportError::ReadToEnd)?;
            if !ack.is_empty() {
                return Err(TransportError::UnexpectedReply);
            }
            Ok(())
        })
        .await?;
        Ok(RecoveryProverHandshake { transport: self })
    }

    /// Verifier reads the requested user identifier over `RECOVERY_ALPN` before
    /// constructing its recovery session challenge.
    pub async fn receive_recovery_hello(
        self,
    ) -> Result<(TransportConnection, UserId), TransportError> {
        if self.protocol() != TransportProtocol::Recovery {
            return Err(TransportError::WrongProtocol);
        }
        let user = self
            .while_current(std::future::pending(), async {
                let (send, recv) = self.accept_bi().await?;
                let mut streams = StreamPair::new(send, recv);
                let received = streams
                    .recv
                    .read_to_end(RecoveryHelloV1::ENCODED_LEN)
                    .await
                    .map_err(TransportError::ReadToEnd)?;
                let hello = RecoveryHelloV1::from_canonical_bytes(&received)?;
                streams.finish()?;
                Ok(hello.user)
            })
            .await?;
        Ok((self, user))
    }
}

impl RecoveryVerifierHandshake {
    /// Regardless of transport initiator/responder roles, the verifier opens
    /// the recovery authentication stream and writes its challenge first so
    /// both directions make progress without relying on empty QUIC stream opens.
    pub async fn exchange(self) -> Result<RecoveryPeerProof, TransportError> {
        let encoded = self.start.challenge().to_canonical_bytes();
        let peer = self
            .transport
            .while_current(self.start.invalidated(), async {
                let (send, recv) = self.transport.open_bi().await?;
                let mut streams = StreamPair::new(send, recv);
                streams
                    .send
                    .write_all(&encoded)
                    .await
                    .map_err(TransportError::Write)?;
                streams.finish()?;
                let received = streams
                    .recv
                    .read_to_end(RecoverySessionProof::ENCODED_LEN)
                    .await
                    .map_err(TransportError::ReadToEnd)?;
                Ok(RecoverySessionProof::from_canonical_bytes(&received)?)
            })
            .await?;
        Ok(RecoveryPeerProof {
            transport: self.transport,
            start: self.start,
            peer,
        })
    }
}

impl RecoveryPeerProof {
    pub fn finish(self, kernel: &Kernel) -> Result<RecoveryVerifierConnection, TransportError> {
        self.transport.observation();
        let user = self.peer.challenge.user;
        let session = kernel.finish_recovery_session(self.start, &self.peer)?;
        let checked_user = kernel.check_recovery_session(&session, self.transport.observation())?;
        debug_assert_eq!(user, checked_user);
        Ok(RecoveryVerifierConnection {
            transport: self.transport,
            session,
            user: checked_user,
        })
    }
}

impl RecoveryVerifierConnection {
    pub fn observation(&self) -> &AuthenticatedConnection {
        self.transport.observation()
    }

    pub fn session(&self) -> &RecoverySession {
        &self.session
    }

    pub fn user(&self) -> UserId {
        self.user
    }

    pub fn close(&mut self) {
        self.session.close();
        self.transport.close();
    }

    pub fn into_transport(self) -> TransportConnection {
        drop(self.session);
        self.transport
    }
}

impl RecoveryProverHandshake {
    pub async fn receive_challenge(self) -> Result<RecoveryChallenge, TransportError> {
        if self.transport.protocol() != TransportProtocol::Recovery {
            return Err(TransportError::WrongProtocol);
        }
        let (challenge, streams) = self
            .transport
            .while_current(std::future::pending(), async {
                let (send, recv) = self.transport.accept_bi().await?;
                let mut streams = StreamPair::new(send, recv);
                let received = streams
                    .recv
                    .read_to_end(RecoverySessionChallenge::ENCODED_LEN)
                    .await
                    .map_err(TransportError::ReadToEnd)?;
                let challenge = RecoverySessionChallenge::from_canonical_bytes(&received)?;
                Ok((challenge, streams))
            })
            .await?;
        Ok(RecoveryChallenge {
            transport: self.transport,
            challenge,
            streams,
        })
    }
}

impl RecoveryChallenge {
    pub fn challenge(&self) -> &RecoverySessionChallenge {
        &self.challenge
    }

    pub fn prove(
        self,
        expected_profile: ProtocolProfileId,
        signer: &impl RecoverySigner,
    ) -> Result<RecoveryProverProof, TransportError> {
        let proof = prove_recovery_session(
            self.transport.observation(),
            expected_profile,
            &self.challenge,
            signer,
        )?;
        Ok(RecoveryProverProof {
            transport: self.transport,
            proof,
            streams: self.streams,
        })
    }
}

impl RecoveryProverProof {
    pub async fn send_proof(mut self) -> Result<RecoveryProverConnection, TransportError> {
        let encoded = self.proof.to_canonical_bytes();
        self.transport
            .while_current(std::future::pending(), async {
                self.streams
                    .send
                    .write_all(&encoded)
                    .await
                    .map_err(TransportError::Write)?;
                self.streams.finish()
            })
            .await?;
        Ok(RecoveryProverConnection {
            transport: self.transport,
            profile: self.proof.challenge.profile,
            user: self.proof.challenge.user,
        })
    }
}

impl RecoveryProverConnection {
    pub fn observation(&self) -> &AuthenticatedConnection {
        self.transport.observation()
    }

    pub fn profile(&self) -> ProtocolProfileId {
        self.profile
    }

    pub fn user(&self) -> UserId {
        self.user
    }

    pub(crate) fn ensure_open(&self) -> Result<(), TransportError> {
        self.transport.observation();
        let mut closed = self.transport.observation().closed();
        if Pin::new(&mut closed).poll(&mut Context::from_waker(Waker::noop())) == Poll::Ready(()) {
            return Err(RuleError::StaleGeneration.into());
        }
        Ok(())
    }

    pub fn close(&mut self) {
        self.transport.close();
    }

    pub fn into_transport(self) -> TransportConnection {
        self.transport
    }
}
