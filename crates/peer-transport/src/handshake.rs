use iroh::endpoint::{RecvStream, SendStream};
use protocol_crypto::{DeviceSigner, EntropySource};
use protocol_types::ProtocolProfileId;
use protocol_types::codec::WireValue;
use protocol_types::replication::{DeviceSessionHello, DeviceSessionProof, SessionRole};
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::{
    Caller, DeviceSession, DeviceSessionStart, Kernel, PendingDeviceSession, Subject,
};

use crate::{TransportConnection, TransportError, TransportProtocol};

/// An unexchanged local challenge. Every state owns the transport, so an
/// error or a cancelled network future closes the original observation.
///
/// ```compile_fail
/// use replica_kernel::Kernel;
/// use peer_transport::DeviceHandshake;
/// fn skip_proofs(start: DeviceHandshake, kernel: &Kernel) { start.finish(kernel); }
/// ```
#[must_use]
pub struct DeviceHandshake {
    transport: TransportConnection,
    start: DeviceSessionStart,
}

/// Received hello bytes are only a claim; prove rechecks the live kernel.
#[must_use]
pub struct DeviceHello {
    transport: TransportConnection,
    start: DeviceSessionStart,
    peer: DeviceSessionHello,
    send: SendStream,
    recv: RecvStream,
}

/// A locally signed transcript, not yet proof of peer device possession.
#[must_use]
pub struct DeviceProof {
    transport: TransportConnection,
    pending: PendingDeviceSession,
    send: SendStream,
    recv: RecvStream,
}

/// The peer's decoded proof, awaiting the kernel's verification and checks.
#[must_use]
pub struct PeerProof {
    transport: TransportConnection,
    pending: PendingDeviceSession,
    peer: DeviceSessionProof,
}

/// Owns the original transport and device session, not any resource rights.
/// Closing, dropping or beginning a fresh authentication invalidates the old
/// session's views. Reauthentication never creates a new transport observation.
/// Network waits also end when the original kernel, lock or either participant
/// identity changes. Resource/control qualification remains a separate check.
///
/// ```compile_fail
/// use peer_transport::DeviceConnection;
/// fn copy(link: &DeviceConnection) -> DeviceConnection { link.clone() }
/// ```
#[must_use = "keep this owner alive while using its device session and resource qualifications"]
pub struct DeviceConnection {
    pub(crate) transport: TransportConnection,
    session: DeviceSession,
}

impl TransportConnection {
    /// Expected peer and profile come from trusted local bootstrap, never the
    /// wire hello. No kernel reference is retained by the returned state.
    pub fn begin_device_session(
        self,
        kernel: &Kernel,
        caller: &Caller,
        profile: ProtocolProfileId,
        peer: Subject,
        entropy: &mut impl EntropySource,
    ) -> Result<DeviceHandshake, TransportError> {
        if self.protocol() != TransportProtocol::Replication {
            return Err(TransportError::WrongProtocol);
        }
        let start =
            kernel.begin_device_session(caller, self.observation(), profile, peer, entropy)?;
        Ok(DeviceHandshake {
            transport: self,
            start,
        })
    }
}

impl DeviceHandshake {
    /// The transport initiator opens the one authentication stream; the
    /// responder accepts it. Both send before waiting for the peer's hello.
    pub async fn exchange_hello(self) -> Result<DeviceHello, TransportError> {
        let (peer, send, recv) = self
            .transport
            .while_current(self.start.invalidated(), async {
                let (mut send, mut recv) = match self.transport.role() {
                    SessionRole::Initiator => self.transport.connection.open_bi().await,
                    SessionRole::Responder => self.transport.connection.accept_bi().await,
                }
                .map_err(TransportError::Connection)?;
                let encoded = self.start.hello().to_canonical_bytes();
                // Every field in this schema is fixed-width. Derive the receive size
                // from our own value, never a peer-declared length or allocation hint.
                let mut received = vec![0; encoded.len()];
                tokio::try_join!(
                    async {
                        send.write_all(&encoded)
                            .await
                            .map_err(TransportError::Write)
                    },
                    async {
                        recv.read_exact(&mut received)
                            .await
                            .map_err(TransportError::ReadExact)
                    },
                )?;
                let peer = DeviceSessionHello::from_canonical_bytes(&received)?;
                Ok((peer, send, recv))
            })
            .await?;
        Ok(DeviceHello {
            transport: self.transport,
            start: self.start,
            peer,
            send,
            recv,
        })
    }
}

impl DeviceHello {
    pub fn prove(
        self,
        kernel: &Kernel,
        signer: &impl DeviceSigner,
    ) -> Result<DeviceProof, TransportError> {
        self.transport.observation();
        let pending = kernel.prove_device_session(self.start, &self.peer, signer)?;
        Ok(DeviceProof {
            transport: self.transport,
            pending,
            send: self.send,
            recv: self.recv,
        })
    }
}

impl DeviceProof {
    /// Each stream direction is hello || proof || FIN, using the existing
    /// canonical values verbatim. FIN rejects suffixes and phase confusion.
    /// Completion here is not device authentication or a delivery receipt.
    pub async fn exchange_proof(mut self) -> Result<PeerProof, TransportError> {
        let encoded = self.pending.proof().to_canonical_bytes();
        let peer = self
            .transport
            .while_current(self.pending.invalidated(), async {
                let (_, received) = tokio::try_join!(
                    async {
                        self.send
                            .write_all(&encoded)
                            .await
                            .map_err(TransportError::Write)?;
                        self.send.finish().map_err(TransportError::Finish)
                    },
                    async {
                        self.recv
                            .read_to_end(encoded.len())
                            .await
                            .map_err(TransportError::ReadToEnd)
                    },
                )?;
                Ok(DeviceSessionProof::from_canonical_bytes(&received)?)
            })
            .await?;
        Ok(PeerProof {
            transport: self.transport,
            pending: self.pending,
            peer,
        })
    }
}

impl PeerProof {
    pub fn finish(self, kernel: &Kernel) -> Result<DeviceConnection, TransportError> {
        self.transport.observation();
        let session = kernel.finish_device_session(self.pending, &self.peer)?;
        kernel.check_device_session(&session, self.transport.observation())?;
        Ok(DeviceConnection {
            transport: self.transport,
            session,
        })
    }
}

impl DeviceConnection {
    pub fn observation(&self) -> &AuthenticatedConnection {
        self.transport.observation()
    }

    pub fn session(&self) -> &DeviceSession {
        &self.session
    }

    pub fn close(&mut self) {
        self.session.close();
        self.transport.close();
    }

    pub fn is_closed(&self) -> bool {
        self.transport.is_closed()
    }

    pub fn into_transport(self) -> TransportConnection {
        drop(self.session);
        self.transport
    }
}
