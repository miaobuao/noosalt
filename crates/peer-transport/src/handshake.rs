use std::future::Future;

use iroh::endpoint::{RecvStream, SendStream};
use protocol_crypto::{DeviceSigner, EntropySource};
use protocol_types::EndpointId;
use protocol_types::ProtocolProfileId;
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::{Caller, DeviceSession, Kernel, Subject};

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
    inner: device_session::DeviceHandshake,
}

/// Received hello bytes are only a claim; prove rechecks the live kernel.
#[must_use]
pub struct DeviceHello {
    inner: device_session::DeviceHello,
}

/// A locally signed transcript, not yet proof of peer device possession.
#[must_use]
pub struct DeviceProof {
    inner: device_session::DeviceProof,
}

/// The peer's decoded proof, awaiting the kernel's verification and checks.
#[must_use]
pub struct PeerProof {
    inner: device_session::PeerProof,
}

/// Owns the original transport and device session, not any resource rights.
///
/// ```compile_fail
/// use peer_transport::DeviceConnection;
/// fn copy(link: &DeviceConnection) -> DeviceConnection { link.clone() }
/// ```
#[must_use = "keep this owner alive while using its device session and resource qualifications"]
pub struct DeviceConnection {
    inner: device_session::DeviceConnection,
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
        let inner = self
            .into_observed()
            .begin_device_session(kernel, caller, profile, peer, entropy)?;
        Ok(DeviceHandshake { inner })
    }
}

impl DeviceHandshake {
    pub async fn exchange_hello(self) -> Result<DeviceHello, TransportError> {
        Ok(DeviceHello {
            inner: self.inner.exchange_hello().await?,
        })
    }
}

impl DeviceHello {
    pub fn prove(
        self,
        kernel: &Kernel,
        signer: &impl DeviceSigner,
    ) -> Result<DeviceProof, TransportError> {
        Ok(DeviceProof {
            inner: self.inner.prove(kernel, signer)?,
        })
    }
}

impl DeviceProof {
    pub async fn exchange_proof(self) -> Result<PeerProof, TransportError> {
        Ok(PeerProof {
            inner: self.inner.exchange_proof().await?,
        })
    }
}

impl PeerProof {
    pub fn finish(self, kernel: &Kernel) -> Result<DeviceConnection, TransportError> {
        Ok(DeviceConnection {
            inner: self.inner.finish(kernel)?,
        })
    }
}

impl DeviceConnection {
    pub fn from_device_session(inner: device_session::DeviceConnection) -> Self {
        Self { inner }
    }

    pub fn as_device_session(&self) -> &device_session::DeviceConnection {
        &self.inner
    }

    pub fn into_device_session(self) -> device_session::DeviceConnection {
        self.inner
    }

    pub fn observation(&self) -> &AuthenticatedConnection {
        self.inner.observation()
    }

    pub fn session(&self) -> &DeviceSession {
        self.inner.session()
    }

    pub fn peer_endpoint(&self) -> EndpointId {
        self.inner.peer_endpoint()
    }

    pub fn close(&mut self) {
        self.inner.close();
    }

    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    pub fn into_transport(self) -> TransportConnection {
        TransportConnection::from_observed(self.inner.into_observed())
    }

    pub(crate) async fn open_bi(&self) -> Result<(SendStream, RecvStream), TransportError> {
        Ok(self.inner.observed().net().open_bi().await?)
    }

    pub(crate) async fn accept_bi(&self) -> Result<(SendStream, RecvStream), TransportError> {
        Ok(self.inner.observed().net().accept_bi().await?)
    }

    pub(crate) async fn while_current<T>(
        &self,
        invalidated: impl Future<Output = ()>,
        operation: impl Future<Output = Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        self.inner
            .observed()
            .while_current_as(invalidated, operation)
            .await
    }
}
