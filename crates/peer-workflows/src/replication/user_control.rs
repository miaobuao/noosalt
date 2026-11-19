mod round;
pub use round::{
    DomainUserControlDiscovery, RecoveryUserControlDiscovery, ReplicaUserControlRound,
    ReplicaUserControlRoundInput, ReplicaUserControlStep,
};

use protocol_crypto::EntropySource;
use protocol_types::UserControlId;
use protocol_types::replication::ReplicaUserControlRequest;
use replica_kernel::replication::{AuthenticatedConnection, ReplicaUserControlResponse};
use replica_kernel::repository::Repository;
use replica_kernel::{ControlTransition, DeviceSession, RuleError};

use crate::{IntentError, ResourceSession};

/// An exact original committed through ordinary control validation, or a
/// negative peer reply. Neither result establishes complete identity discovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ReplicaUserControlInput {
    Retained,
    Unavailable,
}

impl<R: Repository> ResourceSession<R> {
    /// Receive this authenticated local device's own exact user original.
    /// Existing trust anchors, signatures, ancestry and durable acceptance all
    /// remain on the ordinary control path. Missing ancestors are not buffered.
    ///
    /// A newly accepted control can invalidate this very device session.
    /// Retained acknowledges the committed original, not future session use.
    pub fn receive_replica_user_control(
        &mut self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        expected: UserControlId,
        response: ReplicaUserControlResponse,
        entropy: &mut impl EntropySource,
    ) -> Result<ReplicaUserControlInput, IntentError> {
        let kernel = self.kernel()?;
        kernel.check_device_session(session, connection)?;
        let user = session.local_subject().user;
        if !response.matches_request(ReplicaUserControlRequest::Original(expected), user) {
            return Err(RuleError::WrongScope.into());
        }
        if matches!(response, ReplicaUserControlResponse::Unavailable) {
            return Ok(ReplicaUserControlInput::Unavailable);
        }
        if kernel.identity(user)?.has_control(expected) {
            return Ok(ReplicaUserControlInput::Retained);
        }
        let transition = match response {
            ReplicaUserControlResponse::Control(value) => ControlTransition::ObserveUser(value),
            ReplicaUserControlResponse::Recovery(value) => ControlTransition::RecoverUser(value),
            // Receiving an original never approves a replacement genesis.
            ReplicaUserControlResponse::Genesis(_) => return Err(RuleError::NotAuthorized.into()),
            ReplicaUserControlResponse::Head(_) | ReplicaUserControlResponse::Unavailable => {
                return Err(RuleError::WrongScope.into());
            }
        };
        self.apply_control(transition, entropy)?;
        Ok(ReplicaUserControlInput::Retained)
    }
}
