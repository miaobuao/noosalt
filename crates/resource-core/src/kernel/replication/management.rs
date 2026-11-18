use resource_types::control::ControlScope;

use super::AuthenticatedConnection;
use crate::replication::ManagementSubmitResponse;
use crate::{DeviceSession, Kernel, RuleError, Subject};

impl Kernel {
    /// Qualify a peer on an authenticated `DeviceConnection` to submit
    /// single-writer management requests for `scope`.
    pub fn check_replica_management_scope(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        scope: ControlScope,
    ) -> Result<Subject, RuleError> {
        let peer = self.check_device_session(session, connection)?;
        let local = session.local_subject();
        match scope {
            ControlScope::User(user) => {
                if peer.user != user || local.user != user {
                    return Err(RuleError::NotAuthorized);
                }
            }
            ControlScope::Domain(domain) => {
                let authority = self.authority(domain)?;
                authority.can_read(peer.user)?;
                authority.can_read(local.user)?;
            }
        }
        Ok(peer)
    }

    pub fn check_replica_management_response(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        scope: ControlScope,
        response: &ManagementSubmitResponse,
    ) -> Result<Subject, RuleError> {
        match (scope, response) {
            (ControlScope::User(user), ManagementSubmitResponse::AcceptedUser(record)) => {
                if record.request.body.scope != scope {
                    return Err(RuleError::WrongScope);
                }
                self.check_device_session_after_own_user_commit(session, connection, user)
            }
            (_, ManagementSubmitResponse::AcceptedUser(_)) => Err(RuleError::WrongScope),
            (ControlScope::Domain(_), ManagementSubmitResponse::AcceptedDomain(record)) => {
                if record.request.body.scope != scope {
                    return Err(RuleError::WrongScope);
                }
                self.check_replica_management_scope(session, connection, scope)
            }
            (_, ManagementSubmitResponse::AcceptedDomain(_)) => Err(RuleError::WrongScope),
            _ => self.check_replica_management_scope(session, connection, scope),
        }
    }
}
