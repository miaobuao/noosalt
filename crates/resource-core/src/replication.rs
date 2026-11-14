//! Trusted transport boundary. A connection is not a Space authorization.

use std::sync::Arc;

use resource_types::EndpointId;
use resource_types::replication::SessionRole;

/// A trusted adapter's observation of one authenticated, encrypted connection.
///
/// Construct once per real connection, from its actual endpoints and direction,
/// never from a peer's wire claims. The kernel checks registered device bindings,
/// not the transport's cryptography. Dropping or closing this observation
/// invalidates its pending handshakes and established device sessions.
///
/// ```compile_fail
/// use resource_core::replication::AuthenticatedConnection;
/// fn copy(connection: &AuthenticatedConnection) -> AuthenticatedConnection {
///     connection.clone()
/// }
/// ```
pub struct AuthenticatedConnection {
    pub(crate) binding: Option<Arc<ConnectionBinding>>,
}

pub(crate) struct ConnectionBinding {
    pub local: EndpointId,
    pub peer: EndpointId,
    pub role: SessionRole,
}

impl AuthenticatedConnection {
    pub fn new(local: EndpointId, peer: EndpointId, role: SessionRole) -> Self {
        Self {
            binding: Some(Arc::new(ConnectionBinding { local, peer, role })),
        }
    }

    pub fn close(&mut self) {
        self.binding = None;
    }
}
