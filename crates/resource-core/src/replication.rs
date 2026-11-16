//! Trusted transport boundary. A connection is not a Space authorization.

use std::sync::{Arc, Weak};

use resource_types::EndpointId;
use resource_types::replication::SessionRole;

pub use crate::lifetime::Invalidated as ConnectionClosed;
use crate::lifetime::{Invalidated, Lifetime};

mod user_control;
pub use user_control::ReplicaUserControlResponse;

/// A trusted adapter's observation of one authenticated, encrypted connection.
///
/// Construct once per real connection, from its actual endpoints and direction,
/// never from a peer's wire claims. The kernel independently qualifies device
/// or recovery proofs; it does not verify transport cryptography. Dropping or
/// closing this observation invalidates its pending and established sessions.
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
    pub(crate) closure: Lifetime,
}

impl ConnectionBinding {
    pub fn is_open(&self) -> bool {
        self.closure.is_open()
    }

    fn close(&self) {
        self.closure.close();
    }
}

/// Fail-closed lifetime guard for a transport's closure watcher. Create it
/// before starting the watcher and move it into that future. Completion,
/// cancellation and dropping an unpolled future all revoke the observation.
/// It holds only a weak link: it cannot keep the connection alive, reopen it
/// or grant permission. Multiple guards are allowed; dropping any closes it.
///
/// ```compile_fail
/// use resource_core::replication::ConnectionCloseGuard;
/// fn copy(guard: &ConnectionCloseGuard) -> ConnectionCloseGuard { guard.clone() }
/// ```
#[must_use = "move this guard into the transport watcher; dropping it closes the observation"]
pub struct ConnectionCloseGuard {
    binding: Weak<ConnectionBinding>,
}

impl Drop for ConnectionCloseGuard {
    fn drop(&mut self) {
        if let Some(binding) = self.binding.upgrade() {
            binding.close();
        }
    }
}

impl AuthenticatedConnection {
    pub fn new(local: EndpointId, peer: EndpointId, role: SessionRole) -> Self {
        Self {
            binding: Some(Arc::new(ConnectionBinding {
                local,
                peer,
                role,
                closure: Lifetime::default(),
            })),
        }
    }

    /// A watcher may invalidate this observation while the host borrows it for
    /// a kernel/service call. It needs neither a mutable borrow nor a cloned
    /// observation. A guard from an already closed owner cannot revive it.
    pub fn close_on_drop(&self) -> ConnectionCloseGuard {
        ConnectionCloseGuard {
            binding: self
                .binding
                .as_ref()
                .map(Arc::downgrade)
                .unwrap_or_default(),
        }
    }

    /// Wait for this exact trusted observation to close, including when its
    /// transport watcher is cancelled. This weak, runtime-independent future
    /// holds no connection or kernel borrow and grants no access. Readiness
    /// stays latched; dropping the future unregisters only this notification.
    pub fn closed(&self) -> ConnectionClosed {
        self.binding
            .as_ref()
            .map(|binding| binding.closure.closed())
            .unwrap_or_else(Invalidated::expired)
    }

    pub fn close(&mut self) {
        if let Some(binding) = self.binding.take() {
            // Temporary validation borrows must not extend the connection's
            // lifetime after its transport owner closes or drops it.
            binding.close();
        }
    }
}

#[cfg(test)]
mod tests;

impl Drop for AuthenticatedConnection {
    fn drop(&mut self) {
        self.close();
    }
}
