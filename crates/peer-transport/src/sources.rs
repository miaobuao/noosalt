use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;

use protocol_types::EndpointId;
use replica_kernel::Kernel;

use crate::{DeviceConnection, TransportError};

/// Host-owned, runtime-only rotation of already authenticated connections.
/// Admission and selection check device authentication, never resource rights
/// or availability. Populate a queue for the intended local device.
///
/// Selection returns an independent owner so network waits do not borrow the
/// queue. The host must continue scheduling other wishes and sources while an
/// attempt waits, and explicitly cancel attempts it no longer wants.
/// Rotating this queue and a wish queue in lockstep does not guarantee that
/// every wish visits every source; pairing remains the host's responsibility.
#[derive(Default)]
pub struct DeviceSourceQueue {
    connections: VecDeque<Arc<DeviceConnection>>,
    peers: BTreeSet<EndpointId>,
}

impl DeviceSourceQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn len(&self) -> usize {
        self.connections.len()
    }

    /// A peer gets one position. New peers join behind all existing waiters;
    /// reconnecting peers require explicit removal of their previous owner.
    pub fn insert(
        &mut self,
        kernel: &Kernel,
        connection: Arc<DeviceConnection>,
    ) -> Result<bool, TransportError> {
        kernel.check_device_session(connection.session(), connection.observation())?;
        if !self.peers.insert(connection.transport.peer_endpoint()) {
            return Ok(false);
        }
        self.connections.push_back(connection);
        Ok(true)
    }

    /// Check at most one candidate. Invalid device sessions are removed and
    /// reported to the host; no synchronous scan hides an arbitrary backlog.
    /// Successful selection rotates without allocation.
    pub fn next(
        &mut self,
        kernel: &Kernel,
    ) -> Result<Option<Arc<DeviceConnection>>, TransportError> {
        let Some(connection) = self.connections.front() else {
            return Ok(None);
        };
        if let Err(error) =
            kernel.check_device_session(connection.session(), connection.observation())
        {
            let connection = self.connections.pop_front().unwrap();
            self.peers.remove(&connection.transport.peer_endpoint());
            return Err(error.into());
        }
        let connection = Arc::clone(connection);
        self.connections.rotate_left(1);
        Ok(Some(connection))
    }

    /// Remove only this connection instance. A delayed result from an older
    /// attempt cannot remove a replacement connection to the same endpoint.
    /// Existing attempt owners remain alive until the host drops them.
    /// Removal scans the current queue; selection itself does not scan.
    pub fn remove(&mut self, connection: &Arc<DeviceConnection>) -> bool {
        let before = self.connections.len();
        self.connections
            .retain(|candidate| !Arc::ptr_eq(candidate, connection));
        if self.connections.len() == before {
            return false;
        }
        self.peers.remove(&connection.transport.peer_endpoint());
        true
    }
}
