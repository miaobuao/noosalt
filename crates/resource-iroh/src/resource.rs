use std::ops::Deref;
use std::sync::Arc;

use resource_types::codec::WireValue;
use resource_types::replication::ReplicaResourceScope;

use crate::body::BodyIncoming;
use crate::framing::{StreamPair, read_frame, write_frame};
use crate::metadata::MetadataIncoming;
use crate::{DeviceConnection, TransportError};

/// One original device session, whether borrowed by a scoped caller or held
/// independently by a host-scheduled attempt. Neither form adds qualification.
#[derive(Clone)]
pub(crate) enum ConnectionOwner<'c> {
    Borrowed(&'c DeviceConnection),
    Shared(Arc<DeviceConnection>),
}

impl Deref for ConnectionOwner<'_> {
    type Target = DeviceConnection;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(connection) => connection,
            Self::Shared(connection) => connection,
        }
    }
}

pub(crate) struct Channel<'c, S> {
    pub owner: ConnectionOwner<'c>,
    pub scope: S,
    pub streams: StreamPair,
}

impl<'c, S: WireValue> Channel<'c, S> {
    pub async fn open(owner: ConnectionOwner<'c>, scope: S) -> Result<Self, TransportError> {
        let streams = owner
            .transport
            .while_current(owner.session().invalidated(), async {
                let (send, recv) = owner
                    .transport
                    .connection
                    .open_bi()
                    .await
                    .map_err(TransportError::Connection)?;
                let mut streams = StreamPair::new(send, recv);
                write_frame(&mut streams.send, &scope.to_canonical_bytes()).await?;
                Ok(streams)
            })
            .await?;
        Ok(Self {
            owner,
            scope,
            streams,
        })
    }
}

/// Untrusted, typed dispatch only. Each incoming stream must independently
/// qualify against its original device connection before any resource output.
#[must_use]
pub enum ResourceIncoming<'c> {
    Metadata(MetadataIncoming<'c>),
    Body(BodyIncoming<'c>),
}

impl DeviceConnection {
    /// The only resource accept path. Separate metadata/body accept loops
    /// would race to consume one another's streams on the same connection.
    pub async fn accept_resource(&self) -> Result<ResourceIncoming<'_>, TransportError> {
        let (streams, bytes) = self
            .transport
            .while_current(self.session().invalidated(), async {
                let (send, recv) = self
                    .transport
                    .connection
                    .accept_bi()
                    .await
                    .map_err(TransportError::Connection)?;
                let mut streams = StreamPair::new(send, recv);
                let bytes = read_frame(&mut streams.recv, ReplicaResourceScope::MAX_ENCODED_LEN)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)?;
                Ok((streams, bytes))
            })
            .await?;
        match ReplicaResourceScope::from_canonical_bytes(&bytes)? {
            ReplicaResourceScope::Metadata(scope) => {
                Ok(ResourceIncoming::Metadata(MetadataIncoming::new(Channel {
                    owner: ConnectionOwner::Borrowed(self),
                    scope,
                    streams,
                })))
            }
            ReplicaResourceScope::Body(scope) => {
                Ok(ResourceIncoming::Body(BodyIncoming::new(Channel {
                    owner: ConnectionOwner::Borrowed(self),
                    scope,
                    streams,
                })))
            }
        }
    }
}
