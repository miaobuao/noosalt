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

/// One accepted resource stream awaiting its untrusted selection frame. It
/// owns no resource qualification or product session borrow. Finish receive_scope
/// independently so a slow frame does not block receiving other streams.
#[must_use = "receive the scope or drop to reset this stream"]
pub struct ResourceStream<'c> {
    owner: ConnectionOwner<'c>,
    streams: StreamPair,
}

impl DeviceConnection {
    /// Receive one stream without waiting for its selection frame. The host
    /// can schedule each receive_scope independently while accepting more.
    /// Cancelling this wait does not consume a stream until it returns Ready.
    pub async fn accept_resource_stream(&self) -> Result<ResourceStream<'_>, TransportError> {
        let (send, recv) = self
            .transport
            .while_current(self.session().invalidated(), async {
                self.transport
                    .connection
                    .accept_bi()
                    .await
                    .map_err(TransportError::Connection)
            })
            .await?;
        Ok(ResourceStream {
            owner: ConnectionOwner::Borrowed(self),
            streams: StreamPair::new(send, recv),
        })
    }

    /// Receive and decode one resource stream. Concurrent hosts instead use
    /// accept_resource_stream followed by independently scheduled receive_scope.
    /// Metadata and body still share the same accept and typed dispatch path.
    pub async fn accept_resource(&self) -> Result<ResourceIncoming<'_>, TransportError> {
        self.accept_resource_stream().await?.receive_scope().await
    }
}

impl<'c> ResourceStream<'c> {
    /// Decode one bounded selection through the original framing path while
    /// observing the original device/connection lifetime. The result remains
    /// untrusted until independently qualified for its selected resource.
    /// Cancellation resets/stops only this stream, including a partial frame.
    pub async fn receive_scope(mut self) -> Result<ResourceIncoming<'c>, TransportError> {
        let bytes = self
            .owner
            .transport
            .while_current(self.owner.session().invalidated(), async {
                read_frame(
                    &mut self.streams.recv,
                    ReplicaResourceScope::MAX_ENCODED_LEN,
                )
                .await?
                .ok_or(TransportError::UnexpectedEnd)
            })
            .await?;
        match ReplicaResourceScope::from_canonical_bytes(&bytes)? {
            ReplicaResourceScope::Metadata(scope) => {
                Ok(ResourceIncoming::Metadata(MetadataIncoming::new(Channel {
                    owner: self.owner,
                    scope,
                    streams: self.streams,
                })))
            }
            ReplicaResourceScope::Body(scope) => {
                Ok(ResourceIncoming::Body(BodyIncoming::new(Channel {
                    owner: self.owner,
                    scope,
                    streams: self.streams,
                })))
            }
        }
    }
}
