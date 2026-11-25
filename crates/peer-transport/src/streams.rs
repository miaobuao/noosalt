use std::future::Future;
use std::ops::Deref;
use std::sync::Arc;

use protocol_types::codec::WireValue;
use protocol_types::replication::ReplicaStreamScope;

use crate::blind_mailbox::BlindDepotIncoming;
use crate::body::BodyIncoming;
use crate::catalog::{DomainCatalogIncoming, UserCatalogIncoming};
use crate::custody::CustodyIncoming;
use crate::domain_control::DomainControlIncoming;
use crate::domain_seal::DomainSealIncoming;
use crate::domain_sync::DomainSyncIncoming;
use crate::domain_user_control::DomainUserControlIncoming;
use crate::framing::{StreamPair, read_frame, write_frame};
use crate::key_shard::KeyShardIncoming;
use crate::management::ManagementIncoming;
use crate::member_channel::MemberChannelIncoming;
use crate::metadata::MetadataIncoming;
use crate::peer_caps::PeerCapsIncoming;
use crate::realtime_crdt::RealtimeCrdtIncoming;
use crate::resource_seal::ResourceSealIncoming;
use crate::user_control::UserControlIncoming;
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
            .while_current(owner.session().invalidated(), async {
                let (send, recv) = owner.open_bi().await?;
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

    pub(crate) async fn exchange_frame(
        &mut self,
        request: &[u8],
        maximum_response: usize,
        invalidated: impl Future<Output = ()>,
    ) -> Result<Vec<u8>, TransportError> {
        self.owner
            .while_current(invalidated, async {
                write_frame(&mut self.streams.send, request).await?;
                read_frame(&mut self.streams.recv, maximum_response)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)
            })
            .await
    }

    pub(crate) async fn receive_frame(
        &mut self,
        maximum: usize,
        invalidated: impl Future<Output = ()>,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let Some(bytes) = self
            .owner
            .while_current(invalidated, read_frame(&mut self.streams.recv, maximum))
            .await?
        else {
            self.streams.finish()?;
            return Ok(None);
        };
        Ok(Some(bytes))
    }
}

/// Untrusted, typed dispatch only. Each incoming stream must independently
/// qualify against its original device connection before any output.
#[must_use]
pub enum ReplicaIncoming<'c> {
    ResourceSeal(ResourceSealIncoming<'c>),
    Metadata(MetadataIncoming<'c>),
    Body(BodyIncoming<'c>),
    UserControl(UserControlIncoming<'c>),
    DomainControl(DomainControlIncoming<'c>),
    DomainSeal(DomainSealIncoming<'c>),
    DomainUserControl(DomainUserControlIncoming<'c>),
    Custody(CustodyIncoming<'c>),
    ManagementRequest(ManagementIncoming<'c>),
    UserCatalog(UserCatalogIncoming<'c>),
    DomainCatalog(DomainCatalogIncoming<'c>),
    KeyShard(KeyShardIncoming<'c>),
    DomainSync(DomainSyncIncoming<'c>),
    BlindDepot(BlindDepotIncoming<'c>),
    MemberChannel(MemberChannelIncoming<'c>),
    RealtimeCrdt(RealtimeCrdtIncoming<'c>),
    PeerCaps(PeerCapsIncoming<'c>),
}

/// One accepted replication stream awaiting its untrusted selection frame. It
/// owns no output qualification or product session borrow. Finish receive_scope
/// independently so a slow frame does not block receiving other streams.
#[must_use = "receive the scope or drop to reset this stream"]
pub struct ReplicaStream<'c> {
    owner: ConnectionOwner<'c>,
    streams: StreamPair,
}

impl DeviceConnection {
    /// Receive one stream without waiting for its selection frame. The host
    /// can schedule each receive_scope independently while accepting more.
    /// Cancelling this wait does not consume a stream until it returns Ready.
    pub async fn accept_replica_stream(&self) -> Result<ReplicaStream<'_>, TransportError> {
        let (send, recv) = self
            .while_current(self.session().invalidated(), self.accept_bi())
            .await?;
        Ok(ReplicaStream {
            owner: ConnectionOwner::Borrowed(self),
            streams: StreamPair::new(send, recv),
        })
    }

    /// Receive and decode one replication stream. Concurrent hosts instead use
    /// accept_replica_stream followed by independently scheduled receive_scope.
    /// All stream kinds share the same accept and typed dispatch path.
    pub async fn accept_replica(&self) -> Result<ReplicaIncoming<'_>, TransportError> {
        self.accept_replica_stream().await?.receive_scope().await
    }
}

impl<'c> ReplicaStream<'c> {
    /// Decode one bounded selection through the original framing path while
    /// observing the original device/connection lifetime. The result remains
    /// untrusted until independently qualified for its selected output.
    /// Cancellation resets/stops only this stream, including a partial frame.
    pub async fn receive_scope(mut self) -> Result<ReplicaIncoming<'c>, TransportError> {
        let bytes = self
            .owner
            .while_current(self.owner.session().invalidated(), async {
                read_frame(&mut self.streams.recv, ReplicaStreamScope::MAX_ENCODED_LEN)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)
            })
            .await?;
        match ReplicaStreamScope::from_canonical_bytes(&bytes)? {
            ReplicaStreamScope::ResourceSeal(scope) => Ok(ReplicaIncoming::ResourceSeal(
                ResourceSealIncoming::new(Channel {
                    owner: self.owner,
                    scope,
                    streams: self.streams,
                }),
            )),
            ReplicaStreamScope::Metadata(scope) => {
                Ok(ReplicaIncoming::Metadata(MetadataIncoming::new(Channel {
                    owner: self.owner,
                    scope,
                    streams: self.streams,
                })))
            }
            ReplicaStreamScope::Body(scope) => {
                Ok(ReplicaIncoming::Body(BodyIncoming::new(Channel {
                    owner: self.owner,
                    scope,
                    streams: self.streams,
                })))
            }
            ReplicaStreamScope::UserControl => Ok(ReplicaIncoming::UserControl(
                UserControlIncoming::new(Channel {
                    owner: self.owner,
                    scope: ReplicaStreamScope::UserControl,
                    streams: self.streams,
                }),
            )),
            ReplicaStreamScope::DomainControl(domain) => {
                Ok(ReplicaIncoming::DomainControl(DomainControlIncoming::new(
                    Channel {
                        owner: self.owner,
                        scope: ReplicaStreamScope::DomainControl(domain),
                        streams: self.streams,
                    },
                    domain,
                )))
            }
            ReplicaStreamScope::DomainSeal(domain) => {
                Ok(ReplicaIncoming::DomainSeal(DomainSealIncoming::new(
                    Channel {
                        owner: self.owner,
                        scope: ReplicaStreamScope::DomainSeal(domain),
                        streams: self.streams,
                    },
                    domain,
                )))
            }
            ReplicaStreamScope::DomainUserControl { domain, user } => Ok(
                ReplicaIncoming::DomainUserControl(DomainUserControlIncoming::new(
                    Channel {
                        owner: self.owner,
                        scope: ReplicaStreamScope::DomainUserControl { domain, user },
                        streams: self.streams,
                    },
                    domain,
                    user,
                )),
            ),
            ReplicaStreamScope::Custody(scope) => {
                Ok(ReplicaIncoming::Custody(CustodyIncoming::new(Channel {
                    owner: self.owner,
                    scope,
                    streams: self.streams,
                })))
            }
            ReplicaStreamScope::ManagementRequest(scope) => {
                Ok(ReplicaIncoming::ManagementRequest(ManagementIncoming::new(
                    Channel {
                        owner: self.owner,
                        scope: ReplicaStreamScope::ManagementRequest(scope),
                        streams: self.streams,
                    },
                    scope,
                )))
            }
            ReplicaStreamScope::UserCatalog(user) => {
                Ok(ReplicaIncoming::UserCatalog(UserCatalogIncoming::new(
                    Channel {
                        owner: self.owner,
                        scope: ReplicaStreamScope::UserCatalog(user),
                        streams: self.streams,
                    },
                    user,
                )))
            }
            ReplicaStreamScope::DomainCatalog(domain) => {
                Ok(ReplicaIncoming::DomainCatalog(DomainCatalogIncoming::new(
                    Channel {
                        owner: self.owner,
                        scope: ReplicaStreamScope::DomainCatalog(domain),
                        streams: self.streams,
                    },
                    domain,
                )))
            }
            ReplicaStreamScope::KeyShard(domain) => {
                Ok(ReplicaIncoming::KeyShard(KeyShardIncoming::new(
                    Channel {
                        owner: self.owner,
                        scope: ReplicaStreamScope::KeyShard(domain),
                        streams: self.streams,
                    },
                    domain,
                )))
            }
            ReplicaStreamScope::DomainSync(domain) => {
                Ok(ReplicaIncoming::DomainSync(DomainSyncIncoming::new(
                    Channel {
                        owner: self.owner,
                        scope: ReplicaStreamScope::DomainSync(domain),
                        streams: self.streams,
                    },
                    domain,
                )))
            }
            ReplicaStreamScope::BlindDepot => Ok(ReplicaIncoming::BlindDepot(
                BlindDepotIncoming::new(Channel {
                    owner: self.owner,
                    scope: ReplicaStreamScope::BlindDepot,
                    streams: self.streams,
                }),
            )),
            ReplicaStreamScope::MemberChannel => Ok(ReplicaIncoming::MemberChannel(
                MemberChannelIncoming::new(Channel {
                    owner: self.owner,
                    scope: ReplicaStreamScope::MemberChannel,
                    streams: self.streams,
                }),
            )),
            ReplicaStreamScope::RealtimeCrdt(target) => {
                Ok(ReplicaIncoming::RealtimeCrdt(RealtimeCrdtIncoming::new(
                    Channel {
                        owner: self.owner,
                        scope: ReplicaStreamScope::RealtimeCrdt(target),
                        streams: self.streams,
                    },
                    target,
                )))
            }
            ReplicaStreamScope::PeerCaps => {
                Ok(ReplicaIncoming::PeerCaps(PeerCapsIncoming::new(Channel {
                    owner: self.owner,
                    scope: ReplicaStreamScope::PeerCaps,
                    streams: self.streams,
                })))
            }
        }
    }
}
