#![allow(
    clippy::large_futures,
    reason = "async integration tests combine multi-peer handshake and transfer futures inline"
)]
#![cfg(not(target_arch = "wasm32"))]

use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use peer_transport::{
    DeviceConnection, MetadataClient, MetadataIncoming, MetadataServer, ReplicaIncoming,
    TransportError,
};
use peer_workflows::{IntentError, ReplicaMetadataStep, ResourceSession};
use protocol_types::codec::WireValue;
use protocol_types::replication::{
    ReplicaMetadataRequest, ReplicaMetadataResponse, ReplicaMetadataScope,
};
use protocol_types::*;
use replica_kernel::authority::{DomainChange, Role};
use replica_kernel::{RuleError, repository::Repository};

use crate::resources;
use crate::support;
use resources::*;
use support::*;

const RESPONSE_BUDGET: usize = 64 * 1024;

async fn accept_metadata(link: &DeviceConnection) -> Result<MetadataIncoming<'_>, TransportError> {
    match link.accept_replica().await? {
        ReplicaIncoming::Metadata(incoming) => Ok(incoming),
        ReplicaIncoming::Body(_)
        | ReplicaIncoming::UserControl(_)
        | ReplicaIncoming::DomainControl(_)
        | ReplicaIncoming::DomainSeal(_)
        | ReplicaIncoming::ResourceSeal(_)
        | ReplicaIncoming::DomainUserControl(_)
        | ReplicaIncoming::Custody(_)
        | ReplicaIncoming::ManagementRequest(_)
        | ReplicaIncoming::UserCatalog(_)
        | ReplicaIncoming::DomainCatalog(_)
        | ReplicaIncoming::KeyShard(_)
        | ReplicaIncoming::DomainSync(_)
        | ReplicaIncoming::BlindDepot(_)
        | ReplicaIncoming::MemberChannel(_)
        | ReplicaIncoming::RealtimeCrdt(_)
        | ReplicaIncoming::PeerCaps(_) => Err(TransportError::WrongProtocol),
    }
}

async fn open<'c, R: Repository>(
    links: [&'c DeviceConnection; 2],
    sender: &ResourceSession<R>,
    receiver: &Session,
    scope: ReplicaMetadataScope,
) -> (MetadataServer<'c>, MetadataClient<'c>) {
    let opening = links[1]
        .begin_metadata(receiver.kernel().unwrap(), scope, RESPONSE_BUDGET)
        .unwrap();
    let (client, server) = tokio::join!(opening.open(), accept_metadata(links[0]));
    let server = server.unwrap();
    assert_eq!(server.scope(), scope);
    (server.qualify(sender, &[]).unwrap(), client.unwrap())
}

async fn exchange<'c, R: Repository>(
    sender: &ResourceSession<R>,
    server: MetadataServer<'c>,
    client: MetadataClient<'c>,
    command: ReplicaMetadataRequest,
) -> (
    MetadataServer<'c>,
    MetadataClient<'c>,
    ReplicaMetadataResponse,
) {
    let (server, client) = tokio::join!(
        async {
            let request = server.receive().await.unwrap().unwrap();
            assert_eq!(request.command(), command);
            let mut reply = request.prepare_reply(sender).unwrap();
            poll_fn(|cx| reply.poll_send(sender, cx)).await.unwrap()
        },
        client.exchange(command)
    );
    let (client, response) = client.unwrap();
    (server, client, response)
}

fn inventory_scope(kind: ResourceKind) -> ReplicaMetadataScope {
    ReplicaMetadataScope::Inventory {
        target: target(),
        kind,
    }
}

#[path = "metadata/closed.rs"]
mod closed;
#[path = "metadata/fetch.rs"]
mod fetch;
#[path = "metadata/lifecycle.rs"]
mod lifecycle;
#[path = "metadata/output.rs"]
mod output;
#[path = "metadata/transfer.rs"]
mod transfer;
#[path = "metadata/wire.rs"]
mod wire;
