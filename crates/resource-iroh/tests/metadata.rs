#![cfg(not(target_arch = "wasm32"))]

use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use resource_core::authority::{DomainChange, Role};
use resource_core::{RuleError, repository::Repository};
use resource_iroh::{
    DeviceConnection, MetadataClient, MetadataIncoming, MetadataServer, ReplicaIncoming,
    TransportError,
};
use resource_service::{IntentError, ReplicaMetadataStep, ResourceSession};
use resource_types::codec::WireValue;
use resource_types::replication::{
    ReplicaMetadataRequest, ReplicaMetadataResponse, ReplicaMetadataScope,
};
use resource_types::*;

#[path = "support/resources.rs"]
mod resources;
mod support;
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
        | ReplicaIncoming::ManagementRequest(_) => Err(TransportError::WrongProtocol),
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
