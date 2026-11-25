#![allow(
    clippy::large_futures,
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints TLC trace summaries and awaits multi-peer async transport futures"
)]
#![cfg(not(target_arch = "wasm32"))]

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use peer_transport::{
    BodyClient, BodyIncoming, BodyPreparation, BodyReply, BodyRequest, BodyServer,
    DeviceConnection, ReplicaIncoming, TransportError,
};
use peer_workflows::{IntentError, ResourceSession};
use protocol_crypto::DomainIndexKey;
use protocol_types::codec::WireValue;
use protocol_types::replication::{ReplicaBodyResponse, ReplicaBodyScope, ReplicaBodySelection};
use protocol_types::*;
use replica_kernel::RuleError;
use replica_kernel::repository::{ObjectRepository, Repository};

#[path = "support/bodies.rs"]
mod bodies;
#[path = "support/resources.rs"]
mod resources;
mod support;
#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;
use bodies::*;
use resources::*;
use support::*;

const RESPONSE_BUDGET: usize = 128 * 1024;

fn scope(version: FactId, selection: ReplicaBodySelection) -> ReplicaBodyScope {
    ReplicaBodyScope {
        target: target(),
        version,
        selection,
    }
}

async fn accept_body(link: &DeviceConnection) -> Result<BodyIncoming<'_>, TransportError> {
    match link.accept_replica().await? {
        ReplicaIncoming::Body(incoming) => Ok(incoming),
        ReplicaIncoming::Metadata(_)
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

async fn open<'c, 'k, R: Repository>(
    links: [&'c DeviceConnection; 2],
    sender: &mut ResourceSession<R>,
    objects: &mut impl ObjectRepository,
    receiver: &ResourceSession<impl Repository>,
    key: &'k DomainIndexKey,
    scope: ReplicaBodyScope,
) -> (BodyServer<'c, 'k>, BodyClient<'c>) {
    let opening = links[1]
        .begin_body(receiver.kernel().unwrap(), scope.clone(), RESPONSE_BUDGET)
        .unwrap();
    let (client, incoming) = tokio::join!(opening.open(), accept_body(links[0]));
    let incoming = incoming.unwrap();
    assert_eq!(incoming.scope(), &scope);
    (
        incoming.qualify(sender, objects, key, &[]).unwrap(),
        client.unwrap(),
    )
}

async fn next<'c, 'k>(
    session: &ResourceSession<impl Repository>,
    objects: &impl ObjectRepository,
    server: BodyServer<'c, 'k>,
    client: BodyClient<'c>,
) -> (BodyServer<'c, 'k>, BodyClient<'c>, ReplicaBodyResponse) {
    let (server, response) = tokio::join!(
        async {
            let mut reply = prepare(server.receive().await.unwrap().unwrap(), session, objects);
            poll_fn(|cx| reply.poll_send(session, objects, cx))
                .await
                .unwrap()
        },
        client.next()
    );
    let (client, response) = response.unwrap();
    (server, client, response)
}

fn prepare<'c, 'k>(
    mut request: BodyRequest<'c, 'k>,
    session: &ResourceSession<impl Repository>,
    objects: &impl ObjectRepository,
) -> BodyReply<'c, 'k> {
    loop {
        match request.prepare_reply(session, objects).unwrap() {
            BodyPreparation::Pending(next) => request = next,
            BodyPreparation::Ready(reply) => return reply,
        }
    }
}

#[path = "body/fetch.rs"]
mod fetch;
#[path = "body/output.rs"]
mod output;
#[path = "body/positions.rs"]
mod positions;
#[path = "body/transfer.rs"]
mod transfer;
#[path = "body/wire.rs"]
mod wire;
