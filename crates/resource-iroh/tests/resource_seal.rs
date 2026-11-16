#![cfg(not(target_arch = "wasm32"))]

use std::future::{Future, poll_fn};
use std::task::{Context, Poll, Waker};

use resource_core::RuleError;
use resource_core::authority::{DomainChange, Role};
use resource_iroh::{
    DeviceConnection, ReplicaIncoming, ResourceSealClient, ResourceSealReply, TransportEndpoint,
    TransportError,
};
use resource_service::IntentError;
use resource_types::codec::WireValue;
use resource_types::replication::{ReplicaResourceSealScope, ReplicaStreamScope};
use resource_types::seal::HistorySealIndex;
use resource_types::*;

#[path = "support/resources.rs"]
mod resources;
mod support;
use resources::*;
use support::*;

const RESPONSE_BUDGET: usize = 64 * 1024;

fn head(session: &Session) -> DomainControlId {
    session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap()
}

async fn open<'c>(
    links: [&'c DeviceConnection; 2],
    sender: &Session,
    receiver: &resource_core::Kernel,
    scope: ReplicaResourceSealScope,
) -> (
    Result<ResourceSealReply<'c>, TransportError>,
    ResourceSealClient<'c>,
) {
    let opening = links[1]
        .begin_resource_seal(receiver, scope, RESPONSE_BUDGET)
        .unwrap();
    let (client, incoming) = tokio::join!(opening.open(), links[0].accept_replica());
    let ReplicaIncoming::ResourceSeal(incoming) = incoming.unwrap() else {
        panic!("wrong stream");
    };
    assert_eq!(incoming.scope(), scope);
    let request = incoming.receive().await.unwrap();
    assert_eq!(request.scope(), scope);
    (request.prepare_reply(sender, &[]), client.unwrap())
}

#[path = "resource_seal/output.rs"]
mod output;
#[path = "resource_seal/transfer.rs"]
mod transfer;
#[path = "resource_seal/wire.rs"]
mod wire;

#[path = "resource_seal/fetch.rs"]
mod fetch;
