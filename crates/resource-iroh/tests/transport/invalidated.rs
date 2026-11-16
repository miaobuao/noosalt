use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use resource_core::identity::Identity;
use resource_types::replication::{
    ReplicaBodyScope, ReplicaBodySelection, ReplicaMetadataRequest, ReplicaMetadataScope,
};
use resource_types::{FactId, ObjectId};

use super::*;

#[derive(Clone, Copy, Debug)]
enum Change {
    Lock,
    LocalIdentity,
    PeerIdentity,
    Kernel,
}

fn assert_stale<T>(future: impl Future<Output = Result<T, TransportError>>, change: Change) {
    let mut future = std::pin::pin!(future);
    assert!(
        matches!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
        ),
        "old device wait survived: {change:?}"
    );
}

#[tokio::test]
async fn device_qualification_cancels_resource_accept_open_and_unanswered_unqualified_clients() {
    deadline(async {
        for change in [
            Change::Lock,
            Change::LocalIdentity,
            Change::PeerIdentity,
            Change::Kernel,
        ] {
            let mut pair = Pair::new().await;
            let [(a, wa), (b, wb)] = pair.connect().await;
            let wa = tokio::spawn(wa);
            let wb = tokio::spawn(wb);
            let [a, b] = pair.authenticate([a, b]).await;
            let target = ResourceRef {
                domain: AccessDomainId::from_bytes([1; 32]),
                resource: ResourceId::from_bytes([2; 32]),
            };
            let version = FactId::from_object_id(ObjectId::from_bytes([3; 32]));
            let metadata = ReplicaMetadataScope::Facts { target };
            let body = ReplicaBodyScope {
                target,
                version,
                selection: ReplicaBodySelection::Full,
            };
            // Dispatch is not a resource qualification. Keep both incoming
            // streams alive without granting output rights or replying.
            let opening = a.begin_metadata(&pair.kernels[0], metadata, 128).unwrap();
            let (client, incoming_metadata) = tokio::join!(opening.open(), b.accept_resource());
            let incoming_metadata = incoming_metadata.unwrap();
            let mut exchange = Box::pin(
                client
                    .unwrap()
                    .exchange(ReplicaMetadataRequest::Fact(version)),
            );
            let opening = a.begin_body(&pair.kernels[0], body.clone(), 128).unwrap();
            let (client, incoming_body) = tokio::join!(opening.open(), b.accept_resource());
            let incoming_body = incoming_body.unwrap();
            let mut next = Box::pin(client.unwrap().next());
            let opening = b.begin_metadata(&pair.kernels[1], metadata, 128).unwrap();
            let (unread_client, unread_scope) =
                tokio::join!(opening.open(), a.accept_resource_stream());
            let unread_client = unread_client.unwrap();
            let unread_scope = unread_scope.unwrap();
            let opening_metadata = a
                .begin_metadata(&pair.kernels[0], metadata, 128)
                .unwrap()
                .open();
            let opening_body = a.begin_body(&pair.kernels[0], body, 128).unwrap().open();
            let mut accepting = Box::pin(a.accept_resource());
            let wakes = Arc::<Wakes>::default();
            let waker = Waker::from(wakes.clone());
            assert!(
                accepting
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            assert!(
                exchange
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            assert!(
                next.as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            let unrelated = Actor::new(50, EndpointId::from_bytes([0x50; 32]));
            pair.kernels[0]
                .add_identity(
                    Identity::initialize(
                        &unrelated.genesis,
                        unrelated.subject.user,
                        IDENTITY_PROFILE,
                    )
                    .unwrap(),
                )
                .unwrap();
            let before = wakes.count();
            unrelated.enroll(&mut pair.kernels[0], 0x84);
            assert_eq!(wakes.count(), before, "unrelated identity woke device work");
            assert!(
                accepting
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            assert!(
                exchange
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            assert!(
                next.as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            let before = wakes.count();
            match change {
                Change::Lock => pair.kernels[0].lock().unwrap(),
                Change::LocalIdentity => pair.actors[0].enroll(&mut pair.kernels[0], 0x81),
                Change::PeerIdentity => pair.actors[1].enroll(&mut pair.kernels[0], 0x82),
                Change::Kernel => {
                    pair.kernels[0] = kernel(&[&pair.actors[0], &pair.actors[1]], 0x83)
                }
            }
            assert!(
                wakes.count() > before,
                "device qualification did not wake: {change:?}"
            );
            assert_stale(accepting, change);
            // Even a fully buffered selection cannot bypass a device change
            // between accepting its stream and first parsing the scope.
            assert_stale(unread_scope.receive_scope(), change);
            assert_stale(exchange, change);
            assert_stale(next, change);
            assert_stale(opening_metadata, change);
            assert_stale(opening_body, change);
            assert!(
                pair.kernels[0]
                    .check_device_session(a.session(), a.observation())
                    .is_err()
            );
            assert!(
                pair.kernels[1]
                    .check_device_session(b.session(), b.observation())
                    .is_ok()
            );
            if matches!(change, Change::Lock) {
                pair.kernels[0]
                    .unlock(pair.actors[0].subject, &pair.actors[0].device)
                    .unwrap();
                assert!(
                    pair.kernels[0]
                        .check_device_session(a.session(), a.observation())
                        .is_err()
                );
            }
            drop((incoming_metadata, incoming_body, unread_client));
            drop((a, b));
            wa.await.unwrap();
            wb.await.unwrap();
        }
    })
    .await;
}
