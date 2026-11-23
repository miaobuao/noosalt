#![allow(
    clippy::large_futures,
    reason = "async integration tests combine multi-peer handshake and transfer futures inline"
)]
#![cfg(not(target_arch = "wasm32"))]

use peer_transport::{ReplicaIncoming, TransportEndpoint, TransportError};
use protocol_crypto::{DeviceSigningKey, HpkeReceivingKey};
use protocol_types::control::ControlScope;
use protocol_types::{
    AccessDomainId, CanonicalSet, DeviceRef, DomainControlId, IntentNonce, ObjectId, ResourceId,
    ResourceKind,
};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration, Identity};
use replica_kernel::replication::{
    DisclosedResourceEntry, ReplicaDomainCatalogResponse, ReplicaUserCatalogResponse,
    UserDomainAnchor,
};
use replica_kernel::{ControlRecord, Kernel, Request, SignedRequest, Subject};

#[path = "support/resources.rs"]
mod resources;
mod support;
use resources::TestRepository;
use support::*;

async fn connected_same_user_pair() -> (
    [TransportEndpoint; 2],
    [Kernel; 2],
    Subject,
    Subject,
    [peer_transport::DeviceConnection; 2],
    [tokio::task::JoinHandle<()>; 2],
) {
    let ep_a = TransportEndpoint::bind(builder()).await.unwrap();
    let ep_b = TransportEndpoint::bind(builder()).await.unwrap();
    let actor_a = Actor::new(10, ep_a.id());
    let dev_b = DeviceSigningKey::generate(&mut Entropy(20)).unwrap();
    let recv_b = HpkeReceivingKey::generate(&mut Entropy(21)).unwrap();
    let reg_b =
        DeviceRegistration::sign(actor_a.subject.user, ep_b.id(), recv_b.public_key(), &dev_b)
            .unwrap();
    let subj_b = reg_b.subject;

    let mut base_kernel = Kernel::new(&mut Entropy(0x70)).unwrap();
    base_kernel
        .add_identity(
            Identity::initialize(&actor_a.genesis, actor_a.subject.user, IDENTITY_PROFILE).unwrap(),
        )
        .unwrap();
    let dev_a_ref = DeviceRef {
        subject: actor_a.subject,
        control: actor_a.genesis.id(),
    };
    let req = Request {
        scope: ControlScope::User(actor_a.subject.user),
        predecessor: actor_a.genesis.id(),
        term: 0,
        requester: dev_a_ref,
        nonce: IntentNonce::from_bytes([0x55; 32]),
        action: DeviceChanges {
            enroll: vec![reg_b],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
    };
    let enroll_rec = ControlRecord::sign(
        SignedRequest::sign(req, &actor_a.device).unwrap(),
        dev_a_ref,
        &actor_a.manager,
    )
    .unwrap();

    let mut k_a = base_kernel;
    k_a.observe_user(&enroll_rec).unwrap();
    let mut k_b = Kernel::new(&mut Entropy(0x71)).unwrap();
    k_b.add_identity(
        Identity::initialize(&actor_a.genesis, actor_a.subject.user, IDENTITY_PROFILE).unwrap(),
    )
    .unwrap();
    k_b.observe_user(&enroll_rec).unwrap();

    let (conn_a, conn_b) = tokio::join!(ep_a.connect(ep_b.addr()), ep_b.accept());
    let (ta, wa) = conn_a.unwrap();
    let (tb, wb) = conn_b.unwrap().unwrap();
    let wa = tokio::spawn(wa);
    let wb = tokio::spawn(wb);

    let caller_a = k_a.authenticate(actor_a.subject, &actor_a.device).unwrap();
    let caller_b = k_b.authenticate(subj_b, &dev_b).unwrap();
    let ha = ta
        .begin_device_session(&k_a, &caller_a, PROFILE, subj_b, &mut Entropy(0x90))
        .unwrap();
    let hb = tb
        .begin_device_session(
            &k_b,
            &caller_b,
            PROFILE,
            actor_a.subject,
            &mut Entropy(0x91),
        )
        .unwrap();
    let [ha, hb] = exchange_hellos([ha, hb]).await;
    let pa = ha.prove(&k_a, &actor_a.device).unwrap();
    let pb = hb.prove(&k_b, &dev_b).unwrap();
    let [pa, pb] = exchange_proofs([pa, pb]).await;
    let dc_a = pa.finish(&k_a).unwrap();
    let dc_b = pb.finish(&k_b).unwrap();
    (
        [ep_a, ep_b],
        [k_a, k_b],
        actor_a.subject,
        subj_b,
        [dc_a, dc_b],
        [wa, wb],
    )
}

#[tokio::test]
async fn domain_catalog_list_all_rejects_empty_continuation_and_non_monotonic_pages() {
    deadline(async {
        let pair = Pair::new().await;
        let (session_a, _) = resources::setup(TestRepository::default(), &pair.actors, 0, true);
        let (session_b, _) = resources::setup(TestRepository::default(), &pair.actors, 1, true);
        let [(ta, wa), (tb, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [mut dc_a, dc_b] = resources::authenticate(
            [ta, tb],
            &pair.actors,
            [session_a.kernel().unwrap(), session_b.kernel().unwrap()],
        )
        .await;
        assert!(!dc_a.is_closed());

        let r1 = ResourceId::from_bytes([1; 32]);
        let r2 = ResourceId::from_bytes([2; 32]);
        let kernel_a = session_a.kernel().unwrap();
        let kernel_b = session_b.kernel().unwrap();

        // 1. has_more = true with empty resources -> WrongProtocol
        let (client_res, ()) = tokio::join!(
            async {
                dc_a.begin_domain_catalog(kernel_a, resources::DOMAIN, 64 * 1024)
                    .unwrap()
                    .open()
                    .await
                    .unwrap()
                    .list_all(kernel_a)
                    .await
            },
            async {
                let ReplicaIncoming::DomainCatalog(inc) = dc_b.accept_replica().await.unwrap()
                else {
                    panic!("expected DomainCatalog");
                };
                let srv = inc.qualify(kernel_b).unwrap();
                let req = srv
                    .receive()
                    .await
                    .unwrap()
                    .unwrap()
                    .qualify(kernel_b)
                    .unwrap();
                let srv = req
                    .split()
                    .0
                    .respond(
                        kernel_b,
                        &ReplicaDomainCatalogResponse {
                            resources: Vec::new(),
                            has_more: true,
                        },
                    )
                    .await
                    .unwrap();
                let _ = srv.receive().await;
            }
        );
        assert!(
            matches!(
                client_res,
                Err(TransportError::Decode(_) | TransportError::WrongProtocol)
            ),
            "unexpected result for empty has_more page: {client_res:?}"
        );

        // 2. Non-monotonic second page (r2 then r1 <= r2) -> WrongProtocol
        let (client_res, ()) = tokio::join!(
            async {
                dc_a.begin_domain_catalog(kernel_a, resources::DOMAIN, 64 * 1024)
                    .unwrap()
                    .open()
                    .await
                    .unwrap()
                    .list_all(kernel_a)
                    .await
            },
            async {
                let ReplicaIncoming::DomainCatalog(inc) = dc_b.accept_replica().await.unwrap()
                else {
                    panic!("expected DomainCatalog");
                };
                let srv = inc.qualify(kernel_b).unwrap();
                let req1 = srv
                    .receive()
                    .await
                    .unwrap()
                    .unwrap()
                    .qualify(kernel_b)
                    .unwrap();
                let srv = req1
                    .split()
                    .0
                    .respond(
                        kernel_b,
                        &ReplicaDomainCatalogResponse {
                            resources: vec![DisclosedResourceEntry {
                                resource: r2,
                                kind: ResourceKind::File,
                            }],
                            has_more: true,
                        },
                    )
                    .await
                    .unwrap();
                let req2 = srv
                    .receive()
                    .await
                    .unwrap()
                    .unwrap()
                    .qualify(kernel_b)
                    .unwrap();
                if let Ok(srv) = req2
                    .split()
                    .0
                    .respond(
                        kernel_b,
                        &ReplicaDomainCatalogResponse {
                            resources: vec![DisclosedResourceEntry {
                                resource: r1,
                                kind: ResourceKind::File,
                            }],
                            has_more: false,
                        },
                    )
                    .await
                {
                    let _ = srv.receive().await;
                }
            }
        );
        assert!(
            matches!(client_res, Err(TransportError::WrongProtocol)),
            "expected WrongProtocol for non-monotonic second page, got: {client_res:?}"
        );

        dc_a.close();
        assert!(dc_a.is_closed());
        wa.abort();
        wb.abort();
    })
    .await;
}

#[tokio::test]
async fn user_catalog_list_all_enforces_strict_monotonicity_and_nonempty_continuation() {
    deadline(async {
        let (_eps, [k_a, k_b], subj_a, _subj_b, [mut dc_a, dc_b], [wa, wb]) =
            connected_same_user_pair().await;
        let user = subj_a.user;
        let d1 = AccessDomainId::from_bytes([1; 32]);
        let d2 = AccessDomainId::from_bytes([2; 32]);
        let g1 = DomainControlId::from_object_id(ObjectId::from_bytes([11; 32]));
        let g2 = DomainControlId::from_object_id(ObjectId::from_bytes([22; 32]));

        let (c1, c2, c3) = tokio::join!(
            async {
                let err1 = dc_a
                    .begin_user_catalog(&k_a, user, 64 * 1024)
                    .unwrap()
                    .open()
                    .await
                    .unwrap()
                    .list_all(&k_a)
                    .await;
                let err2 = dc_a
                    .begin_user_catalog(&k_a, user, 64 * 1024)
                    .unwrap()
                    .open()
                    .await
                    .unwrap()
                    .list_all(&k_a)
                    .await;
                let full = dc_a
                    .begin_user_catalog(&k_a, user, 64 * 1024)
                    .unwrap()
                    .open()
                    .await
                    .unwrap()
                    .list_all(&k_a)
                    .await;
                (err1, err2, full)
            },
            async {
                // Case 1: has_more = true with empty domains
                let ReplicaIncoming::UserCatalog(inc) = dc_b.accept_replica().await.unwrap() else {
                    panic!("expected UserCatalog");
                };
                let srv = inc.qualify(&k_b).unwrap();
                let req = srv.receive().await.unwrap().unwrap().qualify(&k_b).unwrap();
                let srv = req
                    .split()
                    .0
                    .respond(
                        &k_b,
                        &ReplicaUserCatalogResponse {
                            domains: Vec::new(),
                            has_more: true,
                        },
                    )
                    .await
                    .unwrap();
                let _ = srv.receive().await;

                // Case 2: non-monotonic second page (d2 then d2 duplicate anchor)
                let ReplicaIncoming::UserCatalog(inc) = dc_b.accept_replica().await.unwrap() else {
                    panic!("expected UserCatalog");
                };
                let srv = inc.qualify(&k_b).unwrap();
                let req1 = srv.receive().await.unwrap().unwrap().qualify(&k_b).unwrap();
                let srv = req1
                    .split()
                    .0
                    .respond(
                        &k_b,
                        &ReplicaUserCatalogResponse {
                            domains: vec![UserDomainAnchor {
                                domain: d2,
                                genesis: g2,
                            }],
                            has_more: true,
                        },
                    )
                    .await
                    .unwrap();
                let req2 = srv.receive().await.unwrap().unwrap().qualify(&k_b).unwrap();
                if let Ok(srv) = req2
                    .split()
                    .0
                    .respond(
                        &k_b,
                        &ReplicaUserCatalogResponse {
                            domains: vec![UserDomainAnchor {
                                domain: d2,
                                genesis: g2,
                            }],
                            has_more: false,
                        },
                    )
                    .await
                {
                    let _ = srv.receive().await;
                }

                // Case 3: strictly increasing multi-page succeeds
                let ReplicaIncoming::UserCatalog(inc) = dc_b.accept_replica().await.unwrap() else {
                    panic!("expected UserCatalog");
                };
                let srv = inc.qualify(&k_b).unwrap();
                let req1 = srv.receive().await.unwrap().unwrap().qualify(&k_b).unwrap();
                let srv = req1
                    .split()
                    .0
                    .respond(
                        &k_b,
                        &ReplicaUserCatalogResponse {
                            domains: vec![UserDomainAnchor {
                                domain: d1,
                                genesis: g1,
                            }],
                            has_more: true,
                        },
                    )
                    .await
                    .unwrap();
                let req2 = srv.receive().await.unwrap().unwrap().qualify(&k_b).unwrap();
                let srv = req2
                    .split()
                    .0
                    .respond(
                        &k_b,
                        &ReplicaUserCatalogResponse {
                            domains: vec![UserDomainAnchor {
                                domain: d2,
                                genesis: g2,
                            }],
                            has_more: false,
                        },
                    )
                    .await
                    .unwrap();
                let _ = srv.receive().await;
            },
            std::future::ready(()),
        );
        let _ = (c2, c3);
        let (err1, err2, full) = c1;
        assert!(
            matches!(
                err1,
                Err(TransportError::Decode(_) | TransportError::WrongProtocol)
            ),
            "unexpected result for empty has_more page: {err1:?}"
        );
        assert!(matches!(err2, Err(TransportError::WrongProtocol)));
        let full = full.unwrap();
        assert_eq!(
            full.domains,
            vec![
                UserDomainAnchor {
                    domain: d1,
                    genesis: g1
                },
                UserDomainAnchor {
                    domain: d2,
                    genesis: g2
                },
            ]
        );
        dc_a.close();
        wa.abort();
        wb.abort();
    })
    .await;
}
