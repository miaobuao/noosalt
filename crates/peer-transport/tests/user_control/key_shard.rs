use std::future::poll_fn;

use peer_transport::{
    DomainControlFetchProgress, DomainConvergenceProgress, DomainSealFetchProgress,
    DomainUserControlFetchProgress, KeyShardFetchProgress, ReplicaIncoming,
};
use peer_workflows::{DomainRotationIntent, ResourceSession};
use protocol_crypto::{
    DeviceSigner, DeviceSigningKey, DomainIndexKey, HpkeReceivingKey, ManagementSigningKey,
};
use protocol_types::control::ControlScope;
use protocol_types::replication::ReplicaKeyShardRequest;
use protocol_types::seal::{HistorySeal, HistorySealIndex};
use protocol_types::{CanonicalSet, DomainControlId, EndpointId, IntentNonce, OperationId};
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::{
    Appointment, ControlRecord, ControlTransition, DeviceRef, Request, RuleError, SignedRequest,
    Subject,
};

use super::*;

#[tokio::test]
async fn end_to_end_domain_convergence_fetches_key_shard_persists_cold_restart_and_rejects_unauthorized_user()
 {
    deadline(async {
        let pair = Pair::new().await;
        let owner = &pair.actors[0];
        let peer = &pair.actors[1];

        // Create 68 additional actors so total members = 70 (> 64 recipients -> External 2-shard tree).
        let mut extras: Vec<Actor> = (0..68u8)
            .map(|i| {
                let mut ep = [0u8; 32];
                ep[0] = i.wrapping_add(0x40);
                ep[31] = 0x77;
                Actor::new(i.wrapping_add(0x60), EndpointId::from_bytes(ep))
            })
            .collect();
        extras.sort_by_key(|a| a.subject.user);

        let mut sender = ResourceSession::create(
            TestRepository::default(),
            STORE,
            store_key(),
            &mut Entropy(0x10),
        )
        .unwrap();
        let mut receiver = ResourceSession::create(
            TestRepository::default(),
            STORE,
            store_key(),
            &mut Entropy(0x11),
        )
        .unwrap();

        // Initialize owner & peer on both sessions; initialize all 68 extra identities ONLY on sender.
        for actor in [owner, peer] {
            for session in [&mut sender, &mut receiver] {
                session
                    .apply_control(
                        ControlTransition::InitializeUser {
                            genesis: Box::new(actor.genesis.clone()),
                            expected_user: actor.subject.user,
                            expected_profile: IDENTITY_PROFILE,
                        },
                        &mut Entropy(0x12),
                    )
                    .unwrap();
            }
        }
        for extra in &extras {
            sender
                .apply_control(
                    ControlTransition::InitializeUser {
                        genesis: Box::new(extra.genesis.clone()),
                        expected_user: extra.subject.user,
                        expected_profile: IDENTITY_PROFILE,
                    },
                    &mut Entropy(0x13),
                )
                .unwrap();
        }

        let owner_caller = owner.caller(sender.kernel().unwrap());
        let peer_caller = peer.caller(receiver.kernel().unwrap());
        sender
            .cache_local_private_key(&owner_caller, &owner.device, &mut Entropy(0x14))
            .unwrap();
        sender
            .cache_local_private_key(&owner_caller, &owner.receiving, &mut Entropy(0x15))
            .unwrap();
        receiver
            .cache_local_private_key(&peer_caller, &peer.device, &mut Entropy(0x16))
            .unwrap();
        receiver
            .cache_local_private_key(&peer_caller, &peer.receiving, &mut Entropy(0x17))
            .unwrap();

        let domain_mgr =
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x18))
                .unwrap();
        let index_key = DomainIndexKey::from_bytes(DOMAIN, [0x55; 32]);
        let owner_ref = DeviceRef {
            subject: owner.subject,
            control: owner.genesis.id(),
        };
        let dom_gen = DomainGenesis::sign(
            DOMAIN,
            owner_ref,
            Appointment::new(0, owner.subject, &domain_mgr).unwrap(),
            owner_ref,
            index_key.commitment(),
            IntentNonce::from_bytes([1; 32]),
            &owner.device,
        )
        .unwrap();
        sender
            .create_domain_with_index(&owner_caller, &dom_gen, &index_key, &mut Entropy(0x19))
            .unwrap();
        sender
            .cache_local_private_key(&owner_caller, &domain_mgr, &mut Entropy(0x1a))
            .unwrap();

        // Admit peer + all 68 extras on sender, settling each empty seal.
        for (step_nonce, member) in (2_u64..).zip(std::iter::once(peer).chain(extras.iter())) {
            let pred = sender
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .current_control()
                .unwrap();
            let mut n = [0u8; 32];
            n[..8].copy_from_slice(&step_nonce.to_be_bytes());
            let req = SignedRequest::sign(
                Request {
                    scope: ControlScope::Domain(DOMAIN),
                    predecessor: pred,
                    term: 0,
                    requester: owner_ref,
                    nonce: IntentNonce::from_bytes(n),
                    action: DomainProposal {
                        change: DomainChange::SetMember {
                            user: member.subject.user,
                            role: Some(Role::Editor),
                        },
                        seal: HistorySeal::empty(DOMAIN),
                    },
                },
                &owner.device,
            )
            .unwrap();
            let rec = ControlRecord::sign(req, owner_ref, &domain_mgr).unwrap();
            let ctrl = DomainControlId::from_object_id(rec.object_id());
            sender
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(rec)),
                    &mut Entropy(0x20),
                )
                .unwrap();
            sender
                .finish_domain(
                    DOMAIN,
                    ctrl,
                    &HistorySealIndex::empty(DOMAIN),
                    &mut Entropy(0x21),
                )
                .unwrap();
        }

        // Rotate secret on sender using the full workflow (prepare + advance -> atomically stores manifest + leaf shards!).
        let base = sender
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .current_control()
            .unwrap();
        let op_id = OperationId::from_bytes([0xaa; 32]);
        sender
            .prepare_domain_rotation_with_stored_key(
                &owner_caller,
                op_id,
                DomainRotationIntent {
                    domain: DOMAIN,
                    base,
                    profile: PROFILE,
                    nonce: IntentNonce::from_bytes([0xbb; 32]),
                    seal: HistorySealIndex::empty(DOMAIN),
                },
                &mut Entropy(0x30),
            )
            .unwrap();
        let _host_ready = sender
            .advance_domain_rotation_with_stored_keys(&owner_caller, op_id, &mut Entropy(0x31))
            .unwrap();
        let (dist_id, dist_ref) = sender
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .qualified_key_distribution()
            .unwrap();
        assert!(dist_ref.is_external());
        assert_eq!(dist_ref.shard_count, 2);
        let owner_phase_handle = sender
            .kernel()
            .unwrap()
            .open_phase_secret_handle(&owner_caller, DOMAIN)
            .unwrap();
        let expected_secret = sender
            .load_phase_secret(&owner_caller, &owner_phase_handle)
            .unwrap();

        // Connect sender <-> receiver over real QUIC DeviceConnection.
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [server_link, client_link] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;

        let mut saw_opening_key_shards = false;
        let mut saw_installed_shard = false;

        let ((), ()) = tokio::join!(
            async {
                loop {
                    let Ok(incoming) = server_link.accept_replica().await else {
                        break;
                    };
                    match incoming {
                        ReplicaIncoming::DomainControl(inc) => {
                            let mut server = inc.qualify(&sender).unwrap();
                            while let Some(req) = server.receive().await.unwrap() {
                                let mut reply = req.prepare_reply(&sender).unwrap();
                                server = poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap();
                            }
                        }
                        ReplicaIncoming::DomainUserControl(inc) => {
                            let mut server = inc.qualify(&sender).unwrap();
                            while let Some(req) = server.receive().await.unwrap() {
                                let mut reply = req.prepare_reply(&sender).unwrap();
                                server = poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap();
                            }
                        }
                        ReplicaIncoming::KeyShard(inc) => {
                            let mut server = inc.qualify(&sender).unwrap();
                            while let Ok(Some(req)) = server.receive().await {
                                let mut reply = req.prepare_reply(&sender).unwrap();
                                server = poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap();
                            }
                        }
                        ReplicaIncoming::DomainSeal(inc) => {
                            let mut server = inc.qualify(&sender).unwrap();
                            while let Some(req) = server.receive().await.unwrap() {
                                let mut reply = req.prepare_reply(&sender).unwrap();
                                server = poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap();
                            }
                        }
                        _ => panic!("unexpected replica stream during convergence"),
                    }
                }
            },
            async {
                let mut work = client_link
                    .begin_domain_convergence(&receiver, DOMAIN, Some(dom_gen.id()), 128 * 1024)
                    .unwrap();
                let mut entropy = Entropy(0x40);
                loop {
                    let step = work
                        .advance(&mut receiver, &peer_caller, &mut entropy)
                        .unwrap();
                    match step {
                        DomainConvergenceProgress::OpeningKeyShards => {
                            saw_opening_key_shards = true;
                            work = work.exchange().await.unwrap();
                        }
                        DomainConvergenceProgress::KeyShard(KeyShardFetchProgress::Installed {
                            distribution,
                            ..
                        }) => {
                            assert_eq!(distribution, dist_id);
                            saw_installed_shard = true;
                        }
                        DomainConvergenceProgress::OpeningDomainControl
                        | DomainConvergenceProgress::OpeningUserControl { .. }
                        | DomainConvergenceProgress::OpeningSeal(_)
                        | DomainConvergenceProgress::DomainControl(
                            DomainControlFetchProgress::NeedUserControl { .. }
                            | DomainControlFetchProgress::NeedsNetwork(_),
                        )
                        | DomainConvergenceProgress::UserControl {
                            progress: DomainUserControlFetchProgress::NeedsNetwork(_),
                            ..
                        }
                        | DomainConvergenceProgress::KeyShard(
                            KeyShardFetchProgress::NeedsNetwork(_),
                        )
                        | DomainConvergenceProgress::Seal(DomainSealFetchProgress::NeedsNetwork(
                            _,
                        )) => {
                            work = work.exchange().await.unwrap();
                        }
                        DomainConvergenceProgress::Complete => break,
                        DomainConvergenceProgress::DomainControl(
                            DomainControlFetchProgress::Unavailable(_),
                        )
                        | DomainConvergenceProgress::UserControl {
                            progress: DomainUserControlFetchProgress::Unavailable(_),
                            ..
                        }
                        | DomainConvergenceProgress::KeyShard(
                            KeyShardFetchProgress::Unavailable(_),
                        )
                        | DomainConvergenceProgress::Seal(DomainSealFetchProgress::Unavailable(
                            _,
                        )) => panic!("unexpected Unavailable during convergence"),
                        _ => {}
                    }
                }
                drop(work);
                drop(client_link);
            }
        );
        drop(server_link);
        wa.abort();
        wb.abort();

        assert!(saw_opening_key_shards, "expected OpeningKeyShards step");
        assert!(saw_installed_shard, "expected Installed shard step");

        // Receiver now has CryptoReady and decrypted exact PhaseSecret + DomainIndexKey!
        let _peer_ready = receiver.open_crypto_ready(&peer_caller, DOMAIN).unwrap();
        let peer_phase_handle = receiver
            .kernel()
            .unwrap()
            .open_phase_secret_handle(&peer_caller, DOMAIN)
            .unwrap();
        let peer_secret = receiver
            .load_phase_secret(&peer_caller, &peer_phase_handle)
            .unwrap();
        assert_eq!(peer_secret.expose_secret(), expected_secret.expose_secret());
        let peer_idx_handle = receiver
            .kernel()
            .unwrap()
            .open_domain_index_handle(&peer_caller, DOMAIN)
            .unwrap();
        let peer_index = receiver
            .load_domain_index_key(&peer_caller, &peer_idx_handle)
            .unwrap();
        assert_eq!(peer_index.expose_secret(), index_key.expose_secret());
        assert_eq!(
            receiver
                .kernel()
                .unwrap()
                .missing_key_shard_distributions(&peer_caller, DOMAIN),
            Ok(vec![])
        );

        // Unauthorized scraping check directly against sender's live view (peer requesting owner's shard -> NotAuthorized):
        let [(a2, wa2), (b2, wb2)] = pair.connect().await;
        let wa2 = tokio::spawn(wa2);
        let wb2 = tokio::spawn(wb2);
        let [server_link2, _client_link2] = authenticate(
            [a2, b2],
            &pair.actors,
            [sender.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;
        let view = sender
            .open_replica_domain_control(server_link2.session(), server_link2.observation(), DOMAIN)
            .unwrap();
        assert!(matches!(
            sender.replica_key_shard_response(
                &view,
                server_link2.observation(),
                ReplicaKeyShardRequest {
                    distribution: dist_id,
                    user: owner.subject.user,
                },
            ),
            Err(peer_workflows::IntentError::Rule(RuleError::NotAuthorized))
        ));
        drop(view);
        drop(server_link2);
        drop(_client_link2);
        wa2.abort();
        wb2.abort();

        // Cold restart: compact snapshot + reopen receiver from the same repository, verify shard & CryptoReady restored!
        let _ = receiver.compact_snapshot(&mut Entropy(0x50)).unwrap();
        let reopened_repo = receiver.into_repository();
        let reopened =
            ResourceSession::open(reopened_repo, STORE, store_key(), &mut Entropy(0x51)).unwrap();
        let reopened_caller = peer.caller(reopened.kernel().unwrap());
        assert_eq!(
            reopened
                .kernel()
                .unwrap()
                .missing_key_shard_distributions(&reopened_caller, DOMAIN),
            Ok(vec![])
        );
        let _reopened_ready = reopened
            .open_crypto_ready(&reopened_caller, DOMAIN)
            .unwrap();
        let reopened_phase_handle = reopened
            .kernel()
            .unwrap()
            .open_phase_secret_handle(&reopened_caller, DOMAIN)
            .unwrap();
        let reopened_secret = reopened
            .load_phase_secret(&reopened_caller, &reopened_phase_handle)
            .unwrap();
        assert_eq!(
            reopened_secret.expose_secret(),
            expected_secret.expose_secret()
        );

        // Management Host auto-shard loading on ObserveUser:
        // Pick an extra member whose shard is NOT currently in sender's RAM, retire their device,
        // and verify sender immediately loads ONLY that user's shard and fails closed with StaleGeneration!
        let target = extras
            .iter()
            .find(|e| {
                sender
                    .kernel()
                    .unwrap()
                    .authority(DOMAIN)
                    .unwrap()
                    .installed_shard_index_for_user(dist_id, e.subject.user)
                    .is_none()
            })
            .expect("at least one extra member in unloaded shard");
        let new_dev = DeviceSigningKey::generate(&mut Entropy(0x70)).unwrap();
        let new_recv = HpkeReceivingKey::generate(&mut Entropy(0x71)).unwrap();
        let new_subject = Subject {
            user: target.subject.user,
            device: new_dev.device_id(),
        };
        let next_user_mgr = ManagementSigningKey::generate(
            ControlScope::User(target.subject.user),
            &mut Entropy(0x73),
        )
        .unwrap();
        let reg = DeviceRegistration::sign(
            target.subject.user,
            EndpointId::from_bytes([0xee; 32]),
            new_recv.public_key(),
            &new_dev,
        )
        .unwrap();
        let retire_req = SignedRequest::sign(
            Request {
                scope: ControlScope::User(target.subject.user),
                predecessor: target.genesis.id(),
                term: 0,
                requester: DeviceRef {
                    subject: target.subject,
                    control: target.genesis.id(),
                },
                nonce: IntentNonce::from_bytes([0xee; 32]),
                action: DeviceChanges {
                    enroll: vec![reg],
                    retire: CanonicalSet::new(vec![target.device.device_id()]),
                    next_manager: Some(Appointment::new(1, new_subject, &next_user_mgr).unwrap()),
                },
            },
            &target.device,
        )
        .unwrap();
        let retire_rec = ControlRecord::sign(
            retire_req,
            DeviceRef {
                subject: target.subject,
                control: target.genesis.id(),
            },
            &target.manager,
        )
        .unwrap();
        sender
            .apply_control(
                ControlTransition::ObserveUser(Box::new(retire_rec)),
                &mut Entropy(0x72),
            )
            .unwrap();
        assert!(
            sender
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .installed_shard_index_for_user(dist_id, target.subject.user)
                .is_some(),
            "Management Host must auto-load retired user's shard from store"
        );
        assert!(matches!(
            sender
                .kernel()
                .unwrap()
                .open_phase_secret_handle(&owner_caller, DOMAIN),
            Err(RuleError::StaleGeneration)
        ));
    })
    .await;
}
