use std::collections::BTreeMap;

use identity_root::RecoveryPhrase;
use protocol_crypto::{
    DeviceSigner, DeviceSigningKey, DomainIndexKey, EntropySource, EntropyUnavailable,
    HpkeReceivingKey, ManagementSigningKey, PhaseSecret,
};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::envelope::{
    EnvelopeRecipientV1, KEY_SHARD_TARGET_RECIPIENTS, KeyEnvelopeShardV1, KeyEnvelopeV1,
    KeyShardProofV1, PhaseSecretCommitment,
};
use protocol_types::seal::{HistorySeal, HistorySealIndex};
use protocol_types::{
    AccessDomainId, CanonicalSet, DeviceId, DomainControlId, Ed25519Signature, EndpointId,
    IdentityProfileId, IntentNonce, ObjectId, ProtocolProfileId, ReceivingKeyId, UserControlId,
    UserId,
};
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration, Identity, UserGenesis};
use replica_kernel::keys::{KeyDistribution, KeyDistributionPayload, KeyShardTree};
use replica_kernel::{
    Appointment, ControlRecord, ControlTransition, DeviceRef, Kernel, Request, RuleError,
    SignedRequest, Subject,
};

const DOMAIN: AccessDomainId = AccessDomainId::from_bytes([0x41; 32]);
const PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0x42; 32]);
const IDENTITY_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0x43; 32]);

struct CounterEntropy(u64);

impl EntropySource for CounterEntropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"noosalt-test-entropy-v1");
        hasher.update(&self.0.to_le_bytes());
        self.0 = self.0.wrapping_add(1);
        *output = *hasher.finalize().as_bytes();
        Ok(())
    }
}

struct Actor {
    user: UserId,
    device: DeviceSigningKey,
    receiving: HpkeReceivingKey,
    manager: ManagementSigningKey,
    genesis: UserGenesis,
}

impl Actor {
    fn new(seed: u64) -> Self {
        let mut entropy = CounterEntropy(seed.wrapping_mul(1000) + 1);
        let root = RecoveryPhrase::generate(&mut entropy).unwrap();
        let user = root.user_id();
        let device = DeviceSigningKey::generate(&mut entropy).unwrap();
        let receiving = HpkeReceivingKey::generate(&mut entropy).unwrap();
        let manager =
            ManagementSigningKey::generate(ControlScope::User(user), &mut entropy).unwrap();
        let mut endpoint_bytes = [0u8; 32];
        endpoint_bytes[..8].copy_from_slice(&seed.to_be_bytes());
        endpoint_bytes[8] = 0xee;
        let registration = DeviceRegistration::sign(
            user,
            EndpointId::from_bytes(endpoint_bytes),
            receiving.public_key(),
            &device,
        )
        .unwrap();
        let subject = registration.subject;
        let genesis = UserGenesis::sign(
            IDENTITY_PROFILE,
            registration,
            Appointment::new(0, subject, &manager).unwrap(),
            root.recovery_public_key(),
            &root,
        )
        .unwrap();
        Self {
            user,
            device,
            receiving,
            manager,
            genesis,
        }
    }

    fn subject(&self) -> Subject {
        Subject {
            user: self.user,
            device: self.device.device_id(),
        }
    }

    fn identity(&self) -> Identity {
        Identity::initialize(&self.genesis, self.user, IDENTITY_PROFILE).unwrap()
    }
}

fn nonce(seed: u64) -> IntentNonce {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_be_bytes());
    bytes[31] = 0xab;
    IntentNonce::from_bytes(bytes)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn scale_10000_member_sharded_key_distribution_tree_bounds_and_proofs() {
    const TOTAL_MEMBERS: u32 = 10_000;
    let target_recipients = u32::try_from(KEY_SHARD_TARGET_RECIPIENTS).unwrap();
    let shard_count = TOTAL_MEMBERS.div_ceil(target_recipients);
    assert_eq!(shard_count, 157);

    let user_id = |idx: u32| {
        let mut b = [0u8; 32];
        b[..4].copy_from_slice(&(idx + 1).to_be_bytes());
        b[31] = 0x55;
        UserId::from_bytes(b)
    };
    let ctrl_id = |idx: u32| {
        let mut b = [0u8; 32];
        b[..4].copy_from_slice(&(idx + 1).to_be_bytes());
        b[31] = 0x66;
        UserControlId::from_object_id(ObjectId::from_bytes(b))
    };

    let mut shards = Vec::with_capacity(shard_count as usize);
    for s in 0..shard_count {
        let start = s * target_recipients;
        let end = (start + target_recipients).min(TOTAL_MEMBERS);
        let mut identities = BTreeMap::new();
        let mut recipients = Vec::with_capacity((end - start) as usize);
        let mut envelopes = Vec::with_capacity((end - start) as usize);
        let mut index_envelopes = Vec::with_capacity((end - start) as usize);
        for i in start..end {
            let u = user_id(i);
            identities.insert(u, ctrl_id(i));
            let mut dev = [0u8; 32];
            dev[..4].copy_from_slice(&i.to_be_bytes());
            let recipient = EnvelopeRecipientV1 {
                user: u,
                device: DeviceId::from_bytes(dev),
                key_id: ReceivingKeyId::from_bytes([0x12; 32]),
                public_key: [0x34; 32],
            };
            envelopes.push(KeyEnvelopeV1 {
                recipient: recipient.clone(),
                encapsulated_key: [0x56; 32],
                ciphertext: [0x78; 48],
            });
            index_envelopes.push(KeyEnvelopeV1 {
                recipient: recipient.clone(),
                encapsulated_key: [0x9a; 32],
                ciphertext: [0xbc; 48],
            });
            recipients.push(recipient);
        }
        shards.push(KeyEnvelopeShardV1 {
            shard_index: s,
            first_user: user_id(start),
            last_user: user_id(end - 1),
            identities,
            recipients,
            envelopes,
            index_envelopes,
        });
    }

    let tree = KeyShardTree::from_shards(shards).unwrap();
    assert_eq!(tree.member_count(), TOTAL_MEMBERS);
    assert_eq!(tree.recipient_count(), TOTAL_MEMBERS);
    assert_eq!(tree.shard_count(), shard_count);

    let distribution = KeyDistribution {
        domain: DOMAIN,
        base: DomainControlId::from_object_id(ObjectId::from_bytes([0x01; 32])),
        phase: 2,
        profile: PROFILE,
        nonce: nonce(1),
        member_count: tree.member_count(),
        recipient_count: tree.recipient_count(),
        shard_count: tree.shard_count(),
        plan_root: tree.plan_root(),
        shards_root: tree.shards_root(),
        commitment: PhaseSecretCommitment::from_bytes([0xef; 32]),
        payload: KeyDistributionPayload::External,
    };
    let dist_bytes = distribution.to_canonical_bytes();
    assert!(
        dist_bytes.len() < 512,
        "External KeyDistribution must be < 512 B, got {} B",
        dist_bytes.len()
    );
    assert_eq!(
        KeyDistribution::from_canonical_bytes(&dist_bytes),
        Ok(distribution.clone())
    );

    let control_record = ControlRecord {
        request: SignedRequest {
            body: Request {
                scope: ControlScope::Domain(DOMAIN),
                predecessor: distribution.base,
                term: 0,
                requester: DeviceRef {
                    subject: Subject {
                        user: user_id(0),
                        device: DeviceId::from_bytes([0x11; 32]),
                    },
                    control: ctrl_id(0),
                },
                nonce: distribution.nonce,
                action: DomainProposal {
                    change: DomainChange::RotateSecret {
                        distribution: Box::new(distribution.clone()),
                    },
                    seal: HistorySeal::empty(DOMAIN),
                },
            },
            signature: Ed25519Signature::from_bytes([0x22; 64]),
        },
        host: DeviceRef {
            subject: Subject {
                user: user_id(0),
                device: DeviceId::from_bytes([0x11; 32]),
            },
            control: ctrl_id(0),
        },
        signature: Ed25519Signature::from_bytes([0x33; 64]),
    };
    let record_bytes = control_record.to_canonical_bytes();
    assert!(
        record_bytes.len() < 2048,
        "External RotateSecret ControlRecord must be < 2 KiB, got {} B",
        record_bytes.len()
    );
    assert_eq!(
        ControlRecord::<DomainProposal>::from_canonical_bytes(&record_bytes),
        Ok(control_record)
    );

    // Verify O(log_16 S) proofs for members #0, #5,000, and #9,999.
    for member_idx in [0_u32, 5_000, 9_999] {
        let u = user_id(member_idx);
        let proof = tree.proof_for_user(u).expect("proof for member");
        assert_eq!(proof.levels.len(), 2); // ceil(log_16(157)) == 2
        assert!(proof.shard.identities.contains_key(&u));
        let proof_bytes = proof.to_canonical_bytes();
        assert!(
            proof_bytes.len() < 48 * 1024,
            "Single KeyShardProofV1 must be < 48 KiB, got {} B",
            proof_bytes.len()
        );
        let decoded = KeyShardProofV1::from_canonical_bytes(&proof_bytes).unwrap();
        assert_eq!(decoded, proof);
        assert!(distribution.verify_shard_proof(&decoded));

        // Tamper ciphertext -> rejected.
        let mut tampered_ct = decoded.clone();
        tampered_ct.shard.envelopes[0].ciphertext[0] ^= 0xff;
        assert!(!distribution.verify_shard_proof(&tampered_ct));

        // Tamper sibling plan digest -> rejected.
        let mut tampered_sibling = decoded.clone();
        tampered_sibling.levels[0].children[0].plan_digest = ObjectId::from_bytes([0xaa; 32]);
        assert!(!distribution.verify_shard_proof(&tampered_sibling));

        // Tamper shard index -> rejected.
        let mut tampered_idx = decoded;
        tampered_idx.shard.shard_index = (tampered_idx.shard.shard_index + 1) % shard_count;
        assert!(!distribution.verify_shard_proof(&tampered_idx));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn sharded_external_key_distribution_real_hpke_waiting_keys_retirement_and_additive_enrollment() {
    const TOTAL_ACTORS: usize = 70; // > 64 recipients -> 2 External shards
    let mut actors: Vec<Actor> = (0..TOTAL_ACTORS as u64).map(Actor::new).collect();
    // Sort by UserId so index 0 is owner and index 69 is guaranteed in shard 1.
    actors.sort_by_key(|a| a.user);
    let owner = &actors[0];
    let peer = &actors[TOTAL_ACTORS - 1];

    let mut host_kernel = Kernel::new(&mut CounterEntropy(10_000)).unwrap();
    for actor in &actors {
        host_kernel.add_identity(actor.identity()).unwrap();
    }

    let domain_mgr =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut CounterEntropy(20_000))
            .unwrap();
    let index_key = DomainIndexKey::from_bytes(DOMAIN, [0x71; 32]);
    let owner_ref = DeviceRef {
        subject: owner.subject(),
        control: owner.genesis.id(),
    };
    let domain_genesis = DomainGenesis::sign(
        DOMAIN,
        owner_ref,
        Appointment::new(0, owner.subject(), &domain_mgr).unwrap(),
        owner_ref,
        index_key.commitment(),
        nonce(1),
        &owner.device,
    )
    .unwrap();
    let host_caller = host_kernel
        .authenticate(owner.subject(), &owner.device)
        .unwrap();
    host_kernel
        .create_domain(&host_caller, &domain_genesis)
        .unwrap();

    // Admit all 69 other members on host_kernel, recording all SetMember controls.
    let mut member_records = Vec::with_capacity(TOTAL_ACTORS - 1);
    for (idx, actor) in actors.iter().enumerate().skip(1) {
        let predecessor = host_kernel
            .authority(DOMAIN)
            .unwrap()
            .current_control()
            .unwrap();
        let req = SignedRequest::sign(
            Request {
                scope: ControlScope::Domain(DOMAIN),
                predecessor,
                term: 0,
                requester: owner_ref,
                nonce: nonce(10 + idx as u64),
                action: DomainProposal {
                    change: DomainChange::SetMember {
                        user: actor.user,
                        role: Some(Role::Editor),
                    },
                    seal: HistorySeal::empty(DOMAIN),
                },
            },
            &owner.device,
        )
        .unwrap();
        let rec = ControlRecord::sign(req, owner_ref, &domain_mgr).unwrap();
        let id = host_kernel.observe_domain(DOMAIN, &rec).unwrap();
        host_kernel
            .finish_domain(DOMAIN, id, &HistorySealIndex::empty(DOMAIN))
            .unwrap();
        member_records.push(rec);
    }

    // Prepare sharded KeyDistribution: >64 recipients => External with 2 shards.
    let prepared = host_kernel
        .prepare_key_distribution(
            &host_caller,
            DOMAIN,
            PROFILE,
            nonce(500),
            &index_key,
            &mut CounterEntropy(30_000),
        )
        .unwrap();
    let dist = prepared.distribution().clone();
    assert!(dist.is_external());
    let total_actors = u32::try_from(TOTAL_ACTORS).unwrap();
    assert_eq!(dist.member_count, total_actors);
    assert_eq!(dist.recipient_count, total_actors);
    assert_eq!(dist.shard_count, 2);
    assert!(dist.to_canonical_bytes().len() < 512);

    let predecessor = host_kernel
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    let rotate_req = SignedRequest::sign(
        Request {
            scope: ControlScope::Domain(DOMAIN),
            predecessor,
            term: 0,
            requester: owner_ref,
            nonce: nonce(500),
            action: DomainProposal {
                change: DomainChange::RotateSecret {
                    distribution: Box::new(dist.clone()),
                },
                seal: HistorySeal::empty(DOMAIN),
            },
        },
        &owner.device,
    )
    .unwrap();
    let rotate_rec = ControlRecord::sign(rotate_req, owner_ref, &domain_mgr).unwrap();
    // External RotateSecret MUST NOT emit all 70 members as user_control_dependencies.
    assert_eq!(rotate_rec.user_control_dependencies().len(), 2);
    assert!(rotate_rec.to_canonical_bytes().len() < 2048);

    let rotate_id = host_kernel.observe_domain(DOMAIN, &rotate_rec).unwrap();
    host_kernel
        .finish_domain(DOMAIN, rotate_id, &HistorySealIndex::empty(DOMAIN))
        .unwrap();

    // Create a peer Kernel knowing ONLY owner + peer identities (not the other 68 members!).
    let mut peer_kernel = Kernel::new(&mut CounterEntropy(40_000)).unwrap();
    peer_kernel.add_identity(owner.identity()).unwrap();
    peer_kernel.add_identity(peer.identity()).unwrap();
    peer_kernel
        .apply_control(&ControlTransition::CreateDomain(Box::new(
            domain_genesis.clone(),
        )))
        .unwrap();
    for rec in &member_records {
        let id = peer_kernel.observe_domain(DOMAIN, rec).unwrap();
        peer_kernel
            .finish_domain(DOMAIN, id, &HistorySealIndex::empty(DOMAIN))
            .unwrap();
    }
    let peer_rotate_id = peer_kernel.observe_domain(DOMAIN, &rotate_rec).unwrap();
    peer_kernel
        .finish_domain(DOMAIN, peer_rotate_id, &HistorySealIndex::empty(DOMAIN))
        .unwrap();

    let peer_caller = peer_kernel
        .authenticate(peer.subject(), &peer.device)
        .unwrap();
    // Before shard installation: fail closed with WaitingKeys!
    assert_eq!(
        peer_kernel.missing_key_shard_distributions(&peer_caller, DOMAIN),
        Ok(vec![(rotate_id, dist.id())])
    );
    assert!(matches!(
        peer_kernel.open_phase_secret_handle(&peer_caller, DOMAIN),
        Err(RuleError::WaitingKeys)
    ));
    assert!(matches!(
        peer_kernel.open_current_phase_secret(&peer_caller, DOMAIN, &peer.receiving),
        Err(RuleError::WaitingKeys)
    ));
    assert!(matches!(
        peer_kernel.phase_material_evidence(&peer_caller, DOMAIN),
        Err(RuleError::WaitingKeys)
    ));

    // Tampered proof is rejected before install.
    let peer_proof = prepared
        .shards()
        .unwrap()
        .proof_for_user(peer.user)
        .unwrap();
    assert_eq!(peer_proof.shard.shard_index, 1);
    let mut bad_proof = peer_proof.clone();
    bad_proof.shard.envelopes[0].ciphertext[0] ^= 1;
    assert_eq!(
        peer_kernel.install_key_shard_proof(DOMAIN, dist.id(), &bad_proof),
        Err(RuleError::RecipientsMismatch)
    );

    // Install verified shard proof -> decrypts real HPKE PhaseSecret & DomainIndexKey!
    assert_eq!(
        peer_kernel.install_key_shard_proof(DOMAIN, dist.id(), &peer_proof),
        Ok(true)
    );
    assert_eq!(
        peer_kernel.install_key_shard_proof(DOMAIN, dist.id(), &peer_proof),
        Ok(false)
    );
    assert_eq!(
        peer_kernel.missing_key_shard_distributions(&peer_caller, DOMAIN),
        Ok(vec![])
    );

    let opened_secret: PhaseSecret = peer_kernel
        .open_current_phase_secret(&peer_caller, DOMAIN, &peer.receiving)
        .unwrap();
    assert_eq!(
        opened_secret.expose_secret(),
        prepared.secret().expose_secret()
    );
    let idx_handle = peer_kernel
        .open_domain_index_handle(&peer_caller, DOMAIN)
        .unwrap();
    let opened_index = peer_kernel
        .decrypt_domain_index_key(&idx_handle, &peer.receiving)
        .unwrap();
    assert_eq!(opened_index.expose_secret(), index_key.expose_secret());

    // Additive device enrollment for peer does NOT stall peer's original device!
    let dev2 = DeviceSigningKey::generate(&mut CounterEntropy(50_000)).unwrap();
    let recv2 = HpkeReceivingKey::generate(&mut CounterEntropy(50_001)).unwrap();
    let reg2 = DeviceRegistration::sign(
        peer.user,
        EndpointId::from_bytes([0xde; 32]),
        recv2.public_key(),
        &dev2,
    )
    .unwrap();
    let enroll_req = SignedRequest::sign(
        Request {
            scope: ControlScope::User(peer.user),
            predecessor: peer.genesis.id(),
            term: 0,
            requester: DeviceRef {
                subject: peer.subject(),
                control: peer.genesis.id(),
            },
            nonce: nonce(600),
            action: DeviceChanges {
                enroll: vec![reg2],
                retire: CanonicalSet::new(vec![]),
                next_manager: None,
            },
        },
        &peer.device,
    )
    .unwrap();
    let enroll_rec = ControlRecord::sign(
        enroll_req,
        DeviceRef {
            subject: peer.subject(),
            control: peer.genesis.id(),
        },
        &peer.manager,
    )
    .unwrap();
    let enroll_ctrl = peer_kernel.observe_user(&enroll_rec).unwrap();
    // Original device still decrypts without stalling!
    let still_ok = peer_kernel
        .open_current_phase_secret(&peer_caller, DOMAIN, &peer.receiving)
        .unwrap();
    assert_eq!(still_ok.expose_secret(), prepared.secret().expose_secret());

    // Retiring peer's original device in the installed shard IMMEDIATELY triggers fail-closed StaleGeneration!
    let dev2_subject = Subject {
        user: peer.user,
        device: dev2.device_id(),
    };
    let next_user_mgr =
        ManagementSigningKey::generate(ControlScope::User(peer.user), &mut CounterEntropy(50_002))
            .unwrap();
    let retire_req = SignedRequest::sign(
        Request {
            scope: ControlScope::User(peer.user),
            predecessor: enroll_ctrl,
            term: 0,
            requester: DeviceRef {
                subject: dev2_subject,
                control: enroll_ctrl,
            },
            nonce: nonce(601),
            action: DeviceChanges {
                enroll: vec![],
                retire: CanonicalSet::new(vec![peer.device.device_id()]),
                next_manager: Some(Appointment::new(1, dev2_subject, &next_user_mgr).unwrap()),
            },
        },
        &dev2,
    )
    .unwrap();
    let retire_rec = ControlRecord::sign(
        retire_req,
        DeviceRef {
            subject: peer.subject(),
            control: enroll_ctrl,
        },
        &peer.manager,
    )
    .unwrap();
    peer_kernel.observe_user(&retire_rec).unwrap();
    let dev2_caller = peer_kernel.authenticate(dev2_subject, &dev2).unwrap();
    assert!(matches!(
        peer_kernel.open_phase_secret_handle(&dev2_caller, DOMAIN),
        Err(RuleError::StaleGeneration)
    ));
}
