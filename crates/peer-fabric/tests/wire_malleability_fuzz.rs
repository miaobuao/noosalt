//! Deterministic randomized anti-malleability & zero-panic fuzz regression suite
//! covering ALL top-level L1 & L3 `WireValue` protocol envelopes (mirrors `fuzz_wire_decode`
//! inside standard `cargo nextest` so CI always exercises every wire decoder).

use node_substrate::{
    AccessDomainId, BlobChunkId, BlobRef, CeremonySecret, ChunkDescriptor, ChunkEncoding, ChunkKey,
    ChunkLogicalLen, CipherObjectV1, ContentHash, DeviceId, DeviceRef, DomainBootstrapBundle,
    DomainControlId, DomainGenesisV1, DomainTopology, EndpointId, GrantAudience, GrantableRole,
    HandshakeAuth, HandshakeHello, HistorySealV1, HpkeKeyPair, InvitationBundleV1,
    InvitationEntrypoint, InvitationId, InvitationWireReq, InvitationWireResp, JoinGrantSpec,
    KeyDistributionPayloadV1, KeyShardEntryV1, KeyShardInclusionProofV1, KeyShardProofLevelV1,
    KeyShardV1, LocalWorkEntry, ManifestBranchNodeV1, ManifestBranchRef, ObjectGenesisV1,
    ObjectNonce, PairingBundleV1, PairingCeremonyId, PairingOfferV1, PairingWireReq,
    PairingWireResp, PhaseSecret, RangeFingerprint, RangeNodeDigest, ReconcileBound,
    ReconcileMessageV1, ReconcileRangePayload, ReconcileRangeV1, RecordId, RecoveryAssistBundleV1,
    RecoveryCard, RecoveryWireReq, RecoveryWireResp, RefScope, SpaceId, UserId,
    derive_parents_digest, derive_phase_secret_commit, seal_manifest_branch,
    seal_sharded_key_distribution,
};
use peer_fabric::{
    AckCoverageKind, AckScope, BlindAccessTokenPair, BlindAccessTokenProofV1,
    BlindAccessTokenScope, BlindAccountDeviceProofV1, BlindAdmissionCredentialV1,
    BlindChunkEnvelopeV1, BlindChunkGetReq, BlindChunkGetResp, BlindChunkKey, BlindChunkOwner,
    BlindChunkPutReq, BlindChunkPutResp, BlindChunkStoredMeta, BlindCipherEnvelopeV1,
    BlindCustodianAccessPolicy, BlindDhtNodeCardV1, BlindDropPutReq, BlindDropPutResp,
    BlindDropStreamKind, BlindDropSubControlFrame, BlindDropSubReq, BlindMailboxSubAuth,
    BlindPayloadV1, CanonicalSubnetPrefix, ConnectionPreambleV1, CustodianCoverage,
    DedicatedBlindNodeConfig, DelegatedMailboxWatch, DeviceIdentity, DhtFindNodeReq,
    DhtFindNodeResp, DhtNodeId, DhtPingReq, DhtPingResp, DomainActivityEntryV1,
    DomainControlRecordV1, DomainInvitationV1, DropBucketWatermark, DropCursorState,
    DropEnvelopeV1, DropPendingEntry, DropStoredMeta, DropStreamFrame, DropSubDeliveryMode,
    DropSubscribeCursor, DropTtlMs, DropUserEnvelopeV1, DurableAckV1, EphemeralClass,
    GossipFrameV1, ObjectScope, OfflineDeliveryObligation, OfflineDeliveryState, PeerCaps,
    PeerLinkReq, PeerLinkResp, PersistedDhtContactV1, ServiceChannelName, SignedRecordV1,
    StorageClass, SyncObligationEntry, UserControlRecordV1, UserDropPayloadV1, VerifiedDurableAck,
    WireValue, derive_blind_chunk_keys, derive_domain_blind_mailbox, derive_domain_notify_watch,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            let b = u64::try_from(bound).expect("bound fits u64");
            usize::try_from(self.next_u64() % b).expect("rem fits usize")
        }
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let b = self.next_u64().to_le_bytes();
            for (d, s) in chunk.iter_mut().zip(b.iter()) {
                *d = *s;
            }
        }
    }
}

fn assert_canonical_bijection<T: WireValue>(data: &[u8]) {
    if let Ok(val) = T::from_canonical_bytes(data) {
        let reencoded = val.to_canonical_bytes();
        assert_eq!(
            reencoded.as_slice(),
            data,
            "canonical bijection violation in {}",
            std::any::type_name::<T>()
        );
        let roundtrip = T::from_canonical_bytes(&reencoded).expect("canonical re-decode");
        assert_eq!(roundtrip.to_canonical_bytes(), reencoded);
    }
}

fn check_all_wire_decoders(data: &[u8]) {
    assert_canonical_bijection::<StorageClass>(data);
    assert_canonical_bijection::<PeerCaps>(data);
    assert_canonical_bijection::<ObjectScope>(data);
    assert_canonical_bijection::<DropTtlMs>(data);
    assert_canonical_bijection::<EphemeralClass>(data);
    assert_canonical_bijection::<AckCoverageKind>(data);
    assert_canonical_bijection::<AckScope>(data);
    assert_canonical_bijection::<DropCursorState>(data);
    assert_canonical_bijection::<DropSubscribeCursor>(data);
    assert_canonical_bijection::<DropBucketWatermark>(data);
    assert_canonical_bijection::<BlindDropStreamKind>(data);
    assert_canonical_bijection::<BlindAdmissionCredentialV1>(data);
    assert_canonical_bijection::<BlindDropPutReq>(data);
    assert_canonical_bijection::<BlindDropPutResp>(data);
    assert_canonical_bijection::<BlindDropSubReq>(data);
    assert_canonical_bijection::<BlindDropSubControlFrame>(data);
    assert_canonical_bijection::<DomainActivityEntryV1>(data);
    assert_canonical_bijection::<BlindChunkKey>(data);
    assert_canonical_bijection::<BlindChunkEnvelopeV1>(data);
    assert_canonical_bijection::<BlindChunkPutReq>(data);
    assert_canonical_bijection::<BlindChunkPutResp>(data);
    assert_canonical_bijection::<BlindChunkGetReq>(data);
    assert_canonical_bijection::<BlindChunkGetResp>(data);
    assert_canonical_bijection::<BlindChunkOwner>(data);
    assert_canonical_bijection::<BlindChunkStoredMeta>(data);
    assert_canonical_bijection::<BlindCustodianAccessPolicy>(data);
    assert_canonical_bijection::<DedicatedBlindNodeConfig>(data);
    assert_canonical_bijection::<DhtNodeId>(data);
    assert_canonical_bijection::<BlindDhtNodeCardV1>(data);
    assert_canonical_bijection::<DhtPingReq>(data);
    assert_canonical_bijection::<DhtPingResp>(data);
    assert_canonical_bijection::<DhtFindNodeReq>(data);
    assert_canonical_bijection::<DhtFindNodeResp>(data);
    assert_canonical_bijection::<PersistedDhtContactV1>(data);
    assert_canonical_bijection::<CipherObjectV1>(data);
    assert_canonical_bijection::<SignedRecordV1>(data);
    assert_canonical_bijection::<DomainControlRecordV1>(data);
    assert_canonical_bijection::<UserControlRecordV1>(data);
    assert_canonical_bijection::<DomainInvitationV1>(data);
    assert_canonical_bijection::<PairingWireReq>(data);
    assert_canonical_bijection::<PairingWireResp>(data);
    assert_canonical_bijection::<InvitationWireReq>(data);
    assert_canonical_bijection::<InvitationWireResp>(data);
    assert_canonical_bijection::<RecoveryWireReq>(data);
    assert_canonical_bijection::<RecoveryWireResp>(data);
    assert_canonical_bijection::<GossipFrameV1>(data);
    assert_canonical_bijection::<DurableAckV1>(data);
    assert_canonical_bijection::<PeerLinkReq>(data);
    assert_canonical_bijection::<PeerLinkResp>(data);
    assert_canonical_bijection::<DropStreamFrame>(data);
    assert_canonical_bijection::<DropEnvelopeV1>(data);
    assert_canonical_bijection::<DropUserEnvelopeV1>(data);
    assert_canonical_bijection::<UserDropPayloadV1>(data);
    assert_canonical_bijection::<VerifiedDurableAck>(data);
    assert_canonical_bijection::<DropStoredMeta>(data);
    assert_canonical_bijection::<DropPendingEntry>(data);
    assert_canonical_bijection::<CustodianCoverage>(data);
    assert_canonical_bijection::<OfflineDeliveryState>(data);
    assert_canonical_bijection::<OfflineDeliveryObligation>(data);
    assert_canonical_bijection::<SyncObligationEntry>(data);
    assert_canonical_bijection::<DomainGenesisV1>(data);
    assert_canonical_bijection::<DomainTopology>(data);
    assert_canonical_bijection::<HistorySealV1>(data);
    assert_canonical_bijection::<ObjectGenesisV1>(data);
    assert_canonical_bijection::<HandshakeHello>(data);
    assert_canonical_bijection::<HandshakeAuth>(data);
    assert_canonical_bijection::<JoinGrantSpec>(data);
    assert_canonical_bijection::<PairingBundleV1>(data);
    assert_canonical_bijection::<InvitationBundleV1>(data);
    assert_canonical_bijection::<RecoveryAssistBundleV1>(data);
    assert_canonical_bijection::<DomainBootstrapBundle>(data);
    assert_canonical_bijection::<ReconcileBound>(data);
    assert_canonical_bijection::<RangeFingerprint>(data);
    assert_canonical_bijection::<ReconcileRangePayload>(data);
    assert_canonical_bijection::<ReconcileRangeV1>(data);
    assert_canonical_bijection::<ReconcileMessageV1>(data);
    assert_canonical_bijection::<ManifestBranchRef>(data);
    assert_canonical_bijection::<ManifestBranchNodeV1>(data);
    assert_canonical_bijection::<BlobRef>(data);
    assert_canonical_bijection::<KeyShardEntryV1>(data);
    assert_canonical_bijection::<KeyShardV1>(data);
    assert_canonical_bijection::<RangeNodeDigest>(data);
    assert_canonical_bijection::<KeyShardProofLevelV1>(data);
    assert_canonical_bijection::<KeyShardInclusionProofV1>(data);
    assert_canonical_bijection::<KeyDistributionPayloadV1>(data);
    assert_canonical_bijection::<RefScope>(data);
    assert_canonical_bijection::<LocalWorkEntry>(data);

    if let Ok(card) = RecoveryCard::import(data) {
        assert_eq!(card.expose_bytes().as_bytes(), data);
    }
}

#[test]
fn wire_decoders_fuzz_canonical_bijection_and_zero_panic() {
    let mut rng = SplitMix64(0x5EED_C0DE_2026_1126);

    // 1. Exhaustive 1-byte and CBOR-prefix edge cases (huge declared array/bytes lengths,
    //    non-canonical uint encodings, null/bool/indefinite-length markers).
    for b in 0u8..=255u8 {
        check_all_wire_decoders(&[b]);
        check_all_wire_decoders(&[0x82, b]);
        check_all_wire_decoders(&[0x83, 0x01, b]);
        check_all_wire_decoders(&[0x84, 0x01, b, 0x00]);
    }
    let pathological: [&[u8]; 8] = [
        &[],
        &[0x9f, 0xff],                                     // indefinite array
        &[0x5f, 0xff],                                     // indefinite bytes
        &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // huge 64-bit array length (OOM trap)
        &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // huge 64-bit bytes length (OOM trap)
        &[0x18, 0x01],                                     // non-canonical uint 1
        &[0x19, 0x00, 0x18],                               // non-canonical uint 24
        &[0x82, 0x01, 0x00, 0x00],                         // trailing garbage byte
    ];
    for case in pathological {
        check_all_wire_decoders(case);
    }

    // 2. 4,000 deterministic pseudo-random byte streams up to 96 bytes (including structured CBOR
    //    array headers with valid schema version prefix `[1, ...]`).
    let mut buf = [0u8; 96];
    for iter in 0..4_000usize {
        let len = rng.next_usize(buf.len() + 1);
        rng.fill_bytes(&mut buf[..len]);
        if iter % 2 == 0 && len >= 2 {
            // Bias half of corpus toward CBOR arrays starting with SchemaVersion = 1.
            let arity = u8::try_from((iter % 8) + 1).expect("arity");
            buf[0] = 0x80 | arity;
            buf[1] = 0x01;
        }
        check_all_wire_decoders(&buf[..len]);
    }
}

fn mutate_and_check_canonical<T: WireValue>(valid: &T, rng: &mut SplitMix64) {
    let base = valid.to_canonical_bytes();
    assert_canonical_bijection::<T>(&base);

    // 1. Every truncation MUST fail closed!
    let step = (base.len() / 24).max(1);
    let mut trunc = 0usize;
    while trunc < base.len() {
        assert!(
            T::from_canonical_bytes(&base[..trunc]).is_err(),
            "truncated {} at {trunc}/{} MUST fail decode",
            std::any::type_name::<T>(),
            base.len()
        );
        trunc += step;
    }

    // 2. Trailing garbage byte MUST fail closed!
    let mut with_tail = base.clone();
    with_tail.push(0x00);
    assert!(
        T::from_canonical_bytes(&with_tail).is_err(),
        "trailing byte in {} MUST fail decode",
        std::any::type_name::<T>()
    );

    // 3. Deterministic 1-bit flips across the entire valid wire payload + random multi-byte
    //    splices MUST never panic and MUST preserve strict canonical bijection if accepted!
    let flip_stride = (base.len() / 64).max(1);
    let mut i = 0usize;
    while i < base.len() {
        for bit in [0x01u8, 0x80u8] {
            let mut mutated = base.clone();
            mutated[i] ^= bit;
            assert_canonical_bijection::<T>(&mutated);
        }
        i += flip_stride;
    }
    for _ in 0..64 {
        let mut mutated = base.clone();
        let edits = 1 + rng.next_usize(4);
        for _ in 0..edits {
            let idx = rng.next_usize(mutated.len());
            mutated[idx] ^= u8::try_from(rng.next_u64() & 0xFF).expect("u8");
        }
        assert_canonical_bijection::<T>(&mutated);
    }
}

#[test]
fn structure_aware_large_wire_envelope_mutation_fuzz() {
    let mut rng = SplitMix64(0xCAFE_BEEF_9988_7766);
    let dom = AccessDomainId::from_bytes([0x11; 32]);
    let phase = DomainControlId::from_bytes([0x22; 32]);

    // 1. Multi-range >100-byte ReconcileMessageV1 (Fingerprint + IdList + Skip)
    let id_1 = RecordId::from_bytes([0x10; 32]);
    let id_2 = RecordId::from_bytes([0x20; 32]);
    let id_3 = RecordId::from_bytes([0x30; 32]);
    let rec_msg = ReconcileMessageV1::new(vec![
        ReconcileRangeV1 {
            upper: ReconcileBound::Finite(id_1),
            payload: ReconcileRangePayload::Fingerprint(RangeFingerprint::from_bytes([0xAB; 16])),
        },
        ReconcileRangeV1 {
            upper: ReconcileBound::Finite(id_3),
            payload: ReconcileRangePayload::IdList(vec![id_1, id_2]),
        },
        ReconcileRangeV1 {
            upper: ReconcileBound::Infinity,
            payload: ReconcileRangePayload::Skip,
        },
    ])
    .expect("reconcile msg");
    assert!(rec_msg.to_canonical_bytes().len() > 100);
    mutate_and_check_canonical(&rec_msg, &mut rng);

    // 2. Real ManifestBranchNodeV1 (Leaf + Internal) & Tree BlobRef (>300 bytes!)
    let mut leaf_descs = Vec::new();
    for i in 0u8..4 {
        leaf_descs.push(ChunkDescriptor::new(
            BlobChunkId::from_bytes([0x30 + i; 32]),
            dom,
            ChunkEncoding::none(ChunkLogicalLen::try_from_usize(4096).expect("len")),
            ChunkKey::from_bytes([0x50 + i; 32]),
            ContentHash::from_bytes([0x40 + i; 32]),
        ));
    }
    let leaf_node = ManifestBranchNodeV1::Leaf(leaf_descs);
    assert!(leaf_node.to_canonical_bytes().len() > 300);
    mutate_and_check_canonical(&leaf_node, &mut rng);
    let (_, leaf_ref) = seal_manifest_branch(
        dom,
        &leaf_node,
        ChunkKey::from_bytes([0x61; 32]),
        ObjectNonce::from_bytes([0x71; 24]),
    )
    .expect("seal leaf");
    let internal_node = ManifestBranchNodeV1::Internal(vec![leaf_ref.clone(), leaf_ref.clone()]);
    assert!(internal_node.to_canonical_bytes().len() > 180);
    mutate_and_check_canonical(&internal_node, &mut rng);
    let (_, root_ref) = seal_manifest_branch(
        dom,
        &internal_node,
        ChunkKey::from_bytes([0x62; 32]),
        ObjectNonce::from_bytes([0x72; 24]),
    )
    .expect("seal internal");
    let tree_blob = BlobRef::from_tree(dom, root_ref).expect("tree blob");
    assert!(tree_blob.to_canonical_bytes().len() > 100);
    mutate_and_check_canonical(&tree_blob, &mut rng);

    // 3. Real multi-shard KeyDistributionPayloadV1 (External + Inline), KeyShardV1, and
    //    KeyShardInclusionProofV1 (>500 bytes!) + PeerLinkReq/PeerLinkResp wrappers!
    let secret = PhaseSecret::from_bytes([0x88; 32]);
    let commit = derive_phase_secret_commit(dom, &secret);
    let mut recipients = Vec::with_capacity(80);
    for i in 0u64..80 {
        let mut ub = [0u8; 32];
        ub[0] = 0xAA;
        ub[1..9].copy_from_slice(&i.to_le_bytes());
        let mut db = [0u8; 32];
        db[0] = 0xBB;
        db[1..9].copy_from_slice(&i.to_le_bytes());
        let hpke = HpkeKeyPair::from_seed(db);
        recipients.push((
            DeviceRef {
                user: UserId::from_bytes(ub),
                device: DeviceId::from_bytes(db),
            },
            hpke.public_key(),
        ));
    }
    let mut eph = 0u64;
    let parents_digest_ext = derive_parents_digest(&[phase]);
    let ext_sealed = seal_sharded_key_distribution(
        dom,
        recipients[0].0.user,
        parents_digest_ext,
        1,
        &secret,
        commit,
        &recipients,
        || {
            eph += 1;
            let mut s = [0u8; 32];
            s[0..8].copy_from_slice(&eph.to_le_bytes());
            s
        },
    )
    .expect("seal external");
    mutate_and_check_canonical(&ext_sealed.payload, &mut rng);
    let (shard0, proof0) = ext_sealed
        .shards
        .iter()
        .max_by_key(|(s, _)| s.entries().len())
        .expect("at least one shard");
    assert!(shard0.to_canonical_bytes().len() > 1_000);
    mutate_and_check_canonical(shard0, &mut rng);
    mutate_and_check_canonical(proof0, &mut rng);

    let parents_digest_inline = derive_parents_digest(&[DomainControlId::from_bytes([0x23; 32])]);
    let inline_sealed = seal_sharded_key_distribution(
        dom,
        recipients[0].0.user,
        parents_digest_inline,
        2,
        &secret,
        commit,
        &recipients[..3],
        || [0xCC; 32],
    )
    .expect("seal inline");
    assert!(inline_sealed.payload.to_canonical_bytes().len() > 300);
    mutate_and_check_canonical(&inline_sealed.payload, &mut rng);

    let req_reconcile = PeerLinkReq::Reconcile {
        domain: dom,
        aoi: ObjectScope::All,
        message: rec_msg.clone(),
    };
    mutate_and_check_canonical(&req_reconcile, &mut rng);
    let req_fetch_shard = PeerLinkReq::FetchKeyShard {
        domain: dom,
        phase,
        user: recipients[0].0.user,
    };
    mutate_and_check_canonical(&req_fetch_shard, &mut rng);
    let req_fetch_phase_secrets = PeerLinkReq::FetchPhaseSecrets {
        domain: dom,
        phases: vec![phase],
    };
    mutate_and_check_canonical(&req_fetch_phase_secrets, &mut rng);
    let req_handover = PeerLinkReq::RequestManagementHandover {
        known_user_control_seq: 3,
    };
    mutate_and_check_canonical(&req_handover, &mut rng);
    let req_handover_commit = PeerLinkReq::CommitManagementHandover;
    mutate_and_check_canonical(&req_handover_commit, &mut rng);
    let resp_key_shard = PeerLinkResp::KeyShard {
        shard: Box::new(shard0.clone()),
        proof: Box::new(proof0.clone()),
    };
    mutate_and_check_canonical(&resp_key_shard, &mut rng);
    let resp_phase_secrets = PeerLinkResp::PhaseSecrets {
        phase_secret_envelopes: Vec::new(),
    };
    mutate_and_check_canonical(&resp_phase_secrets, &mut rng);
    let handover_user = peer_fabric::UserIdentity::from_seed([0x91; 32]);
    let handover_dev = DeviceIdentity::from_seed(handover_user.user_id(), [0x92; 32]);
    let handover_uc = peer_fabric::UserControlRecordV1::sign_genesis(
        &handover_user,
        peer_fabric::UserControlOp::AuthorizeDevice {
            device: handover_dev.device_id(),
            hpke_pubkey: handover_dev.hpke_public_key(),
        },
    );
    let resp_handover_payload = PeerLinkResp::ManagementHandoverPayload {
        root_entropy: Some(peer_fabric::HandoverRootSecret::from_bytes([0x93; 32])),
        user_controls_tail: vec![handover_uc.clone()],
    };
    mutate_and_check_canonical(&resp_handover_payload, &mut rng);
    let resp_handover_committed = PeerLinkResp::ManagementHandoverCommitted {
        control: Box::new(handover_uc),
    };
    mutate_and_check_canonical(&resp_handover_committed, &mut rng);
    let resp_reconcile = PeerLinkResp::Reconcile {
        message: Some(rec_msg),
        request_ids: vec![id_1],
        offer_ids: vec![id_2, id_3],
    };
    mutate_and_check_canonical(&resp_reconcile, &mut rng);

    // 4. Ceremony bundles & HPKE UserDropPayloadV1 structure-aware mutation checks.
    let issuer_dev = DeviceIdentity::from_seed(recipients[0].0.user, [0x49; 32]);
    let pairing_bundle = PairingBundleV1 {
        offer: PairingOfferV1::sign(
            PairingCeremonyId::from_bytes([0x41; 32]),
            CeremonySecret::from_bytes([0x43; 32]),
            &issuer_dev,
            EndpointId::from_bytes([0x42; 32]),
        ),
        addrs: vec!["127.0.0.1:4433".to_owned()],
    };
    mutate_and_check_canonical(&pairing_bundle, &mut rng);

    let invitation = DomainInvitationV1::sign(
        JoinGrantSpec {
            grant_id: InvitationId::from_bytes([0x44; 32]),
            issuer: issuer_dev.device_ref(),
            role: GrantableRole::Editor,
            audience: GrantAudience::Targeted(recipients[1].0.user),
            expires_at_unix_secs: Some(1_760_000_000),
        },
        dom,
        Some(SpaceId::from_domain(dom)),
        CeremonySecret::from_bytes([0x45; 32]),
        &issuer_dev,
        EndpointId::from_bytes([0x46; 32]),
    )
    .expect("sign domain invitation");
    let inv_bundle = InvitationBundleV1 {
        invitation,
        entrypoints: vec![InvitationEntrypoint {
            endpoint: EndpointId::from_bytes([0x46; 32]),
            addrs: vec!["https://relay.example.com".to_owned()],
        }],
        hint_space_name: Some("Team Space".to_owned()),
        blind_anchors: vec![InvitationEntrypoint {
            endpoint: EndpointId::from_bytes([0x49; 32]),
            addrs: Vec::new(),
        }],
    };
    mutate_and_check_canonical(&inv_bundle, &mut rng);

    let recovery_assist = RecoveryAssistBundleV1 {
        endpoint: EndpointId::from_bytes([0x47; 32]),
        addrs: vec!["127.0.0.1:4434".to_owned()],
        assist_secret: CeremonySecret::from_bytes([0x48; 32]),
    };
    mutate_and_check_canonical(&recovery_assist, &mut rng);

    let drop_payload = UserDropPayloadV1::GovernanceProposal {
        domain: dom,
        proposal_id: id_1,
        payload: b"governance-proposal-body".to_vec(),
    };
    mutate_and_check_canonical(&drop_payload, &mut rng);

    // 5. BlindChunk wire envelopes, admission credentials, and dedicated node connection configs.
    let chunk_id = BlobChunkId::from_bytes([0x5A; 32]);
    let chunk_keys = derive_blind_chunk_keys(&secret, chunk_id);
    let chunk_env = BlindChunkEnvelopeV1::seal(&chunk_keys, b"opaque-cipher-object-bytes", 42)
        .expect("seal blind chunk envelope");
    mutate_and_check_canonical(&chunk_env, &mut rng);

    let custodian_ep = EndpointId::from_bytes([0x61; 32]);
    let caller_ep = EndpointId::from_bytes([0x62; 32]);
    let account_cred =
        BlindAdmissionCredentialV1::AccountDevice(Box::new(BlindAccountDeviceProofV1::sign(
            &issuer_dev,
            custodian_ep,
            caller_ep,
            [0x63; 32],
            [0x64; 32],
        )));
    let token_cred =
        BlindAdmissionCredentialV1::AccessToken(Box::new(BlindAccessTokenProofV1::compute(
            [0x65; 16],
            &[0x66; 32],
            custodian_ep,
            caller_ep,
            [0x63; 32],
            [0x64; 32],
        )));
    mutate_and_check_canonical(&BlindAdmissionCredentialV1::Public, &mut rng);
    mutate_and_check_canonical(&account_cred, &mut rng);
    mutate_and_check_canonical(&token_cred, &mut rng);

    let chunk_put_req = BlindChunkPutReq {
        envelope: Box::new(chunk_env.clone()),
        ttl_ms: DropTtlMs::default_ttl(),
        credential: token_cred.clone(),
    };
    mutate_and_check_canonical(&chunk_put_req, &mut rng);
    for resp in [
        BlindChunkPutResp::Ok {
            ttl_ms: std::num::NonZeroU64::new(60_000).expect("nz"),
        },
        BlindChunkPutResp::Draining,
        BlindChunkPutResp::QuotaExceeded,
        BlindChunkPutResp::PowRequired {
            min_difficulty_bits: 16,
        },
        BlindChunkPutResp::AlreadyExists,
        BlindChunkPutResp::Unauthorized,
        BlindChunkPutResp::Rejected,
    ] {
        mutate_and_check_canonical(&resp, &mut rng);
    }

    let chunk_get_req = BlindChunkGetReq {
        blind_chunk_key: chunk_keys.blind_chunk_key,
        credential: account_cred.clone(),
    };
    mutate_and_check_canonical(&chunk_get_req, &mut rng);
    for resp in [
        BlindChunkGetResp::Found(Box::new(chunk_env)),
        BlindChunkGetResp::NotFound,
        BlindChunkGetResp::Unauthorized,
        BlindChunkGetResp::Rejected,
    ] {
        mutate_and_check_canonical(&resp, &mut rng);
    }

    let mailbox_keys = derive_domain_blind_mailbox(dom, &secret);
    let drop_env = BlindCipherEnvelopeV1::seal(
        &mailbox_keys,
        &BlindPayloadV1::DropEnvelope(Box::new(DropEnvelopeV1::DomainControl(
            DomainControlRecordV1::sign_genesis(
                DomainGenesisV1 {
                    domain: dom,
                    topology: DomainTopology::Root,
                    founder: issuer_dev.user_id(),
                },
                std::collections::BTreeMap::new(),
                commit,
                None,
                &issuer_dev,
            ),
        ))),
        7,
    )
    .expect("seal blind drop envelope");
    let drop_put_req = BlindDropPutReq {
        envelope: Box::new(drop_env),
        ttl_ms: DropTtlMs::default_ttl(),
        credential: account_cred.clone(),
    };
    mutate_and_check_canonical(&drop_put_req, &mut rng);
    mutate_and_check_canonical(&BlindDropPutResp::Unauthorized, &mut rng);
    let sub_auth = BlindMailboxSubAuth::sign(
        &mailbox_keys,
        custodian_ep,
        [0x77; 32],
        DropCursorState::Fresh,
    )
    .expect("sign sub auth");
    let sub_auth_inline = BlindMailboxSubAuth::sign_with_mode(
        &mailbox_keys,
        custodian_ep,
        [0x77; 32],
        DropCursorState::Fresh,
        DropSubDeliveryMode::InlineUpTo(4096),
        true,
    )
    .expect("sign inline sub auth");
    let drop_sub_req = BlindDropSubReq {
        subscriptions: vec![sub_auth, sub_auth_inline],
        credential: token_cred,
    };
    mutate_and_check_canonical(&drop_sub_req, &mut rng);

    let add_ctrl = BlindDropSubControlFrame::AddBuckets {
        subscriptions: vec![DropSubscribeCursor {
            bucket: mailbox_keys.mailbox_id,
            cursor: DropCursorState::Fresh,
            delivery_mode: DropSubDeliveryMode::NotifyOnly,
            start_at_tail: true,
        }],
        auths: vec![sub_auth],
    };
    mutate_and_check_canonical(&add_ctrl, &mut rng);
    let remove_ctrl = BlindDropSubControlFrame::RemoveBuckets {
        buckets: vec![mailbox_keys.mailbox_id],
    };
    mutate_and_check_canonical(&remove_ctrl, &mut rng);
    mutate_and_check_canonical(
        &DropStreamFrame::Notify {
            bucket: mailbox_keys.mailbox_id,
            seq: std::num::NonZeroU64::new(9).expect("nz"),
            pin_id: id_1,
            byte_len: 512,
        },
        &mut rng,
    );
    let svc_chan = ServiceChannelName::new("push-agent/v1").expect("service channel");
    mutate_and_check_canonical(&svc_chan, &mut rng);
    mutate_and_check_canonical(&ConnectionPreambleV1::Service(svc_chan), &mut rng);
    let (notify_watch, _notify_aead_key): (DelegatedMailboxWatch, _) =
        derive_domain_notify_watch(dom, &secret, issuer_dev.user_id());
    mutate_and_check_canonical(&notify_watch, &mut rng);
    mutate_and_check_canonical(&BlindPayloadV1::NotifyHint(vec![0x5A; 48]), &mut rng);
    mutate_and_check_canonical(&BlindAccessTokenScope::FullCustodian, &mut rng);
    mutate_and_check_canonical(&BlindAccessTokenScope::SubscribeOnly, &mut rng);
    mutate_and_check_canonical(&BlindAccessTokenScope::PushAgent, &mut rng);
    mutate_and_check_canonical(
        &DomainActivityEntryV1 {
            last_active_tick: 42,
        },
        &mut rng,
    );

    let chunk_meta = BlindChunkStoredMeta {
        blind_chunk_key: chunk_keys.blind_chunk_key,
        pin_id: id_1,
        storage_chunk_id: chunk_id,
        worm_digest: ContentHash::from_bytes([0x68; 32]),
        byte_len: 1024,
        owner: BlindChunkOwner::Public {
            source_endpoint: caller_ep,
            source_subnet: CanonicalSubnetPrefix::from_ip(std::net::IpAddr::V4(
                std::net::Ipv4Addr::new(198, 51, 100, 9),
            )),
        },
    };
    mutate_and_check_canonical(&chunk_meta, &mut rng);
    mutate_and_check_canonical(&BlindCustodianAccessPolicy::Public, &mut rng);
    mutate_and_check_canonical(&BlindCustodianAccessPolicy::WhitelistOnly, &mut rng);

    let dedicated = DedicatedBlindNodeConfig {
        endpoint: custodian_ep,
        addrs: vec!["198.51.100.7:4433".to_owned()],
        token: Some(BlindAccessTokenPair {
            token_id: [0x6A; 16],
            token_secret: zeroize::Zeroizing::new([0x6B; 32]),
        }),
        label: Some("Home Server".to_owned()),
    };
    mutate_and_check_canonical(&dedicated, &mut rng);
    let uri = dedicated.to_connection_uri();
    assert!(uri.starts_with(peer_fabric::BLIND_CONNECTION_URI_PREFIX));
    let parsed = DedicatedBlindNodeConfig::from_connection_uri(&uri).expect("parse blind uri");
    assert_eq!(parsed, dedicated);
}
