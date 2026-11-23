#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
#![cfg(not(target_arch = "wasm32"))]
#![forbid(unsafe_code)]

#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use identity_root::RecoveryPhrase;
use protocol_crypto::{
    DeviceSigner, DeviceSigningKey, DomainIndexKey, EntropySource, EntropyUnavailable,
    HpkeReceivingKey, ManagementSigningKey, PhaseSecret, seal_index_envelope, seal_key_envelope,
};
use protocol_types::control::ControlScope;
use protocol_types::envelope::{EnvelopeRecipientV1, KeyEnvelopeShardV1, KeyShardProofV1};
use protocol_types::seal::{HistorySeal, HistorySealIndex};
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration, Identity, UserGenesis};
use replica_kernel::keys::{KeyDistribution, KeyDistributionPayload, KeyShardTree};
use replica_kernel::{
    Appointment, ControlRecord, DeviceRef, Kernel, Request, RuleError, SignedRequest, Subject,
};

const DOMAIN: AccessDomainId = AccessDomainId::from_bytes([0xa7; 32]);
const PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xc7; 32]);
const IDENTITY_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xd7; 32]);

#[derive(Clone, Copy)]
struct CounterEntropy(u64);

impl EntropySource for CounterEntropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"noosalt-key-dist-conformance-v1");
        hasher.update(&self.0.to_le_bytes());
        self.0 = self.0.wrapping_add(1);
        *output = *hasher.finalize().as_bytes();
        Ok(())
    }
}

fn make_nonce(seq: u64) -> IntentNonce {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seq.to_be_bytes());
    bytes[31] = 0x7e;
    IntentNonce::from_bytes(bytes)
}

struct ActorKeys {
    user: UserId,
    d0_device: DeviceSigningKey,
    d0_receiving: HpkeReceivingKey,
    d1_device: DeviceSigningKey,
    d1_receiving: HpkeReceivingKey,
    next_manager: ManagementSigningKey,
    genesis: UserGenesis,
    enroll_record: ControlRecord<DeviceChanges>,
    retire_d0_record: Option<ControlRecord<DeviceChanges>>,
    retire_d1_record: Option<ControlRecord<DeviceChanges>>,
}

impl ActorKeys {
    fn generate(seed: u64, with_retire_records: bool) -> Self {
        let mut entropy = CounterEntropy(seed.wrapping_mul(10_000) + 1);
        let root = RecoveryPhrase::generate(&mut entropy).unwrap();
        let user = root.user_id();
        let d0_device = DeviceSigningKey::generate(&mut entropy).unwrap();
        let d0_receiving = HpkeReceivingKey::generate(&mut entropy).unwrap();
        let manager =
            ManagementSigningKey::generate(ControlScope::User(user), &mut entropy).unwrap();
        let reg0 = DeviceRegistration::sign(
            user,
            EndpointId::from_bytes([seed.to_le_bytes()[0]; 32]),
            d0_receiving.public_key(),
            &d0_device,
        )
        .unwrap();
        let d0_subject = reg0.subject;
        let genesis = UserGenesis::sign(
            IDENTITY_PROFILE,
            reg0,
            Appointment::new(0, d0_subject, &manager).unwrap(),
            root.recovery_public_key(),
            &root,
        )
        .unwrap();
        let d0_ref = DeviceRef {
            subject: d0_subject,
            control: genesis.id(),
        };

        let d1_device = DeviceSigningKey::generate(&mut entropy).unwrap();
        let d1_receiving = HpkeReceivingKey::generate(&mut entropy).unwrap();
        let reg1 = DeviceRegistration::sign(
            user,
            EndpointId::from_bytes([(seed + 100).to_le_bytes()[0]; 32]),
            d1_receiving.public_key(),
            &d1_device,
        )
        .unwrap();
        let d1_subject = reg1.subject;
        let enroll_req = SignedRequest::sign(
            Request {
                scope: ControlScope::User(user),
                predecessor: genesis.id(),
                term: 0,
                requester: d0_ref,
                nonce: make_nonce(seed * 10 + 1),
                action: DeviceChanges {
                    enroll: vec![reg1],
                    retire: CanonicalSet::new(vec![]),
                    next_manager: None,
                },
            },
            &d0_device,
        )
        .unwrap();
        let enroll_record = ControlRecord::sign(enroll_req, d0_ref, &manager).unwrap();
        let enroll_id = UserControlId::from_object_id(enroll_record.object_id());
        let d0_at_enroll = DeviceRef {
            subject: d0_subject,
            control: enroll_id,
        };
        let d1_at_enroll = DeviceRef {
            subject: d1_subject,
            control: enroll_id,
        };

        let next_manager =
            ManagementSigningKey::generate(ControlScope::User(user), &mut entropy).unwrap();
        let (retire_d0_record, retire_d1_record) = if with_retire_records {
            let r0_req = SignedRequest::sign(
                Request {
                    scope: ControlScope::User(user),
                    predecessor: enroll_id,
                    term: 0,
                    requester: d1_at_enroll,
                    nonce: make_nonce(seed * 10 + 2),
                    action: DeviceChanges {
                        enroll: vec![],
                        retire: CanonicalSet::new(vec![d0_subject.device]),
                        next_manager: Some(Appointment::new(1, d1_subject, &next_manager).unwrap()),
                    },
                },
                &d1_device,
            )
            .unwrap();
            let r0 = ControlRecord::sign(r0_req, d0_at_enroll, &manager).unwrap();

            let r1_req = SignedRequest::sign(
                Request {
                    scope: ControlScope::User(user),
                    predecessor: enroll_id,
                    term: 0,
                    requester: d0_at_enroll,
                    nonce: make_nonce(seed * 10 + 3),
                    action: DeviceChanges {
                        enroll: vec![],
                        retire: CanonicalSet::new(vec![d1_subject.device]),
                        next_manager: None,
                    },
                },
                &d0_device,
            )
            .unwrap();
            let r1 = ControlRecord::sign(r1_req, d0_at_enroll, &manager).unwrap();
            (Some(r0), Some(r1))
        } else {
            (None, None)
        };

        Self {
            user,
            d0_device,
            d0_receiving,
            d1_device,
            d1_receiving,
            next_manager,
            genesis,
            enroll_record,
            retire_d0_record,
            retire_d1_record,
        }
    }

    fn identity(&self) -> Identity {
        Identity::initialize(&self.genesis, self.user, IDENTITY_PROFILE).unwrap()
    }

    fn subject(&self, dev: usize) -> Subject {
        Subject {
            user: self.user,
            device: match dev {
                0 => self.d0_device.device_id(),
                1 => self.d1_device.device_id(),
                _ => panic!("unknown device index {dev}"),
            },
        }
    }

    fn device_key(&self, dev: usize) -> &DeviceSigningKey {
        match dev {
            0 => &self.d0_device,
            1 => &self.d1_device,
            _ => panic!("unknown device index {dev}"),
        }
    }

    fn receiving_key(&self, dev: usize) -> &HpkeReceivingKey {
        match dev {
            0 => &self.d0_receiving,
            1 => &self.d1_receiving,
            _ => panic!("unknown device index {dev}"),
        }
    }
}

#[derive(Clone)]
struct DistributionArtifacts {
    tree: KeyShardTree,
    secret: Arc<PhaseSecret>,
    rotate_record: ControlRecord<DomainProposal>,
}

fn recipient_for_device(device: &replica_kernel::identity::VerifiedDevice) -> EnvelopeRecipientV1 {
    let reg = device.registration();
    EnvelopeRecipientV1 {
        user: reg.subject.user,
        device: reg.subject.device,
        key_id: reg.receiving_key_id(),
        public_key: reg.receiving_public_key,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit protocol/kernel parameters avoid transient parameter structs"
)]
fn build_external_distribution(
    kernel: &Kernel,
    actors: &[ActorKeys; 4],
    member_mask: u8,
    owner_ref: DeviceRef,
    owner_device: &DeviceSigningKey,
    domain_mgr: &ManagementSigningKey,
    base: DomainControlId,
    phase: u64,
    nonce: IntentNonce,
    index_key: &DomainIndexKey,
    entropy: &mut CounterEntropy,
) -> DistributionArtifacts {
    let mut planned: Vec<(BTreeMap<UserId, UserControlId>, Vec<EnvelopeRecipientV1>)> = Vec::new();
    for shard_users in [[0usize, 1], [2, 3]] {
        let mut identities = BTreeMap::new();
        let mut recipients = Vec::new();
        for u in shard_users {
            if (member_mask & (1 << u)) == 0 {
                continue;
            }
            let identity = kernel.identity(actors[u].user).unwrap();
            identities.insert(actors[u].user, identity.current_control().unwrap());
            for device in identity.active_devices().unwrap() {
                recipients.push(recipient_for_device(&device));
            }
        }
        recipients.sort();
        planned.push((identities, recipients));
    }

    let shard_count = u32::try_from(planned.len()).unwrap();
    assert_eq!(shard_count, 2);
    let (plan_root, member_count, recipient_count) =
        KeyShardTree::compute_plan_root(&planned).unwrap();
    let context = KeyDistribution::context_for_parts(
        DOMAIN,
        base,
        phase,
        PROFILE,
        nonce,
        member_count,
        recipient_count,
        shard_count,
        plan_root,
    );
    let index_context = KeyDistribution::index_context_for_parts(
        DOMAIN,
        base,
        phase,
        PROFILE,
        nonce,
        member_count,
        recipient_count,
        shard_count,
        plan_root,
    );
    let secret = PhaseSecret::generate(entropy).unwrap();
    let mut shards = Vec::with_capacity(2);
    for (idx, (identities, recipients)) in planned.into_iter().enumerate() {
        let first_user = *identities.first_key_value().unwrap().0;
        let last_user = *identities.last_key_value().unwrap().0;
        let envelopes = recipients
            .iter()
            .map(|r| seal_key_envelope(&context, r, &secret, entropy))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let index_envelopes = recipients
            .iter()
            .map(|r| seal_index_envelope(&index_context, r, index_key, entropy))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        shards.push(KeyEnvelopeShardV1 {
            shard_index: u32::try_from(idx).unwrap(),
            first_user,
            last_user,
            identities,
            recipients,
            envelopes,
            index_envelopes,
        });
    }
    let tree = KeyShardTree::from_shards(shards).unwrap();
    let distribution = KeyDistribution {
        domain: DOMAIN,
        base,
        phase,
        profile: PROFILE,
        nonce,
        member_count: tree.member_count(),
        recipient_count: tree.recipient_count(),
        shard_count: tree.shard_count(),
        plan_root: tree.plan_root(),
        shards_root: tree.shards_root(),
        commitment: secret.commitment(&context),
        payload: KeyDistributionPayload::External,
    };
    let rotate_req = SignedRequest::sign(
        Request {
            scope: ControlScope::Domain(DOMAIN),
            predecessor: base,
            term: 0,
            requester: owner_ref,
            nonce,
            action: DomainProposal {
                change: DomainChange::RotateSecret {
                    distribution: Box::new(distribution),
                },
                seal: HistorySeal::empty(DOMAIN),
            },
        },
        owner_device,
    )
    .unwrap();
    let rotate_record = ControlRecord::sign(rotate_req, owner_ref, domain_mgr).unwrap();
    DistributionArtifacts {
        tree,
        secret: Arc::new(secret),
        rotate_record,
    }
}

#[derive(Hash, Eq, PartialEq, Clone)]
struct RotateCacheKey {
    head: DomainControlId,
    a_ctrl: UserControlId,
    b_ctrl: UserControlId,
    member_mask: u8,
}

#[derive(Hash, Eq, PartialEq, Clone)]
struct GrantCacheKey {
    head: DomainControlId,
    user: usize,
    user_ctrl: UserControlId,
}

struct Fixtures {
    actors: [ActorKeys; 4],
    domain_mgr: ManagementSigningKey,
    index_key: DomainIndexKey,
    owner_ref: DeviceRef,
    domain_genesis: DomainGenesis,
    initial_members: [ControlRecord<DomainProposal>; 3],
    phase1_rotate: DistributionArtifacts,
    phase1_dist_id: ObjectId,
    phase1_kernel_phase: u64,
    phase1_head: DomainControlId,
    remove_b_record: ControlRecord<DomainProposal>,
    remove_c_record: ControlRecord<DomainProposal>,
    grant_cache: HashMap<GrantCacheKey, ControlRecord<DomainProposal>>,
    rotate_cache: HashMap<RotateCacheKey, DistributionArtifacts>,
    next_nonce: u64,
}

impl Fixtures {
    fn new() -> Self {
        // Ensure Owner < A < B < C so Shard 0 = {Owner, A} and Shard 1 = {B, C}
        // form strictly ascending non-overlapping range partitions.
        let mut actors = [
            ActorKeys::generate(10, true),
            ActorKeys::generate(20, true),
            ActorKeys::generate(30, true),
            ActorKeys::generate(40, true),
        ];
        actors.sort_by_key(|a| a.user);

        let mut entropy = CounterEntropy(500_000);
        let domain_mgr =
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut entropy).unwrap();
        let index_key = DomainIndexKey::from_bytes(DOMAIN, [0x7c; 32]);
        let owner_ref = DeviceRef {
            subject: actors[0].subject(0),
            control: actors[0].genesis.id(),
        };
        let domain_genesis = DomainGenesis::sign(
            DOMAIN,
            owner_ref,
            Appointment::new(0, actors[0].subject(0), &domain_mgr).unwrap(),
            owner_ref,
            index_key.commitment(),
            make_nonce(10_001),
            &actors[0].d0_device,
        )
        .unwrap();

        let mut kernel = Kernel::new(&mut entropy).unwrap();
        for actor in &actors {
            kernel.add_identity(actor.identity()).unwrap();
        }
        let owner_caller = kernel
            .authenticate(actors[0].subject(0), &actors[0].d0_device)
            .unwrap();
        kernel
            .create_domain(&owner_caller, &domain_genesis)
            .unwrap();

        let sign_domain_change =
            |predecessor: DomainControlId, nonce_id: u64, change: DomainChange| {
                let req = SignedRequest::sign(
                    Request {
                        scope: ControlScope::Domain(DOMAIN),
                        predecessor,
                        term: 0,
                        requester: owner_ref,
                        nonce: make_nonce(nonce_id),
                        action: DomainProposal {
                            change,
                            seal: HistorySeal::empty(DOMAIN),
                        },
                    },
                    &actors[0].d0_device,
                )
                .unwrap();
                ControlRecord::sign(req, owner_ref, &domain_mgr).unwrap()
            };

        let mut initial_members = Vec::with_capacity(3);
        let mut head = domain_genesis.id();
        for (offset, idx) in [1usize, 2, 3].into_iter().enumerate() {
            let rec = sign_domain_change(
                head,
                10_100 + offset as u64,
                DomainChange::SetMember {
                    user: actors[idx].user,
                    role: Some(Role::Editor),
                },
            );
            head = kernel.observe_domain(DOMAIN, &rec).unwrap();
            kernel
                .finish_domain(DOMAIN, head, &HistorySealIndex::empty(DOMAIN))
                .unwrap();
            initial_members.push(rec);
        }

        let phase1_rotate = build_external_distribution(
            &kernel,
            &actors,
            0b1111,
            owner_ref,
            &actors[0].d0_device,
            &domain_mgr,
            head,
            kernel.authority(DOMAIN).unwrap().current_phase().unwrap() + 1,
            make_nonce(10_200),
            &index_key,
            &mut entropy,
        );
        let phase1_dist_id = match &phase1_rotate.rotate_record.request.body.action.change {
            DomainChange::RotateSecret { distribution } => distribution.id(),
            _ => unreachable!(),
        };
        let phase1_head = kernel
            .observe_domain(DOMAIN, &phase1_rotate.rotate_record)
            .unwrap();
        kernel
            .finish_domain(DOMAIN, phase1_head, &HistorySealIndex::empty(DOMAIN))
            .unwrap();
        let phase1_kernel_phase = kernel.authority(DOMAIN).unwrap().current_phase().unwrap();

        let remove_b_record = sign_domain_change(
            phase1_head,
            10_301,
            DomainChange::SetMember {
                user: actors[2].user,
                role: None,
            },
        );
        let remove_c_record = sign_domain_change(
            phase1_head,
            10_302,
            DomainChange::SetMember {
                user: actors[3].user,
                role: None,
            },
        );

        Self {
            actors,
            domain_mgr,
            index_key,
            owner_ref,
            domain_genesis,
            initial_members: initial_members.try_into().unwrap(),
            phase1_rotate,
            phase1_dist_id,
            phase1_kernel_phase,
            phase1_head,
            remove_b_record,
            remove_c_record,
            grant_cache: HashMap::new(),
            rotate_cache: HashMap::new(),
            next_nonce: 20_000,
        }
    }

    fn reset(&self, scenario: i64) -> Replay {
        let mut entropy = CounterEntropy(600_000);
        let mut kernel = Kernel::new(&mut entropy).unwrap();
        for actor in &self.actors {
            kernel.add_identity(actor.identity()).unwrap();
        }
        let owner_caller = kernel
            .authenticate(self.actors[0].subject(0), &self.actors[0].d0_device)
            .unwrap();
        kernel
            .create_domain(&owner_caller, &self.domain_genesis)
            .unwrap();
        for rec in &self.initial_members {
            let id = kernel.observe_domain(DOMAIN, rec).unwrap();
            kernel
                .finish_domain(DOMAIN, id, &HistorySealIndex::empty(DOMAIN))
                .unwrap();
        }
        let id = kernel
            .observe_domain(DOMAIN, &self.phase1_rotate.rotate_record)
            .unwrap();
        kernel
            .finish_domain(DOMAIN, id, &HistorySealIndex::empty(DOMAIN))
            .unwrap();
        debug_assert_eq!(id, self.phase1_head);

        Replay {
            scenario,
            kernel,
            head: self.phase1_head,
            current_tree: self.phase1_rotate.tree.clone(),
            current_secret: self.phase1_rotate.secret.clone(),
            last_result: -1,
        }
    }
}

struct Replay {
    scenario: i64,
    kernel: Kernel,
    head: DomainControlId,
    current_tree: KeyShardTree,
    current_secret: Arc<PhaseSecret>,
    last_result: i64,
}

impl Replay {
    fn map_rule_error(err: RuleError) -> i64 {
        match err {
            RuleError::WaitingKeys => 2,
            RuleError::NotAuthorized => 3,
            RuleError::StaleGeneration => 4,
            RuleError::RecipientsMismatch => 5,
            RuleError::DeviceRetired => 6,
            other => panic!("unexpected RuleError: {other:?}"),
        }
    }

    fn apply(&mut self, fixtures: &mut Fixtures, event: [i64; 4]) {
        match event[0] {
            1 => {
                // EnrollDevice(user, dev=1)
                let user_idx = usize::try_from(event[1]).unwrap();
                self.kernel
                    .observe_user(&fixtures.actors[user_idx].enroll_record)
                    .unwrap();
                self.last_result = 1;
            }
            2 => {
                // RetireDevice(user, dev)
                let user_idx = usize::try_from(event[1]).unwrap();
                let rec = match event[2] {
                    0 => fixtures.actors[user_idx].retire_d0_record.as_ref().unwrap(),
                    1 => fixtures.actors[user_idx].retire_d1_record.as_ref().unwrap(),
                    other => panic!("unexpected device index in RetireDevice: {other}"),
                };
                self.kernel.observe_user(rec).unwrap();
                let _ = &fixtures.actors[user_idx].next_manager;
                self.last_result = 1;
            }
            3 => {
                // GrantPhaseAccess(user)
                let target_idx = usize::try_from(event[1]).unwrap();
                let user_ctrl = self
                    .kernel
                    .identity(fixtures.actors[target_idx].user)
                    .unwrap()
                    .current_control()
                    .unwrap();
                let key = GrantCacheKey {
                    head: self.head,
                    user: target_idx,
                    user_ctrl,
                };
                let rec = if let Some(cached) = fixtures.grant_cache.get(&key) {
                    cached.clone()
                } else {
                    fixtures.next_nonce += 1;
                    let nonce = make_nonce(fixtures.next_nonce);
                    let mut entropy = CounterEntropy(700_000 + fixtures.next_nonce);
                    let owner_caller = self
                        .kernel
                        .authenticate(fixtures.actors[0].subject(0), &fixtures.actors[0].d0_device)
                        .unwrap();
                    let grant = self
                        .kernel
                        .prepare_phase_access_grant(
                            &owner_caller,
                            DOMAIN,
                            fixtures.actors[target_idx].user,
                            nonce,
                            &self.current_secret,
                            &fixtures.index_key,
                            &mut entropy,
                        )
                        .unwrap();
                    let req = SignedRequest::sign(
                        Request {
                            scope: ControlScope::Domain(DOMAIN),
                            predecessor: self.head,
                            term: 0,
                            requester: fixtures.owner_ref,
                            nonce,
                            action: DomainProposal {
                                change: DomainChange::GrantPhaseAccess {
                                    grant: Box::new(grant),
                                },
                                seal: HistorySeal::empty(DOMAIN),
                            },
                        },
                        &fixtures.actors[0].d0_device,
                    )
                    .unwrap();
                    let rec =
                        ControlRecord::sign(req, fixtures.owner_ref, &fixtures.domain_mgr).unwrap();
                    fixtures.grant_cache.insert(key, rec.clone());
                    rec
                };
                let id = self.kernel.observe_domain(DOMAIN, &rec).unwrap();
                self.kernel
                    .finish_domain(DOMAIN, id, &HistorySealIndex::empty(DOMAIN))
                    .unwrap();
                self.head = id;
                self.last_result = 1;
            }
            4 => {
                // RemoveMember(user in {2, 3})
                let rec = match event[1] {
                    2 => &fixtures.remove_b_record,
                    3 => &fixtures.remove_c_record,
                    other => panic!("unexpected user in RemoveMember: {other}"),
                };
                let id = self.kernel.observe_domain(DOMAIN, rec).unwrap();
                self.kernel
                    .finish_domain(DOMAIN, id, &HistorySealIndex::empty(DOMAIN))
                    .unwrap();
                self.head = id;
                self.last_result = 1;
            }
            5 => {
                // RotateSecret
                let authority = self.kernel.authority(DOMAIN).unwrap();
                let mut member_mask = 0u8;
                for i in 0..4 {
                    if authority
                        .member_role(fixtures.actors[i].user)
                        .unwrap()
                        .is_some()
                    {
                        member_mask |= 1 << i;
                    }
                }
                let a_ctrl = self
                    .kernel
                    .identity(fixtures.actors[1].user)
                    .unwrap()
                    .current_control()
                    .unwrap();
                let b_ctrl = self
                    .kernel
                    .identity(fixtures.actors[2].user)
                    .unwrap()
                    .current_control()
                    .unwrap();
                let key = RotateCacheKey {
                    head: self.head,
                    a_ctrl,
                    b_ctrl,
                    member_mask,
                };
                let artifacts = if let Some(cached) = fixtures.rotate_cache.get(&key) {
                    cached.clone()
                } else {
                    fixtures.next_nonce += 1;
                    let mut entropy = CounterEntropy(800_000 + fixtures.next_nonce);
                    let next_phase = authority.current_phase().unwrap() + 1;
                    let built = build_external_distribution(
                        &self.kernel,
                        &fixtures.actors,
                        member_mask,
                        fixtures.owner_ref,
                        &fixtures.actors[0].d0_device,
                        &fixtures.domain_mgr,
                        self.head,
                        next_phase,
                        make_nonce(fixtures.next_nonce),
                        &fixtures.index_key,
                        &mut entropy,
                    );
                    fixtures.rotate_cache.insert(key, built.clone());
                    built
                };
                let id = self
                    .kernel
                    .observe_domain(DOMAIN, &artifacts.rotate_record)
                    .unwrap();
                self.kernel
                    .finish_domain(DOMAIN, id, &HistorySealIndex::empty(DOMAIN))
                    .unwrap();
                self.head = id;
                self.current_tree = artifacts.tree;
                self.current_secret = artifacts.secret;
                self.last_result = 1;
            }
            6 => {
                // InstallShard(actor, shardIdx, proofKind)
                let actor_idx = usize::try_from(event[1]).unwrap();
                let shard_idx = u32::try_from(event[2]).unwrap();
                let proof_kind = event[3];
                let authority = self.kernel.authority(DOMAIN).unwrap();
                if let Err(err) = authority.can_read(fixtures.actors[actor_idx].user) {
                    self.last_result = Self::map_rule_error(err);
                    return;
                }
                let Some((dist_id, _)) = authority.qualified_key_distribution() else {
                    self.last_result = 2; // WaitingKeys
                    return;
                };
                let mut proof: KeyShardProofV1 =
                    self.current_tree.proof_for_shard(shard_idx).unwrap();
                match proof_kind {
                    0 => {}
                    1 => {
                        // WrongRoot: tamper a sibling digest in Merkle path / ciphertext.
                        if let Some(level) = proof.levels.first_mut() {
                            let sibling = usize::from(level.child_index == 0);
                            let bytes = *level.children[sibling].shard_digest.as_bytes();
                            let mut tampered = bytes;
                            tampered[0] ^= 0x55;
                            level.children[sibling].shard_digest = ObjectId::from_bytes(tampered);
                        } else {
                            proof.shard.envelopes[0].ciphertext[0] ^= 0x55;
                        }
                    }
                    2 => {
                        // WrongRange: corrupt shard user range bound.
                        let mut b = *proof.shard.first_user.as_bytes();
                        b[0] ^= 0xff;
                        proof.shard.first_user = UserId::from_bytes(b);
                    }
                    other => panic!("unknown proofKind {other}"),
                }
                match self.kernel.install_key_shard_proof(DOMAIN, dist_id, &proof) {
                    Ok(_) => self.last_result = 1,
                    Err(err) => self.last_result = Self::map_rule_error(err),
                }
            }
            7 => {
                // PeerFetchShard(requester, target)
                let req_idx = usize::try_from(event[1]).unwrap();
                let tgt_idx = usize::try_from(event[2]).unwrap();
                let req_user = fixtures.actors[req_idx].user;
                let tgt_user = fixtures.actors[tgt_idx].user;
                let authority = self.kernel.authority(DOMAIN).unwrap();
                if let Err(err) = authority.can_read(req_user) {
                    self.last_result = Self::map_rule_error(err);
                    return;
                }
                if req_user != tgt_user {
                    self.last_result = 3; // NotAuthorized
                    return;
                }
                let Some((_, dist)) = authority.qualified_key_distribution() else {
                    self.last_result = 2; // WaitingKeys
                    return;
                };
                if !authority
                    .has_member_at_control(dist.base, tgt_user)
                    .unwrap_or(false)
                {
                    self.last_result = 2; // WaitingKeys
                    return;
                }
                let Some(proof) = self.current_tree.proof_for_user(tgt_user) else {
                    self.last_result = 2;
                    return;
                };
                self.last_result = if dist.verify_shard_proof(&proof) {
                    1
                } else {
                    5
                };
            }
            8 => {
                // OpenSecret(actor, dev)
                let actor_idx = usize::try_from(event[1]).unwrap();
                let dev_idx = usize::try_from(event[2]).unwrap();
                let actor = &fixtures.actors[actor_idx];
                let subject = actor.subject(dev_idx);
                let caller = match self.kernel.authenticate(subject, actor.device_key(dev_idx)) {
                    Ok(caller) => caller,
                    Err(err) => {
                        self.last_result = Self::map_rule_error(err);
                        return;
                    }
                };
                match self.kernel.open_current_phase_secret(
                    &caller,
                    DOMAIN,
                    actor.receiving_key(dev_idx),
                ) {
                    Ok(secret) => {
                        assert_eq!(
                            secret.expose_secret(),
                            self.current_secret.expose_secret(),
                            "opened secret must match active PhaseSecret"
                        );
                        self.last_result = 1;
                    }
                    Err(err) => self.last_result = Self::map_rule_error(err),
                }
            }
            other => panic!("unknown key-distribution action: {other}"),
        }
    }

    fn observation(&self, fixtures: &Fixtures) -> [i64; 11] {
        let authority = self.kernel.authority(DOMAIN).unwrap();
        let qualified = authority.qualified_key_distribution();
        let phase = match qualified {
            Some((dist_id, dist))
                if dist_id != fixtures.phase1_dist_id
                    && dist.phase > fixtures.phase1_kernel_phase =>
            {
                2
            }
            _ => 1,
        };
        let keys_active = i64::from(qualified.is_some());
        let mut member_mask = 0i64;
        for (idx, actor) in fixtures.actors.iter().enumerate() {
            if authority.member_role(actor.user).unwrap().is_some() {
                member_mask |= 1 << idx;
            }
        }
        let dev_masks = |user_idx: usize| -> (i64, i64) {
            let actor = &fixtures.actors[user_idx];
            let d0_id = actor.d0_device.device_id();
            let d1_id = actor.d1_device.device_id();
            let mut active = 0i64;
            let mut retired = 0i64;
            for (reg, is_retired) in self
                .kernel
                .identity(actor.user)
                .unwrap()
                .all_devices()
                .unwrap()
            {
                let bit = if reg.subject.device == d0_id {
                    1
                } else if reg.subject.device == d1_id {
                    2
                } else {
                    0
                };
                if is_retired {
                    retired |= bit;
                } else {
                    active |= bit;
                }
            }
            (active, retired)
        };
        let (active_a, retired_a) = dev_masks(1);
        let (active_b, _) = dev_masks(2);

        let (installed_mask, grant_mask) = if let Some((dist_id, _)) = qualified {
            let s0 = [0usize, 1].into_iter().any(|u| {
                authority
                    .installed_shard_index_for_user(dist_id, fixtures.actors[u].user)
                    .is_some()
            });
            let s1 = [2usize, 3].into_iter().any(|u| {
                authority
                    .installed_shard_index_for_user(dist_id, fixtures.actors[u].user)
                    .is_some()
            });
            let g_a = authority.has_phase_grant_for(fixtures.actors[1].subject(1), dist_id);
            let g_b = authority.has_phase_grant_for(fixtures.actors[2].subject(1), dist_id);
            (
                i64::from(s0) + 2 * i64::from(s1),
                i64::from(g_a) + 2 * i64::from(g_b),
            )
        } else {
            (0, 0)
        };

        let owner_caller = self
            .kernel
            .authenticate(fixtures.actors[0].subject(0), &fixtures.actors[0].d0_device)
            .unwrap();
        let stale_flag = i64::from(matches!(
            self.kernel.open_phase_secret_handle(&owner_caller, DOMAIN),
            Err(RuleError::StaleGeneration)
        ));

        [
            self.scenario,
            phase,
            keys_active,
            member_mask,
            active_a,
            active_b,
            retired_a,
            installed_mask,
            grant_mask,
            stale_flag,
            self.last_result,
        ]
    }
}

#[test]
#[ignore = "requires TLC key-distribution graph; run node verification/key-distribution/check.mjs"]
fn replays_tlc_key_distribution_graph() {
    let path = std::env::var_os("NOOSALT_KEY_DISTRIBUTION_TRACES")
        .expect("missing key-distribution trace artifact");
    let counts = trace_replay::replay::<_, 11>(path, Fixtures::new, |fixtures, trace| {
        let scenario = trace[0].event[1];
        let mut replay = fixtures.reset(scenario);
        for (index, step) in trace.iter().enumerate() {
            if index > 0 {
                replay.apply(fixtures, step.event);
            }
            assert_eq!(
                replay.observation(fixtures),
                step.observation,
                "TLC conformance mismatch at trace line {} (scenario {}, event {:?})",
                step.line,
                scenario,
                step.event,
            );
        }
    });
    assert!(counts.traces > 3 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} key-distribution transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
