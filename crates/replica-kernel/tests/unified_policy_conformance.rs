#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
#![cfg(not(target_arch = "wasm32"))]
#![forbid(unsafe_code)]

#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
#[path = "model/support.rs"]
mod support;

#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

use protocol_crypto::{
    DeviceSigner, DeviceSigningKey, DomainIndexKey, ManagementSigningKey, PhaseSecret,
    RecoveryMaterialBinding,
};
use protocol_types::control::ControlScope;
use protocol_types::seal::HistorySealIndex;
use protocol_types::*;
use replica_kernel::authority::{
    DomainChange, DomainGenesis, DomainProposal, DomainRecovery, Role,
};
use replica_kernel::files::{
    FileVersion, FileVersionProposal, OpenedResourceFact, ResourceFact, ResourceMetadata,
};
use replica_kernel::keys::{KeyDistribution, KeyDistributionPayload, PhaseSecretBinding};
use replica_kernel::{
    Appointment, ControlEvidence, ControlRecord, GrantAction, GrantAudience,
    HistoricalFileRecoveryInput, HistoricalPhaseMaterial, Kernel, PublicReadKeyMaterial, Request,
    RuleError, SignedGrantV1, SignedRequest, verify_historical_file_recovery,
};
use support::{Actor, DOMAIN, Entropy, PROFILE, content};

const GROUP_1: GroupId = GroupId::from_bytes([0x11; 32]);
const GROUP_2: GroupId = GroupId::from_bytes([0x22; 32]);
const FILE_G1: ResourceId = ResourceId::from_bytes([0x31; 32]);
const FILE_G2: ResourceId = ResourceId::from_bytes([0x32; 32]);
const FILE_AUTHOR_ONLY: ResourceId = ResourceId::from_bytes([0x33; 32]);
const FILE_EDITORS: ResourceId = ResourceId::from_bytes([0x34; 32]);
const FILE_A: ResourceId = ResourceId::from_bytes([0x35; 32]);
const FILE_B: ResourceId = ResourceId::from_bytes([0x36; 32]);
const WRITE_GRANT_ID: InvitationId = InvitationId::from_bytes([0x44; 32]);

fn test_index_key() -> DomainIndexKey {
    DomainIndexKey::from_bytes(DOMAIN, [0x31; 32])
}

struct DomainHarness {
    kernel: Kernel,
    owner: Actor,
    manager_key: ManagementSigningKey,
    genesis: DomainGenesis,
    head: DomainControlId,
    nonce_seq: u64,
    seed: u8,
}

impl DomainHarness {
    fn new(actors: &[&Actor], visibility: DomainVisibility) -> Self {
        let owner = Actor::new(10);
        let mut entropy = Entropy(0xf0);
        let mut kernel = Kernel::new(&mut entropy).unwrap();
        kernel.add_identity(owner.identity()).unwrap();
        for actor in actors {
            kernel.add_identity(actor.identity()).unwrap();
        }
        let manager_key =
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe0))
                .unwrap();
        let owner_ref = owner.reference(&kernel);
        let appointment = Appointment::new(0, owner.subject(), &manager_key).unwrap();
        let genesis = DomainGenesis::sign_with_visibility(
            DOMAIN,
            owner_ref,
            appointment,
            owner_ref,
            test_index_key().commitment(),
            visibility,
            IntentNonce::from_bytes([0; 32]),
            &owner.device,
        )
        .unwrap();
        kernel
            .create_domain(&owner.caller(&kernel), &genesis)
            .unwrap();
        let head = genesis.id();
        Self {
            kernel,
            owner,
            manager_key,
            genesis,
            head,
            nonce_seq: 1,
            seed: 1,
        }
    }

    fn next_nonce(&mut self) -> IntentNonce {
        let mut bytes = [0_u8; 32];
        bytes[..8].copy_from_slice(&self.nonce_seq.to_be_bytes());
        self.nonce_seq += 1;
        IntentNonce::from_bytes(bytes)
    }

    fn next_seed(&mut self) -> u8 {
        let seed = self.seed;
        self.seed = self.seed.wrapping_add(1).max(1);
        seed
    }

    fn current_seal(&self) -> HistorySealIndex {
        let caller = self.owner.caller(&self.kernel);
        self.kernel.current_seal_index(&caller, DOMAIN).unwrap()
    }

    fn build_record_with_seal(
        &mut self,
        change: DomainChange,
        seal: HistorySealIndex,
    ) -> (ControlRecord<DomainProposal>, HistorySealIndex) {
        let authority = self.kernel.authority(DOMAIN).unwrap();
        let owner_ref = self.owner.reference(&self.kernel);
        let request = Request {
            scope: ControlScope::Domain(DOMAIN),
            predecessor: self.head,
            term: authority.manager().map_or(0, |m| m.term),
            requester: owner_ref,
            nonce: self.next_nonce(),
            action: DomainProposal {
                change,
                seal: seal.commitment(),
            },
        };
        let record = ControlRecord::sign(
            SignedRequest::sign(request, &self.owner.device).unwrap(),
            owner_ref,
            &self.manager_key,
        )
        .unwrap();
        (record, seal)
    }

    fn observe_only(&mut self, change: DomainChange) -> Result<DomainControlId, RuleError> {
        let (record, _) = self.build_record_with_seal(change, HistorySealIndex::empty(DOMAIN));
        let id = self.kernel.observe_domain(DOMAIN, &record)?;
        self.head = id;
        Ok(id)
    }

    fn submit_settled_with_seal(
        &mut self,
        change: DomainChange,
        seal: HistorySealIndex,
    ) -> Result<(DomainControlId, ControlRecord<DomainProposal>), RuleError> {
        let (record, seal) = self.build_record_with_seal(change, seal);
        let id = self.kernel.observe_domain(DOMAIN, &record)?;
        self.kernel.finish_domain(DOMAIN, id, &seal)?;
        self.head = id;
        Ok((id, record))
    }

    fn submit_settled(
        &mut self,
        change: DomainChange,
    ) -> Result<(DomainControlId, ControlRecord<DomainProposal>), RuleError> {
        let seal = self.current_seal();
        self.submit_settled_with_seal(change, seal)
    }

    fn rotate_phase(
        &mut self,
    ) -> (
        DomainControlId,
        ControlRecord<DomainProposal>,
        PhaseSecret,
        PhaseSecretBinding,
        KeyDistribution,
    ) {
        let seed = self.next_seed();
        let nonce = self.next_nonce();
        let owner_caller = self.owner.caller(&self.kernel);
        let prepared = self
            .kernel
            .prepare_key_distribution(
                &owner_caller,
                DOMAIN,
                PROFILE,
                nonce,
                &test_index_key(),
                &mut Entropy(seed),
            )
            .unwrap();
        let secret = PhaseSecret::from_bytes(*prepared.secret().expose_secret());
        let distribution = prepared.distribution().clone();
        let (id, record) = self
            .submit_settled(DomainChange::RotateSecret {
                distribution: Box::new(distribution.clone()),
            })
            .unwrap();
        let source = self
            .kernel
            .historical_phase_secret_source(DOMAIN, id)
            .unwrap()
            .clone();
        (id, record, secret, source, distribution)
    }

    fn commit_file_with_grant(
        &mut self,
        actor: &Actor,
        resource: ResourceId,
        parents: Vec<FactId>,
        write_policy: Option<ResourceWritePolicy>,
        write_grant: Option<Box<SignedGrantV1>>,
    ) -> Result<OpenedResourceFact, RuleError> {
        let caller = actor.caller(&self.kernel);
        let seed = self.next_seed();
        let proposal = FileVersionProposal {
            target: ResourceRef {
                domain: DOMAIN,
                resource,
            },
            profile: PROFILE,
            parents: CanonicalSet::new(parents),
            version: FileVersion {
                content: content(ObjectId::from_bytes([seed; 32]), 0),
                adopted_from: None,
                write_policy,
            },
        };
        let plan = self
            .kernel
            .plan_file_version_with_grant(&caller, &proposal, write_grant)?;
        let secret = if self.kernel.authority(DOMAIN).unwrap().visibility()
            == DomainVisibility::PublicRead
        {
            self.kernel.open_public_read_phase_secret(
                &caller,
                DOMAIN,
                self.kernel.authority(DOMAIN).unwrap().current_control()?,
            )?
        } else {
            self.kernel
                .open_current_phase_secret(&caller, DOMAIN, &actor.receiving)?
        };
        let prepared = self.kernel.prepare_file_plan_admission(
            &caller,
            &plan,
            &secret,
            &actor.device,
            &mut Entropy(seed),
        )?;
        let fact = prepared.fact().clone();
        self.kernel.commit_admission(prepared)?;
        Ok(fact)
    }

    fn seal_file_fact(
        &mut self,
        actor: &Actor,
        resource: ResourceId,
        parents: Vec<FactId>,
        policy: DomainControlId,
        key_material: (&PhaseSecretBinding, &PhaseSecret),
        write_grant: Option<Box<SignedGrantV1>>,
    ) -> OpenedResourceFact {
        let seed = self.next_seed();
        let body = ResourceFact {
            domain: DOMAIN,
            resource,
            profile: PROFILE,
            author: actor.reference(&self.kernel),
            policy,
            parents: CanonicalSet::new(parents),
            metadata: ResourceMetadata::File(FileVersion {
                content: content(ObjectId::from_bytes([seed; 32]), 0),
                adopted_from: None,
                write_policy: None,
            }),
            write_grant,
        };
        OpenedResourceFact::seal(
            body,
            key_material.0,
            key_material.1,
            &actor.device,
            &mut Entropy(seed),
        )
        .unwrap()
    }
}

fn sign_write_grant(
    harness: &DomainHarness,
    issuer: &Actor,
    resource: ResourceId,
    grantee: &Actor,
    grant_id: InvitationId,
) -> SignedGrantV1 {
    let ticket_key = DeviceSigningKey::generate(&mut Entropy(0x7a)).unwrap();
    SignedGrantV1::sign_write_resource(
        grant_id,
        PROFILE,
        issuer.reference(&harness.kernel),
        *ticket_key.device_id().as_bytes(),
        None,
        DOMAIN,
        harness.genesis.id(),
        resource,
        grantee.user,
        &issuer.device,
    )
    .unwrap()
}

mod formal {
    use super::*;

    struct Fixtures {
        user_u: Actor,
        outsider: Actor,
    }

    impl Fixtures {
        fn new() -> Self {
            Self {
                user_u: Actor::new(20),
                outsider: Actor::new(30),
            }
        }

        fn reset(&self, scenario: i64) -> Replay {
            let user_u = Actor::new(20);
            let outsider = Actor::new(30);
            let visibility = if scenario == 0 {
                DomainVisibility::PublicRead
            } else {
                DomainVisibility::PrivateEncrypted
            };
            let mut harness = DomainHarness::new(&[&user_u, &outsider], visibility);

            match scenario {
                0 => {
                    let (_ctrl, _rec, secret, source, _) = harness.rotate_phase();
                    let owner_actor = Actor::new(10);
                    let file_a = harness
                        .commit_file_with_grant(
                            &owner_actor,
                            FILE_A,
                            vec![],
                            Some(ResourceWritePolicy::AuthorOnly),
                            None,
                        )
                        .unwrap()
                        .id();
                    Replay {
                        scenario,
                        harness,
                        phase1_secret: secret,
                        phase1_source: source,
                        file_g1_tip: file_a,
                        file_a_tip: file_a,
                        file_b_tip: file_a,
                        stale_g1_fact: None,
                        offline_g2_fact: None,
                        offline_author_only_fact: None,
                        offline_domain_editors_fact: None,
                        write_grant_a: None,
                        grant_control: None,
                        last_result: -1,
                    }
                }
                1 => {
                    let (_ctrl1, _rec1, secret, source, _) = harness.rotate_phase();
                    let owner_clone = Actor::new(10);
                    let admit_ticket = DeviceSigningKey::generate(&mut Entropy(0x7b)).unwrap();
                    let admit_grant = SignedGrantV1::sign(
                        InvitationId::from_bytes([0x45; 32]),
                        PROFILE,
                        owner_clone.reference(&harness.kernel),
                        *admit_ticket.device_id().as_bytes(),
                        None,
                        GrantAction::AdmitMember {
                            domain: DOMAIN,
                            domain_genesis: harness.genesis.id(),
                            space: None,
                            role: Role::Editor,
                            include_history: true,
                            audience: GrantAudience::Targeted(user_u.user),
                        },
                        &owner_clone.device,
                    )
                    .unwrap();
                    let pg_nonce = harness.next_nonce();
                    let pg_seed = harness.next_seed();
                    let owner_caller = owner_clone.caller(&harness.kernel);
                    let pg = harness
                        .kernel
                        .prepare_phase_access_grant(
                            &owner_caller,
                            DOMAIN,
                            user_u.user,
                            pg_nonce,
                            &secret,
                            &test_index_key(),
                            &mut Entropy(pg_seed),
                        )
                        .unwrap();
                    harness
                        .submit_settled_with_seal(
                            DomainChange::AdmitMemberWithGrant {
                                grant: Box::new(admit_grant),
                                user: user_u.user,
                                phase_grant: Some(Box::new(pg)),
                            },
                            HistorySealIndex::empty(DOMAIN),
                        )
                        .unwrap();
                    harness
                        .submit_settled_with_seal(
                            DomainChange::SetGroupMember {
                                group: GROUP_1,
                                user: user_u.user,
                                active: true,
                            },
                            HistorySealIndex::empty(DOMAIN),
                        )
                        .unwrap();
                    let (pre_remove_control, _) = harness
                        .submit_settled_with_seal(
                            DomainChange::SetGroupMember {
                                group: GROUP_2,
                                user: user_u.user,
                                active: true,
                            },
                            HistorySealIndex::empty(DOMAIN),
                        )
                        .unwrap();
                    let file_g1_tip = harness
                        .commit_file_with_grant(
                            &owner_clone,
                            FILE_G1,
                            vec![],
                            Some(ResourceWritePolicy::Group(GROUP_1)),
                            None,
                        )
                        .unwrap()
                        .id();
                    let file_g2_tip = harness
                        .commit_file_with_grant(
                            &owner_clone,
                            FILE_G2,
                            vec![],
                            Some(ResourceWritePolicy::Group(GROUP_2)),
                            None,
                        )
                        .unwrap()
                        .id();
                    let file_auth_tip = harness
                        .commit_file_with_grant(
                            &owner_clone,
                            FILE_AUTHOR_ONLY,
                            vec![],
                            Some(ResourceWritePolicy::AuthorOnly),
                            None,
                        )
                        .unwrap()
                        .id();
                    let file_editors_tip = harness
                        .commit_file_with_grant(
                            &owner_clone,
                            FILE_EDITORS,
                            vec![],
                            Some(ResourceWritePolicy::DomainEditors),
                            None,
                        )
                        .unwrap()
                        .id();

                    let stale_g1_fact = harness.seal_file_fact(
                        &user_u,
                        FILE_G1,
                        vec![file_g1_tip],
                        pre_remove_control,
                        (&source, &secret),
                        None,
                    );
                    let offline_g2_fact = harness.seal_file_fact(
                        &user_u,
                        FILE_G2,
                        vec![file_g2_tip],
                        pre_remove_control,
                        (&source, &secret),
                        None,
                    );
                    let offline_author_only_fact = harness.seal_file_fact(
                        &owner_clone,
                        FILE_AUTHOR_ONLY,
                        vec![file_auth_tip],
                        pre_remove_control,
                        (&source, &secret),
                        None,
                    );
                    let offline_domain_editors_fact = harness.seal_file_fact(
                        &user_u,
                        FILE_EDITORS,
                        vec![file_editors_tip],
                        pre_remove_control,
                        (&source, &secret),
                        None,
                    );

                    Replay {
                        scenario,
                        harness,
                        phase1_secret: secret,
                        phase1_source: source,
                        file_g1_tip,
                        file_a_tip: file_auth_tip,
                        file_b_tip: file_editors_tip,
                        stale_g1_fact: Some(stale_g1_fact),
                        offline_g2_fact: Some(offline_g2_fact),
                        offline_author_only_fact: Some(offline_author_only_fact),
                        offline_domain_editors_fact: Some(offline_domain_editors_fact),
                        write_grant_a: None,
                        grant_control: None,
                        last_result: -1,
                    }
                }
                2 => {
                    let (_ctrl, _rec, secret, source, _) = harness.rotate_phase();
                    let owner_clone = Actor::new(10);
                    let file_a_tip = harness
                        .commit_file_with_grant(
                            &owner_clone,
                            FILE_A,
                            vec![],
                            Some(ResourceWritePolicy::AuthorOnly),
                            None,
                        )
                        .unwrap()
                        .id();
                    let file_b_tip = harness
                        .commit_file_with_grant(
                            &owner_clone,
                            FILE_B,
                            vec![],
                            Some(ResourceWritePolicy::AuthorOnly),
                            None,
                        )
                        .unwrap()
                        .id();
                    let write_grant_a =
                        sign_write_grant(&harness, &owner_clone, FILE_A, &user_u, WRITE_GRANT_ID);
                    Replay {
                        scenario,
                        harness,
                        phase1_secret: secret,
                        phase1_source: source,
                        file_g1_tip: file_a_tip,
                        file_a_tip,
                        file_b_tip,
                        stale_g1_fact: None,
                        offline_g2_fact: None,
                        offline_author_only_fact: None,
                        offline_domain_editors_fact: None,
                        write_grant_a: Some(write_grant_a),
                        grant_control: None,
                        last_result: -1,
                    }
                }
                other => panic!("unexpected unified-policy scenario: {other}"),
            }
        }
    }

    struct Replay {
        scenario: i64,
        harness: DomainHarness,
        phase1_secret: PhaseSecret,
        phase1_source: PhaseSecretBinding,
        file_g1_tip: FactId,
        file_a_tip: FactId,
        file_b_tip: FactId,
        stale_g1_fact: Option<OpenedResourceFact>,
        offline_g2_fact: Option<OpenedResourceFact>,
        offline_author_only_fact: Option<OpenedResourceFact>,
        offline_domain_editors_fact: Option<OpenedResourceFact>,
        write_grant_a: Option<SignedGrantV1>,
        grant_control: Option<DomainControlId>,
        last_result: i64,
    }

    impl Replay {
        fn apply(&mut self, fixtures: &Fixtures, event: [i64; 4]) {
            match event[0] {
                1 => {
                    let who = if event[1] == 0 {
                        fixtures.outsider.user
                    } else {
                        fixtures.user_u.user
                    };
                    let authority = self.harness.kernel.authority(DOMAIN).unwrap();
                    self.last_result = match authority.can_read_content(who) {
                        Ok(()) => 1,
                        Err(RuleError::NotAuthorized) => 3,
                        Err(other) => panic!("unexpected can_read_content error: {other:?}"),
                    };
                }
                2 => {
                    match self.harness.submit_settled(DomainChange::SetMember {
                        user: fixtures.user_u.user,
                        role: Some(Role::Viewer),
                    }) {
                        Ok(_) => {
                            let (ctrl, _rec, secret, source, _) = self.harness.rotate_phase();
                            self.grant_control = Some(ctrl);
                            self.phase1_secret = secret;
                            self.phase1_source = source;
                            self.last_result = 1;
                        }
                        Err(RuleError::InvalidChange) => {
                            self.last_result = 2;
                        }
                        Err(other) => panic!("unexpected SetMemberViewer error: {other:?}"),
                    }
                }
                3 => {
                    self.harness
                        .submit_settled(DomainChange::SetGroupMember {
                            group: GROUP_1,
                            user: fixtures.user_u.user,
                            active: false,
                        })
                        .unwrap();
                    self.last_result = 1;
                }
                4 => {
                    self.harness
                        .submit_settled(DomainChange::SetGroupMember {
                            group: GROUP_1,
                            user: fixtures.user_u.user,
                            active: true,
                        })
                        .unwrap();
                    self.last_result = 1;
                }
                5 => {
                    let caller_u = fixtures.user_u.caller(&self.harness.kernel);
                    let res = if event[1] == 1 {
                        self.harness
                            .kernel
                            .prepare_admission(&caller_u, self.stale_g1_fact.as_ref().unwrap())
                    } else {
                        let policy = self
                            .harness
                            .kernel
                            .authority(DOMAIN)
                            .unwrap()
                            .current_control()
                            .unwrap();
                        let source = self.phase1_source.clone();
                        let secret = PhaseSecret::from_bytes(*self.phase1_secret.expose_secret());
                        let fact = self.harness.seal_file_fact(
                            &fixtures.user_u,
                            FILE_G1,
                            vec![self.file_g1_tip],
                            policy,
                            (&source, &secret),
                            None,
                        );
                        self.harness.kernel.prepare_admission(&caller_u, &fact)
                    };
                    self.last_result = match res {
                        Ok(_) => 1,
                        Err(RuleError::NotAuthorized) => 3,
                        Err(RuleError::ClosedPhase) => 4,
                        Err(other) => panic!("unexpected WriteGroupTarget error: {other:?}"),
                    };
                }
                6 => {
                    let res = match event[1] {
                        0 => {
                            let caller_u = fixtures.user_u.caller(&self.harness.kernel);
                            self.harness.kernel.prepare_admission(
                                &caller_u,
                                self.offline_g2_fact.as_ref().unwrap(),
                            )
                        }
                        1 => {
                            let caller_owner = self.harness.owner.caller(&self.harness.kernel);
                            if let Some(fact) = &self.offline_author_only_fact {
                                self.harness.kernel.prepare_admission(&caller_owner, fact)
                            } else {
                                let policy = self
                                    .harness
                                    .kernel
                                    .authority(DOMAIN)
                                    .unwrap()
                                    .current_control()
                                    .unwrap();
                                let source = self.phase1_source.clone();
                                let secret =
                                    PhaseSecret::from_bytes(*self.phase1_secret.expose_secret());
                                let owner_clone = Actor::new(10);
                                let fact = self.harness.seal_file_fact(
                                    &owner_clone,
                                    FILE_A,
                                    vec![self.file_a_tip],
                                    policy,
                                    (&source, &secret),
                                    None,
                                );
                                self.harness.kernel.prepare_admission(&caller_owner, &fact)
                            }
                        }
                        2 => {
                            let caller_u = fixtures.user_u.caller(&self.harness.kernel);
                            self.harness.kernel.prepare_admission(
                                &caller_u,
                                self.offline_domain_editors_fact.as_ref().unwrap(),
                            )
                        }
                        other => panic!("unexpected WriteOtherTarget kind: {other}"),
                    };
                    self.last_result = match res {
                        Ok(_) => 1,
                        Err(other) => panic!("unexpected WriteOtherTarget error: {other:?}"),
                    };
                }
                7 => {
                    let (resource, parent) = if event[1] == 0 {
                        (FILE_A, self.file_a_tip)
                    } else {
                        (FILE_B, self.file_b_tip)
                    };
                    let caller_u = fixtures.user_u.caller(&self.harness.kernel);
                    let policy = self.grant_control.unwrap();
                    let secret_u = self
                        .harness
                        .kernel
                        .open_current_phase_secret(&caller_u, DOMAIN, &fixtures.user_u.receiving)
                        .unwrap();
                    let source = self
                        .harness
                        .kernel
                        .historical_phase_secret_source(DOMAIN, policy)
                        .unwrap()
                        .clone();
                    let grant = self.write_grant_a.clone().map(Box::new);
                    let fact = self.harness.seal_file_fact(
                        &fixtures.user_u,
                        resource,
                        vec![parent],
                        policy,
                        (&source, &secret_u),
                        grant,
                    );
                    self.last_result = match self.harness.kernel.prepare_admission(&caller_u, &fact)
                    {
                        Ok(_) => 1,
                        Err(RuleError::WrongScope) if event[1] == 1 => 3,
                        Err(RuleError::NotAuthorized) if event[1] == 0 => 3,
                        Err(other) => panic!("unexpected UseWriteGrant error: {other:?}"),
                    };
                }
                8 => {
                    self.harness
                        .submit_settled(DomainChange::RevokeWriteGrant {
                            grant: WRITE_GRANT_ID,
                        })
                        .unwrap();
                    self.last_result = 1;
                }
                other => panic!("unknown unified-policy action: {other}"),
            }
        }

        fn observation(&self, fixtures: &Fixtures) -> [i64; 9] {
            let authority = self.harness.kernel.authority(DOMAIN).unwrap();
            let vis = match authority.visibility() {
                DomainVisibility::PrivateEncrypted => 0,
                DomainVisibility::PublicRead => 1,
            };
            let phase = i64::try_from(authority.current_phase().unwrap()).unwrap();
            let u_role = match authority.member_role(fixtures.user_u.user).unwrap() {
                None => 0,
                Some(Role::Viewer) => 1,
                Some(Role::Editor) => 2,
                Some(other) => panic!("unexpected u_role: {other:?}"),
            };
            let in_g1 = i64::from(
                authority
                    .is_group_member(GROUP_1, fixtures.user_u.user)
                    .unwrap(),
            );
            let (g1_epoch, _) = authority.group_epoch(GROUP_1).unwrap();
            let (g2_epoch, _) = authority.group_epoch(GROUP_2).unwrap();
            let grant_revoked =
                i64::from(authority.is_write_grant_revoked(WRITE_GRANT_ID).unwrap());
            [
                self.scenario,
                vis,
                phase,
                u_role,
                in_g1,
                i64::try_from(g1_epoch).unwrap(),
                i64::try_from(g2_epoch).unwrap(),
                grant_revoked,
                self.last_result,
            ]
        }
    }

    #[test]
    #[ignore = "requires TLC unified-policy graph; run node verification/unified-policy/check.mjs"]
    fn replays_tlc_unified_policy_graph() {
        let path = std::env::var_os("NOOSALT_UNIFIED_POLICY_TRACES")
            .expect("missing unified-policy trace artifact");
        let counts = trace_replay::replay::<_, 9>(path, Fixtures::new, |fixtures, trace| {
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
        assert!(counts.traces > 2 && counts.transitions > 0);
        println!(
            "Replayed {} TLC traces and {} unified-policy transitions on {} workers",
            counts.traces, counts.transitions, counts.workers
        );
    }
}

#[test]
fn public_read_non_member_key_opening_and_guards() {
    let editor = Actor::new(20);
    let outsider = Actor::new(30);
    let mut harness = DomainHarness::new(&[&editor, &outsider], DomainVisibility::PublicRead);
    harness
        .submit_settled(DomainChange::SetMember {
            user: editor.user,
            role: Some(Role::Editor),
        })
        .unwrap();
    let (ctrl1, _rec1, secret1, source1, dist1) = harness.rotate_phase();
    let owner_clone = Actor::new(10);
    let file_fact = harness
        .commit_file_with_grant(
            &owner_clone,
            FILE_A,
            vec![],
            Some(ResourceWritePolicy::AuthorOnly),
            None,
        )
        .unwrap();

    // Non-member opens phase secret & index key directly on PublicRead domain and opens file fact.
    let outsider_caller = outsider.caller(&harness.kernel);
    assert!(
        harness
            .kernel
            .authority(DOMAIN)
            .unwrap()
            .can_read_content(outsider.user)
            .is_ok()
    );
    let opened_secret = harness
        .kernel
        .open_public_read_phase_secret(&outsider_caller, DOMAIN, ctrl1)
        .unwrap();
    assert_eq!(opened_secret.expose_secret(), secret1.expose_secret());
    let opened_index = harness
        .kernel
        .open_public_read_domain_index(&outsider_caller, DOMAIN)
        .unwrap();
    assert_eq!(
        opened_index.expose_secret(),
        test_index_key().expose_secret()
    );
    let reopened =
        OpenedResourceFact::open(file_fact.original().clone(), &source1, &opened_secret).unwrap();
    assert_eq!(reopened.id(), file_fact.id());

    // Tampered PublicReadKeyMaterial must fail commitment / index binding verification.
    let expected_commitment = harness
        .kernel
        .authority(DOMAIN)
        .unwrap()
        .domain_index_binding()
        .commitment;
    let orig_mat = dist1.public_read_material().unwrap().clone();
    let mut bad_secret_mat = orig_mat.clone();
    bad_secret_mat.phase_secret[0] ^= 0xff;
    assert!(
        dist1
            .verify_public_read_material(&bad_secret_mat, expected_commitment)
            .is_err()
    );
    let mut bad_index_mat = orig_mat;
    bad_index_mat.index_key[0] ^= 0xff;
    assert!(
        dist1
            .verify_public_read_material(&bad_index_mat, expected_commitment)
            .is_err()
    );

    // Role::Viewer admission and prepare_phase_access_grant are rejected on PublicRead.
    assert_eq!(
        harness.observe_only(DomainChange::SetMember {
            user: outsider.user,
            role: Some(Role::Viewer),
        }),
        Err(RuleError::InvalidChange)
    );
    let owner_caller = harness.owner.caller(&harness.kernel);
    let pg_nonce = harness.next_nonce();
    assert_eq!(
        harness
            .kernel
            .prepare_phase_access_grant(
                &owner_caller,
                DOMAIN,
                editor.user,
                pg_nonce,
                &secret1,
                &test_index_key(),
                &mut Entropy(0x51),
            )
            .unwrap_err(),
        RuleError::InvalidChange
    );
}

#[test]
fn private_encrypted_rejects_public_read_payload_and_openers() {
    let mut harness = DomainHarness::new(&[], DomainVisibility::PrivateEncrypted);
    let (ctrl1, _rec1, secret1, _source1, _) = harness.rotate_phase();

    let owner_caller = harness.owner.caller(&harness.kernel);
    assert_eq!(
        harness
            .kernel
            .open_public_read_phase_secret(&owner_caller, DOMAIN, ctrl1)
            .err(),
        Some(RuleError::InvalidChange)
    );
    assert_eq!(
        harness
            .kernel
            .open_public_read_domain_index(&owner_caller, DOMAIN)
            .err(),
        Some(RuleError::InvalidChange)
    );

    // Manually synthesize a PublicRead KeyDistribution payload and submit to PrivateEncrypted domain.
    let zero_root = ObjectId::from_bytes([0; 32]);
    let nonce = harness.next_nonce();
    let context =
        KeyDistribution::context_for_parts(DOMAIN, ctrl1, 2, PROFILE, nonce, 0, 0, 0, zero_root);
    let material = PublicReadKeyMaterial {
        phase_secret: *secret1.expose_secret(),
        index_key: *test_index_key().expose_secret(),
    };
    let forged_public_dist = KeyDistribution {
        domain: DOMAIN,
        base: ctrl1,
        phase: 2,
        profile: PROFILE,
        nonce,
        member_count: 0,
        recipient_count: 0,
        shard_count: 0,
        plan_root: zero_root,
        shards_root: zero_root,
        commitment: secret1.commitment(&context),
        payload: KeyDistributionPayload::PublicRead(Box::new(material)),
    };
    assert!(
        harness
            .observe_only(DomainChange::RotateSecret {
                distribution: Box::new(forged_public_dist),
            })
            .is_err()
    );
}

#[test]
fn domain_recovery_intersects_groups_and_unions_revoked_write_grants() {
    let editor_a = Actor::new(20);
    let editor_b = Actor::new(30);
    let mut harness =
        DomainHarness::new(&[&editor_a, &editor_b], DomainVisibility::PrivateEncrypted);
    harness
        .submit_settled(DomainChange::SetMember {
            user: editor_a.user,
            role: Some(Role::Editor),
        })
        .unwrap();
    harness
        .submit_settled(DomainChange::SetMember {
            user: editor_b.user,
            role: Some(Role::Editor),
        })
        .unwrap();
    harness
        .submit_settled(DomainChange::SetGroupMember {
            group: GROUP_1,
            user: editor_a.user,
            active: true,
        })
        .unwrap();
    harness
        .submit_settled(DomainChange::SetGroupMember {
            group: GROUP_1,
            user: editor_b.user,
            active: true,
        })
        .unwrap();
    let (base_ctrl, _) = harness
        .submit_settled(DomainChange::SetGroupMember {
            group: GROUP_2,
            user: editor_a.user,
            active: true,
        })
        .unwrap();

    // Unsealed pending branch removes editor_a from GROUP_1 and revokes WRITE_GRANT_ID.
    harness
        .observe_only(DomainChange::SetGroupMember {
            group: GROUP_1,
            user: editor_a.user,
            active: false,
        })
        .unwrap();
    let pending_head = harness
        .observe_only(DomainChange::RevokeWriteGrant {
            grant: WRITE_GRANT_ID,
        })
        .unwrap();

    // Recover selecting pre-removal base_ctrl; removal, group epoch barrier, and grant revocation must hold!
    let new_manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xee)).unwrap();
    let recovery = DomainRecovery::sign(
        DomainRecovery {
            domain: DOMAIN,
            owner: harness.owner.user,
            parents: CanonicalSet::new(vec![pending_head]),
            selected: base_ctrl,
            manager: Appointment::new(10, harness.owner.subject(), &new_manager).unwrap(),
            host: harness.owner.reference(&harness.kernel),
            nonce: harness.next_nonce(),
            signature: Ed25519Signature::from_bytes([0; 64]),
        },
        &harness.owner.root,
    )
    .unwrap();
    harness.kernel.recover_domain(&recovery).unwrap();

    let authority = harness.kernel.authority(DOMAIN).unwrap();
    assert!(!authority.is_group_member(GROUP_1, editor_a.user).unwrap());
    assert!(authority.is_group_member(GROUP_1, editor_b.user).unwrap());
    assert!(authority.is_group_member(GROUP_2, editor_a.user).unwrap());
    assert!(authority.group_epoch(GROUP_1).unwrap().0 >= 1);
    assert_eq!(
        authority.check_group_write_barrier(GROUP_1, base_ctrl),
        Err(RuleError::ClosedPhase)
    );
    assert!(authority.is_write_grant_revoked(WRITE_GRANT_ID).unwrap());
}

#[test]
fn check_prepared_admission_catches_midflight_group_and_write_grant_revocation() {
    let editor = Actor::new(20);
    let viewer = Actor::new(30);
    let mut harness = DomainHarness::new(&[&editor, &viewer], DomainVisibility::PrivateEncrypted);
    harness
        .submit_settled(DomainChange::SetMember {
            user: editor.user,
            role: Some(Role::Editor),
        })
        .unwrap();
    harness
        .submit_settled(DomainChange::SetMember {
            user: viewer.user,
            role: Some(Role::Viewer),
        })
        .unwrap();
    harness
        .submit_settled(DomainChange::SetGroupMember {
            group: GROUP_1,
            user: editor.user,
            active: true,
        })
        .unwrap();
    let (_ctrl1, _, _, _, _) = harness.rotate_phase();

    let owner_clone = Actor::new(10);
    let file_g1_0 = harness
        .commit_file_with_grant(
            &owner_clone,
            FILE_G1,
            vec![],
            Some(ResourceWritePolicy::Group(GROUP_1)),
            None,
        )
        .unwrap();
    let file_a_0 = harness
        .commit_file_with_grant(
            &owner_clone,
            FILE_A,
            vec![],
            Some(ResourceWritePolicy::AuthorOnly),
            None,
        )
        .unwrap();

    let write_grant = sign_write_grant(&harness, &owner_clone, FILE_A, &viewer, WRITE_GRANT_ID);

    // Editor prepares write to FILE_G1 while in GROUP_1.
    let editor_caller = editor.caller(&harness.kernel);
    let group_proposal = FileVersionProposal {
        target: ResourceRef {
            domain: DOMAIN,
            resource: FILE_G1,
        },
        profile: PROFILE,
        parents: CanonicalSet::new(vec![file_g1_0.id()]),
        version: FileVersion {
            content: content(ObjectId::from_bytes([0x61; 32]), 0),
            adopted_from: None,
            write_policy: None,
        },
    };
    let group_plan = harness
        .kernel
        .plan_file_version(&editor_caller, &group_proposal)
        .unwrap();
    let editor_secret = harness
        .kernel
        .open_current_phase_secret(&editor_caller, DOMAIN, &editor.receiving)
        .unwrap();
    let prepared_group = harness
        .kernel
        .prepare_file_plan_admission(
            &editor_caller,
            &group_plan,
            &editor_secret,
            &editor.device,
            &mut Entropy(0x62),
        )
        .unwrap();
    assert!(
        harness
            .kernel
            .check_prepared_admission(&prepared_group)
            .is_ok()
    );

    // Viewer prepares delegated write to FILE_A while grant is active.
    let viewer_caller = viewer.caller(&harness.kernel);
    let grant_proposal = FileVersionProposal {
        target: ResourceRef {
            domain: DOMAIN,
            resource: FILE_A,
        },
        profile: PROFILE,
        parents: CanonicalSet::new(vec![file_a_0.id()]),
        version: FileVersion {
            content: content(ObjectId::from_bytes([0x63; 32]), 0),
            adopted_from: None,
            write_policy: None,
        },
    };
    let grant_plan = harness
        .kernel
        .plan_file_version_with_grant(&viewer_caller, &grant_proposal, Some(Box::new(write_grant)))
        .unwrap();
    let viewer_secret = harness
        .kernel
        .open_current_phase_secret(&viewer_caller, DOMAIN, &viewer.receiving)
        .unwrap();
    let prepared_grant = harness
        .kernel
        .prepare_file_plan_admission(
            &viewer_caller,
            &grant_plan,
            &viewer_secret,
            &viewer.device,
            &mut Entropy(0x64),
        )
        .unwrap();
    assert!(
        harness
            .kernel
            .check_prepared_admission(&prepared_grant)
            .is_ok()
    );

    // Mid-flight removal from GROUP_1 invalidates existing PreparedAdmission (StaleGeneration)
    // and triggers ClosedPhase on re-preparation even after editor is re-added to GROUP_1.
    harness
        .submit_settled(DomainChange::SetGroupMember {
            group: GROUP_1,
            user: editor.user,
            active: false,
        })
        .unwrap();
    assert_eq!(
        harness.kernel.check_prepared_admission(&prepared_group),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(
        harness
            .kernel
            .prepare_admission(&editor_caller, prepared_group.fact())
            .err(),
        Some(RuleError::ClosedPhase)
    );
    harness
        .submit_settled(DomainChange::SetGroupMember {
            group: GROUP_1,
            user: editor.user,
            active: true,
        })
        .unwrap();
    assert_eq!(
        harness
            .kernel
            .prepare_admission(&editor_caller, prepared_group.fact())
            .err(),
        Some(RuleError::ClosedPhase)
    );

    // Mid-flight RevokeWriteGrant rejects both PreparedAdmission (StaleGeneration) and re-admission (NotAuthorized).
    harness
        .submit_settled(DomainChange::RevokeWriteGrant {
            grant: WRITE_GRANT_ID,
        })
        .unwrap();
    assert_eq!(
        harness.kernel.check_prepared_admission(&prepared_grant),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(
        harness
            .kernel
            .prepare_admission(&viewer_caller, prepared_grant.fact())
            .err(),
        Some(RuleError::NotAuthorized)
    );
}

#[test]
fn viewer_write_grant_and_cold_historical_recovery_after_revocation() {
    let editor = Actor::new(20);
    let viewer = Actor::new(30);
    let mut harness = DomainHarness::new(&[&editor, &viewer], DomainVisibility::PrivateEncrypted);
    let mut controls = vec![
        ControlEvidence::UserGenesis(Box::new(harness.owner.genesis.clone())),
        ControlEvidence::UserGenesis(Box::new(editor.genesis.clone())),
        ControlEvidence::UserGenesis(Box::new(viewer.genesis.clone())),
        ControlEvidence::DomainGenesis(Box::new(harness.genesis.clone())),
    ];

    for change in [
        DomainChange::SetMember {
            user: editor.user,
            role: Some(Role::Editor),
        },
        DomainChange::SetMember {
            user: viewer.user,
            role: Some(Role::Viewer),
        },
        DomainChange::SetGroupMember {
            group: GROUP_1,
            user: editor.user,
            active: true,
        },
    ] {
        let (_, rec) = harness
            .submit_settled_with_seal(change, HistorySealIndex::empty(DOMAIN))
            .unwrap();
        controls.push(ControlEvidence::DomainControl(Box::new(rec)));
    }
    let (_ctrl1, rot1_rec, secret1, binding1, _) = harness.rotate_phase();
    controls.push(ControlEvidence::DomainControl(Box::new(rot1_rec)));

    let owner_clone = Actor::new(10);
    let file_a_0 = harness
        .commit_file_with_grant(
            &owner_clone,
            FILE_A,
            vec![],
            Some(ResourceWritePolicy::AuthorOnly),
            None,
        )
        .unwrap();
    let file_b_0 = harness
        .commit_file_with_grant(
            &owner_clone,
            FILE_B,
            vec![],
            Some(ResourceWritePolicy::AuthorOnly),
            None,
        )
        .unwrap();
    let file_g1_0 = harness
        .commit_file_with_grant(
            &owner_clone,
            FILE_G1,
            vec![],
            Some(ResourceWritePolicy::Group(GROUP_1)),
            None,
        )
        .unwrap();

    let write_grant = sign_write_grant(&harness, &owner_clone, FILE_A, &viewer, WRITE_GRANT_ID);

    // Viewer cannot write ungranted FILE_B even with grant for FILE_A.
    let viewer_caller = viewer.caller(&harness.kernel);
    let bad_prop = FileVersionProposal {
        target: ResourceRef {
            domain: DOMAIN,
            resource: FILE_B,
        },
        profile: PROFILE,
        parents: CanonicalSet::new(vec![file_b_0.id()]),
        version: FileVersion {
            content: content(ObjectId::from_bytes([0x71; 32]), 0),
            adopted_from: None,
            write_policy: None,
        },
    };
    assert_eq!(
        harness
            .kernel
            .plan_file_version_with_grant(
                &viewer_caller,
                &bad_prop,
                Some(Box::new(write_grant.clone())),
            )
            .err(),
        Some(RuleError::WrongScope)
    );

    // Viewer commits FILE_A version using WriteResource grant; Editor commits FILE_G1 version using GROUP_1.
    let file_a_1 = harness
        .commit_file_with_grant(
            &viewer,
            FILE_A,
            vec![file_a_0.id()],
            None,
            Some(Box::new(write_grant)),
        )
        .unwrap();
    let file_g1_1 = harness
        .commit_file_with_grant(&editor, FILE_G1, vec![file_g1_0.id()], None, None)
        .unwrap();

    // Subsequent control revokes the write grant, removes editor from GROUP_1, and rotates to phase 2 sealing phase 1 facts.
    for change in [
        DomainChange::RevokeWriteGrant {
            grant: WRITE_GRANT_ID,
        },
        DomainChange::SetGroupMember {
            group: GROUP_1,
            user: editor.user,
            active: false,
        },
    ] {
        let (_, rec) = harness
            .submit_settled_with_seal(change, HistorySealIndex::empty(DOMAIN))
            .unwrap();
        controls.push(ControlEvidence::DomainControl(Box::new(rec)));
    }
    let phase1_seal = harness.current_seal();
    let (rot2_id, rot2_rec, _secret2, _binding2, _) = harness.rotate_phase();
    controls.push(ControlEvidence::DomainControl(Box::new(rot2_rec)));

    let index_binding = harness
        .kernel
        .authority(DOMAIN)
        .unwrap()
        .domain_index_binding()
        .clone();
    let key = test_index_key();
    let owner_binding = RecoveryMaterialBinding {
        user: harness.owner.user,
        profile: support::IDENTITY_PROFILE,
        public_key: harness.owner.root.recovery_public_key(),
    };
    let phases = [HistoricalPhaseMaterial {
        binding: &binding1,
        secret: &secret1,
    }];

    // Cold historical verification of viewer's pre-revocation WriteResource fact.
    let mut file_a_facts = vec![file_a_0.original().clone(), file_a_1.original().clone()];
    file_a_facts.sort_by_key(|f| f.id());
    let receipt_a = verify_historical_file_recovery(HistoricalFileRecoveryInput {
        binding: owner_binding,
        target: ResourceRef {
            domain: DOMAIN,
            resource: FILE_A,
        },
        version: file_a_1.id(),
        settled_policy: rot2_id,
        reader_policy: rot2_id,
        index_binding: &index_binding,
        index: &key,
        phases: &phases,
        controls: &controls,
        seal_proofs: &[(rot2_id, phase1_seal.prove(FILE_A))],
        content_facts: &file_a_facts,
        seal_facts: &[],
    })
    .unwrap();
    assert_eq!(receipt_a.version(), file_a_1.id());

    // Cold historical verification of editor's pre-removal Group fact.
    let mut file_g1_facts = vec![file_g1_0.original().clone(), file_g1_1.original().clone()];
    file_g1_facts.sort_by_key(|f| f.id());
    let receipt_g1 = verify_historical_file_recovery(HistoricalFileRecoveryInput {
        binding: owner_binding,
        target: ResourceRef {
            domain: DOMAIN,
            resource: FILE_G1,
        },
        version: file_g1_1.id(),
        settled_policy: rot2_id,
        reader_policy: rot2_id,
        index_binding: &index_binding,
        index: &key,
        phases: &phases,
        controls: &controls,
        seal_proofs: &[(rot2_id, phase1_seal.prove(FILE_G1))],
        content_facts: &file_g1_facts,
        seal_facts: &[],
    })
    .unwrap();
    assert_eq!(receipt_g1.version(), file_g1_1.id());
}
