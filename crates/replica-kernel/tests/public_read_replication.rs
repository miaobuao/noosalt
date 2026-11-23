#![forbid(unsafe_code)]

#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
#[path = "model/support.rs"]
mod support;

use protocol_crypto::{DeviceSigner, DeviceSigningKey, DomainIndexKey, PhaseSecret};
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
use replica_kernel::files::{FileVersion, FileVersionProposal, OpenedResourceFact};
use replica_kernel::keys::{KeyDistribution, PhaseSecretBinding};
use replica_kernel::{
    Appointment, ControlRecord, GrantAction, GrantAudience, Kernel, Request, RuleError,
    SignedGrantV1, SignedRequest,
};
use support::{Actor, DOMAIN, Entropy, PROFILE, content};

const GROUP_1: GroupId = GroupId::from_bytes([0x51; 32]);
const GROUP_2: GroupId = GroupId::from_bytes([0x52; 32]);
const FILE_G1: ResourceId = ResourceId::from_bytes([0x61; 32]);
const FILE_G2: ResourceId = ResourceId::from_bytes([0x62; 32]);
const FILE_AUTH: ResourceId = ResourceId::from_bytes([0x63; 32]);
const FILE_DELEGATED: ResourceId = ResourceId::from_bytes([0x64; 32]);
const FILE_OTHER: ResourceId = ResourceId::from_bytes([0x65; 32]);
const GRANT_ID: InvitationId = InvitationId::from_bytes([0x77; 32]);

fn index_key() -> DomainIndexKey {
    DomainIndexKey::from_bytes(DOMAIN, [0x41; 32])
}

struct Harness {
    kernel: Kernel,
    owner: Actor,
    manager_key: protocol_crypto::ManagementSigningKey,
    genesis: DomainGenesis,
    head: DomainControlId,
    nonce_seq: u64,
    seed: u8,
}

impl Harness {
    fn new(actors: &[&Actor], visibility: DomainVisibility) -> Self {
        let owner = Actor::new(11);
        let mut entropy = Entropy(0xa0);
        let mut kernel = Kernel::new(&mut entropy).unwrap();
        kernel.add_identity(owner.identity()).unwrap();
        for actor in actors {
            kernel.add_identity(actor.identity()).unwrap();
        }
        let manager_key = protocol_crypto::ManagementSigningKey::generate(
            ControlScope::Domain(DOMAIN),
            &mut Entropy(0xb0),
        )
        .unwrap();
        let owner_ref = owner.reference(&kernel);
        let appointment = Appointment::new(0, owner.subject(), &manager_key).unwrap();
        let genesis = DomainGenesis::sign_with_visibility(
            DOMAIN,
            owner_ref,
            appointment,
            owner_ref,
            index_key().commitment(),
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

    fn submit_settled(
        &mut self,
        change: DomainChange,
    ) -> Result<(DomainControlId, ControlRecord<DomainProposal>), RuleError> {
        let authority = self.kernel.authority(DOMAIN).unwrap();
        let owner_ref = self.owner.reference(&self.kernel);
        let seal = self
            .kernel
            .current_seal_index(&self.owner.caller(&self.kernel), DOMAIN)
            .unwrap();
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
        let id = self.kernel.observe_domain(DOMAIN, &record)?;
        self.kernel.finish_domain(DOMAIN, id, &seal)?;
        self.head = id;
        Ok((id, record))
    }

    fn rotate_phase(&mut self) -> (DomainControlId, PhaseSecret, PhaseSecretBinding) {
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
                &index_key(),
                &mut Entropy(seed),
            )
            .unwrap();
        let secret = PhaseSecret::from_bytes(*prepared.secret().expose_secret());
        let distribution: KeyDistribution = prepared.distribution().clone();
        let (id, _) = self
            .submit_settled(DomainChange::RotateSecret {
                distribution: Box::new(distribution),
            })
            .unwrap();
        let source = self
            .kernel
            .historical_phase_secret_source(DOMAIN, id)
            .unwrap()
            .clone();
        (id, secret, source)
    }

    fn commit_file(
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
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn public_read_rejects_viewer_unseals_phase_and_blocks_private_queries() {
    let viewer = Actor::new(22);
    let outsider = Actor::new(33);
    let mut pub_harness = Harness::new(&[&viewer, &outsider], DomainVisibility::PublicRead);
    let (_phase_ctrl, secret, _binding) = pub_harness.rotate_phase();

    assert!(
        pub_harness
            .submit_settled(DomainChange::SetMember {
                user: viewer.user,
                role: Some(Role::Viewer),
            })
            .is_err()
    );

    let ticket = DeviceSigningKey::generate(&mut Entropy(0x90)).unwrap();
    let bad_grant = SignedGrantV1::sign(
        InvitationId::from_bytes([0x21; 32]),
        PROFILE,
        pub_harness.owner.reference(&pub_harness.kernel),
        *ticket.device_id().as_bytes(),
        None,
        GrantAction::AdmitMember {
            domain: DOMAIN,
            domain_genesis: pub_harness.genesis.id(),
            space: None,
            role: Role::Viewer,
            include_history: true,
            audience: GrantAudience::Targeted(viewer.user),
        },
        &pub_harness.owner.device,
    )
    .unwrap();
    assert!(
        pub_harness
            .submit_settled(DomainChange::AdmitMemberWithGrant {
                grant: Box::new(bad_grant),
                user: viewer.user,
                phase_grant: None,
            })
            .is_err()
    );

    let owner = Actor::new(11);
    let fact = pub_harness
        .commit_file(
            &owner,
            FILE_G1,
            vec![],
            Some(ResourceWritePolicy::AuthorOnly),
            None,
        )
        .unwrap();

    // Uninvited outsider can unseal public phase material and read published facts/inventory.
    let authority = pub_harness.kernel.check_public_read_domain(DOMAIN).unwrap();
    assert_eq!(authority.visibility(), DomainVisibility::PublicRead);
    assert_eq!(
        pub_harness.kernel.public_read_profile(DOMAIN).unwrap(),
        PROFILE
    );
    let owner_caller = owner.caller(&pub_harness.kernel);
    let evidence = pub_harness
        .kernel
        .phase_material_evidence(&owner_caller, DOMAIN)
        .unwrap();
    assert_eq!(
        evidence
            .open_public_read()
            .unwrap()
            .unwrap()
            .expose_secret(),
        secret.expose_secret()
    );
    let outsider_caller = outsider.caller(&pub_harness.kernel);
    let unsealed_outsider = pub_harness
        .kernel
        .open_public_read_phase_secret(
            &outsider_caller,
            DOMAIN,
            authority.current_control().unwrap(),
        )
        .unwrap();
    assert_eq!(unsealed_outsider.expose_secret(), secret.expose_secret());

    let target = ResourceRef {
        domain: DOMAIN,
        resource: FILE_G1,
    };
    let catalog = pub_harness
        .kernel
        .public_read_domain_catalog_page(DOMAIN, None, 32, &|_| Vec::new())
        .unwrap();
    assert_eq!(catalog.resources.len(), 1);
    assert_eq!(catalog.resources[0].resource, FILE_G1);
    let inv = pub_harness
        .kernel
        .public_read_resource_inventory(target, ResourceKind::File, &[])
        .unwrap();
    assert_eq!(inv.as_slice(), &[fact.id()]);
    let content_ref = pub_harness
        .kernel
        .public_read_file_content(target, fact.id(), &[])
        .unwrap();
    assert!(content_ref.root().binding().object_id != ObjectId::from_bytes([0; 32]));

    // PrivateEncrypted refuses all public_read_* kernel queries.
    let priv_harness = Harness::new(&[&outsider], DomainVisibility::PrivateEncrypted);
    assert_eq!(
        priv_harness.kernel.check_public_read_domain(DOMAIN).err(),
        Some(RuleError::NotAuthorized)
    );
    assert_eq!(
        priv_harness
            .kernel
            .public_read_domain_control_head(DOMAIN)
            .err(),
        Some(RuleError::NotAuthorized)
    );
    assert_eq!(
        priv_harness
            .kernel
            .public_read_domain_catalog_page(DOMAIN, None, 32, &|_| Vec::new())
            .err(),
        Some(RuleError::NotAuthorized)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn group_revocation_and_write_grant_revocation_preserve_phase_and_unaffected_writers() {
    let editor = Actor::new(22);
    let other_editor = Actor::new(33);
    let viewer = Actor::new(44);
    let mut harness = Harness::new(
        &[&editor, &other_editor, &viewer],
        DomainVisibility::PrivateEncrypted,
    );
    harness.rotate_phase();
    for (user, role) in [
        (editor.user, Role::Editor),
        (other_editor.user, Role::Editor),
        (viewer.user, Role::Viewer),
    ] {
        harness
            .submit_settled(DomainChange::SetMember {
                user,
                role: Some(role),
            })
            .unwrap();
    }
    harness.rotate_phase();

    for (group, user) in [(GROUP_1, editor.user), (GROUP_2, other_editor.user)] {
        harness
            .submit_settled(DomainChange::SetGroupMember {
                group,
                user,
                active: true,
            })
            .unwrap();
    }
    let owner = Actor::new(11);
    let g1_tip = harness
        .commit_file(
            &owner,
            FILE_G1,
            vec![],
            Some(ResourceWritePolicy::Group(GROUP_1)),
            None,
        )
        .unwrap()
        .id();
    let g2_tip = harness
        .commit_file(
            &other_editor,
            FILE_G2,
            vec![],
            Some(ResourceWritePolicy::Group(GROUP_2)),
            None,
        )
        .unwrap()
        .id();
    let auth_tip = harness
        .commit_file(
            &other_editor,
            FILE_AUTH,
            vec![],
            Some(ResourceWritePolicy::AuthorOnly),
            None,
        )
        .unwrap()
        .id();
    let delegated_tip = harness
        .commit_file(
            &owner,
            FILE_DELEGATED,
            vec![],
            Some(ResourceWritePolicy::DomainEditors),
            None,
        )
        .unwrap()
        .id();
    let other_tip = harness
        .commit_file(
            &owner,
            FILE_OTHER,
            vec![],
            Some(ResourceWritePolicy::DomainEditors),
            None,
        )
        .unwrap()
        .id();

    let ticket = DeviceSigningKey::generate(&mut Entropy(0x91)).unwrap();
    let grant = SignedGrantV1::sign_write_resource(
        GRANT_ID,
        PROFILE,
        owner.reference(&harness.kernel),
        *ticket.device_id().as_bytes(),
        None,
        DOMAIN,
        harness.genesis.id(),
        FILE_DELEGATED,
        viewer.user,
        &owner.device,
    )
    .unwrap();

    // Viewer cannot use grant on a different resource.
    assert_eq!(
        harness
            .commit_file(
                &viewer,
                FILE_OTHER,
                vec![other_tip],
                None,
                Some(Box::new(grant.clone())),
            )
            .err(),
        Some(RuleError::WrongScope)
    );
    // Viewer succeeds with delegated grant on exact resource.
    let delegated_v2 = harness
        .commit_file(
            &viewer,
            FILE_DELEGATED,
            vec![delegated_tip],
            None,
            Some(Box::new(grant.clone())),
        )
        .unwrap()
        .id();

    let phase_before = harness
        .kernel
        .authority(DOMAIN)
        .unwrap()
        .qualified_phase()
        .unwrap();

    // Revoke editor from GROUP_1 and revoke viewer's WriteResource grant.
    harness
        .submit_settled(DomainChange::SetGroupMember {
            group: GROUP_1,
            user: editor.user,
            active: false,
        })
        .unwrap();
    harness
        .submit_settled(DomainChange::RevokeWriteGrant { grant: GRANT_ID })
        .unwrap();

    // Zero global phase rotation occurred.
    assert_eq!(
        harness
            .kernel
            .authority(DOMAIN)
            .unwrap()
            .qualified_phase()
            .unwrap(),
        phase_before
    );
    assert!(
        harness
            .kernel
            .authority(DOMAIN)
            .unwrap()
            .revoked_write_grants()
            .unwrap()
            .contains(&GRANT_ID)
    );

    // Revoked writers are blocked.
    assert_eq!(
        harness
            .commit_file(&editor, FILE_G1, vec![g1_tip], None, None)
            .err(),
        Some(RuleError::NotAuthorized)
    );
    assert_eq!(
        harness
            .commit_file(
                &viewer,
                FILE_DELEGATED,
                vec![delegated_v2],
                None,
                Some(Box::new(grant))
            )
            .err(),
        Some(RuleError::NotAuthorized)
    );

    // Unaffected writers on Group(GROUP_2) and AuthorOnly continue without interruption.
    assert!(
        harness
            .commit_file(&other_editor, FILE_G2, vec![g2_tip], None, None)
            .is_ok()
    );
    assert!(
        harness
            .commit_file(&other_editor, FILE_AUTH, vec![auth_tip], None, None)
            .is_ok()
    );
}
