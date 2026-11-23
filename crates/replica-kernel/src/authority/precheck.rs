use super::*;

impl Authority {
    pub(crate) fn clone_snapshot(&self) -> Self {
        Self {
            domain: self.domain,
            visibility: self.visibility,
            index: self.index.clone(),
            journal: self.journal.clone_snapshot(),
            domain_control: crate::lifetime::Lifetime::default(),
            participants: self.participants.clone(),
            pending: self.pending.clone(),
            non_empty_seals: self.non_empty_seals.clone(),
            selected_history: self.selected_history.clone(),
            history_grants: self.history_grants.clone(),
            history_readers: self.history_readers.clone(),
            phase_grants: self.phase_grants.clone(),
            phase_grant_readers: self.phase_grant_readers.clone(),
            key_sources: self.key_sources.clone(),
            known_grants: self.known_grants.clone(),
            confirmations: self.confirmations.clone(),
            management_suspended: self.management_suspended,
        }
    }

    /// Stateless structural and cryptographic precheck of a bootstrap domain
    /// genesis against its explicitly approved domain and genesis hash.
    pub fn precheck_genesis(
        genesis: &DomainGenesis,
        expected_domain: AccessDomainId,
        expected_genesis: DomainControlId,
    ) -> Result<(), RuleError> {
        if genesis.domain != expected_domain || genesis.id() != expected_genesis {
            return Err(RuleError::WrongScope);
        }
        if genesis.owner.subject.user != genesis.host.subject.user
            || genesis.manager.host != genesis.host.subject
        {
            return Err(RuleError::WrongSubject);
        }
        genesis
            .manager
            .verify(ControlScope::Domain(expected_domain), 0)?;
        verify_ed25519_signature(
            genesis.owner.subject.device.as_bytes(),
            SigningDomain::DomainRequest,
            &genesis.body_bytes(),
            &genesis.signature,
        )?;
        Ok(())
    }

    /// Stateless structural and requester-signature precheck for a queued
    /// domain control before missing domain or identity ancestors arrive.
    pub fn precheck_control(
        record: &ControlRecord<DomainProposal>,
        expected_domain: AccessDomainId,
    ) -> Result<(), RuleError> {
        let request = &record.request.body;
        if request.scope != ControlScope::Domain(expected_domain) {
            return Err(RuleError::WrongScope);
        }
        record.request.verify()?;
        match &request.action.change {
            DomainChange::Seal => {
                if request.action.seal.is_empty(expected_domain) {
                    return Err(RuleError::NotAuthorized);
                }
            }
            DomainChange::SetMember { role, .. } => {
                if *role == Some(Role::Owner) {
                    return Err(RuleError::InvalidChange);
                }
            }
            DomainChange::Handoff { manager, host } => {
                if manager.term == 0 {
                    return Err(RuleError::WrongTerm);
                }
                manager.verify(ControlScope::Domain(expected_domain), manager.term)?;
                if manager.host != host.subject {
                    return Err(RuleError::WrongSubject);
                }
            }
            DomainChange::TransferOwnership { to, manager, host } => {
                if *to == request.requester.subject.user || host.subject.user != *to {
                    return Err(RuleError::NotAuthorized);
                }
                if manager.term == 0 {
                    return Err(RuleError::WrongTerm);
                }
                manager.verify(ControlScope::Domain(expected_domain), manager.term)?;
                if manager.host != host.subject {
                    return Err(RuleError::WrongSubject);
                }
            }
            DomainChange::RotateSecret { distribution } => {
                if distribution.domain != expected_domain
                    || distribution.base != request.predecessor
                    || distribution.phase == 0
                {
                    return Err(RuleError::WrongScope);
                }
                match &distribution.payload {
                    KeyDistributionPayload::Inline(shard) => {
                        if distribution.member_count == 0
                            || distribution.shard_count == 0
                            || distribution.member_count < distribution.shard_count
                        {
                            return Err(RuleError::WrongScope);
                        }
                        if distribution.shard_count != 1
                            || shard.shard_index != 0
                            || shard.identities.len() != distribution.member_count as usize
                            || shard.recipients.len() != distribution.recipient_count as usize
                            || shard.plan_leaf_id() != distribution.plan_root
                            || shard.shard_leaf_id() != distribution.shards_root
                        {
                            return Err(RuleError::WrongScope);
                        }
                        if !shard
                            .recipients
                            .iter()
                            .eq(shard.envelopes.iter().map(|e| &e.recipient))
                            || !shard
                                .recipients
                                .iter()
                                .eq(shard.index_envelopes.iter().map(|e| &e.recipient))
                        {
                            return Err(RuleError::RecipientsMismatch);
                        }
                    }
                    KeyDistributionPayload::External => {
                        if distribution.member_count == 0
                            || distribution.shard_count < 2
                            || distribution.member_count < distribution.shard_count
                        {
                            return Err(RuleError::WrongScope);
                        }
                    }
                    KeyDistributionPayload::PublicRead(material) => {
                        if distribution.member_count != 0
                            || distribution.recipient_count != 0
                            || distribution.shard_count != 0
                            || distribution.plan_root != ObjectId::from_bytes([0; 32])
                            || distribution.shards_root != ObjectId::from_bytes([0; 32])
                        {
                            return Err(RuleError::RecipientsMismatch);
                        }
                        let context = distribution.context();
                        let phase_secret =
                            protocol_crypto::PhaseSecret::from_bytes(material.phase_secret);
                        if !phase_secret.verify_commitment(&context, distribution.commitment) {
                            return Err(
                                protocol_crypto::CryptoError::SecretCommitmentMismatch.into()
                            );
                        }
                    }
                }
            }
            DomainChange::GrantHistory { grant } => {
                let plan = &grant.plan.recipients;
                if plan.domain != expected_domain || plan.base != request.predecessor {
                    return Err(RuleError::WrongScope);
                }
                if plan.identities.is_empty() {
                    return Err(RuleError::InvalidChange);
                }
                if !plan
                    .recipients
                    .iter()
                    .eq(grant.envelopes.iter().map(|e| &e.recipient))
                {
                    return Err(RuleError::RecipientsMismatch);
                }
            }
            DomainChange::AdmitMemberWithGrant {
                grant,
                user,
                phase_grant,
            } => {
                grant.verify_signature()?;
                let Some(admit) = grant.admit_member() else {
                    return Err(RuleError::InvalidChange);
                };
                if admit.domain != expected_domain || admit.role == Role::Owner {
                    return Err(RuleError::WrongScope);
                }
                if let GrantAudience::Targeted(expected) = admit.audience
                    && *expected != *user
                {
                    return Err(RuleError::WrongSubject);
                }
                if let Some(pg) = phase_grant {
                    if !admit.include_history {
                        return Err(RuleError::InvalidChange);
                    }
                    if pg.plan.domain != expected_domain
                        || pg.plan.base != request.predecessor
                        || pg.plan.phase != pg.source_binding.context.phase
                        || pg.plan.profile != pg.source_binding.context.profile
                        || pg.plan.identities.len() != 1
                        || !pg.plan.identities.contains_key(user)
                    {
                        return Err(RuleError::WrongScope);
                    }
                    if !pg
                        .plan
                        .recipients
                        .iter()
                        .eq(pg.envelopes.iter().map(|e| &e.recipient))
                        || !pg
                            .plan
                            .recipients
                            .iter()
                            .eq(pg.index_envelopes.iter().map(|e| &e.recipient))
                    {
                        return Err(RuleError::RecipientsMismatch);
                    }
                }
            }
            DomainChange::RevokeGrant { .. }
            | DomainChange::SetGroupMember { .. }
            | DomainChange::RevokeWriteGrant { .. } => {}
            DomainChange::GrantPhaseAccess { grant } => {
                if grant.plan.domain != expected_domain
                    || grant.plan.base != request.predecessor
                    || grant.plan.phase != grant.source_binding.context.phase
                    || grant.plan.profile != grant.source_binding.context.profile
                    || grant.plan.identities.len() != 1
                {
                    return Err(RuleError::WrongScope);
                }
                if !grant
                    .plan
                    .recipients
                    .iter()
                    .eq(grant.envelopes.iter().map(|e| &e.recipient))
                    || !grant
                        .plan
                        .recipients
                        .iter()
                        .eq(grant.index_envelopes.iter().map(|e| &e.recipient))
                {
                    return Err(RuleError::RecipientsMismatch);
                }
            }
        }
        Ok(())
    }

    /// Stateless structural and owner-root-signature precheck for a queued
    /// domain recovery before missing domain or host-identity ancestors arrive.
    pub fn precheck_recovery(
        recovery: &DomainRecovery,
        expected_domain: AccessDomainId,
    ) -> Result<(), RuleError> {
        if recovery.domain != expected_domain {
            return Err(RuleError::WrongScope);
        }
        verify_ed25519_signature(
            recovery.owner.as_bytes(),
            SigningDomain::DomainRecovery,
            &recovery.body_bytes(),
            &recovery.signature,
        )?;
        if recovery.parents.as_slice().is_empty() {
            return Err(RuleError::StaleRecovery);
        }
        if recovery.manager.term == 0 {
            return Err(RuleError::WrongTerm);
        }
        recovery
            .manager
            .verify(ControlScope::Domain(expected_domain), recovery.manager.term)?;
        if recovery.manager.host != recovery.host.subject {
            return Err(RuleError::WrongSubject);
        }
        Ok(())
    }

    /// Validate domain ancestry, manager counter-signature, role constraints,
    /// and recipient member lists against `self` before querying `Identity`.
    pub(crate) fn precheck_observe(
        &self,
        record: &ControlRecord<DomainProposal>,
    ) -> Result<(), RuleError> {
        if self.journal.contains(record.object_id()) {
            return Ok(());
        }
        let request = &record.request.body;
        let previous = self.check_domain_request_structure(request)?;
        record.verify(&previous.state.manager)?;
        match &request.action.change {
            DomainChange::RotateSecret { distribution } => {
                let entry = self.control_entry(distribution.base.object_id())?;
                match &distribution.payload {
                    KeyDistributionPayload::Inline(shard) => {
                        if entry.state.visibility
                            != protocol_types::DomainVisibility::PrivateEncrypted
                        {
                            return Err(RuleError::InvalidChange);
                        }
                        if distribution.shard_count != 1
                            || shard.shard_index != 0
                            || entry.state.members.len() != shard.identities.len()
                            || !entry.state.members.keys().eq(shard.identities.keys())
                            || shard.identities.len() != distribution.member_count as usize
                            || shard.recipients.len() != distribution.recipient_count as usize
                            || shard.plan_leaf_id() != distribution.plan_root
                            || shard.shard_leaf_id() != distribution.shards_root
                            || !shard
                                .recipients
                                .iter()
                                .eq(shard.envelopes.iter().map(|e| &e.recipient))
                            || !shard
                                .recipients
                                .iter()
                                .eq(shard.index_envelopes.iter().map(|e| &e.recipient))
                        {
                            return Err(RuleError::RecipientsMismatch);
                        }
                    }
                    KeyDistributionPayload::External => {
                        if entry.state.visibility
                            != protocol_types::DomainVisibility::PrivateEncrypted
                        {
                            return Err(RuleError::InvalidChange);
                        }
                        if distribution.shard_count < 2
                            || distribution.member_count < distribution.shard_count
                            || entry.state.members.len() != distribution.member_count as usize
                        {
                            return Err(RuleError::RecipientsMismatch);
                        }
                    }
                    KeyDistributionPayload::PublicRead(material) => {
                        if entry.state.visibility != protocol_types::DomainVisibility::PublicRead {
                            return Err(RuleError::InvalidChange);
                        }
                        if distribution.member_count != 0
                            || distribution.recipient_count != 0
                            || distribution.shard_count != 0
                            || distribution.plan_root != ObjectId::from_bytes([0; 32])
                            || distribution.shards_root != ObjectId::from_bytes([0; 32])
                        {
                            return Err(RuleError::RecipientsMismatch);
                        }
                        distribution
                            .verify_public_read_material(material, self.index.commitment)?;
                    }
                }
            }
            DomainChange::GrantHistory { grant } => {
                let plan = &grant.plan.recipients;
                if !plan
                    .recipients
                    .iter()
                    .eq(grant.envelopes.iter().map(|e| &e.recipient))
                {
                    return Err(RuleError::RecipientsMismatch);
                }
            }
            DomainChange::AdmitMemberWithGrant { phase_grant, .. } => {
                if let Some(pg) = phase_grant
                    && (!pg
                        .plan
                        .recipients
                        .iter()
                        .eq(pg.envelopes.iter().map(|e| &e.recipient))
                        || !pg
                            .plan
                            .recipients
                            .iter()
                            .eq(pg.index_envelopes.iter().map(|e| &e.recipient)))
                {
                    return Err(RuleError::RecipientsMismatch);
                }
            }
            DomainChange::GrantPhaseAccess { grant }
                if !grant
                    .plan
                    .recipients
                    .iter()
                    .eq(grant.envelopes.iter().map(|e| &e.recipient))
                    || !grant
                        .plan
                        .recipients
                        .iter()
                        .eq(grant.index_envelopes.iter().map(|e| &e.recipient)) =>
            {
                return Err(RuleError::RecipientsMismatch);
            }
            _ => {}
        }
        self.apply_transition(
            DomainControlId::from_object_id(record.object_id()),
            &previous.state,
            request.requester.subject.user,
            &request.action,
            HostVerification::Precheck,
        )?;
        Ok(())
    }

    /// Validate domain recovery rules and verify that any pending controls on
    /// `seal_boundary_plan(recovery.selected)` carry empty seals, returning
    /// them in topological order without querying `Identity` or mutating `self`.
    pub(crate) fn precheck_recover(
        &self,
        recovery: &DomainRecovery,
    ) -> Result<Vec<DomainControlId>, RuleError> {
        if self.journal.contains(recovery.id().object_id()) {
            return Ok(Vec::new());
        }
        if recovery.domain != self.domain {
            return Err(RuleError::WrongScope);
        }
        verify_ed25519_signature(
            recovery.owner.as_bytes(),
            SigningDomain::DomainRecovery,
            &recovery.body_bytes(),
            &recovery.signature,
        )?;
        let parents: BTreeSet<ObjectId> = recovery
            .parents
            .as_slice()
            .iter()
            .map(|id| id.object_id())
            .collect();
        if parents.is_empty() {
            return Err(RuleError::StaleRecovery);
        }
        self.journal.get(recovery.selected.object_id())?;
        let original_cut = self.journal.pending_cut(&parents)?;
        if !original_cut.contains(&recovery.selected.object_id()) {
            return Err(RuleError::StaleRecovery);
        }
        let plan = self.seal_boundary_plan(recovery.selected)?;
        for control in plan.controls() {
            let pending = self.pending(*control).ok_or(RuleError::ClosedPhase)?;
            if !pending.request.body.action.seal.is_empty(self.domain) {
                return Err(RuleError::WaitingSeal);
            }
        }
        let mut simulated = self.clone_snapshot();
        for control in plan.controls() {
            simulated.journal.mark_ready(control.object_id())?;
            simulated.pending.remove(&control.object_id());
        }
        simulated.prepare_recovery(recovery, HostVerification::Precheck)?;
        Ok(plan.controls().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{DeviceRegistration, Identity, UserGenesis};
    use identity_root::RecoveryPhrase;
    use protocol_crypto::{
        DeviceSigner, DeviceSigningKey, DomainIndexKey, EntropyUnavailable, ManagementSigningKey,
    };
    use protocol_types::{CanonicalSet, EndpointId, HistorySealId, IdentityProfileId, IntentNonce};

    #[derive(Clone, Copy)]
    struct TestEntropy(u8);

    impl protocol_crypto::EntropySource for TestEntropy {
        fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            output.fill(self.0);
            self.0 = self.0.wrapping_add(1);
            Ok(())
        }
    }

    struct TestActor {
        root: RecoveryPhrase,
        device: DeviceSigningKey,
        user: UserId,
        genesis: UserGenesis,
    }

    impl TestActor {
        fn new(seed: u8) -> Self {
            let mut entropy = TestEntropy(seed);
            let root = RecoveryPhrase::generate(&mut entropy).unwrap();
            let user = root.user_id();
            let device = DeviceSigningKey::generate(&mut entropy).unwrap();
            let subject = Subject {
                user,
                device: device.device_id(),
            };
            let manager =
                ManagementSigningKey::generate(ControlScope::User(user), &mut entropy).unwrap();
            let registration = DeviceRegistration::sign(
                user,
                EndpointId::from_bytes([seed + 3; 32]),
                [seed + 4; 32],
                &device,
            )
            .unwrap();
            let genesis = UserGenesis::sign(
                IdentityProfileId::from_bytes([0xa1; 32]),
                registration,
                Appointment::new(0, subject, &manager).unwrap(),
                root.recovery_public_key(),
                &root,
            )
            .unwrap();
            Self {
                root,
                device,
                user,
                genesis,
            }
        }

        fn identity(&self) -> Identity {
            Identity::initialize(
                &self.genesis,
                self.user,
                IdentityProfileId::from_bytes([0xa1; 32]),
            )
            .unwrap()
        }

        fn device_ref(&self) -> DeviceRef {
            DeviceRef {
                subject: Subject {
                    user: self.user,
                    device: self.device.device_id(),
                },
                control: self.genesis.id(),
            }
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn clone_snapshot_isolates_admission_latches_and_prechecks_enforce_boundaries() {
        let domain = AccessDomainId::from_bytes([0xb0; 32]);
        let other_domain = AccessDomainId::from_bytes([0xb1; 32]);
        let alice = TestActor::new(10);
        let bob = TestActor::new(40);
        let alice_id = alice.identity();
        let alice_ver = alice_id.current_device(alice.device.device_id()).unwrap();
        let dom_mgr =
            ManagementSigningKey::generate(ControlScope::Domain(domain), &mut TestEntropy(90))
                .unwrap();
        let dom_gen = DomainGenesis::sign(
            domain,
            alice.device_ref(),
            Appointment::new(0, alice.device_ref().subject, &dom_mgr).unwrap(),
            alice.device_ref(),
            DomainIndexKey::from_bytes(domain, [0xc1; 32]).commitment(),
            IntentNonce::from_bytes([1; 32]),
            &alice.device,
        )
        .unwrap();
        Authority::precheck_genesis(&dom_gen, domain, dom_gen.id()).unwrap();
        assert_eq!(
            Authority::precheck_genesis(&dom_gen, other_domain, dom_gen.id()),
            Err(RuleError::WrongScope)
        );
        assert_eq!(
            Authority::precheck_genesis(
                &dom_gen,
                domain,
                DomainControlId::from_object_id(ObjectId::from_bytes([0xff; 32])),
            ),
            Err(RuleError::WrongScope)
        );

        let mut live = Authority::initialize(&dom_gen, &alice_ver, &alice_ver).unwrap();

        let add_bob = ControlRecord::sign(
            SignedRequest::sign(
                Request {
                    scope: ControlScope::Domain(domain),
                    predecessor: dom_gen.id(),
                    term: 0,
                    requester: alice.device_ref(),
                    nonce: IntentNonce::from_bytes([2; 32]),
                    action: DomainProposal {
                        change: DomainChange::SetMember {
                            user: bob.user,
                            role: Some(Role::Editor),
                        },
                        seal: HistorySeal::empty(domain),
                    },
                },
                &alice.device,
            )
            .unwrap(),
            alice.device_ref(),
            &dom_mgr,
        )
        .unwrap();
        Authority::precheck_control(&add_bob, domain).unwrap();
        live.precheck_observe(&add_bob).unwrap();
        let add_bob_id = live
            .observe(&add_bob, &alice_ver, &alice_ver, None)
            .unwrap();

        let bob_view = ControlRecord::sign(
            SignedRequest::sign(
                Request {
                    scope: ControlScope::Domain(domain),
                    predecessor: add_bob_id,
                    term: 0,
                    requester: alice.device_ref(),
                    nonce: IntentNonce::from_bytes([3; 32]),
                    action: DomainProposal {
                        change: DomainChange::SetMember {
                            user: bob.user,
                            role: Some(Role::Viewer),
                        },
                        seal: HistorySeal::empty(domain),
                    },
                },
                &alice.device,
            )
            .unwrap(),
            alice.device_ref(),
            &dom_mgr,
        )
        .unwrap();
        live.precheck_observe(&bob_view).unwrap();
        let bob_view_id = live
            .observe(&bob_view, &alice_ver, &alice_ver, None)
            .unwrap();

        // Bad manager signature is caught by precheck_observe without any Identity lookup.
        let wrong_mgr =
            ManagementSigningKey::generate(ControlScope::Domain(domain), &mut TestEntropy(91))
                .unwrap();
        let forged =
            ControlRecord::sign(bob_view.request.clone(), alice.device_ref(), &wrong_mgr).unwrap();
        assert!(live.precheck_observe(&forged).is_err());

        // Clone snapshot and verify intra-snapshot episode settlement doesn't touch live Authority.
        let mut snap = live.clone_snapshot();
        snap.journal.mark_ready(add_bob_id.object_id()).unwrap();
        assert_eq!(snap.can_read(bob.user), Ok(()));
        assert_eq!(live.can_read(bob.user), Err(RuleError::NotAuthorized));

        // Empty-seal recovery settlement planning vs non-empty seal rejection.
        let fork_branch = ControlRecord::sign(
            SignedRequest::sign(
                Request {
                    scope: ControlScope::Domain(domain),
                    predecessor: add_bob_id,
                    term: 0,
                    requester: alice.device_ref(),
                    nonce: IntentNonce::from_bytes([4; 32]),
                    action: DomainProposal {
                        change: DomainChange::Seal,
                        seal: HistorySeal {
                            root: HistorySealId::from_bytes([0xee; 32]),
                        },
                    },
                },
                &alice.device,
            )
            .unwrap(),
            alice.device_ref(),
            &dom_mgr,
        )
        .unwrap();
        let fork_id = live
            .observe(&fork_branch, &alice_ver, &alice_ver, None)
            .unwrap();
        let rec_key =
            ManagementSigningKey::generate(ControlScope::Domain(domain), &mut TestEntropy(92))
                .unwrap();
        let settle_empty = DomainRecovery::sign(
            DomainRecovery {
                domain,
                owner: alice.user,
                parents: CanonicalSet::new(vec![bob_view_id, fork_id]),
                selected: add_bob_id,
                manager: Appointment::new(1, alice.device_ref().subject, &rec_key).unwrap(),
                host: alice.device_ref(),
                nonce: IntentNonce::from_bytes([5; 32]),
                signature: Ed25519Signature::from_bytes([0; 64]),
            },
            &alice.root,
        )
        .unwrap();
        Authority::precheck_recovery(&settle_empty, domain).unwrap();
        assert_eq!(live.precheck_recover(&settle_empty), Ok(vec![add_bob_id]));

        let non_empty_rec = DomainRecovery::sign(
            DomainRecovery {
                domain,
                owner: alice.user,
                parents: CanonicalSet::new(vec![bob_view_id, fork_id]),
                selected: fork_id,
                manager: Appointment::new(1, alice.device_ref().subject, &rec_key).unwrap(),
                host: alice.device_ref(),
                nonce: IntentNonce::from_bytes([6; 32]),
                signature: Ed25519Signature::from_bytes([0; 64]),
            },
            &alice.root,
        )
        .unwrap();
        assert_eq!(
            live.precheck_recover(&non_empty_rec),
            Err(RuleError::WaitingSeal)
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn scale_2048_members_with_structural_sharing_and_o1_snapshot_isolation() {
        use crate::grants::{GrantAction, GrantAudience, SignedGrantV1};
        use protocol_types::{InvitationId, ProtocolProfileId};

        let domain = AccessDomainId::from_bytes([0xd0; 32]);
        let alice = TestActor::new(10);
        let alice_id = alice.identity();
        let alice_ver = alice_id.current_device(alice.device.device_id()).unwrap();
        let dom_mgr =
            ManagementSigningKey::generate(ControlScope::Domain(domain), &mut TestEntropy(95))
                .unwrap();
        let dom_gen = DomainGenesis::sign(
            domain,
            alice.device_ref(),
            Appointment::new(0, alice.device_ref().subject, &dom_mgr).unwrap(),
            alice.device_ref(),
            DomainIndexKey::from_bytes(domain, [0xd1; 32]).commitment(),
            IntentNonce::from_bytes([1; 32]),
            &alice.device,
        )
        .unwrap();
        let mut live = Authority::initialize(&dom_gen, &alice_ver, &alice_ver).unwrap();

        let open_grant = SignedGrantV1::sign(
            InvitationId::from_bytes([0xd2; 32]),
            ProtocolProfileId::from_bytes([0xd3; 32]),
            alice.device_ref(),
            *alice.device.device_id().as_bytes(),
            None,
            GrantAction::AdmitMember {
                domain,
                domain_genesis: dom_gen.id(),
                space: None,
                role: Role::Viewer,
                include_history: false,
                audience: GrantAudience::Open { max_uses: None },
            },
            &alice.device,
        )
        .unwrap();

        let member_user = |index: u32| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&(index + 1).to_be_bytes());
            bytes[31] = 0x77;
            UserId::from_bytes(bytes)
        };
        let nonce_for = |index: u32| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&(index + 100).to_be_bytes());
            IntentNonce::from_bytes(bytes)
        };

        const MEMBER_COUNT: u32 = 2_048;
        let mut predecessor = dom_gen.id();
        let mut control_ids = Vec::with_capacity(usize::try_from(MEMBER_COUNT).unwrap());
        for i in 0..MEMBER_COUNT {
            let user = member_user(i);
            let change = if i % 2 == 0 {
                DomainChange::SetMember {
                    user,
                    role: Some(Role::Editor),
                }
            } else {
                DomainChange::AdmitMemberWithGrant {
                    grant: Box::new(open_grant.clone()),
                    user,
                    phase_grant: None,
                }
            };
            let record = ControlRecord::sign(
                SignedRequest::sign(
                    Request {
                        scope: ControlScope::Domain(domain),
                        predecessor,
                        term: 0,
                        requester: alice.device_ref(),
                        nonce: nonce_for(i),
                        action: DomainProposal {
                            change,
                            seal: HistorySeal::empty(domain),
                        },
                    },
                    &alice.device,
                )
                .unwrap(),
                alice.device_ref(),
                &dom_mgr,
            )
            .unwrap();
            predecessor = live.observe(&record, &alice_ver, &alice_ver, None).unwrap();
            control_ids.push(predecessor);
        }

        // Before settling, only genesis owner is admitted.
        assert_eq!(live.owner(), Ok(alice.user));
        assert_eq!(live.member_count(), Ok(1));
        assert_eq!(live.member_role(member_user(0)), Ok(None));

        // O(1) snapshot clones are isolated from live state.
        let mut snap = live.clone_snapshot();
        snap.journal.mark_ready(control_ids[0].object_id()).unwrap();
        snap.journal.mark_ready(control_ids[1].object_id()).unwrap();
        assert_eq!(snap.member_count(), Ok(3));
        assert_eq!(snap.member_role(member_user(0)), Ok(Some(Role::Editor)));
        assert_eq!(snap.member_role(member_user(1)), Ok(Some(Role::Viewer)));
        assert_eq!(live.member_count(), Ok(1));
        assert_eq!(live.member_role(member_user(0)), Ok(None));

        // Settle all 2,048 controls in `live` and verify O(1) fast-paths.
        for control_id in &control_ids {
            live.settle_historical_control_for_recovery(*control_id)
                .unwrap();
        }
        assert!(live.journal.all_ready());
        assert_eq!(live.owner(), Ok(alice.user));
        assert_eq!(live.member_count(), Ok(1 + MEMBER_COUNT as usize));
        assert_eq!(live.member_role(member_user(0)), Ok(Some(Role::Editor)));
        assert_eq!(live.member_role(member_user(1)), Ok(Some(Role::Viewer)));
        assert_eq!(
            live.member_role(member_user(MEMBER_COUNT - 2)),
            Ok(Some(Role::Editor))
        );
        assert_eq!(
            live.member_role(member_user(MEMBER_COUNT - 1)),
            Ok(Some(Role::Viewer))
        );
        assert_eq!(
            live.grant_use_count(open_grant.grant_id),
            Ok(MEMBER_COUNT / 2)
        );
    }
}
