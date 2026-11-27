/**
 * Declarative cross-layer Rust security code-level mutation catalog.
 *
 * Every mutant here deletes or weakens a REAL production security gate in Rust
 * across L1 (`replica-kernel`), L2 (`node-substrate`), L3 (`peer-fabric`), and L4 (`space-os`).
 *
 * Acceptance law:
 * - Every `before` anchor MUST match EXACTLY ONCE in its target file (no stale or ambiguous anchors).
 * - Applying `before -> after` MUST cause the targeted crate's test suite to FAIL (mutant KILLED).
 * - If any mutant SURVIVES, our real Rust test suite has a coverage blind spot on that security invariant.
 */
export const CODE_SECURITY_MUTATIONS = [
  {
    id: 'l1-off-policy-reuses-compressed-dedup',
    layer: 'L1',
    invariant: 'BlobCompressionPolicy::Off MUST NEVER reuse compressed dedup chunks',
    file: 'crates/replica-kernel/src/blob.rs',
    before: 'BlobCompressionPolicy::Off => existing.compression() == BlobCompressionV1::None,',
    after: 'BlobCompressionPolicy::Off => true,',
    cargoArgs: ['test', '-p', 'replica-kernel', '--locked', '--lib'],
  },
  {
    id: 'l1-managers-only-allows-editors',
    layer: 'L1',
    invariant: 'BaseWritePolicy::ManagersOnly MUST reject plain Editors',
    file: 'crates/replica-kernel/src/causal.rs',
    before: 'BaseWritePolicy::ManagersOnly => role.is_manager_or_owner(),',
    after: 'BaseWritePolicy::ManagersOnly => role.can_edit(),',
    cargoArgs: ['test', '-p', 'replica-kernel', '--locked', '--lib'],
  },
  {
    id: 'l1-no-compression-flag-bypass',
    layer: 'L1',
    invariant: 'ObjectFlags::NO_COMPRESSION MUST reject Zstd chunks',
    file: 'crates/replica-kernel/src/causal.rs',
    before: `    if !flags.contains(ObjectFlags::NO_COMPRESSION) {
        return Ok(());
    }`,
    after: `    if true || !flags.contains(ObjectFlags::NO_COMPRESSION) {
        return Ok(());
    }`,
    cargoArgs: ['test', '-p', 'replica-kernel', '--locked', '--lib'],
  },
  {
    id: 'l1-external-payload-retention-bypass',
    layer: 'L1',
    invariant: 'External(BlobRef) payload MUST be bound in retained_refs',
    file: 'crates/replica-kernel/src/causal.rs',
    before: `    if let Some(RecordPayloadV1::External(blob)) = payload
        && !retained_refs
            .iter()
            .any(|r| matches!(r, RetentionRef::Blob(b) if b == blob))
    {
        return Err(KernelError::MissingPayloadRetentionRef);
    }`,
    after: `    if false {
        let _ = (payload, retained_refs);
        return Err(KernelError::MissingPayloadRetentionRef);
    }`,
    cargoArgs: ['test', '-p', 'replica-kernel', '--locked', '--lib'],
  },
  {
    id: 'l1-edit-delta-freeze-barrier-bypass',
    layer: 'L1',
    invariant: 'Frozen or unrotated-revocation domains MUST block live edits',
    file: 'crates/replica-kernel/src/causal.rs',
    before: `        if dom.is_frozen() || dom.has_unrotated_parent_revocation(parent) {
            return false;
        }`,
    after: `        if false && (dom.is_frozen() || dom.has_unrotated_parent_revocation(parent)) {
            return false;
        }`,
    cargoArgs: ['test', '-p', 'replica-kernel', '--locked', '--lib'],
  },
  {
    id: 'l3-inbound-edit-delta-policy-bypass',
    layer: 'L3',
    invariant: 'Inbound EphemeralClass::EditDelta MUST verify object-level WritePolicy',
    file: 'crates/peer-fabric/src/engine.rs',
    before: `                            if !self
                                .node
                                .can_user_edit_object(domain, obj_id, author.user)?
                            {
                                return Ok(followups);
                            }`,
    after: `                            if false
                                && !self
                                    .node
                                    .can_user_edit_object(domain, obj_id, author.user)?
                            {
                                return Ok(followups);
                            }`,
    cargoArgs: ['test', '-p', 'peer-fabric', '--locked', '--test', 'fabric_hardening'],
  },
  {
    id: 'l4-pubsub-watch-parent-mount-bypass',
    layer: 'L4',
    invariant: 'pubsub.watch includeParent MUST require an active parent domain mount',
    file: 'crates/space-os/src/runtime_services/service_bus.rs',
    before: 'let has_parent_mount = proc_ref.has_domain_mount(conn.space.default_domain(), false);',
    after: 'let has_parent_mount = true || proc_ref.has_domain_mount(conn.space.default_domain(), false);',
    cargoArgs: ['test', '-p', 'space-os', '--locked', '--lib', 'runtime_services::service_bus'],
  },
  {
    id: 'l4-vfs-capability-check-bypass',
    layer: 'L4',
    invariant: 'ProcessNamespace VFS operations MUST enforce revocation epoch & capability set',
    file: 'crates/space-os/src/vfs/mod.rs',
    before: `        if !self.allowed_caps.contains(&cap) {
            return Err(VfsError::PermissionDenied);
        }`,
    after: `        if false && !self.allowed_caps.contains(&cap) {
            return Err(VfsError::PermissionDenied);
        }`,
    cargoArgs: ['test', '-p', 'space-os', '--locked', '--test', 'vertical_slice'],
  },
  {
    id: 'l1-genesis-extra-retained-refs-bypass',
    layer: 'L1',
    invariant: 'Genesis retained_refs MUST strictly equal {} or {Blob(blob)}',
    file: 'crates/replica-kernel/src/causal.rs',
    before: `        None | Some(RecordPayloadV1::Inline(_)) => {
            if !retained_refs.is_empty() {
                return Err(KernelError::InvalidGenesisRetentionRefs);
            }
        }`,
    after: `        None | Some(RecordPayloadV1::Inline(_)) => {
            let _ = retained_refs;
        }`,
    cargoArgs: ['test', '-p', 'replica-kernel', '--locked', '--lib', 'genesis_retained_refs_exact_equality'],
  },
  {
    id: 'l1-takeover-uncertified-base-bypass',
    layer: 'L1',
    invariant: 'ClaimTakeover MUST require a terminal FreezeEpoch certified head',
    file: 'crates/replica-kernel/src/domain.rs',
    before: `        if base_cid != self.head() || !is_epoch_sealed || !self.head_entry().is_freeze_base {
            return Err(KernelError::TakeoverBaseNotCertified);
        }`,
    after: `        if base_cid != self.head() {
            return Err(KernelError::TakeoverBaseNotCertified);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'historical_base_control_cannot_rollback_child_revocation_in_any_order',
    ],
  },
  {
    id: 'l2-indeterminate-commit-gate-bypass',
    layer: 'L2',
    invariant: 'IndeterminateCommit latch MUST block subsequent writes and GC Sweep until recover_from_store()',
    file: 'crates/node-substrate/src/engine.rs',
    before: `        if let Some(reason) = guard.as_ref() {
            return Err(NodeError::IndeterminateCommit(reason.clone()));
        }`,
    after: `        if false && guard.is_some() {
            return Err(NodeError::IndeterminateCommit(String::new()));
        }`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'vertical_slice',
      'kernel_hardening_and_persist_before_commit',
    ],
  },
  {
    id: 'l4-project-dir-invalid-op-parent-supersession-bypass',
    layer: 'L4',
    invariant: 'project_dir MUST consume same-scope parents even on invalid DirOpV1 so L4 visible ⊆ L1 retained',
    file: 'crates/space-os/src/projectors.rs',
    before: `        // Unconditionally mirror L1 Same-Scope Parent Supersession BEFORE decoding \`DirOpV1\`!
        // Even if a Byzantine record carries invalid CBOR, illegal entry name bytes, mismatched
        // \`entry_subkey\`, or missing \`retained_refs\`, L1 has ALREADY superseded its same-scope
        // parents and released their old \`RetentionRef\` edges. Consuming them here guarantees
        // \`L4 visible ⊆ L1 retained\` (no visible directory entry can ever point to GC'd data).
        if let RefScope::Subkey(sid) = rec.scope {
            let expected_scope = RefScope::Subkey(sid);
            let sup = superseded_by_subkey.entry(sid).or_default();
            for &p in rec.signed.context.parents.iter() {
                if scope_by_rid.get(&p) == Some(&expected_scope) {
                    sup.insert(p);
                }
            }
        }`,
    after: `        if false {
            let _ = (&rec.scope, &scope_by_rid, &mut superseded_by_subkey);
        }`,
    cargoArgs: ['test', '-p', 'space-os', '--locked', '--lib', 'projectors::tests'],
  },
  {
    id: 'l1-alternate-genesis-tips-divergence',
    layer: 'L1',
    invariant: 'Any non-genesis Append MUST supersede all alternate Genesis encapsulations from tips',
    file: 'crates/replica-kernel/src/causal.rs',
    before: `                for &gid in &obj.genesis_record_ids {
                    obj.tips.remove(&gid);
                    if scope == RefScope::Object`,
    after: `                for &gid in &obj.genesis_record_ids {
                    if scope == RefScope::Object`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--test',
      'exhaustive_convergence',
      'history_seal_retroactive_reconciliation_and_gc_converge_across_all_arrival_permutations',
    ],
  },
  {
    id: 'l1-app-tag-write-once-bypass',
    layer: 'L1',
    invariant: 'SetDomainMeta.app_tag MUST remain write-once once initialized',
    file: 'crates/replica-kernel/src/domain.rs',
    before: `                if let Some(existing) = &self.app_tag {
                    if app_tag.as_deref() != Some(existing.as_str()) {
                        return Err(KernelError::Unauthorized);
                    }
                }`,
    after: `                if let Some(existing) = &self.app_tag {
                    let _ = existing;
                    next_app_tag = app_tag.clone();
                }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'domain_meta_app_tag_bounds_non_empty_and_write_once',
    ],
  },
  {
    id: 'l4-domains-app-tag-isolation-bypass',
    layer: 'L4',
    invariant: 'mount_child_domain MUST enforce matching PackageRef domain_local_key app_tag',
    file: 'crates/space-os/src/runtime_services/process.rs',
    before: `        let expected_tag = proc_ref.package_ref.domain_local_key();
        if info.app_tag.as_deref() != Some(expected_tag.as_str()) {
            return Err(VfsError::PermissionDenied);
        }`,
    after: `        let expected_tag = proc_ref.package_ref.domain_local_key();
        if false && info.app_tag.as_deref() != Some(expected_tag.as_str()) {
            return Err(VfsError::PermissionDenied);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'abi_security_hardening',
      'a1_mount_child_domain_writable_requires_domains_manage_capability',
    ],
  },
  {
    id: 'ceremony-invitation-endpoint-binding-bypass',
    layer: 'L3',
    invariant: 'Inbound invitation claim MUST bind claimer_endpoint == transport_peer',
    file: 'crates/peer-fabric/src/ceremonies.rs',
    before: `        if req.claimer_endpoint != transport_peer {
            return Err(FabricError::Unauthorized);
        }`,
    after: `        if false && req.claimer_endpoint != transport_peer {
            return Err(FabricError::Unauthorized);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'ceremonies_adversarial_fuzz',
      'invitation_ceremony_forgery_endpoint_spoof_expiry_and_reboot_fuzz',
    ],
  },
  {
    id: 'ceremony-invitation-spec-equality-bypass',
    layer: 'L3',
    invariant: 'Inbound invitation claim MUST match the exact on-chain JoinGrantSpec',
    file: 'crates/peer-fabric/src/ceremonies.rs',
    before: `        if on_chain_grant.is_revoked() || *on_chain_grant.spec() != req.invitation.grant {
            return Err(FabricError::Unauthorized);
        }`,
    after: `        if on_chain_grant.is_revoked() {
            return Err(FabricError::Unauthorized);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'ceremonies_adversarial_fuzz',
      'invitation_ceremony_forgery_endpoint_spoof_expiry_and_reboot_fuzz',
    ],
  },
  {
    id: 'ceremony-pairing-offer-ttl-bypass',
    layer: 'L3',
    invariant: 'approve_pairing MUST reject expired pairing offers past PAIRING_OFFER_TTL_MS',
    file: 'crates/peer-fabric/src/ceremonies.rs',
    before: `            guard
                .approver_pairings
                .retain(|_, e| now_mono.saturating_sub(e.created_mono_ms) < PAIRING_OFFER_TTL_MS);
            let entry = guard
                .approver_pairings
                .get_mut(&ceremony)
                .ok_or(FabricError::Unauthorized)?;`,
    after: `            let _ = now_mono;
            let entry = guard
                .approver_pairings
                .get_mut(&ceremony)
                .ok_or(FabricError::Unauthorized)?;`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'ceremonies_adversarial_fuzz',
      'pairing_ceremony_concurrent_races_expiry_replay_and_hijack_fuzz',
    ],
  },
  {
    id: 'drop-watermark-cursor-range-bypass',
    layer: 'L3',
    invariant: 'Custodian Drop watermark MUST scan strictly above subscriber start_after cursor',
    file: 'crates/peer-fabric/src/drop.rs',
    before: `        let mut min_seq: Option<NonZeroU64> = None;
        let mut max_seq: Option<NonZeroU64> = None;
        if let Some(start_seq) = NonZeroU64::new(start_after.saturating_add(1)) {`,
    after: `        let mut min_seq: Option<NonZeroU64> = None;
        let mut max_seq: Option<NonZeroU64> = None;
        let _ = start_after;
        if let Some(start_seq) = NonZeroU64::new(1) {`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'fabric_drop_chaos_dst',
      'drop_heterogeneous_ttl_tail_expiry_gap_survives_partition_and_reboot',
    ],
  },
  {
    id: 'projector-log-edit-impersonation-bypass',
    layer: 'L4',
    invariant: 'project_log MUST reject MutateEvent::Edit from non-owner users to prevent author impersonation',
    file: 'crates/space-os/src/projectors.rs',
    before: `                if matches!(op, LogMutationOp::Edit(_))
                    && target_subkey.owner_user != rec.signed.context.author.user
                {
                    continue;
                }`,
    after: `                if false
                    && matches!(op, LogMutationOp::Edit(_))
                    && target_subkey.owner_user != rec.signed.context.author.user
                {
                    continue;
                }`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'projector_byzantine_dag_fuzz',
      'project_log_byzantine_impersonation_and_permutation_convergence_fuzz',
    ],
  },
  {
    id: 'storage-foreign-sqlite-db-bootstrap-bypass',
    layer: 'L2',
    invariant: 'SqliteRawStore::open MUST refuse bootstrapping non-empty foreign SQLite databases',
    file: 'crates/driver-storage/src/sqlite.rs',
    before: `        if existing_objects != 0 {
            return Err(HalError::Store(
                "refusing to bootstrap non-empty foreign SQLite database".into(),
            ));
        }`,
    after: `        if false && existing_objects != 0 {
            return Err(HalError::Store(
                "refusing to bootstrap non-empty foreign SQLite database".into(),
            ));
        }`,
    cargoArgs: [
      'test',
      '-p',
      'driver-storage',
      '--locked',
      '--test',
      'sqlite_storage_torture',
      'sqlite_corruption_foreign_db_and_truncated_wal_torture',
    ],
  },
  {
    id: 'checkpoint-ciphertext-hash-bypass',
    layer: 'L2',
    invariant: 'Checkpoint recovery MUST verify active slot ciphertext hash before unsealing',
    file: 'crates/node-substrate/src/engine.rs',
    before: `            if observed_hash != ptr.ciphertext_hash {
                return Err(NodeError::Hal(HalError::Store(
                    "checkpoint ciphertext hash mismatch".into(),
                )));
            }`,
    after: `            if false && observed_hash != ptr.ciphertext_hash {
                return Err(NodeError::Hal(HalError::Store(
                    "checkpoint ciphertext hash mismatch".into(),
                )));
            }`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'checkpoint_cold_group_commit_fuzz',
      'checkpoint_tamper_slot_swap_and_crash_fault_injection_fuzz',
    ],
  },
  {
    id: 'manifest-branch-kind-confusion-bypass',
    layer: 'L1',
    invariant: 'open_manifest_branch MUST reject CipherKind::DataChunk substituted for ManifestBranch',
    file: 'crates/replica-kernel/src/blob.rs',
    before: `    if header.kind() != CipherKind::ManifestBranch
        || header.domain_id() != branch_ref.domain_id()
        || branch_ref.domain_id() != expected_domain
        || header.encoded_length() != branch_ref.encoded_length()
    {`,
    after: `    if false && header.kind() != CipherKind::ManifestBranch
        || header.domain_id() != branch_ref.domain_id()
        || branch_ref.domain_id() != expected_domain
        || header.encoded_length() != branch_ref.encoded_length()
    {`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'blob_merkle_btree_fuzz',
      'manifest_branch_tamper_kind_confusion_no_compression_and_fail_closed_gc',
    ],
  },
  {
    id: 'manifest-branch-all-uncompressed-bypass',
    layer: 'L1',
    invariant: 'open_manifest_branch MUST enforce inductive all_uncompressed integrity to prevent NO_COMPRESSION bypass',
    file: 'crates/replica-kernel/src/blob.rs',
    before: `    if branch_ref.all_uncompressed() && !actual_all_uncompressed {
        return Err(KernelError::CompressionForbiddenForObject);
    }`,
    after: `    if false && branch_ref.all_uncompressed() && !actual_all_uncompressed {
        return Err(KernelError::CompressionForbiddenForObject);
    }`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'blob_merkle_btree_fuzz',
      'manifest_branch_tamper_kind_confusion_no_compression_and_fail_closed_gc',
    ],
  },
  {
    id: 'rbsr-idlist-bounds-validation-bypass',
    layer: 'L0',
    invariant: 'ReconcileMessageV1 MUST reject IdList entries falling outside their range [lower, upper)',
    file: 'crates/protocol-core/src/reconcile.rs',
    before: `                    if !ReconcileBound::contains_id(prev_upper, range.upper, id) {
                        return Err(DecodeError::InvalidValue);
                    }`,
    after: `                    if false && !ReconcileBound::contains_id(prev_upper, range.upper, id) {
                        return Err(DecodeError::InvalidValue);
                    }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'rbsr_sync_adversarial',
      'rbsr_adversarial_malformed_bounds_dos_and_unauthorized_isolation',
    ],
  },
  {
    id: 'rbsr-fetch-records-aoi-scope-bypass',
    layer: 'L3',
    invariant: 'PeerLinkReq::FetchRecords MUST strictly enforce shared AOI intersection before serving records',
    file: 'crates/peer-fabric/src/engine.rs',
    before: `                        if !shared_s.contains(&rec.context.object) {
                            continue;
                        }`,
    after: `                        if false && !shared_s.contains(&rec.context.object) {
                            continue;
                        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'rbsr_sync_adversarial',
      'rbsr_adversarial_malformed_bounds_dos_and_unauthorized_isolation',
    ],
  },
  {
    id: 'key-shard-merkle-root-check-bypass',
    layer: 'L1',
    invariant: 'KeyShardInclusionProofV1 MUST reject any shard or Merkle proof whose reconstructed root differs from signed shards_root',
    file: 'crates/replica-kernel/src/key_distribution.rs',
    before: `        if current.hash != expected_root {
            return Err(KernelError::ContentRootMismatch);
        }`,
    after: `        if false && current.hash != expected_root {
            return Err(KernelError::ContentRootMismatch);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'sharded_key_distribution_scale',
      'sharded_hpke_adversarial_proof_forgery_cross_user_enum_and_retired_device_rejection',
    ],
  },
  {
    id: 'peer-link-member-gate-bypass',
    layer: 'L3',
    invariant: 'PeerLink unified pre-dispatch domain membership gate MUST reject non-members on all domain RPCs',
    file: 'crates/peer-fabric/src/engine.rs',
    before: `        if let Some(target_domain) = req.member_gated_domain()
            && self
                .node
                .effective_role(target_domain, peer.user)?
                .is_none()
        {
            return Ok(PeerLinkResp::Unauthorized);
        }`,
    after: `        if false
            && let Some(target_domain) = req.member_gated_domain()
            && self
                .node
                .effective_role(target_domain, peer.user)?
                .is_none()
        {
            return Ok(PeerLinkResp::Unauthorized);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'rbsr_sync_adversarial',
      'rbsr_randomized_property_fuzz_budget_dos_aoi_and_push_only_authz',
    ],
  },
  {
    id: 'fetch-key-shard-self-only-bypass',
    layer: 'L3',
    invariant: 'PeerLinkReq::FetchKeyShard MUST enforce self-only user scope to block cross-user enumeration',
    file: 'crates/peer-fabric/src/engine.rs',
    before: `                if peer.user != user {
                    return Ok(PeerLinkResp::Unauthorized);
                }`,
    after: `                if false && peer.user != user {
                    return Ok(PeerLinkResp::Unauthorized);
                }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'sharded_key_distribution_scale',
      'sharded_hpke_adversarial_proof_forgery_cross_user_enum_and_retired_device_rejection',
    ],
  },
  {
    id: 'grant-phase-access-current-member-bypass',
    layer: 'L1',
    invariant: 'DomainState MUST reject GrantPhaseAccess targeting a currently removed user even for a historical phase',
    file: 'crates/replica-kernel/src/domain.rs',
    before: `                if member_role_after_strip(&recipient.user).is_none()
                    || self
                        .effective_role_at_phase(recipient.user, *target_phase, parent)
                        .is_none()
                {
                    return Err(KernelError::Unauthorized);
                }`,
    after: `                if self
                    .effective_role_at_phase(recipient.user, *target_phase, parent)
                    .is_none()
                {
                    return Err(KernelError::Unauthorized);
                }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'sharded_key_distribution_scale',
      'sharded_hpke_adversarial_proof_forgery_cross_user_enum_and_retired_device_rejection',
    ],
  },
  {
    id: 'grant-phase-access-late-joiner-bypass',
    layer: 'L1',
    invariant: 'DomainState MUST reject GrantPhaseAccess targeting a historical phase predating a late-joining member',
    file: 'crates/replica-kernel/src/domain.rs',
    before: `                if member_role_after_strip(&recipient.user).is_none()
                    || self
                        .effective_role_at_phase(recipient.user, *target_phase, parent)
                        .is_none()
                {
                    return Err(KernelError::Unauthorized);
                }`,
    after: `                if member_role_after_strip(&recipient.user).is_none() {
                    return Err(KernelError::Unauthorized);
                }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'sharded_key_distribution_scale',
      'sharded_hpke_directional_push_late_joiner_multi_device_and_takeover_bootstrap',
    ],
  },
  {
    id: 'rbsr-reconcile-aoi-intersection-bypass',
    layer: 'L3',
    invariant: 'PeerLinkReq::Reconcile MUST intersect local AOI with remote AOI to prevent out-of-AOI record ID disclosure',
    file: 'crates/peer-fabric/src/engine.rs',
    before: `                let shared_s = local_aoi.intersect(&remote_aoi);

                let needs_rebuild = match cached_reconcile.as_ref() {`,
    after: `                let _ = local_aoi;
                let shared_s = remote_aoi.clone();

                let needs_rebuild = match cached_reconcile.as_ref() {`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'rbsr_sync_adversarial',
      'rbsr_randomized_property_fuzz_budget_dos_aoi_and_push_only_authz',
    ],
  },
  {
    id: 'sync-controls-push-only-authz-bypass',
    layer: 'L3',
    invariant: 'PeerLinkReq::SyncControls push_only MUST verify active domain membership before acknowledging',
    file: 'crates/peer-fabric/src/engine.rs',
    before: `                // Check peer's effective authorization in \`domain\` BEFORE acknowledging push_only OR
                // disclosing any local state!
                if self.node.effective_role(domain, peer.user)?.is_none() {
                    return Ok(PeerLinkResp::Unauthorized);
                }`,
    after: `                if !push_only && self.node.effective_role(domain, peer.user)?.is_none() {
                    return Ok(PeerLinkResp::Unauthorized);
                }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'rbsr_sync_adversarial',
      'rbsr_randomized_property_fuzz_budget_dos_aoi_and_push_only_authz',
    ],
  },
  {
    id: 'gc-manifest-branch-fail-closed-bypass',
    layer: 'L2',
    invariant: 'Conservative GC MUST fail closed when a live Merkle B-tree ManifestBranch chunk is missing or corrupt',
    file: 'crates/node-substrate/src/engine.rs',
    before: `            let Some(raw) = self.store.get_blob_chunk(branch_ref.chunk_id()).await? else {
                return Ok(None);
            };
            let Ok(obj) = CipherObjectV1::from_canonical_bytes(&raw) else {
                return Ok(None);
            };
            let Ok(node) = open_manifest_branch(branch_ref.domain_id(), &branch_ref, &obj) else {
                return Ok(None);
            };`,
    after: `            let Some(raw) = self.store.get_blob_chunk(branch_ref.chunk_id()).await? else {
                continue;
            };
            let Ok(obj) = CipherObjectV1::from_canonical_bytes(&raw) else {
                continue;
            };
            let Ok(node) = open_manifest_branch(branch_ref.domain_id(), &branch_ref, &obj) else {
                continue;
            };`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'blob_merkle_btree_fuzz',
      'manifest_branch_tamper_kind_confusion_no_compression_and_fail_closed_gc',
    ],
  },
  {
    id: 'open-manifest-branch-chunk-id-bypass',
    layer: 'L1',
    invariant: 'open_manifest_branch MUST verify CipherObjectV1 content hash matches ManifestBranchRef::chunk_id',
    file: 'crates/replica-kernel/src/blob.rs',
    before: `    if object.id() != branch_ref.chunk_id() {
        return Err(KernelError::Core(
            protocol_core::CoreError::AeadDecryptFailed,
        ));
    }`,
    after: `    if false && object.id() != branch_ref.chunk_id() {
        return Err(KernelError::Core(
            protocol_core::CoreError::AeadDecryptFailed,
        ));
    }`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'blob_merkle_btree_fuzz',
      'manifest_branch_tamper_kind_confusion_no_compression_and_fail_closed_gc',
    ],
  },
  {
    id: 'open-manifest-branch-summary-conservation-bypass',
    layer: 'L1',
    invariant: 'open_manifest_branch MUST enforce exact height and 64-bit subtree length conservation',
    file: 'crates/replica-kernel/src/blob.rs',
    before: `    if actual_height != branch_ref.height()
        || sum_logical != branch_ref.subtree_logical_length()
        || sum_physical != branch_ref.subtree_physical_length()
    {
        return Err(KernelError::InvalidBlobRange);
    }`,
    after: `    if false
        && (actual_height != branch_ref.height()
            || sum_logical != branch_ref.subtree_logical_length()
            || sum_physical != branch_ref.subtree_physical_length())
    {
        return Err(KernelError::InvalidBlobRange);
    }`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'blob_merkle_btree_fuzz',
      'manifest_branch_tamper_kind_confusion_no_compression_and_fail_closed_gc',
    ],
  },
  {
    id: 'checkpoint-slot-aad-binding-bypass',
    layer: 'L2',
    invariant: 'Checkpoint slot AEAD AAD MUST bind slot index to block active/inactive slot swap attacks',
    file: 'crates/node-substrate/src/engine.rs',
    before: `fn checkpoint_slot_aad(store_id: &[u8; 32], slot: u8, commit_seq: u64) -> [u8; 32] {
    let slot_b = [slot];
    let seq_b = commit_seq.to_be_bytes();
    replica_kernel::domain_separated_hash(AAD_CHECKPOINT_SLOT, &[store_id, &slot_b, &seq_b])
}`,
    after: `fn checkpoint_slot_aad(store_id: &[u8; 32], _slot: u8, commit_seq: u64) -> [u8; 32] {
    let seq_b = commit_seq.to_be_bytes();
    replica_kernel::domain_separated_hash(AAD_CHECKPOINT_SLOT, &[store_id, &seq_b])
}`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'checkpoint_cold_group_commit_fuzz',
      'checkpoint_barriers_slot_swap_aad_lock_unlock_subkey_and_cold_tamper',
    ],
  },
  {
    id: 'cold-record-mac-verification-bypass',
    layer: 'L2',
    invariant: 'ColdRecordEntryV1 reads MUST verify constant-time MAC against master_key and store_id',
    file: 'crates/node-substrate/src/engine.rs',
    before: `        if !ct_eq_32(&self.auth_tag, &expected_tag) {
            return Err(NodeError::Hal(HalError::Store(
                "corrupt cold record mac mismatch".into(),
            )));
        }`,
    after: `        if false && !ct_eq_32(&self.auth_tag, &expected_tag) {
            return Err(NodeError::Hal(HalError::Store(
                "corrupt cold record mac mismatch".into(),
            )));
        }`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'checkpoint_cold_group_commit_fuzz',
      'checkpoint_barriers_slot_swap_aad_lock_unlock_subkey_and_cold_tamper',
    ],
  },
  {
    id: 'cold-record-count-verification-bypass',
    layer: 'L2',
    invariant: 'load_verified_cold_rows_for_object MUST verify cold_record_count to detect missing or injected cold rows',
    file: 'crates/node-substrate/src/engine.rs',
    before: `        if observed_cold_count != expected_cold_count
            || !ct_eq_32(&observed_cold_digest, &expected_cold_digest)
        {
            return Err(NodeError::Hal(HalError::Store(
                "cold record set digest mismatch (missing or injected cold row)".into(),
            )));
        }`,
    after: `        if false && observed_cold_count != expected_cold_count {
            return Err(NodeError::Hal(HalError::Store(
                "cold record set digest mismatch (missing or injected cold row)".into(),
            )));
        }`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'checkpoint_cold_group_commit_fuzz',
      'checkpoint_barriers_slot_swap_aad_lock_unlock_subkey_and_cold_tamper',
    ],
  },
  {
    id: 'cold-record-xor-digest-verification-bypass',
    layer: 'L2',
    invariant: 'load_verified_cold_rows_for_object MUST verify cold_records_digest to detect count-preserving 1-for-1 cold row swaps',
    file: 'crates/node-substrate/src/engine.rs',
    before: `        if observed_cold_count != expected_cold_count
            || !ct_eq_32(&observed_cold_digest, &expected_cold_digest)
        {
            return Err(NodeError::Hal(HalError::Store(
                "cold record set digest mismatch (missing or injected cold row)".into(),
            )));
        }`,
    after: `        if observed_cold_count != expected_cold_count {
            return Err(NodeError::Hal(HalError::Store(
                "cold record set digest mismatch (missing or injected cold row)".into(),
            )));
        }`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'checkpoint_cold_group_commit_fuzz',
      'checkpoint_barriers_slot_swap_aad_lock_unlock_subkey_and_cold_tamper',
    ],
  },
  {
    id: 'cold-record-object-key-binding-bypass',
    layer: 'L2',
    invariant: 'load_verified_cold_rows_for_object MUST bind every cold row KV key to (domain, object, entry.meta.record_id)',
    file: 'crates/node-substrate/src/engine.rs',
    before: `            if key != cold_record_key(domain, object, entry.meta.record_id) {
                return Err(NodeError::Hal(HalError::Store(
                    "corrupt cold record key mismatch".into(),
                )));
            }`,
    after: `            if false && key != cold_record_key(domain, object, entry.meta.record_id) {
                return Err(NodeError::Hal(HalError::Store(
                    "corrupt cold record key mismatch".into(),
                )));
            }`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'checkpoint_cold_group_commit_fuzz',
      'checkpoint_barriers_slot_swap_aad_lock_unlock_subkey_and_cold_tamper',
    ],
  },
  {
    id: 'key-shard-commit-verification-bypass',
    layer: 'L1',
    invariant: 'open_key_distribution_shard MUST verify decrypted PhaseSecret matches signed phase_secret_commit',
    file: 'crates/replica-kernel/src/key_distribution.rs',
    before: `    if protocol_core::derive_phase_secret_commit(domain, &secret) != phase_secret_commit {
        return Err(KernelError::ContentRootMismatch);
    }`,
    after: `    if false && protocol_core::derive_phase_secret_commit(domain, &secret) != phase_secret_commit {
        return Err(KernelError::ContentRootMismatch);
    }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'sharded_key_distribution_scale',
      'sharded_hpke_directional_push_late_joiner_multi_device_and_takeover_bootstrap',
    ],
  },
  {
    id: 'open-grant-phase-access-commit-bypass',
    layer: 'L1',
    invariant: 'open_grant_phase_access_envelope MUST verify decrypted PhaseSecret against expected_commit when present',
    file: 'crates/replica-kernel/src/key_distribution.rs',
    before: `    if let Some(commit) = expected_commit
        && protocol_core::derive_phase_secret_commit(domain, &secret) != commit
    {
        return Err(KernelError::ContentRootMismatch);
    }`,
    after: `    if false
        && let Some(commit) = expected_commit
        && protocol_core::derive_phase_secret_commit(domain, &secret) != commit
    {
        return Err(KernelError::ContentRootMismatch);
    }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'sharded_key_distribution_scale',
      'sharded_hpke_directional_push_late_joiner_multi_device_and_takeover_bootstrap',
    ],
  },
  {
    id: 'domain-key-dist-requires-commit-bypass',
    layer: 'L1',
    invariant: 'DomainControlRecordV1 MUST reject key_distribution without a matching phase_secret_commit',
    file: 'crates/replica-kernel/src/domain.rs',
    before: `        if self.key_distribution.is_some() && self.phase_secret_commit.is_none() {
            return Err(DecodeError::InvalidValue);
        }`,
    after: `        if false && self.key_distribution.is_some() && self.phase_secret_commit.is_none() {
            return Err(DecodeError::InvalidValue);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'sharded_key_distribution_scale',
      'owner_offline_member_relay_corrupt_shard_and_control_rbac_invariants',
    ],
  },
  {
    id: 'finish-gc-sweep-tree-expansion-bypass',
    layer: 'L2',
    invariant: 'finish_gc_sweep MUST re-expand live Merkle B-tree manifests under write_sweep_gate to block Mark->Sweep TOCTOU',
    file: 'crates/node-substrate/src/engine.rs',
    before: `        if !manifest_roots.is_empty() {
            let Some(tree_protected) = self.expand_manifest_roots_for_gc(&manifest_roots).await?
            else {
                return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
            };
            final_reclaimable.retain(|cid| !tree_protected.contains(cid));`,
    after: `        if false && !manifest_roots.is_empty() {
            let Some(tree_protected) = self.expand_manifest_roots_for_gc(&manifest_roots).await?
            else {
                return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
            };
            final_reclaimable.retain(|cid| !tree_protected.contains(cid));`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'blob_merkle_btree_fuzz',
      'manifest_branch_tamper_kind_confusion_no_compression_and_fail_closed_gc',
    ],
  },
  {
    id: 'finalize-sync-tree-blob-downgrade-bypass',
    layer: 'L3',
    invariant: 'FinalizeSync MUST downgrade DurableAckV1 to RecordsOnly when any live Merkle B-tree branch or chunk is missing',
    file: 'crates/peer-fabric/src/engine.rs',
    before: `                let durable_ack = if self.caps.storage_class == StorageClass::Ephemeral {
                    None
                } else if all_blobs_present {`,
    after: `                let durable_ack = if self.caps.storage_class == StorageClass::Ephemeral {
                    None
                } else if true || all_blobs_present {`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blob_merkle_btree_sync',
      'multi_peer_merkle_btree_recursive_backfill_converges_end_to_end',
    ],
  },
  {
    id: 'read-blob-range-plan-chunks-cap-bypass',
    layer: 'L2',
    invariant: 'LocalNode::read_blob_range MUST enforce MAX_READ_BLOB_PLAN_CHUNKS against sub-64 MiB DAG chunk amplification',
    file: 'crates/node-substrate/src/engine.rs',
    before: `                        if plan.len() >= MAX_READ_BLOB_PLAN_CHUNKS {
                            return Err(KernelError::QuotaExceeded.into());
                        }`,
    after: `                        if false && plan.len() >= MAX_READ_BLOB_PLAN_CHUNKS {
                            return Err(KernelError::QuotaExceeded.into());
                        }`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'blob_merkle_btree_fuzz',
      'manifest_branch_tamper_kind_confusion_no_compression_and_fail_closed_gc',
    ],
  },
  {
    id: 'read-blob-range-branch-visits-cap-bypass',
    layer: 'L2',
    invariant: 'LocalNode::read_blob_range MUST enforce MAX_READ_BLOB_BRANCH_VISITS against sub-64 MiB DAG branch amplification',
    file: 'crates/node-substrate/src/engine.rs',
    before: `                    if branch_visits > MAX_READ_BLOB_BRANCH_VISITS {
                        return Err(KernelError::QuotaExceeded.into());
                    }`,
    after: `                    if false && branch_visits > MAX_READ_BLOB_BRANCH_VISITS {
                        return Err(KernelError::QuotaExceeded.into());
                    }`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'blob_merkle_btree_fuzz',
      'manifest_branch_tamper_kind_confusion_no_compression_and_fail_closed_gc',
    ],
  },
  {
    id: 'sync-controls-uc-scope-bypass',
    layer: 'L3',
    invariant: 'PeerLinkReq::SyncControls MUST reject offered UserControl records for users outside the domain scope',
    file: 'crates/peer-fabric/src/engine.rs',
    before: `                    if !allowed_uc_users.contains(&uc.user) {
                        continue;
                    }`,
    after: `                    if false && !allowed_uc_users.contains(&uc.user) {
                        continue;
                    }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'rbsr_sync_adversarial',
      'rbsr_randomized_property_fuzz_budget_dos_aoi_and_push_only_authz',
    ],
  },
];
