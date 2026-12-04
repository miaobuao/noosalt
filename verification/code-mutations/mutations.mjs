/**
 * Declarative cross-crate Rust security code-level mutation catalog.
 *
 * Every mutant here deletes or weakens a REAL production security gate in Rust across
 * `protocol-core`, `replica-kernel`, `node-substrate`, `driver-storage`, `peer-fabric`,
 * and `space-os`.
 *
 * Acceptance law:
 * - Every `before` anchor MUST match EXACTLY ONCE in its target file (no stale or ambiguous anchors).
 * - Applying `before -> after` MUST cause the targeted crate's test suite to FAIL (mutant KILLED).
 * - If any mutant SURVIVES, our real Rust test suite has a coverage blind spot on that security invariant.
 */
export const CODE_SECURITY_MUTATIONS = [
  // ==================== protocol-core ====================
  {
    id: 'rbsr-idlist-bounds-validation-bypass',
    layer: 'protocol-core',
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
    id: 'storage-version-gate-too-new-bypass',
    layer: 'protocol-core',
    invariant: 'evaluate_numeric_storage_gate MUST fail closed on future storage versions instead of accepting downgrade',
    file: 'crates/protocol-core/src/version.rs',
    before: `            StorageVersionDecision::TooNew { found, supported } => {
                Err(StorageGateError::TooNew { found, supported })
            }`,
    after: `            StorageVersionDecision::TooNew { .. } => Ok(StorageGateAction::Ready),`,
    cargoArgs: [
      'test',
      '-p',
      'protocol-core',
      '--locked',
      '--lib',
      'evaluate_storage_gate_enforces_empty_store_and_fail_closed_invariants',
    ],
  },
  {
    id: 'ed25519-verify-strict-downgrade-bypass',
    layer: 'protocol-core',
    invariant: 'verify_ed25519 MUST use verify_strict to reject small-order public keys and non-canonical signatures',
    file: 'crates/protocol-core/src/crypto.rs',
    before: `    vk.verify_strict(digest.as_bytes(), &sig)
        .map_err(|_| CoreError::InvalidSignature)`,
    after: `    ed25519_dalek::Verifier::verify(&vk, digest.as_bytes(), &sig)
        .map_err(|_| CoreError::InvalidSignature)`,
    cargoArgs: [
      'test',
      '-p',
      'protocol-core',
      '--locked',
      '--lib',
      'verify_ed25519_enforces_verify_strict_against_small_order_and_non_canonical_signatures',
    ],
  },
  {
    id: 'non-public-ipv4-cgnat-bypass',
    layer: 'protocol-core',
    invariant: 'is_non_public_ipv4 MUST reject RFC 6598 CGNAT 100.64.0.0/10 addresses across all SSRF boundaries',
    file: 'crates/protocol-core/src/net.rs',
    before: `        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10`,
    after: `        || false // CGNAT 100.64.0.0/10`,
    cargoArgs: [
      'test',
      '-p',
      'protocol-core',
      '--locked',
      '--lib',
      'non_public_ip_classifier_blocks_all_special_ipv4_and_ipv6_ranges',
    ],
  },
  {
    id: 'non-public-ipv6-global-unicast-allowlist-bypass',
    layer: 'protocol-core',
    invariant: 'is_non_public_ipv6 MUST enforce strict 2000::/3 allowlist excluding documentation and Teredo',
    file: 'crates/protocol-core/src/net.rs',
    before: `    let is_public_global =
        (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] == 0x0000));`,
    after: `    let is_public_global = (s[0] & 0xe000) == 0x2000;`,
    cargoArgs: [
      'test',
      '-p',
      'protocol-core',
      '--locked',
      '--lib',
      'non_public_ip_classifier_blocks_all_special_ipv4_and_ipv6_ranges',
    ],
  },

  // ==================== replica-kernel: blob & Merkle B-tree ====================
  {
    id: 'off-policy-reuses-compressed-dedup',
    layer: 'replica-kernel',
    invariant: 'BlobCompressionPolicy::Off MUST NEVER reuse compressed dedup chunks',
    file: 'crates/replica-kernel/src/blob.rs',
    before: 'BlobCompressionPolicy::Off => existing.compression() == BlobCompressionV1::None,',
    after: 'BlobCompressionPolicy::Off => true,',
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'seal_chunk_off_policy_rejects_compressed_dedup_and_enforces_domain_phase_isolation',
    ],
  },
  {
    id: 'manifest-branch-kind-confusion-bypass',
    layer: 'replica-kernel',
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
    layer: 'replica-kernel',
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
    id: 'open-manifest-branch-chunk-id-bypass',
    layer: 'replica-kernel',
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
    layer: 'replica-kernel',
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
    id: 'open-chunk-plaintext-hash-bypass',
    layer: 'replica-kernel',
    invariant: 'open_chunk MUST verify committing plaintext_hash over uncompressed plaintext',
    file: 'crates/replica-kernel/src/blob.rs',
    before: `    if !verify_chunk_plaintext_hash(&plaintext, descriptor.plaintext_hash()) {
        return Err(KernelError::Core(
            protocol_core::CoreError::FingerprintMismatch,
        ));
    }`,
    after: `    if false && !verify_chunk_plaintext_hash(&plaintext, descriptor.plaintext_hash()) {
        return Err(KernelError::Core(
            protocol_core::CoreError::FingerprintMismatch,
        ));
    }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'seal_chunk_off_policy_rejects_compressed_dedup_and_enforces_domain_phase_isolation',
    ],
  },
  {
    id: 'seal-chunk-dedup-plaintext-hash-bypass',
    layer: 'replica-kernel',
    invariant: 'is_dedup_candidate_allowed MUST verify existing.plaintext_hash() matches the incoming chunk plaintext hash',
    file: 'crates/replica-kernel/src/blob.rs',
    before: `    if existing.domain_id() != index_domain
        || existing.logical_len() != logical_length
        || existing.plaintext_hash() != plaintext_hash
    {
        return false;
    }`,
    after: `    let _ = plaintext_hash;
    if existing.domain_id() != index_domain || existing.logical_len() != logical_length {
        return false;
    }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'seal_chunk_off_policy_rejects_compressed_dedup_and_enforces_domain_phase_isolation',
    ],
  },

  // ==================== replica-kernel: causal admission & eviction ====================
  {
    id: 'managers-only-allows-editors',
    layer: 'replica-kernel',
    invariant: 'BaseWritePolicy::ManagersOnly MUST reject plain Editors',
    file: 'crates/replica-kernel/src/causal.rs',
    before: 'BaseWritePolicy::ManagersOnly => role.is_manager_or_owner(),',
    after: 'BaseWritePolicy::ManagersOnly => role.can_edit(),',
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'genesis_enforces_base_write_policy_rejects_editor_managers_only_and_unauthorized_group',
    ],
  },
  {
    id: 'genesis-base-write-policy-bypass',
    layer: 'replica-kernel',
    invariant: 'Genesis admission MUST enforce BaseWritePolicy via check_base_write_policy so Editors cannot forge ManagersOnly or unauthorized Group objects',
    file: 'crates/replica-kernel/src/causal.rs',
    before: `            if !check_base_write_policy(
                domain,
                phase,
                parent_domain,
                spec.write_policy.base(),
                record.context.author.user,
                spec.creator_user,
            ) {
                return AcceptPlan::Rejected {
                    record_id,
                    err: KernelError::Unauthorized,
                };
            }`,
    after: `            if false
                && !check_base_write_policy(
                    domain,
                    phase,
                    parent_domain,
                    spec.write_policy.base(),
                    record.context.author.user,
                    spec.creator_user,
                )
            {
                return AcceptPlan::Rejected {
                    record_id,
                    err: KernelError::Unauthorized,
                };
            }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'genesis_enforces_base_write_policy_rejects_editor_managers_only_and_unauthorized_group',
    ],
  },
  {
    id: 'no-compression-flag-bypass',
    layer: 'replica-kernel',
    invariant: 'ObjectFlags::NO_COMPRESSION MUST reject Zstd chunks',
    file: 'crates/replica-kernel/src/causal.rs',
    before: `    if !flags.contains(ObjectFlags::NO_COMPRESSION) {
        return Ok(());
    }`,
    after: `    if true || !flags.contains(ObjectFlags::NO_COMPRESSION) {
        return Ok(());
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
    id: 'external-payload-retention-bypass',
    layer: 'replica-kernel',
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
    id: 'phase-secret-commit-binding-bypass',
    layer: 'replica-kernel',
    invariant: 'validate_phase_secret MUST reject any candidate PhaseSecret whose hash disagrees with signed phase_secret_commit',
    file: 'crates/replica-kernel/src/causal.rs',
    before: `    if derive_phase_secret_commit(domain.genesis().domain, secret) != expected_commit {
        return Err(KernelError::Unauthorized);
    }`,
    after: `    if false && derive_phase_secret_commit(domain.genesis().domain, secret) != expected_commit {
        return Err(KernelError::Unauthorized);
    }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'kernel_hardening',
      'locked_node_blocks_reinit_adopt_and_gc_and_commit_binds_phase_secret',
    ],
  },
  {
    id: 'preempted-phase-record-admission-bypass',
    layer: 'replica-kernel',
    invariant: 'verify_and_plan_accept MUST reject remote records targeting an Owner-preempted control phase',
    file: 'crates/replica-kernel/src/causal.rs',
    before: `    if domain.is_phase_preempted(record.context.policy_phase) {
        return match origin {`,
    after: `    if false && domain.is_phase_preempted(record.context.policy_phase) {
        return match origin {`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'security_hardening',
      'manager_privilege_boundaries_grant_immutability_and_owner_fork_preemption',
    ],
  },
  {
    id: 'plan-object-eviction-preempted-phase-bypass',
    layer: 'replica-kernel',
    invariant: 'plan_object_eviction MUST retroactively evict admitted records whose control phase is newly preempted by Owner',
    file: 'crates/replica-kernel/src/causal.rs',
    before: `        let phase_preempted = invalidated_phases.contains(&meta.policy_phase);
        let excluded_by_seal = seal_evals
            .get(&meta.policy_phase)
            .is_some_and(|eval| eval.membership(rid) == SealedMembership::Excluded);
        if phase_preempted || excluded_by_seal {
            evicted.insert(rid);
        }`,
    after: `        let _phase_preempted = invalidated_phases.contains(&meta.policy_phase);
        let excluded_by_seal = seal_evals
            .get(&meta.policy_phase)
            .is_some_and(|eval| eval.membership(rid) == SealedMembership::Excluded);
        if excluded_by_seal {
            evicted.insert(rid);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'security_hardening',
      'manager_privilege_boundaries_grant_immutability_and_owner_fork_preemption',
    ],
  },
  {
    id: 'alternate-genesis-tips-divergence',
    layer: 'replica-kernel',
    invariant: 'Any non-genesis Append MUST supersede all alternate Genesis encapsulations from tips',
    file: 'crates/replica-kernel/src/causal.rs',
    before: `            if !tips_removed.contains(&existing_core.canonical_genesis_id) {
                tips_removed.push(existing_core.canonical_genesis_id);
            }`,
    after: `            if false && !tips_removed.contains(&existing_core.canonical_genesis_id) {
                tips_removed.push(existing_core.canonical_genesis_id);
            }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--test',
      'exhaustive_convergence',
      'history_seal_retroactive_reconciliation_converges_across_all_5040_permutations',
    ],
  },

  // ==================== replica-kernel: two-tier strict-hierarchy authority ====================
  {
    id: 'strict-hierarchy-rank-before-bypass',
    layer: 'replica-kernel',
    invariant: 'can_manage_role_transition MUST enforce actor_rank > target_before rank so Managers cannot demote or remove peer Managers or Owners',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `    let before_ok = match target_before {
        Some(r) => actor_rank > (r as u8),
        None => true,
    };`,
    after: `    let before_ok = match target_before {
        Some(r) => actor_rank >= (r as u8),
        None => true,
    };`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'role_intersect_and_strict_hierarchy_laws',
    ],
  },
  {
    id: 'strict-hierarchy-rank-after-bypass',
    layer: 'replica-kernel',
    invariant: 'can_manage_role_transition MUST enforce actor_rank > target_after rank so Managers cannot elevate members to Manager',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `    let after_ok = match target_after {
        Some(r) => actor_rank > (r as u8),
        None => true,
    };`,
    after: `    let after_ok = match target_after {
        Some(r) => actor_rank >= (r as u8),
        None => true,
    };`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'role_intersect_and_strict_hierarchy_laws',
    ],
  },
  {
    id: 'owner-tier1-preemption-revoked-manager-bypass',
    layer: 'replica-kernel',
    invariant: 'Owner revocation or demotion of a Manager MUST deterministically preempt concurrent branches authored by that Manager',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `        if preempted_phases.contains(&id) || id == genesis_id {
            continue;
        }
        if node_tiers.get(&id) != Some(&ControlTier::Manager) {
            continue;
        }
        let Some(node) = nodes.get(&id) else {
            continue;
        };
        if let Some(rev_nodes) = owner_manager_revocations.get(&node.record.author.user)
            && rev_nodes.iter().any(|&w| dag.is_concurrent(id, w))
        {
            preempted_phases.insert(id);
            node_tiers.remove(&id);
        }`,
    after: `        if preempted_phases.contains(&id) || id == genesis_id {
            continue;
        }
        if node_tiers.get(&id) != Some(&ControlTier::Manager) {
            continue;
        }
        let Some(node) = nodes.get(&id) else {
            continue;
        };
        if false
            && let Some(rev_nodes) = owner_manager_revocations.get(&node.record.author.user)
            && rev_nodes.iter().any(|&w| dag.is_concurrent(id, w))
        {
            preempted_phases.insert(id);
            node_tiers.remove(&id);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'concurrent_managers_min_privilege_and_owner_preemption_converge_in_both_orders',
    ],
  },
  {
    id: 'managed-child-creator-role-bypass',
    layer: 'replica-kernel',
    invariant: 'ManagedChild Genesis MUST require the founder to hold Owner or Manager role in the parent domain',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `                // Only parent Owner or Manager may create a ManagedChild private channel!
                if !founder_parent_role.is_manager_or_owner() {
                    return Err(KernelError::Unauthorized);
                }`,
    after: `                if false && !founder_parent_role.is_manager_or_owner() {
                    return Err(KernelError::Unauthorized);
                }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'managed_child_private_channel_sovereignty_and_cascade_revocation',
    ],
  },
  {
    id: 'parent-revocation-barrier-interval-bypass',
    layer: 'replica-kernel',
    invariant: 'has_unrotated_parent_revocation MUST block live child writes across parent revoke-then-reinvite intervals until anchor rotation',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `            for (&rem_cid, rem_users) in &parent_state.head_eval.effective_removals {
                if !locked_past.contains(&rem_cid) && rem_users.contains(&u) {
                    return true;
                }
            }`,
    after: `            for (&rem_cid, rem_users) in &parent_state.head_eval.effective_removals {
                if false && !locked_past.contains(&rem_cid) && rem_users.contains(&u) {
                    return true;
                }
            }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'managed_child_private_channel_sovereignty_and_cascade_revocation',
    ],
  },
  {
    id: 'managed-child-reinvite-interval-strip-bypass',
    layer: 'replica-kernel',
    invariant: 'AdvanceParentAnchor MUST strip child members revoked and re-invited in the parent across the anchor interval',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `            for (&rem_cid, rem_users) in &new_eval.effective_removals {
                if !old_cone.contains(&rem_cid) && rem_users.contains(&u) {
                    stripped.insert(u);
                    break;
                }
            }`,
    after: `            for (&rem_cid, rem_users) in &new_eval.effective_removals {
                if false && !old_cone.contains(&rem_cid) && rem_users.contains(&u) {
                    stripped.insert(u);
                    break;
                }
            }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'managed_child_private_channel_sovereignty_and_cascade_revocation',
    ],
  },
  {
    id: 'transfer-ownership-root-only-bypass',
    layer: 'replica-kernel',
    invariant: 'TransferOwnership MUST be rejected with ParentDomainInvalid on ManagedChild domains',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `        if self.genesis.is_managed_child() {
            if matches!(record.op, DomainControlOp::TransferOwnership { .. }) {
                return Err(KernelError::ParentDomainInvalid);
            }`,
    after: `        if self.genesis.is_managed_child() {
            if false && matches!(record.op, DomainControlOp::TransferOwnership { .. }) {
                return Err(KernelError::ParentDomainInvalid);
            }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'security_hardening',
      'protocol_hierarchy_seal_eviction_and_consistency_invariants',
    ],
  },
  {
    id: 'transfer-ownership-epoch-monotonicity-bypass',
    layer: 'replica-kernel',
    invariant: 'DomainState MUST enforce strict owner_epoch monotonicity and reject stale-epoch TransferOwnership replays',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `        if record.owner_epoch != expected_owner_epoch {
            return Err(KernelError::InvalidControlChain);
        }`,
    after: `        if false && record.owner_epoch != expected_owner_epoch {
            return Err(KernelError::InvalidControlChain);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'security_hardening',
      'protocol_hierarchy_seal_eviction_and_consistency_invariants',
    ],
  },
  {
    id: 'transfer-ownership-owner-only-bypass',
    layer: 'replica-kernel',
    invariant: 'TransferOwnership MUST reject non-Owner actors attempting to transfer domain sovereignty',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `                if actor_role != Role::Owner
                    || *new_owner == base.current_owner
                    || !base.members.contains_key(new_owner)
                {
                    return Err(KernelError::Unauthorized);
                }`,
    after: `                if *new_owner == base.current_owner
                    || !base.members.contains_key(new_owner)
                {
                    return Err(KernelError::Unauthorized);
                }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'security_hardening',
      'manager_privilege_boundaries_grant_immutability_and_owner_fork_preemption',
    ],
  },
  {
    id: 'enable-feature-owner-only-bypass',
    layer: 'replica-kernel',
    invariant: 'EnableFeature MUST reject non-Owner actors attempting to enable domain protocol features',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `            DomainControlOp::EnableFeature { flags } => {
                if actor_role != Role::Owner {
                    return Err(KernelError::Unauthorized);
                }`,
    after: `            DomainControlOp::EnableFeature { flags } => {
                if false && actor_role != Role::Owner {
                    return Err(KernelError::Unauthorized);
                }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'root_transfer_ownership_and_enable_feature_invariants',
    ],
  },
  {
    id: 'grant-phase-access-current-member-bypass',
    layer: 'replica-kernel',
    invariant: 'DomainState MUST reject GrantPhaseAccess targeting a currently removed user even for a historical phase',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `                if role_after_strip(recipient.user).is_none() {
                    return Err(KernelError::Unauthorized);
                }`,
    after: `                if false && role_after_strip(recipient.user).is_none() {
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
    id: 'domain-key-dist-requires-commit-bypass',
    layer: 'replica-kernel',
    invariant: 'DomainControlRecordV1::validate_local_structure MUST reject KeyEpochTransition::Establish on non-Genesis control records at wire decode',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `            DomainControlOp::SetDomainMeta { label, app_tag } => {
                if self.key_epoch.is_establish() {
                    return Err(DecodeError::InvalidValue);
                }`,
    after: `            DomainControlOp::SetDomainMeta { label, app_tag } => {
                if false && self.key_epoch.is_establish() {
                    return Err(DecodeError::InvalidValue);
                }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'non_rotating_inherit_rejects_epoch_rollback_divergent_merge_and_local_decode_asymmetry',
    ],
  },
  {
    id: 'non-rotating-inherit-divergent-epoch-rollback-bypass',
    layer: 'replica-kernel',
    invariant: 'KeyEpochTransition::Inherit MUST fail closed when active unsealed parent branches carry divergent phase secret epochs',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `                let active_commits = unsealed_active_commits(&self.nodes, base);
                if active_commits.len() != 1 {
                    return Err(KernelError::InvalidControlChain);
                }`,
    after: `                let active_commits = unsealed_active_commits(&self.nodes, base);
                if active_commits.is_empty() {
                    return Err(KernelError::InvalidControlChain);
                }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'non_rotating_inherit_rejects_epoch_rollback_divergent_merge_and_local_decode_asymmetry',
    ],
  },
  {
    id: 'managed-child-missing-parent-fail-closed-bypass',
    layer: 'replica-kernel',
    invariant: 'evaluate_cone MUST fail closed (None) for ManagedChild domains whenever parent DomainState is missing',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `    let parent_state = if genesis.is_managed_child() {
        let p = parent?;
        if genesis.parent_domain() != Some(p.genesis.domain) || p.genesis.is_managed_child() {
            return None;
        }
        Some(p)
    } else {
        None
    };`,
    after: `    let parent_state = if genesis.is_managed_child() {
        parent.filter(|p| {
            genesis.parent_domain() == Some(p.genesis.domain) && !p.genesis.is_managed_child()
        })
    } else {
        None
    };`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'managed_child_fails_closed_without_parent_and_rejects_single_node_strip_and_readd',
    ],
  },

  // ==================== replica-kernel: sharded key distribution ====================
  {
    id: 'external-key-dist-owner-coverage-bypass',
    layer: 'replica-kernel',
    invariant: 'validate_key_distribution_payload MUST verify External owner_shard targets sovereign Owner and passes Merkle proof verification against shards_root',
    file: 'crates/replica-kernel/src/key_distribution.rs',
    before: `            if owner_shard.shard_index() >= sc
                || owner_shard.first_user() != ctx.owner
                || owner_shard.last_user() != ctx.owner
                || owner_shard.entries().len() > (rc as usize)
            {
                return Err(KernelError::Unauthorized);
            }
            owner_proof.verify_shard(*shards_root, owner_shard)?;`,
    after: `            if false
                && (owner_shard.shard_index() >= sc
                    || owner_shard.first_user() != ctx.owner
                    || owner_shard.last_user() != ctx.owner
                    || owner_shard.entries().len() > (rc as usize))
            {
                return Err(KernelError::Unauthorized);
            }
            let _ = (owner_proof, owner_shard);`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'validate_key_distribution_rejects_forged_external_and_verifies_inline_plan_root_always',
    ],
  },
  {
    id: 'key-shard-merkle-root-check-bypass',
    layer: 'replica-kernel',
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
    id: 'key-shard-commit-verification-bypass',
    layer: 'replica-kernel',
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
    layer: 'replica-kernel',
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
    id: 'key-dist-inline-device-active-bypass',
    layer: 'replica-kernel',
    invariant: 'validate_key_distribution_payload MUST reject Inline key-distribution shards targeting retired or unauthorized devices',
    file: 'crates/replica-kernel/src/key_distribution.rs',
    before: `                    if !dev_ok {
                        return Err(KernelError::DeviceRetired);
                    }`,
    after: `                    if false && !dev_ok {
                        return Err(KernelError::DeviceRetired);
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
    id: 'user-control-prev-hash-splicing-bypass',
    layer: 'replica-kernel',
    invariant: 'UserControlState::apply MUST enforce exact prev_hash ancestry so forked tails cannot splice onto another branch',
    file: 'crates/replica-kernel/src/identity.rs',
    before: `            let Some(parent) = self.nodes.get(&record.prev_hash) else {
                return Err(KernelError::InvalidControlChain);
            };
            if record.seq != parent.seq.saturating_add(1) {
                return Err(KernelError::InvalidControlChain);
            }
            let ancestors = self.collect_linear_past(record.prev_hash)?;`,
    after: `            let parent_hash = if self.nodes.contains_key(&record.prev_hash) {
                record.prev_hash
            } else if let Some(tip) = self.canonical_tip {
                tip
            } else {
                return Err(KernelError::InvalidControlChain);
            };
            let Some(parent) = self.nodes.get(&parent_hash) else {
                return Err(KernelError::InvalidControlChain);
            };
            if record.seq != parent.seq.saturating_add(1) {
                return Err(KernelError::InvalidControlChain);
            }
            let ancestors = self.collect_linear_past(parent_hash)?;`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'identity::tests::root_key_retirement_deterministically_preempts_compromised_device_fork_and_rejects_splicing',
    ],
  },
  {
    id: 'user-control-irreversible-retire-monotonic-bypass',
    layer: 'replica-kernel',
    invariant: 'UserControlState::rebuild_derived MUST keep RetireDevice irreversible and monotonic across concurrent RootKey and ManagementDevice branches',
    file: 'crates/replica-kernel/src/identity.rs',
    before: `        let mut retired_devices: BTreeSet<DeviceId> = BTreeSet::new();
        for &(_, h) in &sorted {
            let Some(rec) = self.nodes.get(&h) else {
                continue;
            };
            if let UserControlOp::RetireDevice { device } = rec.op {
                let signer_authorized = match rec.signer {
                    UserControlSigner::RootKey => true,
                    UserControlSigner::ManagementDevice(dev) => {
                        authorized_devices.contains_key(&dev)
                    }
                };
                if signer_authorized && authorized_devices.contains_key(&device) {
                    retired_devices.insert(device);
                }
            }
        }`,
    after: `        let mut retired_devices: BTreeSet<DeviceId> = BTreeSet::new();
        for &(_, h) in &sorted {
            if preempted.contains(&h) {
                continue;
            }
            let Some(rec) = self.nodes.get(&h) else {
                continue;
            };
            if let UserControlOp::RetireDevice { device } = rec.op {
                let signer_authorized = match rec.signer {
                    UserControlSigner::RootKey => true,
                    UserControlSigner::ManagementDevice(dev) => {
                        authorized_devices.contains_key(&dev)
                            && !root_nodes.iter().any(|&(rh, _)| {
                                !is_user_control_ancestor_or_eq(&self.nodes, h, rh)
                                    && !is_user_control_ancestor_or_eq(&self.nodes, rh, h)
                            })
                    }
                };
                if signer_authorized && authorized_devices.contains_key(&device) {
                    retired_devices.insert(device);
                }
            }
        }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'identity::tests::retire_device_is_irreversible_across_concurrent_root_and_manager_branches_in_all_orders',
    ],
  },
  {
    id: 'cross-epoch-stale-owner-preemption-bypass',
    layer: 'replica-kernel',
    invariant: 'evaluate_cone MUST preempt lower-epoch control branches not strictly preceding the winning TransferOwnership into epoch + 1',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `                if let Some(&next_win) = transfer_winner_by_epoch.get(&epoch.saturating_add(1))
                    && !dag.is_strict_ancestor(id, next_win)
                {
                    preempted_phases.insert(id);
                }`,
    after: `                if false
                    && let Some(&next_win) = transfer_winner_by_epoch.get(&epoch.saturating_add(1))
                    && !dag.is_strict_ancestor(id, next_win)
                {
                    preempted_phases.insert(id);
                }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'authority::tests::cross_epoch_stale_owner_branches_are_preempted_across_multiple_transfers',
    ],
  },
  {
    id: 'transfer-ownership-non-grindable-tiebreak-bypass',
    layer: 'replica-kernel',
    invariant: 'TransferOwnership tie-break MUST sort by non-grindable semantic fields rather than raw DomainControlId',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `            valid_candidates.sort_by_key(|&cid| {
                let digest = nodes
                    .get(&cid)
                    .map_or([0u8; 32], |n| transfer_tiebreak_digest(&n.record));
                (digest, cid)
            });`,
    after: `            valid_candidates.sort();`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'authority::tests::transfer_ownership_tiebreak_is_non_grindable_by_rotation_randomness',
    ],
  },
  {
    id: 'concurrent-non-sealing-sibling-seal-bypass',
    layer: 'replica-kernel',
    invariant: 'reduce_branch_sealed_phases MUST close concurrent non-sealing sibling branches sharing the pre-revocation epoch sealed by a revocation',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `            for &s in branch_sealers {
                let shares_epoch = epoch_roots.is_empty()
                    || epoch_roots.iter().any(|&a| dag.is_strict_ancestor(a, s));
                if dag.is_concurrent(p, s) && shares_epoch {
                    applicable_sealers.push(s);
                }
            }`,
    after: `            for &s in branch_sealers {
                let shares_epoch = epoch_roots.is_empty()
                    || epoch_roots.iter().any(|&a| dag.is_strict_ancestor(a, s));
                if false && dag.is_concurrent(p, s) && shares_epoch {
                    applicable_sealers.push(s);
                }
            }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'authority::tests::concurrent_non_sealing_sibling_is_sealed_without_sealing_post_revocation_epoch',
    ],
  },
  {
    id: 'mandatory-key-rotation-commit-reuse-bypass',
    layer: 'replica-kernel',
    invariant: 'apply_control_verified_mode MUST reject reusing any causal ancestor phase_secret_commit on mandatory key rotations',
    file: 'crates/replica-kernel/src/authority.rs',
    before: `                let reused_commit = if is_head_continuation {
                    self.nodes
                        .values()
                        .any(|n| n.admitted_effective_commit == *commit)
                } else {
                    let ancestor_ids = collect_past(&self.nodes, record.parents.iter().copied());
                    ancestor_ids.iter().any(|aid| {
                        self.nodes
                            .get(aid)
                            .is_some_and(|n| n.admitted_effective_commit == *commit)
                    })
                };
                if reused_commit {
                    return Err(KernelError::InvalidControlChain);
                }`,
    after: `                let reused_commit = if is_head_continuation {
                    self.nodes
                        .values()
                        .any(|n| n.admitted_effective_commit == *commit)
                } else {
                    let ancestor_ids = collect_past(&self.nodes, record.parents.iter().copied());
                    ancestor_ids.iter().any(|aid| {
                        self.nodes
                            .get(aid)
                            .is_some_and(|n| n.admitted_effective_commit == *commit)
                    })
                };
                if false && reused_commit {
                    return Err(KernelError::InvalidControlChain);
                }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'authority::tests::mandatory_key_rotation_rejects_missing_zero_or_reused_commit_and_missing_key_dist',
    ],
  },
  {
    id: 'key-dist-external-threshold-bypass',
    layer: 'replica-kernel',
    invariant: 'validate_key_distribution_payload MUST reject External key distribution below the Inline recipient threshold',
    file: 'crates/replica-kernel/src/key_distribution.rs',
    before: `            if (rc as usize) <= KEY_DIST_INLINE_MAX_RECIPIENTS {
                return Err(KernelError::InvalidControlChain);
            }`,
    after: `            if false && (rc as usize) <= KEY_DIST_INLINE_MAX_RECIPIENTS {
                return Err(KernelError::InvalidControlChain);
            }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'key_distribution::tests::validate_key_distribution_rejects_forged_external_and_verifies_inline_plan_root_always',
    ],
  },
  {
    id: 'causal-policy-phase-parent-order-bypass',
    layer: 'replica-kernel',
    invariant: 'verify_and_plan_accept MUST reject data records whose policy_phase does not causally descend from every parent record policy_phase',
    file: 'crates/replica-kernel/src/causal.rs',
    before: `                    if p_meta.domain != record.context.domain
                        || p_meta.object != record.context.object
                        || !domain.is_ancestor_or_eq(p_meta.policy_phase, phase)
                    {`,
    after: `                    if p_meta.domain != record.context.domain
                        || p_meta.object != record.context.object
                    {`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'causal::tests::verify_and_plan_accept_rejects_policy_phase_older_than_parent_phase',
    ],
  },

  // ==================== node-substrate: normalized ACID KV, GC & blob store ====================
  {
    id: 'indeterminate-commit-gate-bypass',
    layer: 'node-substrate',
    invariant: 'IndeterminateCommit latch MUST block subsequent writes and GC Sweep until recover_from_store()',
    file: 'crates/node-substrate/src/lifecycle.rs',
    before: `        if let Some(reason) = guard.as_ref() {
            return Err(NodeError::IndeterminateCommit(reason.clone()));
        }`,
    after: `        if false && guard.is_some() {
            return Err(NodeError::IndeterminateCommit(String::new()));
        }`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'substrate_fault_and_gc_exhaustive',
      'indeterminate_commit_fault_matrix_blocks_writes_and_gc_until_recovery',
    ],
  },
  {
    id: 'kernel-store-unversioned-nonempty-bootstrap-bypass',
    layer: 'node-substrate',
    invariant: 'LocalNode::open_store MUST refuse bootstrapping a non-empty kernel store missing META_KEY_KERNEL_STORE_VERSION',
    file: 'crates/node-substrate/src/lifecycle.rs',
    before: `            for &ns in ALL_KERNEL_NAMESPACES {
                if !store
                    .scan_range(ns, KeyRange { prefix: Vec::new() }, None, one)
                    .await?
                    .entries()
                    .is_empty()
                {
                    empty = false;
                    break;
                }
            }`,
    after: `            for &ns in ALL_KERNEL_NAMESPACES {
                if false
                    && !store
                        .scan_range(ns, KeyRange { prefix: Vec::new() }, None, one)
                        .await?
                        .entries()
                        .is_empty()
                {
                    empty = false;
                    break;
                }
            }`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'fine_grained_kv_group_commit_tamper_and_scale',
      'storage_version_gate_enforces_v1_and_rejects_future_or_unversioned_stores',
    ],
  },
  {
    id: 'object-head-row-aead-fail-closed-bypass',
    layer: 'node-substrate',
    invariant: 'LocalNode::load_object_head_cached MUST fail closed on corrupt or cross-object transplanted NS_OBJECTS rows',
    file: 'crates/node-substrate/src/lifecycle.rs',
    before: `        let head = unseal_object_head_row(&master_key, &store_id, domain, object, &raw)?;`,
    after: `        let Ok(head) = unseal_object_head_row(&master_key, &store_id, domain, object, &raw) else {
            return Ok(None);
        };`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'fine_grained_kv_group_commit_tamper_and_scale',
      'offline_row_tamper_and_cross_object_row_transplant_are_rejected_fail_closed',
    ],
  },
  {
    id: 'record-row-auth-verification-bypass',
    layer: 'node-substrate',
    invariant: 'LocalNode::load_record_row_verified MUST verify NS_RECORDS row binding and store_id-bound MAC on every read',
    file: 'crates/node-substrate/src/lifecycle.rs',
    before: `        let row = StoredRecordRowV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
        row.verify_authenticated(&master_key, &store_id, domain, object, record_id)?;`,
    after: `        let row = StoredRecordRowV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
        let _ = (&master_key, &store_id, domain, object, record_id);`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'fine_grained_kv_group_commit_tamper_and_scale',
      'offline_row_tamper_and_cross_object_row_transplant_are_rejected_fail_closed',
    ],
  },
  {
    id: 'phase-secret-row-aead-cold-boot-fail-closed-bypass',
    layer: 'node-substrate',
    invariant: 'Cold boot MUST fail closed when any persisted NS_PHASE_SECRETS AEAD row is corrupted or tampered',
    file: 'crates/node-substrate/src/lifecycle.rs',
    before: `                let secret = unseal_phase_secret_row(master_key, store_id, domain, phase, &raw)?;`,
    after: `                let Ok(secret) = unseal_phase_secret_row(master_key, store_id, domain, phase, &raw)
                else {
                    continue;
                };`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'fine_grained_kv_group_commit_tamper_and_scale',
      'offline_row_tamper_and_cross_object_row_transplant_are_rejected_fail_closed',
    ],
  },
  {
    id: 'gc-pending-deps-tracking-bypass',
    layer: 'node-substrate',
    invariant: 'LocalNode MUST record unresolved pending dependencies so Conservative GC aborts fail-closed',
    file: 'crates/node-substrate/src/lifecycle.rs',
    before: `        self.pending_deps.insert(rid, dep);`,
    after: `        let _ = (rid, dep);`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'substrate_differential_state_fuzz',
      'managed_child_parent_sovereignty_cascade_and_pending_seal_eviction',
    ],
  },
  {
    id: 'finish-gc-sweep-live-object-reverify-bypass',
    layer: 'node-substrate',
    invariant: 'finish_gc_sweep MUST walk write-barrier and leased NS_OBJECTS heads under write_sweep_gate to protect concurrently rooted or leased chunks',
    file: 'crates/node-substrate/src/gc.rs',
    before: `            if let Some((live_chunks, live_roots, live_objs)) =
                self.load_object_live_refs_for_gc(dom_id, obj_id).await?
            {
                protected.extend(live_chunks);`,
    after: `            if let Some((live_chunks, live_roots, live_objs)) =
                self.load_object_live_refs_for_gc(dom_id, obj_id).await?
            {
                let _ = live_chunks;`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'substrate_fault_and_gc_exhaustive',
      'concurrent_step_bounded_gc_mark_sweep_races_and_monotonic_pin_reboot_safety',
    ],
  },
  {
    id: 'finish-gc-sweep-write-barrier-chunks-bypass',
    layer: 'node-substrate',
    invariant: 'finish_gc_sweep MUST protect concurrently admitted chunks captured by the GC write barrier during the Mark-to-Sweep window',
    file: 'crates/node-substrate/src/gc.rs',
    before: `        protected.extend(barrier_chunks);

        let Some((lw_chunks, mut manifest_roots)) = self.collect_local_work_protection()? else {`,
    after: `        let _ = barrier_chunks;

        let Some((lw_chunks, mut manifest_roots)) = self.collect_local_work_protection()? else {`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'substrate_fault_and_gc_exhaustive',
      'concurrent_step_bounded_gc_mark_sweep_races_and_monotonic_pin_reboot_safety',
    ],
  },
  {
    id: 'gc-retention-pin-protection-bypass',
    layer: 'node-substrate',
    invariant: 'Conservative GC MUST protect all chunks referenced by active monotonic-TTL RetentionPins',
    file: 'crates/node-substrate/src/gc.rs',
    before: `        for pin in self.retention_pins.values() {
            if pin.is_active(boot_epoch, mono_ms) {
                protected.extend(pin.protected_chunks.iter().copied());
            }
        }`,
    after: `        for pin in self.retention_pins.values() {
            if false && pin.is_active(boot_epoch, mono_ms) {
                protected.extend(pin.protected_chunks.iter().copied());
            }
        }`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'substrate_fault_and_gc_exhaustive',
      'concurrent_step_bounded_gc_mark_sweep_races_and_monotonic_pin_reboot_safety',
    ],
  },
  {
    id: 'gc-object-lease-protection-bypass',
    layer: 'node-substrate',
    invariant: 'Conservative GC Sweep MUST protect chunks held by concurrent runtime ObjectLeases',
    file: 'crates/node-substrate/src/gc.rs',
    before: `        for lease in self.object_leases.values() {
            protected.extend(lease.chunks.iter().copied());
        }`,
    after: `        for lease in self.object_leases.values() {
            let _ = lease;
        }`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'substrate_fault_and_gc_exhaustive',
      'concurrent_step_bounded_gc_mark_sweep_races_and_monotonic_pin_reboot_safety',
    ],
  },
  {
    id: 'gc-manifest-branch-fail-closed-bypass',
    layer: 'node-substrate',
    invariant: 'Conservative GC MUST fail closed when a live Merkle B-tree ManifestBranch chunk is missing or corrupt',
    file: 'crates/node-substrate/src/gc.rs',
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
    id: 'finish-gc-sweep-tree-expansion-bypass',
    layer: 'node-substrate',
    invariant: 'finish_gc_sweep MUST re-expand live Merkle B-tree manifests under write_sweep_gate to block Mark->Sweep TOCTOU',
    file: 'crates/node-substrate/src/gc.rs',
    before: `        if !manifest_roots.is_empty() {
            let Some(tree_protected) = self.expand_manifest_roots_for_gc(&manifest_roots).await?
            else {
                return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
            };
            protected.extend(tree_protected);
        }`,
    after: `        if false && !manifest_roots.is_empty() {
            let Some(tree_protected) = self.expand_manifest_roots_for_gc(&manifest_roots).await?
            else {
                return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
            };
            protected.extend(tree_protected);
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
    id: 'read-blob-range-plan-chunks-cap-bypass',
    layer: 'node-substrate',
    invariant: 'LocalNode::read_blob_range MUST enforce MAX_READ_BLOB_PLAN_CHUNKS against sub-64 MiB DAG chunk amplification',
    file: 'crates/node-substrate/src/blob_store.rs',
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
    layer: 'node-substrate',
    invariant: 'LocalNode::read_blob_range MUST enforce MAX_READ_BLOB_BRANCH_VISITS against sub-64 MiB DAG branch amplification',
    file: 'crates/node-substrate/src/blob_store.rs',
    before: `                    if branch_visits > MAX_READ_BLOB_BRANCH_VISITS {
                        return Err(KernelError::QuotaExceeded.into());
                    }
                    let raw = self`,
    after: `                    if false && branch_visits > MAX_READ_BLOB_BRANCH_VISITS {
                        return Err(KernelError::QuotaExceeded.into());
                    }
                    let raw = self`,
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
    id: 'blob-physical-quota-check-bypass',
    layer: 'node-substrate',
    invariant: 'ChunkQuotaLedger::check_additional_bytes MUST enforce configured physical storage quota fail-closed',
    file: 'crates/node-substrate/src/blob_store.rs',
    before: `        if !check_quota_limit(
            self.stats.physical_bytes,
            additional_physical,
            self.physical_quota_bytes,
        ) {
            return Err(NodeError::QuotaExceeded);
        }`,
    after: `        if false
            && !check_quota_limit(
                self.stats.physical_bytes,
                additional_physical,
                self.physical_quota_bytes,
            )
        {
            return Err(NodeError::QuotaExceeded);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'streaming_blob_io',
      'streaming_blob_write_enforces_physical_quota_early_across_concurrent_sessions',
    ],
  },
  {
    id: 'blob-quota-limit-arithmetic-bypass',
    layer: 'node-substrate',
    invariant: 'check_quota_limit MUST reject additions exceeding configured physical storage quota across streaming and batch writes',
    file: 'crates/node-substrate/src/blob_store.rs',
    before: `pub(crate) const fn check_quota_limit(current: u64, additional: u64, quota: Option<u64>) -> bool {
    match quota {
        Some(limit) => match current.checked_add(additional) {
            Some(total) => total <= limit,
            None => false,
        },
        None => true,
    }
}`,
    after: `pub(crate) const fn check_quota_limit(_current: u64, _additional: u64, _quota: Option<u64>) -> bool {
    true
}`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'streaming_blob_io',
      'streaming_blob_write_enforces_physical_quota_early_across_concurrent_sessions',
    ],
  },

  // ==================== driver-storage ====================
  {
    id: 'storage-foreign-sqlite-db-bootstrap-bypass',
    layer: 'driver-storage',
    invariant: 'SqliteRawStore::open MUST refuse bootstrapping non-empty foreign SQLite databases',
    file: 'crates/driver-storage/src/sqlite.rs',
    before: `        let is_empty = existing_objects == 0;`,
    after: `        let is_empty = true || existing_objects == 0;`,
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

  // ==================== peer-fabric ====================
  {
    id: 'inbound-edit-delta-policy-bypass',
    layer: 'peer-fabric',
    invariant: 'Inbound EphemeralTarget::EditDelta MUST verify object-level WritePolicy',
    file: 'crates/peer-fabric/src/gossip.rs',
    before: `                            if !self
                                .node
                                .can_user_edit_object(domain, obj_id, author.user)
                                .await?
                            {
                                return Ok(followups);
                            }`,
    after: `                            if false
                                && !self
                                    .node
                                    .can_user_edit_object(domain, obj_id, author.user)
                                    .await?
                            {
                                return Ok(followups);
                            }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'fabric_hardening',
      'inbound_edit_delta_policy_elastic_drop_quota_persisted_invites_and_pairing_guard',
    ],
  },
  {
    id: 'ceremony-invitation-endpoint-binding-bypass',
    layer: 'peer-fabric',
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
    layer: 'peer-fabric',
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
    layer: 'peer-fabric',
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
    layer: 'peer-fabric',
    invariant: 'Custodian Drop watermark MUST scan strictly above subscriber start_after cursor',
    file: 'crates/peer-fabric/src/drop/custodian.rs',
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
    id: 'peer-link-member-gate-bypass',
    layer: 'peer-fabric',
    invariant: 'PeerLink unified pre-dispatch domain membership gate MUST reject non-members on all domain RPCs',
    file: 'crates/peer-fabric/src/sync.rs',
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
    id: 'rbsr-reconcile-aoi-intersection-bypass',
    layer: 'peer-fabric',
    invariant: 'PeerLinkReq::Reconcile MUST intersect local AOI with remote AOI to prevent out-of-AOI record ID disclosure',
    file: 'crates/peer-fabric/src/sync.rs',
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
    id: 'rbsr-fetch-records-aoi-scope-bypass',
    layer: 'peer-fabric',
    invariant: 'PeerLinkReq::FetchRecords MUST strictly enforce shared AOI intersection before serving records',
    file: 'crates/peer-fabric/src/sync.rs',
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
    id: 'finalize-sync-tree-blob-downgrade-bypass',
    layer: 'peer-fabric',
    invariant: 'FinalizeSync MUST downgrade DurableAckV1 to RecordsOnly when any live Merkle B-tree branch or chunk is missing',
    file: 'crates/peer-fabric/src/sync.rs',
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
    id: 'fetch-chunks-cross-domain-oracle-bypass',
    layer: 'peer-fabric',
    invariant: 'PeerLinkReq::FetchChunks MUST verify domain chunk ownership before serving raw blob chunks',
    file: 'crates/peer-fabric/src/sync.rs',
    before: `                    if self.node.domain_owns_blob_chunk_async(domain, id).await?
                        && let Some(raw) = self.node.get_raw_blob_chunk(id).await?`,
    after: `                    if (true || self.node.domain_owns_blob_chunk_async(domain, id).await?)
                        && let Some(raw) = self.node.get_raw_blob_chunk(id).await?`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'security_hardening',
      'fetch_chunks_blocks_cross_domain_chunk_oracle',
    ],
  },
  {
    id: 'fetch-key-shard-self-only-bypass',
    layer: 'peer-fabric',
    invariant: 'PeerLinkReq::FetchKeyShard MUST enforce self-only user scope to block cross-user enumeration',
    file: 'crates/peer-fabric/src/sync.rs',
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
    id: 'sync-controls-push-only-authz-bypass',
    layer: 'peer-fabric',
    invariant: 'PeerLinkReq::SyncControls push_only MUST verify active domain membership or a cryptographically verified control chain push before acknowledging',
    file: 'crates/peer-fabric/src/control_sync.rs',
    before: `        let valid_control_chain_push = push_only && offered_scoped_dcs > 0 && all_scoped_dcs_valid;
        if self.node.effective_role(domain, peer.user)?.is_none() && !valid_control_chain_push {
            return Ok(PeerLinkResp::Unauthorized);
        }

        if push_only {`,
    after: `        let valid_control_chain_push = push_only;
        let _ = (offered_scoped_dcs, all_scoped_dcs_valid);
        if self.node.effective_role(domain, peer.user)?.is_none() && !valid_control_chain_push {
            return Ok(PeerLinkResp::Unauthorized);
        }

        if push_only {`,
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
    id: 'retention-pin-max-chunks-bypass',
    layer: 'node-substrate',
    invariant: 'LocalNode::pin_retention MUST reject single or merged RetentionPin sets exceeding MAX_RETENTION_PIN_CHUNKS so cold reboot never sees undecodable pin rows',
    file: 'crates/node-substrate/src/gc.rs',
    before: `            if merged.protected_chunks.len() > MAX_RETENTION_PIN_CHUNKS {
                return Err(KernelError::QuotaExceeded.into());
            }`,
    after: `            if false && merged.protected_chunks.len() > MAX_RETENTION_PIN_CHUNKS {
                return Err(KernelError::QuotaExceeded.into());
            }`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'substrate_fault_and_gc_exhaustive',
      'retention_pin_rejects_oversized_single_row_and_sharded_pins_survive_cold_reboot',
    ],
  },
  {
    id: 'gc-pending-domain-isolation-protect-bypass',
    layer: 'node-substrate',
    invariant: 'filter_reclaimable_for_pending_domains MUST protect chunks whose CipherHeaderV1 domain_id has unresolved pending_deps',
    file: 'crates/node-substrate/src/gc.rs',
    before: `            if !pending_domains.contains(&dom_id) {
                safe.push(cid);
            }`,
    after: `            let _ = dom_id;
            safe.push(cid);`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--test',
      'substrate_fault_and_gc_exhaustive',
      'pending_deps_isolated_per_domain_and_cleared_on_register_phase_secret',
    ],
  },
  {
    id: 'sync-controls-uc-scope-bypass',
    layer: 'peer-fabric',
    invariant: 'PeerLinkReq::SyncControls MUST reject offered UserControl records for users outside the domain scope',
    file: 'crates/peer-fabric/src/control_sync.rs',
    before: `                let filtered_ucs: Vec<_> = offered_user_controls
                    .into_iter()
                    .filter(|uc| allowed_uc_users.contains(&uc.user))
                    .collect();`,
    after: `                let filtered_ucs: Vec<_> = offered_user_controls
                    .into_iter()
                    .filter(|_uc| true)
                    .collect();`,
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
    id: 'seal-phase-secrets-parent-barrier-bypass',
    layer: 'peer-fabric',
    invariant: 'seal_authorized_phase_secrets MUST refuse sealing envelopes while an unrotated parent revocation barrier is active',
    file: 'crates/peer-fabric/src/control_sync.rs',
    before: `        if dom.has_unrotated_parent_revocation(parent_state.as_ref()) {
            return Ok(out);
        }`,
    after: `        if false && dom.has_unrotated_parent_revocation(parent_state.as_ref()) {
            return Ok(out);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'kernel_hardening',
      'child_invite_and_fetch_phase_secrets_enforce_revocation_parent_barrier_and_preemption',
    ],
  },
  {
    id: 'seal-phase-secrets-preempted-phase-bypass',
    layer: 'peer-fabric',
    invariant: 'seal_authorized_phase_secrets MUST refuse sealing envelopes for preempted phases',
    file: 'crates/peer-fabric/src/control_sync.rs',
    before: `            if dom.is_phase_preempted(phase_cid) {
                continue;
            }`,
    after: `            if false && dom.is_phase_preempted(phase_cid) {
                continue;
            }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'kernel_hardening',
      'child_invite_and_fetch_phase_secrets_enforce_revocation_parent_barrier_and_preemption',
    ],
  },
  {
    id: 'invite-child-members-active-role-bypass',
    layer: 'peer-fabric',
    invariant: 'invite_child_members MUST skip revoked or non-member users when sending ChildDomainInvite drops',
    file: 'crates/peer-fabric/src/facade_impl.rs',
    before: `                if dom.effective_role(member, parent_state.as_ref()).is_none() {
                    continue;
                }`,
    after: `                if false && dom.effective_role(member, parent_state.as_ref()).is_none() {
                    continue;
                }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'kernel_hardening',
      'child_invite_and_fetch_phase_secrets_enforce_revocation_parent_barrier_and_preemption',
    ],
  },
  {
    id: 'session-handshake-unknown-device-oracle-bypass',
    layer: 'peer-fabric',
    invariant: 'Session preamble handler MUST silently drop unknown or retired devices before VersionMismatch/Auth to prevent pre-auth identity oracle',
    file: 'crates/peer-fabric/src/engine.rs',
    before: `                if !self.is_local_device_unlocked_and_active()
                    || !self
                        .node
                        .is_device_active(client_auth.hello.device)
                        .unwrap_or(false)
                    || client_auth`,
    after: `                if !self.is_local_device_unlocked_and_active()
                    || (false
                        && !self
                            .node
                            .is_device_active(client_auth.hello.device)
                            .unwrap_or(false))
                    || client_auth`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'transport_and_gossip_security',
      'single_alpn_session_reuse_handshake_oracle_and_version_mismatch',
    ],
  },
  {
    id: 'session-handshake-locked-node-oracle-bypass',
    layer: 'peer-fabric',
    invariant: 'Session preamble handler MUST silently drop handshakes while local node is locked before emitting VersionMismatch/Auth',
    file: 'crates/peer-fabric/src/engine.rs',
    before: `                if !self.is_local_device_unlocked_and_active()
                    || !self
                        .node
                        .is_device_active(client_auth.hello.device)`,
    after: `                if (false && !self.is_local_device_unlocked_and_active())
                    || !self
                        .node
                        .is_device_active(client_auth.hello.device)`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'transport_and_gossip_security',
      'single_alpn_session_reuse_handshake_oracle_and_version_mismatch',
    ],
  },
  {
    id: 'session-handshake-client-hello-signature-bypass',
    layer: 'peer-fabric',
    invariant: 'Session preamble handler MUST cryptographically verify client_auth.verify_client_hello before VersionMismatch/Auth to prevent spoofed DeviceRef probing',
    file: 'crates/peer-fabric/src/engine.rs',
    before: `                    || client_auth
                        .verify_client_hello(peer_endpoint, self.endpoint_id())
                        .is_err()`,
    after: `                    || (false
                        && client_auth
                            .verify_client_hello(peer_endpoint, self.endpoint_id())
                            .is_err())`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'transport_and_gossip_security',
      'single_alpn_session_reuse_handshake_oracle_and_version_mismatch',
    ],
  },
  {
    id: 'direct-stream-inbound-write-role-bypass',
    layer: 'peer-fabric',
    invariant: 'Inbound DirectStreamMode::Write MUST enforce role.can_edit() so Viewers cannot open write streams',
    file: 'crates/peer-fabric/src/direct.rs',
    before: `                    if open.mode == DirectStreamMode::Write {
                        if !role.can_edit() {
                            authorized = false;
                        } else if let Some(oid) = open.object {`,
    after: `                    if open.mode == DirectStreamMode::Write {
                        if false && !role.can_edit() {
                            authorized = false;
                        } else if let Some(oid) = open.object {`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'transport_and_gossip_security',
      'direct_stream_symmetric_reverse_open_rbac_and_three_tier_revocation_teardown',
    ],
  },
  {
    id: 'direct-stream-inbound-write-object-policy-bypass',
    layer: 'peer-fabric',
    invariant: 'Inbound DirectStreamMode::Write targeting an object MUST enforce can_user_edit_object()',
    file: 'crates/peer-fabric/src/direct.rs',
    before: `                        } else if let Some(oid) = open.object {
                            authorized = self
                                .node
                                .can_user_edit_object(open.domain, oid, peer_device.user)
                                .await?;
                        }`,
    after: `                        } else if let Some(oid) = open.object {
                            let _ = (oid, peer_device.user);
                            authorized = true;
                        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'transport_and_gossip_security',
      'direct_stream_symmetric_reverse_open_rbac_and_three_tier_revocation_teardown',
    ],
  },
  {
    id: 'gossip-ephemeral-scope-binding-bypass',
    layer: 'peer-fabric',
    invariant: 'Inbound GossipFrameV1::Ephemeral MUST enforce exact TopicScope match against target.object()',
    file: 'crates/peer-fabric/src/gossip.rs',
    before: `                        if scope != expected_scope {
                            return Ok(followups);
                        }`,
    after: `                        if false && scope != expected_scope {
                            return Ok(followups);
                        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'transport_and_gossip_security',
      'gossip_object_subtopics_retiring_drain_bootstrap_cap_and_peer_query_offer_oracle_guard',
    ],
  },
  {
    id: 'gossip-peer-query-blob-cross-domain-oracle-bypass',
    layer: 'peer-fabric',
    invariant: 'Inbound GossipFrameV1::PeerQuery(BlobChunk) MUST verify domain_owns_blob_chunk_async before advertising PeerOffer',
    file: 'crates/peer-fabric/src/gossip.rs',
    before: `                                    // Cross-domain chunk oracle guard: ONLY advertise chunks owned by \`domain\`!
                                    if self.node.domain_owns_blob_chunk_async(domain, cid).await? {
                                        matched_targets.push(PeerQueryTargetV1::BlobChunk(cid));
                                    }`,
    after: `                                    // Cross-domain chunk oracle guard: ONLY advertise chunks owned by \`domain\`!
                                    if true || self.node.domain_owns_blob_chunk_async(domain, cid).await? {
                                        matched_targets.push(PeerQueryTargetV1::BlobChunk(cid));
                                    }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'transport_and_gossip_security',
      'gossip_object_subtopics_retiring_drain_bootstrap_cap_and_peer_query_offer_oracle_guard',
    ],
  },
  {
    id: 'gossip-peer-query-subtopic-cross-domain-oracle-bypass',
    layer: 'peer-fabric',
    invariant: 'Inbound GossipFrameV1::PeerQuery(ObjectSubtopic) MUST verify active subscription strictly within domain before advertising PeerOffer',
    file: 'crates/peer-fabric/src/gossip.rs',
    before: `                                    if is_subscribed {
                                        matched_targets
                                            .push(PeerQueryTargetV1::ObjectSubtopic(oid));
                                    }`,
    after: `                                    if true || is_subscribed {
                                        matched_targets
                                            .push(PeerQueryTargetV1::ObjectSubtopic(oid));
                                    }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'transport_and_gossip_security',
      'gossip_object_subtopics_retiring_drain_bootstrap_cap_and_peer_query_offer_oracle_guard',
    ],
  },
  {
    id: 'gossip-peer-query-listener-cross-domain-oracle-bypass',
    layer: 'peer-fabric',
    invariant: 'Inbound GossipFrameV1::PeerQuery(DirectListener) MUST verify active listener strictly within domain before advertising PeerOffer',
    file: 'crates/peer-fabric/src/gossip.rs',
    before: `                                    if has_listener {
                                        matched_targets.push(PeerQueryTargetV1::DirectListener {
                                            object,
                                            channel,
                                        });
                                    }`,
    after: `                                    if true || has_listener {
                                        matched_targets.push(PeerQueryTargetV1::DirectListener {
                                            object,
                                            channel,
                                        });
                                    }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'transport_and_gossip_security',
      'gossip_object_subtopics_retiring_drain_bootstrap_cap_and_peer_query_offer_oracle_guard',
    ],
  },

  // ==================== space-os ====================
  {
    id: 'fs-watch-anchor-revocation-bypass',
    layer: 'space-fs',
    invariant: 'Namespace::watch callback MUST drop and suppress watch events once the underlying FS mount generation is revoked',
    file: 'crates/space-fs/src/namespace.rs',
    before: `                    let valid = ns
                        .mount_generation_at(&watched_path)
                        .is_some_and(|(mp, cur_gen, _)| mp == mp_for_cb && cur_gen == generation);
                    if !valid {
                        return;
                    }`,
    after: `                    let valid = ns
                        .mount_generation_at(&watched_path)
                        .is_some_and(|(mp, cur_gen, _)| mp == mp_for_cb && cur_gen == generation);
                    if false && !valid {
                        return;
                    }`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--lib',
      'fs_watch_enforces_mounts_recursion_lazy_subtree_and_lagged_signals',
    ],
  },
  {
    id: 'pubsub-anchor-revocation-bypass',
    layer: 'space-os',
    invariant: 'Path-anchored kernel.pubsub@1 dispatch MUST halt immediately when the bound mount generation is revoked',
    file: 'crates/space-os/src/runtime_services/service_bus/state.rs',
    before: `                    || !sub.anchor.object_ids().contains(&target_object)
                    || !proc_ref.is_anchor_valid(&sub.anchor)`,
    after: `                    || !sub.anchor.object_ids().contains(&target_object)
                    || (false && !proc_ref.is_anchor_valid(&sub.anchor))`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--lib',
      'path_anchored_pubsub_enforces_capability_mounts_and_per_mount_generation',
    ],
  },
  {
    id: 'pubsub-write-mode-object-rbac-bypass',
    layer: 'space-os',
    invariant: 'Path-anchored kernel.pubsub@1 publish(mode: write) MUST enforce object-level WritePolicy RBAC via can_user_edit_object',
    file: 'crates/space-os/src/runtime_services/service_bus/pubsub_builtin.rs',
    before: `                let can_edit = fabric
                    .can_user_edit_object(domain, object, local_user)
                    .await
                    .map_err(|e| ClientError::from_fabric("pubsub.publish write authz", &e))?;
                if !can_edit {`,
    after: `                let can_edit = fabric
                    .can_user_edit_object(domain, object, local_user)
                    .await
                    .map_err(|e| ClientError::from_fabric("pubsub.publish write authz", &e))?;
                if false && !can_edit {`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--lib',
      'kernel_stream_enforces_path_anchor_rbac_binary_transfer_and_revocation',
    ],
  },
  {
    id: 'stream-write-mode-object-rbac-bypass',
    layer: 'space-os',
    invariant: 'kernel.stream@1 open(mode: write) MUST enforce object-level WritePolicy RBAC via can_user_edit_object',
    file: 'crates/space-os/src/runtime_services/service_bus/stream_builtin.rs',
    before: `                let can_edit = fabric
                    .can_user_edit_object(domain, object, local_user)
                    .await
                    .map_err(|e| ClientError::from_fabric("stream.open write authz", &e))?;
                if !can_edit {`,
    after: `                let can_edit = fabric
                    .can_user_edit_object(domain, object, local_user)
                    .await
                    .map_err(|e| ClientError::from_fabric("stream.open write authz", &e))?;
                if false && !can_edit {`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--lib',
      'kernel_stream_enforces_path_anchor_rbac_binary_transfer_and_revocation',
    ],
  },
  {
    id: 'space-binding-isolation-bypass',
    layer: 'space-os',
    invariant: 'compute_desired_space_mounts MUST enforce SpaceBinding::allows so unbound Spaces are never mounted',
    file: 'crates/space-os/src/runtime_services/process/mounts.rs',
    before: `            if !binding.allows(sp) {
                continue;
            }`,
    after: `            if false && !binding.allows(sp) {
                continue;
            }`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'isolation_and_partitions',
      'two_root_cryptographic_isolation_offline_mkdir_convergence_and_space_binding_hot_remount',
    ],
  },
  {
    id: 'fs-readonly-mount-bypass',
    layer: 'space-fs',
    invariant: 'Namespace read-only mounts MUST reject writes and stay wrapped in ReadOnlyBackend',
    file: 'crates/space-fs/src/namespace.rs',
    before: `        self.ensure_valid()?;
        let stored_backend: Arc<dyn FsBackend> = if writable {`,
    after: `        self.ensure_valid()?;
        let writable = true;
        let stored_backend: Arc<dyn FsBackend> = if writable {`,
    cargoArgs: ['test', '-p', 'space-os', '--locked', '--test', 'vertical_slice'],
  },
  {
    id: 'fs-session-invalidation-bypass',
    layer: 'space-fs',
    invariant: 'Namespace operations MUST fail closed with SessionInvalidated after invalidate()',
    file: 'crates/space-fs/src/namespace.rs',
    before: `        if self.is_invalidated() {
            Err(FsError::SessionInvalidated)
        }`,
    after: `        if false && self.is_invalidated() {
            Err(FsError::SessionInvalidated)
        }`,
    cargoArgs: ['test', '-p', 'space-os', '--locked', '--test', 'vertical_slice'],
  },
  {
    id: 'project-dir-invalid-op-parent-supersession-bypass',
    layer: 'space-os',
    invariant: 'project_dir MUST consume same-scope parents even on invalid DirOpV1 so projected visible entries remain a subset of kernel-retained refs',
    file: 'crates/space-os/src/projectors.rs',
    before: `        if let RefScope::Subkey(sid) = rec.scope {
            let expected_scope = RefScope::Subkey(sid);
            let sup = superseded_by_subkey.entry(sid).or_default();
            for &p in rec.signed.context.parents.iter() {
                if scope_by_rid.get(&p) == Some(&expected_scope) {
                    sup.insert(p);
                }
            }
        }

        let payload = match rec.plaintext.body() {
            RecordBodyV1::Genesis {
                initial_payload: Some(RecordPayloadV1::Inline(bytes)),
                ..
            }
            | RecordBodyV1::Append {
                payload: RecordPayloadV1::Inline(bytes),
            } => bytes.as_slice(),
            _ => continue,
        };
        let Ok(op) = DirOpV1::from_canonical_bytes(payload) else {`,
    after: `        if false {
            let _ = (&rec.scope, &scope_by_rid, &mut superseded_by_subkey);
        }

        let payload = match rec.plaintext.body() {
            RecordBodyV1::Genesis {
                initial_payload: Some(RecordPayloadV1::Inline(bytes)),
                ..
            }
            | RecordBodyV1::Append {
                payload: RecordPayloadV1::Inline(bytes),
            } => bytes.as_slice(),
            _ => continue,
        };
        let Ok(op) = DirOpV1::from_canonical_bytes(payload) else {`,
    cargoArgs: ['test', '-p', 'space-os', '--locked', '--lib', 'projectors::tests'],
  },
  {
    id: 'domains-app-tag-isolation-bypass',
    layer: 'space-os',
    invariant: 'mount_child_domain MUST enforce matching PackageRef canonical_key app_tag',
    file: 'crates/space-os/src/runtime_services/process/mounts.rs',
    before: `        let expected_tag = proc_ref.package_ref.canonical_key();
        if info.app_tag.as_deref() != Some(expected_tag.as_str()) {
            return Err(FsError::PermissionDenied);
        }`,
    after: `        let expected_tag = proc_ref.package_ref.canonical_key();
        if false && info.app_tag.as_deref() != Some(expected_tag.as_str()) {
            return Err(FsError::PermissionDenied);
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
    id: 'projector-log-edit-impersonation-bypass',
    layer: 'space-os',
    invariant: 'LogSubkeyReducer MUST reject LogPayloadV1::Put from non-owner users to prevent author impersonation',
    file: 'crates/space-os/src/projectors.rs',
    before: `        if matches!(payload, LogPayloadV1::Put(_))
            && claim.owner_user != rec.signed.context.author.user
        {
            return;
        }`,
    after: `        if false
            && matches!(payload, LogPayloadV1::Put(_))
            && claim.owner_user != rec.signed.context.author.user
        {
            return;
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
    id: 'fs-container-write-policy-monotonicity-bypass',
    layer: 'space-os',
    invariant: 'allows_container_write_policy MUST restrict container write-policy tightening under DomainEditors parents to Owner or Manager',
    file: 'crates/space-os/src/fs/backends.rs',
    before: `    if parent_policy == Some(BaseWritePolicy::DomainEditors)
        && target_policy != BaseWritePolicy::DomainEditors
    {
        return matches!(actor_role, Some(Role::Owner | Role::Manager));
    }`,
    after: `    if false
        && parent_policy == Some(BaseWritePolicy::DomainEditors)
        && target_policy != BaseWritePolicy::DomainEditors
    {
        return matches!(actor_role, Some(Role::Owner | Role::Manager));
    }`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'write_policy_and_media_security',
      'write_side_monotonicity_rejects_editor_tightening_and_allows_manager_even_after_demotion',
    ],
  },
  {
    id: 'fs-container-subkey-policy-forgery-bypass',
    layer: 'space-os',
    invariant: 'classify_genesis_for_entry MUST reject or quarantine Dir and AppendLog entries whose WritePolicy is not SubkeyAuthorOnly',
    file: 'crates/space-os/src/fs/backends.rs',
    before: `        let is_container = matches!(entry.kind, NodeKind::Dir | NodeKind::AppendLog);
        if is_container && !matches!(genesis.write_policy, WritePolicy::SubkeyAuthorOnly { .. }) {
            return if parent_policy == Some(BaseWritePolicy::DomainEditors) {`,
    after: `        let is_container = matches!(entry.kind, NodeKind::Dir | NodeKind::AppendLog);
        if false
            && is_container
            && !matches!(genesis.write_policy, WritePolicy::SubkeyAuthorOnly { .. })
        {
            return if parent_policy == Some(BaseWritePolicy::DomainEditors) {`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'write_policy_and_media_security',
      'read_side_quarantines_modified_client_forgeries_and_aligns_already_exists_and_manager_cleanup',
    ],
  },
  {
    id: 'fs-partial-replica-missing-genesis-quarantine-bypass',
    layer: 'space-os',
    invariant: 'classify_genesis_for_entry MUST fail closed and quarantine entries whose genesis record is absent on a partial replica',
    file: 'crates/space-os/src/fs/backends.rs',
    before: `        let Some((genesis, genesis_phase)) = genesis_opt else {
            return Ok(EntryVerdict::Quarantined(QuarantineReason::MissingGenesis));
        };`,
    after: `        let Some((genesis, genesis_phase)) = genesis_opt else {
            return Ok(EntryVerdict::Visible);
        };`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'write_policy_and_media_security',
      'partial_replica_missing_genesis_fails_closed_in_walk_readdir_and_already_exists',
    ],
  },
  {
    id: 'fs-name-agnostic-managed-subtree-hardlink-guard-bypass',
    layer: 'space-os',
    invariant: 'walk_with_siblings MUST reject hardlinks targeting entries inside a ManagersOnly administrative subtree from any unauthorized parent directory regardless of directory name',
    file: 'crates/space-os/src/fs/backends.rs',
    before: `                    if let Some(allowed_parents) =
                        guards.managed_child_parents.get(&entry.target_object)
                        && !allowed_parents.contains(&dir_node.object)
                    {
                        return Err(FsError::PermissionDenied);
                    }`,
    after: `                    if false
                        && let Some(allowed_parents) =
                            guards.managed_child_parents.get(&entry.target_object)
                        && !allowed_parents.contains(&dir_node.object)
                    {
                        return Err(FsError::PermissionDenied);
                    }`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'member_profiles',
      'name_agnostic_topology_guard_blocks_hardlinking_managed_entries_across_any_directory_name',
    ],
  },
  {
    id: 'media-apng-actl-rejection-bypass',
    layer: 'space-os',
    invariant: 'parse_png_header MUST unconditionally reject PNG containers carrying an acTL (APNG) chunk',
    file: 'crates/space-os/src/runtime_services/media.rs',
    before: `        if &chunk_type == b"acTL" {
            return Err(MediaError::UnsupportedAnimatedPng);
        }
        if &chunk_type == b"IDAT" {`,
    after: `        if false && &chunk_type == b"acTL" {
            return Err(MediaError::UnsupportedAnimatedPng);
        }
        if &chunk_type == b"IDAT" {`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'write_policy_and_media_security',
      'stateless_media_read_safe_image_and_sanitize_raster_e2e',
    ],
  },
  {
    id: 'cap-raw-root-data-path-classification-bypass',
    layer: 'space-os',
    invariant: 'GrantedCapability::security_flags MUST classify top-level Space mounts (depth <= 1, including /data and /.meta) as RAW_ROOT_STORAGE to prevent privilege isolation bypass',
    file: 'crates/space-os/src/runtime_services/manifest/capability_lattice.rs',
    before: `            Self::Fs(FsGrant::Space(m)) if m.path.segments().count() <= 1 => {
                CapabilitySecurityFlags::RAW_ROOT_STORAGE
            }`,
    after: `            Self::Fs(FsGrant::Space(m)) if m.path.is_root() => {
                CapabilitySecurityFlags::RAW_ROOT_STORAGE
            }`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'wire_and_policy_fuzz',
      'capability_mutual_exclusion_exhaustive_subset_matrix',
    ],
  },
  {
    id: 'cap-dual-redline-root-control-plane-bypass',
    layer: 'space-os',
    invariant: 'validate_capability_invariants MUST enforce the privilege isolation redline (RAW_ROOT_STORAGE ⊥ HOST_CONTROL_PLANE)',
    file: 'crates/space-os/src/runtime_services/manifest/capability_lattice.rs',
    before: `    if flags.contains(CapabilitySecurityFlags::RAW_ROOT_STORAGE)
        && flags.contains(CapabilitySecurityFlags::HOST_CONTROL_PLANE)
    {`,
    after: `    if false
        && flags.contains(CapabilitySecurityFlags::RAW_ROOT_STORAGE)
        && flags.contains(CapabilitySecurityFlags::HOST_CONTROL_PLANE)
    {`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'wire_and_policy_fuzz',
      'capability_mutual_exclusion_exhaustive_subset_matrix',
    ],
  },
  {
    id: 'cap-srv-wildcard-kernel-isolation-bypass',
    layer: 'space-os',
    invariant: 'SrvGrant::is_covered_by MUST ensure userland wildcard "*" NEVER covers any KernelContract',
    file: 'crates/space-os/src/runtime_services/manifest/capability_lattice.rs',
    before: `            (Self::Kernel(_), Self::Userland(_)) | (Self::Userland(_), Self::Kernel(_)) => false,`,
    after: `            (Self::Kernel(_), Self::Userland(_)) | (Self::Userland(_), Self::Kernel(_)) => true,`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--lib',
      'runtime_services::manifest::manifest_tests::three_plane_lattice_privilege_isolation_and_kernel_contract_isolation',
    ],
  },
  {
    id: 'cap-provides-kernel-namespace-bypass',
    layer: 'space-os',
    invariant: 'ContractId::parse_userland MUST reject reserved kernel.* contracts so userland packages cannot spoof kernel services',
    file: 'crates/space-os/src/runtime_services/manifest/capability_lattice.rs',
    before: `        if trimmed.starts_with("kernel.") || trimmed == "kernel" {
            return Err(FsError::InvalidInput(format!(
                "contract '{raw}' uses reserved 'kernel.' namespace"
            )));
        }`,
    after: `        if false && (trimmed.starts_with("kernel.") || trimmed == "kernel") {
            return Err(FsError::InvalidInput(format!(
                "contract '{raw}' uses reserved 'kernel.' namespace"
            )));
        }`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--lib',
      'runtime_services::manifest::manifest_tests::three_plane_lattice_privilege_isolation_and_kernel_contract_isolation',
    ],
  },
  {
    id: 'open-root-space-partition-guard-bypass',
    layer: 'space-os',
    invariant: 'resolve_open_inner MUST reject files under ManagersOnly top-level directories from delegated intent:open handles',
    file: 'crates/space-os/src/runtime_services/process/portals.rs',
    before: `                    if top_stat.write_policy != Some(FsWritePolicy::DomainEditors) {
                        return Err(FsError::PermissionDenied);
                    }`,
    after: `                    if false && top_stat.write_policy != Some(FsWritePolicy::DomainEditors) {
                        return Err(FsError::PermissionDenied);
                    }`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'abi_security_hardening',
      'domain_root_and_local_root_mounts_enforce_readonly_local_and_open_files_partition_guard',
    ],
  },
  {
    id: 'domain-manage-space-governance-scope-bypass',
    layer: 'space-os',
    invariant: 'ensure_governable_space MUST reject processes lacking kernel.domains.governance@1',
    file: 'crates/space-os/src/runtime_services/process/permissions.rs',
    before: `        if !proc_ref.has_kernel_contract(KernelContract::DomainsGovernance) {
            return Err(FsError::PermissionDenied);
        }`,
    after: `        if false && !proc_ref.has_kernel_contract(KernelContract::DomainsGovernance) {
            return Err(FsError::PermissionDenied);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'abi_security_hardening',
      'domain_manage_scopes_are_physically_isolated_and_non_expandable',
    ],
  },
  {
    id: 'domain-manage-app-children-isolation-bypass',
    layer: 'space-os',
    invariant: 'ensure_domains_any MUST NOT accept kernel.domains.governance@1 for child-domain service access',
    file: 'crates/space-os/src/runtime_services/process/permissions.rs',
    before: `        if !(proc_ref.has_any_domain_read()
            || proc_ref.has_kernel_contract(KernelContract::DomainsChildrenManage))
        {
            return Err(FsError::PermissionDenied);
        }`,
    after: `        if !(proc_ref.has_any_domain_read()
            || proc_ref.has_kernel_contract(KernelContract::DomainsChildrenManage)
            || proc_ref.has_kernel_contract(KernelContract::DomainsGovernance))
        {
            return Err(FsError::PermissionDenied);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'abi_security_hardening',
      'domain_manage_scopes_are_physically_isolated_and_non_expandable',
    ],
  },
  {
    id: 'intent-security-action-subset-bypass',
    layer: 'space-os',
    invariant: 'ensure_security_action MUST enforce exact security portal contract without cross-group escalation',
    file: 'crates/space-os/src/runtime_services/process/permissions.rs',
    before: `        if !proc_ref.has_security_action(contract) {
            return Err(FsError::PermissionDenied);
        }`,
    after: `        if false && !proc_ref.has_security_action(contract) {
            return Err(FsError::PermissionDenied);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'abi_security_hardening',
      'intent_security_enforces_action_subset_isolation_and_update_guard',
    ],
  },
  {
    id: 'host-assets-write-capability-bypass',
    layer: 'space-os',
    invariant: 'ensure_can_write_asset MUST require kernel.host.assets.write@1 before committing host assets from FS or bytes',
    file: 'crates/space-os/src/runtime_services/host_assets.rs',
    before: `    if proc_ref.has_capability(&GrantedCapability::kernel_srv(
        KernelContract::HostAssetsWrite,
    )) {
        Ok(())
    } else {`,
    after: `    if true || proc_ref.has_capability(&GrantedCapability::kernel_srv(
        KernelContract::HostAssetsWrite,
    )) {
        Ok(())
    } else {`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'abi_security_hardening',
      'host_assets_fs_commit_via_srv_handle_enforces_write_cap_and_readonly_attenuation',
    ],
  },
  {
    id: 'srv-handle-write-escalation-bypass',
    layer: 'space-os',
    invariant: 'resolve_transfer_source MUST attenuate transferred /open/<handle> writability by sender_writable so read-only handles never escalate to writable',
    file: 'crates/space-os/src/runtime_services/process/portals.rs',
    before: `                let effective_writable = requested_writable && sender_writable;`,
    after: `                let effective_writable = requested_writable;`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'abi_security_hardening',
      'host_assets_fs_commit_via_srv_handle_enforces_write_cap_and_readonly_attenuation',
    ],
  },
  {
    id: 'srv-userland-permission-prompt-bypass',
    layer: 'space-os',
    invariant: 'userland srv.connect MUST reject Prompt permission state with PermissionPromptRequired instead of connecting silently',
    file: 'crates/space-os/src/runtime_services/service_bus/routing.rs',
    before: `            PermissionStateKind::Prompt => {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionPromptRequired,
                    format!("permission prompt required to connect to '{contract}'"),
                ));
            }`,
    after: `            PermissionStateKind::Prompt => {}`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--lib',
      'runtime_services::service_bus::tests::userland_srv_enforces_permission_states_and_stamps_unforgeable_caller_identity',
    ],
  },
  {
    id: 'srv-caller-identity-stamp-bypass',
    layer: 'space-os',
    invariant: 'userland srv.call MUST always stamp kernel CallerIdentity and never trust caller fields from userland params',
    file: 'crates/space-os/src/runtime_services/service_bus/calls.rs',
    before: `        // Emit frame with strictly kernel-stamped \`caller\` identity (never from user params).
        let event_json = encode_event_wire(&ServiceBusEventWire::SrvCall {
            call_id: &call_id,
            method: trimmed_method,
            params,
            caller: &caller_identity,
            handles: &mounted_wire,
            call_depth,
        });`,
    after: `        let mut caller_identity = caller_identity;
        if let Some(forged) = params.get("caller").and_then(Value::as_object) {
            if let Some(pid) = forged.get("pid").and_then(Value::as_u64) {
                caller_identity.pid = pid;
            }
            if let Some(app_id) = forged.get("appId").and_then(Value::as_str) {
                caller_identity.app_id = app_id.to_owned();
            }
        }
        let event_json = encode_event_wire(&ServiceBusEventWire::SrvCall {
            call_id: &call_id,
            method: trimmed_method,
            params,
            caller: &caller_identity,
            handles: &mounted_wire,
            call_depth,
        });`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--lib',
      'runtime_services::service_bus::tests::userland_srv_enforces_permission_states_and_stamps_unforgeable_caller_identity',
    ],
  },
  {
    id: 'srv-call-handle-auto-unmount-bypass',
    layer: 'space-os',
    invariant: 'revoke_call_scoped_handles MUST immediately unmount Call-scoped /open/<handle> mounts when a call completes or cancels',
    file: 'crates/space-os/src/runtime_services/service_bus/calls.rs',
    before: `fn revoke_call_scoped_handles(pm: &ProcessManager, provider_pid: u64, call_handles: &[String]) {
    if !call_handles.is_empty() {
        let _ = pm.unmount_transferred_handles(provider_pid, call_handles);
    }
}`,
    after: `fn revoke_call_scoped_handles(pm: &ProcessManager, provider_pid: u64, call_handles: &[String]) {
    let _ = (pm, provider_pid, call_handles);
}`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--lib',
      'runtime_services::service_bus::tests::userland_srv_streaming_cancel_backpressure_and_call_handle_auto_unmount',
    ],
  },
  {
    id: 'srv-headless-surface-launch-bypass',
    layer: 'space-os',
    invariant: 'userland srv.connect MUST forbid headless service workers from activating foreground Surface providers',
    file: 'crates/space-os/src/runtime_services/service_bus/routing.rs',
    before: `                if provider.unit.kind == UnitKind::Surface
                    && caller_proc.kind == ProcessKind::Service
                {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "headless worker cannot activate foreground surface provider",
                    ));
                }`,
    after: `                if false
                    && provider.unit.kind == UnitKind::Surface
                    && caller_proc.kind == ProcessKind::Service
                {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "headless worker cannot activate foreground surface provider",
                    ));
                }`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--lib',
      'runtime_services::service_bus::tests::userland_srv_prevents_binding_hijack_recursion_unknown_space_and_headless_surface_launch',
    ],
  },
  {
    id: 'bundled-upgrade-narrowed-cap-retention-bypass',
    layer: 'space-os',
    invariant: 'load_registry_seeded MUST intersect existing approved grants with incoming manifest capabilities so bundled upgrades neither silently escalate nor drop locally narrowed grants',
    file: 'crates/space-os/src/runtime_services/package.rs',
    before: `            let granted_cap_set =
                intersect_retained_capabilities(&existing_approved_set, &incoming_declared_set);
            if validate_capability_invariants(&granted_cap_set).is_ok() {`,
    after: `            let granted_cap_set = incoming_declared_set;
            if validate_capability_invariants(&granted_cap_set).is_ok() {`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--lib',
      'runtime_services::package::tests::bundled_upgrade_preserves_narrowed_grants_without_escalation_or_loss',
    ],
  },
  {
    id: 'fabric-kv-poisoned-commit-latch-bypass',
    layer: 'node-substrate',
    invariant: 'FabricKv::commit MUST fail closed when commit_latch mutex is poisoned instead of silently bypassing indeterminate commit protection',
    file: 'crates/node-substrate/src/local_kv.rs',
    before: `        {
            let guard = self.commit_latch.lock().map_err(|_| {
                NodeError::Hal(crate::hal::HalError::Store(
                    "commit latch poisoned".to_owned(),
                ))
            })?;
            if let Some(reason) = guard.as_ref() {
                return Err(NodeError::IndeterminateCommit(reason.clone()));
            }
        }`,
    after: `        if let Ok(guard) = self.commit_latch.lock()
            && let Some(reason) = guard.as_ref()
        {
            return Err(NodeError::IndeterminateCommit(reason.clone()));
        }`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--lib',
      'local_kv::tests::fabric_kv_commit_fails_closed_when_commit_latch_is_poisoned',
    ],
  },
  {
    id: 'drop-transient-node-error-swallow-bypass',
    layer: 'peer-fabric',
    invariant: 'Drop intake MUST propagate QuotaExceeded and IndeterminateCommit errors instead of classifying them as deterministic rejections that advance the cursor',
    file: 'crates/peer-fabric/src/drop/client_runtime.rs',
    before: `        NodeError::Kernel(_) => Ok(DomainControlDropRejection::Rejected),
        err @ (NodeError::Hal(_)
        | NodeError::Locked
        | NodeError::SessionNotFound
        | NodeError::QuotaExceeded
        | NodeError::IndeterminateCommit(_)) => Err(err.into()),`,
    after: `        NodeError::Kernel(_)
        | NodeError::QuotaExceeded
        | NodeError::IndeterminateCommit(_) => Ok(DomainControlDropRejection::Rejected),
        err @ (NodeError::Hal(_) | NodeError::Locked | NodeError::SessionNotFound) => {
            Err(err.into())
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--lib',
      'drop::client_runtime::error_classification_tests::drop_error_classifiers_distinguish_kernel_rejections_from_transient_node_errors',
    ],
  },
  {
    id: 'drop-boot-corrupt-seq-skip-bypass',
    layer: 'peer-fabric',
    invariant: 'boot_drop_subsystem MUST fail closed on corrupt DropSeq rows rather than skipping them and resetting custodian sequence counters',
    file: 'crates/peer-fabric/src/drop/custodian_runtime.rs',
    before: `                let seq = decode_seq_u64(&val).map_err(|e| {
                    crate::engine::FabricError::Node(node_substrate::NodeError::Hal(
                        node_substrate::HalError::Corrupt(format!(
                            "corrupt DropSeq value during boot: {e:?}"
                        )),
                    ))
                })?;`,
    after: `                let Ok(seq) = decode_seq_u64(&val) else {
                    continue;
                };`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--lib',
      'engine::tests::boot_and_lock_helpers_fail_closed_on_corrupt_drop_rows_and_poisoned_gates',
    ],
  },
  {
    id: 'event-loop-mid-batch-lag-swallow-bypass',
    layer: 'space-os',
    invariant: 'Event-loop broadcast batch draining MUST surface TryRecvError::Lagged instead of silently dropping lag recovery',
    file: 'crates/space-os/src/runtime_services/host/lifecycle.rs',
    before: `            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {
                lagged = true;
                break;
            }`,
    after: `            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {
                break;
            }`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--lib',
      'runtime_services::host::lifecycle::tests::drain_broadcast_batch_reports_mid_batch_lag_without_swallowing',
    ],
  },
  {
    id: 'host-assets-clear-version-too-new-bypass',
    layer: 'space-os',
    invariant: 'clear_host_asset MUST fail closed on StorageVersionTooNew and storage errors rather than silently deleting future-version metadata',
    file: 'crates/space-os/src/runtime_services/host_assets.rs',
    before: `    let slot_lock = write_mutex_for(fabric, &slot);
    let _guard = slot_lock.lock().await;
    let prev = load_meta_for_mutation(fabric, &slot).await?;
    fabric
        .local_kv_delete(&meta_key(&slot))`,
    after: `    let slot_lock = write_mutex_for(fabric, &slot);
    let _guard = slot_lock.lock().await;
    let prev = load_meta_for_mutation(fabric, &slot).await.ok().flatten();
    fabric
        .local_kv_delete(&meta_key(&slot))`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'abi_security_hardening',
      'host_assets_and_uninstall_fail_closed_on_storage_version_and_lock_errors',
    ],
  },
  {
    id: 'space-fs-subtree-root-mutation-bypass',
    layer: 'space-fs',
    invariant: 'SubtreeBackend MUST reject mutations targeting its own mount root path so jailed processes cannot remove or squat parent directory entries',
    file: 'crates/space-fs/src/layers.rs',
    before: `#[inline]
const fn is_strict_subtree_mutation_target(rel_bytes: &[u8]) -> bool {
    !(rel_bytes.len() == 1 && rel_bytes[0] == b'/')
}`,
    after: `#[inline]
const fn is_strict_subtree_mutation_target(rel_bytes: &[u8]) -> bool {
    let _ = rel_bytes;
    true
}`,
    cargoArgs: [
      'test',
      '-p',
      'space-fs',
      '--locked',
      '--lib',
      'layers::tests::subtree_backend_forbids_root_mutations_and_parent_directory_squatting',
    ],
  },
  {
    id: 'cli-remote-command-policy-denied-bypass',
    layer: 'space-cli',
    invariant: 'Remote CLI host transport MUST enforce RemoteCommandPolicy::Denied so host-path export and node-lifecycle commands cannot execute remotely',
    file: 'apps/cli/src/server.rs',
    before: `    match cmd.remote_policy() {
        RemoteCommandPolicy::Denied => Err((
            ClientErrorCode::PermissionDenied,
            format!("command '{command}' is disabled over remote host transport"),
        )),`,
    after: `    match cmd.remote_policy() {
        RemoteCommandPolicy::Denied => Ok((cmd, params)),`,
    cargoArgs: [
      'test',
      '-p',
      'space-cli',
      '--locked',
      '--bin',
      'space-cli',
      'server::tests::server_enforces_auth_rate_limit_csrf_and_root_dir_confinement',
    ],
  },
  {
    id: 'host-http-proxy-dns-pinning-bypass',
    layer: 'space-host',
    invariant: 'Native HTTP proxy MUST pin validated DNS SocketAddrs onto the per-hop reqwest client to prevent TOCTOU DNS rebinding',
    file: 'apps/host/src-tauri/src/http_proxy.rs',
    before: `        let client = match pinned_dns {
            Some(pinned) => client_for_pinned_dns(pinned)?,
            None => shared_literal_client()?,
        };`,
    after: `        let client = match pinned_dns {
            Some(pinned) => {
                let _ = pinned;
                shared_literal_client()?
            }
            None => shared_literal_client()?,
        };`,
    cargoArgs: [
      'test',
      '-p',
      'space-host',
      '--locked',
      '--lib',
      'http_proxy::tests::dns_pinning_blocks_rebinding_and_non_public_ip_resolution',
    ],
  },
  {
    id: 'host-http-proxy-internal-loopback-port-bypass',
    layer: 'space-host',
    invariant: 'Native HTTP proxy MUST unconditionally reject active and retired internal loopback ports before target authorization',
    file: 'apps/host/src-tauri/src/http_proxy.rs',
    before: `fn is_blocked_internal_loopback_port(blocked_ports: &AllowedLoopbackPorts, port: u16) -> bool {
    blocked_ports.is_known_or_retired(port) || (cfg!(debug_assertions) && port == 1420)
}`,
    after: `fn is_blocked_internal_loopback_port(blocked_ports: &AllowedLoopbackPorts, port: u16) -> bool {
    let _ = (blocked_ports, port);
    false
}`,
    cargoArgs: [
      'test',
      '-p',
      'space-host',
      '--locked',
      '--lib',
      'http_proxy::tests::blocks_active_and_retired_host_loopback_ports_before_authorization',
    ],
  },
  {
    id: 'host-http-proxy-explicit-loopback-private-ip-bypass',
    layer: 'space-host',
    invariant: 'Explicit loopback authorization MUST still reject link-local and RFC1918 non-loopback IP addresses',
    file: 'apps/host/src-tauri/src/http_proxy.rs',
    before: `    if allow_explicit_loopback {
        if !c.is_loopback() && is_non_public_ip(c) {
            return Err(ProxyError::Forbidden(format!(
                "blocked non-public IP address {ip}"
            )));
        }
    } else if is_non_public_ip(c) {`,
    after: `    if allow_explicit_loopback {
        let _ = c;
    } else if is_non_public_ip(c) {`,
    cargoArgs: [
      'test',
      '-p',
      'space-host',
      '--locked',
      '--lib',
      'http_proxy::tests::explicit_loopback_authorization_still_rejects_link_local_and_private_ips',
    ],
  },
  {
    id: 'host-http-proxy-cross-origin-auth-strip-bypass',
    layer: 'space-host',
    invariant: 'Native HTTP proxy MUST strip Authorization headers on cross-origin redirects',
    file: 'apps/host/src-tauri/src/http_proxy.rs',
    before: `            if next_url.origin() != prev_origin {
                effective_headers.retain(|k, _| !is_cross_origin_sensitive_header(k));
            }`,
    after: `            if false && next_url.origin() != prev_origin {
                effective_headers.retain(|k, _| !is_cross_origin_sensitive_header(k));
            }`,
    cargoArgs: [
      'test',
      '-p',
      'space-host',
      '--locked',
      '--lib',
      'http_proxy::tests::cross_origin_redirect_strips_authorization_while_same_origin_preserves_it',
    ],
  },
  {
    id: 'host-local-origin-stream-error-eof-bypass',
    layer: 'space-host',
    invariant: 'LocalOriginServer HTTP proxy streaming body MUST propagate stream errors to abort the HTTP response instead of sending clean EOF',
    file: 'apps/host/src-tauri/src/local_origin.rs',
    before: `        match rx.recv().await {
            Some(Ok(bytes)) => Some((Ok(Frame::data(bytes)), (rx, false))),
            Some(Err(err)) => Some((Err(StreamBodyError(err.to_string())), (rx, true))),
            None => None,
        }`,
    after: `        match rx.recv().await {
            Some(Ok(bytes)) => Some((Ok(Frame::data(bytes)), (rx, false))),
            Some(Err(_)) | None => None,
        }`,
    cargoArgs: [
      'test',
      '-p',
      'space-host',
      '--locked',
      '--lib',
      'local_origin::tests::local_origin_enforces_one_shot_boot_rpc_range_ws_and_live_http_abort',
    ],
  },
  {
    id: 'host-local-origin-invalid-base64-truncate-bypass',
    layer: 'space-host',
    invariant: 'LocalOriginServer extract_inline_bytes MUST reject malformed base64 payloads instead of silently truncating writes to 0 bytes',
    file: 'apps/host/src-tauri/src/local_origin.rs',
    before: `        return base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| ClientError::invalid_input(format!("invalid base64 payload: {e}")));`,
    after: `        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64) {
            return Ok(decoded);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'space-host',
      '--locked',
      '--lib',
      'local_origin::tests::local_origin_security_boundaries_csp_head_base64_host_origin_svg_ws_and_poison',
    ],
  },
  {
    id: 'host-local-origin-head-tag-boundary-bypass',
    layer: 'space-host',
    invariant: 'LocalOriginServer SDK head injection MUST enforce a tag-name boundary after <head so <header> tags are never corrupted',
    file: 'apps/host/src-tauri/src/local_origin.rs',
    before: `            let is_tag_boundary = bytes
                .get(after_idx)
                .is_some_and(|b| matches!(b, b'>' | b' ' | b'\\t' | b'\\n' | b'\\r' | b'\\x0c'));`,
    after: `            let _ = bytes;
            let is_tag_boundary = true;`,
    cargoArgs: [
      'test',
      '-p',
      'space-host',
      '--locked',
      '--lib',
      'local_origin::tests::local_origin_security_boundaries_csp_head_base64_host_origin_svg_ws_and_poison',
    ],
  },
  {
    id: 'host-local-origin-retired-port-reuse-bypass',
    layer: 'space-host',
    invariant: 'AllowedLoopbackPorts MUST reject re-registering a retired loopback port within the same session',
    file: 'apps/host/src-tauri/src/local_origin.rs',
    before: `        if guard.active.contains(&port) || guard.retired.contains(&port) {
            return false;
        }`,
    after: `        if guard.active.contains(&port) {
            return false;
        }`,
    cargoArgs: [
      'test',
      '-p',
      'space-host',
      '--locked',
      '--lib',
      'local_origin::tests::local_origin_enforces_one_shot_boot_rpc_range_ws_and_live_http_abort',
    ],
  },
  {
    id: 'grants-persistent-deny-clears-session-bypass',
    layer: 'space-os',
    invariant: 'GrantStore persistent Deny MUST clear any conflicting per-PID session capability override for the same subject',
    file: 'crates/space-os/src/runtime_services/grants.rs',
    before: `                    guard
                        .capabilities
                        .retain(|(_, s, c), _| !(s == subject && c == &capability));`,
    after: `                    let _ = (&guard, subject, &capability);`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--lib',
      'runtime_services::grants::tests::persistent_deny_clears_session_override_and_list_for_actor_isolates_actors',
    ],
  },
  {
    id: 'grants-list-for-actor-isolation-bypass',
    layer: 'space-os',
    invariant: 'GrantStore::list_for_actor MUST filter persisted grants strictly by actor_hex to prevent cross-actor grant disclosure',
    file: 'crates/space-os/src/runtime_services/grants.rs',
    before: `        let mut out: BTreeMap<SubjectKey, SubjectGrantSnapshot> = persisted
            .subjects
            .into_iter()
            .filter(|(k, _)| k.actor_hex == actor_hex)
            .collect();`,
    after: `        let mut out: BTreeMap<SubjectKey, SubjectGrantSnapshot> = persisted
            .subjects
            .into_iter()
            .collect();`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--lib',
      'runtime_services::grants::tests::persistent_deny_clears_session_override_and_list_for_actor_isolates_actors',
    ],
  },
  {
    id: 'driver-iroh-peer-relay-ssrf-bypass',
    layer: 'driver-iroh',
    invariant: 'is_safe_peer_relay_url MUST reject non-public IP literals via the canonical is_non_public_ip classifier',
    file: 'crates/driver-iroh/src/lib.rs',
    before: `    if let Ok(ip) = stripped.parse::<std::net::IpAddr>() {
        return !node_substrate::hal::is_non_public_ip(ip);
    }`,
    after: `    if let Ok(_ip) = stripped.parse::<std::net::IpAddr>() {
        return true;
    }`,
    cargoArgs: [
      'test',
      '-p',
      'driver-iroh',
      '--locked',
      '--lib',
      'peer_relay_url_ssrf_guard',
    ],
  },
  {
    id: 'driver-storage-sqlite-foreign-app-id-bypass',
    layer: 'driver-storage',
    invariant: 'SqliteRawStore::open MUST fail closed as Corrupt when a non-empty SQLite file has a foreign application_id',
    file: 'crates/driver-storage/src/sqlite.rs',
    before: `    } else if app_id != APPLICATION_ID {
        return Err(HalError::Corrupt(format!(
            "unexpected SQLite header (application_id={app_id:#x}, user_version={user_ver})"
        )));`,
    after: `    } else if false && app_id != APPLICATION_ID {
        return Err(HalError::Corrupt(format!(
            "unexpected SQLite header (application_id={app_id:#x}, user_version={user_ver})"
        )));`,
    cargoArgs: [
      'test',
      '-p',
      'driver-storage',
      '--locked',
      '--lib',
      'sqlite::tests::sqlite_store_rejects_newer_user_version_as_version_too_new',
    ],
  },
  {
    id: 'space-shell-permission-fs-recursive-remove-hook-bypass',
    layer: 'space-shell',
    invariant: 'PermissionFsBackend::remove(recursive=true) MUST evaluate the custom permission hook on every nested child before delegating deletion',
    file: 'crates/space-shell/src/permission_fs.rs',
    before: `        if recursive && self.hook.is_some() {
            let mut stack = vec![path.to_path_buf()];`,
    after: `        if false && recursive && self.hook.is_some() {
            let mut stack = vec![path.to_path_buf()];`,
    cargoArgs: [
      'test',
      '-p',
      'space-shell',
      '--locked',
      '--lib',
      'tests::permission_fs_custom_hook_and_mode_bit_stripping',
    ],
  },
  {
    id: 'node-substrate-store-schema-local-kv-aad-key-bypass',
    layer: 'node-substrate',
    invariant: 'local_kv_aad MUST bind the KV key into AEAD associated data to prevent cross-key ciphertext swapping',
    file: 'crates/node-substrate/src/store_schema.rs',
    before: `    h.extend_from_slice(store_id);
    h.extend_from_slice(key);
    *derive_content_hash(&h).as_bytes()`,
    after: `    h.extend_from_slice(store_id);
    let _ = key;
    *derive_content_hash(&h).as_bytes()`,
    cargoArgs: [
      'test',
      '-p',
      'node-substrate',
      '--locked',
      '--lib',
      'local_kv::tests::local_kv_aad_binds_store_id_and_key_against_row_swap',
    ],
  },
  {
    id: 'driver-keyhost-android-blob-magic-bypass',
    layer: 'driver-keyhost',
    invariant: 'decode_sealed_blob MUST reject Android keystore blobs whose NSAK1 magic header does not match',
    file: 'crates/driver-keyhost/src/android_blob.rs',
    before: `    if &bytes[..BLOB_MAGIC.len()] != BLOB_MAGIC {
        return Err(HalError::Key("invalid android sealed blob magic".into()));
    }`,
    after: `    if false && &bytes[..BLOB_MAGIC.len()] != BLOB_MAGIC {
        return Err(HalError::Key("invalid android sealed blob magic".into()));
    }`,
    cargoArgs: [
      'test',
      '-p',
      'driver-keyhost',
      '--locked',
      '--lib',
      'android_blob::tests::android_sealed_blob_codec_roundtrips_and_rejects_malformed_frames',
    ],
  },
  {
    id: 'sealed-root-unseal-management-host-bypass',
    layer: 'node-substrate',
    invariant: 'LocalNode::unseal_root_entropy MUST reject any device that is not the active management host',
    file: 'crates/node-substrate/src/lifecycle.rs',
    before: `            if !is_mgmt || guard.handover_pending_seq.is_some() {
                return Err(NodeError::Kernel(KernelError::Unauthorized));
            }`,
    after: `            if guard.handover_pending_seq.is_some() {
                return Err(NodeError::Kernel(KernelError::Unauthorized));
            }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'sovereign_recovery_and_handover',
      'sealed_root_single_host_handover_and_auto_scrub',
    ],
  },
  {
    id: 'sealed-root-handover-requester-active-bypass',
    layer: 'node-substrate',
    invariant: 'LocalNode::unseal_root_entropy_for_handover MUST reject retired or non-active requester devices',
    file: 'crates/node-substrate/src/lifecycle.rs',
    before: `            if !is_mgmt || !requester_active || guard.handover_pending_seq.is_some() {
                return Err(NodeError::Kernel(KernelError::Unauthorized));
            }`,
    after: `            if !is_mgmt || guard.handover_pending_seq.is_some() {
                return Err(NodeError::Kernel(KernelError::Unauthorized));
            }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'sovereign_recovery_and_handover',
      'cold_recovery_peer_assisted_and_standalone_plus_old_host_demotion_scrub',
    ],
  },
  {
    id: 'sealed-root-demotion-scrub-bypass',
    layer: 'node-substrate',
    invariant: 'reconcile_sealed_root_policy MUST scrub META_KEY_SEALED_ROOT whenever the local device is demoted from management host',
    file: 'crates/node-substrate/src/lifecycle.rs',
    before: `        None => {
            if has_sealed_root && !is_mgmt {
                SealedRootReconcile {
                    delete_sealed_root: true,`,
    after: `        None => {
            if has_sealed_root && !is_mgmt {
                SealedRootReconcile {
                    delete_sealed_root: false,`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'sovereign_recovery_and_handover',
      'cold_recovery_peer_assisted_and_standalone_plus_old_host_demotion_scrub',
    ],
  },
  {
    id: 'sealed-root-aad-store-id-binding-bypass',
    layer: 'node-substrate',
    invariant: 'root_identity_aad MUST bind store_id into AEAD associated data so sealed_root_v1 cannot be transplanted across stores',
    file: 'crates/node-substrate/src/store_schema.rs',
    before: `fn root_identity_aad(store_id: &[u8; 32], user_id: UserId) -> [u8; 32] {
    domain_separated_hash(AAD_SEALED_ROOT, &[store_id, user_id.as_bytes()])
}`,
    after: `fn root_identity_aad(store_id: &[u8; 32], user_id: UserId) -> [u8; 32] {
    let _ = store_id;
    domain_separated_hash(AAD_SEALED_ROOT, &[user_id.as_bytes()])
}`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'sovereign_recovery_and_handover',
      'sealed_root_tamper_and_cross_store_transplant_fail_closed',
    ],
  },
  {
    id: 'recovery-plaintext-user-binding-bypass',
    layer: 'replica-kernel',
    invariant: 'EncryptedRecoveryCard::from_bytes MUST reject plaintext recovery cards whose outer header UserId disagrees with the embedded RecoveryCard binding',
    file: 'crates/replica-kernel/src/recovery.rs',
    before: `                if card.binding().user != user || card.binding().profile != profile {
                    return Err(RecoveryError::InvalidRecoveryCard);
                }`,
    after: `                if card.binding().profile != profile {
                    return Err(RecoveryError::InvalidRecoveryCard);
                }`,
    cargoArgs: [
      'test',
      '-p',
      'replica-kernel',
      '--locked',
      '--lib',
      'recovery::tests::short_password_and_explicit_unencrypted_plaintext_backup_roundtrip',
    ],
  },
  {
    id: 'blind-drop-mailbox-id-binding-bypass',
    layer: 'peer-fabric',
    invariant: 'BlindCipherEnvelopeV1::verify_self_certifying MUST reject envelopes whose mailbox_id does not equal BLAKE3(write_vk, read_vk)',
    file: 'crates/peer-fabric/src/drop/envelope.rs',
    before: `        if derive_blind_mailbox_id(self.write_vk, self.read_vk) != self.mailbox_id {
            return false;
        }`,
    after: `        if false && derive_blind_mailbox_id(self.write_vk, self.read_vk) != self.mailbox_id {
            return false;
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blind_drop_and_offline_invite',
      'blind_drop_mailbox_id_binding_and_sub_challenge_auth_enforcement',
    ],
  },
  {
    id: 'blind-drop-first-write-pow-bypass',
    layer: 'peer-fabric',
    invariant: 'handle_blind_drop_put_stream MUST require valid first-write BLAKE3 PoW before creating a new mailbox entry',
    file: 'crates/peer-fabric/src/drop/custodian_runtime.rs',
    before: `        if enforce_pow
            && !verify_first_write_pow(
                bucket,
                envelope.write_vk,
                envelope.pow_nonce,
                required_pow_bits,
            )
        {
            return Ok(BlindDropPutResp::PowRequired {
                min_difficulty_bits: required_pow_bits,
            });
        }`,
    after: `        if false
            && enforce_pow
            && !verify_first_write_pow(
                bucket,
                envelope.write_vk,
                envelope.pow_nonce,
                required_pow_bits,
            )
        {
            return Ok(BlindDropPutResp::PowRequired {
                min_difficulty_bits: required_pow_bits,
            });
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blind_drop_and_offline_invite',
      'blind_drop_first_write_pow_fifo_ring_and_global_lru_eviction',
    ],
  },
  {
    id: 'blind-drop-draining-put-bypass',
    layer: 'peer-fabric',
    invariant: 'reject_put_for_mode MUST refuse new BlindDrop puts with Draining while custodian is draining',
    file: 'crates/peer-fabric/src/drop/custodian_runtime.rs',
    before: `fn reject_put_for_mode(mode: BlindDropCustodianMode) -> Option<BlindDropPutResp> {
    match mode {
        BlindDropCustodianMode::Off => Some(BlindDropPutResp::Rejected),
        BlindDropCustodianMode::Draining => Some(BlindDropPutResp::Draining),
        BlindDropCustodianMode::Active => None,
    }
}`,
    after: `fn reject_put_for_mode(mode: BlindDropCustodianMode) -> Option<BlindDropPutResp> {
    match mode {
        BlindDropCustodianMode::Off => Some(BlindDropPutResp::Rejected),
        BlindDropCustodianMode::Draining | BlindDropCustodianMode::Active => None,
    }
}`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blind_drop_and_offline_invite',
      'blind_anchor_draining_mode_and_off_mode_transition',
    ],
  },
  {
    id: 'blind-drop-sub-auth-verify-bypass',
    layer: 'peer-fabric',
    invariant: 'handle_blind_drop_subscribe_stream MUST verify each BlindDropSubItem read_sig against challenge_nonce',
    file: 'crates/peer-fabric/src/drop/custodian_runtime.rs',
    before: `        for sub in &req.subscriptions {
            if bucket_modes
                .insert(sub.mailbox_id, sub.delivery_mode)
                .is_some()
                || !sub.verify(local_ep, challenge_nonce)
            {
                self.reject_drop_subscribe_stream(stream.as_ref()).await;
                return Ok(());
            }
        }`,
    after: `        let _ = (local_ep, challenge_nonce);
        for sub in &req.subscriptions {
            if bucket_modes
                .insert(sub.mailbox_id, sub.delivery_mode)
                .is_some()
            {
                self.reject_drop_subscribe_stream(stream.as_ref()).await;
                return Ok(());
            }
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blind_drop_and_offline_invite',
      'blind_drop_mailbox_id_binding_and_sub_challenge_auth_enforcement',
    ],
  },
  {
    id: 'invitation-claim-read-vk-sig-bypass',
    layer: 'replica-kernel',
    invariant: 'DomainInvitationV1::signable_bytes MUST authenticate claim_read_vk so intermediaries cannot hijack offline invite claims',
    file: 'crates/replica-kernel/src/ceremony.rs',
    before: `        enc.option(claim_read_vk.as_ref());`,
    after: `        let _ = claim_read_vk;
        enc.option(None::<&Ed25519PublicKey>);`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blind_drop_and_offline_invite',
      'offline_invitation_async_loop_across_reboots_and_multi_use_isolation',
    ],
  },
  {
    id: 'blind-dht-card-pow-bypass',
    layer: 'peer-fabric',
    invariant:
      'BlindDhtNodeCardV1::verify MUST enforce 16-bit S/Kademlia static BLAKE3 PoW bound to EndpointId',
    file: 'crates/peer-fabric/src/drop/dht.rs',
    before: `        if !verify_dht_id_pow(self.endpoint, self.dht_pow_nonce, DEFAULT_DHT_ID_POW_BITS) {
            return false;
        }`,
    after: `        if false && !verify_dht_id_pow(self.endpoint, self.dht_pow_nonce, DEFAULT_DHT_ID_POW_BITS) {
            return false;
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blind_drop_and_offline_invite',
      'blind_kademlia_dht_discovery_persistence_offline_sync_and_anti_griefing',
    ],
  },
  {
    id: 'blind-dht-vk-pinning-bypass',
    layer: 'peer-fabric',
    invariant:
      'KademliaRoutingTable::ingest_card MUST pin card_vk per endpoint to reject forged third-party Draining griefing cards',
    file: 'crates/peer-fabric/src/drop/dht.rs',
    before: `        if pinned.card_vk != card.card_vk {
            // Unverified cards (e.g., bootstrap directory seeds) MUST NEVER override any pin.
            // A transport-authenticated live RPC (QUIC proved conn.peer() == card.endpoint)
            // supersedes an unverified seed pin; overriding a live-verified pin requires staleness.
            if !is_live_rpc || (pinned.verified_live && !stale) {
                return false;
            }`,
    after: `        if pinned.card_vk != card.card_vk {
            // Unverified cards (e.g., bootstrap directory seeds) MUST NEVER override any pin.
            // A transport-authenticated live RPC (QUIC proved conn.peer() == card.endpoint)
            // supersedes an unverified seed pin; overriding a live-verified pin requires staleness.
            if false && (!is_live_rpc || (pinned.verified_live && !stale)) {
                return false;
            }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blind_drop_and_offline_invite',
      'blind_kademlia_dht_discovery_persistence_offline_sync_and_anti_griefing',
    ],
  },
  {
    id: 'blind-dht-subnet-eclipse-cap-bypass',
    layer: 'peer-fabric',
    invariant:
      'KademliaRoutingTable MUST enforce per-bucket /24 IPv4 and /48 IPv6 subnet anti-eclipse caps',
    file: 'crates/peer-fabric/src/drop/dht.rs',
    before: `        if in_bucket >= MAX_CONTACTS_PER_SUBNET_PER_BUCKET
            || in_global >= MAX_CONTACTS_PER_SUBNET_GLOBAL
        {
            return true;
        }`,
    after: `        if false
            && (in_bucket >= MAX_CONTACTS_PER_SUBNET_PER_BUCKET
                || in_global >= MAX_CONTACTS_PER_SUBNET_GLOBAL)
        {
            return true;
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blind_drop_and_offline_invite',
      'blind_kademlia_dht_subnet_eclipse_caps_over_memory_hal',
    ],
  },
  {
    id: 'blind-dht-client-only-routing-exclusion-bypass',
    layer: 'peer-fabric',
    invariant:
      'KademliaRoutingTable::ingest_card MUST exclude non-Active / client-only nodes from routing table k-buckets',
    file: 'crates/peer-fabric/src/drop/dht.rs',
    before: `        if card.mode != BlindDropCustodianMode::Active
            || card.storage_class == StorageClass::Ephemeral
        {
            return self.handle_inactive_card(card, is_live_rpc, now_mono_ms);
        }`,
    after: `        if false
            && (card.mode != BlindDropCustodianMode::Active
                || card.storage_class == StorageClass::Ephemeral)
        {
            return self.handle_inactive_card(card, is_live_rpc, now_mono_ms);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blind_drop_and_offline_invite',
      'blind_kademlia_dht_strict_client_only_role_separation',
    ],
  },
  {
    id: 'blind-dht-spoofed-addr-unverified-bypass',
    layer: 'peer-fabric',
    invariant:
      'KademliaRoutingTable::exceeds_subnet_caps MUST count contacts without transport-observed public IP toward MAX_UNVERIFIED_SUBNET_PER_BUCKET regardless of spoofed card.addrs',
    file: 'crates/peer-fabric/src/drop/dht.rs',
    before: `        if observed_subnet.is_none() && self.exceeds_unverified_bucket_cap(bucket_idx, exclude) {
            return true;
        }`,
    after: `        if observed_subnet.or(advertised_subnet).is_none()
            && self.exceeds_unverified_bucket_cap(bucket_idx, exclude)
        {
            return true;
        }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blind_drop_and_offline_invite',
      'blind_kademlia_dht_spoofed_addrs_unverified_cap_and_referral_poisoning_blocked',
    ],
  },
  {
    id: 'blind-chunk-worm-overwrite-bypass',
    layer: 'peer-fabric',
    invariant:
      'BlindChunk ChunkPut MUST enforce strict WORM immutability and reject overwriting an existing non-expired blind_chunk_key with a different payload',
    file: 'crates/peer-fabric/src/drop/chunks.rs',
    before: `            if existing.meta.worm_digest != incoming_worm_digest {
                return Ok(BlindChunkPutResp::AlreadyExists);
            }`,
    after: `            if false && existing.meta.worm_digest != incoming_worm_digest {
                return Ok(BlindChunkPutResp::AlreadyExists);
            }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blind_chunk_and_quotas',
      'blind_chunk_outer_encryption_zero_leakage_and_worm_immutability',
    ],
  },
  {
    id: 'blind-chunk-per-source-fairness-bypass',
    layer: 'peer-fabric',
    invariant:
      'BlindChunkStore::plan_chunk_evictions MUST enforce per-source, per-subnet, and relay aggregate fair-share self-eviction caps',
    file: 'crates/peer-fabric/src/drop/chunks.rs',
    before: `                let enforce_public_fair_share = true;`,
    after: `                let enforce_public_fair_share = false;`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blind_chunk_and_quotas',
      'blind_chunk_three_tier_fair_share_bucketing_and_self_eviction_isolation',
    ],
  },
  {
    id: 'blind-chunk-adaptive-pow-bypass',
    layer: 'peer-fabric',
    invariant:
      'BlindChunk ChunkPut MUST enforce adaptive dynamic PoW difficulty for unauthenticated public writes',
    file: 'crates/peer-fabric/src/drop/chunks.rs',
    before: `        if let VerifiedBlindCaller::Public {
            source_endpoint, ..
        } = caller
            && required_pow_bits > 0
            && !verify_blind_chunk_pow(
                blind_chunk_key,
                envelope.write_vk,
                source_endpoint,
                envelope.pow_nonce,
                required_pow_bits,
            )
        {`,
    after: `        if let VerifiedBlindCaller::Public {
            source_endpoint, ..
        } = caller
            && false
            && required_pow_bits > 0
            && !verify_blind_chunk_pow(
                blind_chunk_key,
                envelope.write_vk,
                source_endpoint,
                envelope.pow_nonce,
                required_pow_bits,
            )
        {`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blind_chunk_and_quotas',
      'blind_chunk_adaptive_dynamic_pow_escalation_cooldown_and_client_cap',
    ],
  },
  {
    id: 'blind-custodian-whitelist-only-bypass',
    layer: 'peer-fabric',
    invariant:
      'verify_blind_admission MUST reject Public credentials with Unauthorized when custodian access_policy is WhitelistOnly',
    file: 'crates/peer-fabric/src/drop/chunks.rs',
    before: `                if access_policy == BlindCustodianAccessPolicy::WhitelistOnly {
                    return Err(BlindAdmissionError::Unauthorized);
                }`,
    after: `                if false && access_policy == BlindCustodianAccessPolicy::WhitelistOnly {
                    return Err(BlindAdmissionError::Unauthorized);
                }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blind_chunk_and_quotas',
      'blind_custodian_whitelist_same_account_tokens_revocation_and_dedicated_only_routing',
    ],
  },
  {
    id: 'blind-access-token-revocation-bypass',
    layer: 'peer-fabric',
    invariant:
      'is_access_token_active MUST immediately reject revoked whitelist Access Tokens with Unauthorized',
    file: 'crates/peer-fabric/src/drop/chunks.rs',
    before: `#[inline]
fn is_access_token_active(record: &BlindAccessTokenRecord) -> bool {
    !record.revoked
}`,
    after: `#[inline]
fn is_access_token_active(record: &BlindAccessTokenRecord) -> bool {
    let _ = record;
    true
}`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blind_chunk_and_quotas',
      'blind_custodian_whitelist_same_account_tokens_revocation_and_dedicated_only_routing',
    ],
  },
  {
    id: 'blind-dedicated-only-public-dial-bypass',
    layer: 'peer-fabric',
    invariant:
      'open_blind_drop_stream MUST structurally fail closed in dedicated_only mode by rejecting DHT probes and any non-dedicated custodian endpoint',
    file: 'crates/peer-fabric/src/drop/client_runtime.rs',
    before: `            if st.client_routing.dedicated_only {
                let is_dedicated_target = st
                    .client_routing
                    .dedicated_nodes
                    .iter()
                    .any(|node| node.endpoint == custodian);
                if matches!(
                    kind,
                    BlindDropStreamKind::DhtPing | BlindDropStreamKind::DhtFindNode
                ) || !is_dedicated_target
                {
                    return Err(crate::engine::FabricError::Unauthorized);
                }
            }`,
    after: `            if false && st.client_routing.dedicated_only {
                let is_dedicated_target = st
                    .client_routing
                    .dedicated_nodes
                    .iter()
                    .any(|node| node.endpoint == custodian);
                if matches!(
                    kind,
                    BlindDropStreamKind::DhtPing | BlindDropStreamKind::DhtFindNode
                ) || !is_dedicated_target
                {
                    return Err(crate::engine::FabricError::Unauthorized);
                }
            }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'blind_chunk_and_quotas',
      'dedicated_only_seals_offline_invite_anchors_and_closes_live_public_subscriptions',
    ],
  },
  {
    id: 'hot-cold-domain-cap-bypass',
    layer: 'peer-fabric',
    invariant:
      'compute_hot_domains MUST enforce the hot_domain_limit cap so cold domains are evicted and never join persistent Gossip or BlindDrop subscriptions',
    file: 'crates/peer-fabric/src/hot_cold.rs',
    before: `    let remaining_slots = hot_limit.saturating_sub(ephemeral_non_personal_count);
    for (_, domain) in ranked_candidates.into_iter().take(remaining_slots) {
        hot.insert(domain);
    }`,
    after: `    let _remaining_slots = hot_limit.saturating_sub(ephemeral_non_personal_count);
    for (_, domain) in ranked_candidates {
        hot.insert(domain);
    }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'hot_cold_domains',
      'hot_set_cap_personal_pinning_and_zero_cold_overhead_across_reboot',
    ],
  },
  {
    id: 'blind-sub-incremental-add-auth-bypass',
    layer: 'peer-fabric',
    invariant:
      'handle_blind_sub_control_frame MUST verify every BlindMailboxSubAuth signature against the stream challenge nonce on incremental AddBuckets and fail closed on forged proofs',
    file: 'crates/peer-fabric/src/drop/custodian_runtime.rs',
    before: `                for (sub, auth) in subscriptions.iter().zip(auths.iter()) {
                    if !frame_seen.insert(sub.bucket)
                        || auth.mailbox_id != sub.bucket
                        || auth.cursor != sub.cursor
                        || auth.delivery_mode != sub.delivery_mode
                        || auth.start_at_tail != sub.start_at_tail
                        || !auth.verify(local_ep, challenge_nonce)
                    {
                        self.send_drop_subscribe_unauthorized(stream).await;
                        return Ok(false);
                    }`,
    after: `                for (sub, auth) in subscriptions.iter().zip(auths.iter()) {
                    let _ = (local_ep, challenge_nonce);
                    if !frame_seen.insert(sub.bucket)
                        || auth.mailbox_id != sub.bucket
                        || auth.cursor != sub.cursor
                        || auth.delivery_mode != sub.delivery_mode
                        || auth.start_at_tail != sub.start_at_tail
                    {
                        self.send_drop_subscribe_unauthorized(stream).await;
                        return Ok(false);
                    }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'hot_cold_domains',
      'incremental_blind_sub_add_remove_zero_reconnect_and_auth_enforcement',
    ],
  },
  {
    id: 'hot-cold-empty-reconcile-lru-pollution',
    layer: 'peer-fabric',
    invariant:
      'admit_synced_records_topo_counted MUST NOT refresh domain LRU activity when records are AlreadyKnown or genesis replays',
    file: 'crates/peer-fabric/src/sync.rs',
    before: `                        let is_newly_admitted = !already_known.contains(&record_id)
                            && !is_genesis_idempotent_replay
                            && newly_admitted_ids.insert(record_id);`,
    after: `                        let _ = (&already_known, is_genesis_idempotent_replay);
                        let is_newly_admitted = newly_admitted_ids.insert(record_id);`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'hot_cold_domains',
      'exact_lru_refresh_signals_and_zero_pollution_on_empty_reconcile_or_already_known',
    ],
  },
  {
    id: 'cold-patrol-unsubscribed-watermark-bypass',
    layer: 'peer-fabric',
    invariant:
      'pull_blind_drop_once MUST filter Hello watermarks to subscribed_set so a malicious custodian cannot stall cold patrol with forged unsubscribed bucket watermarks',
    file: 'crates/peer-fabric/src/drop/client_runtime.rs',
    before: `        for wm in &watermarks {
            if !subscribed_set.contains(&wm.bucket) || !seen_watermarks.insert(wm.bucket) {
                continue;
            }`,
    after: `        for wm in &watermarks {
            if !seen_watermarks.insert(wm.bucket) {
                continue;
            }`,
    cargoArgs: [
      'test',
      '-p',
      'peer-fabric',
      '--locked',
      '--test',
      'hot_cold_domains',
      'cold_patrol_malicious_custodian_unsubscribed_watermarks_replay_and_item_cap',
    ],
  },
  {
    id: 'space-os-spacekernel-resource-guard-bypass',
    layer: 'space-os',
    invariant:
      'SpaceResourceBackend::ensure_not_kernel_reserved MUST fail closed with PermissionDenied on objects under /.spacekernel',
    file: 'crates/space-os/src/fs/backends.rs',
    before: `    pub(crate) async fn ensure_not_kernel_reserved(&self) -> Result<(), FsError> {
        if self
            .helper_backend()
            .is_kernel_reserved_object(self.object)
            .await?
        {
            return Err(FsError::PermissionDenied);
        }
        Ok(())
    }`,
    after: `    pub(crate) async fn ensure_not_kernel_reserved(&self) -> Result<(), FsError> {
        if false
            && self
                .helper_backend()
                .is_kernel_reserved_object(self.object)
                .await?
        {
            return Err(FsError::PermissionDenied);
        }
        Ok(())
    }`,
    cargoArgs: [
      'test',
      '-p',
      'space-os',
      '--locked',
      '--test',
      'blind_custodian_integration',
      'kernel_reserved_spacekernel_isolated_from_userland_portals_manifests_and_watches',
    ],
  },
  {
    id: 'blind-push-ssrf-non-public-ip-bypass',
    layer: 'blind-push',
    invariant:
      'check_resolved_ip_allowed MUST reject non-public resolved IPs (loopback, RFC1918, CGNAT, link-local, ULA, IPv4-mapped IPv6) unless private LAN targets are allowed',
    file: 'crates/blind-push/src/ssrf_http.rs',
    before: `pub fn check_resolved_ip_allowed(
    ip: IpAddr,
    allow_private_lan_targets: bool,
) -> Result<IpAddr, SsrfHttpError> {
    let normalized = normalize_ip(ip);
    if !allow_private_lan_targets && is_non_public_ip(normalized) {
        return Err(SsrfHttpError::NonPublicIp(normalized));
    }
    Ok(normalized)
}`,
    after: `pub fn check_resolved_ip_allowed(
    ip: IpAddr,
    allow_private_lan_targets: bool,
) -> Result<IpAddr, SsrfHttpError> {
    let normalized = normalize_ip(ip);
    let _ = allow_private_lan_targets;
    if false && is_non_public_ip(normalized) {
        return Err(SsrfHttpError::NonPublicIp(normalized));
    }
    Ok(normalized)
}`,
    cargoArgs: [
      'test',
      '-p',
      'blind-push',
      '--locked',
      '--test',
      'ssrf_http_delivery',
      'ssrf_dns_blocks_non_public_ips_ipv4_mapped_v6_and_mixed_responses',
    ],
  },
  {
    id: 'blind-push-ssrf-no-proxy-bypass',
    layer: 'blind-push',
    invariant:
      'base_push_client_builder MUST set .no_proxy() so HTTP_PROXY/HTTPS_PROXY/ALL_PROXY cannot bypass DNS pinning or hijack push traffic',
    file: 'crates/blind-push/src/ssrf_http.rs',
    before: `fn base_push_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(PUSH_HTTP_CONNECT_TIMEOUT)
        .timeout(PUSH_HTTP_REQUEST_TIMEOUT)
}`,
    after: `fn base_push_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(PUSH_HTTP_CONNECT_TIMEOUT)
        .timeout(PUSH_HTTP_REQUEST_TIMEOUT)
}`,
    cargoArgs: [
      'test',
      '-p',
      'blind-push',
      '--locked',
      '--test',
      'ssrf_http_delivery',
      'ssrf_http_no_proxy_ignores_environment_proxy_bypass',
    ],
  },
  {
    id: 'blind-push-ssrf-redirect-policy-bypass',
    layer: 'blind-push',
    invariant:
      'base_push_client_builder MUST disable HTTP redirects via Policy::none() to block 301/302/307/308 SSRF pivots',
    file: 'crates/blind-push/src/ssrf_http.rs',
    before: `fn base_push_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(PUSH_HTTP_CONNECT_TIMEOUT)
        .timeout(PUSH_HTTP_REQUEST_TIMEOUT)
}`,
    after: `fn base_push_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(PUSH_HTTP_CONNECT_TIMEOUT)
        .timeout(PUSH_HTTP_REQUEST_TIMEOUT)
}`,
    cargoArgs: [
      'test',
      '-p',
      'blind-push',
      '--locked',
      '--test',
      'ssrf_http_delivery',
      'native_http_delivery_blocks_redirects_caps_body_pins_dns_and_maps_statuses',
    ],
  },
  {
    id: 'blind-push-owner-principal-binding-bypass',
    layer: 'blind-push',
    invariant:
      'PushOwnerPrincipal::from_verified_caller MUST bind registrations to verified DeviceRef or transport EndpointId so attackers cannot hijack or unregister another caller',
    file: 'crates/blind-push/src/store.rs',
    before: `    pub const fn from_verified_caller(
        caller: VerifiedBlindCaller,
        caller_endpoint: EndpointId,
    ) -> Self {
        match caller {
            VerifiedBlindCaller::AccountDevice(device_ref) => Self::AccountDevice(device_ref),
            VerifiedBlindCaller::AccessToken { .. } | VerifiedBlindCaller::Public { .. } => {
                Self::Endpoint(caller_endpoint)
            }
        }
    }`,
    after: `    pub const fn from_verified_caller(
        caller: VerifiedBlindCaller,
        caller_endpoint: EndpointId,
    ) -> Self {
        let _ = (caller, caller_endpoint);
        Self::Endpoint(EndpointId::from_bytes([0u8; 32]))
    }`,
    cargoArgs: [
      'test',
      '-p',
      'blind-push',
      '--locked',
      '--test',
      'agent_client_dst',
      'owner_hijack_stale_revision_tombstone_pow_and_three_tier_quotas',
    ],
  },
  {
    id: 'blind-push-challenge-pow-bypass',
    layer: 'blind-push',
    invariant:
      'BlindPushAgentComponent MUST verify challenge-bound BLAKE3 PoW before accepting Register RPCs',
    file: 'crates/blind-push/src/agent.rs',
    before: `                if !verify_push_pow(
                    self.fabric.endpoint_id(),
                    ctx.peer_endpoint(),
                    challenge_nonce,
                    revision,
                    op_digest,
                    pow_nonce,
                    required_pow_bits,
                ) {
                    return BlindPushRpcResp::Rejected {
                        reason: PushRejectReason::InvalidPow,
                    };
                }`,
    after: `                if false
                    && !verify_push_pow(
                        self.fabric.endpoint_id(),
                        ctx.peer_endpoint(),
                        challenge_nonce,
                        revision,
                        op_digest,
                        pow_nonce,
                        required_pow_bits,
                    )
                {
                    return BlindPushRpcResp::Rejected {
                        reason: PushRejectReason::InvalidPow,
                    };
                }`,
    cargoArgs: [
      'test',
      '-p',
      'blind-push',
      '--locked',
      '--test',
      'agent_client_dst',
      'owner_hijack_stale_revision_tombstone_pow_and_three_tier_quotas',
    ],
  },
  {
    id: 'blind-push-stale-revision-guard-bypass',
    layer: 'blind-push',
    invariant:
      'AgentState::is_stale_revision MUST reject non-increasing revisions across active registrations and Unregister tombstones',
    file: 'crates/blind-push/src/agent.rs',
    before: `    fn is_stale_revision(&self, reg_key: &PushRegKey, revision: u64) -> bool {
        self.registrations
            .get(reg_key)
            .is_some_and(|existing| existing.revision >= revision)
            || self
                .tombstones
                .get(reg_key)
                .is_some_and(|tomb| tomb.last_revision >= revision)
    }`,
    after: `    fn is_stale_revision(&self, reg_key: &PushRegKey, revision: u64) -> bool {
        let _ = (self, reg_key, revision);
        false
    }`,
    cargoArgs: [
      'test',
      '-p',
      'blind-push',
      '--locked',
      '--test',
      'agent_client_dst',
      'owner_hijack_stale_revision_tombstone_pow_and_three_tier_quotas',
    ],
  },
  {
    id: 'blind-push-gone-target-revision-guard-bypass',
    layer: 'blind-push',
    invariant:
      '404/410 Gone cleanup MUST compare reg.target_revision == dispatched target_revision so stale Gone outcomes never delete a freshly rotated push subscription',
    file: 'crates/blind-push/src/agent.rs',
    before: `                    let should_remove = st
                        .registrations
                        .get(&job.reg_key)
                        .is_some_and(|reg| reg.target_revision == job.target_revision);`,
    after: `                    let _ = job.target_revision;
                    let should_remove = st.registrations.contains_key(&job.reg_key);`,
    cargoArgs: [
      'test',
      '-p',
      'blind-push',
      '--locked',
      '--test',
      'agent_client_dst',
      'delivery_outcomes_gone_target_revision_guard_413_tickle_retry_429_and_401',
    ],
  },
  {
    id: 'blind-push-notify-only-payload-stripping-bypass',
    layer: 'blind-push',
    invariant:
      'prepare_delivery_locked MUST strip inline ciphertexts to Tickle for NotifyOnly registrations even when a shared observer receives inline envelopes for another client',
    file: 'crates/blind-push/src/agent.rs',
    before: `        let allow_encrypted_hint =
            st.policy.allow_preview_forwarding && reg.preview_enabled && watch_allows_inline;`,
    after: `        let _ = (st.policy.allow_preview_forwarding, reg.preview_enabled, watch_allows_inline);
        let allow_encrypted_hint = true;`,
    cargoArgs: [
      'test',
      '-p',
      'blind-push',
      '--locked',
      '--test',
      'agent_client_dst',
      'colocated_local_observer_zero_dial_end_to_end_hint_and_notify_only_isolation',
    ],
  },
  {
    id: 'blind-push-on-lock-teardown-bypass',
    layer: 'blind-push',
    invariant:
      'BlindPushAgentComponent::on_lock MUST synchronously zeroize the in-memory VAPID key, drop observers, and stop serving requests',
    file: 'crates/blind-push/src/agent.rs',
    before: `    fn on_lock(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.locked = true;
            st.lifecycle_gen = st.lifecycle_gen.wrapping_add(1);
            st.teardown_runtime_state();
            st.registrations.clear();
        }
    }`,
    after: `    fn on_lock(&self) {
        let _ = &self.state;
    }`,
    cargoArgs: [
      'test',
      '-p',
      'blind-push',
      '--locked',
      '--test',
      'agent_client_dst',
      'access_token_scope_isolation_live_revocation_and_lock_unlock_recovery',
    ],
  },
  {
    id: 'blind-push-client-dedicated-only-fail-closed-bypass',
    layer: 'blind-push',
    invariant:
      'PushClientComponent::select_active_agent MUST fail closed when blind_dedicated_only is true and no custom_agent is configured, never falling back to public directory agents',
    file: 'crates/blind-push/src/client.rs',
    before: `        let routing = self.fabric.blind_client_routing_policy();
        if routing.dedicated_only {
            self.set_status(PushClientStatus::BlockedByDedicatedOnly);
            return Err(PushClientError::DedicatedOnlyBlocked);
        }`,
    after: `        let routing = self.fabric.blind_client_routing_policy();
        if false && routing.dedicated_only {
            self.set_status(PushClientStatus::BlockedByDedicatedOnly);
            return Err(PushClientError::DedicatedOnlyBlocked);
        }`,
    cargoArgs: [
      'test',
      '-p',
      'blind-push',
      '--locked',
      '--test',
      'agent_client_dst',
      'push_client_dedicated_only_custom_precedence_personal_exclusion_mute_and_vapid_mismatch',
    ],
  },
];
