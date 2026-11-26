/**
 * Declarative cross-layer Rust security & LayeredKernel code-level mutation catalog.
 *
 * Unlike `.tla` model mutations (which only prove TLA+ spec self-consistency),
 * every mutant here deletes or weakens a REAL production security gate in Rust
 * across L1 (`replica-kernel`), L3 (`peer-fabric`), and L4 (`space-os`).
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
];
