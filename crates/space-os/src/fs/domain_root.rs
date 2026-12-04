//! Name-agnostic `DomainRoot` staging, materialization, and resolution primitives.
//!
//! Every root Space anchors its object graph at a `ManagersOnly` `DomainRoot` directory
//! (`core.dir@1`, `SubkeyAuthorOnly { base: ManagersOnly }`) so ordinary `Editor`s can never
//! forge, replace, or squat top-level structural entries. The kernel never hardcodes any
//! application or layout directory names beneath `DomainRoot`; callers populate arbitrary
//! subtrees via standard FS operations before publishing `SetDomainRoot`.

use std::sync::Arc;

use peer_fabric::{
    AccessDomainId, BaseWritePolicy, BoundedCanonicalSet, DagPolicy, DomainControlOp,
    FabricDataPlane, MAX_MERGEABLE_PARENTS, ObjectFlags, ObjectGenesisV1, ObjectId, TypeId, UserId,
    WritePolicy,
};
use space_fs::{FsBackend, FsError, FsPath, FsWritePolicy};

use crate::fs::{SpaceFsBackend, map_fabric_err};
use crate::projectors::TYPE_CORE_DIR;

/// Creates an unmaterialized `DomainRoot` directory object inside `domain` without publishing
/// `SetDomainRoot`. The object is held alive against GC by the fabric's pending root lease
/// until [`commit_domain_root`] publishes `SetDomainRoot` or the domain is forgotten.
pub async fn create_staged_domain_root(
    fabric: &Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
    owner: UserId,
    base_policy: BaseWritePolicy,
    creation_nonce: Option<[u8; 32]>,
) -> Result<ObjectId, FsError> {
    let nonce = match creation_nonce {
        Some(n) => n,
        None => {
            let mut buf = [0u8; 32];
            fabric.fill_random(&mut buf);
            buf
        }
    };
    let dir_type = TypeId::new(TYPE_CORE_DIR).map_err(|e| FsError::Backend(e.to_string()))?;
    let spec = ObjectGenesisV1 {
        type_id: dir_type,
        write_policy: WritePolicy::SubkeyAuthorOnly { base: base_policy },
        dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS)
            .map_err(|e| FsError::Backend(format!("dag policy: {e:?}")))?,
        flags: ObjectFlags::NONE,
        creator_user: owner,
        creation_nonce: nonce,
        initial_content_root: None,
    };
    let (root_dir, _) = fabric
        .create_object(domain, spec, None, BoundedCanonicalSet::empty())
        .await
        .map_err(map_fabric_err)?;
    Ok(root_dir)
}

/// Atomically publishes `SetDomainRoot` for `root_object`, materializing the domain volume
/// and releasing any pending temporary object lease held during staging.
pub async fn commit_domain_root(
    fabric: &Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
    root_object: ObjectId,
) -> Result<(), FsError> {
    fabric
        .apply_domain_control(domain, DomainControlOp::SetDomainRoot { root_object })
        .await
        .map_err(map_fabric_err)?;
    Ok(())
}

/// Resolves the primary materialized `DomainRoot` object for `domain`, if published.
pub async fn resolve_domain_root(
    fabric: &Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
) -> Result<Option<ObjectId>, FsError> {
    Ok(fabric
        .domain_info(domain)
        .await
        .map_err(map_fabric_err)?
        .and_then(|info| info.domain_roots.first().copied()))
}

/// Ensures `domain` has a materialized `DomainRoot` directory with `base_policy`.
/// Idempotent when `SetDomainRoot` has already been published.
pub async fn ensure_domain_root(
    fabric: &Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
    owner: UserId,
    base_policy: BaseWritePolicy,
    creation_nonce: Option<[u8; 32]>,
) -> Result<ObjectId, FsError> {
    if let Some(existing) = resolve_domain_root(fabric, domain).await? {
        return Ok(existing);
    }
    let root_dir =
        create_staged_domain_root(fabric, domain, owner, base_policy, creation_nonce).await?;
    commit_domain_root(fabric, domain, root_dir).await?;
    Ok(root_dir)
}

/// Ensures a directory path exists inside a `SpaceFsBackend` using `ManagersOnly` policy.
pub async fn ensure_managers_only_dir(
    backend: &SpaceFsBackend,
    path: &FsPath,
) -> Result<(), FsError> {
    match backend
        .mkdir_with_policy(path, FsWritePolicy::ManagersOnly)
        .await
    {
        Ok(()) | Err(FsError::AlreadyExists) => Ok(()),
        Err(err) => Err(err),
    }
}
