//! Runtime Services & General `/srv` Capability Bus (`vfs`, `domains`, `pubsub`).
//! Zero single-app privileged services (`conversations`, `crdt.loro`, etc.).

pub mod accounts;
pub mod bindings;
pub mod bundle;
pub mod content_type;
pub mod driver;
pub mod error;
pub mod export;
pub mod grants;
pub mod host;
pub mod host_assets;
pub mod host_dispatch;
pub mod instances;
pub mod kernel_services;
pub mod manifest;
pub mod media;
pub mod member_profiles;
pub mod model;
pub mod open;
pub mod package;
pub mod process;
pub mod service_bus;
pub mod shell;
pub mod space_meta;
pub mod storage;
pub mod streaming;
pub mod sys_tree;
pub mod vfs_watch;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use peer_fabric::{
    AccessDomainId, BaseWritePolicy, BoundedCanonicalSet, DagPolicy, DomainControlId,
    DomainControlOp, DomainGenesisSpec, EphemeralPublishRequest, FabricDataPlane, FabricError,
    FabricEvent, GrantableRole, MAX_MERGEABLE_PARENTS, ObjectFlags, ObjectGenesisV1, ObjectId,
    Role, TypeId, UserId, WritePolicy,
};
use space_vfs::{Namespace, VfsError, VfsPath};
use tokio::sync::broadcast;

use crate::projectors::{SpaceName, TYPE_CORE_DIR};
use crate::vfs::{SpaceVfsBackend, ensure_volume_layout};

pub use driver::{
    NetworkReconcileHook, OpenNodeRequest, OpenedPlatformNode, PlatformRuntimeDriver,
    platform_driver, register_platform_driver,
};
pub use error::{ClientError, ClientErrorCode};
pub use model::NetworkPreferences;
pub use sys_tree::{LazySysBackend, SysAssetFetcher, SysAssetFuture, SysAssetMeta, SysTree};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SpaceOsError {
    Fabric(FabricError),
    Vfs(VfsError),
}

impl From<FabricError> for SpaceOsError {
    fn from(value: FabricError) -> Self {
        Self::Fabric(value)
    }
}

impl From<VfsError> for SpaceOsError {
    fn from(value: VfsError) -> Self {
        Self::Vfs(value)
    }
}

impl fmt::Display for SpaceOsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SpaceOsError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpaceHandle {
    pub domain: AccessDomainId,
    pub root_dir: ObjectId,
    pub data_dir: ObjectId,
    pub mount_path: VfsPath,
}

pub struct SpaceOs {
    fabric: Arc<dyn FabricDataPlane>,
    namespace: Arc<Namespace>,
}

impl SpaceOs {
    pub fn new(fabric: Arc<dyn FabricDataPlane>) -> Arc<Self> {
        Arc::new(Self {
            fabric,
            namespace: Arc::new(Namespace::new()),
        })
    }

    pub fn namespace(&self) -> &Arc<Namespace> {
        &self.namespace
    }

    /// Creates a new root Space (`AccessDomain` + two-root `data/` + `.meta/` layout)
    /// and mounts its `data/` directory at `mount_point`.
    pub async fn create_space(
        &self,
        domain: AccessDomainId,
        space_name: &str,
        mount_point: &str,
        initial_members: BTreeMap<UserId, GrantableRole>,
        creation_nonce: [u8; 32],
    ) -> Result<SpaceHandle, SpaceOsError> {
        let mount_path = VfsPath::parse(mount_point)?;
        let parsed_name = SpaceName::parse(space_name)
            .map_err(|_| VfsError::InvalidInput("invalid space name".into()))?;
        self.fabric
            .create_domain(DomainGenesisSpec {
                domain,
                parent_domain: None,
                initial_members,
            })
            .await?;

        let user = self.fabric.local_user().await?;
        let layout = ensure_volume_layout(
            &self.fabric,
            domain,
            Some(parsed_name),
            user,
            Some(creation_nonce),
        )
        .await?;
        self.mount_space(domain, layout.data_dir, mount_path.clone())?;
        Ok(SpaceHandle {
            domain,
            root_dir: layout.domain_root,
            data_dir: layout.data_dir,
            mount_path,
        })
    }

    /// `kernel.domains@1::createChild` — creates a managed child `AccessDomain` anchored
    /// to `parent_domain`, initializes its root `core.dir@1`, and mounts it at `mount_point`.
    pub async fn create_child_domain(
        &self,
        parent_domain: AccessDomainId,
        child_domain: AccessDomainId,
        _label: &str,
        mount_point: &str,
        initial_members: BTreeMap<UserId, GrantableRole>,
        creation_nonce: [u8; 32],
    ) -> Result<SpaceHandle, SpaceOsError> {
        let mount_path = VfsPath::parse(mount_point)?;
        self.fabric
            .create_domain(DomainGenesisSpec {
                domain: child_domain,
                parent_domain: Some(parent_domain),
                initial_members,
            })
            .await?;

        let root_dir = self.init_root_dir(child_domain, creation_nonce).await?;
        self.mount_space(child_domain, root_dir, mount_path.clone())?;
        Ok(SpaceHandle {
            domain: child_domain,
            root_dir,
            data_dir: root_dir,
            mount_path,
        })
    }

    async fn init_root_dir(
        &self,
        domain: AccessDomainId,
        creation_nonce: [u8; 32],
    ) -> Result<ObjectId, SpaceOsError> {
        let user = self.fabric.local_user().await?;
        let dir_type = TypeId::new(TYPE_CORE_DIR).map_err(|e| VfsError::Backend(e.to_string()))?;
        let spec = ObjectGenesisV1 {
            type_id: dir_type,
            write_policy: WritePolicy::SubkeyAuthorOnly {
                base: BaseWritePolicy::DomainEditors,
            },
            dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS)
                .map_err(|e| VfsError::Backend(format!("dag policy: {e:?}")))?,
            flags: ObjectFlags::NONE,
            creator_user: user,
            creation_nonce,
            initial_content_root: None,
        };
        let (root_dir, _) = self
            .fabric
            .create_object(domain, spec, None, BoundedCanonicalSet::empty())
            .await?;
        self.fabric
            .apply_domain_control(
                domain,
                DomainControlOp::SetDomainRoot {
                    root_object: root_dir,
                },
            )
            .await?;
        Ok(root_dir)
    }

    pub fn mount_space(
        &self,
        domain: AccessDomainId,
        root_dir: ObjectId,
        mount_path: VfsPath,
    ) -> Result<(), VfsError> {
        let backend = Arc::new(SpaceVfsBackend::new(
            Arc::clone(&self.fabric),
            domain,
            root_dir,
        ));
        let label = format!("space:{}", hex::encode(&domain.as_bytes()[..4]));
        self.namespace.bind(mount_path, backend, true, label)
    }

    pub async fn list_domains(&self) -> Result<Vec<AccessDomainId>, SpaceOsError> {
        Ok(self.fabric.list_domains().await?)
    }

    pub async fn domain_members(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<(UserId, Role)>, SpaceOsError> {
        Ok(self.fabric.domain_members(domain).await?)
    }

    pub async fn set_member_role(
        &self,
        domain: AccessDomainId,
        user: UserId,
        role: GrantableRole,
    ) -> Result<DomainControlId, SpaceOsError> {
        Ok(self
            .fabric
            .apply_domain_control(domain, DomainControlOp::SetMemberRole { user, role })
            .await?)
    }

    pub async fn remove_member(
        &self,
        domain: AccessDomainId,
        user: UserId,
    ) -> Result<DomainControlId, SpaceOsError> {
        Ok(self
            .fabric
            .apply_domain_control(domain, DomainControlOp::RemoveMember { user })
            .await?)
    }

    pub async fn advance_child_parent_anchor(
        &self,
        child_domain: AccessDomainId,
    ) -> Result<DomainControlId, SpaceOsError> {
        Ok(self
            .fabric
            .apply_domain_control(child_domain, DomainControlOp::AdvanceParentAnchor)
            .await?)
    }

    pub async fn transfer_ownership(
        &self,
        domain: AccessDomainId,
        new_owner: UserId,
    ) -> Result<DomainControlId, SpaceOsError> {
        Ok(self
            .fabric
            .apply_domain_control(domain, DomainControlOp::TransferOwnership { new_owner })
            .await?)
    }

    pub fn watch(&self) -> broadcast::Receiver<FabricEvent> {
        self.fabric.watch()
    }

    pub async fn publish_ephemeral(
        &self,
        req: EphemeralPublishRequest,
    ) -> Result<(), SpaceOsError> {
        Ok(self.fabric.publish_ephemeral(req).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_services::process::ProcessManager;
    use crate::vfs::{LocalFsBackend, SpaceVfsBackend};
    use peer_fabric::SpaceId;
    use space_vfs::StaticTreeBackend;

    /// Compile-time decoupling proof: core runtime and VFS subsystems depend strictly on
    /// `FabricDataPlane` and never require `FabricCeremonies` or `FabricStorageAdmin`.
    #[test]
    fn core_subsystems_construct_from_data_plane_only() {
        fn assert_constructible(dp: Arc<dyn FabricDataPlane>, sys: Arc<StaticTreeBackend>) {
            let _os = SpaceOs::new(Arc::clone(&dp));
            let _space = SpaceVfsBackend::for_space(Arc::clone(&dp), SpaceId::from_bytes([1; 32]));
            let _local = LocalFsBackend::for_user_local(Arc::clone(&dp));
            let _pm = ProcessManager::new(dp, sys);
        }
        let _ = assert_constructible;
    }
}
