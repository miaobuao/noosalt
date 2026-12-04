//! Runtime Services & General `/srv` Capability Bus (`fs`, `domains`, `pubsub`).
//! Zero single-app privileged services (`conversations`, `crdt.loro`, etc.).

pub mod accounts;
pub mod bindings;
pub mod bundle;
pub mod content_type;
pub mod driver;
pub mod error;
pub mod export;
pub mod fs_watch;
pub mod grants;
pub mod host;
pub mod host_assets;
pub mod host_dispatch;
pub mod instances;
pub mod kernel_services;
pub mod manifest;
pub mod media;
pub mod model;
pub mod open;
pub mod package;
pub mod process;
pub mod service_bus;
pub mod shell;
pub mod storage;
pub mod streaming;
pub mod sys_tree;
pub mod sys_views;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use peer_fabric::{
    AccessDomainId, BaseWritePolicy, DomainControlId, DomainControlOp, DomainGenesisSpec,
    EphemeralPublishRequest, FabricDataPlane, FabricError, FabricEvent, GrantableRole, ObjectId,
    Role, UserId,
};
use space_fs::{FsError, FsPath, Namespace};
use tokio::sync::broadcast;

use crate::fs::{SpaceFsBackend, ensure_domain_root};

pub use driver::{
    NetworkReconcileHook, OpenNodeRequest, OpenedPlatformNode, PlatformRuntimeDriver,
    PushRuntimePort, platform_driver, register_platform_driver,
};
pub use error::{ClientError, ClientErrorCode};
pub use model::{
    DirectoryPushAgentSummary, IssuedPushInviteInfo, NetworkPreferences, PushAgentModeKind,
    PushAgentPublicStatusInfo, PushClientRuntimeConfig, PushClientStatusInfo,
    PushDeviceTargetInput, PushPreferencesSummary, PushPreviewRingEntry, PushRegistrationStateKind,
    build_blind_custodian_policy,
};
pub use sys_tree::{LazySysBackend, SysAssetFetcher, SysAssetFuture, SysAssetMeta, SysTree};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SpaceOsError {
    Fabric(FabricError),
    Fs(FsError),
}

impl From<FabricError> for SpaceOsError {
    fn from(value: FabricError) -> Self {
        Self::Fabric(value)
    }
}

impl From<FsError> for SpaceOsError {
    fn from(value: FsError) -> Self {
        Self::Fs(value)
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
    pub mount_path: FsPath,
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

    /// Creates a new root Space (`AccessDomain` + `ManagersOnly` root `core.dir@1`)
    /// and mounts its root directory at `mount_point`.
    pub async fn create_space(
        &self,
        domain: AccessDomainId,
        mount_point: &str,
        initial_members: BTreeMap<UserId, GrantableRole>,
        creation_nonce: [u8; 32],
    ) -> Result<SpaceHandle, SpaceOsError> {
        self.create_space_with_policy(
            domain,
            mount_point,
            BaseWritePolicy::ManagersOnly,
            initial_members,
            creation_nonce,
        )
        .await
    }

    /// Creates a new root Space (`AccessDomain` + root `core.dir@1` with explicit `root_policy`)
    /// and mounts its root directory at `mount_point`.
    pub async fn create_space_with_policy(
        &self,
        domain: AccessDomainId,
        mount_point: &str,
        root_policy: BaseWritePolicy,
        initial_members: BTreeMap<UserId, GrantableRole>,
        creation_nonce: [u8; 32],
    ) -> Result<SpaceHandle, SpaceOsError> {
        let mount_path = FsPath::parse(mount_point)?;
        self.fabric
            .create_domain(DomainGenesisSpec {
                domain,
                parent_domain: None,
                initial_members,
            })
            .await?;

        let user = self.fabric.local_user().await?;
        let root_dir = ensure_domain_root(
            &self.fabric,
            domain,
            user,
            root_policy,
            Some(creation_nonce),
        )
        .await?;
        self.mount_space(domain, root_dir, mount_path.clone())?;
        Ok(SpaceHandle {
            domain,
            root_dir,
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
        let mount_path = FsPath::parse(mount_point)?;
        self.fabric
            .create_domain(DomainGenesisSpec {
                domain: child_domain,
                parent_domain: Some(parent_domain),
                initial_members,
            })
            .await?;

        let user = self.fabric.local_user().await?;
        let root_dir = ensure_domain_root(
            &self.fabric,
            child_domain,
            user,
            BaseWritePolicy::DomainEditors,
            Some(creation_nonce),
        )
        .await?;
        self.mount_space(child_domain, root_dir, mount_path.clone())?;
        Ok(SpaceHandle {
            domain: child_domain,
            root_dir,
            mount_path,
        })
    }

    pub fn mount_space(
        &self,
        domain: AccessDomainId,
        root_dir: ObjectId,
        mount_path: FsPath,
    ) -> Result<(), FsError> {
        let backend = Arc::new(SpaceFsBackend::new(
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
    use crate::fs::{LocalFsBackend, SpaceFsBackend};
    use crate::runtime_services::process::ProcessManager;
    use peer_fabric::SpaceId;
    use space_fs::StaticTreeBackend;

    /// Compile-time decoupling proof: core runtime and FS subsystems depend strictly on
    /// `FabricDataPlane` and never require `FabricCeremonies` or `FabricStorageAdmin`.
    #[test]
    fn core_subsystems_construct_from_data_plane_only() {
        fn assert_constructible(dp: Arc<dyn FabricDataPlane>, sys: Arc<StaticTreeBackend>) {
            let _os = SpaceOs::new(Arc::clone(&dp));
            let _space = SpaceFsBackend::for_space(Arc::clone(&dp), SpaceId::from_bytes([1; 32]));
            let _local = LocalFsBackend::for_user_local(Arc::clone(&dp));
            let _pm = ProcessManager::new(dp, sys);
        }
        let _ = assert_constructible;
    }
}
