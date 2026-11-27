//! Runtime Services & General `/srv` Capability Bus (`vfs`, `domains`, `pubsub`).
//! Zero single-app privileged services (`conversations`, `crdt.loro`, etc.).

pub mod accounts;
pub mod bindings;
pub mod bundle;
pub mod content_type;
pub mod driver;
pub mod error;
pub mod host;
pub mod instances;
pub mod manifest;
pub mod member_profiles;
pub mod model;
pub mod open;
pub mod package;
pub mod process;
pub mod service_bus;
pub mod shell;
pub mod space_meta;
pub mod streaming;
pub mod sys_tree;
pub mod wallpaper;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use peer_fabric::{
    AccessDomainId, BaseWritePolicy, BoundedCanonicalSet, DagPolicy, DeviceRef, DomainControlId,
    DomainControlOp, DomainGenesisSpec, DomainVisibility, EphemeralPublishRequest, FabricError,
    FabricEvent, FabricFacade, GrantableRole, InlinePayload, MAX_MERGEABLE_PARENTS, ObjectFlags,
    ObjectGenesisV1, ObjectId, RecordPayloadV1, Role, TakeoverProof, TypeId, UserId, WireValue,
    WritePolicy,
};
use space_vfs::{VfsCapability, VfsError, VfsPath};
use tokio::sync::broadcast;

use crate::projectors::{DirOpV1, SpaceName, TYPE_CORE_DIR};
use crate::vfs::{MountSpec, ProcessNamespace, SpaceVfs, ensure_domain_five_partitions};

pub use driver::{
    OpenNodeRequest, OpenedPlatformNode, PlatformRuntimeDriver, platform_driver,
    register_platform_driver,
};
pub use error::{ClientError, ClientErrorCode};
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
    pub files_dir: ObjectId,
    pub mount_path: VfsPath,
}

pub struct SpaceOs {
    fabric: Arc<dyn FabricFacade>,
    vfs: Arc<SpaceVfs>,
}

impl SpaceOs {
    pub fn new(fabric: Arc<dyn FabricFacade>) -> Arc<Self> {
        let vfs = SpaceVfs::new(Arc::clone(&fabric));
        Arc::new(Self { fabric, vfs })
    }

    pub fn vfs(&self) -> &Arc<SpaceVfs> {
        &self.vfs
    }

    pub fn open_process_namespace(&self, caps: BTreeSet<VfsCapability>) -> ProcessNamespace {
        self.vfs.open_process_namespace(caps)
    }

    /// Creates a new root Space (`AccessDomain` + root `core.dir@1`) and mounts it in VFS.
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
                visibility: DomainVisibility::PrivateEncrypted,
                parent_domain: None,
                initial_members,
            })
            .await?;

        let user = self.fabric.local_user().await?;
        let parts = ensure_domain_five_partitions(
            &self.fabric,
            domain,
            Some(parsed_name),
            user,
            Some(creation_nonce),
        )
        .await?;
        self.mount_space(domain, parts.files_dir, mount_path.clone());
        Ok(SpaceHandle {
            domain,
            root_dir: parts.domain_root,
            files_dir: parts.files_dir,
            mount_path,
        })
    }

    /// `com.noosalt.domains@1::createChild` — creates a managed child `AccessDomain` anchored
    /// to `parent_domain`, initializes its root `core.dir@1`, and mounts it at `mount_point`.
    pub async fn create_child_domain(
        &self,
        parent_domain: AccessDomainId,
        child_domain: AccessDomainId,
        label: &str,
        mount_point: &str,
        initial_members: BTreeMap<UserId, GrantableRole>,
        creation_nonce: [u8; 32],
    ) -> Result<SpaceHandle, SpaceOsError> {
        let mount_path = VfsPath::parse(mount_point)?;
        let parsed_name = if label.trim().is_empty() {
            None
        } else {
            Some(
                SpaceName::parse(label)
                    .map_err(|_| VfsError::InvalidInput("invalid child domain label".into()))?,
            )
        };
        self.fabric
            .create_domain(DomainGenesisSpec {
                domain: child_domain,
                visibility: DomainVisibility::PrivateEncrypted,
                parent_domain: Some(parent_domain),
                initial_members,
            })
            .await?;

        let root_dir = self
            .init_root_dir(child_domain, parsed_name, creation_nonce)
            .await?;
        self.mount_space(child_domain, root_dir, mount_path.clone());
        Ok(SpaceHandle {
            domain: child_domain,
            root_dir,
            files_dir: root_dir,
            mount_path,
        })
    }

    async fn init_root_dir(
        &self,
        domain: AccessDomainId,
        space_name: Option<SpaceName>,
        creation_nonce: [u8; 32],
    ) -> Result<ObjectId, SpaceOsError> {
        let user = self.fabric.local_user().await?;
        let init_op = DirOpV1::InitializeSpace { space_name };
        let payload = RecordPayloadV1::Inline(
            InlinePayload::new(init_op.to_canonical_bytes())
                .map_err(|e| VfsError::Backend(format!("init_root_dir payload: {e:?}")))?,
        );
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
            initial_content_root: Some(payload.content_root()),
        };
        let (root_dir, _) = self
            .fabric
            .create_object(domain, spec, Some(payload), BoundedCanonicalSet::empty())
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

    pub fn mount_space(&self, domain: AccessDomainId, root_dir: ObjectId, mount_path: VfsPath) {
        let caps = [
            VfsCapability::Read,
            VfsCapability::Write,
            VfsCapability::Create,
            VfsCapability::Delete,
            VfsCapability::List,
        ]
        .into_iter()
        .collect();
        self.vfs.mount(MountSpec {
            mount_path,
            domain,
            root_dir,
            capabilities: caps,
        });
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

    pub async fn set_designated_successor(
        &self,
        domain: AccessDomainId,
        successor: Option<DeviceRef>,
    ) -> Result<DomainControlId, SpaceOsError> {
        Ok(self
            .fabric
            .apply_domain_control(
                domain,
                DomainControlOp::SetDesignatedSuccessor { successor },
            )
            .await?)
    }

    /// Seals the current `owner_epoch` of a managed child domain as a terminal certified freeze base,
    /// closing all prior unsealed phases and preventing any subsequent same-epoch control mutation.
    pub async fn freeze_child_epoch(
        &self,
        domain: AccessDomainId,
        designated_successor: Option<DeviceRef>,
    ) -> Result<DomainControlId, SpaceOsError> {
        Ok(self
            .fabric
            .apply_domain_control(
                domain,
                DomainControlOp::FreezeEpoch {
                    designated_successor,
                },
            )
            .await?)
    }

    pub async fn authorize_child_takeover(
        &self,
        parent_domain: AccessDomainId,
        child_domain: AccessDomainId,
        target_owner_epoch: std::num::NonZeroU64,
        base_control: DomainControlId,
        successor: DeviceRef,
    ) -> Result<DomainControlId, SpaceOsError> {
        Ok(self
            .fabric
            .apply_domain_control(
                parent_domain,
                DomainControlOp::AuthorizeChildTakeover {
                    child_domain,
                    target_owner_epoch,
                    base_control,
                    successor,
                },
            )
            .await?)
    }

    pub async fn claim_child_takeover(
        &self,
        child_domain: AccessDomainId,
        proof: TakeoverProof,
    ) -> Result<DomainControlId, SpaceOsError> {
        Ok(self
            .fabric
            .apply_domain_control(child_domain, DomainControlOp::ClaimTakeover { proof })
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
