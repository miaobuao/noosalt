use space_os::runtime_services::model;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileVersionDto {
    pub version_hex: String,
    pub author_user_hex: String,
    pub author_device_hex: String,
    pub total_length: u64,
    pub parent_count: u64,
}

impl From<model::FileVersionInfo> for FileVersionDto {
    fn from(v: model::FileVersionInfo) -> Self {
        Self {
            version_hex: v.version_hex,
            author_user_hex: v.author_user_hex,
            author_device_hex: v.author_device_hex,
            total_length: v.total_length,
            parent_count: v.parent_count,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsNodeKindDto {
    File,
    Directory,
    AppendLog,
}

impl From<model::VfsNodeKind> for VfsNodeKindDto {
    fn from(v: model::VfsNodeKind) -> Self {
        match v {
            model::VfsNodeKind::File => Self::File,
            model::VfsNodeKind::Directory => Self::Directory,
            model::VfsNodeKind::AppendLog => Self::AppendLog,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsWritePolicyKindDto {
    ManagersOnly,
    AuthorOnly,
    DomainEditors,
    Group,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsWritePolicyDto {
    pub kind: VfsWritePolicyKindDto,
    pub group_id: Option<String>,
}

impl From<model::VfsWritePolicy> for VfsWritePolicyDto {
    fn from(v: model::VfsWritePolicy) -> Self {
        match v {
            model::VfsWritePolicy::ManagersOnly => Self {
                kind: VfsWritePolicyKindDto::ManagersOnly,
                group_id: None,
            },
            model::VfsWritePolicy::AuthorOnly => Self {
                kind: VfsWritePolicyKindDto::AuthorOnly,
                group_id: None,
            },
            model::VfsWritePolicy::DomainEditors => Self {
                kind: VfsWritePolicyKindDto::DomainEditors,
                group_id: None,
            },
            model::VfsWritePolicy::Group(group) => Self {
                kind: VfsWritePolicyKindDto::Group,
                group_id: Some(model::VfsWritePolicy::format_group_hex(&group)),
            },
        }
    }
}

impl TryFrom<VfsWritePolicyDto> for model::VfsWritePolicy {
    type Error = crate::api::dto::ClientErrorDto;

    fn try_from(v: VfsWritePolicyDto) -> Result<Self, Self::Error> {
        let invalid = |message: &str| crate::api::dto::ClientErrorDto {
            code: crate::api::dto::ClientErrorCodeDto::InvalidInput,
            message: message.to_owned(),
        };
        match (v.kind, v.group_id) {
            (VfsWritePolicyKindDto::ManagersOnly, None) => Ok(Self::ManagersOnly),
            (VfsWritePolicyKindDto::AuthorOnly, None) => Ok(Self::AuthorOnly),
            (VfsWritePolicyKindDto::DomainEditors, None) => Ok(Self::DomainEditors),
            (
                VfsWritePolicyKindDto::ManagersOnly
                | VfsWritePolicyKindDto::AuthorOnly
                | VfsWritePolicyKindDto::DomainEditors,
                Some(_),
            ) => Err(invalid("group_id is only valid for Group write policy")),
            (VfsWritePolicyKindDto::Group, None) => {
                Err(invalid("group_id is required for Group write policy"))
            }
            (VfsWritePolicyKindDto::Group, Some(group_id)) => Self::parse_group_hex(&group_id)
                .map(Self::Group)
                .ok_or_else(|| invalid("group_id must be 64 valid hex characters")),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsStatDto {
    pub path: String,
    pub kind: VfsNodeKindDto,
    pub size: u64,
    pub readonly: bool,
    pub version_hex: Option<String>,
    pub resource_hex: Option<String>,
    pub entry_hex: Option<String>,
    pub write_policy: Option<VfsWritePolicyDto>,
    pub creator_user_hex: Option<String>,
}

impl From<model::VfsStatInfo> for VfsStatDto {
    fn from(v: model::VfsStatInfo) -> Self {
        Self {
            path: v.path,
            kind: v.kind.into(),
            size: v.size,
            readonly: v.readonly,
            version_hex: v.version_hex,
            resource_hex: v.resource_hex,
            entry_hex: v.entry_hex,
            write_policy: v.write_policy.map(Into::into),
            creator_user_hex: v.creator_user_hex,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsDirEntryDto {
    pub name: String,
    pub kind: VfsNodeKindDto,
    pub size: u64,
    pub readonly: bool,
    pub resource_hex: Option<String>,
    pub entry_hex: Option<String>,
    pub write_policy: Option<VfsWritePolicyDto>,
    pub creator_user_hex: Option<String>,
}

impl From<model::VfsDirEntryInfo> for VfsDirEntryDto {
    fn from(v: model::VfsDirEntryInfo) -> Self {
        Self {
            name: v.name,
            kind: v.kind.into(),
            size: v.size,
            readonly: v.readonly,
            resource_hex: v.resource_hex,
            entry_hex: v.entry_hex,
            write_policy: v.write_policy.map(Into::into),
            creator_user_hex: v.creator_user_hex,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsMountDto {
    pub mount_point: String,
    pub readonly: bool,
    pub source: String,
}

impl From<model::VfsMountInfo> for VfsMountDto {
    fn from(v: model::VfsMountInfo) -> Self {
        Self {
            mount_point: v.mount_point,
            readonly: v.readonly,
            source: v.source,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsReadChunkDto {
    pub data: Vec<u8>,
    pub total_size: u64,
    pub eof: bool,
}

impl From<model::VfsReadChunkInfo> for VfsReadChunkDto {
    fn from(v: model::VfsReadChunkInfo) -> Self {
        Self {
            data: v.data,
            total_size: v.total_size,
            eof: v.eof,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsFileTipDto {
    pub version_hex: String,
    pub size: u64,
}

impl From<model::VfsFileTipInfo> for VfsFileTipDto {
    fn from(v: model::VfsFileTipInfo) -> Self {
        Self {
            version_hex: v.version_hex,
            size: v.size,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsWriteSessionDto {
    pub session_id: String,
    pub max_chunk_bytes: u64,
    pub chunk_bytes_hint: u64,
}

impl From<model::VfsWriteSessionInfo> for VfsWriteSessionDto {
    fn from(v: model::VfsWriteSessionInfo) -> Self {
        Self {
            session_id: v.session_id,
            max_chunk_bytes: v.max_chunk_bytes,
            chunk_bytes_hint: v.chunk_bytes_hint,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsWriteChunkAckDto {
    pub session_id: String,
    pub received_bytes: u64,
}

impl From<model::VfsWriteChunkAckInfo> for VfsWriteChunkAckDto {
    fn from(v: model::VfsWriteChunkAckInfo) -> Self {
        Self {
            session_id: v.session_id,
            received_bytes: v.received_bytes,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SaveAsStreamSessionDto {
    pub session_id: String,
    pub max_chunk_bytes: u64,
    pub chunk_bytes_hint: u64,
}

impl From<model::SaveAsStreamSessionInfo> for SaveAsStreamSessionDto {
    fn from(v: model::SaveAsStreamSessionInfo) -> Self {
        Self {
            session_id: v.session_id,
            max_chunk_bytes: v.max_chunk_bytes,
            chunk_bytes_hint: v.chunk_bytes_hint,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsLogReadDirectionDto {
    Forward,
    Backward,
}

impl From<VfsLogReadDirectionDto> for model::VfsLogReadDirectionKind {
    fn from(v: VfsLogReadDirectionDto) -> Self {
        match v {
            VfsLogReadDirectionDto::Forward => Self::Forward,
            VfsLogReadDirectionDto::Backward => Self::Backward,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsLogMutationKindDto {
    Edit,
    Redact,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsLogMutationOpDto {
    pub kind: VfsLogMutationKindDto,
    pub body: Option<Vec<u8>>,
}

impl TryFrom<VfsLogMutationOpDto> for model::VfsLogMutationOpInfo {
    type Error = crate::api::dto::ClientErrorDto;

    fn try_from(v: VfsLogMutationOpDto) -> Result<Self, Self::Error> {
        let invalid = |message: &str| crate::api::dto::ClientErrorDto {
            code: crate::api::dto::ClientErrorCodeDto::InvalidInput,
            message: message.to_owned(),
        };
        match (v.kind, v.body) {
            (VfsLogMutationKindDto::Edit, Some(body)) => Ok(Self::Edit(body)),
            (VfsLogMutationKindDto::Edit, None) => {
                Err(invalid("body is required for Edit log mutation"))
            }
            (VfsLogMutationKindDto::Redact, None) => Ok(Self::Redact),
            (VfsLogMutationKindDto::Redact, Some(_)) => {
                Err(invalid("body is not allowed for Redact log mutation"))
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsLogEventDto {
    pub subkey_owner_hex: String,
    pub subkey_nonce_hex: String,
    pub subkey_id_hex: String,
    pub author_user_hex: String,
    pub storage_epoch: u64,
    pub latest_causal_height: u64,
    pub latest_record_hex: String,
    pub active_record_hexes: Vec<String>,
    pub body: Option<Vec<u8>>,
    pub redacted: bool,
    pub has_conflict: bool,
}

impl From<model::VfsLogEventInfo> for VfsLogEventDto {
    fn from(v: model::VfsLogEventInfo) -> Self {
        let has_conflict = v.has_conflict();
        let (redacted, body) = match v.content {
            model::VfsLogEventContentInfo::Active(bytes) => (false, Some(bytes)),
            model::VfsLogEventContentInfo::Redacted => (true, None),
        };
        Self {
            subkey_owner_hex: v.subkey_owner_hex,
            subkey_nonce_hex: v.subkey_nonce_hex,
            subkey_id_hex: v.subkey_id_hex,
            author_user_hex: v.author_user_hex,
            storage_epoch: v.storage_epoch,
            latest_causal_height: v.latest_causal_height,
            latest_record_hex: v.latest_record_hex,
            active_record_hexes: v.active_record_hexes,
            body,
            redacted,
            has_conflict,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsLogReadPageDto {
    pub events: Vec<VfsLogEventDto>,
    pub next_cursor: Option<String>,
}

impl From<model::VfsLogReadPageInfo> for VfsLogReadPageDto {
    fn from(v: model::VfsLogReadPageInfo) -> Self {
        Self {
            events: v.events.into_iter().map(Into::into).collect(),
            next_cursor: v.next_cursor,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SafeImageBoundsDto {
    pub max_bytes: u64,
    pub max_width: u32,
    pub max_height: u32,
    pub max_frames: u32,
    pub max_total_pixels: u64,
}

impl From<SafeImageBoundsDto> for model::SafeImageBoundsInfo {
    fn from(v: SafeImageBoundsDto) -> Self {
        Self {
            max_bytes: v.max_bytes,
            max_width: v.max_width,
            max_height: v.max_height,
            max_frames: v.max_frames,
            max_total_pixels: v.max_total_pixels,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SafeRasterImageDto {
    pub bytes: Vec<u8>,
    pub mime: String,
    pub digest: String,
    pub width: u32,
    pub height: u32,
    pub size_bytes: u64,
    pub frames: u32,
    pub animated: bool,
    pub creator_user_hex: Option<String>,
}

impl From<model::SafeRasterImageInfo> for SafeRasterImageDto {
    fn from(v: model::SafeRasterImageInfo) -> Self {
        Self {
            bytes: v.bytes,
            mime: v.mime,
            digest: v.digest,
            width: v.width,
            height: v.height,
            size_bytes: v.size_bytes,
            frames: v.frames,
            animated: v.animated,
            creator_user_hex: v.creator_user_hex,
        }
    }
}
