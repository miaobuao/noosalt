//! Unified Plan 9 9P Capability VFS (`File | Dir | AppendLog + TMP`).
//! Strictly isolated: imports ONLY `crate::projectors`, `peer_fabric`, and `space_vfs`
//! (MUST NOT import `crate::runtime_services`).

pub mod backends;
pub mod local_fs;
pub mod partitions;

pub use backends::{
    MultiSpaceBackend, QuarantineReason, QuarantinedDirEntry, ResolvedObjectRef,
    SpaceResourceBackend, SpaceStreamingWriteTarget, SpaceVfsBackend, base_policy_to_vfs,
    map_fabric_err, node_kind_to_vfs, vfs_policy_to_base,
};
pub use local_fs::LocalFsBackend;
pub use partitions::{
    AppDataDirResolution, AppDataMergeOutcome, DOMAIN_PARTITIONS, DomainPartitions,
    ETC_MEMBERS_DIR_NAME, MEMBER_AVATARS_DIR_NAME, MEMBER_PROFILES_LOG_NAME, PARTITION_APPS,
    PARTITION_DATA, PARTITION_ETC, PARTITION_FILES, PARTITION_SHARE, anchor_files_subpath,
    ensure_app_data_dir, ensure_domain_five_partitions, ensure_etc_members_layout,
    ensure_managers_only_dir, ensure_member_profiles_log, merge_app_data_conflicts,
    resolve_app_data_dir, resolve_data_partition_dir, resolve_etc_members_dir,
    resolve_member_avatars_dir, resolve_member_profiles_log,
};

use peer_fabric::{
    STORAGE_VERSION_V1, StorageGateAction, StorageGateError, evaluate_numeric_storage_gate,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use space_vfs::VfsError;

/// JSON schema version witness locked strictly to `1` across all persisted/manifest documents.
/// Makes representing or deserializing any `schema_version != 1` impossible by construction.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SchemaVersionV1;

impl SchemaVersionV1 {
    pub const VALUE: u64 = 1;
}

impl Serialize for SchemaVersionV1 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(Self::VALUE)
    }
}

impl<'de> Deserialize<'de> for SchemaVersionV1 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = u64::deserialize(deserializer)?;
        if raw != Self::VALUE {
            return Err(serde::de::Error::custom(format!(
                "unsupported schema_version {raw} (expected {})",
                Self::VALUE
            )));
        }
        Ok(Self)
    }
}

#[derive(Deserialize)]
struct JsonSchemaVersionProbe {
    #[serde(default, alias = "schemaVersion")]
    schema_version: Option<u64>,
}

#[derive(Serialize)]
struct VersionedJsonEncodeEnvelope<'a, T: Serialize> {
    schema_version: SchemaVersionV1,
    #[serde(flatten)]
    body: &'a T,
}

#[derive(Deserialize)]
struct VersionedJsonDecodeEnvelope<T> {
    #[serde(default, alias = "schemaVersion")]
    #[expect(
        dead_code,
        reason = "consumes schema_version/schemaVersion so flattened payload structs stay version-agnostic"
    )]
    schema_version: SchemaVersionV1,
    #[serde(flatten)]
    body: T,
}

/// Sealed version-gated JSON persistence envelope (`schema_version = 1`).
///
/// Serializes flat as `{"schema_version": 1, ...}` so persisted payload structs never repeat or
/// omit `schema_version`, and decoding always runs [`evaluate_numeric_storage_gate`] before
/// deserializing `T` (distinguishing `VfsError::VersionTooNew` from malformed/corrupt JSON).
pub struct VersionedJson<T>(std::marker::PhantomData<T>);

impl<T> VersionedJson<T> {
    pub fn encode_v1(body: &T) -> Result<Vec<u8>, VfsError>
    where
        T: Serialize,
    {
        serde_json::to_vec(&VersionedJsonEncodeEnvelope {
            schema_version: SchemaVersionV1,
            body,
        })
        .map_err(|e| VfsError::Backend(e.to_string()))
    }

    pub fn encode_pretty_v1(body: &T) -> Result<Vec<u8>, VfsError>
    where
        T: Serialize,
    {
        serde_json::to_vec_pretty(&VersionedJsonEncodeEnvelope {
            schema_version: SchemaVersionV1,
            body,
        })
        .map_err(|e| VfsError::Backend(e.to_string()))
    }

    pub fn decode_v1(bytes: &[u8], context: &str) -> Result<T, VfsError>
    where
        T: DeserializeOwned,
    {
        if let Ok(probe) = serde_json::from_slice::<JsonSchemaVersionProbe>(bytes)
            && let Some(raw_ver) = probe.schema_version
        {
            match evaluate_numeric_storage_gate(Some(raw_ver), false, STORAGE_VERSION_V1) {
                Ok(StorageGateAction::Ready) => {}
                Ok(StorageGateAction::Bootstrap(_) | StorageGateAction::Upgrade { .. }) => {
                    return Err(VfsError::Backend(format!(
                        "{context}: unsupported schema_version {raw_ver} (expected {STORAGE_VERSION_V1})"
                    )));
                }
                Err(StorageGateError::TooNew { found, supported }) => {
                    return Err(VfsError::VersionTooNew {
                        found: Some(found),
                        supported,
                    });
                }
                Err(
                    StorageGateError::MissingVersionOnNonEmptyStore
                    | StorageGateError::CorruptVersionHeader,
                ) => {
                    return Err(VfsError::Backend(format!(
                        "{context}: unsupported schema_version {raw_ver} (expected {STORAGE_VERSION_V1})"
                    )));
                }
            }
        }
        let env: VersionedJsonDecodeEnvelope<T> = serde_json::from_slice(bytes)
            .map_err(|e| VfsError::Backend(format!("{context}: {e}")))?;
        Ok(env.body)
    }
}
