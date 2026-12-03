//! Unified Plan 9 9P Capability VFS (`File | Dir | AppendLog + TMP`).
//! Strictly isolated: imports ONLY `crate::projectors`, `peer_fabric`, and `space_vfs`
//! (MUST NOT import `crate::runtime_services`).

pub mod backends;
#[cfg(not(target_arch = "wasm32"))]
pub mod host_fs;
pub mod local_fs;
pub mod volume_layout;

pub use backends::{
    QuarantineReason, QuarantinedDirEntry, ResolvedObjectRef, SpaceResourceBackend,
    SpaceStreamingWriteTarget, SpaceVfsBackend, base_policy_to_vfs, map_fabric_err,
    node_kind_to_vfs, vfs_policy_to_base,
};
#[cfg(not(target_arch = "wasm32"))]
pub use host_fs::HostFileBackend;
pub use local_fs::LocalFsBackend;
pub use volume_layout::{
    DATA_DIR_NAME, MEMBER_AVATARS_DIR_NAME, MEMBER_PROFILES_LOG_NAME, META_DIR_NAME,
    META_INFO_FILE_NAME, META_MEMBERS_DIR_NAME, VolumeLayout, anchor_data_subpath,
    ensure_managers_only_dir, ensure_member_profiles_log, ensure_meta_members_layout,
    ensure_volume_layout, resolve_data_dir, resolve_member_avatars_dir,
    resolve_member_profiles_log, resolve_meta_dir, resolve_meta_members_dir,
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
    #[serde(alias = "schemaVersion")]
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
        if let Ok(probe) = serde_json::from_slice::<JsonSchemaVersionProbe>(bytes) {
            match evaluate_numeric_storage_gate(probe.schema_version, false, STORAGE_VERSION_V1) {
                Ok(StorageGateAction::Ready) => {}
                Ok(StorageGateAction::Bootstrap(_) | StorageGateAction::Upgrade { .. })
                | Err(StorageGateError::CorruptVersionHeader) => {
                    return Err(VfsError::Backend(format!(
                        "{context}: unsupported schema_version {:?} (expected {STORAGE_VERSION_V1})",
                        probe.schema_version
                    )));
                }
                Err(StorageGateError::MissingVersionOnNonEmptyStore) => {
                    return Err(VfsError::Backend(format!(
                        "{context}: missing schema_version (expected {STORAGE_VERSION_V1})"
                    )));
                }
                Err(StorageGateError::TooNew { found, supported }) => {
                    return Err(VfsError::VersionTooNew {
                        found: Some(found),
                        supported,
                    });
                }
            }
        }
        let env: VersionedJsonDecodeEnvelope<T> = serde_json::from_slice(bytes)
            .map_err(|e| VfsError::Backend(format!("{context}: {e}")))?;
        Ok(env.body)
    }
}
