use std::collections::BTreeMap;
use std::sync::Arc;

use peer_fabric::{AccessDomainId, FabricFacade, Role, SpaceId, UserId};
use serde::{Deserialize, Serialize};
use space_vfs::{
    VfsBackend, VfsError, VfsLogEvent, VfsLogMutationOp, VfsLogReadDirection, VfsPath,
    VfsWritePolicy,
};

use super::error::{ClientError, ClientErrorCode};
use super::model::{MemberInfo, MemberRole, SelfProfileInfo};
use crate::vfs::{
    SchemaVersionV1, SpaceVfsBackend, VersionedJson, ensure_member_profiles_log,
    resolve_member_profiles_log,
};

pub const SELF_PROFILE_PATH: &str = "/etc/self_profile.json";
pub const MEMBER_ALIASES_PATH: &str = "/etc/member_aliases.json";
pub const SPACE_MEMBER_PROFILES_PATH: &str = "/etc/member_profiles";

pub const MAX_MEMBER_NAME_BYTES: usize = 128;
pub const MAX_MEMBER_NAME_CHARS: usize = 64;
const PROFILE_LOG_PAGE_LIMIT: u32 = 200;
const MAX_PROFILE_LOG_PAGES: usize = 100;

/// User's default profile stored in their Personal Space at `/etc/self_profile.json`.
///
/// Deliberately does NOT derive `Deserialize` directly so callers cannot bypass
/// [`VersionedJson::decode_v1`] via raw `serde_json::from_slice`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SelfProfileFile {
    pub display_name: Option<String>,
    pub updated_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct SelfProfileWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    #[serde(default)]
    updated_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MemberAliasEntry {
    pub alias: String,
    #[serde(default)]
    pub updated_at_ms: u64,
}

/// Private local member remarks stored in the user's Personal Space at `/etc/member_aliases.json`.
///
/// Keyed by strongly typed [`UserId`] and deliberately does NOT derive `Deserialize` directly so
/// callers cannot bypass [`VersionedJson::decode_v1`] or inject malformed hex user keys.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MemberAliasesFile {
    pub aliases: BTreeMap<UserId, MemberAliasEntry>,
}

#[derive(Default, Serialize, Deserialize)]
struct MemberAliasesWire {
    #[serde(default)]
    aliases: BTreeMap<String, MemberAliasEntry>,
}

/// Author-owned Space member profile record stored in `/etc/member_profiles` (`SubkeyAuthorOnly`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SpaceMemberProfileEntry {
    #[serde(default)]
    pub schema_version: SchemaVersionV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default)]
    pub custom_for_space: bool,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedSpaceMemberProfile {
    pub entry: SpaceMemberProfileEntry,
    pub subkey_owner_hex: String,
    pub subkey_nonce_hex: String,
    pub latest_record_hex: String,
    pub active_record_hexes: Vec<String>,
}

fn is_forbidden_display_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Validates and normalizes an optional display name or local alias.
/// Empty or whitespace-only inputs normalize to `None`.
pub fn normalize_member_name(raw: Option<&str>) -> Result<Option<String>, ClientError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_MEMBER_NAME_BYTES || trimmed.chars().count() > MAX_MEMBER_NAME_CHARS {
        return Err(ClientError::invalid_input(format!(
            "display name must be at most {MAX_MEMBER_NAME_CHARS} characters ({MAX_MEMBER_NAME_BYTES} bytes)"
        )));
    }
    if trimmed.chars().any(is_forbidden_display_char) {
        return Err(ClientError::invalid_input(
            "display name cannot contain control or bidirectional override characters",
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

pub fn parse_user_id_hex(raw: &str) -> Result<UserId, ClientError> {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ClientError::invalid_input(
            "target user id must be a 64-character hex string",
        ));
    }
    let decoded = hex::decode(&clean).map_err(|_| {
        ClientError::invalid_input("target user id must be a 64-character hex string")
    })?;
    let bytes: [u8; 32] = decoded.try_into().map_err(|_| {
        ClientError::invalid_input("target user id must be a 64-character hex string")
    })?;
    Ok(UserId::from_bytes(bytes))
}

pub fn normalize_user_hex(raw: &str) -> Result<String, ClientError> {
    Ok(hex::encode(parse_user_id_hex(raw)?.as_bytes()))
}

fn map_role(role: Role) -> MemberRole {
    match role {
        Role::Owner => MemberRole::Owner,
        Role::Manager => MemberRole::Manager,
        Role::Editor => MemberRole::Editor,
        Role::Viewer => MemberRole::Viewer,
    }
}

async fn domain_root_backend(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
) -> Result<Option<SpaceVfsBackend>, ClientError> {
    let Some(info) = fabric
        .domain_info(domain)
        .await
        .map_err(|e| ClientError::from_fabric("member_profiles domain_info", &e))?
    else {
        return Ok(None);
    };
    let Some(root) = info.domain_roots.first().copied() else {
        return Ok(None);
    };
    Ok(Some(SpaceVfsBackend::new(Arc::clone(fabric), domain, root)))
}

async fn personal_backend(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<Option<SpaceVfsBackend>, ClientError> {
    let local_user = fabric
        .local_user()
        .await
        .map_err(|e| ClientError::from_fabric("member_profiles local_user", &e))?;
    let personal_domain = SpaceId::personal(local_user).default_domain();
    domain_root_backend(fabric, personal_domain).await
}

pub async fn read_self_profile_file(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<SelfProfileFile, ClientError> {
    let Some(backend) = personal_backend(fabric).await? else {
        return Ok(SelfProfileFile::default());
    };
    let path = VfsPath::parse(SELF_PROFILE_PATH)
        .map_err(|e| ClientError::from_vfs("parse self_profile path", &e))?;
    match backend.read(&path).await {
        Ok(bytes) => {
            let wire = match VersionedJson::<SelfProfileWire>::decode_v1(
                &bytes,
                "decode self_profile.json",
            ) {
                Ok(parsed) => parsed,
                Err(err @ VfsError::VersionTooNew { .. }) => {
                    return Err(ClientError::from_vfs("read self_profile.json", &err));
                }
                Err(_) => SelfProfileWire {
                    display_name: None,
                    updated_at_ms: 0,
                },
            };
            Ok(SelfProfileFile {
                display_name: normalize_member_name(wire.display_name.as_deref()).unwrap_or(None),
                updated_at_ms: wire.updated_at_ms,
            })
        }
        Err(VfsError::NotFound) => Ok(SelfProfileFile::default()),
        Err(err) => Err(ClientError::from_vfs("read self_profile.json", &err)),
    }
}

pub async fn write_self_profile_file(
    fabric: &Arc<dyn FabricFacade>,
    display_name: Option<&str>,
    now_ms: u64,
) -> Result<SelfProfileFile, ClientError> {
    let normalized = normalize_member_name(display_name)?;
    let backend = personal_backend(fabric)
        .await?
        .ok_or_else(|| ClientError::not_found("personal space is not initialized"))?;
    let path = VfsPath::parse(SELF_PROFILE_PATH)
        .map_err(|e| ClientError::from_vfs("parse self_profile path", &e))?;
    // Guard against silently overwriting a newer schema_version written by an upgraded device.
    let _ = read_self_profile_file(fabric).await?;
    let file = SelfProfileFile {
        display_name: normalized,
        updated_at_ms: now_ms,
    };
    let wire = SelfProfileWire {
        display_name: file.display_name.clone(),
        updated_at_ms: file.updated_at_ms,
    };
    let bytes = VersionedJson::encode_pretty_v1(&wire)
        .map_err(|e| ClientError::from_vfs("serialize self_profile.json", &e))?;
    backend
        .write_with_policy(&path, &bytes, VfsWritePolicy::ManagersOnly)
        .await
        .map_err(|e| ClientError::from_vfs("write self_profile.json", &e))?;
    Ok(file)
}

pub async fn read_member_aliases_file(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<MemberAliasesFile, ClientError> {
    let Some(backend) = personal_backend(fabric).await? else {
        return Ok(MemberAliasesFile::default());
    };
    let path = VfsPath::parse(MEMBER_ALIASES_PATH)
        .map_err(|e| ClientError::from_vfs("parse member_aliases path", &e))?;
    match backend.read(&path).await {
        Ok(bytes) => {
            let parsed = match VersionedJson::<MemberAliasesWire>::decode_v1(
                &bytes,
                "decode member_aliases.json",
            ) {
                Ok(doc) => doc,
                Err(err @ VfsError::VersionTooNew { .. }) => {
                    return Err(ClientError::from_vfs("read member_aliases.json", &err));
                }
                Err(_) => MemberAliasesWire::default(),
            };
            let mut clean = BTreeMap::new();
            for (raw_hex, entry) in parsed.aliases {
                if let Ok(user_id) = parse_user_id_hex(&raw_hex)
                    && let Ok(Some(alias)) = normalize_member_name(Some(&entry.alias))
                {
                    clean.insert(
                        user_id,
                        MemberAliasEntry {
                            alias,
                            updated_at_ms: entry.updated_at_ms,
                        },
                    );
                }
            }
            Ok(MemberAliasesFile { aliases: clean })
        }
        Err(VfsError::NotFound) => Ok(MemberAliasesFile::default()),
        Err(err) => Err(ClientError::from_vfs("read member_aliases.json", &err)),
    }
}

pub async fn set_member_alias(
    fabric: &Arc<dyn FabricFacade>,
    target_user_hex: &str,
    alias: Option<&str>,
    now_ms: u64,
) -> Result<Option<String>, ClientError> {
    let target_user = parse_user_id_hex(target_user_hex)?;
    let local_user = fabric
        .local_user()
        .await
        .map_err(|e| ClientError::from_fabric("set_member_alias local_user", &e))?;
    if target_user == local_user {
        return Err(ClientError::invalid_input(
            "cannot set a local alias on your own identity; edit your profile instead",
        ));
    }
    let normalized = normalize_member_name(alias)?;
    let backend = personal_backend(fabric)
        .await?
        .ok_or_else(|| ClientError::not_found("personal space is not initialized"))?;
    let mut file = read_member_aliases_file(fabric).await?;
    match &normalized {
        Some(value) => {
            file.aliases.insert(
                target_user,
                MemberAliasEntry {
                    alias: value.clone(),
                    updated_at_ms: now_ms,
                },
            );
        }
        None => {
            file.aliases.remove(&target_user);
        }
    }
    let path = VfsPath::parse(MEMBER_ALIASES_PATH)
        .map_err(|e| ClientError::from_vfs("parse member_aliases path", &e))?;
    let wire = MemberAliasesWire {
        aliases: file
            .aliases
            .into_iter()
            .map(|(uid, entry)| (hex::encode(uid.as_bytes()), entry))
            .collect(),
    };
    let bytes = VersionedJson::encode_pretty_v1(&wire)
        .map_err(|e| ClientError::from_vfs("serialize member_aliases.json", &e))?;
    backend
        .write_with_policy(&path, &bytes, VfsWritePolicy::ManagersOnly)
        .await
        .map_err(|e| ClientError::from_vfs("write member_aliases.json", &e))?;
    Ok(normalized)
}

fn reduce_profile_events(
    events: impl IntoIterator<Item = VfsLogEvent>,
) -> BTreeMap<String, ResolvedSpaceMemberProfile> {
    let mut out: BTreeMap<String, ResolvedSpaceMemberProfile> = BTreeMap::new();
    for ev in events {
        if ev.is_redacted() {
            continue;
        }
        let author_hex = ev.author_user_hex.trim().to_ascii_lowercase();
        let owner_hex = ev.subkey_owner_hex.trim().to_ascii_lowercase();
        if author_hex.len() != 64 || author_hex != owner_hex {
            continue;
        }
        let Some(body) = ev.body() else {
            continue;
        };
        let Ok(mut parsed) = serde_json::from_slice::<SpaceMemberProfileEntry>(body) else {
            continue;
        };
        parsed.display_name = match normalize_member_name(parsed.display_name.as_deref()) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let candidate = ResolvedSpaceMemberProfile {
            entry: parsed,
            subkey_owner_hex: owner_hex,
            subkey_nonce_hex: ev.subkey_nonce_hex.trim().to_ascii_lowercase(),
            latest_record_hex: ev.latest_record_hex.trim().to_ascii_lowercase(),
            active_record_hexes: ev.active_record_hexes,
        };
        let replace = match out.get(&author_hex) {
            None => true,
            Some(prev) => {
                (candidate.entry.updated_at_ms, &candidate.latest_record_hex)
                    > (prev.entry.updated_at_ms, &prev.latest_record_hex)
            }
        };
        if replace {
            out.insert(author_hex, candidate);
        }
    }
    out
}

pub async fn read_space_member_profiles(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
) -> Result<BTreeMap<String, ResolvedSpaceMemberProfile>, ClientError> {
    let Some(backend) = domain_root_backend(fabric, domain).await? else {
        return Ok(BTreeMap::new());
    };
    let path = VfsPath::parse(SPACE_MEMBER_PROFILES_PATH)
        .map_err(|e| ClientError::from_vfs("parse member_profiles path", &e))?;
    let mut cursor: Option<String> = None;
    let mut all_events = Vec::new();
    for _ in 0..MAX_PROFILE_LOG_PAGES {
        match backend
            .read_log(
                &path,
                cursor.as_deref(),
                PROFILE_LOG_PAGE_LIMIT,
                VfsLogReadDirection::Forward,
            )
            .await
        {
            Ok(page) => {
                all_events.extend(page.events);
                if let Some(next) = page.next_cursor {
                    cursor = Some(next);
                } else {
                    break;
                }
            }
            Err(VfsError::NotFound) => return Ok(BTreeMap::new()),
            Err(err) => return Err(ClientError::from_vfs("read member_profiles", &err)),
        }
    }
    Ok(reduce_profile_events(all_events))
}

async fn upsert_self_space_profile_entry(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
    entry: SpaceMemberProfileEntry,
) -> Result<(), ClientError> {
    let info = fabric
        .domain_info(domain)
        .await
        .map_err(|e| ClientError::from_fabric("upsert space profile domain_info", &e))?
        .ok_or_else(|| ClientError::not_found("unknown space domain"))?;
    let Some(role) = info.local_role else {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "local user is not an active member of this space",
        ));
    };
    if info.parent_access_blocked || !role.can_edit() {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "read-only members cannot write space profiles",
        ));
    }

    if resolve_member_profiles_log(fabric, domain)
        .await
        .map_err(|e| ClientError::from_vfs("resolve member_profiles", &e))?
        .is_none()
    {
        ensure_member_profiles_log(fabric, domain)
            .await
            .map_err(|e| ClientError::from_vfs("ensure member_profiles", &e))?;
    }

    let backend = domain_root_backend(fabric, domain)
        .await?
        .ok_or_else(|| ClientError::not_found("space domain root not initialized"))?;
    let path = VfsPath::parse(SPACE_MEMBER_PROFILES_PATH)
        .map_err(|e| ClientError::from_vfs("parse member_profiles path", &e))?;
    let local_user = fabric
        .local_user()
        .await
        .map_err(|e| ClientError::from_fabric("upsert space profile local_user", &e))?;
    let self_hex = hex::encode(local_user.as_bytes());
    let body = serde_json::to_vec(&entry)
        .map_err(|e| ClientError::internal(format!("serialize member profile entry: {e}")))?;

    for attempt in 0..2 {
        let existing = read_space_member_profiles(fabric, domain).await?;
        if let Some(prev) = existing.get(&self_hex)
            && !prev.active_record_hexes.is_empty()
        {
            match backend
                .mutate_log(
                    &path,
                    &prev.subkey_owner_hex,
                    &prev.subkey_nonce_hex,
                    &prev.active_record_hexes,
                    VfsLogMutationOp::Edit(body.clone()),
                )
                .await
            {
                Ok(_) => return Ok(()),
                Err(VfsError::Conflict) if attempt == 0 => continue,
                Err(err) => return Err(ClientError::from_vfs("mutate member_profiles", &err)),
            }
        }
        backend
            .append_log(&path, &body)
            .await
            .map_err(|e| ClientError::from_vfs("append member_profiles", &e))?;
        return Ok(());
    }
    Ok(())
}

/// Auto-publishes the local user's default Personal Space profile into `domain` when:
/// - the local user has write permission in `domain`,
/// - they have not set a Space-specific custom nickname (`custom_for_space == false`),
/// - their Space profile is missing or differs from their default profile.
async fn maybe_sync_default_profile_to_space(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
    can_edit: bool,
    self_hex: &str,
    self_profile: &SelfProfileFile,
    space_profiles: &mut BTreeMap<String, ResolvedSpaceMemberProfile>,
    now_ms: u64,
) {
    if !can_edit {
        return;
    }
    let existing = space_profiles.get(self_hex);
    if existing.is_some_and(|e| e.entry.custom_for_space) {
        return;
    }
    let needs_sync = match existing {
        None => self_profile.display_name.is_some(),
        Some(prev) => {
            prev.entry.display_name != self_profile.display_name
                && self_profile.updated_at_ms >= prev.entry.updated_at_ms
        }
    };
    if !needs_sync {
        return;
    }
    let entry = SpaceMemberProfileEntry {
        schema_version: SchemaVersionV1,
        display_name: self_profile.display_name.clone(),
        custom_for_space: false,
        updated_at_ms: if self_profile.updated_at_ms > 0 {
            self_profile.updated_at_ms
        } else {
            now_ms
        },
    };
    if upsert_self_space_profile_entry(fabric, domain, entry)
        .await
        .is_ok()
        && let Ok(refreshed) = read_space_member_profiles(fabric, domain).await
    {
        *space_profiles = refreshed;
    }
}

/// Sets the user's default profile in Personal Space and propagates to all writable root Spaces
/// that do not have a Space-specific override.
pub async fn set_self_profile_and_propagate(
    fabric: &Arc<dyn FabricFacade>,
    display_name: Option<&str>,
    now_ms: u64,
) -> Result<SelfProfileInfo, ClientError> {
    let saved = write_self_profile_file(fabric, display_name, now_ms).await?;
    let local_user = fabric
        .local_user()
        .await
        .map_err(|e| ClientError::from_fabric("set_self_profile local_user", &e))?;
    let self_hex = hex::encode(local_user.as_bytes());
    let personal_domain = SpaceId::personal(local_user).default_domain();

    if let Ok(domains) = fabric.list_domains().await {
        for domain in domains {
            if domain == personal_domain {
                continue;
            }
            let Ok(Some(info)) = fabric.domain_info(domain).await else {
                continue;
            };
            if info.parent_domain.is_some()
                || info.parent_access_blocked
                || !info.local_role.is_some_and(Role::can_edit)
            {
                continue;
            }
            if let Ok(mut profiles) = read_space_member_profiles(fabric, domain).await {
                maybe_sync_default_profile_to_space(
                    fabric,
                    domain,
                    !info.parent_access_blocked && info.local_role.is_some_and(Role::can_edit),
                    &self_hex,
                    &saved,
                    &mut profiles,
                    now_ms,
                )
                .await;
            }
        }
    }

    Ok(SelfProfileInfo {
        default_display_name: saved.display_name,
        space_display_name: None,
        has_space_override: false,
    })
}

/// Sets (`Some`) or clears/resets to default (`None`) the local user's nickname in a specific Space.
pub async fn set_space_member_profile(
    fabric: &Arc<dyn FabricFacade>,
    space: SpaceId,
    display_name: Option<&str>,
    now_ms: u64,
) -> Result<SelfProfileInfo, ClientError> {
    let normalized = normalize_member_name(display_name)?;
    let self_profile = read_self_profile_file(fabric).await?;
    let domain = space.default_domain();
    let entry = match normalized {
        Some(custom) => SpaceMemberProfileEntry {
            schema_version: SchemaVersionV1,
            display_name: Some(custom),
            custom_for_space: true,
            updated_at_ms: now_ms,
        },
        None => SpaceMemberProfileEntry {
            schema_version: SchemaVersionV1,
            display_name: self_profile.display_name.clone(),
            custom_for_space: false,
            updated_at_ms: now_ms,
        },
    };
    upsert_self_space_profile_entry(fabric, domain, entry.clone()).await?;
    Ok(SelfProfileInfo {
        default_display_name: self_profile.display_name,
        space_display_name: entry.display_name,
        has_space_override: entry.custom_for_space,
    })
}

pub async fn get_self_profile_info(
    fabric: &Arc<dyn FabricFacade>,
    space: Option<SpaceId>,
) -> Result<SelfProfileInfo, ClientError> {
    let self_profile = read_self_profile_file(fabric).await?;
    let Some(space) = space else {
        return Ok(SelfProfileInfo {
            default_display_name: self_profile.display_name,
            space_display_name: None,
            has_space_override: false,
        });
    };
    let local_user = fabric
        .local_user()
        .await
        .map_err(|e| ClientError::from_fabric("get_self_profile local_user", &e))?;
    let self_hex = hex::encode(local_user.as_bytes());
    let profiles = read_space_member_profiles(fabric, space.default_domain()).await?;
    let space_entry = profiles.get(&self_hex).map(|r| &r.entry);
    let has_space_override = space_entry.is_some_and(|e| e.custom_for_space);
    let space_display_name = if has_space_override {
        space_entry.and_then(|e| e.display_name.clone())
    } else {
        space_entry
            .and_then(|e| e.display_name.clone())
            .or_else(|| self_profile.display_name.clone())
    };
    Ok(SelfProfileInfo {
        default_display_name: self_profile.display_name,
        space_display_name,
        has_space_override,
    })
}

/// Resolves all active members of `space` with unified display name precedence:
/// `local_alias (Personal Space, when include_private_aliases) > profile_name (Space /etc/member_profiles) > None`.
pub async fn list_resolved_space_members(
    fabric: &Arc<dyn FabricFacade>,
    space: SpaceId,
    now_ms: u64,
) -> Result<Vec<MemberInfo>, ClientError> {
    list_resolved_space_members_with_scope(fabric, space, now_ms, true).await
}

pub async fn list_resolved_space_members_with_scope(
    fabric: &Arc<dyn FabricFacade>,
    space: SpaceId,
    now_ms: u64,
    include_private_aliases: bool,
) -> Result<Vec<MemberInfo>, ClientError> {
    let domain = space.default_domain();
    let info = fabric
        .domain_info(domain)
        .await
        .map_err(|e| ClientError::from_fabric("members list", &e))?
        .ok_or_else(|| ClientError::not_found("unknown space domain"))?;
    if info.local_role.is_none() || info.parent_access_blocked {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "local user is not an active member of this space",
        ));
    }

    let local_user = fabric
        .local_user()
        .await
        .map_err(|e| ClientError::from_fabric("members list local_user", &e))?;
    let self_hex = hex::encode(local_user.as_bytes());
    let self_profile = read_self_profile_file(fabric).await.unwrap_or_default();
    let aliases = if include_private_aliases {
        read_member_aliases_file(fabric).await.unwrap_or_default()
    } else {
        MemberAliasesFile::default()
    };
    let mut space_profiles = read_space_member_profiles(fabric, domain)
        .await
        .unwrap_or_default();

    maybe_sync_default_profile_to_space(
        fabric,
        domain,
        !info.parent_access_blocked && info.local_role.is_some_and(Role::can_edit),
        &self_hex,
        &self_profile,
        &mut space_profiles,
        now_ms,
    )
    .await;

    Ok(info
        .members
        .into_iter()
        .map(|(user, role)| {
            let user_hex = hex::encode(user.as_bytes());
            let space_entry = space_profiles.get(&user_hex).map(|r| &r.entry);
            let mut profile_name = space_entry.and_then(|e| e.display_name.clone());
            let has_space_override = space_entry.is_some_and(|e| e.custom_for_space);
            if user_hex == self_hex && profile_name.is_none() && !has_space_override {
                profile_name = self_profile.display_name.clone();
            }
            let local_alias = if !include_private_aliases || user == local_user {
                None
            } else {
                aliases.aliases.get(&user).map(|a| a.alias.clone())
            };
            let display_name = local_alias.clone().or_else(|| profile_name.clone());
            MemberInfo {
                user_hex,
                role: map_role(role),
                display_name,
                profile_name,
                local_alias,
                has_space_override,
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use space_vfs::VfsLogEventContent;

    #[test]
    fn normalize_member_name_trims_and_rejects_invalid() {
        assert_eq!(normalize_member_name(None).unwrap(), None);
        assert_eq!(normalize_member_name(Some("   ")).unwrap(), None);
        assert_eq!(
            normalize_member_name(Some("  Alice 王  "))
                .unwrap()
                .as_deref(),
            Some("Alice 王")
        );
        assert!(normalize_member_name(Some("bad\nname")).is_err());
        assert!(normalize_member_name(Some("Admin\u{202E}spoof")).is_err());
        assert!(normalize_member_name(Some("Zero\u{200B}Width")).is_err());
        assert!(normalize_member_name(Some(&"a".repeat(65))).is_err());
    }

    #[test]
    fn reduce_profile_events_enforces_author_binding_and_lww() {
        let alice = "aa".repeat(32);
        let bob = "bb".repeat(32);
        let events = vec![
            // Forged mismatch between author and subkey owner must be ignored
            VfsLogEvent {
                subkey_owner_hex: bob.clone(),
                subkey_nonce_hex: "01".repeat(16),
                subkey_id_hex: "11".repeat(32),
                author_user_hex: alice.clone(),
                storage_epoch: 1,
                latest_causal_height: 1,
                latest_record_hex: "99".repeat(32),
                active_record_hexes: vec!["99".repeat(32)],
                content: VfsLogEventContent::Active(
                    serde_json::to_vec(&SpaceMemberProfileEntry {
                        schema_version: SchemaVersionV1,
                        display_name: Some("Spoofed Bob".into()),
                        custom_for_space: true,
                        updated_at_ms: 9999,
                    })
                    .unwrap(),
                ),
            },
            // Older valid Alice entry
            VfsLogEvent {
                subkey_owner_hex: alice.clone(),
                subkey_nonce_hex: "02".repeat(16),
                subkey_id_hex: "22".repeat(32),
                author_user_hex: alice.clone(),
                storage_epoch: 1,
                latest_causal_height: 1,
                latest_record_hex: "10".repeat(32),
                active_record_hexes: vec!["10".repeat(32)],
                content: VfsLogEventContent::Active(
                    serde_json::to_vec(&SpaceMemberProfileEntry {
                        schema_version: SchemaVersionV1,
                        display_name: Some("Alice Old".into()),
                        custom_for_space: false,
                        updated_at_ms: 100,
                    })
                    .unwrap(),
                ),
            },
            // Newer valid Alice entry wins
            VfsLogEvent {
                subkey_owner_hex: alice.clone(),
                subkey_nonce_hex: "03".repeat(16),
                subkey_id_hex: "33".repeat(32),
                author_user_hex: alice.clone(),
                storage_epoch: 2,
                latest_causal_height: 2,
                latest_record_hex: "20".repeat(32),
                active_record_hexes: vec!["20".repeat(32)],
                content: VfsLogEventContent::Active(
                    serde_json::to_vec(&SpaceMemberProfileEntry {
                        schema_version: SchemaVersionV1,
                        display_name: Some("Alice New".into()),
                        custom_for_space: true,
                        updated_at_ms: 200,
                    })
                    .unwrap(),
                ),
            },
        ];

        let reduced = reduce_profile_events(events);
        assert!(!reduced.contains_key(&bob));
        let alice_resolved = reduced.get(&alice).unwrap();
        assert_eq!(
            alice_resolved.entry.display_name.as_deref(),
            Some("Alice New")
        );
        assert!(alice_resolved.entry.custom_for_space);
    }
}
