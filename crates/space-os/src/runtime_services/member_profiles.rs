//! Unified Space member identity, file-backed avatars, and private local aliases.
//!
//! Storage layout (100% homogeneous across the default Personal Space and every shared Space):
//! - `/etc/members/profiles` (`core.log@1`, `SubkeyAuthorOnly { base: DomainEditors }`):
//!   lightweight member profile metadata (`profile_rev`, `display_name`, `avatar`, independent
//!   `custom_name_for_space` / `custom_avatar_for_space`). Converges deterministically by
//!   `(profile_rev DESC, latest_causal_height DESC, latest_record_hex DESC)` — wall-clock
//!   timestamps never participate in convergence.
//! - `/etc/members/avatars/<author_hex>-<alg>-<digest_hex>` (`core.file@1`,
//!   `Direct(BaseWritePolicy::AuthorOnly)`): sanitized raster avatar payloads backed by
//!   external encrypted blob chunks with content-addressed filenames so concurrent multi-device
//!   uploads never overwrite each other and superseded blobs are removed for GC.
//! - `/etc/member_aliases.json` (Personal Space only, `ManagersOnly`, physically outside
//!   `/etc/members/`): private user remarks never exposed to regular Space apps.

use std::collections::BTreeMap;
use std::sync::Arc;

use peer_fabric::{AccessDomainId, FabricFacade, Role, SpaceId, UserId};
use serde::{Deserialize, Serialize};
use space_vfs::{
    VfsBackend, VfsError, VfsLogEvent, VfsLogMutationOp, VfsLogReadDirection, VfsNodeKind, VfsPath,
    VfsWritePolicy,
};

use super::error::{ClientError, ClientErrorCode};
use super::media::{self, ContentDigest, SafeImageBounds, SafeRasterImage, SafeRasterMime};
use super::model::{
    MemberAvatarInfo, MemberInfo, MemberRole, ProfileAvatarUpdate, ProfileTextUpdate,
    SelfProfileInfo,
};
use crate::vfs::{
    SchemaVersionV1, SpaceVfsBackend, VersionedJson, ensure_etc_members_layout,
    resolve_member_avatars_dir, resolve_member_profiles_log,
};

pub const MEMBER_ALIASES_PATH: &str = "/etc/member_aliases.json";
pub const SPACE_MEMBER_PROFILES_PATH: &str = "/etc/members/profiles";
pub const SPACE_MEMBER_AVATARS_DIR: &str = "/etc/members/avatars";

pub const MAX_MEMBER_NAME_BYTES: usize = 128;
pub const MAX_MEMBER_NAME_CHARS: usize = 64;
const PROFILE_LOG_PAGE_LIMIT: u32 = 200;
const MAX_PROFILE_LOG_PAGES: usize = 100;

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

/// Lightweight avatar pointer embedded in `/etc/members/profiles`.
/// The binary image itself lives in `/etc/members/avatars/<author_hex>-<alg>-<digest_hex>`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MemberAvatarMeta {
    pub digest: ContentDigest,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub size_bytes: u64,
    pub frames: u32,
    pub animated: bool,
}

impl MemberAvatarMeta {
    pub fn from_safe_image(img: &SafeRasterImage) -> Self {
        Self {
            digest: img.digest,
            mime: img.mime.as_str().to_owned(),
            width: img.width,
            height: img.height,
            size_bytes: img.size_bytes,
            frames: img.frames,
            animated: img.animated,
        }
    }

    pub fn validate(&self) -> bool {
        SafeRasterMime::parse(&self.mime).is_some()
            && SafeImageBounds::AVATAR_DEFAULT
                .validate_dimensions(self.size_bytes, self.width, self.height, self.frames)
                .is_ok()
    }

    pub fn to_info(&self, author_hex: &str) -> MemberAvatarInfo {
        MemberAvatarInfo {
            digest: self.digest.to_canonical_string(),
            mime: self.mime.clone(),
            width: self.width,
            height: self.height,
            size_bytes: self.size_bytes,
            frames: self.frames,
            animated: self.animated,
            file_name: member_avatar_file_name(author_hex, self.digest),
        }
    }
}

/// Author-owned Space member profile record stored in `/etc/members/profiles` (`SubkeyAuthorOnly`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SpaceMemberProfileEntry {
    #[serde(default)]
    pub schema_version: SchemaVersionV1,
    #[serde(default)]
    pub profile_rev: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<MemberAvatarMeta>,
    #[serde(default)]
    pub custom_name_for_space: bool,
    #[serde(default)]
    pub custom_avatar_for_space: bool,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RedundantProfileSubkey {
    pub subkey_owner_hex: String,
    pub subkey_nonce_hex: String,
    pub active_record_hexes: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedSpaceMemberProfile {
    pub entry: SpaceMemberProfileEntry,
    pub subkey_owner_hex: String,
    pub subkey_nonce_hex: String,
    pub latest_causal_height: u64,
    pub latest_record_hex: String,
    pub active_record_hexes: Vec<String>,
    pub redundant_subkeys: Vec<RedundantProfileSubkey>,
}

/// Canonical author-bound content-addressed avatar filename: `<author_hex>-<alg>-<digest_hex>`.
pub fn member_avatar_file_name(author_hex: &str, digest: ContentDigest) -> String {
    format!(
        "{}-{}-{}",
        author_hex.trim().to_ascii_lowercase(),
        digest.alg_name(),
        digest.hex_digest()
    )
}

pub fn member_avatar_vfs_path(
    author_hex: &str,
    digest: ContentDigest,
) -> Result<VfsPath, ClientError> {
    let file_name = member_avatar_file_name(author_hex, digest);
    VfsPath::parse(&format!("{SPACE_MEMBER_AVATARS_DIR}/{file_name}"))
        .map_err(|e| ClientError::from_vfs("member avatar path", &e))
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

async fn local_user_and_personal_domain(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<(UserId, String, AccessDomainId), ClientError> {
    let local_user = fabric
        .local_user()
        .await
        .map_err(|e| ClientError::from_fabric("member_profiles local_user", &e))?;
    let self_hex = hex::encode(local_user.as_bytes());
    let personal_domain = SpaceId::personal(local_user).default_domain();
    Ok((local_user, self_hex, personal_domain))
}

pub async fn read_member_aliases_file(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<MemberAliasesFile, ClientError> {
    let (_, _, personal_domain) = local_user_and_personal_domain(fabric).await?;
    let Some(backend) = domain_root_backend(fabric, personal_domain).await? else {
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
    let (local_user, _, personal_domain) = local_user_and_personal_domain(fabric).await?;
    if target_user == local_user {
        return Err(ClientError::invalid_input(
            "cannot set a local alias on your own identity; edit your profile instead",
        ));
    }
    let normalized = normalize_member_name(alias)?;
    let backend = domain_root_backend(fabric, personal_domain)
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

fn rank_key(p: &ResolvedSpaceMemberProfile) -> (u64, u64, &str) {
    (
        p.entry.profile_rev,
        p.latest_causal_height,
        p.latest_record_hex.as_str(),
    )
}

/// Pure arrival-order-independent reducer for `/etc/members/profiles` events.
/// Enforces strict author == subkey owner binding and ranks concurrent subkeys strictly by
/// `(profile_rev DESC, latest_causal_height DESC, latest_record_hex DESC)` without wall-clock LWW.
pub(crate) fn reduce_profile_events(
    events: impl IntoIterator<Item = VfsLogEvent>,
) -> BTreeMap<String, ResolvedSpaceMemberProfile> {
    let mut per_author: BTreeMap<String, Vec<ResolvedSpaceMemberProfile>> = BTreeMap::new();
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
        if let Some(ref av) = parsed.avatar
            && !av.validate()
        {
            parsed.avatar = None;
        }
        let candidate = ResolvedSpaceMemberProfile {
            entry: parsed,
            subkey_owner_hex: owner_hex,
            subkey_nonce_hex: ev.subkey_nonce_hex.trim().to_ascii_lowercase(),
            latest_causal_height: ev.latest_causal_height,
            latest_record_hex: ev.latest_record_hex.trim().to_ascii_lowercase(),
            active_record_hexes: ev.active_record_hexes,
            redundant_subkeys: Vec::new(),
        };
        per_author.entry(author_hex).or_default().push(candidate);
    }

    let mut out = BTreeMap::new();
    for (author_hex, mut candidates) in per_author {
        candidates.sort_by(|a, b| rank_key(b).cmp(&rank_key(a)));
        let mut iter = candidates.into_iter();
        if let Some(mut winner) = iter.next() {
            for loser in iter {
                if !loser.active_record_hexes.is_empty() {
                    winner.redundant_subkeys.push(RedundantProfileSubkey {
                        subkey_owner_hex: loser.subkey_owner_hex,
                        subkey_nonce_hex: loser.subkey_nonce_hex,
                        active_record_hexes: loser.active_record_hexes,
                    });
                }
            }
            out.insert(author_hex, winner);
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
        .map_err(|e| ClientError::from_vfs("parse member profiles path", &e))?;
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
            Err(err) => return Err(ClientError::from_vfs("read member profiles", &err)),
        }
    }
    Ok(reduce_profile_events(all_events))
}

async fn read_default_profile_entry(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<(String, AccessDomainId, Option<ResolvedSpaceMemberProfile>), ClientError> {
    let (_, self_hex, personal_domain) = local_user_and_personal_domain(fabric).await?;
    let mut profiles = read_space_member_profiles(fabric, personal_domain).await?;
    Ok((
        self_hex.clone(),
        personal_domain,
        profiles.remove(&self_hex),
    ))
}

async fn ensure_domain_editable_and_members_layout(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
) -> Result<SpaceVfsBackend, ClientError> {
    let info = fabric
        .domain_info(domain)
        .await
        .map_err(|e| ClientError::from_fabric("member profile domain_info", &e))?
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
        .map_err(|e| ClientError::from_vfs("resolve member profiles", &e))?
        .is_none()
        || resolve_member_avatars_dir(fabric, domain)
            .await
            .map_err(|e| ClientError::from_vfs("resolve member avatars", &e))?
            .is_none()
    {
        let _ = ensure_etc_members_layout(fabric, domain)
            .await
            .map_err(|e| ClientError::from_vfs("ensure etc/members layout", &e))?;
    }

    domain_root_backend(fabric, domain)
        .await?
        .ok_or_else(|| ClientError::not_found("space domain root not initialized"))
}

async fn write_author_avatar_blob(
    backend: &SpaceVfsBackend,
    self_hex: &str,
    img: &SafeRasterImage,
) -> Result<(), ClientError> {
    let avatar_path = member_avatar_vfs_path(self_hex, img.digest)?;
    match backend.stat(&avatar_path).await {
        Ok(st) if st.kind == VfsNodeKind::File && st.size == img.size_bytes => {
            if let Ok(existing_bytes) = backend.read(&avatar_path).await
                && ContentDigest::blake3_hash(&existing_bytes) == img.digest
            {
                return Ok(());
            }
        }
        Ok(_) | Err(VfsError::NotFound) => {}
        Err(err) => return Err(ClientError::from_vfs("stat avatar file", &err)),
    }
    backend
        .write_with_policy(&avatar_path, &img.bytes, VfsWritePolicy::AuthorOnly)
        .await
        .map_err(|e| ClientError::from_vfs("write avatar file", &e))?;
    Ok(())
}

async fn remove_avatar_if_present(
    backend: &SpaceVfsBackend,
    self_hex: &str,
    digest: ContentDigest,
) {
    if let Ok(path) = member_avatar_vfs_path(self_hex, digest) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort removal of superseded avatar blob for GC"
        )]
        let _ = backend.remove(&path).await;
    }
}

/// Lazily sweeps orphaned own avatar blobs under `/etc/members/avatars/` when our own profile
/// entry has no active multi-device conflict, preventing long-term accumulation of losing
/// concurrent uploads while preserving any file referenced by the winning profile.
async fn sweep_own_orphan_avatars(
    backend: &SpaceVfsBackend,
    self_hex: &str,
    winner_digest: Option<ContentDigest>,
    has_own_profile_conflict: bool,
) {
    if has_own_profile_conflict {
        return;
    }
    let Ok(dir_path) = VfsPath::parse(SPACE_MEMBER_AVATARS_DIR) else {
        return;
    };
    let Ok(entries) = backend.readdir(&dir_path).await else {
        return;
    };
    let author_prefix = format!("{self_hex}-");
    let winner_name = winner_digest.map(|d| member_avatar_file_name(self_hex, d));
    for entry in entries {
        if entry.kind != VfsNodeKind::File {
            continue;
        }
        let name = entry.name.as_str();
        if !name.starts_with(&author_prefix) {
            continue;
        }
        if entry.creator_user_hex.as_deref() != Some(self_hex) {
            continue;
        }
        if winner_name.as_deref() == Some(name) {
            continue;
        }
        let child_path = dir_path.join_validated_segment(&entry.name);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort lazy sweep of orphaned own avatar blob"
        )]
        let _ = backend.remove(&child_path).await;
    }
}

/// Atomic three-step profile+avatar commit for `domain`:
/// 1. Write new content-addressed avatar blob (`Direct(AuthorOnly)`) BEFORE updating `profiles`.
/// 2. Mutate/Append `/etc/members/profiles` with `profile_rev = prev.profile_rev + 1` and
///    auto-`Redact` any redundant own subkeys from prior concurrent first-writes.
/// 3. Remove the previous own avatar blob (if superseded) and lazily sweep own orphan blobs.
async fn commit_self_profile_in_domain(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
    new_entry_base: SpaceMemberProfileEntry,
    new_avatar_image: Option<&SafeRasterImage>,
) -> Result<SpaceMemberProfileEntry, ClientError> {
    let (_, self_hex, _) = local_user_and_personal_domain(fabric).await?;
    let backend = ensure_domain_editable_and_members_layout(fabric, domain).await?;
    let log_path = VfsPath::parse(SPACE_MEMBER_PROFILES_PATH)
        .map_err(|e| ClientError::from_vfs("parse member profiles path", &e))?;

    // Step 1: Write new avatar blob first so peers never observe a dangling digest pointer.
    if let Some(img) = new_avatar_image {
        write_author_avatar_blob(&backend, &self_hex, img).await?;
    }

    let mut committed_entry = new_entry_base;
    let mut prev_avatar_digest: Option<ContentDigest> = None;
    let mut had_conflict_after_write = false;

    // Step 2: Mutate/Append profile log with strictly increasing logical profile_rev.
    for attempt in 0..2 {
        let existing = read_space_member_profiles(fabric, domain).await?;
        let prev = existing.get(&self_hex);
        prev_avatar_digest = prev.and_then(|p| p.entry.avatar.as_ref().map(|a| a.digest));
        committed_entry.profile_rev = prev.map_or(0, |p| p.entry.profile_rev).saturating_add(1);
        let body = serde_json::to_vec(&committed_entry)
            .map_err(|e| ClientError::internal(format!("serialize member profile entry: {e}")))?;

        if let Some(prev_prof) = prev
            && !prev_prof.active_record_hexes.is_empty()
        {
            match backend
                .mutate_log(
                    &log_path,
                    &prev_prof.subkey_owner_hex,
                    &prev_prof.subkey_nonce_hex,
                    &prev_prof.active_record_hexes,
                    VfsLogMutationOp::Edit(body),
                )
                .await
            {
                Ok(_) => {
                    for redundant in &prev_prof.redundant_subkeys {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort redaction of redundant own profile subkey"
                        )]
                        let _ = backend
                            .mutate_log(
                                &log_path,
                                &redundant.subkey_owner_hex,
                                &redundant.subkey_nonce_hex,
                                &redundant.active_record_hexes,
                                VfsLogMutationOp::Redact,
                            )
                            .await;
                    }
                    break;
                }
                Err(VfsError::Conflict) if attempt == 0 => continue,
                Err(err) => return Err(ClientError::from_vfs("mutate member profiles", &err)),
            }
        } else {
            backend
                .append_log(&log_path, &body)
                .await
                .map_err(|e| ClientError::from_vfs("append member profiles", &e))?;
            break;
        }
    }

    if let Ok(refreshed) = read_space_member_profiles(fabric, domain).await
        && let Some(cur) = refreshed.get(&self_hex)
    {
        had_conflict_after_write =
            cur.active_record_hexes.len() > 1 || !cur.redundant_subkeys.is_empty();
    }

    // Step 3: Remove superseded own avatar blob and lazily sweep own orphans.
    let new_digest = committed_entry.avatar.as_ref().map(|a| a.digest);
    if let Some(old_digest) = prev_avatar_digest
        && Some(old_digest) != new_digest
    {
        remove_avatar_if_present(&backend, &self_hex, old_digest).await;
    }
    sweep_own_orphan_avatars(&backend, &self_hex, new_digest, had_conflict_after_write).await;

    Ok(committed_entry)
}

/// Reads and verifies the local user's own avatar bytes from `domain` using the exact
/// zero-trust 4D bomb-defending media check and author-binding verification.
async fn read_verified_member_avatar_in_domain(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
    author_hex: &str,
    expected_digest: ContentDigest,
) -> Result<Option<SafeRasterImage>, ClientError> {
    let Some(backend) = domain_root_backend(fabric, domain).await? else {
        return Ok(None);
    };
    let avatar_path = member_avatar_vfs_path(author_hex, expected_digest)?;
    let st = match backend.stat(&avatar_path).await {
        Ok(st) => st,
        Err(VfsError::NotFound) => return Ok(None),
        Err(err) => return Err(ClientError::from_vfs("stat member avatar", &err)),
    };
    if st.kind != VfsNodeKind::File
        || st.size == 0
        || st.size > SafeImageBounds::AVATAR_DEFAULT.max_bytes
    {
        return Ok(None);
    }
    if st.creator_user_hex.as_deref() != Some(author_hex) {
        return Ok(None);
    }
    let bytes = match backend.read(&avatar_path).await {
        Ok(b) => b,
        Err(VfsError::NotFound) => return Ok(None),
        Err(err) => return Err(ClientError::from_vfs("read member avatar", &err)),
    };
    let Ok(meta) = media::inspect_raster(&bytes, SafeImageBounds::AVATAR_DEFAULT) else {
        return Ok(None);
    };
    if meta.digest != expected_digest {
        return Ok(None);
    }
    Ok(Some(SafeRasterImage {
        bytes,
        mime: meta.mime,
        digest: meta.digest,
        width: meta.width,
        height: meta.height,
        size_bytes: meta.size_bytes,
        frames: meta.frames,
        animated: meta.animated,
        creator_user_hex: st.creator_user_hex,
    }))
}

/// Host-only helper returning the unlocked local account's verified Personal Space avatar bytes.
/// Used exclusively by the trusted UI shell (`IdentityAvatar`) when the session is unlocked.
pub async fn read_verified_self_avatar(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<Option<SafeRasterImage>, ClientError> {
    let (self_hex, personal_domain, default_prof) = read_default_profile_entry(fabric).await?;
    let Some(avatar_meta) = default_prof.and_then(|p| p.entry.avatar) else {
        return Ok(None);
    };
    read_verified_member_avatar_in_domain(fabric, personal_domain, &self_hex, avatar_meta.digest)
        .await
}

struct DefaultProfileSyncCtx<'a> {
    self_hex: &'a str,
    default_entry: &'a SpaceMemberProfileEntry,
    default_avatar_image: Option<&'a SafeRasterImage>,
    now_ms: u64,
}

/// Propagates the local user's default name and/or avatar independently into `domain` when:
/// - the local user has write permission in `domain`,
/// - `custom_name_for_space == false` and display name differs (pure content comparison), OR
/// - `custom_avatar_for_space == false` and avatar digest differs (pure digest comparison).
///
/// Zero wall-clock comparison is used; identical digests perform zero writes.
async fn maybe_sync_default_profile_to_space(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
    can_edit: bool,
    ctx: &DefaultProfileSyncCtx<'_>,
    space_profiles: &mut BTreeMap<String, ResolvedSpaceMemberProfile>,
) {
    if !can_edit {
        return;
    }
    let self_hex = ctx.self_hex;
    let default_entry = ctx.default_entry;
    let default_avatar_image = ctx.default_avatar_image;
    let now_ms = ctx.now_ms;
    let existing = space_profiles.get(self_hex).map(|r| &r.entry);
    let custom_name = existing.is_some_and(|e| e.custom_name_for_space);
    let custom_avatar = existing.is_some_and(|e| e.custom_avatar_for_space);

    let desired_name = if custom_name {
        existing.and_then(|e| e.display_name.clone())
    } else {
        default_entry.display_name.clone()
    };
    let desired_avatar = if custom_avatar {
        existing.and_then(|e| e.avatar.clone())
    } else {
        default_entry.avatar.clone()
    };

    let current_name = existing.and_then(|e| e.display_name.as_ref());
    let current_avatar_digest = existing.and_then(|e| e.avatar.as_ref().map(|a| a.digest));
    let desired_avatar_digest = desired_avatar.as_ref().map(|a| a.digest);

    let name_differs = !custom_name && current_name != desired_name.as_ref();
    let avatar_differs = !custom_avatar && current_avatar_digest != desired_avatar_digest;

    if existing.is_none() && desired_name.is_none() && desired_avatar.is_none() {
        return;
    }
    if existing.is_some() && !name_differs && !avatar_differs {
        return;
    }

    let avatar_to_write = if avatar_differs {
        if let Some(img) = default_avatar_image {
            Some(img.clone())
        } else if let Some(digest) = desired_avatar_digest {
            let (_, personal_domain, _) = match read_default_profile_entry(fabric).await {
                Ok(v) => v,
                Err(_) => return,
            };
            match read_verified_member_avatar_in_domain(fabric, personal_domain, self_hex, digest)
                .await
            {
                Ok(Some(img)) => Some(img),
                _ => None,
            }
        } else {
            None
        }
    } else {
        None
    };

    // Never publish a profile pointing to an avatar digest whose bytes could not be copied!
    let final_avatar =
        if avatar_differs && desired_avatar_digest.is_some() && avatar_to_write.is_none() {
            existing.and_then(|e| e.avatar.clone())
        } else {
            desired_avatar
        };

    let entry = SpaceMemberProfileEntry {
        schema_version: SchemaVersionV1,
        profile_rev: 0,
        display_name: desired_name,
        avatar: final_avatar,
        custom_name_for_space: custom_name,
        custom_avatar_for_space: custom_avatar,
        updated_at_ms: now_ms,
    };
    if commit_self_profile_in_domain(fabric, domain, entry, avatar_to_write.as_ref())
        .await
        .is_ok()
        && let Ok(refreshed) = read_space_member_profiles(fabric, domain).await
    {
        *space_profiles = refreshed;
    }
}

/// Best-effort single-shot default profile backfill invoked when claiming an invitation (`Admitted`).
pub async fn backfill_default_profile_for_space(
    fabric: &Arc<dyn FabricFacade>,
    space: SpaceId,
    now_ms: u64,
) {
    let Ok((self_hex, personal_domain, default_resolved)) =
        read_default_profile_entry(fabric).await
    else {
        return;
    };
    let domain = space.default_domain();
    if domain == personal_domain {
        return;
    }
    let Some(default_entry) = default_resolved.map(|r| r.entry) else {
        return;
    };
    if default_entry.display_name.is_none() && default_entry.avatar.is_none() {
        return;
    }
    let Ok(Some(info)) = fabric.domain_info(domain).await else {
        return;
    };
    let can_edit = !info.parent_access_blocked && info.local_role.is_some_and(Role::can_edit);
    if !can_edit {
        return;
    }
    let mut space_profiles = read_space_member_profiles(fabric, domain)
        .await
        .unwrap_or_default();
    let ctx = DefaultProfileSyncCtx {
        self_hex: &self_hex,
        default_entry: &default_entry,
        default_avatar_image: None,
        now_ms,
    };
    maybe_sync_default_profile_to_space(fabric, domain, can_edit, &ctx, &mut space_profiles).await;
}

/// Writes the initial default display name into Personal Space `/etc/members/profiles` during
/// onboarding/recovery without touching any legacy `self_profile.json`.
pub async fn initialize_default_display_name(
    fabric: &Arc<dyn FabricFacade>,
    display_name: Option<&str>,
    now_ms: u64,
) -> Result<(), ClientError> {
    let normalized = normalize_member_name(display_name)?;
    let (_, _, personal_domain) = local_user_and_personal_domain(fabric).await?;
    let entry = SpaceMemberProfileEntry {
        schema_version: SchemaVersionV1,
        profile_rev: 0,
        display_name: normalized,
        avatar: None,
        custom_name_for_space: false,
        custom_avatar_for_space: false,
        updated_at_ms: now_ms,
    };
    let _ = commit_self_profile_in_domain(fabric, personal_domain, entry, None).await?;
    Ok(())
}

/// Reads the default display name stored in Personal Space `/etc/members/profiles`.
pub async fn read_default_display_name(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<Option<String>, ClientError> {
    let (_, _, resolved) = read_default_profile_entry(fabric).await?;
    Ok(resolved.and_then(|r| r.entry.display_name))
}

/// Sets the user's default profile (display name and/or avatar) in Personal Space
/// `/etc/members/{profiles, avatars/}` and propagates independently to all writable root Spaces
/// whose corresponding override flag is `false`.
pub async fn set_self_profile_and_propagate(
    fabric: &Arc<dyn FabricFacade>,
    name_update: ProfileTextUpdate,
    avatar_update: ProfileAvatarUpdate,
    now_ms: u64,
) -> Result<SelfProfileInfo, ClientError> {
    let (self_hex, personal_domain, prev_default) = read_default_profile_entry(fabric).await?;
    let prev_entry = prev_default.map(|r| r.entry).unwrap_or_default();

    let next_name = match name_update {
        ProfileTextUpdate::Keep => prev_entry.display_name.clone(),
        ProfileTextUpdate::Set(raw) => normalize_member_name(Some(&raw))?,
        ProfileTextUpdate::Clear => None,
    };

    let sanitized_avatar: Option<SafeRasterImage> = match &avatar_update {
        ProfileAvatarUpdate::Keep | ProfileAvatarUpdate::Clear => None,
        ProfileAvatarUpdate::SetBytes(raw_bytes) => Some(media::sanitize_raster(
            raw_bytes,
            SafeImageBounds::AVATAR_DEFAULT,
        )?),
    };
    let next_avatar_meta = match &avatar_update {
        ProfileAvatarUpdate::Keep => prev_entry.avatar.clone(),
        ProfileAvatarUpdate::Clear => None,
        ProfileAvatarUpdate::SetBytes(_) => sanitized_avatar
            .as_ref()
            .map(MemberAvatarMeta::from_safe_image),
    };

    let personal_entry = SpaceMemberProfileEntry {
        schema_version: SchemaVersionV1,
        profile_rev: 0,
        display_name: next_name,
        avatar: next_avatar_meta,
        custom_name_for_space: false,
        custom_avatar_for_space: false,
        updated_at_ms: now_ms,
    };
    let saved = commit_self_profile_in_domain(
        fabric,
        personal_domain,
        personal_entry,
        sanitized_avatar.as_ref(),
    )
    .await?;

    // If propagating default avatar and caller kept existing default avatar, load verified bytes lazily if needed.
    let prop_avatar_img = match sanitized_avatar {
        Some(img) => Some(img),
        None => match saved.avatar.as_ref() {
            Some(meta) => read_verified_member_avatar_in_domain(
                fabric,
                personal_domain,
                &self_hex,
                meta.digest,
            )
            .await
            .ok()
            .flatten(),
            None => None,
        },
    };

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
                let ctx = DefaultProfileSyncCtx {
                    self_hex: &self_hex,
                    default_entry: &saved,
                    default_avatar_image: prop_avatar_img.as_ref(),
                    now_ms,
                };
                maybe_sync_default_profile_to_space(fabric, domain, true, &ctx, &mut profiles)
                    .await;
            }
        }
    }

    Ok(SelfProfileInfo {
        default_display_name: saved.display_name,
        default_avatar: saved.avatar.as_ref().map(|a| a.to_info(&self_hex)),
        space_display_name: None,
        space_avatar: None,
        has_space_name_override: false,
        has_space_avatar_override: false,
    })
}

/// Sets or resets the local user's Space-specific nickname and/or avatar independently in `space`.
pub async fn set_space_member_profile(
    fabric: &Arc<dyn FabricFacade>,
    space: SpaceId,
    name_update: ProfileTextUpdate,
    avatar_update: ProfileAvatarUpdate,
    now_ms: u64,
) -> Result<SelfProfileInfo, ClientError> {
    let (self_hex, personal_domain, default_resolved) = read_default_profile_entry(fabric).await?;
    let default_entry = default_resolved.map(|r| r.entry).unwrap_or_default();
    let domain = space.default_domain();
    let space_profiles = read_space_member_profiles(fabric, domain).await?;
    let prev_space = space_profiles.get(&self_hex).map(|r| &r.entry);

    let (next_name, next_custom_name) = match name_update {
        ProfileTextUpdate::Keep => (
            prev_space
                .map(|e| e.display_name.clone())
                .unwrap_or_else(|| default_entry.display_name.clone()),
            prev_space.is_some_and(|e| e.custom_name_for_space),
        ),
        ProfileTextUpdate::Set(raw) => match normalize_member_name(Some(&raw))? {
            Some(custom) => (Some(custom), true),
            None => (default_entry.display_name.clone(), false),
        },
        ProfileTextUpdate::Clear => (default_entry.display_name.clone(), false),
    };

    let mut avatar_to_write: Option<SafeRasterImage> = None;
    let (next_avatar, next_custom_avatar) = match avatar_update {
        ProfileAvatarUpdate::Keep => (
            prev_space
                .map(|e| e.avatar.clone())
                .unwrap_or_else(|| default_entry.avatar.clone()),
            prev_space.is_some_and(|e| e.custom_avatar_for_space),
        ),
        ProfileAvatarUpdate::SetBytes(raw_bytes) => {
            let safe = media::sanitize_raster(&raw_bytes, SafeImageBounds::AVATAR_DEFAULT)?;
            let meta = MemberAvatarMeta::from_safe_image(&safe);
            avatar_to_write = Some(safe);
            (Some(meta), true)
        }
        ProfileAvatarUpdate::Clear => {
            // Reset Space avatar back to Personal Space default avatar (copying bytes if present).
            if let Some(ref def_av) = default_entry.avatar {
                if let Some(img) = read_verified_member_avatar_in_domain(
                    fabric,
                    personal_domain,
                    &self_hex,
                    def_av.digest,
                )
                .await?
                {
                    avatar_to_write = Some(img);
                    (Some(def_av.clone()), false)
                } else {
                    (None, false)
                }
            } else {
                (None, false)
            }
        }
    };

    let entry = SpaceMemberProfileEntry {
        schema_version: SchemaVersionV1,
        profile_rev: 0,
        display_name: next_name,
        avatar: next_avatar,
        custom_name_for_space: next_custom_name,
        custom_avatar_for_space: next_custom_avatar,
        updated_at_ms: now_ms,
    };
    let saved =
        commit_self_profile_in_domain(fabric, domain, entry, avatar_to_write.as_ref()).await?;

    Ok(SelfProfileInfo {
        default_display_name: default_entry.display_name,
        default_avatar: default_entry.avatar.as_ref().map(|a| a.to_info(&self_hex)),
        space_display_name: saved.display_name,
        space_avatar: saved.avatar.as_ref().map(|a| a.to_info(&self_hex)),
        has_space_name_override: saved.custom_name_for_space,
        has_space_avatar_override: saved.custom_avatar_for_space,
    })
}

pub async fn get_self_profile_info(
    fabric: &Arc<dyn FabricFacade>,
    space: Option<SpaceId>,
) -> Result<SelfProfileInfo, ClientError> {
    let (self_hex, personal_domain, default_resolved) = read_default_profile_entry(fabric).await?;
    let default_entry = default_resolved.map(|r| r.entry).unwrap_or_default();
    let default_avatar = default_entry.avatar.as_ref().map(|a| a.to_info(&self_hex));
    let Some(space) = space else {
        return Ok(SelfProfileInfo {
            default_display_name: default_entry.display_name,
            default_avatar,
            space_display_name: None,
            space_avatar: None,
            has_space_name_override: false,
            has_space_avatar_override: false,
        });
    };
    let domain = space.default_domain();
    if domain == personal_domain {
        return Ok(SelfProfileInfo {
            default_display_name: default_entry.display_name.clone(),
            default_avatar: default_avatar.clone(),
            space_display_name: default_entry.display_name,
            space_avatar: default_avatar,
            has_space_name_override: false,
            has_space_avatar_override: false,
        });
    }
    let profiles = read_space_member_profiles(fabric, domain).await?;
    let space_entry = profiles.get(&self_hex).map(|r| &r.entry);
    let has_space_name_override = space_entry.is_some_and(|e| e.custom_name_for_space);
    let has_space_avatar_override = space_entry.is_some_and(|e| e.custom_avatar_for_space);
    let space_display_name = if has_space_name_override {
        space_entry.and_then(|e| e.display_name.clone())
    } else {
        space_entry
            .and_then(|e| e.display_name.clone())
            .or_else(|| default_entry.display_name.clone())
    };
    let space_avatar = if has_space_avatar_override {
        space_entry
            .and_then(|e| e.avatar.as_ref())
            .map(|a| a.to_info(&self_hex))
    } else {
        space_entry
            .and_then(|e| e.avatar.as_ref())
            .map(|a| a.to_info(&self_hex))
            .or_else(|| default_avatar.clone())
    };
    Ok(SelfProfileInfo {
        default_display_name: default_entry.display_name,
        default_avatar,
        space_display_name,
        space_avatar,
        has_space_name_override,
        has_space_avatar_override,
    })
}

/// Resolves all active members of `space` with unified display name precedence:
/// `local_alias (Personal Space, when include_private_aliases) > profile_name (Space /etc/members/profiles) > None`.
pub async fn list_resolved_space_members(
    fabric: &Arc<dyn FabricFacade>,
    space: SpaceId,
    now_ms: u64,
) -> Result<Vec<MemberInfo>, ClientError> {
    list_resolved_space_members_with_scope(fabric, space, now_ms, true, true).await
}

pub async fn list_resolved_space_members_with_scope(
    fabric: &Arc<dyn FabricFacade>,
    space: SpaceId,
    now_ms: u64,
    include_private_aliases: bool,
    allow_default_backfill: bool,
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

    let (local_user, self_hex, personal_domain) = local_user_and_personal_domain(fabric).await?;
    let default_entry = if allow_default_backfill || domain != personal_domain {
        read_space_member_profiles(fabric, personal_domain)
            .await
            .ok()
            .and_then(|mut m| m.remove(&self_hex).map(|r| r.entry))
            .unwrap_or_default()
    } else {
        SpaceMemberProfileEntry::default()
    };
    let aliases = if include_private_aliases {
        read_member_aliases_file(fabric).await.unwrap_or_default()
    } else {
        MemberAliasesFile::default()
    };
    let mut space_profiles = read_space_member_profiles(fabric, domain)
        .await
        .unwrap_or_default();

    if allow_default_backfill && domain != personal_domain {
        let ctx = DefaultProfileSyncCtx {
            self_hex: &self_hex,
            default_entry: &default_entry,
            default_avatar_image: None,
            now_ms,
        };
        maybe_sync_default_profile_to_space(
            fabric,
            domain,
            !info.parent_access_blocked && info.local_role.is_some_and(Role::can_edit),
            &ctx,
            &mut space_profiles,
        )
        .await;
    }

    Ok(info
        .members
        .into_iter()
        .map(|(user, role)| {
            let user_hex = hex::encode(user.as_bytes());
            let space_entry = space_profiles.get(&user_hex).map(|r| &r.entry);
            let mut profile_name = space_entry.and_then(|e| e.display_name.clone());
            let has_space_name_override = space_entry.is_some_and(|e| e.custom_name_for_space);
            let has_space_avatar_override = space_entry.is_some_and(|e| e.custom_avatar_for_space);
            let avatar = space_entry
                .and_then(|e| e.avatar.as_ref())
                .map(|a| a.to_info(&user_hex));
            if user_hex == self_hex && profile_name.is_none() && !has_space_name_override {
                profile_name = default_entry.display_name.clone();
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
                avatar,
                has_space_name_override,
                has_space_avatar_override,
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
    fn reduce_profile_events_enforces_author_binding_and_ignores_wall_clock_for_convergence() {
        let alice = "aa".repeat(32);
        let bob = "bb".repeat(32);
        let events = vec![
            // Forged mismatch between author and subkey owner must be ignored.
            VfsLogEvent {
                subkey_owner_hex: bob.clone(),
                subkey_nonce_hex: "01".repeat(16),
                subkey_id_hex: "11".repeat(32),
                author_user_hex: alice.clone(),
                storage_epoch: 1,
                latest_causal_height: 99,
                latest_record_hex: "ff".repeat(32),
                active_record_hexes: vec!["ff".repeat(32)],
                content: VfsLogEventContent::Active(
                    serde_json::to_vec(&SpaceMemberProfileEntry {
                        schema_version: SchemaVersionV1,
                        profile_rev: 99,
                        display_name: Some("Spoofed Bob".into()),
                        avatar: None,
                        custom_name_for_space: true,
                        custom_avatar_for_space: false,
                        updated_at_ms: u64::MAX,
                    })
                    .unwrap(),
                ),
            },
            // Skewed future wall-clock device at profile_rev = 1 must NOT lock out profile_rev = 2!
            VfsLogEvent {
                subkey_owner_hex: alice.clone(),
                subkey_nonce_hex: "02".repeat(16),
                subkey_id_hex: "22".repeat(32),
                author_user_hex: alice.clone(),
                storage_epoch: 1,
                latest_causal_height: 1,
                latest_record_hex: "ee".repeat(32),
                active_record_hexes: vec!["ee".repeat(32)],
                content: VfsLogEventContent::Active(
                    serde_json::to_vec(&SpaceMemberProfileEntry {
                        schema_version: SchemaVersionV1,
                        profile_rev: 1,
                        display_name: Some("Fast Clock Old".into()),
                        avatar: None,
                        custom_name_for_space: false,
                        custom_avatar_for_space: false,
                        updated_at_ms: 9_999_999_999_999,
                    })
                    .unwrap(),
                ),
            },
            // Higher logical profile_rev with earlier wall clock MUST win deterministically.
            VfsLogEvent {
                subkey_owner_hex: alice.clone(),
                subkey_nonce_hex: "03".repeat(16),
                subkey_id_hex: "33".repeat(32),
                author_user_hex: alice.clone(),
                storage_epoch: 1,
                latest_causal_height: 2,
                latest_record_hex: "10".repeat(32),
                active_record_hexes: vec!["10".repeat(32)],
                content: VfsLogEventContent::Active(
                    serde_json::to_vec(&SpaceMemberProfileEntry {
                        schema_version: SchemaVersionV1,
                        profile_rev: 2,
                        display_name: Some("Alice Latest".into()),
                        avatar: None,
                        custom_name_for_space: false,
                        custom_avatar_for_space: false,
                        updated_at_ms: 100,
                    })
                    .unwrap(),
                ),
            },
        ];

        let reduced = reduce_profile_events(events);
        assert!(!reduced.contains_key(&bob));
        let alice_resolved = reduced.get(&alice).expect("alice profile");
        assert_eq!(
            alice_resolved.entry.display_name.as_deref(),
            Some("Alice Latest")
        );
        assert_eq!(alice_resolved.entry.profile_rev, 2);
        assert_eq!(alice_resolved.redundant_subkeys.len(), 1);
        assert_eq!(
            alice_resolved.redundant_subkeys[0].subkey_nonce_hex,
            "02".repeat(16)
        );
    }
}
