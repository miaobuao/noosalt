//! Minimal host-side member identity read helpers for the trusted UI shell & onboarding.
//!
//! Full member profile writes, cross-Space default propagation, orphan avatar cleanup, and
//! private local member aliases live in userland (`sys.members` + read-only `/srv` contract).
//! This module retains ONLY:
//! - Canonical display-name validation & profile-log reduction (`reduce_profile_events`)
//! - Host-only read of the unlocked account's verified Personal Space avatar & default display name
//! - Onboarding/recovery initial display-name write into Personal Space `/etc/members/profiles`

use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;

use peer_fabric::{AccessDomainId, FabricDataPlane, SpaceId, UserId};
use serde::{Deserialize, Serialize};
use space_vfs::{VfsBackend, VfsError, VfsLogEvent, VfsLogReadDirection, VfsNodeKind, VfsPath};

use super::error::{ClientError, ClientErrorCode};
use super::media::{self, ContentDigest, SafeImageBounds, SafeRasterImage, SafeRasterMime};
use crate::vfs::{
    SpaceVfsBackend, VersionedJson, ensure_meta_members_layout, resolve_member_avatars_dir,
    resolve_member_profiles_log,
};

pub const SPACE_MEMBER_PROFILES_PATH: &str = "/.meta/members/profiles";
pub const SPACE_MEMBER_AVATARS_DIR: &str = "/.meta/members/avatars";

pub const MAX_MEMBER_NAME_BYTES: usize = 128;
pub const MAX_MEMBER_NAME_CHARS: usize = 64;
const PROFILE_LOG_PAGE_LIMIT: u32 = 200;
const MAX_PROFILE_LOG_PAGES: usize = 100;

/// Lightweight avatar pointer embedded in `/etc/members/profiles`.
/// The binary image itself lives in `/etc/members/avatars/<author_hex>-<alg>-<digest_hex>`.
///
/// Deliberately omits `serde::Deserialize` on the public domain type; persisted records decode
/// strictly through [`SpaceMemberProfileEntry::decode_v1`] and [`VersionedJson::decode_v1`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberAvatarMeta {
    pub digest: ContentDigest,
    pub mime: SafeRasterMime,
    pub width: NonZeroU32,
    pub height: NonZeroU32,
    pub size_bytes: NonZeroU64,
    pub frames: NonZeroU32,
    pub animated: bool,
}

impl MemberAvatarMeta {
    pub fn validate(&self) -> bool {
        SafeImageBounds::AVATAR_DEFAULT
            .validate_dimensions(
                self.size_bytes.get(),
                self.width.get(),
                self.height.get(),
                self.frames.get(),
            )
            .is_ok()
    }
}

/// Author-owned Space member profile record stored in `/etc/members/profiles` (`SubkeyAuthorOnly`).
///
/// Deliberately omits `serde::Deserialize` so callers cannot bypass [`VersionedJson::decode_v1`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SpaceMemberProfileEntry {
    pub profile_rev: u64,
    pub display_name: Option<String>,
    pub avatar: Option<MemberAvatarMeta>,
    pub custom_name_for_space: bool,
    pub custom_avatar_for_space: bool,
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct MemberAvatarMetaWire {
    digest: ContentDigest,
    mime: SafeRasterMime,
    width: NonZeroU32,
    height: NonZeroU32,
    size_bytes: NonZeroU64,
    frames: NonZeroU32,
    animated: bool,
}

impl From<MemberAvatarMetaWire> for MemberAvatarMeta {
    fn from(wire: MemberAvatarMetaWire) -> Self {
        Self {
            digest: wire.digest,
            mime: wire.mime,
            width: wire.width,
            height: wire.height,
            size_bytes: wire.size_bytes,
            frames: wire.frames,
            animated: wire.animated,
        }
    }
}

impl From<&MemberAvatarMeta> for MemberAvatarMetaWire {
    fn from(meta: &MemberAvatarMeta) -> Self {
        Self {
            digest: meta.digest,
            mime: meta.mime,
            width: meta.width,
            height: meta.height,
            size_bytes: meta.size_bytes,
            frames: meta.frames,
            animated: meta.animated,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct SpaceMemberProfileEntryWire {
    #[serde(default)]
    profile_rev: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    avatar: Option<MemberAvatarMetaWire>,
    #[serde(default)]
    custom_name_for_space: bool,
    #[serde(default)]
    custom_avatar_for_space: bool,
    #[serde(default)]
    updated_at_ms: u64,
}

impl SpaceMemberProfileEntry {
    pub fn decode_v1(bytes: &[u8]) -> Result<Self, VfsError> {
        let wire: SpaceMemberProfileEntryWire =
            VersionedJson::decode_v1(bytes, "invalid member profile entry")?;
        Ok(Self {
            profile_rev: wire.profile_rev,
            display_name: wire.display_name,
            avatar: wire.avatar.map(Into::into),
            custom_name_for_space: wire.custom_name_for_space,
            custom_avatar_for_space: wire.custom_avatar_for_space,
            updated_at_ms: wire.updated_at_ms,
        })
    }

    pub fn encode_v1(&self) -> Result<Vec<u8>, VfsError> {
        let wire = SpaceMemberProfileEntryWire {
            profile_rev: self.profile_rev,
            display_name: self.display_name.clone(),
            avatar: self.avatar.as_ref().map(Into::into),
            custom_name_for_space: self.custom_name_for_space,
            custom_avatar_for_space: self.custom_avatar_for_space,
            updated_at_ms: self.updated_at_ms,
        };
        VersionedJson::encode_v1(&wire)
    }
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

/// Validates and normalizes an optional display name.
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

async fn domain_root_backend(
    fabric: &Arc<dyn FabricDataPlane>,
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
    fabric: &Arc<dyn FabricDataPlane>,
) -> Result<(UserId, String, AccessDomainId), ClientError> {
    let local_user = fabric
        .local_user()
        .await
        .map_err(|e| ClientError::from_fabric("member_profiles local_user", &e))?;
    let self_hex = hex::encode(local_user.as_bytes());
    let personal_domain = SpaceId::personal(local_user).default_domain();
    Ok((local_user, self_hex, personal_domain))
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
pub fn reduce_profile_events(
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
        let Ok(mut parsed) = SpaceMemberProfileEntry::decode_v1(body) else {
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
    fabric: &Arc<dyn FabricDataPlane>,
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
    fabric: &Arc<dyn FabricDataPlane>,
) -> Result<(String, AccessDomainId, Option<ResolvedSpaceMemberProfile>), ClientError> {
    let (_, self_hex, personal_domain) = local_user_and_personal_domain(fabric).await?;
    let mut profiles = read_space_member_profiles(fabric, personal_domain).await?;
    Ok((
        self_hex.clone(),
        personal_domain,
        profiles.remove(&self_hex),
    ))
}

async fn read_verified_member_avatar_in_domain(
    fabric: &Arc<dyn FabricDataPlane>,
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
    fabric: &Arc<dyn FabricDataPlane>,
) -> Result<Option<SafeRasterImage>, ClientError> {
    let (self_hex, personal_domain, default_prof) = read_default_profile_entry(fabric).await?;
    let Some(avatar_meta) = default_prof.and_then(|p| p.entry.avatar) else {
        return Ok(None);
    };
    read_verified_member_avatar_in_domain(fabric, personal_domain, &self_hex, avatar_meta.digest)
        .await
}

/// Reads the default display name stored in Personal Space `/etc/members/profiles`.
pub async fn read_default_display_name(
    fabric: &Arc<dyn FabricDataPlane>,
) -> Result<Option<String>, ClientError> {
    let (_, _, resolved) = read_default_profile_entry(fabric).await?;
    Ok(resolved.and_then(|r| r.entry.display_name))
}

/// Writes the initial default display name into Personal Space `/etc/members/profiles` during
/// onboarding or recovery.
pub async fn initialize_default_display_name(
    fabric: &Arc<dyn FabricDataPlane>,
    display_name: Option<&str>,
    now_ms: u64,
) -> Result<(), ClientError> {
    let normalized = normalize_member_name(display_name)?;
    let (_, _, personal_domain) = local_user_and_personal_domain(fabric).await?;
    let info = fabric
        .domain_info(personal_domain)
        .await
        .map_err(|e| ClientError::from_fabric("init display name domain_info", &e))?
        .ok_or_else(|| ClientError::not_found("unknown personal space domain"))?;
    if info.parent_access_blocked || !info.local_role.is_some_and(peer_fabric::Role::can_edit) {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "personal space is not writable",
        ));
    }
    if resolve_member_profiles_log(fabric, personal_domain)
        .await
        .map_err(|e| ClientError::from_vfs("resolve member profiles", &e))?
        .is_none()
        || resolve_member_avatars_dir(fabric, personal_domain)
            .await
            .map_err(|e| ClientError::from_vfs("resolve member avatars", &e))?
            .is_none()
    {
        let _ = ensure_meta_members_layout(fabric, personal_domain)
            .await
            .map_err(|e| ClientError::from_vfs("ensure .meta/members layout", &e))?;
    }
    let backend = domain_root_backend(fabric, personal_domain)
        .await?
        .ok_or_else(|| ClientError::not_found("personal space root not initialized"))?;
    let log_path = VfsPath::parse(SPACE_MEMBER_PROFILES_PATH)
        .map_err(|e| ClientError::from_vfs("parse member profiles path", &e))?;
    let entry = SpaceMemberProfileEntry {
        profile_rev: 1,
        display_name: normalized,
        avatar: None,
        custom_name_for_space: false,
        custom_avatar_for_space: false,
        updated_at_ms: now_ms,
    };
    let body = entry
        .encode_v1()
        .map_err(|e| ClientError::from_vfs("serialize member profile entry", &e))?;
    backend
        .append_log(&log_path, &body)
        .await
        .map_err(|e| ClientError::from_vfs("append initial member profile", &e))?;
    Ok(())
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
    fn member_profile_entry_version_gate_and_avatar_type_narrowing() {
        let valid = SpaceMemberProfileEntry {
            profile_rev: 3,
            display_name: Some("Alice".into()),
            avatar: Some(MemberAvatarMeta {
                digest: ContentDigest::blake3_hash(b"avatar"),
                mime: SafeRasterMime::Png,
                width: NonZeroU32::new(64).unwrap(),
                height: NonZeroU32::new(64).unwrap(),
                size_bytes: NonZeroU64::new(1024).unwrap(),
                frames: NonZeroU32::new(1).unwrap(),
                animated: false,
            }),
            custom_name_for_space: false,
            custom_avatar_for_space: false,
            updated_at_ms: 42,
        };
        let encoded = valid.encode_v1().expect("encode v1");
        assert_eq!(
            SpaceMemberProfileEntry::decode_v1(&encoded).expect("decode v1"),
            valid
        );

        // Version 2 fails closed with VersionTooNew.
        assert!(matches!(
            SpaceMemberProfileEntry::decode_v1(br#"{"schema_version":2,"profile_rev":1}"#),
            Err(VfsError::VersionTooNew {
                found: Some(f),
                supported: s,
            }) if f.get() == 2 && s.get() == 1
        ));

        // Version 0 and missing schema_version fail closed with Backend (corrupt), never VersionTooNew.
        assert!(matches!(
            SpaceMemberProfileEntry::decode_v1(br#"{"schema_version":0,"profile_rev":1}"#),
            Err(VfsError::Backend(_))
        ));
        assert!(matches!(
            SpaceMemberProfileEntry::decode_v1(br#"{"profile_rev":1,"display_name":"NoVer"}"#),
            Err(VfsError::Backend(_))
        ));

        // Non-raster MIME and zero dimensions are rejected at deserialization.
        let svg_avatar = format!(
            r#"{{"schema_version":1,"profile_rev":1,"avatar":{{"digest":"{}","mime":"image/svg+xml","width":64,"height":64,"size_bytes":100,"frames":1,"animated":false}}}}"#,
            ContentDigest::blake3_hash(b"svg")
        );
        assert!(matches!(
            SpaceMemberProfileEntry::decode_v1(svg_avatar.as_bytes()),
            Err(VfsError::Backend(_))
        ));
        let zero_dim = format!(
            r#"{{"schema_version":1,"profile_rev":1,"avatar":{{"digest":"{}","mime":"image/png","width":0,"height":64,"size_bytes":100,"frames":1,"animated":false}}}}"#,
            ContentDigest::blake3_hash(b"zero")
        );
        assert!(matches!(
            SpaceMemberProfileEntry::decode_v1(zero_dim.as_bytes()),
            Err(VfsError::Backend(_))
        ));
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
                    SpaceMemberProfileEntry {
                        profile_rev: 99,
                        display_name: Some("Spoofed Bob".into()),
                        avatar: None,
                        custom_name_for_space: true,
                        custom_avatar_for_space: false,
                        updated_at_ms: u64::MAX,
                    }
                    .encode_v1()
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
                    SpaceMemberProfileEntry {
                        profile_rev: 1,
                        display_name: Some("Fast Clock Old".into()),
                        avatar: None,
                        custom_name_for_space: false,
                        custom_avatar_for_space: false,
                        updated_at_ms: 9_999_999_999_999,
                    }
                    .encode_v1()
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
                    SpaceMemberProfileEntry {
                        profile_rev: 2,
                        display_name: Some("Alice Latest".into()),
                        avatar: None,
                        custom_name_for_space: false,
                        custom_avatar_for_space: false,
                        updated_at_ms: 100,
                    }
                    .encode_v1()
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
