use std::collections::BTreeMap;
use std::sync::Mutex;

use base64::Engine;
use peer_fabric::SpaceId;
use serde::{Deserialize, Serialize};
use space_vfs::{VfsBackend, VfsError, VfsNodeKind, VfsPath, VfsWritePolicy};

use super::media::{SafeImageBounds, sanitize_raster};
use crate::projectors::SpaceName;
use crate::vfs::VersionedJson;

pub const SPACE_MANIFEST_PATH: &str = "/.meta/info.json";
pub const SPACE_ICONS_DIR: &str = "/.meta";

const MANAGED_ICON_EXTENSIONS: &[&str] = &["svg", "png", "jpg", "jpeg", "webp", "gif"];

/// Space-level declarative metadata stored at `/.meta/info.json` on the domain's physical root
/// (`ManagersOnly`). Stores the Space display `name`, optional `icon` pointer (anchored under
/// `/.meta/`), and preserves unknown future keys via `extra` when updating `schema_version = 1`.
///
/// Deliberately does NOT implement `serde::Deserialize` directly so callers cannot bypass
/// [`VersionedJson::decode_v1`] via raw `serde_json::from_slice`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SpaceManifest {
    pub name: Option<String>,
    pub icon: Option<String>,
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Serialize, Deserialize)]
struct SpaceManifestWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    icon: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

impl SpaceManifest {
    pub fn parse_validated(bytes: &[u8]) -> Result<Self, VfsError> {
        let wire: SpaceManifestWire = VersionedJson::decode_v1(bytes, "invalid .meta/info.json")
            .map_err(|e| match e {
                err @ VfsError::VersionTooNew { .. } => err,
                other => VfsError::InvalidInput(other.to_string()),
            })?;
        let name = wire
            .name
            .and_then(|raw| SpaceName::parse(raw).ok().map(SpaceName::into_string));
        Ok(Self {
            name,
            icon: wire.icon,
            extra: wire.extra,
        })
    }

    pub fn to_pretty_bytes(&self) -> Result<Vec<u8>, VfsError> {
        let wire = SpaceManifestWire {
            name: self.name.clone(),
            icon: self.icon.clone(),
            extra: self.extra.clone(),
        };
        VersionedJson::encode_pretty_v1(&wire)
    }
}

/// Resolve a `/.meta/info.json` `icon` field into a normalized path relative to the domain physical root.
/// Accepts `/.meta/icon.svg` or `.meta/icon.webp` (strictly anchored inside `/.meta/`, excluding
/// `info.json` and `members/`).
pub fn resolve_space_icon_path(raw: &str) -> Option<VfsPath> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let rel = if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    };
    let parsed = VfsPath::parse(&rel).ok()?;
    let meta_root = VfsPath::parse(SPACE_ICONS_DIR).ok()?;
    let under_meta = parsed.strip_prefix(&meta_root)?;
    if under_meta.is_root() {
        return None;
    }
    let first_seg = under_meta.segments().next()?;
    if first_seg == crate::vfs::META_INFO_FILE_NAME
        || first_seg == crate::vfs::META_MEMBERS_DIR_NAME
    {
        return None;
    }
    Some(parsed)
}

fn is_managed_icon_path(path: &VfsPath) -> bool {
    let s = path.as_str();
    let Some(file_name) = s.strip_prefix("/.meta/") else {
        return false;
    };
    !file_name.contains('/')
        && MANAGED_ICON_EXTENSIONS
            .iter()
            .any(|ext| file_name == format!("icon.{ext}"))
}

fn skip_svg_prolog(mut s: &str) -> &str {
    s = s.strip_prefix('\u{feff}').unwrap_or(s);
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("<?") {
            let Some(end) = rest.find("?>") else {
                return s;
            };
            s = &rest[end + 2..];
            continue;
        }
        if let Some(rest) = s.strip_prefix("<!--") {
            let Some(end) = rest.find("-->") else {
                return s;
            };
            s = &rest[end + 3..];
            continue;
        }
        let lower_head: String = s.chars().take(9).collect::<String>().to_ascii_lowercase();
        if lower_head.starts_with("<!doctype") {
            let Some(end) = s.find('>') else {
                return s;
            };
            s = &s[end + 1..];
            continue;
        }
        return s;
    }
}

const FORBIDDEN_SVG_ELEMENTS: &[&str] = &[
    "script",
    "foreignobject",
    "animate",
    "animatemotion",
    "animatetransform",
    "animatecolor",
    "set",
    "iframe",
    "object",
    "embed",
    "applet",
    "frame",
    "frameset",
    "meta",
    "link",
    "base",
    "audio",
    "video",
    "handler",
    "listener",
];

fn validate_xml_entities(text: &str) -> Result<(), VfsError> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let start = i + 1;
            if start >= bytes.len() || bytes[start] == b'#' {
                return Err(VfsError::InvalidInput(
                    "SVG icon cannot contain numeric XML character references".into(),
                ));
            }
            let Some(semi_rel) = bytes[start..].iter().position(|&b| b == b';') else {
                return Err(VfsError::InvalidInput(
                    "SVG icon contains malformed XML entity reference".into(),
                ));
            };
            let entity = &text[start..start + semi_rel];
            if !matches!(entity, "amp" | "lt" | "gt" | "quot" | "apos") {
                return Err(VfsError::InvalidInput(format!(
                    "SVG icon contains unsupported XML entity '&{entity};'"
                )));
            }
            i = start + semi_rel + 1;
        } else {
            i += 1;
        }
    }
    Ok(())
}

fn validate_safe_url(raw: &str, fragment_only: bool) -> Result<(), VfsError> {
    let compact: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && !c.is_ascii_control())
        .collect::<String>()
        .to_ascii_lowercase();
    let trimmed = compact.trim_matches(['"', '\'']);
    if trimmed.is_empty() {
        return Err(VfsError::InvalidInput("SVG icon contains empty URL".into()));
    }
    if trimmed.starts_with('#') {
        return Ok(());
    }
    if fragment_only {
        return Err(VfsError::InvalidInput(
            "SVG <use> element may only reference local #fragment identifiers".into(),
        ));
    }
    if trimmed.starts_with("data:image/png;")
        || trimmed.starts_with("data:image/jpeg;")
        || trimmed.starts_with("data:image/webp;")
        || trimmed.starts_with("data:image/gif;")
    {
        return Ok(());
    }
    Err(VfsError::InvalidInput(
        "SVG icon contains unsupported external, script, or data:image/svg URL".into(),
    ))
}

fn strip_css_comments(raw: &str) -> Result<String, VfsError> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("*/") else {
            return Err(VfsError::InvalidInput(
                "SVG icon contains unclosed CSS comment".into(),
            ));
        };
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

fn validate_url_functions(lower: &str) -> Result<(), VfsError> {
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"url")
            && (i == 0
                || (!bytes[i - 1].is_ascii_alphanumeric()
                    && bytes[i - 1] != b'-'
                    && bytes[i - 1] != b'_'))
        {
            let after_url = &lower[i + 3..];
            let trimmed_ws = after_url.trim_start();
            if let Some(inside) = trimmed_ws.strip_prefix('(') {
                let Some(close) = inside.find(')') else {
                    return Err(VfsError::InvalidInput(
                        "SVG icon contains unclosed url() reference".into(),
                    ));
                };
                validate_safe_url(&inside[..close], false)?;
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    Ok(())
}

fn validate_safe_css(raw: &str) -> Result<(), VfsError> {
    if raw.contains('\\') {
        return Err(VfsError::InvalidInput(
            "SVG icon CSS cannot contain backslash escapes".into(),
        ));
    }
    let no_comments = strip_css_comments(raw)?;
    let lower = no_comments.to_ascii_lowercase();
    let compact: String = lower
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && !c.is_ascii_control())
        .collect();
    if lower.contains("@import")
        || compact.contains("@import")
        || compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("data:image/svg")
        || compact.contains("data:text/")
        || compact.contains("data:application/")
        || compact.contains("expression(")
        || compact.contains("-moz-binding")
    {
        return Err(VfsError::InvalidInput(
            "SVG icon CSS contains disallowed @import or script directive".into(),
        ));
    }
    validate_url_functions(&lower)
}

fn validate_attr_value_refs(raw: &str) -> Result<(), VfsError> {
    let lower = raw.to_ascii_lowercase();
    let compact: String = lower
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && !c.is_ascii_control())
        .collect();
    if compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("data:image/svg")
        || compact.contains("data:text/")
        || compact.contains("data:application/")
    {
        return Err(VfsError::InvalidInput(
            "SVG icon attribute contains unsafe script or data:image/svg URL".into(),
        ));
    }
    validate_url_functions(&lower)
}

fn local_xml_name(name: &str) -> &str {
    name.rsplit_once(':')
        .map(|(_, local)| local)
        .unwrap_or(name)
}

/// Strictly validate an SVG document as a static, self-contained icon:
/// - rejects oversized payloads, NUL bytes, non-UTF-8, XML entities outside the 5 predefined XML
///   entities, and CDATA
/// - parses XML tags and attribute boundaries properly so quoted attribute adjacency (`"onload=`)
///   or slash separators (`<svg/onload=`) cannot bypass event-handler blocking
/// - blocks `<script>`, `<foreignObject>`, `<animate*>`, `<set>`, external/data `<use>`,
///   `<style>@import`, CSS escapes, and unsafe URL schemes including `data:image/svg`.
pub fn validate_safe_svg(bytes: &[u8]) -> Result<(), VfsError> {
    if bytes.is_empty() || (bytes.len() as u64) > SafeImageBounds::ICON_DEFAULT.max_bytes {
        return Err(VfsError::InvalidInput(
            "SVG icon must be non-empty and within icon byte budget".into(),
        ));
    }
    if bytes.contains(&0) {
        return Err(VfsError::InvalidInput(
            "SVG icon cannot contain NUL bytes".into(),
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| VfsError::InvalidInput("SVG icon must be valid UTF-8".into()))?;
    validate_xml_entities(text)?;
    let lower_full = text.to_ascii_lowercase();
    if lower_full.contains("<script")
        || lower_full.contains("<foreignobject")
        || lower_full.contains("javascript:")
    {
        return Err(VfsError::InvalidInput(
            "SVG icon contains disallowed script or javascript: sequence".into(),
        ));
    }

    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut saw_root_svg = false;
    let mut root_closed = false;
    let mut in_style = false;
    let mut style_buf = String::new();

    while i < bytes.len() {
        if bytes[i] != b'<' {
            let next_lt = bytes[i..]
                .iter()
                .position(|&b| b == b'<')
                .map(|off| i + off)
                .unwrap_or(bytes.len());
            if in_style {
                style_buf.push_str(&text[i..next_lt]);
            }
            i = next_lt;
            continue;
        }

        // Comment: <!-- ... -->
        if text[i..].starts_with("<!--") {
            let Some(end_rel) = text[i + 4..].find("-->") else {
                return Err(VfsError::InvalidInput(
                    "SVG icon contains unclosed XML comment".into(),
                ));
            };
            i = i + 4 + end_rel + 3;
            continue;
        }

        // Processing instruction: <? ... ?>
        if text[i..].starts_with("<?") {
            let Some(end_rel) = text[i + 2..].find("?>") else {
                return Err(VfsError::InvalidInput(
                    "SVG icon contains unclosed processing instruction".into(),
                ));
            };
            let pi_body = text[i + 2..i + 2 + end_rel].trim();
            let pi_target = pi_body
                .split(|c: char| c.is_ascii_whitespace())
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if pi_target != "xml" {
                return Err(VfsError::InvalidInput(format!(
                    "SVG icon contains unsupported processing instruction '<?{pi_target}'"
                )));
            }
            i = i + 2 + end_rel + 2;
            continue;
        }

        // CDATA or declaration: <![CDATA[...]]>, <!DOCTYPE ...>, <!ENTITY ...>
        if text[i..].starts_with("<!") {
            let Some(end_rel) = text[i + 2..].find('>') else {
                return Err(VfsError::InvalidInput(
                    "SVG icon contains unclosed declaration".into(),
                ));
            };
            let decl = &text[i + 2..i + 2 + end_rel];
            let decl_lower = decl.to_ascii_lowercase();
            if decl_lower.starts_with("[cdata[")
                || decl_lower.contains("entity")
                || decl.contains('[')
                || !decl_lower.trim_start().starts_with("doctype")
                || decl_lower.contains("system")
                || decl_lower.contains("public")
            {
                return Err(VfsError::InvalidInput(
                    "SVG icon contains disallowed DTD, entity, or CDATA declaration".into(),
                ));
            }
            i = i + 2 + end_rel + 1;
            continue;
        }

        // Closing tag: </name>
        if text[i..].starts_with("</") {
            let Some(end_rel) = text[i + 2..].find('>') else {
                return Err(VfsError::InvalidInput(
                    "SVG icon contains unclosed closing tag".into(),
                ));
            };
            let close_name = text[i + 2..i + 2 + end_rel].trim().to_ascii_lowercase();
            let local = local_xml_name(&close_name);
            if local == "style" && in_style {
                validate_safe_css(&style_buf)?;
                style_buf.clear();
                in_style = false;
            }
            if local == "svg" {
                root_closed = true;
            }
            i = i + 2 + end_rel + 1;
            continue;
        }

        // Opening or self-closing tag: <name ...>
        i += 1; // skip '<'
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'>' | b'/' | b'<' | b'"' | b'\'' | b'=')
        {
            i += 1;
        }
        if i == name_start {
            return Err(VfsError::InvalidInput(
                "SVG icon contains malformed element tag".into(),
            ));
        }
        let tag_lower = text[name_start..i].to_ascii_lowercase();
        let tag_local = local_xml_name(&tag_lower);

        if !saw_root_svg {
            if tag_local != "svg" {
                return Err(VfsError::InvalidInput(
                    "SVG icon root element must be <svg>".into(),
                ));
            }
            saw_root_svg = true;
        }
        if FORBIDDEN_SVG_ELEMENTS.contains(&tag_local) {
            return Err(VfsError::InvalidInput(format!(
                "SVG icon contains disallowed element <{tag_local}>"
            )));
        }

        // Parse attributes strictly until '>' or '/>'
        let mut self_closing = false;
        loop {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                return Err(VfsError::InvalidInput(
                    "SVG icon contains unclosed start tag".into(),
                ));
            }
            if bytes[i] == b'>' {
                i += 1;
                break;
            }
            if bytes[i] == b'/' {
                if bytes.get(i + 1) == Some(&b'>') {
                    self_closing = true;
                    i += 2;
                    break;
                }
                // Treat stray '/' inside tag (e.g. `<svg/onload=...>`) as separator, then parse next attr.
                i += 1;
                continue;
            }

            let attr_start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'=' | b'/' | b'>' | b'<' | b'"' | b'\'')
            {
                i += 1;
            }
            if i == attr_start {
                return Err(VfsError::InvalidInput(
                    "SVG icon contains malformed attribute".into(),
                ));
            }
            let attr_lower = text[attr_start..i].to_ascii_lowercase();
            let attr_local = local_xml_name(&attr_lower);

            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let attr_val = if i < bytes.len() && bytes[i] == b'=' {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(VfsError::InvalidInput(
                        "SVG icon attribute missing value".into(),
                    ));
                }
                if matches!(bytes[i], b'"' | b'\'') {
                    let quote = bytes[i];
                    i += 1;
                    let val_start = i;
                    while i < bytes.len() && bytes[i] != quote {
                        if bytes[i] == b'<' {
                            return Err(VfsError::InvalidInput(
                                "SVG icon attribute value cannot contain '<'".into(),
                            ));
                        }
                        i += 1;
                    }
                    if i >= bytes.len() {
                        return Err(VfsError::InvalidInput(
                            "SVG icon contains unclosed attribute quote".into(),
                        ));
                    }
                    let v = &text[val_start..i];
                    i += 1; // closing quote; next attr may start immediately with no whitespace
                    v
                } else {
                    let val_start = i;
                    while i < bytes.len()
                        && !bytes[i].is_ascii_whitespace()
                        && !matches!(bytes[i], b'>' | b'/' | b'<')
                    {
                        i += 1;
                    }
                    &text[val_start..i]
                }
            } else {
                ""
            };

            if attr_lower.starts_with("on") || attr_local.starts_with("on") {
                return Err(VfsError::InvalidInput(format!(
                    "SVG icon cannot contain inline event handler '{attr_lower}'"
                )));
            }
            if attr_local == "style" {
                validate_safe_css(attr_val)?;
            } else if matches!(attr_local, "href" | "src" | "action" | "formaction") {
                validate_safe_url(attr_val, tag_local == "use")?;
            } else {
                validate_attr_value_refs(attr_val)?;
            }
        }

        if tag_local == "svg" && self_closing {
            root_closed = true;
        }
        if tag_local == "style" && !self_closing {
            in_style = true;
            style_buf.clear();
        }
    }

    if in_style {
        return Err(VfsError::InvalidInput(
            "SVG icon contains unclosed <style> tag".into(),
        ));
    }
    if !saw_root_svg {
        return Err(VfsError::InvalidInput(
            "SVG icon root element must be <svg>".into(),
        ));
    }
    if !root_closed {
        return Err(VfsError::InvalidInput(
            "SVG icon is missing closing <svg> tag".into(),
        ));
    }
    Ok(())
}

/// Authoritatively detect, sanitize, and return `(canonical_extension, mime, sanitized_bytes)`
/// for an icon (`svg`, `png`, `jpg`, `webp`, or `gif`).
/// Raster icons delegate directly to the shared privacy-sanitizing raster validator in `media.rs`
/// (magic bytes win over lying extensions, EXIF/metadata stripped, 4D pixel/frame bounds enforced);
/// SVG icons are validated against active scripting, XML entity bombs, CSS imports, and external URLs.
pub fn validate_and_sanitize_icon(
    file_name: &str,
    bytes: &[u8],
) -> Result<(&'static str, &'static str, Vec<u8>), VfsError> {
    if bytes.is_empty() {
        return Err(VfsError::InvalidInput("icon cannot be empty".into()));
    }
    if let Ok(sanitized) = sanitize_raster(bytes, SafeImageBounds::ICON_DEFAULT) {
        return Ok((
            sanitized.mime.extension(),
            sanitized.mime.as_str(),
            sanitized.bytes,
        ));
    }
    let ext = super::content_type::normalize_extension(file_name);
    let looks_like_svg = ext == ".svg"
        || std::str::from_utf8(bytes)
            .ok()
            .is_some_and(|s| skip_svg_prolog(s).to_ascii_lowercase().starts_with("<svg"));
    if !looks_like_svg {
        return Err(VfsError::InvalidInput(
            "icon must be a valid SVG, PNG, JPEG, WebP, or GIF image".into(),
        ));
    }
    validate_safe_svg(bytes)?;
    Ok(("svg", "image/svg+xml", bytes.to_vec()))
}

/// Authoritatively detect, sanitize, and encode an icon (`svg`, `png`, `jpg`, `webp`, or `gif`)
/// into `(canonical_extension, isolated_data_url)`.
pub fn validate_and_encode_icon(
    file_name: &str,
    bytes: &[u8],
) -> Result<(&'static str, String), VfsError> {
    let (ext, mime, sanitized) = validate_and_sanitize_icon(file_name, bytes)?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&sanitized);
    Ok((ext, format!("data:{mime};base64,{b64}")))
}

/// Authoritatively detect, sanitize, and encode a Space icon (`svg`, `png`, `jpg`, `webp`, or `gif`)
/// into `(canonical_extension, isolated_data_url)`.
pub fn validate_and_encode_space_icon(
    file_name: &str,
    bytes: &[u8],
) -> Result<(&'static str, String), VfsError> {
    validate_and_encode_icon(file_name, bytes)
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum CachedSpaceIconState {
    Unconfigured,
    InvalidIcon {
        icon_path: VfsPath,
        icon_resource_hex: Option<String>,
        icon_version_hex: Option<String>,
    },
    Valid {
        icon_path: VfsPath,
        icon_resource_hex: Option<String>,
        icon_version_hex: Option<String>,
        data_url: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CachedSpaceIcon {
    manifest_resource_hex: Option<String>,
    manifest_version_hex: Option<String>,
    state: CachedSpaceIconState,
}

impl CachedSpaceIcon {
    fn data_url(&self) -> Option<String> {
        match &self.state {
            CachedSpaceIconState::Valid { data_url, .. } => Some(data_url.clone()),
            CachedSpaceIconState::Unconfigured | CachedSpaceIconState::InvalidIcon { .. } => None,
        }
    }
}

/// Node-scoped in-memory version cache for `/space/etc/space.json` resolved icons
/// so repeated `list_spaces` calls avoid re-reading or re-encoding unchanged image blobs.
#[derive(Default)]
pub struct SpaceIconCache {
    entries: Mutex<BTreeMap<SpaceId, CachedSpaceIcon>>,
}

impl SpaceIconCache {
    pub fn invalidate(&self, space: SpaceId) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.remove(&space);
        }
    }

    fn get(&self, space: SpaceId) -> Option<CachedSpaceIcon> {
        self.entries
            .lock()
            .ok()
            .and_then(|guard| guard.get(&space).cloned())
    }

    fn insert(&self, space: SpaceId, entry: CachedSpaceIcon) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.insert(space, entry);
        }
    }
}

async fn ensure_space_dir(backend: &dyn VfsBackend, path: &VfsPath) -> Result<(), VfsError> {
    match backend
        .mkdir_with_policy(path, VfsWritePolicy::ManagersOnly)
        .await
    {
        Ok(()) | Err(VfsError::AlreadyExists) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Resolve and validate a Space's configured icon via `/space/etc/space.json`.
/// Returns `None` smoothly when unconfigured, missing synced blobs, or malformed.
pub async fn resolve_space_icon_data_url(
    space: SpaceId,
    backend: &dyn VfsBackend,
    cache: &SpaceIconCache,
) -> Option<String> {
    let manifest_path = VfsPath::parse(SPACE_MANIFEST_PATH).ok()?;
    let manifest_stat = match backend.stat(&manifest_path).await {
        Ok(st) => st,
        Err(VfsError::NotFound) => {
            cache.invalidate(space);
            return None;
        }
        Err(_) => {
            return cache.get(space).and_then(|c| c.data_url());
        }
    };
    if manifest_stat.kind != VfsNodeKind::File {
        cache.invalidate(space);
        return None;
    }

    if let (Some(cached), Some(_cur_m_ver)) = (cache.get(space), manifest_stat.version_hex.as_ref())
        && cached.manifest_resource_hex == manifest_stat.resource_hex
        && cached.manifest_version_hex == manifest_stat.version_hex
    {
        match &cached.state {
            CachedSpaceIconState::Unconfigured => return None,
            CachedSpaceIconState::InvalidIcon {
                icon_path,
                icon_resource_hex,
                icon_version_hex,
            } => {
                if icon_version_hex.is_some()
                    && let Ok(icon_stat) = backend.stat(icon_path).await
                    && icon_stat.kind == VfsNodeKind::File
                    && icon_stat.resource_hex == *icon_resource_hex
                    && icon_stat.version_hex == *icon_version_hex
                {
                    return None;
                }
            }
            CachedSpaceIconState::Valid {
                icon_path,
                icon_resource_hex,
                icon_version_hex,
                data_url,
            } => {
                if icon_version_hex.is_some()
                    && let Ok(icon_stat) = backend.stat(icon_path).await
                    && icon_stat.kind == VfsNodeKind::File
                    && icon_stat.resource_hex == *icon_resource_hex
                    && icon_stat.version_hex == *icon_version_hex
                {
                    return Some(data_url.clone());
                }
            }
        }
    }

    let manifest_bytes = match backend.read(&manifest_path).await {
        Ok(b) => b,
        Err(VfsError::NotFound) => {
            cache.invalidate(space);
            return None;
        }
        Err(_) => return None,
    };
    let Ok(manifest) = SpaceManifest::parse_validated(&manifest_bytes) else {
        cache.insert(
            space,
            CachedSpaceIcon {
                manifest_resource_hex: manifest_stat.resource_hex,
                manifest_version_hex: manifest_stat.version_hex,
                state: CachedSpaceIconState::Unconfigured,
            },
        );
        return None;
    };

    let Some(ref raw_icon_ref) = manifest.icon else {
        cache.insert(
            space,
            CachedSpaceIcon {
                manifest_resource_hex: manifest_stat.resource_hex,
                manifest_version_hex: manifest_stat.version_hex,
                state: CachedSpaceIconState::Unconfigured,
            },
        );
        return None;
    };
    let Some(icon_path) = resolve_space_icon_path(raw_icon_ref) else {
        cache.insert(
            space,
            CachedSpaceIcon {
                manifest_resource_hex: manifest_stat.resource_hex,
                manifest_version_hex: manifest_stat.version_hex,
                state: CachedSpaceIconState::Unconfigured,
            },
        );
        return None;
    };

    let Ok(icon_stat) = backend.stat(&icon_path).await else {
        return None;
    };
    if icon_stat.kind != VfsNodeKind::File {
        cache.insert(
            space,
            CachedSpaceIcon {
                manifest_resource_hex: manifest_stat.resource_hex,
                manifest_version_hex: manifest_stat.version_hex,
                state: CachedSpaceIconState::InvalidIcon {
                    icon_path,
                    icon_resource_hex: icon_stat.resource_hex,
                    icon_version_hex: icon_stat.version_hex,
                },
            },
        );
        return None;
    }

    let Ok(icon_bytes) = backend.read(&icon_path).await else {
        return None;
    };
    let file_name = icon_path.file_name().unwrap_or_default();
    let encoded = validate_and_encode_space_icon(file_name, &icon_bytes)
        .ok()
        .map(|(_, url)| url);

    let state = match encoded.clone() {
        Some(data_url) => CachedSpaceIconState::Valid {
            icon_path,
            icon_resource_hex: icon_stat.resource_hex,
            icon_version_hex: icon_stat.version_hex,
            data_url,
        },
        None => CachedSpaceIconState::InvalidIcon {
            icon_path,
            icon_resource_hex: icon_stat.resource_hex,
            icon_version_hex: icon_stat.version_hex,
        },
    };
    cache.insert(
        space,
        CachedSpaceIcon {
            manifest_resource_hex: manifest_stat.resource_hex,
            manifest_version_hex: manifest_stat.version_hex,
            state,
        },
    );
    encoded
}

/// Read the Space display name from `/.meta/info.json` (`ManagersOnly`).
pub async fn read_space_name(backend: &dyn VfsBackend) -> Result<Option<String>, VfsError> {
    let manifest_path = VfsPath::parse(SPACE_MANIFEST_PATH)?;
    let bytes = match backend.read(&manifest_path).await {
        Ok(b) => b,
        Err(VfsError::NotFound) => return Ok(None),
        Err(err) => return Err(err),
    };
    let manifest = SpaceManifest::parse_validated(&bytes)?;
    Ok(manifest.name)
}

/// Update the Space display name inside `/.meta/info.json` (`ManagersOnly`), preserving `icon`
/// and `extra` while failing closed on `VersionTooNew`.
pub async fn set_space_name(
    space: SpaceId,
    backend: &dyn VfsBackend,
    cache: &SpaceIconCache,
    name: &SpaceName,
) -> Result<(), VfsError> {
    let manifest_path = VfsPath::parse(SPACE_MANIFEST_PATH)?;
    let mut manifest = match backend.read(&manifest_path).await {
        Ok(existing) => match SpaceManifest::parse_validated(&existing) {
            Ok(doc) => doc,
            Err(err @ VfsError::VersionTooNew { .. }) => return Err(err),
            Err(_) => SpaceManifest::default(),
        },
        Err(VfsError::NotFound) => SpaceManifest::default(),
        Err(err) => return Err(err),
    };
    ensure_space_dir(backend, &VfsPath::parse(SPACE_ICONS_DIR)?).await?;
    manifest.name = Some(name.as_str().to_owned());
    let manifest_bytes = manifest.to_pretty_bytes()?;
    let _ = backend
        .write_with_policy(
            &manifest_path,
            &manifest_bytes,
            VfsWritePolicy::ManagersOnly,
        )
        .await?;
    cache.invalidate(space);
    Ok(())
}

/// Write a validated Space icon into `/.meta/icon.<ext>` and update
/// `/.meta/info.json` (`schema_version = 1`), cleaning up any stale managed icon file.
pub async fn set_space_icon(
    space: SpaceId,
    backend: &dyn VfsBackend,
    cache: &SpaceIconCache,
    file_name: &str,
    bytes: &[u8],
) -> Result<String, VfsError> {
    let (ext, mime, sanitized_bytes) = validate_and_sanitize_icon(file_name, bytes)?;
    let data_url = format!(
        "data:{mime};base64,{}",
        base64::engine::general_purpose::STANDARD.encode(&sanitized_bytes)
    );
    let manifest_path = VfsPath::parse(SPACE_MANIFEST_PATH)?;
    let target_rel = VfsPath::parse(&format!("{SPACE_ICONS_DIR}/icon.{ext}"))?;

    let mut manifest = match backend.read(&manifest_path).await {
        Ok(existing) => match SpaceManifest::parse_validated(&existing) {
            Ok(doc) => doc,
            Err(err @ VfsError::VersionTooNew { .. }) => return Err(err),
            Err(_) => SpaceManifest::default(),
        },
        Err(VfsError::NotFound) => SpaceManifest::default(),
        Err(err) => return Err(err),
    };
    let previous_managed = manifest
        .icon
        .as_deref()
        .and_then(resolve_space_icon_path)
        .filter(|prev| *prev != target_rel && is_managed_icon_path(prev));

    ensure_space_dir(backend, &VfsPath::parse(SPACE_ICONS_DIR)?).await?;

    let _ = backend
        .write_with_policy(&target_rel, &sanitized_bytes, VfsWritePolicy::ManagersOnly)
        .await?;

    manifest.icon = Some(target_rel.as_str().to_owned());
    let manifest_bytes = manifest.to_pretty_bytes()?;
    let _ = backend
        .write_with_policy(
            &manifest_path,
            &manifest_bytes,
            VfsWritePolicy::ManagersOnly,
        )
        .await?;

    if let Some(old_path) = previous_managed {
        match backend.remove(&old_path).await {
            Ok(()) | Err(VfsError::NotFound) => {}
            Err(err) => return Err(err),
        }
    }

    cache.invalidate(space);
    let _ = resolve_space_icon_data_url(space, backend, cache).await;
    Ok(data_url)
}

/// Clear the Space's configured icon from `/.meta/info.json` and remove any
/// managed icon file under `/.meta/icon.<ext>`.
pub async fn clear_space_icon(
    space: SpaceId,
    backend: &dyn VfsBackend,
    cache: &SpaceIconCache,
) -> Result<(), VfsError> {
    let manifest_path = VfsPath::parse(SPACE_MANIFEST_PATH)?;
    let raw = match backend.read(&manifest_path).await {
        Ok(bytes) => bytes,
        Err(VfsError::NotFound) => {
            cache.invalidate(space);
            return Ok(());
        }
        Err(err) => return Err(err),
    };

    let mut manifest = match SpaceManifest::parse_validated(&raw) {
        Ok(doc) => doc,
        Err(err @ VfsError::VersionTooNew { .. }) => return Err(err),
        Err(_) => {
            match backend.remove(&manifest_path).await {
                Ok(()) | Err(VfsError::NotFound) => {}
                Err(err) => return Err(err),
            }
            cache.invalidate(space);
            return Ok(());
        }
    };

    let managed_icon = manifest
        .icon
        .take()
        .as_deref()
        .and_then(resolve_space_icon_path)
        .filter(is_managed_icon_path);

    if manifest.name.is_none() && manifest.extra.is_empty() {
        match backend.remove(&manifest_path).await {
            Ok(()) | Err(VfsError::NotFound) => {}
            Err(err) => return Err(err),
        }
    } else {
        let updated = manifest.to_pretty_bytes()?;
        backend.write(&manifest_path, &updated).await?;
    }

    if let Some(icon_path) = managed_icon {
        match backend.remove(&icon_path).await {
            Ok(()) | Err(VfsError::NotFound) => {}
            Err(err) => return Err(err),
        }
    }

    cache.invalidate(space);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL_PNG: &[u8] = &[
        137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 2, 0, 0, 0, 2, 8, 2,
        0, 0, 0, 253, 212, 154, 115, 0, 0, 0, 22, 73, 68, 65, 84, 120, 156, 99, 52, 116, 189, 196,
        192, 192, 192, 196, 192, 192, 192, 192, 192, 0, 0, 14, 233, 1, 76, 112, 3, 202, 214, 0, 0,
        0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
    ];
    const MINIMAL_WEBP: &[u8] = &[
        82, 73, 70, 70, 30, 0, 0, 0, 87, 69, 66, 80, 86, 80, 56, 76, 17, 0, 0, 0, 47, 1, 64, 0, 0,
        7, 208, 162, 198, 84, 186, 255, 129, 136, 232, 127, 0, 0,
    ];
    const MINIMAL_GIF: &[u8] = &[
        71, 73, 70, 56, 55, 97, 2, 0, 2, 0, 129, 0, 0, 0, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 44, 0,
        0, 0, 0, 2, 0, 2, 0, 0, 8, 6, 0, 1, 8, 4, 16, 16, 0, 59,
    ];
    const MINIMAL_JPEG: &[u8] = &[
        255, 216, 255, 224, 0, 16, 74, 70, 73, 70, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 255, 219, 0, 67,
        0, 5, 3, 4, 4, 4, 3, 5, 4, 4, 4, 5, 5, 5, 6, 7, 12, 8, 7, 7, 7, 7, 15, 11, 11, 9, 12, 17,
        15, 18, 18, 17, 15, 17, 17, 19, 22, 28, 23, 19, 20, 26, 21, 17, 17, 24, 33, 24, 26, 29, 29,
        31, 31, 31, 19, 23, 34, 36, 34, 30, 36, 28, 30, 31, 30, 255, 219, 0, 67, 1, 5, 5, 5, 7, 6,
        7, 14, 8, 8, 14, 30, 20, 17, 20, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
        30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
        30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 255, 192, 0, 17, 8, 0, 2, 0, 2, 3, 1,
        34, 0, 2, 17, 1, 3, 17, 1, 255, 196, 0, 31, 0, 0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0,
        0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 255, 196, 0, 181, 16, 0, 2, 1, 3, 3, 2, 4, 3, 5,
        5, 4, 4, 0, 0, 1, 125, 1, 2, 3, 0, 4, 17, 5, 18, 33, 49, 65, 6, 19, 81, 97, 7, 34, 113, 20,
        50, 129, 145, 161, 8, 35, 66, 177, 193, 21, 82, 209, 240, 36, 51, 98, 114, 130, 9, 10, 22,
        23, 24, 25, 26, 37, 38, 39, 40, 41, 42, 52, 53, 54, 55, 56, 57, 58, 67, 68, 69, 70, 71, 72,
        73, 74, 83, 84, 85, 86, 87, 88, 89, 90, 99, 100, 101, 102, 103, 104, 105, 106, 115, 116,
        117, 118, 119, 120, 121, 122, 131, 132, 133, 134, 135, 136, 137, 138, 146, 147, 148, 149,
        150, 151, 152, 153, 154, 162, 163, 164, 165, 166, 167, 168, 169, 170, 178, 179, 180, 181,
        182, 183, 184, 185, 186, 194, 195, 196, 197, 198, 199, 200, 201, 202, 210, 211, 212, 213,
        214, 215, 216, 217, 218, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 241, 242, 243,
        244, 245, 246, 247, 248, 249, 250, 255, 196, 0, 31, 1, 0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0,
        0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 255, 196, 0, 181, 17, 0, 2, 1, 2, 4, 4,
        3, 4, 7, 5, 4, 4, 0, 1, 2, 119, 0, 1, 2, 3, 17, 4, 5, 33, 49, 6, 18, 65, 81, 7, 97, 113,
        19, 34, 50, 129, 8, 20, 66, 145, 161, 177, 193, 9, 35, 51, 82, 240, 21, 98, 114, 209, 10,
        22, 36, 52, 225, 37, 241, 23, 24, 25, 26, 38, 39, 40, 41, 42, 53, 54, 55, 56, 57, 58, 67,
        68, 69, 70, 71, 72, 73, 74, 83, 84, 85, 86, 87, 88, 89, 90, 99, 100, 101, 102, 103, 104,
        105, 106, 115, 116, 117, 118, 119, 120, 121, 122, 130, 131, 132, 133, 134, 135, 136, 137,
        138, 146, 147, 148, 149, 150, 151, 152, 153, 154, 162, 163, 164, 165, 166, 167, 168, 169,
        170, 178, 179, 180, 181, 182, 183, 184, 185, 186, 194, 195, 196, 197, 198, 199, 200, 201,
        202, 210, 211, 212, 213, 214, 215, 216, 217, 218, 226, 227, 228, 229, 230, 231, 232, 233,
        234, 242, 243, 244, 245, 246, 247, 248, 249, 250, 255, 218, 0, 12, 3, 1, 0, 2, 17, 3, 17,
        0, 63, 0, 242, 202, 40, 162, 191, 58, 63, 178, 207, 255, 217,
    ];

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn validates_magic_bytes_and_sanitizes_svg_strictly() {
        let safe_svg = br##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 24 24">
  <defs><linearGradient id="g"><stop offset="0" stop-color="#3145D2"/></linearGradient></defs>
  <rect width="24" height="24" fill="url(#g)" />
</svg>"##;
        let (ext, svg_url) = validate_and_encode_space_icon("distro.svg", safe_svg).unwrap();
        assert_eq!(ext, "svg");
        assert!(svg_url.starts_with("data:image/svg+xml;base64,"));

        // Magic bytes win over lying extension across PNG, JPEG, WebP, and GIF.
        let (png_ext, png_url) = validate_and_encode_space_icon("logo.jpg", MINIMAL_PNG).unwrap();
        assert_eq!(png_ext, "png");
        assert!(png_url.starts_with("data:image/png;base64,"));

        let (jpg_ext, jpg_url) =
            validate_and_encode_space_icon("photo.jpeg", MINIMAL_JPEG).unwrap();
        assert_eq!(jpg_ext, "jpg");
        assert!(jpg_url.starts_with("data:image/jpeg;base64,"));

        let (webp_ext, webp_url) =
            validate_and_encode_space_icon("badge.webp", MINIMAL_WEBP).unwrap();
        assert_eq!(webp_ext, "webp");
        assert!(webp_url.starts_with("data:image/webp;base64,"));

        let (gif_ext, gif_url) = validate_and_encode_space_icon("anim.gif", MINIMAL_GIF).unwrap();
        assert_eq!(gif_ext, "gif");
        assert!(gif_url.starts_with("data:image/gif;base64,"));

        assert!(validate_and_encode_space_icon("empty.png", &[]).is_err());
        assert!(validate_and_encode_space_icon("junk.bin", b"not an image").is_err());
        assert!(
            validate_and_encode_space_icon(
                "evil.svg",
                br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#
            )
            .is_err()
        );
        assert!(
            validate_and_encode_space_icon(
                "evil2.svg",
                br#"<svg onload="alert(1)" viewBox="0 0 1 1"/>"#
            )
            .is_err()
        );
        assert!(
            validate_and_encode_space_icon(
                "evil3.svg",
                br#"<svg><a href="https://evil.example/x"><rect/></a></svg>"#
            )
            .is_err()
        );
        assert!(
            validate_and_encode_space_icon(
                "evil4.svg",
                br#"<svg><foreignObject><body/></foreignObject></svg>"#
            )
            .is_err()
        );

        let adversarial_svgs: &[&[u8]] = &[
            br#"<svg id="x"onload="alert(1)"/>"#,
            br#"<svg id='x'onload='alert(1)'/>"#,
            br#"<svg/onload="alert(1)"/>"#,
            br#"<svg xmlns:s="http://www.w3.org/2000/svg"><s:script>alert(1)</s:script></svg>"#,
            br#"<svg><animate attributeName="href" to="javascript:alert(1)"/></svg>"#,
            br#"<svg><set attributeName="onbegin" to="alert(1)"/></svg>"#,
            br#"<svg><a href="&#106;avascript:alert(1)"><rect/></a></svg>"#,
            br#"<svg><title>&custom;</title></svg>"#,
            br#"<svg><image href="data:image/svg+xml;base64,PHN2Zy8+"/></svg>"#,
            br#"<svg><use href="https://evil.example/sprite.svg#x"/></svg>"#,
            br#"<svg><use xlink:href="data:image/svg+xml,<svg id='x'/>"/></svg>"#,
            br#"<svg><use href="local.svg#x"/></svg>"#,
            br#"<svg><style>@import url("https://evil.example/a.css");</style></svg>"#,
            br#"<svg><style>/*c*/@import "x.css";</style></svg>"#,
            br#"<svg><style>@\69mport "x.css";</style></svg>"#,
            br#"<svg style="background:url(data:image/svg+xml;base64,PHN2Zy8+)"/>"#,
            br#"<svg><style><![CDATA[@import url(https://evil.example);]]></style></svg>"#,
        ];
        for payload in adversarial_svgs {
            assert!(
                validate_and_encode_icon("evil.svg", payload).is_err(),
                "adversarial SVG must be rejected: {}",
                String::from_utf8_lossy(payload)
            );
        }

        let safe_with_use = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16">
  <title>A &amp; B &lt;C&gt; &quot;D&quot; &apos;E&apos;</title>
  <defs><circle id="dot" cx="8" cy="8" r="4"/></defs>
  <use href="#dot"/>
</svg>"##;
        assert!(validate_and_encode_icon("safe.svg", safe_with_use).is_ok());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn resolves_space_icon_paths_and_rejects_traversal() {
        assert_eq!(
            resolve_space_icon_path("/.meta/icon.svg").unwrap().as_str(),
            "/.meta/icon.svg"
        );
        assert_eq!(
            resolve_space_icon_path(".meta/arch.png").unwrap().as_str(),
            "/.meta/arch.png"
        );
        assert!(resolve_space_icon_path("").is_none());
        assert!(resolve_space_icon_path("/.meta").is_none());
        assert!(resolve_space_icon_path("/.meta/info.json").is_none());
        assert!(resolve_space_icon_path("/.meta/members/profiles").is_none());
        assert!(resolve_space_icon_path("/share/icons/logo.svg").is_none());
        assert!(resolve_space_icon_path("/etc/space.json").is_none());
        assert!(resolve_space_icon_path("/.meta/../data/passwd").is_none());
        assert!(resolve_space_icon_path("../secret.png").is_none());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn manifest_roundtrip_preserves_extra_cleans_stale_managed_icon_and_tracks_cache() {
        let mem = space_vfs::MemoryBackend::new();
        let cache = SpaceIconCache::default();
        let space = SpaceId::from_bytes([0x44; 32]);

        assert_eq!(resolve_space_icon_data_url(space, &mem, &cache).await, None);
        assert_eq!(read_space_name(&mem).await.unwrap(), None);

        mem.mkdir_with_policy(
            &VfsPath::parse(SPACE_ICONS_DIR).unwrap(),
            VfsWritePolicy::ManagersOnly,
        )
        .await
        .unwrap();
        mem.write_with_policy(
            &VfsPath::parse(SPACE_MANIFEST_PATH).unwrap(),
            br#"{"schema_version":1,"name":"Arch Studio","description":"Arch collab","theme":"cobalt"}"#,
            VfsWritePolicy::ManagersOnly,
        )
        .await
        .unwrap();
        assert_eq!(
            read_space_name(&mem).await.unwrap().as_deref(),
            Some("Arch Studio")
        );

        let svg = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><circle cx="4" cy="4" r="4"/></svg>"#;
        let svg_url = set_space_icon(space, &mem, &cache, "distro.svg", svg)
            .await
            .unwrap();
        assert_eq!(
            resolve_space_icon_data_url(space, &mem, &cache).await,
            Some(svg_url.clone())
        );

        let manifest_raw = mem
            .read(&VfsPath::parse(SPACE_MANIFEST_PATH).unwrap())
            .await
            .unwrap();
        let manifest = SpaceManifest::parse_validated(&manifest_raw).unwrap();
        assert_eq!(manifest.name.as_deref(), Some("Arch Studio"));
        assert_eq!(manifest.icon.as_deref(), Some("/.meta/icon.svg"));
        assert_eq!(
            manifest.extra.get("description").and_then(|v| v.as_str()),
            Some("Arch collab")
        );

        let png_url = set_space_icon(space, &mem, &cache, "badge.png", MINIMAL_PNG)
            .await
            .unwrap();
        assert_ne!(png_url, svg_url);
        assert!(
            mem.stat(&VfsPath::parse("/.meta/icon.svg").unwrap())
                .await
                .is_err()
        );
        assert_eq!(
            resolve_space_icon_data_url(space, &mem, &cache).await,
            Some(png_url)
        );

        set_space_name(
            space,
            &mem,
            &cache,
            &SpaceName::parse("Design Lab").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            read_space_name(&mem).await.unwrap().as_deref(),
            Some("Design Lab")
        );

        clear_space_icon(space, &mem, &cache).await.unwrap();
        assert_eq!(resolve_space_icon_data_url(space, &mem, &cache).await, None);
        assert!(
            mem.stat(&VfsPath::parse("/.meta/icon.png").unwrap())
                .await
                .is_err()
        );
        let after_clear = SpaceManifest::parse_validated(
            &mem.read(&VfsPath::parse(SPACE_MANIFEST_PATH).unwrap())
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(after_clear.name.as_deref(), Some("Design Lab"));
        assert_eq!(after_clear.icon, None);
        assert_eq!(
            after_clear.extra.get("theme").and_then(|v| v.as_str()),
            Some("cobalt")
        );

        mem.write(
            &VfsPath::parse(SPACE_MANIFEST_PATH).unwrap(),
            br#"{"schema_version":1,"icon":"/.meta/custom.jpg"}"#,
        )
        .await
        .unwrap();
        mem.write(&VfsPath::parse("/.meta/custom.jpg").unwrap(), MINIMAL_JPEG)
            .await
            .unwrap();
        assert!(
            resolve_space_icon_data_url(space, &mem, &cache)
                .await
                .is_some()
        );
        clear_space_icon(space, &mem, &cache).await.unwrap();
        assert!(
            mem.stat(&VfsPath::parse(SPACE_MANIFEST_PATH).unwrap())
                .await
                .is_err()
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn svg_sanitizer_handles_multibyte_utf8_in_attributes_and_css_without_panicking() {
        let valid_utf8_svg = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><title>中文图标🔥</title><style>/* 注释：蓝色 */ .icon { fill: #3366ff; }</style><rect data-label="你好世界" width="24" height="24" class="icon"/></svg>"#;
        assert!(validate_safe_svg(valid_utf8_svg.as_bytes()).is_ok());

        let evil_utf8_css = r#"<svg xmlns="http://www.w3.org/2000/svg"><rect style="/* 你好 */ background: url(javascript:alert(1))"/></svg>"#;
        assert!(validate_safe_svg(evil_utf8_css.as_bytes()).is_err());

        let evil_utf8_attr = r#"<svg xmlns="http://www.w3.org/2000/svg"><rect data-x="中文" fill="url(https://evil.example/a.svg)"/></svg>"#;
        assert!(validate_safe_svg(evil_utf8_attr.as_bytes()).is_err());
    }

    #[tokio::test]
    async fn space_manifest_v2_refuses_overwrite_or_deletion_on_icon_mutation() {
        use std::num::NonZeroU64;

        let backend = space_vfs::MemoryBackend::new();
        let meta = VfsPath::parse(SPACE_ICONS_DIR).unwrap();
        backend.mkdir(&meta).await.unwrap();
        let manifest_path = VfsPath::parse(SPACE_MANIFEST_PATH).unwrap();
        let v2_bytes = br#"{"schema_version":2,"futureField":"keep-me"}"#;
        backend.write(&manifest_path, v2_bytes).await.unwrap();

        let cache = SpaceIconCache::default();
        let space = SpaceId::from_bytes([0x99; 32]);
        let valid_svg = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6"/></svg>"#;

        let set_err = set_space_icon(space, &backend, &cache, "logo.svg", valid_svg)
            .await
            .expect_err("set_space_icon must refuse v2 manifest");
        assert_eq!(
            set_err,
            VfsError::VersionTooNew {
                found: Some(NonZeroU64::new(2).unwrap()),
                supported: NonZeroU64::MIN,
            }
        );

        let clear_err = clear_space_icon(space, &backend, &cache)
            .await
            .expect_err("clear_space_icon must refuse v2 manifest");
        assert_eq!(
            clear_err,
            VfsError::VersionTooNew {
                found: Some(NonZeroU64::new(2).unwrap()),
                supported: NonZeroU64::MIN,
            }
        );

        assert_eq!(backend.read(&manifest_path).await.unwrap(), v2_bytes);
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod proptest_svg_adversarial {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(128))]

            #[test]
            fn proptest_svg_sanitizer_never_panics_on_arbitrary_bytes_or_utf8(
                raw in proptest::collection::vec(any::<u8>(), 0..512)
            ) {
                let _ = validate_safe_svg(&raw);
                let _ = validate_and_encode_icon("icon.svg", &raw);
                let _ = SpaceManifest::parse_validated(&raw);
            }

            #[test]
            fn proptest_svg_sanitizer_always_rejects_active_content_vectors(
                prefix_ws in "[ \t\r\n]{0,4}",
                unicode_noise in "[a-zA-Z0-9中文🔥]{0,16}",
                vector_idx in 0_usize..14,
            ) {
                let payload = match vector_idx {
                    0 => format!("{prefix_ws}<svg><script>alert(1)</script></svg>"),
                    1 => format!("{prefix_ws}<svg><svg:script>alert(1)</svg:script></svg>"),
                    2 => format!("{prefix_ws}<svg><foreignObject><div>{unicode_noise}</div></foreignObject></svg>"),
                    3 => format!("{prefix_ws}<svg/onload=alert(1)></svg>"),
                    4 => format!("{prefix_ws}<svg data-u=\"{unicode_noise}\" onClick=\"alert(1)\"></svg>"),
                    5 => format!("{prefix_ws}<svg><a xlink:href=\"javascript:alert(1)\">x</a></svg>"),
                    6 => format!("{prefix_ws}<svg><use href=\"https://evil.test/x.svg#a\"/></svg>"),
                    7 => format!("{prefix_ws}<svg><image href=\"data:image/svg+xml;base64,PHN2Zz4=\"/></svg>"),
                    8 => format!("{prefix_ws}<svg><style>/* {unicode_noise} */ @import url(https://evil.test/a.css);</style></svg>"),
                    9 => format!("{prefix_ws}<svg><style>.a{{background:u\\72l(https://evil.test)}}</style></svg>"),
                    10 => format!("{prefix_ws}<svg><rect style=\"/* {unicode_noise} */ fill: url(javascript:x)\"/></svg>"),
                    11 => format!("{prefix_ws}<svg><![CDATA[<script>alert(1)</script>]]></svg>"),
                    12 => format!("{prefix_ws}<svg><a href=\"&#x6a;avascript:alert(1)\">x</a></svg>"),
                    _ => format!("{prefix_ws}<!DOCTYPE svg [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><svg>&xxe;</svg>"),
                };
                prop_assert!(
                    validate_safe_svg(payload.as_bytes()).is_err(),
                    "active SVG vector unexpectedly accepted: {payload}"
                );
            }
        }
    }
}
