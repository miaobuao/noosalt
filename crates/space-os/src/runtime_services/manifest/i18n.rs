use std::collections::BTreeMap;

use space_vfs::VfsError;

/// Canonical locale map for all user-facing manifest strings (`Record<Bcp47Locale, string>`).
/// Strictly non-empty with validated BCP-47 keys and non-empty trimmed values.
pub type LocalizedText = BTreeMap<String, String>;

const MAX_LOCALIZED_TEXT_LEN: usize = 512;
const MAX_BCP47_TAG_LEN: usize = 35;
const MAX_HOST_ASSET_SLOT_LEN: usize = 64;

/// Validates and canonically formats a BCP-47 locale tag (`en`, `zh`, `zh-CN`, `zh-Hans`, etc.).
pub fn canonicalize_bcp47_tag(raw: &str) -> Result<String, VfsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw || trimmed.len() > MAX_BCP47_TAG_LEN {
        return Err(VfsError::InvalidInput(format!(
            "invalid BCP-47 locale key '{raw}'"
        )));
    }
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.is_empty() || parts.len() > 4 {
        return Err(VfsError::InvalidInput(format!(
            "invalid BCP-47 locale key '{raw}'"
        )));
    }
    let primary = parts[0];
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(VfsError::InvalidInput(format!(
            "invalid BCP-47 primary language subtag '{primary}' in '{raw}'"
        )));
    }
    let mut normalized = Vec::with_capacity(parts.len());
    normalized.push(primary.to_ascii_lowercase());
    for (idx, sub) in parts.iter().enumerate().skip(1) {
        if sub.is_empty() || sub.len() > 8 || !sub.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(VfsError::InvalidInput(format!(
                "invalid BCP-47 subtag '{sub}' in '{raw}'"
            )));
        }
        if idx == 1 && sub.len() == 4 && sub.bytes().all(|b| b.is_ascii_alphabetic()) {
            let mut chars = sub.chars();
            let mut title = String::with_capacity(4);
            if let Some(first) = chars.next() {
                title.push(first.to_ascii_uppercase());
                for ch in chars {
                    title.push(ch.to_ascii_lowercase());
                }
            }
            normalized.push(title);
        } else if sub.len() == 2 && sub.bytes().all(|b| b.is_ascii_alphabetic()) {
            normalized.push(sub.to_ascii_uppercase());
        } else {
            normalized.push(sub.to_ascii_lowercase());
        }
    }
    Ok(normalized.join("-"))
}

pub fn validate_and_normalize_localized_text(
    raw: LocalizedText,
    field_name: &str,
) -> Result<LocalizedText, VfsError> {
    if raw.is_empty() {
        return Err(VfsError::InvalidInput(format!(
            "{field_name} must be a non-empty locale map"
        )));
    }
    let mut normalized = LocalizedText::new();
    for (raw_key, raw_val) in raw {
        let key = canonicalize_bcp47_tag(&raw_key)?;
        let val = raw_val.trim();
        if val.is_empty() || val.len() > MAX_LOCALIZED_TEXT_LEN {
            return Err(VfsError::InvalidInput(format!(
                "{field_name}.{key} must be 1..={MAX_LOCALIZED_TEXT_LEN} non-empty characters"
            )));
        }
        if val.bytes().any(|b| (b < 0x20 && b != b'\n') || b == 0x7f) {
            return Err(VfsError::InvalidInput(format!(
                "{field_name}.{key} contains disallowed control characters"
            )));
        }
        if normalized.insert(key.clone(), val.to_owned()).is_some() {
            return Err(VfsError::InvalidInput(format!(
                "{field_name} contains duplicate locale key '{key}'"
            )));
        }
    }
    Ok(normalized)
}

/// Deterministically resolves a `LocalizedText` map for the requested BCP-47 locale:
/// exact match -> progressively drop trailing subtags (`zh-Hans-CN` -> `zh-Hans` -> `zh`)
/// -> `en` -> first `en-*` -> first sorted key.
pub fn resolve_localized_text<'a>(map: &'a LocalizedText, locale: &str) -> &'a str {
    let cleaned = locale.trim().replace('_', "-");
    if !cleaned.is_empty() {
        let mut candidate = canonicalize_bcp47_tag(&cleaned).unwrap_or(cleaned);
        loop {
            if let Some(val) = map.get(&candidate) {
                return val.as_str();
            }
            if let Some((_, val)) = map.iter().find(|(k, _)| k.eq_ignore_ascii_case(&candidate)) {
                return val.as_str();
            }
            match candidate.rsplit_once('-') {
                Some((parent, _)) => candidate = parent.to_owned(),
                None => break,
            }
        }
    }
    if let Some(val) = map.get("en") {
        return val.as_str();
    }
    if let Some((_, val)) = map
        .iter()
        .find(|(k, _)| k.to_ascii_lowercase().starts_with("en-"))
    {
        return val.as_str();
    }
    map.values().next().map_or("", String::as_str)
}

/// Validates a device-local host asset slot identifier (e.g. `"workbench.backdrop"`).
pub fn validate_host_asset_slot(raw: &str) -> Result<String, VfsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed != raw
        || trimmed.len() > MAX_HOST_ASSET_SLOT_LEN
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
    {
        return Err(VfsError::InvalidInput(format!(
            "invalid host asset slot '{raw}'"
        )));
    }
    let bytes = trimmed.as_bytes();
    let first_ok = bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let last_ok = bytes
        .last()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let all_ok = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'));
    if !first_ok || !last_ok || !all_ok {
        return Err(VfsError::InvalidInput(format!(
            "invalid host asset slot '{raw}'"
        )));
    }
    Ok(trimmed.to_owned())
}
