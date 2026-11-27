use std::fmt;
use std::ops::Deref;

use serde::{Deserialize, Serialize};

use crate::VfsError;

/// Validated single canonical VFS path segment.
/// Guaranteed non-empty, neither `.` nor `..`, and free of `/`, `\`, `\0`, and ASCII control bytes.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
#[serde(transparent)]
pub struct VfsSegment(String);

impl<'de> Deserialize<'de> for VfsSegment {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl VfsSegment {
    pub fn parse(raw: &str) -> Result<Self, VfsError> {
        validate_segment_bytes(raw.as_bytes())?;
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl Deref for VfsSegment {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for VfsSegment {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::borrow::Borrow<str> for VfsSegment {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for VfsSegment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for VfsSegment {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for VfsSegment {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for VfsSegment {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

impl TryFrom<&str> for VfsSegment {
    type Error = VfsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for VfsSegment {
    type Error = VfsError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        validate_segment_bytes(value.as_bytes())?;
        Ok(Self(value))
    }
}

/// Canonical normalized virtual filesystem path.
/// Always begins with `/`, never ends with `/` (except `"/"`), and rejects `.` /
/// `..` / `\` / `\0` / control characters / empty segments cleanly.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
pub struct VfsPath(String);

impl<'de> Deserialize<'de> for VfsPath {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl VfsPath {
    pub fn root() -> Self {
        Self("/".to_owned())
    }

    pub fn parse(raw: &str) -> Result<Self, VfsError> {
        validate_path_bytes(raw.as_bytes())?;
        Ok(Self(raw.to_owned()))
    }

    /// Normalize user input (e.g. resolving relative path against `cwd` and
    /// stripping redundant trailing `/` while strictly rejecting `..`, `\`, `\0`).
    pub fn resolve(cwd: &Self, input: &str) -> Result<Self, VfsError> {
        if input.is_empty()
            || input
                .bytes()
                .any(|b| matches!(b, b'\\' | 0x00..=0x1f | 0x7f))
        {
            return Err(VfsError::InvalidPath);
        }
        let trimmed = if input.len() > 1 {
            input.trim_end_matches('/')
        } else {
            input
        };
        if trimmed.is_empty() {
            return Ok(Self::root());
        }
        if trimmed == "/" {
            return Ok(Self::root());
        }
        if trimmed.starts_with('/') {
            return Self::parse(trimmed);
        }
        let mut out = cwd.clone();
        for seg in trimmed.split('/') {
            validate_segment(seg)?;
            out = out.join_segment(seg)?;
        }
        Ok(out)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_root(&self) -> bool {
        self.0 == "/"
    }

    pub fn segments(&self) -> impl Iterator<Item = &str> {
        let slice = if self.is_root() { "" } else { &self.0[1..] };
        slice.split('/').filter(|s| !s.is_empty())
    }

    pub fn parent(&self) -> Option<Self> {
        if self.is_root() {
            return None;
        }
        match self.0.rfind('/') {
            Some(0) => Some(Self::root()),
            Some(idx) => Some(Self(self.0[..idx].to_owned())),
            None => None,
        }
    }

    pub fn file_name(&self) -> Option<&str> {
        if self.is_root() {
            return None;
        }
        self.0.rsplit('/').next()
    }

    pub fn file_segment(&self) -> Option<VfsSegment> {
        self.file_name().map(|s| VfsSegment(s.to_owned()))
    }

    pub fn segment_values(&self) -> Vec<VfsSegment> {
        self.segments().map(|s| VfsSegment(s.to_owned())).collect()
    }

    pub fn join_validated_segment(&self, segment: &VfsSegment) -> Self {
        if self.is_root() {
            Self(format!("/{}", segment.as_str()))
        } else {
            Self(format!("{}/{}", self.0, segment.as_str()))
        }
    }

    /// Infallibly join a validated relative-rooted `VfsPath` (`rel`) beneath `self`.
    pub fn join_path(&self, rel: &Self) -> Self {
        if rel.is_root() {
            return self.clone();
        }
        if self.is_root() {
            return rel.clone();
        }
        Self(format!("{}{}", self.0, rel.0))
    }

    pub fn join_segment(&self, segment: &str) -> Result<Self, VfsError> {
        let seg = VfsSegment::parse(segment)?;
        Ok(self.join_validated_segment(&seg))
    }

    pub fn join(&self, relative: &str) -> Result<Self, VfsError> {
        if relative == "/" || relative.is_empty() {
            return Ok(self.clone());
        }
        if relative.starts_with('/') {
            return Err(VfsError::InvalidPath);
        }
        let mut cur = self.clone();
        for seg in relative.split('/') {
            cur = cur.join_segment(seg)?;
        }
        Ok(cur)
    }

    /// Segment-aware prefix removal (`"/space"` never matches `"/space2"`).
    pub fn strip_prefix(&self, prefix: &Self) -> Option<Self> {
        let tail = strip_prefix_bytes(self.0.as_bytes(), prefix.0.as_bytes())?;
        if tail == b"/" {
            return Some(Self::root());
        }
        let offset = self.0.len().saturating_sub(tail.len());
        Some(Self(self.0[offset..].to_owned()))
    }
}

impl fmt::Display for VfsPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn validate_segment(segment: &str) -> Result<(), VfsError> {
    validate_segment_bytes(segment.as_bytes())
}

fn validate_segment_bytes(segment: &[u8]) -> Result<(), VfsError> {
    if segment.is_empty()
        || segment == b"."
        || segment == b".."
        || segment
            .iter()
            .any(|&b| matches!(b, b'/' | b'\\' | 0x00..=0x1f | 0x7f))
    {
        return Err(VfsError::InvalidPath);
    }
    Ok(())
}

fn validate_path_bytes(raw: &[u8]) -> Result<(), VfsError> {
    let Some((&b'/', rest)) = raw.split_first() else {
        return Err(VfsError::InvalidPath);
    };
    if rest.is_empty() {
        return Ok(());
    }
    // Keep canonical paths without a trailing slash to avoid ambiguous lookup keys.
    if rest.last() == Some(&b'/') {
        return Err(VfsError::InvalidPath);
    }
    let mut start = 0;
    for (i, &b) in rest.iter().enumerate() {
        if b == b'/' {
            validate_segment_bytes(&rest[start..i])?;
            start = i + 1;
        }
    }
    validate_segment_bytes(&rest[start..])
}

fn strip_prefix_bytes<'a>(path: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if prefix == b"/" {
        return Some(path);
    }
    if path == prefix {
        return Some(b"/");
    }
    let tail = path.strip_prefix(prefix)?;
    if tail.first() != Some(&b'/') {
        return None;
    }
    Some(tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_deserialize_enforces_vfs_path_validation() {
        let root: VfsPath = serde_json::from_str(r#""/""#).unwrap();
        assert_eq!(root, VfsPath::root());

        let ok: VfsPath = serde_json::from_str(r#""/space/docs/readme.md""#).unwrap();
        assert_eq!(ok.as_str(), "/space/docs/readme.md");
        assert_eq!(
            serde_json::to_string(&ok).unwrap(),
            r#""/space/docs/readme.md""#
        );

        for invalid in [
            r#""""#,
            r#""relative/path""#,
            r#""/trailing/""#,
            r#""/a/../b""#,
            r#""/..""#,
            r#""/." "#,
            r#""/./a""#,
            r#""/a//b""#,
            r#""/a\\b""#,
            r#""/a\u0000b""#,
            r#""/a\nb""#,
        ] {
            assert!(
                serde_json::from_str::<VfsPath>(invalid).is_err(),
                "expected invalid JSON path {invalid} to be rejected"
            );
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod proptest_adversarial {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn proptest_vfspath_parse_and_resolve_never_panic_and_enforce_canonical_invariants(
            raw in "[/\\\\.\\x00\\x01\\x1f\\x7fa-zA-Z0-9_\\-\u{202E}\u{200B}é\u{0301}中]{0,96}"
        ) {
            if let Ok(parsed) = VfsPath::parse(&raw) {
                let s = parsed.as_str();
                prop_assert!(s.starts_with('/'));
                prop_assert!(!s.contains('\\'));
                prop_assert!(!s.bytes().any(|b| b < 0x20 || b == 0x7f));
                if !parsed.is_root() {
                    prop_assert!(!s.ends_with('/'));
                }
                for seg in parsed.segments() {
                    prop_assert!(!seg.is_empty());
                    prop_assert_ne!(seg, ".");
                    prop_assert_ne!(seg, "..");
                }
                prop_assert_eq!(VfsPath::parse(s), Ok(parsed.clone()));
                if let Some(parent) = parsed.parent() {
                    let tail = parsed.strip_prefix(&parent).expect("parent must be prefix");
                    prop_assert!(!tail.is_root());
                }
            }

            let base = VfsPath::parse("/space/dir").unwrap();
            if let Ok(resolved) = VfsPath::resolve(&base, &raw) {
                prop_assert_eq!(VfsPath::parse(resolved.as_str()), Ok(resolved.clone()));
                for seg in resolved.segments() {
                    prop_assert_ne!(seg, ".");
                    prop_assert_ne!(seg, "..");
                }
            }
        }

        #[test]
        fn proptest_strip_prefix_never_splits_across_segment_boundaries(
            seg_a in "[a-z0-9_\\-]{1,12}",
            seg_b in "[a-z0-9_\\-]{1,12}",
        ) {
            let prefix = VfsPath::parse(&format!("/{seg_a}")).unwrap();
            let sibling = VfsPath::parse(&format!("/{seg_a}{seg_b}")).unwrap();
            let child = VfsPath::parse(&format!("/{seg_a}/{seg_b}")).unwrap();

            prop_assert!(sibling.strip_prefix(&prefix).is_none());
            let stripped = child.strip_prefix(&prefix).expect("direct child must strip");
            prop_assert_eq!(stripped.as_str(), format!("/{seg_b}"));
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(6)]
    fn validate_segment_soundness_and_completeness() {
        let buf: [u8; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());

        let mut has_forbidden_byte = false;
        for i in 0..len {
            let byte = buf[i];
            if byte == b'/' || byte == b'\\' || byte < 0x20 || byte == 0x7f {
                has_forbidden_byte = true;
            }
        }
        let expected_ok =
            len > 0 && &buf[..len] != b"." && &buf[..len] != b".." && !has_forbidden_byte;
        assert_eq!(validate_segment_bytes(&buf[..len]).is_ok(), expected_ok);
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn vfspath_parse_safety_and_canonical_invariants() {
        let buf: [u8; 6] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());

        if validate_path_bytes(&buf[..len]).is_ok() {
            assert!(len >= 1 && buf[0] == b'/');
            assert!(len == 1 || buf[len - 1] != b'/');

            for i in 0..len {
                assert_ne!(buf[i], b'\\');
                assert!(buf[i] >= 0x20);
                assert_ne!(buf[i], 0x7f);
                if i + 1 < len {
                    assert!(!(buf[i] == b'/' && buf[i + 1] == b'/'));
                }
            }

            if len > 1 {
                let mut seg_start = 1;
                for i in 1..=len {
                    if i == len || buf[i] == b'/' {
                        let seg = &buf[seg_start..i];
                        assert!(!seg.is_empty());
                        assert_ne!(seg, b".");
                        assert_ne!(seg, b"..");
                        seg_start = i + 1;
                    }
                }
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn vfspath_strip_prefix_no_partial_segment_match() {
        let path_buf: [u8; 4] = kani::any();
        let path_len: usize = kani::any();
        kani::assume(path_len <= path_buf.len());

        let prefix_buf: [u8; 3] = kani::any();
        let prefix_len: usize = kani::any();
        kani::assume(prefix_len <= prefix_buf.len());

        let path = &path_buf[..path_len];
        let prefix = &prefix_buf[..prefix_len];
        kani::assume(validate_path_bytes(path).is_ok());
        kani::assume(validate_path_bytes(prefix).is_ok());

        match strip_prefix_bytes(path, prefix) {
            Some(tail) => {
                assert!(validate_path_bytes(tail).is_ok());
                if prefix == b"/" {
                    assert_eq!(tail, path);
                } else if path == prefix {
                    assert_eq!(tail, b"/");
                } else {
                    assert!(path.len() > prefix.len());
                    assert_eq!(&path[..prefix.len()], prefix);
                    assert_eq!(path[prefix.len()], b'/');
                    assert_eq!(tail, &path[prefix.len()..]);
                }
            }
            None => {
                assert!(prefix != b"/");
                assert!(path != prefix);
                if path.len() > prefix.len() && &path[..prefix.len()] == prefix {
                    assert_ne!(path[prefix.len()], b'/');
                }
            }
        }
    }
}
