use std::fmt;

use serde::{Deserialize, Serialize};

use crate::VfsError;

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
        if raw.is_empty() || !raw.starts_with('/') {
            return Err(VfsError::InvalidPath);
        }
        if raw == "/" {
            return Ok(Self::root());
        }
        if raw.ends_with('/') {
            // Allow normalizing trailing `/` on explicit non-root paths only if no empty internal segments?
            // Keeping strict canonical paths without trailing slash prevents ambiguous key lookup.
            return Err(VfsError::InvalidPath);
        }
        for segment in raw[1..].split('/') {
            validate_segment(segment)?;
        }
        Ok(Self(raw.to_owned()))
    }

    /// Normalize user input (e.g. resolving relative path against `cwd` and
    /// stripping redundant trailing `/` while strictly rejecting `..`, `\`, `\0`).
    pub fn resolve(cwd: &Self, input: &str) -> Result<Self, VfsError> {
        if input.is_empty()
            || input.contains('\\')
            || input.contains('\0')
            || input.bytes().any(|b| b < 0x20 || b == 0x7f)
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

    pub fn join_segment(&self, segment: &str) -> Result<Self, VfsError> {
        validate_segment(segment)?;
        if self.is_root() {
            Ok(Self(format!("/{segment}")))
        } else {
            Ok(Self(format!("{}/{segment}", self.0)))
        }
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
        if prefix.is_root() {
            return Some(self.clone());
        }
        if self == prefix {
            return Some(Self::root());
        }
        let tail = self.0.strip_prefix(prefix.as_str())?;
        if !tail.starts_with('/') {
            return None;
        }
        Some(Self(tail.to_owned()))
    }
}

impl fmt::Display for VfsPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn validate_segment(segment: &str) -> Result<(), VfsError> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || segment.contains('/')
        || segment.contains('\\')
        || segment.contains('\0')
        || segment.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(VfsError::InvalidPath);
    }
    Ok(())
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
