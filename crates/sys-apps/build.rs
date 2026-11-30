#![allow(
    clippy::print_stdout,
    reason = "Cargo build script emits cargo::rerun-if-changed directives on stdout"
)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

#[derive(Debug)]
enum JsonValue {
    Null,
    Bool,
    Int(i64),
    Float,
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn parse(mut self) -> Result<JsonValue, String> {
        let value = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("trailing bytes at offset {}", self.pos));
        }
        Ok(value)
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b't') => self.expect_literal(b"true", JsonValue::Bool),
            Some(b'f') => self.expect_literal(b"false", JsonValue::Bool),
            Some(b'n') => self.expect_literal(b"null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(ch) => Err(format!(
                "unexpected byte '{}' at offset {}",
                ch as char, self.pos
            )),
            None => Err("unexpected EOF".to_string()),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at offset {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key string at offset {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at offset {}", self.pos));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "unterminated escape sequence".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(format!(
                                    "unpaired high surrogate at offset {}",
                                    self.pos
                                ));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(format!(
                                    "invalid low surrogate at offset {}",
                                    self.pos
                                ));
                            }
                            let combined = 0x10000
                                + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            char::from_u32(combined).ok_or_else(|| {
                                format!("invalid unicode scalar at offset {}", self.pos)
                            })?
                        } else {
                            char::from_u32(u32::from(code)).ok_or_else(|| {
                                format!("invalid unicode scalar at offset {}", self.pos)
                            })?
                        };
                        out.push(ch);
                    }
                    _ => {
                        return Err(format!(
                            "invalid escape '\\{}' at offset {}",
                            esc as char, self.pos
                        ));
                    }
                }
            } else if b < 0x20 {
                return Err(format!(
                    "unescaped control byte 0x{b:02x} at offset {}",
                    self.pos
                ));
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|e| format!("invalid UTF-8: {e}"))?;
                let ch = s
                    .chars()
                    .next()
                    .ok_or_else(|| "unexpected EOF".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "truncated \\uXXXX escape".to_string())?;
        let hex_str =
            std::str::from_utf8(slice).map_err(|_| "invalid \\uXXXX escape".to_string())?;
        let val = u16::from_str_radix(hex_str, 16)
            .map_err(|_| format!("invalid hex escape '{hex_str}'"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        let mut is_float = false;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid number at offset {start}")),
        }
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("expected digit after '.' at offset {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("expected exponent digit at offset {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| format!("invalid number UTF-8: {e}"))?;
        if is_float {
            raw.parse::<f64>()
                .map_err(|e| format!("invalid float '{raw}': {e}"))?;
            Ok(JsonValue::Float)
        } else {
            let i = raw
                .parse::<i64>()
                .map_err(|e| format!("invalid integer '{raw}': {e}"))?;
            Ok(JsonValue::Int(i))
        }
    }
}

fn is_valid_reverse_dns_id(id: &str) -> bool {
    let mut count = 0usize;
    for seg in id.split('.') {
        count += 1;
        let bytes = seg.as_bytes();
        if bytes.is_empty() {
            return false;
        }
        if !bytes[0].is_ascii_lowercase() {
            return false;
        }
        if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit()
        {
            return false;
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    count >= 2
}

fn is_valid_bcp47_key(tag: &str) -> bool {
    if tag.is_empty() || tag.len() > 35 || tag.trim() != tag {
        return false;
    }
    let parts: Vec<&str> = tag.split('-').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    let primary = parts[0];
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    parts[1..].iter().all(|sub| {
        !sub.is_empty() && sub.len() <= 8 && sub.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

fn validate_localized_text(val: &JsonValue, field: &str, manifest_path: &Path) {
    let map = match val {
        JsonValue::Object(m) if !m.is_empty() => m,
        other => panic!(
            "invalid package.json {}: {field} must be a non-empty BCP-47 locale map object, got {:?}",
            manifest_path.display(),
            other
        ),
    };
    for (k, v) in map {
        if !is_valid_bcp47_key(k) {
            panic!(
                "invalid package.json {}: {field} has invalid BCP-47 key {:?}",
                manifest_path.display(),
                k
            );
        }
        match v {
            JsonValue::Str(s) if !s.trim().is_empty() => {}
            other => panic!(
                "invalid package.json {}: {field}.{k} must be a non-empty string, got {:?}",
                manifest_path.display(),
                other
            ),
        }
    }
}

fn validate_safe_rel_entry(entry: &str, manifest_path: &Path) -> PathBuf {
    if entry.is_empty() || entry.starts_with('/') || entry.starts_with('\\') {
        panic!(
            "Invalid manifest entry {:?} in {}: must be a non-empty relative path",
            entry,
            manifest_path.display()
        );
    }
    let rel = Path::new(entry);
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            _ => panic!(
                "Invalid manifest entry {:?} in {}: path traversal or non-normal segment not allowed",
                entry,
                manifest_path.display()
            ),
        }
    }
    rel.to_path_buf()
}

fn validate_app_manifest(app_dir: &Path, dir_name: &str) {
    let manifest_path = app_dir.join("package.json");
    let legacy_path = app_dir.join("manifest.json");
    if legacy_path.exists() {
        panic!(
            "legacy manifest.json is forbidden in {}: use unified package.json",
            app_dir.display()
        );
    }
    let raw = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", manifest_path.display()));
    let parsed = JsonParser::new(&raw)
        .parse()
        .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", manifest_path.display()));
    let obj = match parsed {
        JsonValue::Object(map) => map,
        _ => panic!(
            "invalid package.json {}: root value must be a JSON object",
            manifest_path.display()
        ),
    };

    let id = match obj.get("name") {
        Some(JsonValue::Str(s)) => s.as_str(),
        other => panic!(
            "invalid package.json {}: name must be a string, got {:?}",
            manifest_path.display(),
            other
        ),
    };
    if id != dir_name {
        panic!(
            "invalid package.json {}: name {:?} does not match directory name {:?}",
            manifest_path.display(),
            id,
            dir_name
        );
    }
    if !is_valid_reverse_dns_id(id) {
        panic!(
            "invalid package.json {}: name {:?} is not a valid reverse-DNS identifier",
            manifest_path.display(),
            id
        );
    }
    match obj.get("version") {
        Some(JsonValue::Str(s)) if !s.is_empty() => {}
        other => panic!(
            "invalid package.json {}: version must be a non-empty string, got {:?}",
            manifest_path.display(),
            other
        ),
    }

    let space_app_obj = match obj.get("spaceApp") {
        Some(JsonValue::Object(map)) => map,
        other => panic!(
            "invalid package.json {}: spaceApp must be a JSON object, got {:?}",
            manifest_path.display(),
            other
        ),
    };

    match space_app_obj.get("schemaVersion") {
        Some(JsonValue::Int(1)) => {}
        other => panic!(
            "invalid package.json {}: spaceApp.schemaVersion must be integer 1, got {:?}",
            manifest_path.display(),
            other
        ),
    }

    if space_app_obj.contains_key("accent") {
        panic!(
            "invalid package.json {}: deprecated spaceApp.accent field is forbidden",
            manifest_path.display()
        );
    }

    match space_app_obj.get("displayName") {
        Some(v) => validate_localized_text(v, "spaceApp.displayName", &manifest_path),
        None => panic!(
            "invalid package.json {}: missing required spaceApp.displayName locale map",
            manifest_path.display()
        ),
    }
    if let Some(desc) = space_app_obj.get("description") {
        validate_localized_text(desc, "spaceApp.description", &manifest_path);
    }

    let icon_rel = match space_app_obj.get("icon") {
        Some(JsonValue::Str(s)) => validate_safe_rel_entry(s, &manifest_path),
        other => panic!(
            "invalid package.json {}: spaceApp.icon must be a non-empty relative path, got {:?}",
            manifest_path.display(),
            other
        ),
    };
    let icon_target = app_dir.join(&icon_rel);
    if !icon_target.is_file() {
        panic!(
            "invalid package.json {}: declared spaceApp.icon {:?} does not exist at {}",
            manifest_path.display(),
            icon_rel,
            icon_target.display()
        );
    }

    let mut declared_entries: Vec<String> = Vec::new();
    if let Some(top_entry) = space_app_obj.get("entry") {
        match top_entry {
            JsonValue::Str(s) => declared_entries.push(s.clone()),
            other => panic!(
                "invalid package.json {}: spaceApp.entry must be a string, got {:?}",
                manifest_path.display(),
                other
            ),
        }
    }

    if let Some(JsonValue::Array(caps)) = space_app_obj.get("capabilities") {
        for (cidx, cap) in caps.iter().enumerate() {
            if let JsonValue::Object(cap_obj) = cap
                && let Some(reason) = cap_obj.get("reason")
            {
                validate_localized_text(
                    reason,
                    &format!("spaceApp.capabilities[{cidx}].reason"),
                    &manifest_path,
                );
            }
        }
    }

    if let Some(units_val) = space_app_obj.get("units") {
        let units = match units_val {
            JsonValue::Array(arr) if !arr.is_empty() => arr,
            _ => panic!(
                "invalid package.json {}: spaceApp.units must be a non-empty array",
                manifest_path.display()
            ),
        };
        for (idx, unit) in units.iter().enumerate() {
            let unit_obj = match unit {
                JsonValue::Object(m) => m,
                _ => panic!(
                    "invalid package.json {}: spaceApp.units[{idx}] must be an object",
                    manifest_path.display()
                ),
            };
            match unit_obj.get("entry") {
                Some(JsonValue::Str(s)) => declared_entries.push(s.clone()),
                other => panic!(
                    "invalid package.json {}: spaceApp.units[{idx}].entry must be a string, got {:?}",
                    manifest_path.display(),
                    other
                ),
            }
            if let Some(JsonValue::Array(caps)) = unit_obj.get("capabilities") {
                for (cidx, cap) in caps.iter().enumerate() {
                    if let JsonValue::Object(cap_obj) = cap
                        && let Some(reason) = cap_obj.get("reason")
                    {
                        validate_localized_text(
                            reason,
                            &format!("spaceApp.units[{idx}].capabilities[{cidx}].reason"),
                            &manifest_path,
                        );
                    }
                }
            }
            if let Some(JsonValue::Object(storage)) = unit_obj.get("storage") {
                for key in ["domainData", "sharedVar"] {
                    if let Some(JsonValue::Object(spec)) = storage.get(key)
                        && let Some(reason) = spec.get("reason")
                    {
                        validate_localized_text(
                            reason,
                            &format!("spaceApp.units[{idx}].storage.{key}.reason"),
                            &manifest_path,
                        );
                    }
                }
                for key in ["filesMounts", "contextMounts"] {
                    if let Some(JsonValue::Array(arr)) = storage.get(key) {
                        for (midx, m) in arr.iter().enumerate() {
                            if let JsonValue::Object(m_obj) = m {
                                match m_obj.get("reason") {
                                    Some(r) => validate_localized_text(
                                        r,
                                        &format!(
                                            "spaceApp.units[{idx}].storage.{key}[{midx}].reason"
                                        ),
                                        &manifest_path,
                                    ),
                                    None => panic!(
                                        "invalid package.json {}: missing spaceApp.units[{idx}].storage.{key}[{midx}].reason",
                                        manifest_path.display()
                                    ),
                                }
                            }
                        }
                    }
                }
            }
            if let Some(JsonValue::Array(actions)) = unit_obj.get("actions") {
                for (aidx, act) in actions.iter().enumerate() {
                    if let JsonValue::Object(act_obj) = act {
                        match act_obj.get("description") {
                            Some(d) => validate_localized_text(
                                d,
                                &format!("spaceApp.units[{idx}].actions[{aidx}].description"),
                                &manifest_path,
                            ),
                            None => panic!(
                                "invalid package.json {}: missing spaceApp.units[{idx}].actions[{aidx}].description",
                                manifest_path.display()
                            ),
                        }
                    }
                }
            }
        }
    }

    if declared_entries.is_empty() {
        panic!(
            "invalid package.json {}: no entry declared (expected spaceApp.entry or spaceApp.units[*].entry)",
            manifest_path.display()
        );
    }

    for entry in declared_entries {
        let rel = validate_safe_rel_entry(&entry, &manifest_path);
        let target = app_dir.join(&rel);
        if !target.is_file() {
            panic!(
                "invalid package.json {}: declared entry {:?} does not exist at {}",
                manifest_path.display(),
                entry,
                target.display()
            );
        }
    }
}

fn validate_all_dist_manifests(dist_dir: &Path) {
    let apps_dir = dist_dir.join("apps");
    if !apps_dir.is_dir() {
        panic!("Missing crates/sys-apps/dist/apps directory. Run 'mise run build-sys-apps' first.");
    }
    let mut entries: Vec<_> = fs::read_dir(&apps_dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", apps_dir.display()))
        .map(|res| res.expect("valid dir entry"))
        .collect();
    entries.sort_by_key(|e| e.file_name());

    let mut validated_count = 0usize;
    for entry in entries {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let dir_name = entry.file_name().into_string().unwrap_or_else(|_| {
            panic!("non-UTF-8 app directory name under {}", apps_dir.display())
        });
        validate_app_manifest(&path, &dir_name);
        validated_count += 1;
    }

    if validated_count == 0 {
        panic!(
            "No embedded app directories found in {}",
            apps_dir.display()
        );
    }
}

fn emit_rerun_recursive(dir: &Path) {
    if !dir.is_dir() {
        return;
    }
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()))
        .map(|res| res.expect("valid dir entry"))
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name();
        if name == "node_modules" || name == "dist" || name == ".git" {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            emit_rerun_recursive(&path);
        } else if path.is_file() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}

fn collect_recursive(
    root: &Path,
    dir: &Path,
    files: &mut Vec<(String, PathBuf)>,
    dirs: &mut Vec<PathBuf>,
) {
    dirs.push(dir.to_path_buf());
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()))
        .map(|res| res.expect("valid dir entry"))
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect_recursive(root, &path, files, dirs);
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .expect("path inside dist root")
                .to_string_lossy()
                .replace('\\', "/");
            files.push((format!("/{rel}"), path));
        }
    }
}

fn validate_builtin_source_parity(repo_root: &Path, dist_dir: &Path) {
    let builtin_root = repo_root.join("apps").join("builtin");
    if !builtin_root.is_dir() {
        return;
    }
    let mut entries: Vec<_> = fs::read_dir(&builtin_root)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", builtin_root.display()))
        .map(|res| res.expect("valid dir entry"))
        .collect();
    entries.sort_by_key(|e| e.file_name());

    let mut discovered_apps = 0usize;
    for entry in entries {
        let app_src = entry.path();
        if !app_src.is_dir() {
            continue;
        }
        let pkg_path = app_src.join("package.json");
        if !pkg_path.is_file() {
            continue;
        }
        let raw = fs::read_to_string(&pkg_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", pkg_path.display()));
        let parsed = JsonParser::new(&raw)
            .parse()
            .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", pkg_path.display()));
        let app_id = match parsed {
            JsonValue::Object(ref map) => match map.get("name") {
                Some(JsonValue::Str(s)) if !s.trim().is_empty() => s.trim().to_owned(),
                _ => panic!("{} missing non-empty string 'name'", pkg_path.display()),
            },
            _ => panic!("{} root must be a JSON object", pkg_path.display()),
        };

        let dist_app_dir = dist_dir.join("apps").join(&app_id);
        let dist_pkg = dist_app_dir.join("package.json");
        if !dist_pkg.is_file() {
            panic!(
                "Missing crates/sys-apps/dist/apps/{app_id}/package.json (from {}). Run 'mise run build-sys-apps' first.",
                pkg_path.display()
            );
        }

        let public_dir = app_src.join("public");
        if public_dir.is_dir() {
            let mut pub_files = Vec::new();
            let mut pub_dirs = Vec::new();
            collect_recursive(&public_dir, &public_dir, &mut pub_files, &mut pub_dirs);
            for (rel_slash, src_file) in pub_files {
                let rel = rel_slash.trim_start_matches('/');
                let dist_file = dist_app_dir.join(rel);
                if !dist_file.is_file() {
                    panic!(
                        "Missing crates/sys-apps/dist/apps/{app_id}/{rel} (copied from {}). Run 'mise run build-sys-apps' first.",
                        src_file.display()
                    );
                }
            }
        }
        discovered_apps += 1;
    }

    if discovered_apps == 0 {
        panic!(
            "No built-in apps discovered under {}",
            builtin_root.display()
        );
    }
}

fn main() {
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    for rel in ["package.json", "tsconfig.json", "tsconfig.base.json"] {
        let cfg = repo_root.join(rel);
        if cfg.is_file() {
            println!("cargo:rerun-if-changed={}", cfg.display());
        }
    }
    for sub in ["packages", "apps/builtin"] {
        emit_rerun_recursive(&repo_root.join(sub));
    }

    let dist_dir = manifest_dir.join("dist");
    println!("cargo:rerun-if-changed={}", dist_dir.display());

    if !dist_dir.is_dir() {
        panic!("Missing crates/sys-apps/dist artifacts. Run 'mise run build-sys-apps' first.");
    }

    for rel in ["sdk/spacekernel.js", "sdk/loader.js", "sdk/ui.css"] {
        if !dist_dir.join(rel).is_file() {
            panic!("Missing crates/sys-apps/dist/{rel}. Run 'mise run build-sys-apps' first.");
        }
    }

    validate_builtin_source_parity(repo_root, &dist_dir);
    validate_all_dist_manifests(&dist_dir);

    let mut files = Vec::new();
    let mut dirs = Vec::new();
    collect_recursive(&dist_dir, &dist_dir, &mut files, &mut dirs);

    for d in dirs {
        println!("cargo:rerun-if-changed={}", d.display());
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let generated_path = out_dir.join("generated_assets.rs");
    let mut out = fs::File::create(&generated_path)
        .unwrap_or_else(|e| panic!("failed to create {}: {e}", generated_path.display()));

    let mut per_app_files: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();
    let mut asset_entries: Vec<(String, u64, [u8; 32], String)> = Vec::with_capacity(files.len());

    for (vfs_path, abs_path) in &files {
        println!("cargo:rerun-if-changed={}", abs_path.display());
        let bytes = fs::read(abs_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", abs_path.display()));
        let size = u64::try_from(bytes.len()).expect("asset size fits u64");
        let digest = *blake3::hash(&bytes).as_bytes();
        if let Some(rest) = vfs_path.strip_prefix("/apps/")
            && let Some((app_id, rel_in_app)) = rest.split_once('/')
        {
            per_app_files
                .entry(app_id.to_owned())
                .or_default()
                .push((rel_in_app.to_owned(), bytes));
        }
        let abs_str = abs_path
            .canonicalize()
            .unwrap_or_else(|_| abs_path.clone())
            .to_string_lossy()
            .into_owned();
        asset_entries.push((vfs_path.clone(), size, digest, abs_str));
    }

    writeln!(
        out,
        "/// Build-time metadata and BLAKE3 integrity digest for a `/sys` asset."
    )
    .unwrap();
    writeln!(out, "#[derive(Clone, Copy, Debug, Eq, PartialEq)]").unwrap();
    writeln!(out, "pub struct SystemAssetMeta {{").unwrap();
    writeln!(out, "    pub path: &'static str,").unwrap();
    writeln!(out, "    pub size: u64,").unwrap();
    writeln!(out, "    pub blake3: [u8; 32],").unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();
    writeln!(
        out,
        "/// Build-time precomputed BLAKE3 tree hash for an embedded system application."
    )
    .unwrap();
    writeln!(out, "#[derive(Clone, Copy, Debug, Eq, PartialEq)]").unwrap();
    writeln!(out, "pub struct SystemAppMeta {{").unwrap();
    writeln!(out, "    pub app_id: &'static str,").unwrap();
    writeln!(out, "    pub tree_hash_hex: &'static str,").unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "const SYSTEM_ASSET_INDEX: &[SystemAssetMeta] = &[").unwrap();
    for (vfs_path, size, digest, _) in &asset_entries {
        writeln!(
            out,
            "    SystemAssetMeta {{ path: {vfs_path:?}, size: {size}_u64, blake3: {digest:?} }},"
        )
        .unwrap();
    }
    writeln!(out, "];").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "const SYSTEM_APP_INDEX: &[SystemAppMeta] = &[").unwrap();
    for (app_id, mut app_files) in per_app_files {
        app_files.sort_by(|a, b| a.0.cmp(&b.0));
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"spacekernel/app-tree/v1\0");
        for (rel, bytes) in app_files {
            hasher.update(b"F\0");
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
            hasher.update(&(bytes.len() as u64).to_be_bytes());
            hasher.update(&bytes);
            hasher.update(b"\0");
        }
        let tree_digest = hasher.finalize();
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut hex_str = String::with_capacity(64);
        for &b in tree_digest.as_bytes() {
            hex_str.push(char::from(HEX[usize::from(b >> 4)]));
            hex_str.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        writeln!(
            out,
            "    SystemAppMeta {{ app_id: {app_id:?}, tree_hash_hex: {hex_str:?} }},"
        )
        .unwrap();
    }
    writeln!(out, "];").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "#[cfg(not(feature = \"web-lazy-assets\"))]").unwrap();
    writeln!(out, "const SYSTEM_ASSETS: &[(&str, &[u8])] = &[").unwrap();
    for (vfs_path, _, _, abs_str) in &asset_entries {
        writeln!(out, "    ({vfs_path:?}, include_bytes!({abs_str:?})),").unwrap();
    }
    writeln!(out, "];").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "#[cfg(feature = \"web-lazy-assets\")]").unwrap();
    writeln!(out, "const SYSTEM_ASSETS: &[(&str, &[u8])] = &[").unwrap();
    for (vfs_path, _, _, abs_str) in &asset_entries {
        if vfs_path.ends_with("/package.json")
            || vfs_path.ends_with("/SKILL.md")
            || vfs_path.ends_with("/assets/icon.svg")
            || vfs_path.ends_with("/assets/icon.webp")
            || vfs_path.ends_with("/assets/icon.png")
            || vfs_path.ends_with("/assets/icon.jpg")
            || vfs_path.ends_with("/assets/icon.jpeg")
            || vfs_path.ends_with("/assets/icon.gif")
        {
            writeln!(out, "    ({vfs_path:?}, include_bytes!({abs_str:?})),").unwrap();
        }
    }
    writeln!(out, "];").unwrap();
}
