#![allow(
    clippy::print_stdout,
    reason = "Cargo build script emits cargo::rerun-if-changed directives on stdout"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use serde_json::{Map, Value};

const MAX_PACKAGE_ID_LEN: usize = 128;
const MAX_CONTRACT_ID_LEN: usize = 128;

const FLAG_RAW_ROOT_STORAGE: u8 = 1 << 0;
const FLAG_HOST_CONTROL_PLANE: u8 = 1 << 1;

const KERNEL_CONTRACTS: &[&str] = &[
    "kernel.domains.children.read@1",
    "kernel.domains.children.manage@1",
    "kernel.domains.read@1",
    "kernel.domains.all.read@1",
    "kernel.domains.governance@1",
    "kernel.pubsub@1",
    "kernel.stream@1",
    "kernel.notifications.hint@1",
    "kernel.pkg.read@1",
    "kernel.pkg.manage@1",
    "kernel.spaces.read@1",
    "kernel.host.prefs.read@1",
    "kernel.host.prefs.write@1",
    "kernel.host.node@1",
    "kernel.host.storage@1",
    "kernel.host.assets.read@1",
    "kernel.host.assets.write@1",
    "kernel.permissions.read@1",
    "kernel.permissions.manage@1",
    "kernel.wm@1",
    "kernel.media@1",
    "kernel.portal.open@1",
    "kernel.portal.pick@1",
    "kernel.portal.security.space@1",
    "kernel.portal.security.account@1",
];

fn is_valid_reverse_dns_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_PACKAGE_ID_LEN {
        return false;
    }
    let segments: Vec<&str> = id.split('.').collect();
    if segments.len() < 2 {
        return false;
    }
    for (idx, seg) in segments.iter().enumerate() {
        if seg.is_empty() || seg.starts_with('-') || seg.ends_with('-') {
            return false;
        }
        let mut bytes = seg.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        let valid_first = if idx == 0 {
            first.is_ascii_lowercase()
        } else {
            first.is_ascii_lowercase() || first.is_ascii_digit()
        };
        if !valid_first || !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn is_valid_semver(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw || trimmed.len() > 64 {
        return false;
    }
    let core = trimmed.split_once('+').map_or(trimmed, |(left, _)| left);
    let core = core.split_once('-').map_or(core, |(left, _)| left);
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    for part in parts {
        if part.is_empty()
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return false;
        }
    }
    true
}

fn is_valid_unit_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn is_valid_userland_contract(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_CONTRACT_ID_LEN || raw.starts_with("kernel.") {
        return false;
    }
    let Some((name, major_raw)) = raw.rsplit_once('@') else {
        return false;
    };
    if !is_valid_reverse_dns_id(name) {
        return false;
    }
    matches!(major_raw.parse::<u32>(), Ok(v) if v >= 1)
        && !major_raw.starts_with('+')
        && (major_raw.len() == 1 || !major_raw.starts_with('0'))
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_valid_http_host_pattern(raw: &str) -> bool {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed == "*" {
        return true;
    }
    let body = trimmed.strip_prefix("*.").unwrap_or(trimmed.as_str());
    let (host, port_opt) = match body.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, Some(p)),
        _ => (body, None),
    };
    if let Some(port_raw) = port_opt
        && !matches!(port_raw.parse::<u16>(), Ok(p) if p >= 1)
    {
        return false;
    }
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|l| is_valid_dns_label(l))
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

fn validate_localized_text(val: &Value, field: &str, manifest_path: &Path) {
    let map = match val {
        Value::Object(m) if !m.is_empty() => m,
        other => panic!(
            "invalid package.json {}: {field} must be a non-empty BCP-47 locale map object, got {other}",
            manifest_path.display()
        ),
    };
    for (k, v) in map {
        if !is_valid_bcp47_key(k) {
            panic!(
                "invalid package.json {}: {field} has invalid BCP-47 key {k:?}",
                manifest_path.display()
            );
        }
        match v {
            Value::String(s) if !s.trim().is_empty() => {}
            other => panic!(
                "invalid package.json {}: {field}.{k} must be a non-empty string, got {other}",
                manifest_path.display()
            ),
        }
    }
}

fn validate_safe_rel_entry(entry: &str, manifest_path: &Path) -> PathBuf {
    if entry.is_empty() || entry.starts_with('/') || entry.starts_with('\\') {
        panic!(
            "Invalid manifest entry {entry:?} in {}: must be a non-empty relative path",
            manifest_path.display()
        );
    }
    let rel = Path::new(entry);
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            _ => panic!(
                "Invalid manifest entry {entry:?} in {}: path traversal or non-normal segment not allowed",
                manifest_path.display()
            ),
        }
    }
    rel.to_path_buf()
}

fn validate_normalized_fs_path(raw: &str, field: &str, manifest_path: &Path) -> usize {
    if !raw.starts_with('/') || raw.contains('\0') || raw.contains('\\') {
        panic!(
            "invalid package.json {}: {field} must be a normalized absolute FS path, got {raw:?}",
            manifest_path.display()
        );
    }
    if raw == "/" {
        return 0;
    }
    if raw.ends_with('/') {
        panic!(
            "invalid package.json {}: {field} must not end with '/', got {raw:?}",
            manifest_path.display()
        );
    }
    let mut seg_count = 0usize;
    for seg in raw[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            panic!(
                "invalid package.json {}: {field} contains invalid path segment {seg:?}",
                manifest_path.display()
            );
        }
        seg_count += 1;
    }
    seg_count
}

fn is_kernel_contract_tier2(contract: &str) -> bool {
    matches!(
        contract,
        "kernel.domains.all.read@1"
            | "kernel.domains.governance@1"
            | "kernel.pkg.manage@1"
            | "kernel.host.prefs.write@1"
            | "kernel.host.node@1"
            | "kernel.host.storage@1"
            | "kernel.host.assets.write@1"
            | "kernel.permissions.read@1"
            | "kernel.permissions.manage@1"
            | "kernel.wm@1"
            | "kernel.portal.security.space@1"
            | "kernel.portal.security.account@1"
    )
}

fn is_kernel_contract_ui_or_control_plane(contract: &str) -> bool {
    matches!(
        contract,
        "kernel.wm@1"
            | "kernel.domains.governance@1"
            | "kernel.permissions.manage@1"
            | "kernel.portal.open@1"
            | "kernel.portal.pick@1"
            | "kernel.portal.security.space@1"
            | "kernel.portal.security.account@1"
    )
}

fn is_kernel_contract_host_control_plane(contract: &str) -> bool {
    matches!(contract, "kernel.wm@1" | "kernel.domains.governance@1")
}

fn validate_unit_capabilities(
    caps: &[Value],
    unit_kind: &str,
    unit_label: &str,
    manifest_path: &Path,
) -> u8 {
    let mut unit_flags = 0u8;
    for (cidx, cap) in caps.iter().enumerate() {
        let cap_obj = cap.as_object().unwrap_or_else(|| {
            panic!(
                "invalid package.json {}: {unit_label}.capabilities[{cidx}] must be an object",
                manifest_path.display()
            )
        });
        for key in cap_obj.keys() {
            if !matches!(key.as_str(), "id" | "arguments" | "reason") {
                panic!(
                    "invalid package.json {}: {unit_label}.capabilities[{cidx}] has unknown field {key:?}",
                    manifest_path.display()
                );
            }
        }
        let id = cap_obj
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_else(|| {
                panic!(
                    "invalid package.json {}: {unit_label}.capabilities[{cidx}].id must be a string",
                    manifest_path.display()
                )
            });
        let has_reason = if let Some(reason) = cap_obj.get("reason") {
            validate_localized_text(
                reason,
                &format!("{unit_label}.capabilities[{cidx}].reason"),
                manifest_path,
            );
            true
        } else {
            false
        };
        let args = cap_obj.get("arguments");

        let mut requires_reason = false;
        let mut is_ui_or_control = false;
        match id {
            "fs:mount" => {
                requires_reason = true;
                let mut seg_count = 0usize;
                if let Some(arg_val) = args {
                    let arg_obj = arg_val.as_object().unwrap_or_else(|| {
                        panic!(
                            "invalid package.json {}: {unit_label}.capabilities[{cidx}].arguments must be an object",
                            manifest_path.display()
                        )
                    });
                    for k in arg_obj.keys() {
                        if !matches!(k.as_str(), "path" | "mode") {
                            panic!(
                                "invalid package.json {}: {unit_label}.capabilities[{cidx}].arguments has unknown field {k:?}",
                                manifest_path.display()
                            );
                        }
                    }
                    if let Some(path_val) = arg_obj.get("path") {
                        let path_str = path_val.as_str().unwrap_or_else(|| {
                            panic!(
                                "invalid package.json {}: {unit_label}.capabilities[{cidx}].arguments.path must be a string",
                                manifest_path.display()
                            )
                        });
                        seg_count = validate_normalized_fs_path(
                            path_str,
                            &format!("{unit_label}.capabilities[{cidx}].arguments.path"),
                            manifest_path,
                        );
                    }
                    if let Some(mode_val) = arg_obj.get("mode") {
                        let mode = mode_val.as_str().unwrap_or_default();
                        if !matches!(mode, "ro" | "rw") {
                            panic!(
                                "invalid package.json {}: {unit_label}.capabilities[{cidx}].arguments.mode must be 'ro' or 'rw'",
                                manifest_path.display()
                            );
                        }
                    }
                }
                if seg_count <= 1 {
                    unit_flags |= FLAG_RAW_ROOT_STORAGE;
                }
            }
            "fs:local" => {
                requires_reason = true;
                if args.is_some() {
                    panic!(
                        "invalid package.json {}: {unit_label}.capabilities[{cidx}] 'fs:local' does not accept arguments",
                        manifest_path.display()
                    );
                }
                unit_flags |= FLAG_RAW_ROOT_STORAGE;
            }
            "srv:connect" => {
                let arg_obj = args.and_then(Value::as_object).unwrap_or_else(|| {
                    panic!(
                        "invalid package.json {}: {unit_label}.capabilities[{cidx}] 'srv:connect' requires an arguments object",
                        manifest_path.display()
                    )
                });
                for k in arg_obj.keys() {
                    if k != "contracts" {
                        panic!(
                            "invalid package.json {}: {unit_label}.capabilities[{cidx}].arguments has unknown field {k:?}",
                            manifest_path.display()
                        );
                    }
                }
                let contracts = arg_obj
                    .get("contracts")
                    .and_then(Value::as_array)
                    .filter(|arr| !arr.is_empty())
                    .unwrap_or_else(|| {
                        panic!(
                            "invalid package.json {}: {unit_label}.capabilities[{cidx}].arguments.contracts must be a non-empty array",
                            manifest_path.display()
                        )
                    });
                for raw_c in contracts {
                    let c = raw_c.as_str().unwrap_or_else(|| {
                        panic!(
                            "invalid package.json {}: {unit_label}.capabilities[{cidx}].arguments.contracts entries must be strings",
                            manifest_path.display()
                        )
                    });
                    if c == "*" {
                        requires_reason = true;
                    } else if KERNEL_CONTRACTS.contains(&c) {
                        if is_kernel_contract_tier2(c) {
                            requires_reason = true;
                        }
                        if is_kernel_contract_ui_or_control_plane(c) {
                            is_ui_or_control = true;
                        }
                        if is_kernel_contract_host_control_plane(c) {
                            unit_flags |= FLAG_HOST_CONTROL_PLANE;
                        }
                    } else if is_valid_userland_contract(c) {
                        if matches!(c, "sys.domains@1" | "sys.pubsub@1" | "sys.stream@1") {
                            panic!(
                                "invalid package.json {}: {unit_label}.capabilities[{cidx}] legacy service alias {c:?} is forbidden; use canonical kernel.* contract",
                                manifest_path.display()
                            );
                        }
                    } else {
                        panic!(
                            "invalid package.json {}: {unit_label}.capabilities[{cidx}] invalid contract {c:?}",
                            manifest_path.display()
                        );
                    }
                }
            }
            "io:http" => {
                requires_reason = true;
                let arg_obj = args.and_then(Value::as_object).unwrap_or_else(|| {
                    panic!(
                        "invalid package.json {}: {unit_label}.capabilities[{cidx}] 'io:http' requires an arguments object",
                        manifest_path.display()
                    )
                });
                for k in arg_obj.keys() {
                    if k != "hosts" {
                        panic!(
                            "invalid package.json {}: {unit_label}.capabilities[{cidx}].arguments has unknown field {k:?}",
                            manifest_path.display()
                        );
                    }
                }
                let hosts = arg_obj
                    .get("hosts")
                    .and_then(Value::as_array)
                    .filter(|arr| !arr.is_empty())
                    .unwrap_or_else(|| {
                        panic!(
                            "invalid package.json {}: {unit_label}.capabilities[{cidx}].arguments.hosts must be a non-empty array",
                            manifest_path.display()
                        )
                    });
                for raw_h in hosts {
                    let h = raw_h.as_str().unwrap_or_else(|| {
                        panic!(
                            "invalid package.json {}: {unit_label}.capabilities[{cidx}].arguments.hosts entries must be strings",
                            manifest_path.display()
                        )
                    });
                    if !is_valid_http_host_pattern(h) {
                        panic!(
                            "invalid package.json {}: {unit_label}.capabilities[{cidx}] invalid io:http host pattern {h:?}",
                            manifest_path.display()
                        );
                    }
                }
            }
            "io:media" => {
                requires_reason = true;
                is_ui_or_control = true;
                if let Some(arg_val) = args {
                    let arg_obj = arg_val.as_object().unwrap_or_else(|| {
                        panic!(
                            "invalid package.json {}: {unit_label}.capabilities[{cidx}].arguments must be an object",
                            manifest_path.display()
                        )
                    });
                    for k in arg_obj.keys() {
                        if k != "scope" {
                            panic!(
                                "invalid package.json {}: {unit_label}.capabilities[{cidx}].arguments has unknown field {k:?}",
                                manifest_path.display()
                            );
                        }
                    }
                    if let Some(scope_val) = arg_obj.get("scope")
                        && scope_val.as_str() != Some("microphone")
                    {
                        panic!(
                            "invalid package.json {}: {unit_label}.capabilities[{cidx}].arguments.scope must be 'microphone'",
                            manifest_path.display()
                        );
                    }
                }
            }
            "io:shell" => {
                requires_reason = true;
                if args.is_some() {
                    panic!(
                        "invalid package.json {}: {unit_label}.capabilities[{cidx}] 'io:shell' does not accept arguments",
                        manifest_path.display()
                    );
                }
            }
            other => {
                panic!(
                    "invalid package.json {}: {unit_label}.capabilities[{cidx}] unknown capability id {other:?}",
                    manifest_path.display()
                );
            }
        }

        if unit_kind != "surface" && is_ui_or_control {
            panic!(
                "invalid package.json {}: headless {unit_label} cannot request UI/control-plane capability {id:?}",
                manifest_path.display()
            );
        }
        if requires_reason && !has_reason {
            panic!(
                "invalid package.json {}: {unit_label}.capabilities[{cidx}] ({id}) requires a non-empty localized reason",
                manifest_path.display()
            );
        }
    }

    if (unit_flags & FLAG_RAW_ROOT_STORAGE) != 0 && (unit_flags & FLAG_HOST_CONTROL_PLANE) != 0 {
        panic!(
            "invalid package.json {}: {unit_label} violates privilege isolation (cannot combine raw root storage with host control-plane capabilities)",
            manifest_path.display()
        );
    }
    unit_flags
}

fn validate_unit_provides(provides_val: Option<&Value>, unit_label: &str, manifest_path: &Path) {
    let Some(val) = provides_val else {
        return;
    };
    let arr = val.as_array().unwrap_or_else(|| {
        panic!(
            "invalid package.json {}: {unit_label}.provides must be an array",
            manifest_path.display()
        )
    });
    for (pidx, item) in arr.iter().enumerate() {
        let contract = item.as_str().unwrap_or_else(|| {
            panic!(
                "invalid package.json {}: {unit_label}.provides[{pidx}] must be a string",
                manifest_path.display()
            )
        });
        if !is_valid_userland_contract(contract) {
            panic!(
                "invalid package.json {}: {unit_label}.provides[{pidx}] invalid userland contract {contract:?}",
                manifest_path.display()
            );
        }
    }
}

fn validate_space_app_fields(space_app_obj: &Map<String, Value>, manifest_path: &Path) {
    const ALLOWED_KEYS: &[&str] = &[
        "schemaVersion",
        "displayName",
        "description",
        "icon",
        "entry",
        "uiKit",
        "launchType",
        "role",
        "exported",
        "provides",
        "capabilities",
        "triggers",
        "units",
        "build",
    ];
    for key in space_app_obj.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            panic!(
                "invalid package.json {}: unknown spaceApp field {key:?}",
                manifest_path.display()
            );
        }
    }
}

fn validate_unit_fields(unit_obj: &Map<String, Value>, unit_label: &str, manifest_path: &Path) {
    const ALLOWED_UNIT_KEYS: &[&str] = &[
        "id",
        "kind",
        "entry",
        "uiKit",
        "launchType",
        "role",
        "exported",
        "activation",
        "idleTimeoutSecs",
        "maxDurationSecs",
        "provides",
        "capabilities",
        "triggers",
        "wants",
        "after",
    ];
    for key in unit_obj.keys() {
        if !ALLOWED_UNIT_KEYS.contains(&key.as_str()) {
            panic!(
                "invalid package.json {}: {unit_label} has unknown field {key:?}",
                manifest_path.display()
            );
        }
    }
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
    let parsed: Value = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", manifest_path.display()));
    let obj = parsed.as_object().unwrap_or_else(|| {
        panic!(
            "invalid package.json {}: root value must be a JSON object",
            manifest_path.display()
        )
    });

    let id = match obj.get("name") {
        Some(Value::String(s)) => s.as_str(),
        other => panic!(
            "invalid package.json {}: name must be a string, got {other:?}",
            manifest_path.display()
        ),
    };
    if id != dir_name {
        panic!(
            "invalid package.json {}: name {id:?} does not match directory name {dir_name:?}",
            manifest_path.display()
        );
    }
    if !is_valid_reverse_dns_id(id) {
        panic!(
            "invalid package.json {}: name {id:?} is not a valid reverse-DNS identifier",
            manifest_path.display()
        );
    }
    match obj.get("version") {
        Some(Value::String(s)) if is_valid_semver(s) => {}
        other => panic!(
            "invalid package.json {}: version must be a valid SemVer string, got {other:?}",
            manifest_path.display()
        ),
    }

    let space_app_obj = match obj.get("spaceApp") {
        Some(Value::Object(map)) => map,
        other => panic!(
            "invalid package.json {}: spaceApp must be a JSON object, got {other:?}",
            manifest_path.display()
        ),
    };

    validate_space_app_fields(space_app_obj, &manifest_path);

    match space_app_obj.get("schemaVersion") {
        Some(Value::Number(n)) if n.as_u64() == Some(1) => {}
        other => panic!(
            "invalid package.json {}: spaceApp.schemaVersion must be integer 1, got {other:?}",
            manifest_path.display()
        ),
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
        Some(Value::String(s)) => validate_safe_rel_entry(s, &manifest_path),
        other => panic!(
            "invalid package.json {}: spaceApp.icon must be a non-empty relative path, got {other:?}",
            manifest_path.display()
        ),
    };
    let icon_ext = icon_rel
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    if !matches!(
        icon_ext.as_deref(),
        Some("svg" | "png" | "webp" | "jpg" | "jpeg" | "gif")
    ) {
        panic!(
            "invalid package.json {}: unsupported spaceApp.icon extension {:?} (expected .svg, .png, .webp, .jpg, or .gif)",
            manifest_path.display(),
            icon_rel
        );
    }
    let icon_target = app_dir.join(&icon_rel);
    if !icon_target.is_file() {
        panic!(
            "invalid package.json {}: declared spaceApp.icon {:?} does not exist at {}",
            manifest_path.display(),
            icon_rel,
            icon_target.display()
        );
    }

    let has_single_unit_fields = space_app_obj.contains_key("entry")
        || space_app_obj.contains_key("uiKit")
        || space_app_obj.contains_key("launchType")
        || space_app_obj.contains_key("role")
        || space_app_obj.contains_key("exported")
        || space_app_obj.contains_key("provides")
        || space_app_obj.contains_key("capabilities")
        || space_app_obj.contains_key("triggers");

    let mut declared_entries: Vec<String> = Vec::new();
    let mut pkg_flags = 0u8;

    if let Some(units_val) = space_app_obj.get("units") {
        if has_single_unit_fields {
            panic!(
                "invalid package.json {}: spaceApp cannot combine top-level single-unit fields with 'units'",
                manifest_path.display()
            );
        }
        let units = match units_val {
            Value::Array(arr) if !arr.is_empty() => arr,
            _ => panic!(
                "invalid package.json {}: spaceApp.units must be a non-empty array",
                manifest_path.display()
            ),
        };
        let mut seen_unit_ids = BTreeSet::new();
        for (idx, unit) in units.iter().enumerate() {
            let unit_label = format!("spaceApp.units[{idx}]");
            let unit_obj = unit.as_object().unwrap_or_else(|| {
                panic!(
                    "invalid package.json {}: {unit_label} must be an object",
                    manifest_path.display()
                )
            });
            validate_unit_fields(unit_obj, &unit_label, &manifest_path);
            let unit_id = unit_obj
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_else(|| {
                    panic!(
                        "invalid package.json {}: {unit_label}.id must be a string",
                        manifest_path.display()
                    )
                });
            if !is_valid_unit_id(unit_id) {
                panic!(
                    "invalid package.json {}: {unit_label}.id {unit_id:?} is invalid",
                    manifest_path.display()
                );
            }
            if !seen_unit_ids.insert(unit_id.to_owned()) {
                panic!(
                    "invalid package.json {}: duplicate unit id {unit_id:?}",
                    manifest_path.display()
                );
            }
            let unit_kind = match unit_obj.get("kind") {
                None => "surface",
                Some(Value::String(k))
                    if matches!(k.as_str(), "surface" | "service" | "oneshot") =>
                {
                    k.as_str()
                }
                other => panic!(
                    "invalid package.json {}: {unit_label}.kind must be surface|service|oneshot, got {other:?}",
                    manifest_path.display()
                ),
            };
            match unit_obj.get("entry") {
                Some(Value::String(s)) => declared_entries.push(s.clone()),
                other => panic!(
                    "invalid package.json {}: {unit_label}.entry must be a string, got {other:?}",
                    manifest_path.display()
                ),
            }
            validate_unit_provides(unit_obj.get("provides"), &unit_label, &manifest_path);
            if let Some(caps_val) = unit_obj.get("capabilities") {
                let caps = caps_val.as_array().unwrap_or_else(|| {
                    panic!(
                        "invalid package.json {}: {unit_label}.capabilities must be an array",
                        manifest_path.display()
                    )
                });
                pkg_flags |=
                    validate_unit_capabilities(caps, unit_kind, &unit_label, &manifest_path);
            }
        }
    } else {
        match space_app_obj.get("entry") {
            Some(Value::String(s)) => declared_entries.push(s.clone()),
            other => panic!(
                "invalid package.json {}: spaceApp.entry must be a string when 'units' is absent, got {other:?}",
                manifest_path.display()
            ),
        }
        validate_unit_provides(space_app_obj.get("provides"), "spaceApp", &manifest_path);
        if let Some(caps_val) = space_app_obj.get("capabilities") {
            let caps = caps_val.as_array().unwrap_or_else(|| {
                panic!(
                    "invalid package.json {}: spaceApp.capabilities must be an array",
                    manifest_path.display()
                )
            });
            pkg_flags |= validate_unit_capabilities(caps, "surface", "spaceApp", &manifest_path);
        }
    }

    if (pkg_flags & FLAG_RAW_ROOT_STORAGE) != 0 && (pkg_flags & FLAG_HOST_CONTROL_PLANE) != 0 {
        panic!(
            "invalid package.json {}: package violates privilege isolation (cannot combine raw root storage with host control-plane capabilities across units)",
            manifest_path.display()
        );
    }

    for entry in declared_entries {
        let rel = validate_safe_rel_entry(&entry, &manifest_path);
        let target = app_dir.join(&rel);
        if !target.is_file() {
            panic!(
                "invalid package.json {}: declared entry {entry:?} does not exist at {}",
                manifest_path.display(),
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
        let parsed: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", pkg_path.display()));
        let app_id = parsed
            .as_object()
            .and_then(|map| map.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| panic!("{} missing non-empty string 'name'", pkg_path.display()))
            .to_owned();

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

    for (fs_path, abs_path) in &files {
        println!("cargo:rerun-if-changed={}", abs_path.display());
        let bytes = fs::read(abs_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", abs_path.display()));
        let size = u64::try_from(bytes.len()).expect("asset size fits u64");
        let digest = *blake3::hash(&bytes).as_bytes();
        if let Some(rest) = fs_path.strip_prefix("/apps/")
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
        asset_entries.push((fs_path.clone(), size, digest, abs_str));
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
    for (fs_path, size, digest, _) in &asset_entries {
        writeln!(
            out,
            "    SystemAssetMeta {{ path: {fs_path:?}, size: {size}_u64, blake3: {digest:?} }},"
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
    for (fs_path, _, _, abs_str) in &asset_entries {
        writeln!(out, "    ({fs_path:?}, include_bytes!({abs_str:?})),").unwrap();
    }
    writeln!(out, "];").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "#[cfg(feature = \"web-lazy-assets\")]").unwrap();
    writeln!(out, "const SYSTEM_ASSETS: &[(&str, &[u8])] = &[").unwrap();
    for (fs_path, _, _, abs_str) in &asset_entries {
        if fs_path.ends_with("/package.json")
            || fs_path.ends_with("/SKILL.md")
            || fs_path.ends_with("/assets/icon.svg")
            || fs_path.ends_with("/assets/icon.webp")
            || fs_path.ends_with("/assets/icon.png")
            || fs_path.ends_with("/assets/icon.jpg")
            || fs_path.ends_with("/assets/icon.jpeg")
            || fs_path.ends_with("/assets/icon.gif")
        {
            writeln!(out, "    ({fs_path:?}, include_bytes!({abs_str:?})),").unwrap();
        }
    }
    writeln!(out, "];").unwrap();
}
