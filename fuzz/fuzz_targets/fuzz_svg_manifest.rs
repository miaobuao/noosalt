#![no_main]

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use space_os::runtime_services::manifest::{
    AppManifest, GrantedCapability, http_host_matches_pattern, validate_http_host_pattern,
    validate_package_id, validate_semver,
};
use space_os::runtime_services::process::is_loopback_or_private_literal;
use space_os::runtime_services::space_meta::{
    SpaceManifest, validate_and_encode_icon, validate_safe_svg,
};

fn escape_json_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fuzz_target!(|data: &[u8]| {
    // 1. SVG & raster icon validators must never panic and must block active SVG XSS vectors.
    if validate_safe_svg(data).is_ok() {
        let lower = String::from_utf8_lossy(data).to_ascii_lowercase();
        assert!(!lower.contains("<script"));
        assert!(!lower.contains("<foreignobject"));
        assert!(!lower.contains("javascript:"));
    }
    for ext in ["icon.svg", "icon.png", "icon.webp", "icon.gif", "icon.bin"] {
        if let Ok((detected_ext, data_url)) = validate_and_encode_icon(ext, data) {
            assert!(matches!(detected_ext, "svg" | "png" | "jpg" | "webp" | "gif"));
            assert!(data_url.starts_with("data:image/"));
        }
    }

    // 2. Raw manifest parsing on arbitrary bytes.
    let _ = SpaceManifest::parse_validated(data);
    let _ = AppManifest::parse_validated(data, "org.example.fuzzed");

    // 3. Direct fuzzing of pure manifest & routing validators.
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(pat) = validate_http_host_pattern(text) {
            let domain = pat.strip_prefix("*.").unwrap_or(&pat);
            assert!(
                domain != "localhost" && !domain.ends_with(".localhost"),
                "static host allowlist accepted localhost: {pat}"
            );
            assert!(
                domain == "*"
                    || !domain
                        .rsplit('.')
                        .next()
                        .unwrap_or("")
                        .bytes()
                        .all(|b| b.is_ascii_digit()),
                "static host allowlist accepted numeric TLD / IP literal: {pat}"
            );
            assert!(!pat.contains('/'));
            assert!(!pat.contains(':'));
            let _ = http_host_matches_pattern(&pat, text);
            assert!(
                !http_host_matches_pattern(&pat, ""),
                "empty host must never match"
            );
        }
        let _ = is_loopback_or_private_literal(text);
        let _ = validate_package_id(text);
        let _ = validate_semver(text);
        let _ = GrantedCapability::parse_key(text);
    }

    // 4. Structure-aware JSON manifest fuzzing to penetrate past serde_json into semantic validators.
    let mut u = Unstructured::new(data);
    if let (Ok(pkg), Ok(ver), Ok(host), Ok(mount), Ok(with_wm), Ok(with_raw_root)) = (
        u.arbitrary::<String>(),
        u.arbitrary::<String>(),
        u.arbitrary::<String>(),
        u.arbitrary::<String>(),
        u.arbitrary::<bool>(),
        u.arbitrary::<bool>(),
    ) {
        let pkg_esc = escape_json_str(&pkg);
        let ver_esc = escape_json_str(&ver);
        let host_esc = escape_json_str(&host);
        let mount_esc = escape_json_str(&mount);

        let mut caps = Vec::new();
        if with_wm {
            caps.push(
                r#"{"id":"srv:connect","arguments":{"contracts":["kernel.wm@1"]},"reason":{"en":"WM"}}"#
                    .to_owned(),
            );
        }
        if with_raw_root {
            caps.push(
                r#"{"id":"vfs:mount","arguments":{"path":"/data","mode":"ro"},"reason":{"en":"Browse data"}}"#
                    .to_owned(),
            );
        }
        if !host_esc.is_empty() {
            caps.push(format!(
                r#"{{"id":"io:http","arguments":{{"hosts":["{host_esc}"]}},"reason":{{"en":"Net"}}}}"#
            ));
        }
        let caps_json = caps.join(",");
        let app_json = format!(
            r#"{{"name":"{pkg_esc}","version":"{ver_esc}","spaceApp":{{"schemaVersion":1,"displayName":{{"en":"Fuzzed"}},"icon":"assets/icon.svg","entry":"index.html","capabilities":[{caps_json}]}}}}"#
        );
        let parsed = AppManifest::parse_validated(app_json.as_bytes(), &pkg);
        if with_wm && with_raw_root {
            assert!(
                parsed.is_err(),
                "privilege isolation violated: vfs:mount(/data) combined with kernel.wm@1"
            );
        }

        let space_json =
            format!(r#"{{"schemaVersion":1,"name":"{pkg_esc}","icon":"{mount_esc}"}}"#);
        let _ = SpaceManifest::parse_validated(space_json.as_bytes());
    }
});
