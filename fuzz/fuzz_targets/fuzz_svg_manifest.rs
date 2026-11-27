#![no_main]

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use space_os::runtime_services::manifest::{
    AppManifest, http_host_matches_pattern, topic_pattern_matches, validate_app_mount_point,
    validate_event_topic, validate_http_host_pattern, validate_package_id, validate_semver,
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
    // 1. Raw SVG sanitizer & icon magic-byte sniffer must never panic or accept active SVG vectors.
    if validate_safe_svg(data).is_ok() {
        let text = std::str::from_utf8(data).expect("validated SVG must be UTF-8");
        let lower = text.to_ascii_lowercase();
        assert!(!lower.contains("<script"));
        assert!(!lower.contains("<foreignobject"));
        assert!(!lower.contains("javascript:"));
    }
    let _ = validate_and_encode_icon("icon.svg", data);
    let _ = validate_and_encode_icon("icon.png", data);
    let _ = validate_and_encode_icon("icon.bin", data);

    // 2. Raw manifest parsing on arbitrary bytes.
    let _ = SpaceManifest::parse_validated(data);
    let _ = AppManifest::parse_validated(data, "org.example.fuzzed", false);

    // 3. Direct fuzzing of pure manifest & routing validators.
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(pat) = validate_http_host_pattern(text) {
            assert!(
                !pat.contains("localhost"),
                "static host allowlist accepted localhost: {pat}"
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
        let _ = validate_event_topic(text, false);
        let _ = validate_event_topic(text, true);
        let _ = topic_pattern_matches(text, text);
        let _ = validate_package_id(text);
        let _ = validate_semver(text);
        if let Ok(mp) = validate_app_mount_point(text) {
            assert!(!mp.is_root());
        }
    }

    // 4. Structure-aware JSON manifest fuzzing to penetrate past serde_json into semantic validators.
    let mut u = Unstructured::new(data);
    if let (Ok(pkg), Ok(ver), Ok(host), Ok(mount), Ok(topic), Ok(with_http), Ok(with_files)) = (
        u.arbitrary::<String>(),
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
        let topic_esc = escape_json_str(&topic);

        let mut caps = Vec::new();
        if with_http {
            caps.push(format!(
                r#"{{"id":"com.noosalt.net@1:http","hosts":["{host_esc}"]}}"#
            ));
        }
        if with_files {
            caps.push(r#"{"id":"com.noosalt.spaces@1:mount_files"}"#.to_owned());
        }
        let caps_json = caps.join(",");
        let app_json = format!(
            r#"{{"name":"{pkg_esc}","version":"{ver_esc}","noosalt":{{"schemaVersion":1,"displayName":{{"en":"Fuzzed"}},"icon":"assets/icon.svg","entry":"index.html","capabilities":[{caps_json}],"mounts":[{{"mountPoint":"{mount_esc}","kind":"space_files"}}],"events":{{"subscribe":["{topic_esc}"]}}}}}}"#
        );
        let parsed = AppManifest::parse_validated(app_json.as_bytes(), &pkg, false);
        if with_http && with_files {
            assert!(
                parsed.is_err(),
                "mutual exclusion violated: spaces@1:mount_files combined with net@1:http"
            );
        }

        let space_json =
            format!(r#"{{"schemaVersion":1,"name":"{pkg_esc}","icon":"{mount_esc}"}}"#);
        let _ = SpaceManifest::parse_validated(space_json.as_bytes());
    }
});
