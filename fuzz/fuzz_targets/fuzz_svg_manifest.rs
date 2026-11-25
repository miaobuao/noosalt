#![no_main]

use libfuzzer_sys::fuzz_target;
use space_os::runtime_services::manifest::AppManifest;
use space_os::runtime_services::space_meta::{SpaceManifest, validate_safe_svg};

fuzz_target!(|data: &[u8]| {
    // Must never panic on arbitrary bytes, invalid UTF-8, or crafted XML/CSS.
    if validate_safe_svg(data).is_ok() {
        let text = std::str::from_utf8(data).expect("validated SVG must be UTF-8");
        let lower = text.to_ascii_lowercase();
        assert!(!lower.contains("<script"));
        assert!(!lower.contains("<foreignobject"));
        assert!(!lower.contains("javascript:"));
    }

    let _ = SpaceManifest::parse_validated(data);
    let _ = AppManifest::parse_validated(data, "org.example.fuzzed", false);
});
