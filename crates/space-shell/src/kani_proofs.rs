//! Focused Kani symbolic proof for `space-shell` `/tmp` path segment boundary isolation.

use crate::vfs_adapter::is_tmp_path_bytes;

/// Proves `is_tmp_path_bytes` enforces strict segment-boundary isolation over all arbitrary
/// 0..=6 byte virtual paths: accepts ONLY `"/tmp"` or `"/tmp/..."`, rejecting `"/tmp2"`,
/// `"/tmpa"`, `"/space"`, `"tmp"`, and every shorter or sibling prefix.
#[kani::proof]
#[kani::unwind(8)]
fn is_tmp_path_segment_boundary_isolation() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let path = &buf[..len];

    let allowed = is_tmp_path_bytes(path);
    if allowed {
        assert!(len >= 4);
        assert_eq!(path[0], b'/');
        assert_eq!(path[1], b't');
        assert_eq!(path[2], b'm');
        assert_eq!(path[3], b'p');
        if len > 4 {
            assert_eq!(path[4], b'/');
        }
    } else if len >= 4 && path[0] == b'/' && path[1] == b't' && path[2] == b'm' && path[3] == b'p' {
        assert!(len >= 5 && path[4] != b'/');
    }
}
