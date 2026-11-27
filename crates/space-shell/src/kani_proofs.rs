//! Focused Kani symbolic proofs for `space-shell` filesystem permission policy
//! fail-closed tag decoding and `/tmp` boundary isolation.

use crate::permission_fs::{FsOperation, ShellFsPolicy};
use crate::vfs_adapter::is_tmp_path_bytes;

/// Proves `ShellFsPolicy::from_tag` fails closed to `ReadOnly` across all 256 possible `u8`
/// atomic tags (only tags 1 and 2 yield `ReadWrite` / `ReadOnlyWithTmp`), preserves roundtrip
/// tag bijection, and classifies every `FsOperation` mutation exhaustively.
#[kani::proof]
fn shell_fs_policy_full_u8_tag_fail_closed_and_mutation_coverage() {
    let raw_tag: u8 = kani::any();
    let policy = ShellFsPolicy::from_tag(raw_tag);
    match raw_tag {
        1 => assert_eq!(policy, ShellFsPolicy::ReadWrite),
        2 => assert_eq!(policy, ShellFsPolicy::ReadOnlyWithTmp),
        _ => assert_eq!(policy, ShellFsPolicy::ReadOnly),
    }

    assert_eq!(
        ShellFsPolicy::from_tag(ShellFsPolicy::ReadOnly.to_tag()),
        ShellFsPolicy::ReadOnly
    );
    assert_eq!(
        ShellFsPolicy::from_tag(ShellFsPolicy::ReadWrite.to_tag()),
        ShellFsPolicy::ReadWrite
    );
    assert_eq!(
        ShellFsPolicy::from_tag(ShellFsPolicy::ReadOnlyWithTmp.to_tag()),
        ShellFsPolicy::ReadOnlyWithTmp
    );

    let op_idx: u8 = kani::any();
    kani::assume(op_idx < 14);
    let op = match op_idx {
        0 => FsOperation::Read,
        1 => FsOperation::Write,
        2 => FsOperation::Append,
        3 => FsOperation::Mkdir,
        4 => FsOperation::Remove,
        5 => FsOperation::Stat,
        6 => FsOperation::ReadDir,
        7 => FsOperation::Exists,
        8 => FsOperation::Rename,
        9 => FsOperation::Copy,
        10 => FsOperation::Symlink,
        11 => FsOperation::ReadLink,
        12 => FsOperation::Chmod,
        _ => FsOperation::SetModifiedTime,
    };
    let is_read_only_op = matches!(
        op,
        FsOperation::Read
            | FsOperation::Stat
            | FsOperation::ReadDir
            | FsOperation::Exists
            | FsOperation::ReadLink
    );
    assert_eq!(op.is_mutation(), !is_read_only_op);
}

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
