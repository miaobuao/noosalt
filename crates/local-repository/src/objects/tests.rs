use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use protocol_crypto::{
    EntropySource, EntropyUnavailable, ObjectBinding, SealedObject, open_object, seal_object,
};
use protocol_types::cipher::CipherKind;
use protocol_types::{AccessDomainId, CanonicalSet};

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Boundary {
    Written,
    FileSynced,
    Linked,
    Published,
    Cleaned,
    BeforeRemove,
    Removed,
    RemovalSynced,
}

const BOUNDARIES: [Boundary; 5] = [
    Boundary::Written,
    Boundary::FileSynced,
    Boundary::Linked,
    Boundary::Published,
    Boundary::Cleaned,
];
const STORE: LocalStoreId = LocalStoreId::from_bytes([0x31; 32]);
const PLAINTEXT: &[u8] = b"opaque file body\0\xff, never a database record";
const REMOVAL_BOUNDARIES: [Boundary; 3] = [
    Boundary::BeforeRemove,
    Boundary::Removed,
    Boundary::RemovalSynced,
];

impl FileObjectRepository {
    pub(super) fn inject(&mut self, boundary: Boundary) -> Result<(), RepositoryError> {
        if self.fault.is_some_and(|(expected, _)| expected == boundary) {
            let (_, exit) = self.fault.take().unwrap();
            if exit {
                std::process::exit(0);
            }
            return Err(RepositoryError::OutcomeUnknown);
        }
        Ok(())
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "noosalt-objects-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("{error}"),
            }
        }
    }

    fn root(&self) -> PathBuf {
        self.0.join("repository")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Entropy(u8);
impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(self.0);
        self.0 = self.0.wrapping_add(1);
        Ok(())
    }
}

fn large_sample_plaintext() -> Vec<u8> {
    let mut buf = vec![0x4b; INLINE_OBJECT_MAX_BYTES + 4096];
    buf[..PLAINTEXT.len()].copy_from_slice(PLAINTEXT);
    buf
}

fn sample() -> SealedObject {
    let plaintext = large_sample_plaintext();
    seal_object(
        AccessDomainId::from_bytes([0x41; 32]),
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        &plaintext,
        &mut Entropy(0x60),
    )
    .unwrap()
}

#[test]
fn objects_are_immutable_private_and_durable_without_claiming_decryption_or_backup() {
    let scratch = Scratch::new();
    let mut repository = FileObjectRepository::create(scratch.root(), STORE).unwrap();
    assert_eq!(repository.store_id(), STORE);
    assert!(matches!(
        FileObjectRepository::create(scratch.root(), STORE),
        Err(RepositoryError::Conflict)
    ));
    assert!(matches!(
        FileObjectRepository::open(scratch.root()),
        Err(RepositoryError::Busy)
    ));
    let sealed = sample();
    let id = repository.publish(&sealed.object).unwrap();
    assert_eq!(id, sealed.object.id());
    let path = repository.object_path(id);
    let inode = path.metadata().unwrap().ino();
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(
        scratch.root().metadata().unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(repository.publish(&sealed.object), Ok(id));
    assert_eq!(path.metadata().unwrap().ino(), inode);
    assert_eq!(
        std::fs::read_dir(scratch.root().join("staging"))
            .unwrap()
            .count(),
        0
    );
    let bytes = std::fs::read(&path).unwrap();
    for private in [PLAINTEXT, sealed.key.expose_secret().as_slice()] {
        assert!(!bytes.windows(private.len()).any(|window| window == private));
    }
    drop(repository);
    let repository = FileObjectRepository::open(scratch.root()).unwrap();
    assert_eq!(repository.store_id(), STORE);
    let object = repository.read(id).unwrap().unwrap();
    assert_eq!(object, sealed.object);
    let expected_plaintext = large_sample_plaintext();
    assert_eq!(
        open_object(
            &object,
            ObjectBinding {
                object_id: id,
                domain_id: object.header.domain_id,
                kind: object.header.kind,
                plaintext_length: expected_plaintext.len() as u64
            },
            &sealed.key
        )
        .unwrap()
        .as_bytes(),
        expected_plaintext.as_slice()
    );
    assert_eq!(repository.read(ObjectId::from_bytes([0; 32])), Ok(None));
}

#[test]
fn repository_format_is_canonical_and_cannot_silently_relabel_a_namespace() {
    let scratch = Scratch::new();
    drop(FileObjectRepository::create(scratch.root(), STORE).unwrap());
    let format = scratch.root().join("format");
    let valid = std::fs::read(&format).unwrap();
    let mut unsupported = valid.clone();
    unsupported[1] = 2;
    let mut bad_marker = valid.clone();
    bad_marker[4] ^= 1;
    let mut trailing = valid.clone();
    trailing.push(0);
    for damaged in [
        unsupported,
        bad_marker,
        trailing,
        valid[..valid.len() - 1].to_vec(),
    ] {
        std::fs::write(&format, damaged).unwrap();
        assert!(matches!(
            FileObjectRepository::open(scratch.root()),
            Err(RepositoryError::Corrupt)
        ));
    }
    std::fs::write(format, valid).unwrap();
    assert_eq!(
        FileObjectRepository::open(scratch.root())
            .unwrap()
            .store_id(),
        STORE
    );
}

#[test]
fn malformed_inputs_corruption_and_symlinks_are_not_repaired_or_overwritten() {
    let scratch = Scratch::new();
    let mut repository = FileObjectRepository::create(scratch.root(), STORE).unwrap();
    let sealed = sample();
    for invalid in [
        {
            let mut object = sealed.object.clone();
            object.header.plaintext_length = u64::MAX;
            object
        },
        {
            let mut object = sealed.object.clone();
            object.header.storage_children = CanonicalSet::new(vec![ObjectId::from_bytes([1; 32])]);
            object
        },
    ] {
        assert_eq!(
            repository.publish(&invalid),
            Err(RepositoryError::InvalidTransaction)
        );
        assert!(CipherObjectV1::from_canonical_bytes(&invalid.to_canonical_bytes()).is_err());
        assert_eq!(
            std::fs::read_dir(scratch.root().join("objects"))
                .unwrap()
                .count(),
            0
        );
    }
    let id = repository.publish(&sealed.object).unwrap();
    let path = repository.object_path(id);
    let mut damaged = std::fs::read(&path).unwrap();
    damaged[0] ^= 1;
    std::fs::write(&path, &damaged).unwrap();
    assert_eq!(repository.read(id), Err(RepositoryError::Corrupt));
    assert_eq!(
        repository.publish(&sealed.object),
        Err(RepositoryError::Corrupt)
    );
    assert_eq!(std::fs::read(&path).unwrap(), damaged);
    assert_eq!(repository.read(id), Err(RepositoryError::OutcomeUnknown));
    repository.recover().unwrap();
    std::fs::remove_file(&path).unwrap();
    let external = scratch.0.join("external");
    std::fs::write(&external, sealed.object.to_canonical_bytes()).unwrap();
    symlink(&external, &path).unwrap();
    assert_eq!(repository.read(id), Err(RepositoryError::Corrupt));
    assert_eq!(
        repository.publish(&sealed.object),
        Err(RepositoryError::Corrupt)
    );
    assert!(path.is_symlink());
    assert_eq!(
        std::fs::read(&external).unwrap(),
        sealed.object.to_canonical_bytes()
    );
}

#[test]
fn every_uncertain_publish_boundary_blocks_reads_until_recovery_and_keeps_staged_evidence() {
    let sealed = sample();
    let id = sealed.object.id();
    for boundary in BOUNDARIES {
        let scratch = Scratch::new();
        let mut repository = FileObjectRepository::create(scratch.root(), STORE).unwrap();
        repository.fault = Some((boundary, false));
        assert_eq!(
            repository.publish(&sealed.object),
            Err(RepositoryError::OutcomeUnknown)
        );
        assert_eq!(repository.read(id), Err(RepositoryError::OutcomeUnknown));
        assert_eq!(
            repository.publish(&sealed.object),
            Err(RepositoryError::OutcomeUnknown)
        );
        let staged: Vec<_> = std::fs::read_dir(scratch.root().join("staging"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        repository.recover().unwrap();
        assert_eq!(
            repository.read(id).unwrap().is_some(),
            boundary >= Boundary::Linked
        );
        for path in &staged {
            assert!(path.exists());
        }
        assert_eq!(repository.publish(&sealed.object), Ok(id));
        assert_eq!(repository.read(id), Ok(Some(sealed.object.clone())));
        // Recovery/retry never treats unreferenced staging as permission to GC.
        for path in &staged {
            assert!(path.exists());
        }
    }
    let scratch = Scratch::new();
    let mut repository = FileObjectRepository::create(scratch.root(), STORE).unwrap();
    let orphan = scratch
        .root()
        .join("staging")
        .join(format!("{}.0000000000000000", object_name(id)));
    std::fs::write(&orphan, b"partial ciphertext").unwrap();
    repository.recover().unwrap();
    assert_eq!(repository.publish(&sealed.object), Ok(id));
    assert_eq!(std::fs::read(orphan).unwrap(), b"partial ciphertext");
}

#[test]
fn process_exit_at_every_publish_boundary_exposes_only_complete_objects_after_recovery() {
    let sealed = sample();
    let id = sealed.object.id();
    for (index, boundary) in BOUNDARIES.into_iter().enumerate() {
        let scratch = Scratch::new();
        drop(FileObjectRepository::create(scratch.root(), STORE).unwrap());
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "objects::tests::crash_worker",
                "--ignored",
                "--nocapture",
            ])
            .env("NOOSALT_TEST_OBJECT_ROOT", scratch.root())
            .env("NOOSALT_TEST_OBJECT_BOUNDARY", index.to_string())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut repository = FileObjectRepository::open(scratch.root()).unwrap();
        assert_eq!(
            repository.read(id).unwrap().is_some(),
            boundary >= Boundary::Linked
        );
        assert_eq!(repository.publish(&sealed.object), Ok(id));
        assert_eq!(repository.read(id), Ok(Some(sealed.object.clone())));
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn crash_worker() {
    let root = PathBuf::from(std::env::var_os("NOOSALT_TEST_OBJECT_ROOT").unwrap());
    let boundary: usize = std::env::var("NOOSALT_TEST_OBJECT_BOUNDARY")
        .unwrap()
        .parse()
        .unwrap();
    let mut repository = FileObjectRepository::open(root).unwrap();
    repository.fault = Some((BOUNDARIES[boundary], true));
    repository.publish(&sample().object).unwrap();
    panic!("crash boundary was not reached");
}

#[test]
fn removal_is_durable_idempotent_and_never_erases_corruption_or_symlinks() {
    let scratch = Scratch::new();
    let mut repository = FileObjectRepository::create(scratch.root(), STORE).unwrap();
    let sealed = sample();
    let id = repository.publish(&sealed.object).unwrap();
    repository.remove(id).unwrap();
    assert_eq!(repository.read(id), Ok(None));
    repository.remove(id).unwrap();
    assert!(!repository.object_path(id).exists());
    repository.publish(&sealed.object).unwrap();
    let path = repository.object_path(id);
    let mut corrupt = std::fs::read(&path).unwrap();
    corrupt[0] ^= 1;
    std::fs::write(&path, &corrupt).unwrap();
    assert_eq!(repository.remove(id), Err(RepositoryError::Corrupt));
    assert_eq!(std::fs::read(&path).unwrap(), corrupt);
    repository.recover().unwrap();
    std::fs::remove_file(&path).unwrap();
    let outside = scratch.0.join("outside");
    std::fs::write(&outside, sealed.object.to_canonical_bytes()).unwrap();
    symlink(&outside, &path).unwrap();
    assert_eq!(repository.remove(id), Err(RepositoryError::Corrupt));
    assert!(path.is_symlink());
    assert_eq!(
        std::fs::read(outside).unwrap(),
        sealed.object.to_canonical_bytes()
    );
}

#[test]
fn every_uncertain_removal_boundary_blocks_object_io_until_recovery() {
    let sealed = sample();
    let id = sealed.object.id();
    for boundary in REMOVAL_BOUNDARIES {
        let scratch = Scratch::new();
        let mut repository = FileObjectRepository::create(scratch.root(), STORE).unwrap();
        repository.publish(&sealed.object).unwrap();
        repository.fault = Some((boundary, false));
        assert_eq!(repository.remove(id), Err(RepositoryError::OutcomeUnknown));
        assert_eq!(repository.read(id), Err(RepositoryError::OutcomeUnknown));
        assert_eq!(
            repository.publish(&sealed.object),
            Err(RepositoryError::OutcomeUnknown)
        );
        assert_eq!(repository.remove(id), Err(RepositoryError::OutcomeUnknown));
        repository.recover().unwrap();
        assert_eq!(
            repository.read(id).unwrap().is_some(),
            boundary == Boundary::BeforeRemove
        );
        repository.remove(id).unwrap();
        drop(repository);
        assert_eq!(
            FileObjectRepository::open(scratch.root()).unwrap().read(id),
            Ok(None)
        );
    }
}

#[test]
fn process_exit_on_each_removal_boundary_can_resume_without_claiming_an_old_barrier() {
    let sealed = sample();
    let id = sealed.object.id();
    for (index, boundary) in REMOVAL_BOUNDARIES.into_iter().enumerate() {
        let scratch = Scratch::new();
        let mut repository = FileObjectRepository::create(scratch.root(), STORE).unwrap();
        repository.publish(&sealed.object).unwrap();
        drop(repository);
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "objects::tests::removal_crash_worker",
                "--ignored",
                "--nocapture",
            ])
            .env("NOOSALT_TEST_OBJECT_ROOT", scratch.root())
            .env("NOOSALT_TEST_OBJECT_BOUNDARY", index.to_string())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut repository = FileObjectRepository::open(scratch.root()).unwrap();
        assert_eq!(
            repository.read(id).unwrap().is_some(),
            boundary == Boundary::BeforeRemove
        );
        repository.remove(id).unwrap();
        assert_eq!(repository.read(id), Ok(None));
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn removal_crash_worker() {
    let root = PathBuf::from(std::env::var_os("NOOSALT_TEST_OBJECT_ROOT").unwrap());
    let boundary: usize = std::env::var("NOOSALT_TEST_OBJECT_BOUNDARY")
        .unwrap()
        .parse()
        .unwrap();
    let mut repository = FileObjectRepository::open(root).unwrap();
    repository.fault = Some((REMOVAL_BOUNDARIES[boundary], true));
    repository.remove(sample().object.id()).unwrap();
    panic!("crash boundary was not reached");
}

#[test]
fn clean_recover_skips_redundant_directory_syncs_and_faults_restore_full_recovery() {
    let scratch = Scratch::new();
    let mut repository = FileObjectRepository::create(scratch.root(), STORE).unwrap();
    assert_eq!(repository.recover_syncs, 1);
    assert!(!repository.recovery_required);

    repository.recover().unwrap();
    assert_eq!(repository.recover_syncs, 1);

    let sealed = sample();
    let id = repository.publish(&sealed.object).unwrap();
    repository.recover().unwrap();
    assert_eq!(repository.recover_syncs, 1);

    drop(repository);
    let mut repository = FileObjectRepository::open(scratch.root()).unwrap();
    assert_eq!(repository.recover_syncs, 1);
    repository.recover().unwrap();
    assert_eq!(repository.recover_syncs, 1);

    let second_payload = vec![0x77; INLINE_OBJECT_MAX_BYTES + 4096];
    let second = seal_object(
        AccessDomainId::from_bytes([0x42; 32]),
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        &second_payload,
        &mut Entropy(0x70),
    )
    .unwrap();
    repository.fault = Some((Boundary::FileSynced, false));
    assert_eq!(
        repository.publish(&second.object),
        Err(RepositoryError::OutcomeUnknown)
    );
    assert!(repository.recovery_required);
    repository.recover().unwrap();
    assert_eq!(repository.recover_syncs, 2);
    assert!(!repository.recovery_required);

    repository.fault = Some((Boundary::BeforeRemove, false));
    assert_eq!(repository.remove(id), Err(RepositoryError::OutcomeUnknown));
    assert!(repository.recovery_required);
    repository.recover().unwrap();
    assert_eq!(repository.recover_syncs, 3);
    assert!(!repository.recovery_required);
    assert_eq!(repository.read(id), Ok(Some(sealed.object)));
}

#[test]
fn single_lstat_read_handles_empty_and_large_objects_and_detects_in_place_corruption() {
    let scratch = Scratch::new();
    let mut repository = FileObjectRepository::create(scratch.root(), STORE).unwrap();

    let empty = seal_object(
        AccessDomainId::from_bytes([0x43; 32]),
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        b"",
        &mut Entropy(0x80),
    )
    .unwrap();
    let large_plaintext = vec![0x5a; 256 * 1024];
    let large = seal_object(
        AccessDomainId::from_bytes([0x44; 32]),
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        &large_plaintext,
        &mut Entropy(0x90),
    )
    .unwrap();

    let empty_id = repository.publish(&empty.object).unwrap();
    let large_id = repository.publish(&large.object).unwrap();

    let read_empty = repository.read(empty_id).unwrap().unwrap();
    assert_eq!(read_empty, empty.object);
    assert_eq!(
        open_object(
            &read_empty,
            ObjectBinding {
                object_id: empty_id,
                domain_id: read_empty.header.domain_id,
                kind: read_empty.header.kind,
                plaintext_length: 0,
            },
            &empty.key,
        )
        .unwrap()
        .as_bytes(),
        b""
    );

    let read_large = repository.read(large_id).unwrap().unwrap();
    assert_eq!(read_large, large.object);
    assert_eq!(
        open_object(
            &read_large,
            ObjectBinding {
                object_id: large_id,
                domain_id: read_large.header.domain_id,
                kind: read_large.header.kind,
                plaintext_length: large_plaintext.len() as u64,
            },
            &large.key,
        )
        .unwrap()
        .as_bytes(),
        large_plaintext.as_slice()
    );

    // Same-length in-place overwrite on a loose large object must be caught on read().
    let large_path = repository.object_path(large_id);
    let mut tampered = std::fs::read(&large_path).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    std::fs::write(&large_path, &tampered).unwrap();
    assert_eq!(repository.read(large_id), Err(RepositoryError::Corrupt));

    // A 0-byte truncated loose file on disk must also be rejected as Corrupt.
    std::fs::write(&large_path, b"").unwrap();
    assert_eq!(repository.read(large_id), Err(RepositoryError::Corrupt));

    // Replacing a loose object file with a symlink must still fail as Corrupt.
    std::fs::remove_file(&large_path).unwrap();
    let external = scratch.0.join("external-object");
    std::fs::write(&external, large.object.to_canonical_bytes()).unwrap();
    symlink(&external, &large_path).unwrap();
    assert_eq!(repository.read(large_id), Err(RepositoryError::Corrupt));

    // Tampering with an inline SQLite object must also fail closed as Corrupt.
    let mut bad_empty = empty.object.to_canonical_bytes();
    let tail = bad_empty.len() - 1;
    bad_empty[tail] ^= 0xff;
    repository
        .inline_db
        .execute(
            "UPDATE objects SET data = ?2 WHERE id = ?1",
            params![empty_id.as_bytes().as_slice(), bad_empty.as_slice()],
        )
        .unwrap();
    assert_eq!(repository.read(empty_id), Err(RepositoryError::Corrupt));
}

#[test]
fn publish_batch_persists_deduplicates_republishes_and_rejects_corrupt_conflicts() {
    let scratch = Scratch::new();
    let mut repository = FileObjectRepository::create(scratch.root(), STORE).unwrap();

    let first = seal_object(
        AccessDomainId::from_bytes([0x51; 32]),
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        b"batch-first-payload",
        &mut Entropy(0xa0),
    )
    .unwrap();
    let second = seal_object(
        AccessDomainId::from_bytes([0x51; 32]),
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        b"batch-second-payload",
        &mut Entropy(0xb0),
    )
    .unwrap();

    assert_eq!(repository.publish_batch(&[]), Ok(Vec::new()));

    // Duplicate entries in the same batch must collapse to one durable object.
    let batch_ids = repository
        .publish_batch(&[&first.object, &second.object, &first.object])
        .unwrap();
    assert_eq!(
        batch_ids,
        vec![first.object.id(), second.object.id(), first.object.id()]
    );
    assert_eq!(
        std::fs::read_dir(scratch.root().join("staging"))
            .unwrap()
            .count(),
        0
    );

    // Re-publishing the exact same objects idempotently returns the same IDs.
    let third = seal_object(
        AccessDomainId::from_bytes([0x51; 32]),
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        b"batch-third-payload",
        &mut Entropy(0xc0),
    )
    .unwrap();
    let second_ids = repository
        .publish_batch(&[&first.object, &third.object])
        .unwrap();
    assert_eq!(second_ids, vec![first.object.id(), third.object.id()]);

    drop(repository);
    let reopened = FileObjectRepository::open(scratch.root()).unwrap();
    assert_eq!(
        reopened.read(first.object.id()),
        Ok(Some(first.object.clone()))
    );
    assert_eq!(
        reopened.read(second.object.id()),
        Ok(Some(second.object.clone()))
    );
    assert_eq!(
        reopened.read(third.object.id()),
        Ok(Some(third.object.clone()))
    );
    drop(reopened);

    // Corrupting one published inline object causes publish_batch to fail closed.
    let mut repository = FileObjectRepository::open(scratch.root()).unwrap();
    let mut raw = first.object.to_canonical_bytes();
    let last = raw.len() - 1;
    raw[last] ^= 0xff;
    repository
        .inline_db
        .execute(
            "UPDATE objects SET data = ?2 WHERE id = ?1",
            params![first.object.id().as_bytes().as_slice(), raw.as_slice()],
        )
        .unwrap();

    let fourth = seal_object(
        AccessDomainId::from_bytes([0x51; 32]),
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        b"batch-fourth-payload",
        &mut Entropy(0xd0),
    )
    .unwrap();
    assert_eq!(
        repository.publish_batch(&[&first.object, &fourth.object]),
        Err(RepositoryError::Corrupt)
    );
    assert!(repository.recovery_required);
}

#[test]
fn hybrid_inline_and_loose_batch_publish_remove_reclaims_space_and_reads_legacy_loose_files() {
    let scratch = Scratch::new();
    let mut repository = FileObjectRepository::create(scratch.root(), STORE).unwrap();

    // Small objects (<= 64 KiB) go into inline.sqlite with zero loose files in objects/.
    let mut small_objects = Vec::new();
    for i in 0..80_u8 {
        let payload = vec![i; 4096];
        let sealed = seal_object(
            AccessDomainId::from_bytes([0x61; 32]),
            CipherKind::DataChunk,
            CanonicalSet::new(vec![]),
            &payload,
            &mut Entropy(i.wrapping_add(1)),
        )
        .unwrap();
        small_objects.push(sealed.object);
    }
    let large = sample();

    let mut refs: Vec<&CipherObjectV1> = small_objects.iter().collect();
    refs.push(&large.object);
    let ids = repository.publish_batch(&refs).unwrap();
    assert_eq!(ids.len(), 81);
    // Only the 1 large object lives as a loose file in objects/.
    assert_eq!(
        std::fs::read_dir(scratch.root().join("objects"))
            .unwrap()
            .count(),
        1
    );
    assert_eq!(
        std::fs::read_dir(scratch.root().join("staging"))
            .unwrap()
            .count(),
        0
    );

    // Legacy pre-Phase-4 loose small object placed directly in objects/ must still be readable and removable.
    let legacy_small = seal_object(
        AccessDomainId::from_bytes([0x62; 32]),
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        b"legacy-loose-small-object",
        &mut Entropy(0xee),
    )
    .unwrap();
    let legacy_id = legacy_small.object.id();
    std::fs::write(
        repository.object_path(legacy_id),
        legacy_small.object.to_canonical_bytes(),
    )
    .unwrap();
    assert_eq!(
        repository.read(legacy_id),
        Ok(Some(legacy_small.object.clone()))
    );

    drop(repository);
    let inline_bytes_before = std::fs::metadata(scratch.root().join(INLINE_DB_NAME))
        .unwrap()
        .len();

    let mut reopened = FileObjectRepository::open(scratch.root()).unwrap();
    let mut to_remove: Vec<ObjectId> = small_objects.iter().map(CipherObjectV1::id).collect();
    to_remove.push(large.object.id());
    to_remove.push(legacy_id);
    reopened.remove_batch(&to_remove).unwrap();

    for id in &to_remove {
        assert_eq!(reopened.read(*id), Ok(None));
    }
    assert_eq!(
        std::fs::read_dir(scratch.root().join("objects"))
            .unwrap()
            .count(),
        0
    );
    drop(reopened);

    let inline_bytes_after = std::fs::metadata(scratch.root().join(INLINE_DB_NAME))
        .unwrap()
        .len();
    assert!(
        inline_bytes_after < inline_bytes_before,
        "expected inline.sqlite to shrink via incremental_vacuum: before={inline_bytes_before} after={inline_bytes_after}"
    );
}
