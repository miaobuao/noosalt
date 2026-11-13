use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use resource_crypto::{
    EntropySource, EntropyUnavailable, ObjectBinding, SealedObject, open_object, seal_object,
};
use resource_types::cipher::CipherKind;
use resource_types::{AccessDomainId, CanonicalSet};

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Boundary {
    Written,
    FileSynced,
    Linked,
    Published,
    Cleaned,
}

const BOUNDARIES: [Boundary; 5] = [
    Boundary::Written,
    Boundary::FileSynced,
    Boundary::Linked,
    Boundary::Published,
    Boundary::Cleaned,
];
const PLAINTEXT: &[u8] = b"opaque file body\0\xff, never a database record";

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

fn sample() -> SealedObject {
    seal_object(
        AccessDomainId::from_bytes([0x41; 32]),
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        PLAINTEXT,
        &mut Entropy(0x60),
    )
    .unwrap()
}

#[test]
fn objects_are_immutable_private_and_durable_without_claiming_decryption_or_backup() {
    let scratch = Scratch::new();
    let mut repository = FileObjectRepository::create(scratch.root()).unwrap();
    assert!(matches!(
        FileObjectRepository::create(scratch.root()),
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
    let object = repository.read(id).unwrap().unwrap();
    assert_eq!(object, sealed.object);
    assert_eq!(
        open_object(
            &object,
            ObjectBinding {
                object_id: id,
                domain_id: object.header.domain_id,
                kind: object.header.kind,
                plaintext_length: PLAINTEXT.len() as u64
            },
            &sealed.key
        )
        .unwrap()
        .as_bytes(),
        PLAINTEXT
    );
    assert_eq!(repository.read(ObjectId::from_bytes([0; 32])), Ok(None));
}

#[test]
fn malformed_inputs_corruption_and_symlinks_are_not_repaired_or_overwritten() {
    let scratch = Scratch::new();
    let mut repository = FileObjectRepository::create(scratch.root()).unwrap();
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
        let mut repository = FileObjectRepository::create(scratch.root()).unwrap();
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
    let mut repository = FileObjectRepository::create(scratch.root()).unwrap();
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
        drop(FileObjectRepository::create(scratch.root()).unwrap());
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
