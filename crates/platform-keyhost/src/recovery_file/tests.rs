use super::*;
use std::fs::{DirBuilder, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use protocol_crypto::{EntropyUnavailable, RecoveryMaterialCheck};
use protocol_types::{IdentityProfileId, OperationId};

const USER: KeyHostInteraction = KeyHostInteraction::UserInitiated;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Boundary {
    StageCreated,
    Staged,
    Linked,
    Unlinked,
    Finished,
}
const BOUNDARIES: [Boundary; 5] = [
    Boundary::StageCreated,
    Boundary::Staged,
    Boundary::Linked,
    Boundary::Unlinked,
    Boundary::Finished,
];

impl FileRecoveryMaterialHost {
    pub(super) fn inject(&mut self, boundary: Boundary) -> Result<(), Error> {
        if self.fault.is_some_and(|fault| fault.0 == boundary) {
            let (_, exit) = self.fault.take().unwrap();
            if exit {
                std::process::exit(198);
            }
            return Err(Error::OutcomeUnknown);
        }
        Ok(())
    }
}

struct Entropy(u8);
impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(self.0);
        self.0 += 1;
        Ok(())
    }
}
struct NeverEntropy;
impl EntropySource for NeverEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        panic!("unexpected replacement material");
    }
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "noosalt-recovery-card-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("{error}"),
            }
        }
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(_err) = std::fs::remove_dir_all(&self.0) {}
    }
}

fn request(host: &FileRecoveryMaterialHost) -> RecoverySetupRequest {
    RecoverySetupRequest {
        target: host.target(),
        operation: OperationId::from_bytes([1; 32]),
        profile: IdentityProfileId::from_bytes([2; 32]),
    }
}
fn fixture(request: RecoverySetupRequest) -> RecoveryCard {
    RecoveryCard::generate(request.operation, request.profile, &mut Entropy(0x30)).unwrap()
}
fn write_private(path: &Path, bytes: &[u8]) {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

#[test]
fn approved_targets_reopen_the_original_card_and_check_it_without_independence_or_generation_claims()
 {
    let scratch = Scratch::new();
    let path = scratch.0.join("recovery.card");
    let mut host = FileRecoveryMaterialHost::approve_target(&path).unwrap();
    let setup = request(&host);
    assert!(matches!(
        FileRecoveryMaterialHost::approve_target(&path),
        Err(Error::Busy)
    ));
    assert!(matches!(
        host.provision(setup, KeyHostInteraction::NonInteractive, &mut NeverEntropy),
        Err(Error::InteractionRequired)
    ));
    assert!(matches!(
        host.provision(
            RecoverySetupRequest {
                target: RecoveryTargetId::from_bytes([0; 32]),
                ..setup
            },
            USER,
            &mut NeverEntropy
        ),
        Err(Error::WrongTarget)
    ));
    assert!(!path.exists());
    assert!(!host.staging.exists());
    let original = fixture(setup);
    let material = host.provision(setup, USER, &mut Entropy(0x30)).unwrap();
    let receipt = material.receipt();
    assert_eq!(receipt.card, original.id());
    assert_eq!(
        material.card().expose_bytes().as_bytes(),
        original.expose_bytes().as_bytes()
    );
    assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(&path).unwrap().nlink(), 1);
    assert!(!host.staging.exists());
    drop((material, host));
    let mut host = FileRecoveryMaterialHost::approve_target(&path).unwrap();
    assert!(matches!(
        host.read(receipt, KeyHostInteraction::NonInteractive),
        Err(Error::InteractionRequired)
    ));
    let material = host.read(receipt, USER).unwrap();
    assert_eq!(material.receipt(), receipt);
    let check = RecoveryMaterialCheck::new(receipt.material, &mut Entropy(0x70)).unwrap();
    assert_eq!(
        material
            .card()
            .phrase()
            .verify_recovery_material(&check)
            .unwrap()
            .binding(),
        receipt.material
    );
    assert_eq!(
        host.provision(setup, USER, &mut NeverEntropy)
            .unwrap()
            .receipt(),
        receipt
    );
}

#[test]
fn every_publication_error_and_abrupt_exit_preserves_original_material_or_refuses_partial_input() {
    for (index, boundary) in BOUNDARIES.iter().enumerate() {
        let scratch = Scratch::new();
        let path = scratch.0.join("recovery.card");
        let mut host = FileRecoveryMaterialHost::approve_target(&path).unwrap();
        let setup = request(&host);
        let expected = fixture(setup).id();
        host.fault = Some((*boundary, false));
        assert!(matches!(
            host.provision(setup, USER, &mut Entropy(0x30)),
            Err(Error::OutcomeUnknown)
        ));
        if *boundary == Boundary::StageCreated {
            let prefix = &host.prepared.as_ref().unwrap().bytes.as_bytes()[..13];
            OpenOptions::new()
                .write(true)
                .open(&host.staging)
                .unwrap()
                .write_all(prefix)
                .unwrap();
        }
        let receipt = host.known.unwrap();
        assert_eq!(host.read(receipt, USER).unwrap().receipt(), receipt);
        assert_eq!(
            host.provision(setup, USER, &mut NeverEntropy)
                .unwrap()
                .receipt()
                .card,
            expected
        );
        drop(host);

        let crash_path = scratch.0.join("crash.card");
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "recovery_file::tests::publication_exit_worker",
                "--ignored",
                "--nocapture",
            ])
            .env("NOOSALT_TEST_RECOVERY_CARD", &crash_path)
            .env("NOOSALT_TEST_RECOVERY_BOUNDARY", index.to_string())
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(198),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut host = FileRecoveryMaterialHost::approve_target(&crash_path).unwrap();
        let setup = request(&host);
        let card = fixture(setup);
        let receipt = RecoveryMaterialReceipt {
            request: setup,
            material: card.binding(),
            card: card.id(),
        };
        if *boundary == Boundary::StageCreated {
            assert!(matches!(
                host.read(receipt, USER),
                Err(Error::InvalidMaterial)
            ));
            assert!(!crash_path.exists());
            assert_eq!(std::fs::metadata(&host.staging).unwrap().len(), 0);
        } else {
            assert_eq!(host.read(receipt, USER).unwrap().receipt(), receipt);
            assert_eq!(
                host.provision(setup, USER, &mut NeverEntropy)
                    .unwrap()
                    .receipt()
                    .card,
                expected
            );
            assert!(!host.staging.exists());
        }
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn publication_exit_worker() {
    let path = PathBuf::from(std::env::var_os("NOOSALT_TEST_RECOVERY_CARD").unwrap());
    let index: usize = std::env::var("NOOSALT_TEST_RECOVERY_BOUNDARY")
        .unwrap()
        .parse()
        .unwrap();
    let mut host = FileRecoveryMaterialHost::approve_target(path).unwrap();
    host.fault = Some((BOUNDARIES[index], true));
    host.provision(request(&host), USER, &mut Entropy(0x30))
        .unwrap();
    panic!("missing exit fault");
}

#[test]
fn unknown_unsafe_or_substituted_files_never_become_creation_authority_or_overwrite_targets() {
    for case in 0..9 {
        let scratch = Scratch::new();
        let path = scratch.0.join("recovery.card");
        let mut host = FileRecoveryMaterialHost::approve_target(&path).unwrap();
        let setup = request(&host);
        let card = fixture(setup);
        let bytes = card.expose_bytes();
        match case {
            0 => write_private(&path, b"unrecognized existing user file"),
            1 => symlink(scratch.0.join("missing"), &path).unwrap(),
            2 => write_private(&host.staging, b"partial or foreign stage"),
            3 => {
                let other = RecoveryCard::generate(
                    OperationId::from_bytes([3; 32]),
                    setup.profile,
                    &mut Entropy(0x30),
                )
                .unwrap();
                write_private(&path, other.expose_bytes().as_bytes());
            }
            4 => {
                write_private(&path, bytes.as_bytes());
                write_private(&host.staging, bytes.as_bytes());
            }
            5 => {
                write_private(&path, bytes.as_bytes());
                std::fs::hard_link(&path, scratch.0.join("unknown-link")).unwrap();
            }
            6 => {
                write_private(&path, b"");
                OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .set_len(1_u64 << 32)
                    .unwrap();
            }
            7 => {
                write_private(&path, bytes.as_bytes());
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            _ => std::fs::create_dir(&path).unwrap(),
        }
        assert!(matches!(
            host.provision(setup, USER, &mut NeverEntropy),
            Err(Error::InvalidMaterial | Error::Conflict)
        ));
        assert!(matches!(
            host.provision(setup, USER, &mut NeverEntropy),
            Err(Error::InvalidMaterial | Error::Conflict)
        ));
        assert!(std::fs::symlink_metadata(if case == 2 { &host.staging } else { &path }).is_ok());
    }
    for disappeared in [false, true] {
        let scratch = Scratch::new();
        let path = scratch.0.join("recovery.card");
        let mut host = FileRecoveryMaterialHost::approve_target(&path).unwrap();
        let setup = request(&host);
        let material = host.provision(setup, USER, &mut Entropy(0x30)).unwrap();
        let receipt = material.receipt();
        let bytes = material.card().expose_bytes();
        std::fs::remove_file(&path).unwrap();
        if !disappeared {
            let replacement =
                RecoveryCard::generate(setup.operation, setup.profile, &mut Entropy(0x31)).unwrap();
            write_private(&path, replacement.expose_bytes().as_bytes());
        }
        let error = if disappeared {
            Error::UnknownMaterial
        } else {
            Error::InvalidMaterial
        };
        assert!(matches!(host.read(receipt, USER), Err(actual) if actual == error));
        if path.exists() {
            std::fs::remove_file(&path).unwrap();
        }
        write_private(&path, bytes.as_bytes());
        assert!(
            matches!(host.provision(setup, USER, &mut NeverEntropy), Err(actual) if actual == error)
        );
    }
}

#[test]
fn approved_directory_replacement_cannot_redirect_plaintext_publication() {
    struct Swap<F>(Option<F>);
    impl<F: FnOnce()> EntropySource for Swap<F> {
        fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            self.0.take().unwrap()();
            output.fill(0x30);
            Ok(())
        }
    }
    let scratch = Scratch::new();
    let approved = scratch.0.join("approved");
    let moved = scratch.0.join("moved");
    DirBuilder::new().mode(0o700).create(&approved).unwrap();
    let path = approved.join("recovery.card");
    let mut host = FileRecoveryMaterialHost::approve_target(&path).unwrap();
    let setup = request(&host);
    let mut entropy = Swap(Some(|| {
        std::fs::rename(&approved, &moved).unwrap();
        std::fs::create_dir(&approved).unwrap();
        write_private(&path, b"unapproved namespace stays unchanged");
    }));
    assert!(matches!(
        host.provision(setup, USER, &mut entropy),
        Err(Error::InvalidMaterial)
    ));
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"unapproved namespace stays unchanged"
    );
    let original = Zeroizing::new(std::fs::read(moved.join("recovery.card")).unwrap());
    assert_eq!(
        RecoveryCard::import(&original).unwrap().id(),
        fixture(setup).id()
    );
}
