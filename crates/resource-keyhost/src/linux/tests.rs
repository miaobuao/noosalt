use super::*;

use crate::FileRecoveryMaterialHost;
use resource_core::authority::{DomainChange, DomainGenesis, DomainProposal};
use resource_core::identity::{DeviceChanges, DeviceRegistration, UserGenesis};
use resource_core::repository::RepositoryError;
use resource_core::{Appointment, Request, RuleError, SignedRequest, Subject};
use resource_crypto::{
    CryptoError, DeviceSigningKey, DomainIndexKey, EntropyUnavailable, HpkeReceivingKey,
    ManagementSigningKey, ProtectablePrivateKey, RecoveryMaterialBinding, RecoveryMaterialCheck,
};
use resource_repository::{FileObjectRepository, SqliteRepository};
use resource_service::{
    HostLockState, InstallationKeyAction, InstallationStartup, InstallationStartupState,
    IntentError, LocalUserKeys, RecoveryMaterialAction, RecoveryMaterialHost, RecoverySetupRequest,
    StartupError, StoreKeyProtection, UserSetupIdentity,
};
use resource_types::codec::{Decoder, SchemaVersion, WireValue};
use resource_types::control::ControlScope;
use resource_types::local::{
    LocalPrivateKeyId, LocalRecordBinding, LocalRecordPurpose, RecordRevision,
};
use resource_types::{
    AccessDomainId, CanonicalSet, DomainControlId, EndpointId, IdentityProfileId, IntentNonce,
    LocalRecordId, OperationId, ProtocolProfileId,
};
use std::process::Command;
use zbus::blocking::{Proxy, fdo::DBusProxy};

mod files;
mod provider;
use provider::{
    Provider, Scratch, assert_no_secrets, child_root, has_provider, isolated_command, password,
};

const STORE: LocalStoreId = LocalStoreId::from_bytes([0x41; 32]);
const OTHER: LocalStoreId = LocalStoreId::from_bytes([0x43; 32]);
const DOMAIN: AccessDomainId = AccessDomainId::from_bytes([0x60; 32]);
const PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0x61; 32]);
const NONINTERACTIVE: KeyHostInteraction = KeyHostInteraction::NonInteractive;

struct Entropy(u8);
impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(self.0);
        self.0 = self.0.checked_add(1).unwrap();
        Ok(())
    }
}

struct NeverEntropy;
impl EntropySource for NeverEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        panic!("unexpected entropy request")
    }
}

struct FailedEntropy;
impl EntropySource for FailedEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        Err(EntropyUnavailable)
    }
}

struct InitialCiphertexts {
    remaining: usize,
    entropy: Entropy,
}
impl EntropySource for InitialCiphertexts {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        if self.remaining == 0 {
            return Err(EntropyUnavailable);
        }
        self.remaining -= 1;
        self.entropy.fill_256_bits(output)
    }
}

struct BeforeGenerate<F>(Option<F>);
impl<F: FnOnce()> EntropySource for BeforeGenerate<F> {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        self.0.take().unwrap()();
        output.fill(0x53);
        Ok(())
    }
}

#[test]
fn provider_errors_and_metadata_never_advertise_hardware_or_plaintext_fallback() {
    assert_eq!(read_error(Error::Locked), KeyHostError::Locked);
    assert_eq!(read_error(Error::Prompt), KeyHostError::Cancelled);
    assert_eq!(
        read_error(Error::PromptDisconnected),
        KeyHostError::OutcomeUnknown
    );
    assert_eq!(read_error(Error::Unavailable), KeyHostError::Unavailable);
    assert_eq!(
        read_error(Error::Crypto("invalid")),
        KeyHostError::InvalidKey
    );
    let attributes = attributes("installation");
    assert_eq!(attributes["schema"], "1");
    assert_eq!(attributes["purpose"], "installation-store-key");
    assert!(!search_attributes("installation").contains_key("schema"));
}

#[test]
#[ignore = "explicit Linux contract test; requires NOOSALT_TEST_KEYRING_DAEMON and dbus-run-session"]
fn isolated_gnome_keyring_contract() {
    let scratch = Scratch::new();
    let output = isolated_command(&scratch.0).output().unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "private D-Bus subprocess helper"]
fn isolated_provider_worker() {
    let root = child_root();
    let connection = Connection::session().unwrap();
    assert!(!has_provider(&connection));
    assert!(
        !DBusProxy::new(&connection)
            .unwrap()
            .list_activatable_names()
            .unwrap()
            .iter()
            .any(|name| name.as_str() == "org.freedesktop.secrets")
    );
    let mut host = SecretServiceKeyHost::new();
    assert_refused(&mut host, STORE, KeyHostError::Unavailable);
    let password = password();
    let provider = Provider::start(&connection, &root, &password, 0);
    let database = root.join("repository.sqlite");
    let mut startup = InstallationStartup::new(
        SqliteRepository::discover(&database)
            .unwrap()
            .into_repository(),
    );
    assert_eq!(
        startup.inspect(),
        Ok(InstallationStartupState::CreationRequired)
    );
    assert_eq!(startup.begin_creation(&mut Entropy(0x41)), Ok(STORE));
    let output = Command::new("dbus-run-session")
        .arg("--")
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "linux::tests::repository_reservation_worker",
            "--ignored",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        host.unseal(STORE, NONINTERACTIVE).err(),
        Some(KeyHostError::UnknownKey)
    );
    assert_eq!(
        host.provision(STORE, NONINTERACTIVE, &mut NeverEntropy)
            .err(),
        Some(KeyHostError::InteractionRequired)
    );
    assert_eq!(
        host.provision(STORE, KeyHostInteraction::UserInitiated, &mut FailedEntropy)
            .err(),
        Some(KeyHostError::EntropyUnavailable)
    );
    {
        let service = SecretService::connect(EncryptionType::Dh).unwrap();
        assert!(find_unique(&service, STORE).unwrap().is_none());
    }
    // The application dies after the provider accepted the key, without
    // delivering the result or running its D-Bus lease destructor.
    run_worker("linux::tests::provision_exit_worker");
    let request = startup.begin_key_request().unwrap();
    assert_eq!(request.action(), InstallationKeyAction::Provision);
    let protected = request
        .resolve(&mut host, NONINTERACTIVE, &mut NeverEntropy)
        .unwrap();
    assert_eq!(protected.store_id(), STORE);
    assert_eq!(protected.protection(), StoreKeyProtection::SystemSoftware);

    assert!(!database.try_exists().unwrap());
    startup
        .complete_key_request(request, Ok(protected))
        .unwrap();
    let failure = startup
        .finish(&mut InitialCiphertexts {
            remaining: 2,
            entropy: Entropy(0x80),
        })
        .err()
        .unwrap();
    assert_eq!(
        failure.error(),
        &StartupError::Session(IntentError::Rule(RuleError::Crypto(
            CryptoError::EntropyUnavailable
        )))
    );
    assert!(matches!(
        SqliteRepository::open(&database),
        Err(RepositoryError::Busy)
    ));
    drop(failure.into_startup().finish(&mut Entropy(0x82)).unwrap());
    // The initial handoff can survive before user onboarding. Continue only
    // the authenticated pristine session, never recreate missing records.
    let mut startup = InstallationStartup::new(
        SqliteRepository::discover(&database)
            .unwrap()
            .into_repository(),
    );
    let request = startup.begin_initial_setup_request().unwrap();
    assert_eq!(request.action(), InstallationKeyAction::Unseal);
    let result = request.resolve(&mut host, NONINTERACTIVE, &mut NeverEntropy);
    startup.complete_key_request(request, result).unwrap();
    let mut resource = startup.finish(&mut Entropy(0x84)).unwrap();
    let session = resource.session_mut().unwrap();
    // The explicitly approved readable card is outside the ordinary install.
    // Another directory on this machine is not independent recovery custody.
    let recovery_target = Scratch::new();
    let recovery_path = recovery_target.0.join("recovery.card");
    let mut recovery_host = FileRecoveryMaterialHost::approve_target(&recovery_path).unwrap();
    session
        .begin_user_setup(
            RecoverySetupRequest {
                target: recovery_host.target(),
                operation: OperationId::from_bytes([0x49; 32]),
                profile: IdentityProfileId::from_bytes([0x50; 32]),
            },
            &mut Entropy(0x85),
        )
        .unwrap();
    let request = session.begin_recovery_material_request().unwrap();
    let result = request.resolve(
        &mut recovery_host,
        KeyHostInteraction::UserInitiated,
        &mut Entropy(10),
    );
    let material = session
        .complete_recovery_material_request(request, result, &mut Entropy(0x86))
        .unwrap();
    let receipt = material.receipt();
    drop((material, recovery_host, resource));
    // Ordinary startup remains locked. Only an explicit setup continuation may
    // reopen the original pre-identity workflow, without creating a Caller.
    let mut resource = InstallationStartup::new(
        SqliteRepository::discover(&database)
            .unwrap()
            .into_repository(),
    )
    .finish(&mut NeverEntropy)
    .unwrap();
    assert_eq!(resource.lock_state(), HostLockState::Locked);
    let attempt = resource.begin_user_setup_unlock().unwrap();
    let progress = resource
        .complete_protected_user_setup_unlock(
            attempt,
            host.unseal(STORE, KeyHostInteraction::UserInitiated)
                .unwrap(),
            &mut Entropy(0x87),
        )
        .unwrap();
    assert_eq!(progress.material, Some(receipt));
    let session = resource.session_mut().unwrap();
    let request = session.begin_recovery_material_request().unwrap();
    assert_eq!(request.action(), RecoveryMaterialAction::Read);
    let mut recovery_host = FileRecoveryMaterialHost::approve_target(&recovery_path).unwrap();
    let result = request.resolve(
        &mut recovery_host,
        KeyHostInteraction::UserInitiated,
        &mut NeverEntropy,
    );
    let material = session
        .complete_recovery_material_request(request, result, &mut NeverEntropy)
        .unwrap();
    let root_key = material.card().phrase();
    let signing = DeviceSigningKey::generate(&mut Entropy(11)).unwrap();
    let management =
        ManagementSigningKey::generate(ControlScope::User(root_key.user_id()), &mut Entropy(12))
            .unwrap();
    let receiving = HpkeReceivingKey::generate(&mut Entropy(13)).unwrap();
    let subject = Subject {
        user: root_key.user_id(),
        device: resource_crypto::DeviceSigner::device_id(&signing),
    };
    let genesis = UserGenesis::sign(
        IdentityProfileId::from_bytes([0x50; 32]),
        DeviceRegistration::sign(
            subject.user,
            EndpointId::from_bytes([0x51; 32]),
            receiving.public_key(),
            &signing,
        )
        .unwrap(),
        Appointment::new(0, subject, &management).unwrap(),
        root_key.recovery_public_key(),
        root_key,
    )
    .unwrap();
    let check = RecoveryMaterialCheck::new(
        RecoveryMaterialBinding {
            user: genesis.user,
            profile: genesis.profile,
            public_key: genesis.recovery_public_key,
        },
        &mut Entropy(0x16),
    )
    .unwrap();
    let words = root_key.expose_words();
    drop((material, recovery_host));
    let request = session.begin_recovery_material_request().unwrap();
    let mut recovery_host = FileRecoveryMaterialHost::approve_target(&recovery_path).unwrap();
    let result = request.resolve(
        &mut recovery_host,
        KeyHostInteraction::UserInitiated,
        &mut NeverEntropy,
    );
    let imported = session
        .complete_recovery_material_request(request, result, &mut NeverEntropy)
        .unwrap();
    let recovery = imported
        .card()
        .phrase()
        .verify_recovery_material(&check)
        .unwrap();
    drop((imported, recovery_host, check));
    session
        .initialize_user_with_keys(
            &genesis,
            subject.user,
            genesis.profile,
            LocalUserKeys {
                signing: &signing,
                receiving: &receiving,
                management: &management,
            },
            &recovery,
            &mut Entropy(0x90),
        )
        .unwrap();
    let kernel = session.kernel().unwrap();
    let caller = kernel.authenticate(subject, &signing).unwrap();
    let reference = kernel
        .identity(subject.user)
        .unwrap()
        .current_device(subject.device)
        .unwrap()
        .reference();
    let domain_manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(14)).unwrap();
    let index = DomainIndexKey::generate(DOMAIN, &mut Entropy(15)).unwrap();
    let secrets = [
        private_seed(&signing),
        private_seed(&receiving),
        private_seed(&management),
        private_seed(&domain_manager),
        Zeroizing::new(*index.expose_secret()),
    ];
    drop((signing, receiving, management, resource));
    let mut resource = InstallationStartup::new(
        SqliteRepository::discover(&database)
            .unwrap()
            .into_repository(),
    )
    .finish(&mut NeverEntropy)
    .unwrap();
    assert_eq!(resource.lock_state(), HostLockState::Locked);
    let attempt = resource.begin_user_setup_unlock().unwrap();
    let progress = resource
        .complete_protected_user_setup_unlock(
            attempt,
            host.unseal(STORE, KeyHostInteraction::UserInitiated)
                .unwrap(),
            &mut Entropy(0x94),
        )
        .unwrap();
    assert_eq!(progress.material, Some(receipt));
    assert_eq!(
        progress.identity,
        Some(UserSetupIdentity {
            subject,
            genesis: genesis.id()
        })
    );
    assert_eq!(
        resource
            .session()
            .unwrap()
            .kernel()
            .unwrap()
            .caller_subject(&caller),
        Err(RuleError::StaleGeneration)
    );
    resource
        .with_local_device(|session, caller, signing| {
            let reference = session
                .kernel()?
                .identity(subject.user)?
                .current_device(subject.device)?
                .reference();
            let domain = DomainGenesis::sign(
                DOMAIN,
                reference,
                Appointment::new(0, subject, &domain_manager)?,
                reference,
                index.commitment(),
                IntentNonce::from_bytes([0; 32]),
                signing,
            )?;
            session.create_domain_with_index(caller, &domain, &index, &mut Entropy(0x96))?;
            session.cache_local_private_key(caller, &domain_manager, &mut Entropy(0x99))?;
            Ok(())
        })
        .unwrap();
    drop((domain_manager, index));
    assert_eq!(resource.lock(), Ok(HostLockState::Locked));
    // A resource lock must not lock a system collection shared by other apps.
    {
        let service = SecretService::connect(EncryptionType::Dh).unwrap();
        assert!(
            !service
                .get_default_collection()
                .unwrap()
                .is_locked()
                .unwrap()
        );
    }
    let attempt = resource.begin_unlock(subject).unwrap();
    resource
        .complete_protected_local_unlock(
            attempt,
            host.unseal(STORE, KeyHostInteraction::UserInitiated)
                .unwrap(),
            &mut Entropy(0xa0),
        )
        .unwrap();
    let object_path = root.join("file-objects");
    let mut objects = FileObjectRepository::create(&object_path, STORE).unwrap();
    let (ready, crypto_binding, phase_secret, envelopes, file) = resource
        .with_local_device(|session, caller, signing| {
            let kernel = session.kernel()?;
            let identity = kernel.identity(subject.user)?;
            assert_eq!(identity.recovery_public_key(), genesis.recovery_public_key);
            let next = DeviceSigningKey::generate(&mut Entropy(0x70))?;
            let request = SignedRequest::sign(
                Request {
                    scope: ControlScope::User(subject.user),
                    predecessor: identity.current_control()?,
                    term: identity.manager()?.term,
                    requester: identity.current_device(subject.device)?.reference(),
                    nonce: IntentNonce::from_bytes([1; 32]),
                    action: DeviceChanges {
                        enroll: vec![DeviceRegistration::sign(
                            subject.user,
                            EndpointId::from_bytes([0x71; 32]),
                            [0x72; 32],
                            &next,
                        )?],
                        retire: CanonicalSet::new(vec![]),
                        next_manager: None,
                    },
                },
                signing,
            )?;
            session.issue_user_control_with_stored_key(caller, request, &mut Entropy(0xb0))?;
            let prepared = session.prepare_key_distribution_with_stored_index(
                caller,
                DOMAIN,
                PROFILE,
                IntentNonce::from_bytes([2; 32]),
                &mut Entropy(0xb1),
            )?;
            let authority = session.kernel()?.authority(DOMAIN)?;
            let request = SignedRequest::sign(
                Request {
                    scope: ControlScope::Domain(DOMAIN),
                    predecessor: authority.current_control()?,
                    term: authority.manager()?.term,
                    requester: session
                        .kernel()?
                        .identity(subject.user)?
                        .current_device(subject.device)?
                        .reference(),
                    nonce: IntentNonce::from_bytes([3; 32]),
                    action: DomainProposal {
                        change: DomainChange::RotateSecret {
                            distribution: Box::new(prepared.distribution().clone()),
                        },
                        seal: CanonicalSet::new(vec![]),
                    },
                },
                signing,
            )?;
            let control = session.issue_domain_control_with_stored_key(
                caller,
                request,
                &mut Entropy(0xb6),
            )?;
            session.finish_domain(
                DOMAIN,
                DomainControlId::from_object_id(control.object_id()),
                &mut Entropy(0xb9),
            )?;
            session.cache_current_phase_secret_with_stored_key(
                caller,
                DOMAIN,
                &mut Entropy(0xbc),
            )?;
            session.cache_current_domain_index_key_with_stored_key(
                caller,
                DOMAIN,
                &mut NeverEntropy,
            )?;
            let phase_secret = Zeroizing::new(*prepared.secret().expose_secret());
            drop(prepared);
            let ready = session.open_crypto_ready(caller, DOMAIN)?;
            let binding = session.crypto_ready_binding(&ready)?.clone();
            let envelopes = (
                session.key_envelope(&ready, subject)?.clone(),
                session.index_key_envelope(&ready, subject)?.clone(),
            );
            let file = files::commit(session, &mut objects, caller, signing)?;
            Ok((ready, binding, phase_secret, envelopes, file))
        })
        .unwrap();
    let checkpoint = resource
        .session()
        .unwrap()
        .kernel()
        .unwrap()
        .control_checkpoint();
    resource.lock().unwrap();
    drop(resource);
    drop(objects);

    test_provider_rejections(&mut host, &connection);
    let lease = Lease::acquire(STORE).unwrap();
    assert_refused(&mut host, STORE, KeyHostError::Busy);
    run_worker("linux::tests::mutex_worker");
    drop(lease);
    drop(host.unseal(STORE, NONINTERACTIVE).unwrap());
    {
        let service = SecretService::connect(EncryptionType::Dh).unwrap();
        let collection = service.get_default_collection().unwrap();
        let id = hex::encode(OTHER.as_bytes());
        let mut race = BeforeGenerate(Some(|| {
            collection
                .create_item(
                    "uncoordinated writer fixture",
                    attributes(&id),
                    &secret::encode(OTHER, &LocalStoreKey::from_bytes([0x52; 32])),
                    false,
                    CONTENT_TYPE,
                )
                .unwrap();
        }));
        assert_eq!(
            host.provision(OTHER, KeyHostInteraction::UserInitiated, &mut race)
                .err(),
            Some(KeyHostError::Ambiguous)
        );
        assert_refused(&mut host, OTHER, KeyHostError::Ambiguous);
        let duplicate_items = collection.search_items(search_attributes(&id)).unwrap();
        assert_eq!(duplicate_items.len(), 2);
        for item in duplicate_items {
            item.delete().unwrap();
        }
        let mut lock_race = BeforeGenerate(Some(|| collection.lock().unwrap()));
        assert_eq!(
            host.provision(OTHER, KeyHostInteraction::UserInitiated, &mut lock_race)
                .err(),
            Some(KeyHostError::OutcomeUnknown)
        );
        assert!(find_unique(&service, OTHER).unwrap().is_none());
        assert_refused(&mut host, STORE, KeyHostError::Locked);
        assert_eq!(
            host.provision(OTHER, NONINTERACTIVE, &mut NeverEntropy)
                .err(),
            Some(KeyHostError::Locked)
        );
        assert!(collection.is_locked().unwrap());
    }
    provider.stop(&connection);
    assert_refused(&mut host, STORE, KeyHostError::Unavailable);
    // Abrupt provider death is not a simulated power failure. Reopening proves
    // provider-process retention, with no plaintext key persisted by this app.
    assert_no_secrets(
        &root,
        &[
            &[0x51; 32],
            &[0x52; 32],
            &[0x53; 32],
            &*secrets[0],
            &*secrets[1],
            &*secrets[2],
            &*secrets[3],
            &*secrets[4],
            &*phase_secret,
            &*file.secrets[0],
            &*file.secrets[1],
            files::CONTENT,
            words.as_str().as_bytes(),
            &password,
        ],
    );
    let provider = Provider::start(&connection, &root, &password, 1);
    let mut startup = InstallationStartup::new(
        SqliteRepository::discover(&database)
            .unwrap()
            .into_repository(),
    );
    assert_eq!(
        startup.inspect(),
        Ok(InstallationStartupState::Existing { store: STORE })
    );
    let request = startup.begin_initial_setup_request().unwrap();
    let result = request.resolve(&mut host, NONINTERACTIVE, &mut NeverEntropy);
    startup.complete_key_request(request, result).unwrap();
    let failure = startup.finish(&mut NeverEntropy).err().unwrap();
    assert_eq!(
        failure.error(),
        &StartupError::Session(IntentError::InvalidStore)
    );
    assert!(matches!(
        SqliteRepository::open(&database),
        Err(RepositoryError::Busy)
    ));
    drop(failure);
    let startup = InstallationStartup::new(
        SqliteRepository::discover(&database)
            .unwrap()
            .into_repository(),
    );
    let mut resource = startup.finish(&mut NeverEntropy).unwrap();
    assert_eq!(resource.lock_state(), HostLockState::Locked);
    let protected = host.unseal(resource.store_id(), NONINTERACTIVE).unwrap();
    let attempt = resource.begin_unlock(subject).unwrap();
    resource
        .complete_protected_local_unlock(attempt, protected, &mut Entropy(0xc0))
        .unwrap();
    assert_eq!(
        resource
            .session()
            .unwrap()
            .kernel()
            .unwrap()
            .control_checkpoint(),
        checkpoint
    );
    assert_eq!(
        resource
            .session()
            .unwrap()
            .kernel()
            .unwrap()
            .caller_subject(&caller),
        Err(RuleError::StaleGeneration)
    );
    let mut objects = FileObjectRepository::open(&object_path).unwrap();
    resource
        .with_local_device(|session, caller, signing| {
            assert_eq!(
                session
                    .kernel()?
                    .identity(subject.user)?
                    .recovery_public_key(),
                genesis.recovery_public_key
            );
            assert!(matches!(
                session.key_envelope(&ready, subject),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            ));
            let reopened = session.open_crypto_ready(caller, DOMAIN)?;
            assert_eq!(session.crypto_ready_binding(&reopened)?, &crypto_binding);
            assert_eq!(session.key_envelope(&reopened, subject)?, &envelopes.0);
            assert_eq!(
                session.index_key_envelope(&reopened, subject)?,
                &envelopes.1
            );
            file.check_reopened(session, &mut objects, caller, signing)?;
            Ok(())
        })
        .unwrap();
    resource.lock().unwrap();
    let attempt = resource.begin_unlock(subject).unwrap();
    let local = resource
        .complete_protected_local_work_unlock(
            attempt,
            host.unseal(STORE, NONINTERACTIVE).unwrap(),
            reference,
            &mut Entropy(0xd0),
        )
        .unwrap();
    assert_eq!(
        resource
            .session()
            .unwrap()
            .kernel()
            .unwrap()
            .local_work_subject(&local),
        Ok(subject)
    );
    resource.lock().unwrap();
    provider.stop(&connection);
    assert_no_secrets(
        &root,
        &[
            &[0x51; 32],
            &[0x52; 32],
            &[0x53; 32],
            &*secrets[0],
            &*secrets[1],
            &*secrets[2],
            &*secrets[3],
            &*secrets[4],
            &*phase_secret,
            &*file.secrets[0],
            &*file.secrets[1],
            files::CONTENT,
            words.as_str().as_bytes(),
            &password,
        ],
    );
}

fn assert_refused(host: &mut SecretServiceKeyHost, store: LocalStoreId, error: KeyHostError) {
    assert_eq!(host.unseal(store, NONINTERACTIVE).err(), Some(error));
    assert_eq!(
        host.provision(store, NONINTERACTIVE, &mut NeverEntropy)
            .err(),
        Some(error)
    );
}

fn run_worker(name: &str) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--ignored", "--nocapture"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn provision_exit_worker() {
    child_root();
    SecretServiceKeyHost::new()
        .provision(STORE, KeyHostInteraction::UserInitiated, &mut Entropy(0x51))
        .unwrap();
    std::process::exit(0);
}

#[test]
#[ignore = "private D-Bus mutex subprocess helper"]
fn mutex_worker() {
    child_root();
    assert_refused(&mut SecretServiceKeyHost::new(), STORE, KeyHostError::Busy);
    let connection = Connection::session().unwrap();
    let name = format!("org.noosalt.KeyHost.i{}", hex::encode(STORE.as_bytes()));
    assert!(matches!(
        connection.request_name_with_flags(
            name.as_str(),
            RequestNameFlags::DoNotQueue | RequestNameFlags::ReplaceExisting
        ),
        Err(zbus::Error::NameTaken)
    ));
    assert_eq!(
        DBusProxy::new(&connection)
            .unwrap()
            .list_queued_owners(name.as_str().try_into().unwrap())
            .unwrap()
            .len(),
        1
    );
    let unrelated = Lease::acquire(OTHER).unwrap();
    drop(unrelated);
}

#[test]
#[ignore = "physical installation writer subprocess on a separate D-Bus"]
fn repository_reservation_worker() {
    let root = child_root();
    let connection = Connection::session().unwrap();
    assert!(!has_provider(&connection));
    assert!(matches!(
        SqliteRepository::reserve_create(root.join("repository.sqlite")),
        Err(RepositoryError::Busy)
    ));
}

fn test_provider_rejections(host: &mut SecretServiceKeyHost, connection: &Connection) {
    let service = SecretService::connect(EncryptionType::Dh).unwrap();
    let collection = service.get_default_collection().unwrap();
    let item = find_unique(&service, STORE).unwrap().unwrap();
    let payload = Zeroizing::new(item.get_secret().unwrap());
    assert!(secret::same(
        &secret::decode(STORE, &payload).unwrap(),
        &LocalStoreKey::from_bytes([0x51; 32])
    ));
    let id = hex::encode(STORE.as_bytes());
    let mut incompatible = attributes(&id);
    incompatible.insert("schema", "2");
    item.set_attributes(incompatible).unwrap();
    assert_refused(host, STORE, KeyHostError::InvalidKey);
    assert_eq!(item.get_attributes().unwrap()["schema"], "2");
    item.set_attributes(attributes(&id)).unwrap();
    item.set_secret(&payload, "text/plain").unwrap();
    drop(
        host.provision(STORE, NONINTERACTIVE, &mut NeverEntropy)
            .unwrap(),
    );
    for (bytes, content_type) in [
        (&payload[..payload.len() - 1], CONTENT_TYPE),
        (
            secret::encode(OTHER, &LocalStoreKey::from_bytes([0x51; 32])).as_slice(),
            CONTENT_TYPE,
        ),
    ] {
        item.set_secret(bytes, content_type).unwrap();
        assert_refused(host, STORE, KeyHostError::InvalidKey);
        assert_eq!(item.get_secret().unwrap(), bytes);
    }
    item.set_secret(&payload, CONTENT_TYPE).unwrap();
    let duplicate = collection
        .create_item(
            "duplicate fixture",
            attributes(&id),
            &payload,
            false,
            CONTENT_TYPE,
        )
        .unwrap();
    assert_refused(host, STORE, KeyHostError::Ambiguous);
    duplicate.delete().unwrap();
    let session = service.get_collection_by_alias("session").unwrap();
    let duplicate = session
        .create_item(
            "other collection duplicate",
            attributes(&id),
            &payload,
            false,
            CONTENT_TYPE,
        )
        .unwrap();
    assert_refused(host, STORE, KeyHostError::Ambiguous);
    duplicate.delete().unwrap();
    let other_id = hex::encode(OTHER.as_bytes());
    let volatile = session
        .create_item(
            "session fixture",
            attributes(&other_id),
            &secret::encode(OTHER, &LocalStoreKey::from_bytes([0x52; 32])),
            false,
            CONTENT_TYPE,
        )
        .unwrap();
    assert_refused(host, OTHER, KeyHostError::UnsupportedProtection);
    volatile.delete().unwrap();
    assert_eq!(
        host.unseal(OTHER, NONINTERACTIVE).err(),
        Some(KeyHostError::UnknownKey)
    );

    let proxy = Proxy::new(
        connection,
        "org.freedesktop.secrets",
        "/org/freedesktop/secrets",
        "org.freedesktop.Secret.Service",
    )
    .unwrap();
    let _: () = proxy
        .call("SetAlias", &("default", &session.collection_path))
        .unwrap();
    assert_refused(host, STORE, KeyHostError::UnsupportedProtection);
    let _: () = proxy
        .call("SetAlias", &("default", &collection.collection_path))
        .unwrap();
    drop(
        host.provision(STORE, NONINTERACTIVE, &mut NeverEntropy)
            .unwrap(),
    );
}

fn private_seed(key: &impl ProtectablePrivateKey) -> Zeroizing<[u8; 32]> {
    let wrapping = LocalStoreKey::from_bytes([0x51; 32]);
    let binding = LocalRecordBinding {
        store: STORE,
        record: LocalRecordId::from_bytes([0xef; 32]),
        revision: RecordRevision::FIRST,
        purpose: LocalRecordPurpose::SoftwarePrivateKey,
    };
    let record = key
        .seal_local(&wrapping, binding, &mut Entropy(0x70))
        .unwrap();
    let plaintext = resource_crypto::open_local_record(&wrapping, binding, &record).unwrap();
    let mut decoder = Decoder::new(plaintext.as_bytes());
    decoder.array(3).unwrap();
    SchemaVersion::decode(&mut decoder).unwrap();
    assert_eq!(
        LocalPrivateKeyId::decode(&mut decoder).unwrap(),
        key.local_key_id()
    );
    let seed = Zeroizing::new(decoder.fixed_bytes().unwrap());
    decoder.finish().unwrap();
    seed
}
