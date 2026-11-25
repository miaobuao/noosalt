use std::fmt;

use identity_root::RecoveryPhrase;
use protocol_crypto::{
    CryptoError, DeviceSigner, DeviceSigningKey, EntropySource, HpkeReceivingKey,
    ManagementSigningKey,
};
use protocol_types::control::ControlScope;
use protocol_types::{
    CanonicalSet, EndpointId, IntentNonce, LocalStoreId, ProtocolProfileId, UserControlId, UserId,
};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration, UserRecovery};
use replica_kernel::objects::ObjectError;
use replica_kernel::repository::{InstallationRepository, ObjectRepository, RepositoryError};
use replica_kernel::{Appointment, Caller, ControlTransition, RuleError, Subject};

use crate::{
    DirectoryIntentService, FileIntentService, HostError, HostLockState, InstallationKeyAction,
    InstallationStartup, InstallationStartupState, IntentError, KeyHostError, KeyHostInteraction,
    LocalUserKeys, RecoveryMaterialError, RecoveryMaterialHost, RecoverySetupRequest, ResourceHost,
    ResourceSession, StartupError, StoreKeyHost,
};

mod conversations;
mod directories;
mod domains;
mod files;
mod logs;
mod onboarding;
mod protection;
mod workflow;

pub use conversations::{
    AcceptedConversationInvite, ConversationParentAccess, VerifiedBlindEnvelope, VerifiedBlindScope,
};
pub use directories::{
    DirectoryEntrySummary, DirectoryListing, DirectoryNameVersion, SpaceHeaderSummary,
};
pub use domains::{DomainSummary, SpaceSummary};
pub use files::{
    BatchFileMetaEntry, FileHistoryEntry, FileHistoryListing, FileReadResult, FileSaveReceipt,
    GcReport, LeasedFileRead, LeasedFileReadPlan, SealedWholeFile, ShareFileReceipt,
    execute_leased_file_read, seal_whole_file,
};
pub use logs::{DomainDeltaCapsuleApplyReport, LogSegmentSummary};
pub use onboarding::DeviceSummary;

#[derive(Debug)]
pub enum ProductError {
    Startup(StartupError),
    Host(HostError),
    Intent(IntentError),
    Rule(RuleError),
    KeyHost(KeyHostError),
    RecoveryMaterial(RecoveryMaterialError),
    Repository(RepositoryError),
    Crypto(CryptoError),
    Object(ObjectError),
    Io(std::io::ErrorKind),
    CreationRequired,
    AlreadyInitialized,
    MissingEntry,
    InvalidInput,
}

macro_rules! error_conversion {
    ($type:ty, $variant:ident) => {
        impl From<$type> for ProductError {
            fn from(error: $type) -> Self {
                Self::$variant(error)
            }
        }
    };
}
error_conversion!(StartupError, Startup);
error_conversion!(HostError, Host);
error_conversion!(IntentError, Intent);
error_conversion!(RuleError, Rule);
error_conversion!(KeyHostError, KeyHost);
error_conversion!(RecoveryMaterialError, RecoveryMaterial);
error_conversion!(RepositoryError, Repository);
error_conversion!(CryptoError, Crypto);
error_conversion!(ObjectError, Object);
impl From<std::io::Error> for ProductError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind())
    }
}
impl fmt::Display for ProductError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ProductError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostStatus {
    pub store: LocalStoreId,
    pub lock_state: HostLockState,
    pub subject: Option<Subject>,
}

/// Product composition over the kernel, encrypted session, directory/file
/// workflow services, and object repository.
pub struct Host<R: InstallationRepository, O: ObjectRepository> {
    host: ResourceHost<R>,
    objects: O,
    files: FileIntentService,
    directories: DirectoryIntentService,
    caller: Option<Caller>,
}

impl<R: InstallationRepository, O: ObjectRepository> Host<R, O> {
    pub fn create_blank_installation(
        repository: R,
        objects: impl FnOnce(LocalStoreId) -> Result<O, RepositoryError>,
        key_host: &mut impl StoreKeyHost,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, ProductError> {
        let mut startup = InstallationStartup::new(repository);
        match startup.inspect()? {
            InstallationStartupState::CreationRequired => {
                startup.begin_creation(entropy)?;
            }
            InstallationStartupState::KeyRequired {
                action: InstallationKeyAction::Provision,
                ..
            } => {}
            _ => return Err(ProductError::AlreadyInitialized),
        }
        let request = startup.begin_key_request()?;
        if request.action() != InstallationKeyAction::Provision {
            return Err(ProductError::AlreadyInitialized);
        }
        let result = request.resolve(key_host, interaction, entropy);
        startup.complete_key_request(request, result)?;
        let host = startup
            .finish(entropy)
            .map_err(|failure| failure.into_error())?;
        Self::assemble(host, objects)
    }

    pub fn initialize_user_identity(
        &mut self,
        material_host: &mut impl RecoveryMaterialHost,
        setup: RecoverySetupRequest,
        endpoint: EndpointId,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<Subject, ProductError> {
        if self.caller.is_some() {
            return Err(ProductError::AlreadyInitialized);
        }
        let session = self.host.session_mut()?;
        session.begin_user_setup(setup, entropy)?;
        let request = session.begin_recovery_material_request()?;
        let result = request.resolve(material_host, interaction, entropy);
        let material = session.complete_recovery_material_request(request, result, entropy)?;
        self.host
            .initialize_user_setup(&material, endpoint, entropy)?;
        self.reauthenticate_caller()
    }

    /// Reopen a committed blank installation only when its encrypted session is
    /// still at the exact original empty state.
    pub fn open_blank_installation(
        repository: R,
        objects: impl FnOnce(LocalStoreId) -> Result<O, RepositoryError>,
        key_host: &mut impl StoreKeyHost,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, ProductError> {
        let mut startup = InstallationStartup::new(repository);
        let request = startup.begin_initial_setup_request()?;
        let result = request.resolve(key_host, interaction, entropy);
        startup.complete_key_request(request, result)?;
        let host = startup
            .finish(entropy)
            .map_err(|failure| failure.into_error())?;
        Self::assemble(host, objects)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn create_installation(
        repository: R,
        objects: impl FnOnce(LocalStoreId) -> Result<O, RepositoryError>,
        key_host: &mut impl StoreKeyHost,
        material_host: &mut impl RecoveryMaterialHost,
        setup: RecoverySetupRequest,
        endpoint: EndpointId,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, ProductError> {
        let mut product =
            Self::create_blank_installation(repository, objects, key_host, interaction, entropy)?;
        product.initialize_user_identity(material_host, setup, endpoint, interaction, entropy)?;
        Ok(product)
    }

    pub fn open_existing(
        repository: R,
        objects: impl FnOnce(LocalStoreId) -> Result<O, RepositoryError>,
        key_host: &mut impl StoreKeyHost,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, ProductError> {
        let mut startup = InstallationStartup::new(repository);
        match startup.inspect()? {
            InstallationStartupState::CreationRequired
            | InstallationStartupState::KeyRequired {
                action: InstallationKeyAction::Provision,
                ..
            } => return Err(ProductError::CreationRequired),
            InstallationStartupState::KeyRequired {
                action: InstallationKeyAction::Unseal,
                ..
            } => {
                let request = startup.begin_key_request()?;
                let result = request.resolve(key_host, interaction, entropy);
                startup.complete_key_request(request, result)?;
            }
            InstallationStartupState::Initializing { .. }
            | InstallationStartupState::Finishing { .. }
            | InstallationStartupState::Existing { .. } => {}
        }
        let mut host = startup
            .finish(entropy)
            .map_err(|failure| failure.into_error())?;
        if host.lock_state() != HostLockState::Locked {
            host.lock()?;
            if host.lock_state() != HostLockState::Locked {
                host.finish_lock(entropy)?;
            }
        }
        Self::assemble(host, objects)
    }

    fn assemble(
        host: ResourceHost<R>,
        objects: impl FnOnce(LocalStoreId) -> Result<O, RepositoryError>,
    ) -> Result<Self, ProductError> {
        let repository = objects(host.store_id())?;
        if repository.store_id() != host.store_id() {
            return Err(ProductError::InvalidInput);
        }
        Ok(Self {
            host,
            objects: repository,
            files: FileIntentService::new(),
            directories: DirectoryIntentService::new(),
            caller: None,
        })
    }

    /// The original identity control must already have been received and checked.
    pub fn complete_cold_recovery(
        &mut self,
        phrase: &RecoveryPhrase,
        user: UserId,
        endpoint: EndpointId,
        entropy: &mut impl EntropySource,
    ) -> Result<Subject, ProductError> {
        self.complete_cold_recovery_at(phrase, user, None, endpoint, entropy)
    }

    /// Resolve a healthy or forked identity chain by explicitly choosing a
    /// verified current head when multiple heads exist.
    pub fn complete_cold_recovery_at(
        &mut self,
        phrase: &RecoveryPhrase,
        user: UserId,
        selected: Option<UserControlId>,
        endpoint: EndpointId,
        entropy: &mut impl EntropySource,
    ) -> Result<Subject, ProductError> {
        self.complete_cold_recovery_with_record(phrase, user, selected, endpoint, entropy)
            .map(|(subject, _)| subject)
    }

    /// Resolve a healthy or forked identity chain and return both the newly
    /// enrolled local subject and the signed [`UserRecovery`] transition.
    pub fn complete_cold_recovery_with_record(
        &mut self,
        phrase: &RecoveryPhrase,
        user: UserId,
        selected: Option<UserControlId>,
        endpoint: EndpointId,
        entropy: &mut impl EntropySource,
    ) -> Result<(Subject, UserRecovery), ProductError> {
        self.caller = None;
        self.files.clear_plans();
        if phrase.user_id() != user {
            return Err(ProductError::InvalidInput);
        }
        let session = self.host.session_mut()?;
        let identity = session.kernel()?.identity(user)?;
        let parents = identity.heads();
        let selected = match selected {
            None => {
                let [only] = parents.as_slice() else {
                    return Err(ProductError::InvalidInput);
                };
                *only
            }
            Some(head) => {
                if parents.as_slice().binary_search(&head).is_err() {
                    return Err(ProductError::InvalidInput);
                }
                head
            }
        };
        let term = identity.next_recovery_term()?;
        let signing = DeviceSigningKey::generate(entropy)?;
        let receiving = HpkeReceivingKey::generate(entropy)?;
        let management = ManagementSigningKey::generate(ControlScope::User(user), entropy)?;
        let subject = Subject {
            user,
            device: signing.device_id(),
        };
        let changes = DeviceChanges {
            enroll: vec![DeviceRegistration::sign(
                user,
                endpoint,
                receiving.public_key(),
                &signing,
            )?],
            retire: CanonicalSet::new(Vec::new()),
            next_manager: Some(Appointment::new(term, subject, &management)?),
        };
        let nonce = IntentNonce::from_bytes(random(entropy)?);
        let recovery = UserRecovery::sign(parents, selected, changes, nonce, phrase)?;
        session.recover_user_with_keys(
            &recovery,
            LocalUserKeys {
                signing: &signing,
                receiving: &receiving,
                management: &management,
            },
            entropy,
        )?;
        self.caller = Some(self.host.adopt_local_device(subject)?);
        Ok((subject, recovery))
    }

    /// Observe a verified [`UserRecovery`] transition from a root-authenticated
    /// peer and refresh any locally managed domains where `recovery.user` is
    /// an active member so newly recovered devices receive phase & history keys.
    pub fn observe_verified_user_recovery(
        &mut self,
        recovery: &UserRecovery,
        protocol_profile: ProtocolProfileId,
        entropy: &mut impl EntropySource,
    ) -> Result<UserControlId, ProductError> {
        let id = recovery.id();
        let session = self.host.session_mut()?;
        if !session.kernel()?.identity(recovery.user)?.has_control(id) {
            session.apply_control(
                ControlTransition::RecoverUser(Box::new(recovery.clone())),
                entropy,
            )?;
        }
        let caller_still_valid = self.caller.as_ref().is_some_and(|caller| {
            session
                .kernel()
                .is_ok_and(|kernel| kernel.caller_subject(caller).is_ok())
        });
        if !caller_still_valid {
            self.caller = None;
            self.files.clear_plans();
            return Ok(id);
        }
        let enrolled = !recovery.changes.enroll.is_empty();
        self.with_session_and_objects(|session, _, caller| {
            crate::session::refresh_user_domains_on_local_host(
                session,
                caller,
                recovery.user,
                protocol_profile,
                enrolled,
                id.object_id(),
                entropy,
            )?;
            Ok(())
        })?;
        Ok(id)
    }

    pub fn unlock(
        &mut self,
        subject: Subject,
        key_host: &mut impl StoreKeyHost,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<Subject, ProductError> {
        self.caller = None;
        self.files.clear_plans();
        let attempt = self.host.begin_unlock(subject)?;
        let key = match key_host.unseal(attempt.store_id(), interaction) {
            Ok(key) => key,
            Err(error) => {
                self.host.cancel_unlock(&attempt)?;
                return Err(error.into());
            }
        };
        let caller = self
            .host
            .complete_protected_local_unlock(attempt, key, entropy)?;
        let subject = self.host.session()?.kernel()?.caller_subject(&caller)?;
        self.caller = Some(caller);
        Ok(subject)
    }

    pub fn lock(&mut self) -> Result<HostLockState, ProductError> {
        self.caller = None;
        self.files.clear_plans();
        Ok(self.host.lock()?)
    }

    pub fn finish_lock(
        &mut self,
        entropy: &mut impl EntropySource,
    ) -> Result<HostLockState, ProductError> {
        self.caller = None;
        self.files.clear_plans();
        Ok(self.host.finish_lock(entropy)?)
    }

    pub fn lock_state(&self) -> HostLockState {
        self.host.lock_state()
    }
    pub fn store_id(&self) -> LocalStoreId {
        self.host.store_id()
    }
    pub fn status(&self) -> HostStatus {
        HostStatus {
            store: self.store_id(),
            lock_state: self.lock_state(),
            subject: self.caller().ok().map(Caller::subject),
        }
    }

    pub fn host(&self) -> &ResourceHost<R> {
        &self.host
    }
    pub fn with_local_device_ref<T>(
        &self,
        work: impl FnOnce(
            &ResourceSession<R>,
            &Caller,
            &protocol_crypto::DeviceSigningKey,
        ) -> Result<T, IntentError>,
    ) -> Result<T, ProductError> {
        Ok(self.host.with_local_device_ref(work)?)
    }
    pub fn host_mut(&mut self) -> &mut ResourceHost<R> {
        self.caller = None;
        self.files.clear_plans();
        &mut self.host
    }
    pub fn objects(&self) -> &O {
        &self.objects
    }
    pub fn objects_mut(&mut self) -> &mut O {
        &mut self.objects
    }
    pub fn host_and_objects_mut(&mut self) -> (&mut ResourceHost<R>, &mut O) {
        self.caller = None;
        self.files.clear_plans();
        (&mut self.host, &mut self.objects)
    }
    pub fn caller(&self) -> Result<&Caller, ProductError> {
        let caller = self.caller.as_ref().ok_or(HostError::Locked)?;
        self.host.session()?.kernel()?.caller_subject(caller)?;
        Ok(caller)
    }
    pub fn reauthenticate_caller(&mut self) -> Result<Subject, ProductError> {
        self.caller = None;
        self.files.clear_plans();
        let caller = self.host.with_local_device(|session, caller, signer| {
            let subject = session.kernel()?.caller_subject(caller)?;
            Ok(session.kernel()?.authenticate(subject, signer)?)
        })?;
        let subject = caller.subject();
        self.caller = Some(caller);
        Ok(subject)
    }
    pub fn into_parts(self) -> (ResourceHost<R>, O, FileIntentService) {
        (self.host, self.objects, self.files)
    }

    pub fn with_session_and_objects<T>(
        &mut self,
        work: impl FnOnce(&mut ResourceSession<R>, &mut O, &Caller) -> Result<T, ProductError>,
    ) -> Result<T, ProductError> {
        self.run_with_caller(|session, objects, caller, _, _| work(session, objects, caller))
    }

    pub(crate) fn with_services<T>(
        &mut self,
        work: impl FnOnce(
            &mut ResourceSession<R>,
            &mut O,
            &Caller,
            &mut FileIntentService,
            &DirectoryIntentService,
        ) -> Result<T, ProductError>,
    ) -> Result<T, ProductError> {
        self.run_with_caller(work)
    }

    fn run_with_caller<T>(
        &mut self,
        work: impl FnOnce(
            &mut ResourceSession<R>,
            &mut O,
            &Caller,
            &mut FileIntentService,
            &DirectoryIntentService,
        ) -> Result<T, ProductError>,
    ) -> Result<T, ProductError> {
        let caller = self.caller.take().ok_or(HostError::Locked)?;
        let session = self.host.session_mut()?;
        if let Err(error) = session.kernel()?.caller_subject(&caller) {
            return Err(error.into());
        }
        let result = work(
            session,
            &mut self.objects,
            &caller,
            &mut self.files,
            &self.directories,
        );
        if let Ok(kernel) = session.kernel()
            && kernel.caller_subject(&caller).is_ok()
        {
            self.caller = Some(caller);
        }
        result
    }
}

pub(crate) fn random(entropy: &mut impl EntropySource) -> Result<[u8; 32], CryptoError> {
    let mut bytes = [0; 32];
    entropy
        .fill_256_bits(&mut bytes)
        .map_err(|_| CryptoError::EntropyUnavailable)?;
    Ok(bytes)
}
