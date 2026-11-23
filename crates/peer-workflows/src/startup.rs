use std::fmt;
use std::sync::Arc;

use protocol_crypto::EntropySource;
use protocol_types::codec::WireValue;
use protocol_types::{LocalBootstrapPlanId, LocalStoreId};
use replica_kernel::repository::{
    InstallationDatabaseState, InstallationRepository, RepositoryError,
};

use crate::{IntentError, KeyHostError, ResourceHost, ResourceSession, SessionCreation};

mod evidence;
mod key;
pub use key::{InstallationKeyAction, InstallationKeyRequest};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstallationStartupState {
    CreationRequired,
    KeyRequired {
        store: LocalStoreId,
        action: InstallationKeyAction,
    },
    Initializing {
        store: LocalStoreId,
    },
    Finishing {
        store: LocalStoreId,
    },
    Existing {
        store: LocalStoreId,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StartupError {
    CreationRequired,
    KeyRequired,
    InvalidState,
    UnknownInstallation,
    StaleKeyRequest,
    KeyHost(KeyHostError),
    Session(IntentError),
    Repository(RepositoryError),
}

impl From<RepositoryError> for StartupError {
    fn from(error: RepositoryError) -> Self {
        Self::Repository(error)
    }
}
impl From<IntentError> for StartupError {
    fn from(error: IntentError) -> Self {
        Self::Session(error)
    }
}
impl fmt::Display for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for StartupError {}

enum Storage<R: InstallationRepository> {
    Repository(R),
    Creation(Box<SessionCreation<R>>),
    Session(Box<ResourceSession<R>>),
}

/// Trusted installation assembly. Owns one writer and withholds the initial
/// session until the exact plan and handoff barriers are durable. No platform
/// call executes inside it, and no member or resource authority is invented.
#[must_use = "finish startup or explicitly abandon its writer and secrets"]
pub struct InstallationStartup<R: InstallationRepository> {
    storage: Option<Storage<R>>,
    selected_store: Option<LocalStoreId>,
    known_store: Option<LocalStoreId>,
    known_plan: Option<LocalBootstrapPlanId>,
    known_completion: Option<LocalBootstrapPlanId>,
    plan: Option<Vec<u8>>,
    request: Option<Arc<()>>,
    rejected: Option<StartupError>,
}

#[must_use = "retain the startup for retry or explicitly discard its ownership"]
pub struct InstallationStartupFailure<R: InstallationRepository> {
    startup: InstallationStartup<R>,
    error: StartupError,
}

impl<R: InstallationRepository> InstallationStartupFailure<R> {
    pub fn error(&self) -> &StartupError {
        &self.error
    }
    pub fn into_startup(self) -> InstallationStartup<R> {
        self.startup
    }
    pub fn into_error(self) -> StartupError {
        self.error
    }
}
impl<R: InstallationRepository> fmt::Debug for InstallationStartupFailure<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallationStartupFailure")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl<R: InstallationRepository> InstallationStartup<R> {
    /// No IO or entropy. The installation adapter already owns its writer.
    pub fn new(repository: R) -> Self {
        Self {
            storage: Some(Storage::Repository(repository)),
            selected_store: None,
            known_store: None,
            known_plan: None,
            known_completion: None,
            plan: None,
            request: None,
            rejected: None,
        }
    }

    pub fn inspect(&mut self) -> Result<InstallationStartupState, StartupError> {
        if let Some(error) = &self.rejected {
            return Err(error.clone());
        }
        let result = self.inspect_evidence();
        self.remember_error(&result);
        result
    }

    /// Explicit user intent only. Discovering an absent namespace or missing
    /// locator cannot call this automatically. Retry keeps the chosen identity.
    pub fn begin_creation(
        &mut self,
        entropy: &mut impl EntropySource,
    ) -> Result<LocalStoreId, StartupError> {
        let store = match self.inspect()? {
            InstallationStartupState::CreationRequired => match self.selected_store {
                Some(store) => store,
                None => {
                    let mut bytes = [0; 32];
                    entropy.fill_256_bits(&mut bytes).map_err(|_| {
                        StartupError::Session(IntentError::Crypto(
                            protocol_crypto::CryptoError::EntropyUnavailable,
                        ))
                    })?;
                    let store = LocalStoreId::from_bytes(bytes);
                    self.selected_store = Some(store);
                    store
                }
            },
            InstallationStartupState::KeyRequired { store, .. } => store,
            _ => return Err(StartupError::InvalidState),
        };
        let result = (|| {
            let Some(Storage::Repository(repository)) = &mut self.storage else {
                return Err(StartupError::InvalidState);
            };
            if repository.database_state() == InstallationDatabaseState::Absent {
                repository.begin_bootstrap(store)?;
            }
            repository.bind_installation(store)?;
            Ok(store)
        })();
        self.remember_error(&result);
        result
    }

    pub fn finish(
        mut self,
        entropy: &mut impl EntropySource,
    ) -> Result<ResourceHost<R>, Box<InstallationStartupFailure<R>>> {
        match self.drive(entropy) {
            Ok(host) => Ok(host),
            Err(error) => {
                self.remember_error::<()>(&Err(error.clone()));
                Err(Box::new(InstallationStartupFailure {
                    startup: self,
                    error,
                }))
            }
        }
    }

    fn drive(&mut self, entropy: &mut impl EntropySource) -> Result<ResourceHost<R>, StartupError> {
        loop {
            match self.inspect()? {
                InstallationStartupState::CreationRequired => {
                    return Err(StartupError::CreationRequired);
                }
                InstallationStartupState::KeyRequired { .. } => {
                    return Err(StartupError::KeyRequired);
                }
                InstallationStartupState::Existing { store } => {
                    let Some(Storage::Repository(repository)) = &mut self.storage else {
                        unreachable!()
                    };
                    repository.prepare_database()?;
                    let Some(Storage::Repository(repository)) = self.storage.take() else {
                        unreachable!()
                    };
                    return Ok(ResourceHost::new(repository, store));
                }
                InstallationStartupState::Initializing { .. } => {
                    let Some(Storage::Creation(creation)) = &mut self.storage else {
                        unreachable!()
                    };
                    let plan = match self.plan.as_deref() {
                        Some(plan) => plan,
                        None => self
                            .plan
                            .insert(creation.prepare_plan(entropy)?.to_canonical_bytes())
                            .as_slice(),
                    };
                    creation.persist_startup_plan(plan)?;
                    let Some(Storage::Creation(creation)) = self.storage.take() else {
                        unreachable!()
                    };
                    match creation.finish(entropy) {
                        Ok(session) => self.storage = Some(Storage::Session(Box::new(session))),
                        Err(failure) => {
                            let error = failure.error().clone();
                            self.storage =
                                Some(Storage::Creation(Box::new(failure.into_creation())));
                            return Err(error.into());
                        }
                    }
                }
                InstallationStartupState::Finishing { .. } => {
                    let plan = LocalBootstrapPlanId::for_plan(
                        self.plan.as_deref().ok_or(StartupError::InvalidState)?,
                    );
                    let Some(Storage::Session(session)) = &mut self.storage else {
                        unreachable!()
                    };
                    session.publish_startup_completion(plan)?;
                    let Some(Storage::Session(session)) = self.storage.take() else {
                        unreachable!()
                    };
                    return Ok(ResourceHost::from_session(*session));
                }
            }
        }
    }

    fn remember_error<T>(&mut self, result: &Result<T, StartupError>) {
        if let Err(
            error @ (StartupError::UnknownInstallation
            | StartupError::InvalidState
            | StartupError::Repository(RepositoryError::Corrupt | RepositoryError::Conflict)
            | StartupError::Session(IntentError::Repository(
                RepositoryError::Corrupt | RepositoryError::Conflict,
            ))),
        ) = result
        {
            self.rejected = Some(error.clone());
            self.request = None;
        }
    }
}
