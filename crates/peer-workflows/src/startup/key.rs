use crate::{KeyHostInteraction, ProtectedStoreKey, SessionCreationPlan, StoreKeyHost};

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstallationKeyAction {
    Provision,
    Unseal,
}

/// One installation-bound platform task for this live startup. Neither a
/// credential nor a persisted capability. Replacement and cancellation make
/// old results stale even if their platform task eventually succeeds.
#[must_use = "return this request with its result, or cancel it"]
pub struct InstallationKeyRequest {
    store: LocalStoreId,
    action: InstallationKeyAction,
    marker: Arc<()>,
    initial_setup: bool,
}

impl InstallationKeyRequest {
    pub fn store_id(&self) -> LocalStoreId {
        self.store
    }
    pub fn action(&self) -> InstallationKeyAction {
        self.action
    }

    /// May block on platform IO/prompts. Run outside the startup actor while
    /// its owner retains the physical writer, then return this original request.
    pub fn resolve(
        &self,
        host: &mut impl StoreKeyHost,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        match self.action {
            InstallationKeyAction::Provision => host.provision(self.store, interaction, entropy),
            InstallationKeyAction::Unseal => host.unseal(self.store, interaction),
        }
    }
}

impl<R: InstallationRepository> InstallationStartup<R> {
    pub fn begin_key_request(&mut self) -> Result<InstallationKeyRequest, StartupError> {
        let InstallationStartupState::KeyRequired { store, action } = self.inspect()? else {
            return Err(StartupError::InvalidState);
        };
        let Some(Storage::Repository(repository)) = &mut self.storage else {
            unreachable!()
        };
        let result = repository
            .bind_installation(store)
            .map_err(StartupError::from);
        self.remember_error(&result);
        result?;
        let marker = Arc::new(());
        self.request = Some(Arc::clone(&marker));
        Ok(InstallationKeyRequest {
            store,
            action,
            marker,
            initial_setup: false,
        })
    }

    /// Continue interrupted onboarding after the initial handoff. This only
    /// unseals the original key; acceptance still requires the exact original
    /// empty session. Existing identities or missing records cannot use it.
    pub fn begin_initial_setup_request(&mut self) -> Result<InstallationKeyRequest, StartupError> {
        let InstallationStartupState::Existing { store } = self.inspect()? else {
            return Err(StartupError::InvalidState);
        };
        let marker = Arc::new(());
        self.request = Some(Arc::clone(&marker));
        Ok(InstallationKeyRequest {
            store,
            action: InstallationKeyAction::Unseal,
            marker,
            initial_setup: true,
        })
    }

    pub fn cancel_key_request(&mut self) {
        self.request = None;
    }

    /// Accepted attempts are consumed even on platform failure or wrong store.
    /// Stale results fail before any repository IO, entropy or key-plan work.
    pub fn complete_key_request(
        &mut self,
        request: InstallationKeyRequest,
        result: Result<ProtectedStoreKey, KeyHostError>,
    ) -> Result<(), StartupError> {
        if self
            .request
            .as_ref()
            .is_none_or(|marker| !Arc::ptr_eq(marker, &request.marker))
        {
            return Err(StartupError::StaleKeyRequest);
        }
        self.request = None;
        let key = result.map_err(StartupError::KeyHost)?;
        if key.store_id() != request.store {
            return Err(StartupError::KeyHost(KeyHostError::WrongStore));
        }
        let expected = if request.initial_setup {
            InstallationStartupState::Existing {
                store: request.store,
            }
        } else {
            InstallationStartupState::KeyRequired {
                store: request.store,
                action: request.action,
            }
        };
        if self.inspect()? != expected {
            return Err(StartupError::InvalidState);
        }
        let Some(Storage::Repository(repository)) = &mut self.storage else {
            unreachable!()
        };
        let snapshot =
            repository.bootstrap_snapshot(SessionCreation::<R>::canonical_plan_length())?;
        if request.initial_setup && snapshot.plan.is_none() {
            return Err(StartupError::InvalidState);
        }
        let Some(Storage::Repository(repository)) = self.storage.take() else {
            unreachable!()
        };
        if let Some(bytes) = snapshot.plan {
            let plan = match SessionCreationPlan::from_canonical_bytes(&bytes) {
                Ok(plan) => plan,
                Err(error) => {
                    self.storage = Some(Storage::Repository(repository));
                    return Err(IntentError::from(error).into());
                }
            };
            self.plan = Some(bytes);
            let resumed = if request.initial_setup {
                SessionCreation::resume_committed(repository, key, plan)
            } else {
                ResourceSession::resume_protected_creation(repository, key, plan)
            };
            match resumed {
                Ok(creation) => self.storage = Some(Storage::Creation(Box::new(creation))),
                Err(failure) => {
                    let error = failure.error().clone();
                    self.storage = Some(Storage::Creation(Box::new(failure.into_creation())));
                    return Err(error.into());
                }
            }
        } else {
            self.storage = Some(Storage::Creation(Box::new(
                ResourceSession::prepare_protected_creation(repository, key),
            )));
        }
        Ok(())
    }
}
