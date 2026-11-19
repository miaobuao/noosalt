use protocol_types::local::LocalBootstrapCompletionV1;
use replica_kernel::repository::BootstrapSnapshot;

use super::*;
use crate::SessionCreationPlan;

impl<R: InstallationRepository> InstallationStartup<R> {
    pub(super) fn inspect_evidence(&mut self) -> Result<InstallationStartupState, StartupError> {
        let Some(Storage::Repository(repository)) = &mut self.storage else {
            return match self
                .storage
                .as_ref()
                .expect("ownership restored after synchronous transfer")
            {
                Storage::Creation(creation) => Ok(InstallationStartupState::Initializing {
                    store: creation.store_id(),
                }),
                Storage::Session(session) => Ok(InstallationStartupState::Finishing {
                    store: session.store_id(),
                }),
                _ => unreachable!(),
            };
        };
        let database = repository.database_state();
        let binding = repository.installation_id()?;
        let BootstrapSnapshot {
            intent,
            plan,
            completion,
        } = repository.bootstrap_snapshot(SessionCreation::<R>::canonical_plan_length())?;
        let store = intent.map(|value| value.store);
        if self.known_store.is_some_and(|known| store != Some(known))
            || self
                .selected_store
                .is_some_and(|known| store.is_some_and(|store| store != known))
        {
            return Err(StartupError::InvalidState);
        }
        if let Some(store) = store {
            self.known_store = Some(store);
        }
        let plan_id = plan.as_deref().map(LocalBootstrapPlanId::for_plan);
        if self.known_plan.is_some_and(|known| plan_id != Some(known))
            || self
                .known_completion
                .is_some_and(|known| completion.is_none_or(|value| value.plan != known))
        {
            return Err(StartupError::InvalidState);
        }
        if let Some(plan) = plan_id {
            self.known_plan = Some(plan);
        }
        let Some(store) = store else {
            if binding.is_some()
                || plan.is_some()
                || completion.is_some()
                || database != InstallationDatabaseState::Absent
            {
                return Err(StartupError::UnknownInstallation);
            }
            return Ok(InstallationStartupState::CreationRequired);
        };
        if binding.is_some_and(|binding| binding != store)
            || (binding.is_none()
                && (plan.is_some() || database != InstallationDatabaseState::Absent))
        {
            return Err(StartupError::InvalidState);
        }
        if let Some(bytes) = &plan {
            let parsed =
                SessionCreationPlan::from_canonical_bytes(bytes).map_err(IntentError::from)?;
            if parsed.store_id() != store {
                return Err(StartupError::InvalidState);
            }
        } else if database != InstallationDatabaseState::Absent || completion.is_some() {
            return Err(StartupError::InvalidState);
        }
        if let Some(completion) = completion {
            if database == InstallationDatabaseState::Absent
                || Some(completion)
                    != plan_id.map(|plan| LocalBootstrapCompletionV1 { store, plan })
            {
                return Err(StartupError::InvalidState);
            }
            if self.known_completion.is_none() {
                self.request = None;
            }
            self.known_completion = Some(completion.plan);
            return Ok(InstallationStartupState::Existing { store });
        }
        Ok(InstallationStartupState::KeyRequired {
            store,
            action: if plan.is_some() {
                InstallationKeyAction::Unseal
            } else {
                InstallationKeyAction::Provision
            },
        })
    }
}
