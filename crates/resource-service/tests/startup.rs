use std::rc::Rc;

use resource_crypto::{EntropySource, EntropyUnavailable};
use resource_service::{
    HostLockState, InstallationKeyAction, InstallationStartup, InstallationStartupState,
    IntentError, KeyHostError, KeyHostInteraction, ProtectedStoreKey, StartupError,
};
use resource_types::local::{LocalBootstrapCompletionV1, LocalBootstrapIntentV1, RecordRevision};
use resource_types::{LocalBootstrapPlanId, LocalStoreId};

mod support;
use support::{Entropy, STORE, store_key};
#[path = "startup/model.rs"]
mod model;
use model::{KeyHost, Model, Seam};

#[cfg(target_os = "linux")]
#[path = "startup/durable.rs"]
mod durable;

struct NeverEntropy;
impl EntropySource for NeverEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        panic!("no new entropy is allowed at this boundary")
    }
}
struct FailAfter(usize, Entropy);
impl EntropySource for FailAfter {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        if self.0 == 0 {
            return Err(EntropyUnavailable);
        }
        self.0 -= 1;
        self.1.fill_256_bits(output)
    }
}

fn ready(model: &Rc<Model>, host: &mut KeyHost) -> InstallationStartup<model::ModelRepository> {
    let mut startup = InstallationStartup::new(model.repository());
    assert_eq!(startup.begin_creation(&mut Entropy(0x41)), Ok(STORE));
    let request = startup.begin_key_request().unwrap();
    assert_eq!(request.action(), InstallationKeyAction::Provision);
    let result = request.resolve(host, KeyHostInteraction::UserInitiated, &mut Entropy(0x42));
    startup.complete_key_request(request, result).unwrap();
    startup
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn explicit_creation_orders_the_original_plan_format_commit_and_completion_before_handoff() {
    let model = Rc::new(Model::default());
    let startup = InstallationStartup::new(model.repository());
    assert!(model.calls.borrow().is_empty());
    let failure = startup.finish(&mut NeverEntropy).err().unwrap();
    assert_eq!(failure.error(), &StartupError::CreationRequired);
    let mut startup = failure.into_startup();
    assert_eq!(
        startup
            .begin_creation(&mut FailAfter(0, Entropy(0x41)))
            .err(),
        Some(StartupError::Session(IntentError::Crypto(
            resource_crypto::CryptoError::EntropyUnavailable
        )))
    );
    assert!(model.state.borrow().intent.is_none());
    assert_eq!(startup.begin_creation(&mut Entropy(0x41)), Ok(STORE));
    let mut keyhost = KeyHost::default();
    let request = startup.begin_key_request().unwrap();
    assert_eq!(request.store_id(), STORE);
    let result = request.resolve(
        &mut keyhost,
        KeyHostInteraction::NonInteractive,
        &mut NeverEntropy,
    );
    assert_eq!(
        startup.complete_key_request(request, result),
        Err(StartupError::KeyHost(KeyHostError::InteractionRequired))
    );
    let request = startup.begin_key_request().unwrap();
    let result = request.resolve(
        &mut keyhost,
        KeyHostInteraction::UserInitiated,
        &mut Entropy(0x42),
    );
    startup.complete_key_request(request, result).unwrap();
    let host = startup.finish(&mut Entropy(0x60)).unwrap();
    assert_eq!(host.lock_state(), HostLockState::Unlocked);
    assert_eq!(host.store_id(), STORE);
    assert_eq!(model.records.records.borrow().len(), 2);
    let calls = model.calls.borrow();
    let first = |name| calls.iter().position(|call| *call == name).unwrap();
    assert!(first("intent") < first("bind"));
    assert!(first("bind") < first("plan"));
    assert!(first("plan") < first("format"));
    assert!(first("format") < first("commit"));
    assert!(first("commit") < first("completion"));
    drop(calls);
    drop(host);
    let cold = InstallationStartup::new(model.repository())
        .finish(&mut NeverEntropy)
        .unwrap();
    assert_eq!(cold.lock_state(), HostLockState::Locked);
    assert!(cold.session().is_err());
    assert_eq!(
        keyhost.calls,
        [
            InstallationKeyAction::Provision,
            InstallationKeyAction::Provision
        ]
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn failures_at_each_startup_write_keep_the_original_identity_plan_and_transaction() {
    for seam in [
        Seam::Intent,
        Seam::Binding,
        Seam::Plan,
        Seam::Format,
        Seam::Commit,
        Seam::Completion,
    ] {
        for after in [false, true] {
            let model = Rc::new(Model::default());
            let mut keyhost = KeyHost::default();
            let mut startup = InstallationStartup::new(model.repository());
            model.fault.set(Some((seam, after)));
            if matches!(seam, Seam::Intent | Seam::Binding) {
                assert!(startup.begin_creation(&mut Entropy(0x41)).is_err());
                assert_eq!(startup.begin_creation(&mut NeverEntropy), Ok(STORE));
            } else {
                startup.begin_creation(&mut Entropy(0x41)).unwrap();
            }
            let request = startup.begin_key_request().unwrap();
            let result = request.resolve(
                &mut keyhost,
                KeyHostInteraction::UserInitiated,
                &mut Entropy(0x42),
            );
            startup.complete_key_request(request, result).unwrap();
            let host = if matches!(seam, Seam::Intent | Seam::Binding) {
                startup.finish(&mut Entropy(0x60)).unwrap()
            } else {
                let failure = startup.finish(&mut Entropy(0x60)).err().unwrap();
                assert!(matches!(
                    failure.error(),
                    StartupError::Session(IntentError::Repository(
                        resource_core::repository::RepositoryError::OutcomeUnknown
                    ))
                ));
                let original = model.state.borrow().plan.clone();
                let before = model.records.records.borrow().clone();
                let mut startup = failure.into_startup();
                if seam == Seam::Completion {
                    assert_eq!(
                        startup.inspect(),
                        Ok(InstallationStartupState::Finishing { store: STORE })
                    );
                }
                let host = startup.finish(&mut Entropy(0x90)).unwrap();
                if let Some(original) = original {
                    assert_eq!(model.state.borrow().plan.as_ref(), Some(&original));
                }
                if !before.is_empty() {
                    assert_eq!(*model.records.records.borrow(), before);
                }
                host
            };
            assert_eq!(host.lock_state(), HostLockState::Unlocked);
            assert_eq!(keyhost.calls, [InstallationKeyAction::Provision]);
            assert!(model.state.borrow().completion.is_some());
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn startup_retains_original_ciphertexts_across_all_six_entropy_failures() {
    for remaining in 0..6 {
        let model = Rc::new(Model::default());
        let mut keyhost = KeyHost::default();
        let startup = ready(&model, &mut keyhost);
        let failure = startup
            .finish(&mut FailAfter(remaining, Entropy(0x60)))
            .err()
            .unwrap();
        assert!(model.state.borrow().completion.is_none());
        let plan = model.state.borrow().plan.clone();
        let records = model.records.records.borrow().clone();
        let host = failure.into_startup().finish(&mut Entropy(0x90)).unwrap();
        assert_eq!(host.lock_state(), HostLockState::Unlocked);
        if let Some(plan) = plan {
            assert_eq!(model.state.borrow().plan.as_ref(), Some(&plan));
        }
        if !records.is_empty() {
            assert_eq!(*model.records.records.borrow(), records);
        }
        assert_eq!(keyhost.calls, [InstallationKeyAction::Provision]);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cancelled_replaced_cross_startup_and_wrong_store_key_results_never_reach_repository_io() {
    let model = Rc::new(Model::default());
    let mut startup = InstallationStartup::new(model.repository());
    startup.begin_creation(&mut Entropy(0x41)).unwrap();
    let cancelled = startup.begin_key_request().unwrap();
    startup.cancel_key_request();
    let before = model.calls.borrow().len();
    assert_eq!(
        startup.complete_key_request(
            cancelled,
            Ok(ProtectedStoreKey::system_software(STORE, store_key()))
        ),
        Err(StartupError::StaleKeyRequest)
    );
    assert_eq!(model.calls.borrow().len(), before);
    let replaced = startup.begin_key_request().unwrap();
    let current = startup.begin_key_request().unwrap();
    let before = model.calls.borrow().len();
    assert_eq!(
        startup.complete_key_request(replaced, Err(KeyHostError::Unavailable)),
        Err(StartupError::StaleKeyRequest)
    );
    assert_eq!(
        startup.complete_key_request(
            current,
            Ok(ProtectedStoreKey::system_software(
                LocalStoreId::from_bytes([0x43; 32]),
                store_key()
            ))
        ),
        Err(StartupError::KeyHost(KeyHostError::WrongStore))
    );
    assert_eq!(model.calls.borrow().len(), before);
    let foreign_model = Rc::new(Model::default());
    let mut foreign = InstallationStartup::new(foreign_model.repository());
    foreign.begin_creation(&mut Entropy(0x41)).unwrap();
    let request = foreign.begin_key_request().unwrap();
    let _current = startup.begin_key_request().unwrap();
    let before = model.calls.borrow().len();
    assert_eq!(
        startup.complete_key_request(
            request,
            Ok(ProtectedStoreKey::system_software(STORE, store_key()))
        ),
        Err(StartupError::StaleKeyRequest)
    );
    assert_eq!(model.calls.borrow().len(), before);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cold_pending_bootstrap_only_unseals_and_completed_bootstrap_opens_without_provisioning() {
    for (seam, after) in [
        (Seam::Format, false),
        (Seam::Commit, false),
        (Seam::Commit, true),
        (Seam::Completion, false),
        (Seam::Completion, true),
    ] {
        let model = Rc::new(Model::default());
        let mut keyhost = KeyHost::default();
        let startup = ready(&model, &mut keyhost);
        model.fault.set(Some((seam, after)));
        drop(startup.finish(&mut Entropy(0x60)).err().unwrap());
        let original = model.state.borrow().plan.clone().unwrap();
        let mut cold = InstallationStartup::new(model.repository());
        if model.state.borrow().completion.is_some() {
            assert_eq!(
                cold.inspect(),
                Ok(InstallationStartupState::Existing { store: STORE })
            );
            assert_eq!(
                cold.finish(&mut NeverEntropy).unwrap().lock_state(),
                HostLockState::Locked
            );
        } else {
            let request = cold.begin_key_request().unwrap();
            assert_eq!(request.action(), InstallationKeyAction::Unseal);
            let result = request.resolve(
                &mut keyhost,
                KeyHostInteraction::NonInteractive,
                &mut NeverEntropy,
            );
            cold.complete_key_request(request, result).unwrap();
            assert_eq!(
                cold.finish(&mut Entropy(0x90)).unwrap().lock_state(),
                HostLockState::Unlocked
            );
            assert_eq!(keyhost.calls.last(), Some(&InstallationKeyAction::Unseal));
        }
        assert_eq!(model.state.borrow().plan.as_ref(), Some(&original));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unknown_contradictory_or_missing_completed_installation_never_falls_back_to_creation() {
    let source = Rc::new(Model::default());
    let mut keyhost = KeyHost::default();
    drop(
        ready(&source, &mut keyhost)
            .finish(&mut Entropy(0x60))
            .unwrap(),
    );
    let plan = source.state.borrow().plan.clone().unwrap();
    for fault in 0..8 {
        let model = Rc::new(Model::default());
        {
            let mut state = model.state.borrow_mut();
            match fault {
                0 => state.binding = Some(STORE),
                1 => state.database = true,
                2 => state.plan = Some(plan.clone()),
                3 => {
                    state.intent = Some(LocalBootstrapIntentV1 { store: STORE });
                    state.database = true;
                    state.binding = Some(STORE);
                }
                4..=7 => {
                    state.intent = Some(LocalBootstrapIntentV1 { store: STORE });
                    state.plan = Some(plan.clone());
                    state.binding = Some(STORE);
                    state.completion = Some(LocalBootstrapCompletionV1 {
                        store: STORE,
                        plan: LocalBootstrapPlanId::for_plan(&plan),
                    });
                    match fault {
                        4 => {}
                        5 => {
                            state.database = true;
                            state.binding = None;
                        }
                        6 => {
                            state.database = true;
                            state.completion.as_mut().unwrap().plan =
                                LocalBootstrapPlanId::from_bytes([0x71; 32]);
                        }
                        _ => {
                            state.database = true;
                            state.binding = Some(LocalStoreId::from_bytes([0x72; 32]));
                        }
                    }
                }
                _ => unreachable!(),
            }
        }
        let mut startup = InstallationStartup::new(model.repository());
        let error = startup.inspect().err().unwrap();
        assert!(matches!(
            error,
            StartupError::InvalidState | StartupError::UnknownInstallation
        ));
        *model.state.borrow_mut() = model::DurableState::default();
        let before = model.calls.borrow().len();
        assert_eq!(startup.begin_creation(&mut NeverEntropy), Err(error));
        assert_eq!(model.calls.borrow().len(), before);
        assert!(
            !model
                .calls
                .borrow()
                .iter()
                .any(|call| matches!(*call, "format" | "commit" | "intent"))
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn missing_completion_does_not_make_an_advanced_session_or_other_original_ciphertexts_creatable() {
    let model = Rc::new(Model::default());
    let mut keyhost = KeyHost::default();
    drop(
        ready(&model, &mut keyhost)
            .finish(&mut Entropy(0x60))
            .unwrap(),
    );
    model.state.borrow_mut().completion = None;
    for record in model.records.records.borrow_mut().values_mut() {
        record.revision = RecordRevision::from_u64(2).unwrap();
    }
    let before = model.records.records.borrow().clone();
    let mut startup = InstallationStartup::new(model.repository());
    let request = startup.begin_key_request().unwrap();
    assert_eq!(request.action(), InstallationKeyAction::Unseal);
    let result = request.resolve(
        &mut keyhost,
        KeyHostInteraction::NonInteractive,
        &mut NeverEntropy,
    );
    startup.complete_key_request(request, result).unwrap();
    let failure = startup.finish(&mut NeverEntropy).err().unwrap();
    assert_eq!(
        failure.error(),
        &StartupError::Session(IntentError::InvalidStore)
    );
    assert_eq!(*model.records.records.borrow(), before);
    assert!(model.state.borrow().completion.is_none());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn interrupted_initial_setup_only_reopens_the_exact_committed_empty_session_without_writes() {
    for changed in 0..3 {
        let model = Rc::new(Model::default());
        let mut keyhost = KeyHost::default();
        drop(
            ready(&model, &mut keyhost)
                .finish(&mut Entropy(0x60))
                .unwrap(),
        );
        match changed {
            0 => {}
            1 => model.records.records.borrow_mut().clear(),
            _ => {
                for (key, record) in &mut *model.records.records.borrow_mut() {
                    if *key != resource_types::LocalRecordId::from_bytes([0; 32]) {
                        record.revision = RecordRevision::from_u64(2).unwrap();
                    }
                }
            }
        }
        let commits = model
            .calls
            .borrow()
            .iter()
            .filter(|call| **call == "commit")
            .count();
        let mut startup = InstallationStartup::new(model.repository());
        let request = startup.begin_initial_setup_request().unwrap();
        assert_eq!(
            startup.inspect(),
            Ok(InstallationStartupState::Existing { store: STORE })
        );
        assert_eq!(request.action(), InstallationKeyAction::Unseal);
        let result = request.resolve(
            &mut keyhost,
            KeyHostInteraction::NonInteractive,
            &mut NeverEntropy,
        );
        startup.complete_key_request(request, result).unwrap();
        if changed == 0 {
            let host = startup.finish(&mut Entropy(0x90)).unwrap();
            assert_eq!(host.lock_state(), HostLockState::Unlocked);
        } else {
            let failure = startup.finish(&mut NeverEntropy).err().unwrap();
            assert_eq!(
                failure.error(),
                &StartupError::Session(IntentError::InvalidStore)
            );
        }
        assert_eq!(
            model
                .calls
                .borrow()
                .iter()
                .filter(|call| **call == "commit")
                .count(),
            commits
        );
        assert_eq!(
            keyhost.calls,
            [
                InstallationKeyAction::Provision,
                InstallationKeyAction::Unseal
            ]
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_missing_original_platform_key_never_changes_unseal_into_provision() {
    let model = Rc::new(Model::default());
    let mut keyhost = KeyHost::default();
    let startup = ready(&model, &mut keyhost);
    model.fault.set(Some((Seam::Commit, true)));
    drop(startup.finish(&mut Entropy(0x60)).err().unwrap());
    let original = model.records.records.borrow().clone();
    let mut startup = InstallationStartup::new(model.repository());
    let request = startup.begin_key_request().unwrap();
    let mut empty_platform = KeyHost::default();
    let result = request.resolve(
        &mut empty_platform,
        KeyHostInteraction::UserInitiated,
        &mut NeverEntropy,
    );
    assert_eq!(
        startup.complete_key_request(request, result),
        Err(StartupError::KeyHost(KeyHostError::UnknownKey))
    );
    assert_eq!(
        startup.begin_key_request().unwrap().action(),
        InstallationKeyAction::Unseal
    );
    assert_eq!(empty_platform.calls, [InstallationKeyAction::Unseal]);
    assert_eq!(*model.records.records.borrow(), original);
    assert!(model.state.borrow().completion.is_none());
}
