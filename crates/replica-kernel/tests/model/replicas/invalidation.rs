use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use super::*;

#[derive(Clone, Copy, Debug)]
enum Change {
    Control,
    Finish,
    Retry,
    Participant,
    Member,
    Unrelated,
    Version,
    OtherDomain,
    SessionClose,
    SessionDrop,
    Connection,
    Lock,
    KernelDrop,
}

#[derive(Default)]
pub(super) struct Wakes(pub(super) AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

pub(super) fn poll(wait: &mut (impl Future<Output = ()> + Unpin), waker: &Waker) -> Poll<()> {
    Pin::new(wait).poll(&mut Context::from_waker(waker))
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn metadata_invalidation_is_scope_exact_passive_and_cannot_keep_original_owners_alive() {
    for change in [
        Change::Control,
        Change::Finish,
        Change::Retry,
        Change::Participant,
        Change::Member,
        Change::Unrelated,
        Change::Version,
        Change::OtherDomain,
        Change::SessionClose,
        Change::SessionDrop,
        Change::Connection,
        Change::Lock,
        Change::KernelDrop,
    ] {
        let alice = Actor::new(10);
        let bob = Actor::new(30);
        let carol = Actor::new(50);
        let (mut kernel, manager) = setup_members(&alice, &bob);
        kernel.add_identity(carol.identity()).unwrap();
        if matches!(change, Change::Member) {
            let record = domain_record(
                &kernel,
                &alice,
                &alice,
                &manager,
                DomainChange::SetMember {
                    user: carol.user,
                    role: Some(Role::Viewer),
                },
                vec![],
                0x61,
            );
            apply_domain(&mut kernel, &record);
            make_ready(&mut kernel, &alice, &manager, vec![]);
        }
        let root = file(&kernel, &alice, vec![], 1);
        kernel.retain_history_candidate(&root).unwrap();
        let version = file(&kernel, &alice, vec![root.id()], 2);
        let control = domain_record(
            &kernel,
            &alice,
            &alice,
            &manager,
            DomainChange::Seal,
            vec![root.id()],
            0x62,
        );
        if matches!(change, Change::Finish | Change::Retry) {
            kernel.observe_domain(DOMAIN, &control).unwrap();
        }
        let (mut connection, session) =
            device_session(&kernel, &alice, &bob, &mut Entropy(0x90)).unwrap();
        let mut session = Some(session);
        let intake = kernel
            .open_replica_intake(session.as_ref().unwrap(), &connection, TARGET)
            .unwrap();
        let mut wait = intake.invalidated();
        fn owned_send_future(_: &(impl Future<Output = ()> + Send + 'static)) {}
        owned_send_future(&wait);
        let wakes = Arc::<Wakes>::default();
        let waker = Waker::from(wakes.clone());
        assert!(poll(&mut wait, &waker).is_pending());
        drop(intake.invalidated());
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
        if matches!(change, Change::KernelDrop) {
            drop(kernel);
            assert!(wakes.0.load(Ordering::Relaxed) > 0);
            assert!(poll(&mut wait, &waker).is_ready());
            assert!(poll(&mut intake.invalidated(), &waker).is_ready());
            continue;
        }
        match change {
            Change::Control | Change::Retry => {
                kernel.observe_domain(DOMAIN, &control).unwrap();
            }
            Change::Finish => kernel
                .finish_domain(DOMAIN, control_id(&control), &seal_facts(&[&root]))
                .unwrap(),
            Change::Participant | Change::Member | Change::Unrelated => {
                let actor = if matches!(change, Change::Participant) {
                    &bob
                } else {
                    &carol
                };
                let key = DeviceSigningKey::generate(&mut Entropy(0x80)).unwrap();
                let record = user_record(
                    actor,
                    actor.genesis.id(),
                    DeviceChanges {
                        enroll: vec![registration(actor.user, &key, 0x81)],
                        retire: CanonicalSet::new(vec![]),
                        next_manager: None,
                    },
                    0x82,
                );
                kernel.observe_user(&record).unwrap();
            }
            Change::Version => {
                kernel.retain_history_candidate(&version).unwrap();
            }
            Change::OtherDomain => {
                let domain = AccessDomainId::from_bytes([0xa1; 32]);
                let manager = ManagementSigningKey::generate(
                    ControlScope::Domain(domain),
                    &mut Entropy(0x83),
                )
                .unwrap();
                let genesis = DomainGenesis::sign(
                    domain,
                    alice.reference(&kernel),
                    Appointment::new(0, alice.subject(), &manager).unwrap(),
                    alice.reference(&kernel),
                    DomainIndexKey::from_bytes(domain, [0x31; 32]).commitment(),
                    IntentNonce::from_bytes([0x84; 32]),
                    &alice.device,
                )
                .unwrap();
                kernel
                    .create_domain(&alice.caller(&kernel), &genesis)
                    .unwrap();
            }
            Change::SessionClose => session.as_mut().unwrap().close(),
            Change::SessionDrop => {
                drop(session.take());
            }
            Change::Connection => connection.close(),
            Change::Lock => kernel.lock().unwrap(),
            Change::KernelDrop => unreachable!(),
        }
        let stale = !matches!(
            change,
            Change::Retry | Change::Unrelated | Change::Version | Change::OtherDomain
        );
        let before = (kernel.control_checkpoint(), kernel.retained_fact_count());
        assert_eq!(poll(&mut wait, &waker).is_ready(), stale, "{change:?}");
        assert_eq!(
            poll(&mut intake.invalidated(), &waker).is_ready(),
            stale,
            "late poll: {change:?}"
        );
        assert_eq!(
            wakes.0.load(Ordering::Relaxed) > 0,
            stale,
            "wake: {change:?}"
        );
        assert_eq!(
            kernel.check_replica_intake(&intake, &connection).is_err(),
            stale,
            "qualification: {change:?}"
        );
        assert_eq!(
            (kernel.control_checkpoint(), kernel.retained_fact_count()),
            before
        );
        if matches!(change, Change::Member) {
            assert!(
                kernel
                    .check_device_session(session.as_ref().unwrap(), &connection)
                    .is_ok()
            );
        }
        if matches!(change, Change::Lock) {
            kernel.unlock(alice.subject(), &alice.device).unwrap();
            assert!(poll(&mut wait, &waker).is_ready());
            assert!(kernel.check_replica_intake(&intake, &connection).is_err());
        }
    }
}

fn control_id(
    record: &ControlRecord<replica_kernel::authority::DomainProposal>,
) -> DomainControlId {
    DomainControlId::from_object_id(record.object_id())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn fixed_file_invalidation_watches_its_genesis_not_ordinary_versions_or_other_resources() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, _) = setup_members(&alice, &bob);
    let root = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&root).unwrap();
    let (connection, session) = device_session(&kernel, &alice, &bob, &mut Entropy(0x90)).unwrap();
    let metadata = kernel
        .open_replica_intake(&session, &connection, TARGET)
        .unwrap();
    let file_intake = kernel
        .open_replica_file_intake(
            kernel
                .open_replica_intake(&session, &connection, TARGET)
                .unwrap(),
            &connection,
            root.id(),
            &[],
        )
        .unwrap();
    let mut wait = file_intake.invalidated();
    let file_view = kernel
        .open_replica_file_view(
            kernel
                .open_replica_view(&session, &connection, TARGET, &[])
                .unwrap(),
            &connection,
            root.id(),
        )
        .unwrap();
    let mut output = file_view.invalidated();
    fn owned_send_future(_: &(impl Future<Output = ()> + Send + 'static)) {}
    owned_send_future(&wait);
    owned_send_future(&output);
    let wakes = Arc::<Wakes>::default();
    let waker = Waker::from(wakes.clone());
    assert!(poll(&mut wait, &waker).is_pending());
    assert!(poll(&mut output, &waker).is_pending());
    let version = file(&kernel, &alice, vec![root.id()], 2);
    let other = resource_fact(&kernel, &alice, OTHER, vec![], root.body().metadata.clone());
    for fact in [&root, &version, &other] {
        kernel.retain_history_candidate(fact).unwrap();
        assert!(poll(&mut wait, &waker).is_pending());
        assert!(poll(&mut output, &waker).is_pending());
        assert!(
            kernel
                .replica_file_intake_content(&file_intake, &connection)
                .is_ok()
        );
        assert!(kernel.replica_file_content(&file_view, &connection).is_ok());
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    }
    let competing = file(&kernel, &alice, vec![], 3);
    kernel.retain_history_candidate(&competing).unwrap();
    let state = (kernel.control_checkpoint(), kernel.retained_fact_count());
    assert_eq!(wakes.0.load(Ordering::Relaxed), 2);
    assert!(poll(&mut wait, &waker).is_ready());
    assert!(poll(&mut output, &waker).is_ready());
    assert!(poll(&mut file_view.invalidated(), &waker).is_ready());
    assert!(poll(&mut file_intake.invalidated(), &waker).is_ready());
    assert!(poll(&mut metadata.invalidated(), &waker).is_pending());
    assert!(matches!(
        kernel.replica_file_intake_content(&file_intake, &connection),
        Err(RuleError::StaleGeneration)
    ));
    assert!(matches!(
        kernel.replica_file_content(&file_view, &connection),
        Err(RuleError::StaleGeneration)
    ));
    assert_eq!(
        (kernel.control_checkpoint(), kernel.retained_fact_count()),
        state
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn prepared_resource_binding_cancels_without_revoking_the_view_or_requalifying_a_sealed_winner() {
    for sealed in [false, true] {
        let alice = Actor::new(10);
        let bob = Actor::new(30);
        let (mut kernel, manager) = setup_members(&alice, &bob);
        let root = file(&kernel, &alice, vec![], 1);
        kernel.retain_history_candidate(&root).unwrap();
        if sealed {
            let control = domain_record(
                &kernel,
                &alice,
                &alice,
                &manager,
                DomainChange::Seal,
                vec![root.id()],
                0x62,
            );
            apply_sealed_domain(&mut kernel, &control, &seal_facts(&[&root]));
        }
        let (connection, session) =
            device_session(&kernel, &alice, &bob, &mut Entropy(0x90)).unwrap();
        let view = kernel
            .open_replica_view(&session, &connection, TARGET, &[])
            .unwrap();
        let mut scope = view.invalidated();
        let mut prepared = kernel
            .replica_bound_output_invalidated(&view, &connection)
            .unwrap();
        let wakes = Arc::<Wakes>::default();
        let waker = Waker::from(wakes.clone());
        assert!(poll(&mut scope, &waker).is_pending());
        assert!(poll(&mut prepared, &waker).is_pending());
        let version = file(&kernel, &alice, vec![root.id()], 2);
        kernel.retain_history_candidate(&version).unwrap();
        assert!(poll(&mut prepared, &waker).is_pending());
        let competing = file(&kernel, &alice, vec![], 3);
        kernel.retain_history_candidate(&competing).unwrap();
        let state = (kernel.control_checkpoint(), kernel.retained_fact_count());
        assert!(poll(&mut prepared, &waker).is_ready());
        assert!(poll(&mut scope, &waker).is_pending());
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert!(kernel.check_replica_view(&view, &connection).is_ok());
        if sealed {
            assert!(kernel.replica_fact(&view, &connection, root.id()).is_ok());
        } else {
            assert_eq!(
                kernel.replica_fact(&view, &connection, root.id()),
                Err(RuleError::NotAuthorized)
            );
        }
        assert_eq!(
            (kernel.control_checkpoint(), kernel.retained_fact_count()),
            state
        );
    }
}
