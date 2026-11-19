use super::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cancellation_incomplete_commit_and_drop_cleanup_release_only_runtime_leases() {
    let alice = Actor::new(10);
    for cleanup in 0..3 {
        let (mut session, _) = setup_ready(&[&alice]);
        let mut objects = CountObjects::default();
        let mut entropy = Entropy(0x60);
        let key = index();
        let content = cache_body(&mut session, &mut objects, &key, BYTES, &mut entropy);
        let root = content.root_id();
        let selected = CanonicalSet::new(objects.inner.bytes.borrow().keys().copied().collect());
        let (service, caller, prepared) = plan(&mut session, &alice, content, &mut entropy);
        let stale = session.retention().unwrap().evaluate(&selected).unwrap();
        let validation = service
            .begin_file_commit(
                &mut session,
                &mut objects,
                &caller,
                OPERATION,
                prepared,
                &key,
            )
            .unwrap();
        assert!(matches!(
            session.begin_collection(stale, &mut entropy),
            Err(IntentError::Retention(RetentionError::StalePlan))
        ));
        assert_eq!(
            session
                .retention()
                .unwrap()
                .evaluate(&selected)
                .unwrap()
                .objects()
                .len(),
            0
        );
        if cleanup == 1 {
            assert_eq!(
                service.commit_validated_file(
                    &mut session,
                    &mut objects,
                    &caller,
                    validation,
                    &mut entropy
                ),
                Err(IntentError::Object(ObjectError::IncompleteValidation))
            );
        } else if cleanup == 0 {
            service
                .cancel_file_commit(&mut session, validation)
                .unwrap();
        } else {
            drop(validation);
            assert!(session.retention().unwrap().is_protected(root));
            assert_eq!(
                session.plan_collection(&selected).unwrap().objects().len(),
                2
            );
        }
        assert_eq!(
            service.observe(&session, &caller, OPERATION).unwrap().stage,
            FileOperationStage::Planned
        );
        assert!(!session.retention().unwrap().is_protected(root));
        let plan = session.retention().unwrap().evaluate(&selected).unwrap();
        assert_eq!(plan.objects().len(), 2);
        session.begin_collection(plan, &mut entropy).unwrap();
        assert_eq!(
            session.retention().unwrap().object_state(root),
            ObjectState::Deleting
        );
        let prepared = service
            .prepare_admission(
                &mut session,
                &caller,
                OPERATION,
                &alice.device,
                &mut Entropy(0x91),
            )
            .unwrap();
        assert!(
            matches!(service.begin_file_commit(&mut session, &mut objects, &caller, OPERATION, prepared, &key), Err(IntentError::Retention(RetentionError::ObjectDeleting(id))) if id == root)
        );
        assert_eq!(objects.reads.get(), 0);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn subject_namespace_lock_recovery_and_permission_changes_stop_before_further_object_io() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for change in 0..4 {
        let (mut session, manager) = setup_ready(&[&alice, &bob]);
        set_member_ready(
            &mut session,
            &alice,
            &manager,
            bob.subject.user,
            Some(replica_kernel::authority::Role::Editor),
            vec![],
            1,
        );
        let mut objects = CountObjects::default();
        let mut entropy = Entropy(0x60);
        let key = index();
        let content = cache_body(&mut session, &mut objects, &key, BYTES, &mut entropy);
        let (service, caller, prepared) = plan(&mut session, &bob, content, &mut entropy);
        let mut validation = service
            .begin_file_commit(
                &mut session,
                &mut objects,
                &caller,
                OPERATION,
                prepared,
                &key,
            )
            .unwrap();
        let other = alice.caller(session.kernel().unwrap());
        assert_eq!(
            service.advance_file_commit(&session, &objects, &other, &mut validation),
            Err(IntentError::Rule(RuleError::WrongSubject))
        );
        objects.inner.namespace = Some(LocalStoreId::from_bytes([0xff; 32]));
        assert_eq!(
            service.advance_file_commit(&session, &objects, &caller, &mut validation),
            Err(IntentError::InvalidStore)
        );
        objects.inner.namespace = None;
        service
            .advance_file_commit(&session, &objects, &caller, &mut validation)
            .unwrap();
        if change >= 2 {
            service
                .advance_file_commit(&session, &objects, &caller, &mut validation)
                .unwrap();
            assert_eq!(
                service.advance_file_commit(&session, &objects, &caller, &mut validation),
                Ok(None)
            );
        }
        let reads = objects.reads.get();
        if change == 0 {
            session.lock().unwrap();
        } else if change == 1 {
            session.recover(&mut entropy).unwrap();
        } else if change == 2 {
            set_member(
                &mut session,
                &alice,
                &manager,
                bob.subject.user,
                None,
                vec![],
                2,
            );
        } else {
            let next = DeviceSigningKey::generate(&mut entropy).unwrap();
            let next_subject = Subject {
                user: bob.subject.user,
                device: next.device_id(),
            };
            let manager = ManagementSigningKey::generate(
                protocol_types::control::ControlScope::User(bob.subject.user),
                &mut entropy,
            )
            .unwrap();
            let retirement = user_record(
                &bob,
                bob.genesis.id(),
                replica_kernel::identity::DeviceChanges {
                    enroll: vec![
                        replica_kernel::identity::DeviceRegistration::sign(
                            bob.subject.user,
                            protocol_types::EndpointId::from_bytes([0x94; 32]),
                            [0x95; 32],
                            &next,
                        )
                        .unwrap(),
                    ],
                    retire: CanonicalSet::new(vec![bob.subject.device]),
                    next_manager: Some(Appointment::new(1, next_subject, &manager).unwrap()),
                },
                3,
            );
            session
                .apply_control(
                    replica_kernel::ControlTransition::ObserveUser(Box::new(retirement)),
                    &mut entropy,
                )
                .unwrap();
        }
        assert!(matches!(
            service.advance_file_commit(&session, &objects, &caller, &mut validation),
            Err(IntentError::Rule(
                RuleError::Locked | RuleError::StaleGeneration | RuleError::DeviceRetired
            ))
        ));
        assert_eq!(objects.reads.get(), reads);
        assert!(
            service
                .commit_validated_file(
                    &mut session,
                    &mut objects,
                    &caller,
                    validation,
                    &mut entropy
                )
                .is_err()
        );
        assert_eq!(objects.reads.get(), reads);
        assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
    }
}
