use std::cell::Cell;
use std::rc::Rc;

use resource_core::files::OpenedResourceFact;
use resource_core::repository::{RepositoryTransaction, StoredRecord};
use resource_service::FileBodyCheck;
use resource_types::LocalRecordId;

use super::*;

#[derive(Clone, Default)]
struct MaterialRepository {
    inner: TestRepository,
    reads: Rc<Cell<usize>>,
    fail: Rc<Cell<Option<usize>>>,
}

impl Repository for MaterialRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        let read = self.reads.get() + 1;
        self.reads.set(read);
        if self.fail.get() == Some(read) {
            self.fail.set(None);
            return Err(RepositoryError::Unavailable);
        }
        self.inner.read(key)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.inner.commit(transaction)
    }
}

fn check<'a>(
    session: &mut ResourceSession<impl Repository>,
    objects: &mut CountObjects,
    caller: &Caller,
    version: resource_types::FactId,
    key: &'a DomainIndexKey,
) -> FileBodyCheck<'a> {
    let mut check = session
        .open_file_body_check(
            objects,
            caller,
            resource_core::FileReadRequest {
                target: target(),
                version,
                proofs: &[],
            },
            key,
        )
        .unwrap();
    while session
        .check_file_body(objects, caller, &mut check)
        .unwrap()
        .is_some()
    {}
    check
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_material_opens_exact_ancestry_across_rotations_and_deduplicates_sources() {
    let alice = Actor::new(10);
    let repository = MaterialRepository::default();
    let (mut session, manager) = setup_repository_ready(repository.clone(), &[&alice], 0xf0);
    let key = index();
    let mut entropy = Entropy(0x60);
    let mut objects = CountObjects::default();
    let old_body = body(&[b"unavailable old body"], &mut entropy);
    let old = retain(&mut session, &alice, vec![], old_body.content, &mut entropy);
    make_ready(&mut session, &alice, &manager, vec![old.id()]);
    let body = body(&[b"selected", b"selected"], &mut entropy);
    cache(&mut session, &mut objects, &body, &mut entropy);
    let current = retain(
        &mut session,
        &alice,
        vec![old.id()],
        body.content.clone(),
        &mut entropy,
    );
    let selected = retain(
        &mut session,
        &alice,
        vec![current.id()],
        body.content.clone(),
        &mut entropy,
    );
    // A later source is deliberately cached; this closure must exclude it.
    make_ready(
        &mut session,
        &alice,
        &manager,
        vec![current.id(), selected.id()],
    );
    let caller = alice.caller(session.kernel().unwrap());
    session
        .cache_current_domain_index_key(&caller, DOMAIN, &alice.receiving, &mut entropy)
        .unwrap();
    let records = repository.inner.records.borrow().clone();
    let checked = check(&mut session, &mut objects, &caller, selected.id(), &key);
    let object_reads = objects.reads.get();
    repository.reads.set(0);
    let material = session
        .finish_file_recovery_material_check(&objects, &caller, checked)
        .unwrap();
    assert_eq!(repository.reads.get(), 3); // Stable index plus two exact sources.
    assert_eq!(objects.reads.get(), object_reads);
    assert_eq!(*repository.inner.records.borrow(), records);
    assert_eq!(material.content().version(), selected.id());
    assert_eq!(material.phases().len(), 2);
    assert!(
        material
            .phases()
            .windows(2)
            .all(|pair| pair[0].binding().distribution < pair[1].binding().distribution)
    );
    assert_eq!(material.index().expose_secret(), key.expose_secret());
    assert!(
        material
            .index()
            .verify_commitment(material.index_binding().commitment)
    );
    let mut expected = vec![old, current, selected];
    expected.sort_by_key(OpenedResourceFact::id);
    let mut recovered_content = None;
    for (original, expected) in material.content().facts().iter().zip(&expected) {
        let source = session
            .kernel()
            .unwrap()
            .historical_phase_secret_source(DOMAIN, original.encrypted.header.context.policy)
            .unwrap();
        let phase = material
            .phases()
            .iter()
            .find(|phase| phase.binding() == source)
            .unwrap();
        let opened =
            OpenedResourceFact::open(original.clone(), phase.binding(), phase.secret()).unwrap();
        assert_eq!(opened, *expected);
        if opened.id() == material.content().version() {
            let resource_core::files::ResourceMetadata::File(version) = &opened.body().metadata
            else {
                panic!("selected version changed resource kind");
            };
            recovered_content = Some(version.content.clone());
        }
    }
    assert_eq!(material.content().facts().len(), expected.len());
    let mut validation = resource_core::objects::FileBodyClosureValidation::new(
        recovered_content.unwrap().into_root(),
        material.index(),
    )
    .unwrap();
    while let Some(binding) = validation.next_object() {
        validation
            .supply(&objects.inner.bytes.borrow()[&binding.object_id])
            .unwrap();
    }
    assert_eq!(
        validation.finish().unwrap().objects(),
        material.content().body().objects()
    );
    assert_eq!(
        session
            .retention()
            .unwrap()
            .evaluate(&file_body::selected(&body))
            .unwrap()
            .objects()
            .len(),
        file_body::selected(&body).as_slice().len()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_material_checks_all_disclosure_before_io_and_cleans_failed_store_reads() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let repository = MaterialRepository::default();
    let (mut session, manager) = setup_repository_ready(repository.clone(), &[&alice, &bob], 0xf0);
    let key = index();
    let mut entropy = Entropy(0x60);
    let mut objects = CountObjects::default();
    let body = body(&[], &mut entropy);
    let old = retain(
        &mut session,
        &alice,
        vec![],
        body.content.clone(),
        &mut entropy,
    );
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(resource_core::authority::Role::Viewer),
        vec![old.id()],
        1,
    );
    cache(&mut session, &mut objects, &body, &mut entropy);
    let fact = retain(
        &mut session,
        &alice,
        vec![old.id()],
        body.content.clone(),
        &mut entropy,
    );
    let caller = bob.caller(session.kernel().unwrap());
    let checked = check(&mut session, &mut objects, &caller, fact.id(), &key);
    repository.reads.set(0);
    assert!(matches!(
        session.finish_file_recovery_material_check(&objects, &caller, checked),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));
    assert_eq!(repository.reads.get(), 0);
    let caller = alice.caller(session.kernel().unwrap());
    let checked = check(&mut session, &mut objects, &caller, fact.id(), &key);
    assert!(matches!(
        session.finish_file_recovery_material_check(&objects, &caller, checked),
        Err(IntentError::UnknownDomainIndexKey)
    ));
    session
        .cache_current_domain_index_key(&caller, DOMAIN, &alice.receiving, &mut entropy)
        .unwrap();
    for read in 1..=3 {
        let caller = alice.caller(session.kernel().unwrap());
        let checked = check(&mut session, &mut objects, &caller, fact.id(), &key);
        let records = repository.inner.records.borrow().clone();
        let object_reads = objects.reads.get();
        repository.reads.set(0);
        repository.fail.set(Some(read));
        assert!(matches!(
            session.finish_file_recovery_material_check(&objects, &caller, checked),
            Err(IntentError::Repository(RepositoryError::Unavailable))
        ));
        assert_eq!(repository.reads.get(), read);
        assert_eq!(objects.reads.get(), object_reads);
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        assert_eq!(*repository.inner.records.borrow(), records);
        session.recover(&mut entropy).unwrap();
        assert_eq!(
            session
                .retention()
                .unwrap()
                .evaluate(&selected(&body))
                .unwrap()
                .objects()
                .len(),
            selected(&body).as_slice().len()
        );
    }
}
