use std::collections::BTreeSet;

use protocol_crypto::{
    CryptoError, CustodianSigner, DeviceSigner, EntropySource, sign_custodian_receipt,
    sign_device_custody_receipt,
};
use protocol_types::local::RecordRevision;
use protocol_types::recovery::{CustodyActor, CustodyReceiptClaimV1, SignedCustodyReceiptV1};
use protocol_types::replication::{
    CustodyOfferV1, RecoveryCustodyRequest, RecoveryCustodyResponse, ReplicaCustodyRequest,
    ReplicaCustodyResponse, ReplicaCustodyScope,
};
use protocol_types::{BackupId, FileVersionId, ObjectId, RecoveryTargetId, ResourceRef, UserId};
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::repository::{ObjectRepository, Repository, RepositoryError};
use replica_kernel::retention::{ObjectDescriptor, ObjectState};
use replica_kernel::{Caller, DeviceSession, RecoverySession, RuleError, Subject};

use super::{IntentError, ResourceSession, SessionEvent};
use crate::custody::{
    CUSTODY_BUNDLE_PURPOSE, CustodyBundleBinding, CustodyEvent, CustodyReceiptSigner,
    LocalCustodyPhase, LocalCustodySpec, LocalCustodyStatus, StoredCustodyBundle,
    StoredCustodyService,
};
use crate::journal::SessionEntry;
use crate::protection::StoredRecoveryBundle;
use crate::replication::{
    ReplicaCustodyUploadInput, ReplicaCustodyUploadRound, ReplicaCustodyUploadStep,
};

impl<R: Repository> ResourceSession<R> {
    pub(super) fn confirm_replayed_custody_bundle(
        &self,
        entry: &SessionEntry,
    ) -> Result<(), IntentError> {
        let SessionEvent::Custody(CustodyEvent::AcceptBundle(binding)) = &entry.event else {
            return Ok(());
        };
        let key = StoredCustodyBundle::key(
            &self.store,
            binding.owner,
            binding.destination,
            binding.backup,
        )?;
        let (revision, fingerprint) = entry
            .effects
            .get(&key)
            .ok_or(IntentError::InvalidSessionState)?;
        if *revision != RecordRevision::FIRST {
            return Err(IntentError::InvalidSessionState);
        }
        self.store.verify_effect(key, *revision, *fingerprint)
    }

    /// Approve holding ciphertext recovery bundles and body objects for an
    /// approved destination without granting Space membership or read keys.
    pub fn approve_local_custody(
        &mut self,
        caller: &Caller,
        destination: RecoveryTargetId,
        spec: LocalCustodySpec,
        entropy: &mut impl EntropySource,
    ) -> Result<LocalCustodyStatus, IntentError> {
        self.check_ready()?;
        let subject = self.kernel.caller_subject(caller)?;
        spec.validate_for_approver(subject)?;
        if self
            .custody
            .has_conflicting_destination(subject.user, destination)
        {
            return Err(IntentError::CustodyServiceConflict);
        }
        if let Some(existing) = self
            .custody
            .service_status(&self.kernel, subject.user, destination)
        {
            return if existing.approver == subject
                && existing.spec == spec
                && existing.phase == LocalCustodyPhase::Approved
            {
                Ok(existing)
            } else {
                Err(IntentError::CustodyServiceConflict)
            };
        }
        let event = SessionEvent::Custody(CustodyEvent::ApproveService {
            approver: subject,
            destination,
            spec,
        });
        self.apply_and_persist(event, Vec::new(), entropy)?;
        self.custody
            .service_status(&self.kernel, subject.user, destination)
            .ok_or(IntentError::InvalidSessionState)
    }

    /// Revoke future custody service for `destination`. New offers, receipts,
    /// and live `DeviceSession` replica checks stop immediately, while already
    /// stored ciphertext bundles and body objects remain protected and
    /// retrievable over a root-authenticated `RecoverySession`.
    pub fn revoke_local_custody(
        &mut self,
        caller: &Caller,
        destination: RecoveryTargetId,
        entropy: &mut impl EntropySource,
    ) -> Result<LocalCustodyStatus, IntentError> {
        self.check_ready()?;
        let subject = self.kernel.caller_subject(caller)?;
        if self
            .custody
            .has_conflicting_destination(subject.user, destination)
        {
            return Err(RuleError::WrongSubject.into());
        }
        let existing = self
            .custody
            .service_status(&self.kernel, subject.user, destination)
            .ok_or(IntentError::UnknownCustodyService)?;
        if existing.phase == LocalCustodyPhase::Revoked {
            return Ok(existing);
        }
        let event = SessionEvent::Custody(CustodyEvent::RevokeService {
            revoker: subject,
            destination,
        });
        self.apply_and_persist(event, Vec::new(), entropy)?;
        self.custody
            .service_status(&self.kernel, subject.user, destination)
            .ok_or(IntentError::InvalidSessionState)
    }

    pub fn local_custody_status(
        &self,
        caller: &Caller,
        destination: RecoveryTargetId,
    ) -> Result<LocalCustodyStatus, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        if self
            .custody
            .has_conflicting_destination(subject.user, destination)
        {
            return Err(RuleError::WrongSubject.into());
        }
        self.custody
            .service_status(kernel, subject.user, destination)
            .ok_or(IntentError::UnknownCustodyService)
    }

    pub fn local_custody_destinations(
        &self,
        caller: &Caller,
    ) -> Result<Vec<LocalCustodyStatus>, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        Ok(self.custody.service_statuses(kernel, subject.user))
    }

    pub(crate) fn verify_custody_signer<D: DeviceSigner, C: CustodianSigner>(
        &self,
        local: Subject,
        actor: CustodyActor,
        signer: &CustodyReceiptSigner<'_, D, C>,
    ) -> Result<(), IntentError> {
        match (actor, signer) {
            (CustodyActor::PeerDevice(subject), CustodyReceiptSigner::StoredLocalDevice) => {
                if subject != local {
                    return Err(CryptoError::SigningKeyMismatch.into());
                }
                Ok(())
            }
            (CustodyActor::PeerDevice(subject), CustodyReceiptSigner::Device(device_signer)) => {
                if subject != local || device_signer.device_id() != subject.device {
                    return Err(CryptoError::SigningKeyMismatch.into());
                }
                Ok(())
            }
            (CustodyActor::Custodian(custodian), CustodyReceiptSigner::Custodian(cust_signer)) => {
                if cust_signer.custodian_id() != custodian {
                    return Err(CryptoError::SigningKeyMismatch.into());
                }
                Ok(())
            }
            _ => Err(CryptoError::SigningKeyMismatch.into()),
        }
    }

    pub(crate) fn sign_custody_claim<D: DeviceSigner, C: CustodianSigner>(
        &self,
        local: Subject,
        claim: CustodyReceiptClaimV1,
        signer: &CustodyReceiptSigner<'_, D, C>,
    ) -> Result<SignedCustodyReceiptV1, IntentError> {
        self.verify_custody_signer(local, claim.actor, signer)?;
        match signer {
            CustodyReceiptSigner::StoredLocalDevice => {
                let key = self.local_device_key(local)?;
                Ok(sign_device_custody_receipt(claim, &key)?)
            }
            CustodyReceiptSigner::Device(device_signer) => {
                Ok(sign_device_custody_receipt(claim, *device_signer)?)
            }
            CustodyReceiptSigner::Custodian(cust_signer) => {
                Ok(sign_custodian_receipt(claim, *cust_signer)?)
            }
        }
    }

    fn verify_upload_guard(
        &self,
        caller: &Caller,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        destination: RecoveryTargetId,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Result<Subject, IntentError> {
        let kernel = self.kernel()?;
        let local = kernel.caller_subject(caller)?;
        if local != session.local_subject() {
            return Err(RuleError::WrongSubject.into());
        }
        let peer = kernel.check_device_session(session, connection)?;
        let status = self
            .protection
            .target_status(kernel, local.user, destination)
            .ok_or(IntentError::UnknownRecoveryTarget)?;
        if !status.active {
            return Err(IntentError::InvalidRecoveryTarget);
        }
        if let CustodyActor::PeerDevice(expected_peer) = status.spec.actor
            && peer != expected_peer
        {
            return Err(RuleError::WrongSubject.into());
        }
        let plan = self
            .protection
            .plan(local.user, target, version)
            .ok_or(IntentError::UnknownFileProtection)?;
        if plan.binding.profile != session.profile() {
            return Err(RuleError::WrongScope.into());
        }
        Ok(local)
    }

    /// Begin uploading a prepared sealed recovery bundle and its encrypted body
    /// closure to an approved custody destination over a live `DeviceSession`.
    pub fn begin_replica_custody_upload(
        &self,
        caller: &Caller,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        destination: RecoveryTargetId,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Result<ReplicaCustodyUploadRound, IntentError> {
        let local =
            self.verify_upload_guard(caller, session, connection, destination, target, version)?;
        let (_, store) = self.parts()?;
        let plan = self
            .protection
            .plan(local.user, target, version)
            .ok_or(IntentError::UnknownFileProtection)?;
        let bundle = StoredRecoveryBundle::load(store, &plan.binding)?;
        let offer = CustodyOfferV1 {
            profile: plan.binding.profile,
            destination,
            target,
            version,
            backup: plan.binding.backup,
            bundle,
            body_objects: plan.binding.body_objects.clone(),
        };
        offer.validate()?;
        Ok(ReplicaCustodyUploadRound {
            owner: local,
            scope: ReplicaCustodyScope {
                destination,
                backup: plan.binding.backup,
            },
            target,
            version,
            offer: Some(offer),
            expected_objects: plan.binding.body_objects.clone(),
            pending_object: None,
            supplied_objects: BTreeSet::new(),
            completed_receipt: None,
        })
    }

    pub fn next_replica_custody_upload_step(
        &self,
        caller: &Caller,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        objects: &mut impl ObjectRepository,
        round: &mut ReplicaCustodyUploadRound,
    ) -> Result<ReplicaCustodyUploadStep, IntentError> {
        let local = self.verify_upload_guard(
            caller,
            session,
            connection,
            round.scope.destination,
            round.target,
            round.version,
        )?;
        if local != round.owner {
            return Err(RuleError::WrongSubject.into());
        }
        let plan = self
            .protection
            .plan(local.user, round.target, round.version)
            .ok_or(IntentError::UnknownFileProtection)?;
        if plan.binding.backup != round.scope.backup
            || plan.binding.body_objects != round.expected_objects
        {
            return Err(IntentError::FileProtectionConflict);
        }
        if round.completed_receipt.is_some() {
            return Ok(ReplicaCustodyUploadStep::Complete);
        }
        if let Some(offer) = round.offer.as_ref() {
            return Ok(ReplicaCustodyUploadStep::Request(
                ReplicaCustodyRequest::Offer(Box::new(offer.clone())),
            ));
        }
        if let Some(id) = round.pending_object {
            self.check_object_repository(objects)?;
            objects.recover()?;
            let object = self.read_indexed_object(objects, id)?;
            if ObjectDescriptor::of(&object)?.id() != id {
                return Err(RepositoryError::Corrupt.into());
            }
            self.kernel()?.check_device_session(session, connection)?;
            return Ok(ReplicaCustodyUploadStep::Request(
                ReplicaCustodyRequest::SupplyBodyObject(Box::new(object)),
            ));
        }
        Err(RuleError::WrongScope.into())
    }

    pub fn supply_replica_custody_upload_response(
        &mut self,
        caller: &Caller,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        round: &mut ReplicaCustodyUploadRound,
        response: ReplicaCustodyResponse,
        entropy: &mut impl EntropySource,
    ) -> Result<ReplicaCustodyUploadInput, IntentError> {
        let local = self.verify_upload_guard(
            caller,
            session,
            connection,
            round.scope.destination,
            round.target,
            round.version,
        )?;
        if local != round.owner || round.completed_receipt.is_some() {
            return Err(RuleError::WrongScope.into());
        }
        match response {
            ReplicaCustodyResponse::Unavailable => Ok(ReplicaCustodyUploadInput::Unavailable),
            ReplicaCustodyResponse::NeedBodyObject(id) => {
                if round
                    .expected_objects
                    .as_slice()
                    .binary_search(&id)
                    .is_err()
                    || !round.supplied_objects.insert(id)
                {
                    return Err(RuleError::WrongScope.into());
                }
                round.offer = None;
                round.pending_object = Some(id);
                Ok(ReplicaCustodyUploadInput::NeedBodyObject(id))
            }
            ReplicaCustodyResponse::Receipt(receipt) => {
                if receipt.claim.destination != round.scope.destination
                    || receipt.claim.backup != round.scope.backup
                    || receipt.claim.owner != local.user
                    || receipt.claim.target != round.target
                    || receipt.claim.version != round.version
                {
                    return Err(RuleError::WrongScope.into());
                }
                self.record_custody_receipt(caller, *receipt.clone(), entropy)?;
                round.offer = None;
                round.pending_object = None;
                round.completed_receipt = Some(*receipt);
                Ok(ReplicaCustodyUploadInput::ReceiptRecorded)
            }
            ReplicaCustodyResponse::Bundle(_) | ReplicaCustodyResponse::BodyObject(_) => {
                Err(RuleError::WrongScope.into())
            }
        }
    }

    /// Verify a live `DeviceSession` before running a `CustodyReplicaCheck`
    /// stream against `destination`.
    pub fn verify_replica_custody_check_session(
        &self,
        caller: &Caller,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        destination: RecoveryTargetId,
    ) -> Result<(), IntentError> {
        let kernel = self.kernel()?;
        let local = kernel.caller_subject(caller)?;
        if local != session.local_subject() {
            return Err(RuleError::WrongSubject.into());
        }
        let peer = kernel.check_device_session(session, connection)?;
        let status = self
            .protection
            .target_status(kernel, local.user, destination)
            .ok_or(IntentError::UnknownRecoveryTarget)?;
        if !status.active {
            return Err(IntentError::InvalidRecoveryTarget);
        }
        if let CustodyActor::PeerDevice(expected_peer) = status.spec.actor
            && peer != expected_peer
        {
            return Err(RuleError::WrongSubject.into());
        }
        Ok(())
    }

    /// Public content-addressed object IDs held for one authenticated custody backup.
    pub fn custody_bundle_body_objects(
        &self,
        owner: UserId,
        destination: RecoveryTargetId,
        backup: BackupId,
    ) -> Vec<ObjectId> {
        self.custody
            .bundle(owner, destination, backup)
            .map(|held| held.binding.body_objects.as_slice().to_vec())
            .unwrap_or_default()
    }

    /// Serve one single-flight custody upload or live replica-check request on
    /// the custodian installation without holding any Space or file read keys.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn serve_replica_custody_request<D: DeviceSigner, C: CustodianSigner>(
        &mut self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        objects: &mut impl ObjectRepository,
        signer: CustodyReceiptSigner<'_, D, C>,
        scope: ReplicaCustodyScope,
        request: ReplicaCustodyRequest,
        entropy: &mut impl EntropySource,
    ) -> Result<ReplicaCustodyResponse, IntentError> {
        self.check_ready()?;
        self.check_object_repository(objects)?;
        let peer = self.kernel.check_device_session(session, connection)?;
        let local = session.local_subject();

        if let ReplicaCustodyRequest::Offer(offer) = &request {
            offer.validate()?;
            if offer.profile != session.profile()
                || offer.destination != scope.destination
                || offer.backup != scope.backup
                || offer.bundle.context.user != peer.user
            {
                return Err(RuleError::WrongScope.into());
            }
        }

        let Some(service) =
            self.custody
                .active_service_for_peer(&self.kernel, local, peer, scope.destination)
        else {
            self.kernel.check_device_session(session, connection)?;
            return Ok(ReplicaCustodyResponse::Unavailable);
        };
        self.verify_custody_signer(local, service.spec.actor, &signer)?;

        match request {
            ReplicaCustodyRequest::Offer(offer) => {
                let bundle_object = offer.bundle.id();
                if let Some(existing) =
                    self.custody
                        .bundle(peer.user, scope.destination, scope.backup)
                {
                    if existing.binding.profile != offer.profile
                        || existing.binding.target != offer.target
                        || existing.binding.version != offer.version
                        || existing.binding.bundle_object != bundle_object
                        || existing.binding.body_objects != offer.body_objects
                    {
                        self.kernel.check_device_session(session, connection)?;
                        return Ok(ReplicaCustodyResponse::Unavailable);
                    }
                    drop(StoredCustodyBundle::load(&self.store, &existing.binding)?);
                } else {
                    let binding = CustodyBundleBinding {
                        owner: peer.user,
                        destination: scope.destination,
                        profile: offer.profile,
                        target: offer.target,
                        version: offer.version,
                        backup: scope.backup,
                        bundle_object,
                        body_objects: offer.body_objects.clone(),
                    };
                    self.custody.check_accept_bundle(&binding, &self.kernel)?;
                    let key = StoredCustodyBundle::key(
                        &self.store,
                        peer.user,
                        scope.destination,
                        scope.backup,
                    )?;
                    let stored = StoredCustodyBundle {
                        owner: peer.user,
                        destination: scope.destination,
                        target: offer.target,
                        version: offer.version,
                        backup: scope.backup,
                        bundle: offer.bundle,
                    };
                    let write = self.store.prepare_write(
                        key,
                        CUSTODY_BUNDLE_PURPOSE,
                        None,
                        &stored,
                        entropy,
                    )?;
                    let event =
                        SessionEvent::Custody(CustodyEvent::AcceptBundle(Box::new(binding)));
                    self.apply_and_persist(event, vec![write], entropy)?;
                }
                self.finish_or_request_next_custody_object(
                    session, connection, objects, &signer, service, scope, entropy,
                )
            }
            ReplicaCustodyRequest::SupplyBodyObject(object) => {
                let Some(held) = self
                    .custody
                    .bundle(peer.user, scope.destination, scope.backup)
                else {
                    self.kernel.check_device_session(session, connection)?;
                    return Ok(ReplicaCustodyResponse::Unavailable);
                };
                let Ok(descriptor) = ObjectDescriptor::of(&object) else {
                    self.kernel.check_device_session(session, connection)?;
                    return Ok(ReplicaCustodyResponse::Unavailable);
                };
                let id = descriptor.id();
                if held
                    .binding
                    .body_objects
                    .as_slice()
                    .binary_search(&id)
                    .is_err()
                    || !object
                        .header
                        .storage_children
                        .as_slice()
                        .iter()
                        .all(|child| {
                            held.binding
                                .body_objects
                                .as_slice()
                                .binary_search(child)
                                .is_ok()
                        })
                {
                    self.kernel.check_device_session(session, connection)?;
                    return Ok(ReplicaCustodyResponse::Unavailable);
                }
                self.publish_ciphertext_checked(objects, &object, true, entropy, |s| {
                    s.kernel.check_device_session(session, connection)?;
                    Ok(())
                })?;
                self.finish_or_request_next_custody_object(
                    session, connection, objects, &signer, service, scope, entropy,
                )
            }
            ReplicaCustodyRequest::CheckBundle => {
                let Some(held) = self
                    .custody
                    .bundle(peer.user, scope.destination, scope.backup)
                else {
                    self.kernel.check_device_session(session, connection)?;
                    return Ok(ReplicaCustodyResponse::Unavailable);
                };
                let bundle = StoredCustodyBundle::load(&self.store, &held.binding)?;
                self.kernel.check_device_session(session, connection)?;
                Ok(ReplicaCustodyResponse::Bundle(Box::new(bundle)))
            }
            ReplicaCustodyRequest::CheckBodyObject(id) => {
                let Some(held) = self
                    .custody
                    .bundle(peer.user, scope.destination, scope.backup)
                else {
                    self.kernel.check_device_session(session, connection)?;
                    return Ok(ReplicaCustodyResponse::Unavailable);
                };
                if held
                    .binding
                    .body_objects
                    .as_slice()
                    .binary_search(&id)
                    .is_err()
                {
                    self.kernel.check_device_session(session, connection)?;
                    return Ok(ReplicaCustodyResponse::Unavailable);
                }
                objects.recover()?;
                if self.retention.object_state(id) != ObjectState::Present {
                    self.kernel.check_device_session(session, connection)?;
                    return Ok(ReplicaCustodyResponse::Unavailable);
                }
                let Some(object) = objects.read(id)? else {
                    self.kernel.check_device_session(session, connection)?;
                    return Ok(ReplicaCustodyResponse::Unavailable);
                };
                if ObjectDescriptor::of(&object)?.id() != id {
                    return Err(RepositoryError::Corrupt.into());
                }
                self.kernel.check_device_session(session, connection)?;
                Ok(ReplicaCustodyResponse::BodyObject(Box::new(object)))
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    fn finish_or_request_next_custody_object<D: DeviceSigner, C: CustodianSigner>(
        &mut self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        objects: &mut impl ObjectRepository,
        signer: &CustodyReceiptSigner<'_, D, C>,
        service: StoredCustodyService,
        scope: ReplicaCustodyScope,
        entropy: &mut impl EntropySource,
    ) -> Result<ReplicaCustodyResponse, IntentError> {
        let peer = self.kernel.check_device_session(session, connection)?;
        let local = session.local_subject();
        let held = self
            .custody
            .bundle(peer.user, scope.destination, scope.backup)
            .ok_or(IntentError::InvalidSessionState)?
            .clone();
        drop(StoredCustodyBundle::load(&self.store, &held.binding)?);
        objects.recover()?;
        for id in held.binding.body_objects.as_slice() {
            let indexed_present = self.retention.object_state(*id) == ObjectState::Present;
            let physical_present = match objects.read(*id)? {
                Some(stored) => {
                    if ObjectDescriptor::of(&stored)?.id() != *id {
                        return Err(RepositoryError::Corrupt.into());
                    }
                    true
                }
                None => false,
            };
            if !indexed_present || !physical_present {
                self.kernel.check_device_session(session, connection)?;
                return Ok(ReplicaCustodyResponse::NeedBodyObject(*id));
            }
        }
        if let Some(existing) = held.receipt
            && existing.claim.actor == service.spec.actor
            && existing.claim.custodian_store == self.store.store_id()
            && existing.claim.durability == service.spec.durability
        {
            self.kernel.check_device_session(session, connection)?;
            return Ok(ReplicaCustodyResponse::Receipt(Box::new(existing)));
        }
        let claim = CustodyReceiptClaimV1 {
            profile: held.binding.profile,
            destination: scope.destination,
            actor: service.spec.actor,
            custodian_store: self.store.store_id(),
            owner: peer.user,
            target: held.binding.target,
            version: held.binding.version,
            backup: scope.backup,
            bundle_object: held.binding.bundle_object,
            body_objects: held.binding.body_objects,
            durability: service.spec.durability,
        };
        let receipt = self.sign_custody_claim(local, claim, signer)?;
        self.kernel.check_device_session(session, connection)?;
        let event = SessionEvent::Custody(CustodyEvent::IssueReceipt {
            receipt: Box::new(receipt.clone()),
        });
        self.apply_and_persist(event, Vec::new(), entropy)?;
        self.kernel.check_device_session(session, connection)?;
        Ok(ReplicaCustodyResponse::Receipt(Box::new(receipt)))
    }

    /// Serve cold disaster-recovery inventory, bundle, and body-object queries
    /// over a root-authenticated `RecoverySession`. Revoking local custody does
    /// not erase or hide already-held ciphertext backups from their owner's
    /// root recovery key.
    pub fn serve_recovery_custody_request(
        &self,
        session: &RecoverySession,
        connection: &AuthenticatedConnection,
        objects: &mut impl ObjectRepository,
        request: RecoveryCustodyRequest,
    ) -> Result<RecoveryCustodyResponse, IntentError> {
        let (kernel, store) = self.parts()?;
        self.check_object_repository(objects)?;
        let owner = kernel.check_recovery_session(session, connection)?;
        match request {
            RecoveryCustodyRequest::Inventory => {
                let inventory = self.custody.owner_inventory(owner, store)?;
                kernel.check_recovery_session(session, connection)?;
                Ok(RecoveryCustodyResponse::Inventory(inventory))
            }
            RecoveryCustodyRequest::Bundle {
                destination,
                backup,
            } => {
                let Some(held) = self.custody.bundle(owner, destination, backup) else {
                    kernel.check_recovery_session(session, connection)?;
                    return Ok(RecoveryCustodyResponse::Unavailable);
                };
                let bundle = StoredCustodyBundle::load(store, &held.binding)?;
                kernel.check_recovery_session(session, connection)?;
                Ok(RecoveryCustodyResponse::Bundle(Box::new(bundle)))
            }
            RecoveryCustodyRequest::BodyObject {
                destination,
                backup,
                object,
            } => {
                let Some(held) = self.custody.bundle(owner, destination, backup) else {
                    kernel.check_recovery_session(session, connection)?;
                    return Ok(RecoveryCustodyResponse::Unavailable);
                };
                if held
                    .binding
                    .body_objects
                    .as_slice()
                    .binary_search(&object)
                    .is_err()
                {
                    kernel.check_recovery_session(session, connection)?;
                    return Ok(RecoveryCustodyResponse::Unavailable);
                }
                objects.recover()?;
                if self.retention.object_state(object) != ObjectState::Present {
                    kernel.check_recovery_session(session, connection)?;
                    return Ok(RecoveryCustodyResponse::Unavailable);
                }
                let Some(cipher) = objects.read(object)? else {
                    kernel.check_recovery_session(session, connection)?;
                    return Ok(RecoveryCustodyResponse::Unavailable);
                };
                if ObjectDescriptor::of(&cipher)?.id() != object {
                    return Err(RepositoryError::Corrupt.into());
                }
                kernel.check_recovery_session(session, connection)?;
                Ok(RecoveryCustodyResponse::BodyObject(Box::new(cipher)))
            }
        }
    }
}
