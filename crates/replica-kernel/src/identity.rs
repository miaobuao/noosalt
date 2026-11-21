use std::collections::{BTreeMap, BTreeSet};

use protocol_crypto::{
    DeviceSigner, DeviceSigningPurpose, RecoverySigner, RecoverySigningPurpose, SigningDomain,
    verify_ed25519_signature,
};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::control::ControlScope;
use protocol_types::recovery::RecoveryPublicKey;
use protocol_types::{
    CanonicalSet, DeviceId, Ed25519Signature, EndpointId, IdentityProfileId, IntentNonce,
    ManagementKeyId, ObjectId, ReceivingKeyId, UserControlId, UserId,
};

use crate::control::{ControlAction, next};
use crate::journal::Journal;
use crate::{
    Appointment, ControlRecord, ControlStatus, DeviceRef, Request, RuleError, SignedRequest,
    Subject,
};

/// This verifies the device's binding, not HPKE public-key suitability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceRegistration {
    pub subject: Subject,
    pub endpoint: EndpointId,
    pub receiving_public_key: [u8; 32],
    pub signature: Ed25519Signature,
}

impl DeviceRegistration {
    pub fn sign(
        user: UserId,
        endpoint: EndpointId,
        receiving_public_key: [u8; 32],
        signer: &impl DeviceSigner,
    ) -> Result<Self, RuleError> {
        let mut registration = Self {
            subject: Subject {
                user,
                device: signer.device_id(),
            },
            endpoint,
            receiving_public_key,
            signature: Ed25519Signature::from_bytes([0; 64]),
        };
        registration.signature = signer.sign_device(
            DeviceSigningPurpose::Registration,
            &registration.body_bytes(),
        )?;
        Ok(registration)
    }

    pub fn receiving_key_id(&self) -> ReceivingKeyId {
        ReceivingKeyId::from_bytes(*ObjectId::for_stored_object(&self.body_bytes()).as_bytes())
    }

    fn body_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.array(5);
        SchemaVersion.encode(&mut encoder);
        self.subject.encode(&mut encoder);
        self.endpoint.encode(&mut encoder);
        encoder.unsigned(0); // Content receiving, not a transport-key conversion.
        encoder.bytes(&self.receiving_public_key);
        encoder.into_bytes()
    }

    pub(crate) fn verify(&self, user: UserId) -> Result<(), RuleError> {
        if self.subject.user != user {
            return Err(RuleError::WrongSubject);
        }
        verify_ed25519_signature(
            self.subject.device.as_bytes(),
            SigningDomain::DeviceRegistration,
            &self.body_bytes(),
            &self.signature,
        )?;
        Ok(())
    }
}

impl WireValue for DeviceRegistration {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.bytes(&self.body_bytes());
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let mut body = Decoder::new(decoder.bytes()?);
        body.array(5)?;
        SchemaVersion::decode(&mut body)?;
        let subject = Subject::decode(&mut body)?;
        let endpoint = EndpointId::decode(&mut body)?;
        if body.unsigned()? != 0 {
            return Err(DecodeError::UnsupportedProfile);
        }
        let receiving_public_key = body.fixed_bytes()?;
        body.finish()?;
        Ok(Self {
            subject,
            endpoint,
            receiving_public_key,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserGenesis {
    pub user: UserId,
    pub profile: IdentityProfileId,
    pub recovery_public_key: RecoveryPublicKey,
    pub device: DeviceRegistration,
    pub manager: Appointment,
    pub signature: Ed25519Signature,
}

impl UserGenesis {
    pub fn sign(
        profile: IdentityProfileId,
        device: DeviceRegistration,
        manager: Appointment,
        recovery_public_key: RecoveryPublicKey,
        root: &impl RecoverySigner,
    ) -> Result<Self, RuleError> {
        let mut genesis = Self {
            user: root.user_id(),
            profile,
            recovery_public_key,
            device,
            manager,
            signature: Ed25519Signature::from_bytes([0; 64]),
        };
        genesis.signature = root.sign_recovery(
            RecoverySigningPurpose::InitializeUser,
            &genesis.body_bytes(),
        )?;
        Ok(genesis)
    }

    fn body_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.array(6);
        SchemaVersion.encode(&mut encoder);
        self.user.encode(&mut encoder);
        self.profile.encode(&mut encoder);
        self.recovery_public_key.encode(&mut encoder);
        self.device.encode(&mut encoder);
        self.manager.encode(&mut encoder);
        encoder.into_bytes()
    }

    pub fn id(&self) -> UserControlId {
        UserControlId::from_object_id(ObjectId::for_stored_object(&self.to_canonical_bytes()))
    }
}

impl WireValue for UserGenesis {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.bytes(&self.body_bytes());
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let mut body = Decoder::new(decoder.bytes()?);
        body.array(6)?;
        SchemaVersion::decode(&mut body)?;
        let value = Self {
            user: UserId::decode(&mut body)?,
            profile: IdentityProfileId::decode(&mut body)?,
            recovery_public_key: RecoveryPublicKey::decode(&mut body)?,
            device: DeviceRegistration::decode(&mut body)?,
            manager: Appointment::decode(&mut body)?,
            signature: Ed25519Signature::decode(decoder)?,
        };
        body.finish()?;
        Ok(value)
    }
}

/// User device management contains no resource IDs or content frontiers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceChanges {
    pub enroll: Vec<DeviceRegistration>,
    pub retire: CanonicalSet<DeviceId>,
    pub next_manager: Option<Appointment>,
}

impl ControlAction for DeviceChanges {
    type Predecessor = UserControlId;
    fn predecessor_object_id(id: UserControlId) -> ObjectId {
        id.object_id()
    }
}

impl WireValue for DeviceChanges {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        encoder.array(self.enroll.len() as u64);
        for registration in &self.enroll {
            registration.encode(encoder);
        }
        self.retire.encode(encoder);
        match &self.next_manager {
            Some(manager) => manager.encode(encoder),
            None => encoder.null(),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        let mut enroll = Vec::new();
        for _ in 0..decoder.array_len()? {
            let registration = DeviceRegistration::decode(decoder)?;
            if enroll.last().is_some_and(|last: &DeviceRegistration| {
                last.subject.device >= registration.subject.device
            }) {
                return Err(DecodeError::NonCanonical);
            }
            enroll.push(registration);
        }
        Ok(Self {
            enroll,
            retire: CanonicalSet::decode(decoder)?,
            next_manager: decoder.optional()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserRecovery {
    pub user: UserId,
    pub parents: CanonicalSet<UserControlId>,
    pub selected: UserControlId,
    pub changes: DeviceChanges,
    pub nonce: IntentNonce,
    pub signature: Ed25519Signature,
}

impl UserRecovery {
    pub fn sign(
        parents: CanonicalSet<UserControlId>,
        selected: UserControlId,
        changes: DeviceChanges,
        nonce: IntentNonce,
        root: &impl RecoverySigner,
    ) -> Result<Self, RuleError> {
        let mut recovery = Self {
            user: root.user_id(),
            parents,
            selected,
            changes,
            nonce,
            signature: Ed25519Signature::from_bytes([0; 64]),
        };
        recovery.signature =
            root.sign_recovery(RecoverySigningPurpose::RecoverUser, &recovery.body_bytes())?;
        Ok(recovery)
    }

    fn body_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.array(6);
        SchemaVersion.encode(&mut encoder);
        self.user.encode(&mut encoder);
        self.parents.encode(&mut encoder);
        self.selected.encode(&mut encoder);
        self.changes.encode(&mut encoder);
        self.nonce.encode(&mut encoder);
        encoder.into_bytes()
    }

    pub fn id(&self) -> UserControlId {
        UserControlId::from_object_id(ObjectId::for_stored_object(&self.to_canonical_bytes()))
    }
}

impl WireValue for UserRecovery {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.bytes(&self.body_bytes());
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let mut body = Decoder::new(decoder.bytes()?);
        body.array(6)?;
        SchemaVersion::decode(&mut body)?;
        let value = Self {
            user: UserId::decode(&mut body)?,
            parents: CanonicalSet::decode(&mut body)?,
            selected: UserControlId::decode(&mut body)?,
            changes: DeviceChanges::decode(&mut body)?,
            nonce: IntentNonce::decode(&mut body)?,
            signature: Ed25519Signature::decode(decoder)?,
        };
        body.finish()?;
        Ok(value)
    }
}

#[derive(Clone)]
struct UserState {
    devices: BTreeMap<DeviceId, DeviceRegistration>,
    retired: BTreeSet<DeviceId>,
    manager: Appointment,
    management_keys: BTreeSet<ManagementKeyId>,
}

/// Attribution at one verified frontier; not a current access handle.
///
/// ```compile_fail
/// use replica_kernel::identity::VerifiedDevice;
/// fn forge() -> VerifiedDevice { VerifiedDevice { reference: todo!(), registration: todo!() } }
/// ```
#[derive(Clone, Debug)]
pub struct VerifiedDevice {
    reference: DeviceRef,
    registration: DeviceRegistration,
}

impl VerifiedDevice {
    pub fn reference(&self) -> DeviceRef {
        self.reference
    }
    pub fn registration(&self) -> &DeviceRegistration {
        &self.registration
    }
}

pub struct Identity {
    user: UserId,
    profile: IdentityProfileId,
    recovery_public_key: RecoveryPublicKey,
    genesis: UserControlId,
    journal: Journal<UserState>,
    retired: BTreeSet<DeviceId>,
}

impl Identity {
    /// Validate only signed root genesis bindings without mutating any kernel
    /// or granting local device keys, caller, or onboarding completion.
    pub fn precheck_genesis(
        genesis: &UserGenesis,
        expected_user: UserId,
        expected_profile: IdentityProfileId,
        expected_recovery_public_key: RecoveryPublicKey,
    ) -> Result<(), RuleError> {
        if genesis.recovery_public_key != expected_recovery_public_key {
            return Err(RuleError::WrongScope);
        }
        Self::precheck_foreign_genesis(genesis, expected_user, expected_profile)
    }

    /// Validate a foreign participant's signed root genesis anchored only by
    /// expected user identity (`UserId` binds Ed25519 root key) and profile.
    pub fn precheck_foreign_genesis(
        genesis: &UserGenesis,
        expected_user: UserId,
        expected_profile: IdentityProfileId,
    ) -> Result<(), RuleError> {
        Self::check_genesis(genesis, expected_user, expected_profile)
    }

    /// Stateless structural and requester-signature precheck for a queued
    /// control transition before missing predecessors arrive. Does not verify
    /// management counter-signatures or historical membership.
    pub fn precheck_control(
        record: &ControlRecord<DeviceChanges>,
        expected_user: UserId,
    ) -> Result<(), RuleError> {
        let request = &record.request.body;
        if request.scope != ControlScope::User(expected_user) {
            return Err(RuleError::WrongScope);
        }
        if request.requester.subject.user != expected_user
            || record.host.subject.user != expected_user
        {
            return Err(RuleError::WrongSubject);
        }
        if request.requester.control != request.predecessor
            || record.host.control != request.predecessor
        {
            return Err(RuleError::WrongScope);
        }
        record.request.verify()?;
        check_device_changes_shape(expected_user, &request.action, false, None)
    }

    /// Stateless structural and root-signature precheck for a queued recovery
    /// transition before forked predecessors arrive.
    pub fn precheck_recovery(
        recovery: &UserRecovery,
        expected_user: UserId,
    ) -> Result<(), RuleError> {
        if recovery.user != expected_user {
            return Err(RuleError::WrongSubject);
        }
        verify_ed25519_signature(
            expected_user.as_bytes(),
            SigningDomain::UserRecovery,
            &recovery.body_bytes(),
            &recovery.signature,
        )?;
        if recovery.parents.as_slice().is_empty()
            || !recovery.parents.as_slice().contains(&recovery.selected)
        {
            return Err(RuleError::InvalidChange);
        }
        let manager = recovery
            .changes
            .next_manager
            .as_ref()
            .ok_or(RuleError::InvalidChange)?;
        if manager.term == 0 {
            return Err(RuleError::WrongTerm);
        }
        check_device_changes_shape(expected_user, &recovery.changes, true, None)
    }

    fn check_genesis(
        genesis: &UserGenesis,
        expected_user: UserId,
        expected_profile: IdentityProfileId,
    ) -> Result<(), RuleError> {
        if genesis.user != expected_user || genesis.profile != expected_profile {
            return Err(RuleError::WrongScope);
        }
        verify_ed25519_signature(
            expected_user.as_bytes(),
            SigningDomain::UserInitialization,
            &genesis.body_bytes(),
            &genesis.signature,
        )?;
        genesis.device.verify(expected_user)?;
        genesis
            .manager
            .verify(ControlScope::User(expected_user), 0)?;
        if genesis.manager.host != genesis.device.subject {
            return Err(RuleError::WrongSubject);
        }
        Ok(())
    }

    pub(crate) fn clone_snapshot(&self) -> Self {
        Self {
            user: self.user,
            profile: self.profile,
            recovery_public_key: self.recovery_public_key,
            genesis: self.genesis,
            journal: self.journal.clone_snapshot(),
            retired: self.retired.clone(),
        }
    }

    pub fn initialize(
        genesis: &UserGenesis,
        expected_user: UserId,
        expected_profile: IdentityProfileId,
    ) -> Result<Self, RuleError> {
        Self::check_genesis(genesis, expected_user, expected_profile)?;
        let state = UserState {
            devices: BTreeMap::from([(genesis.device.subject.device, genesis.device.clone())]),
            retired: BTreeSet::new(),
            manager: genesis.manager.clone(),
            management_keys: BTreeSet::from([genesis.manager.public_key]),
        };
        Ok(Self {
            user: expected_user,
            profile: expected_profile,
            recovery_public_key: genesis.recovery_public_key,
            genesis: genesis.id(),
            journal: Journal::new(genesis.id().object_id(), state),
            retired: BTreeSet::new(),
        })
    }

    pub fn user(&self) -> UserId {
        self.user
    }
    pub fn profile(&self) -> IdentityProfileId {
        self.profile
    }
    pub fn recovery_public_key(&self) -> RecoveryPublicKey {
        self.recovery_public_key
    }
    pub fn genesis_control(&self) -> UserControlId {
        self.genesis
    }
    pub fn generation(&self) -> u64 {
        self.journal.generation()
    }
    pub(crate) fn revision(&self) -> &crate::lifetime::Revision {
        self.journal.revision()
    }
    pub fn status(&self) -> ControlStatus {
        self.journal.status()
    }
    pub fn heads(&self) -> CanonicalSet<UserControlId> {
        CanonicalSet::new(
            self.journal
                .heads()
                .iter()
                .copied()
                .map(UserControlId::from_object_id)
                .collect(),
        )
    }
    /// The next recovery appointment must exceed every current branch's term.
    pub fn next_recovery_term(&self) -> Result<u64, RuleError> {
        let mut maximum = 0;
        for head in self.journal.heads() {
            maximum = maximum.max(self.journal.get(*head)?.state.manager.term);
        }
        maximum.checked_add(1).ok_or(RuleError::WrongTerm)
    }
    pub fn has_control(&self, id: UserControlId) -> bool {
        self.journal.contains(id.object_id())
    }
    pub fn has_device(&self, device: DeviceId) -> bool {
        self.retired.contains(&device)
            || self.journal.heads().iter().any(|head| {
                self.journal
                    .get(*head)
                    .is_ok_and(|entry| entry.state.devices.contains_key(&device))
            })
    }
    pub fn current_control(&self) -> Result<UserControlId, RuleError> {
        Ok(UserControlId::from_object_id(self.journal.current()?.0))
    }
    pub fn manager(&self) -> Result<&Appointment, RuleError> {
        let manager = &self.journal.current()?.1.manager;
        if self.retired.contains(&manager.host.device) {
            return Err(RuleError::ManagementHostUnavailable);
        }
        Ok(manager)
    }

    pub fn historical_device(&self, reference: DeviceRef) -> Result<VerifiedDevice, RuleError> {
        if reference.subject.user != self.user {
            return Err(RuleError::WrongSubject);
        }
        let state = &self.journal.get(reference.control.object_id())?.state;
        if state.retired.contains(&reference.subject.device) {
            return Err(RuleError::DeviceRetired);
        }
        let registration = state
            .devices
            .get(&reference.subject.device)
            .ok_or(RuleError::NotAuthorized)?
            .clone();
        Ok(VerifiedDevice {
            reference,
            registration,
        })
    }

    pub fn current_device(&self, device: DeviceId) -> Result<VerifiedDevice, RuleError> {
        if self.retired.contains(&device) {
            return Err(RuleError::DeviceRetired);
        }
        self.historical_device(DeviceRef {
            subject: Subject {
                user: self.user,
                device,
            },
            control: self.current_control()?,
        })
    }

    pub fn active_devices(&self) -> Result<Vec<VerifiedDevice>, RuleError> {
        let (_, state) = self.journal.current()?;
        state
            .devices
            .keys()
            .filter(|device| !self.retired.contains(device))
            .map(|device| self.current_device(*device))
            .collect()
    }

    pub fn all_devices(&self) -> Result<Vec<(DeviceRegistration, bool)>, RuleError> {
        let (_, state) = self.journal.current()?;
        Ok(state
            .devices
            .iter()
            .map(|(device, registration)| {
                (
                    registration.clone(),
                    self.retired.contains(device) || state.retired.contains(device),
                )
            })
            .collect())
    }

    pub(crate) fn devices_at(
        &self,
        control: UserControlId,
    ) -> Result<Vec<VerifiedDevice>, RuleError> {
        let state = &self.journal.get(control.object_id())?.state;
        state
            .devices
            .keys()
            .filter(|device| !state.retired.contains(device))
            .map(|device| {
                self.historical_device(DeviceRef {
                    subject: Subject {
                        user: self.user,
                        device: *device,
                    },
                    control,
                })
            })
            .collect()
    }

    pub fn observe(
        &mut self,
        record: &ControlRecord<DeviceChanges>,
    ) -> Result<UserControlId, RuleError> {
        let id = record.object_id();
        if self.journal.contains(id) {
            return Ok(UserControlId::from_object_id(id));
        }
        let request = &record.request.body;
        if request.scope != ControlScope::User(self.user) {
            return Err(RuleError::WrongScope);
        }
        if self
            .current_control()
            .is_ok_and(|id| id.object_id() == request.predecessor_id())
            && self.retired.contains(&record.host.subject.device)
        {
            return Err(RuleError::ManagementHostUnavailable);
        }
        let previous = &self.journal.get(request.predecessor_id())?.state;
        record.verify(&previous.manager)?;
        let state = self.control_state(request, record.host)?;
        self.journal.insert(
            id,
            BTreeSet::from([request.predecessor_id()]),
            state,
            true,
            false,
        )?;
        self.retired.extend(request.action.retire.as_slice());
        Ok(UserControlId::from_object_id(id))
    }

    pub(crate) fn validate_control_request(
        &self,
        request: &SignedRequest<DeviceChanges>,
        host: DeviceRef,
    ) -> Result<(), RuleError> {
        request.verify()?;
        self.control_state(&request.body, host).map(|_| ())
    }

    fn control_state(
        &self,
        request: &Request<DeviceChanges>,
        host: DeviceRef,
    ) -> Result<UserState, RuleError> {
        if request.scope != ControlScope::User(self.user) {
            return Err(RuleError::WrongScope);
        }
        let previous = &self.journal.get(request.predecessor_id())?.state;
        for reference in [request.requester, host] {
            if reference.control.object_id() != request.predecessor_id() {
                return Err(RuleError::WrongScope);
            }
            self.historical_device(reference)?;
        }
        self.apply(previous, &request.action)
    }

    pub fn recover(&mut self, recovery: &UserRecovery) -> Result<UserControlId, RuleError> {
        if self.journal.contains(recovery.id().object_id()) {
            return Ok(recovery.id());
        }
        if recovery.user != self.user {
            return Err(RuleError::WrongSubject);
        }
        verify_ed25519_signature(
            self.user.as_bytes(),
            SigningDomain::UserRecovery,
            &recovery.body_bytes(),
            &recovery.signature,
        )?;
        let parents = recovery
            .parents
            .as_slice()
            .iter()
            .map(|id| id.object_id())
            .collect();
        self.journal
            .verify_recovery(&parents, recovery.selected.object_id())?;
        let previous = &self.journal.get(recovery.selected.object_id())?.state;
        let manager = recovery
            .changes
            .next_manager
            .as_ref()
            .ok_or(RuleError::InvalidChange)?;
        let mut management_keys: BTreeSet<ManagementKeyId> = BTreeSet::new();
        for parent in &parents {
            let state = &self.journal.get(*parent)?.state;
            if manager.term <= state.manager.term {
                return Err(RuleError::WrongTerm);
            }
            management_keys.extend(&state.management_keys);
            if recovery
                .changes
                .enroll
                .iter()
                .any(|registration| state.devices.contains_key(&registration.subject.device))
            {
                return Err(RuleError::DuplicateDevice);
            }
        }
        if management_keys.contains(&manager.public_key) {
            return Err(RuleError::InvalidChange);
        }
        // Validate against the signed cut, not whichever branch arrived first.
        // The monotone retirement barrier independently gates current service.
        let mut state = self.apply_with_term(previous, &recovery.changes, manager.term)?;
        for parent in &parents {
            state
                .retired
                .extend(&self.journal.get(*parent)?.state.retired);
        }
        state.management_keys.extend(management_keys);
        self.journal
            .insert(recovery.id().object_id(), parents, state, true, true)?;
        self.retired.extend(recovery.changes.retire.as_slice());
        Ok(recovery.id())
    }

    fn apply(&self, previous: &UserState, changes: &DeviceChanges) -> Result<UserState, RuleError> {
        let term = if changes.next_manager.is_some() {
            next(previous.manager.term)?
        } else {
            previous.manager.term
        };
        self.apply_with_term(previous, changes, term)
    }

    fn apply_with_term(
        &self,
        previous: &UserState,
        changes: &DeviceChanges,
        term: u64,
    ) -> Result<UserState, RuleError> {
        check_device_changes_shape(self.user, changes, false, Some(term))?;
        let mut state = previous.clone();
        for registration in &changes.enroll {
            if state
                .devices
                .insert(registration.subject.device, registration.clone())
                .is_some()
            {
                return Err(RuleError::DuplicateDevice);
            }
        }
        for device in changes.retire.as_slice() {
            if !state.devices.contains_key(device) || !state.retired.insert(*device) {
                return Err(RuleError::InvalidChange);
            }
        }
        if let Some(manager) = &changes.next_manager
            && !state.management_keys.insert(manager.public_key)
        {
            return Err(RuleError::InvalidChange);
        }
        if let Some(manager) = &changes.next_manager {
            state.manager = manager.clone();
        }
        if state.manager.host.user != self.user
            || !state.devices.contains_key(&state.manager.host.device)
            || state.retired.contains(&state.manager.host.device)
        {
            return Err(RuleError::ManagementHostUnavailable);
        }
        Ok(state)
    }
}

fn check_device_changes_shape(
    user: UserId,
    changes: &DeviceChanges,
    require_next_manager: bool,
    expected_term: Option<u64>,
) -> Result<(), RuleError> {
    if changes.enroll.is_empty()
        && changes.retire.as_slice().is_empty()
        && changes.next_manager.is_none()
    {
        return Err(RuleError::InvalidChange);
    }
    if changes
        .enroll
        .windows(2)
        .any(|pair| pair[0].subject.device >= pair[1].subject.device)
    {
        return Err(RuleError::DuplicateDevice);
    }
    for registration in &changes.enroll {
        registration.verify(user)?;
        if changes
            .retire
            .as_slice()
            .contains(&registration.subject.device)
        {
            return Err(RuleError::InvalidChange);
        }
    }
    if require_next_manager && changes.next_manager.is_none() {
        return Err(RuleError::InvalidChange);
    }
    if let Some(manager) = &changes.next_manager {
        manager.verify(
            ControlScope::User(user),
            expected_term.unwrap_or(manager.term),
        )?;
        if manager.host.user != user || changes.retire.as_slice().contains(&manager.host.device) {
            return Err(RuleError::ManagementHostUnavailable);
        }
    }
    Ok(())
}
