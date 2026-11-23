use std::sync::{Arc, Mutex};

use identity_root::{
    RecoveryCard, RecoveryMaterial, RecoveryMaterialError, RecoveryMaterialHost,
    RecoveryMaterialReceipt, RecoverySetupRequest,
};
use protocol_crypto::{
    EntropySource, KeyHostError, KeyHostInteraction, LocalStoreKey, ProtectedStoreKey, StoreKeyHost,
};
use protocol_types::{LocalStoreId, RecoveryTargetId};

#[derive(Default)]
struct MemStoreKeyState {
    entry: Option<(LocalStoreId, [u8; 32])>,
    fail_next_provision: Option<KeyHostError>,
    fail_next_unseal: Option<KeyHostError>,
}

/// Test-only in-memory `StoreKeyHost`. Never used as a production fallback.
#[derive(Clone, Default)]
pub struct MemStoreKeyHost {
    state: Arc<Mutex<MemStoreKeyState>>,
}

impl MemStoreKeyHost {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inject_provision_error(&self, error: KeyHostError) {
        if let Ok(mut s) = self.state.lock() {
            s.fail_next_provision = Some(error);
        }
    }

    pub fn inject_unseal_error(&self, error: KeyHostError) {
        if let Ok(mut s) = self.state.lock() {
            s.fail_next_unseal = Some(error);
        }
    }

    pub fn raw_key_bytes(&self) -> Option<[u8; 32]> {
        self.state.lock().ok().and_then(|s| s.entry.map(|(_, k)| k))
    }
}

impl StoreKeyHost for MemStoreKeyHost {
    fn provision(
        &mut self,
        store: LocalStoreId,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        let mut s = self.state.lock().map_err(|_| KeyHostError::Unavailable)?;
        if let Some(err) = s.fail_next_provision.take() {
            return Err(err);
        }
        if let Some((existing_store, raw)) = s.entry {
            if existing_store != store {
                return Err(KeyHostError::WrongStore);
            }
            return Ok(ProtectedStoreKey::explicit_key_file(
                store,
                LocalStoreKey::from_bytes(raw),
            ));
        }
        if interaction == KeyHostInteraction::NonInteractive {
            return Err(KeyHostError::InteractionRequired);
        }
        let mut raw = [0_u8; 32];
        entropy
            .fill_256_bits(&mut raw)
            .map_err(|_| KeyHostError::EntropyUnavailable)?;
        s.entry = Some((store, raw));
        Ok(ProtectedStoreKey::explicit_key_file(
            store,
            LocalStoreKey::from_bytes(raw),
        ))
    }

    fn unseal(
        &mut self,
        store: LocalStoreId,
        _interaction: KeyHostInteraction,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        let mut s = self.state.lock().map_err(|_| KeyHostError::Unavailable)?;
        if let Some(err) = s.fail_next_unseal.take() {
            return Err(err);
        }
        let Some((existing_store, raw)) = s.entry else {
            return Err(KeyHostError::UnknownKey);
        };
        if existing_store != store {
            return Err(KeyHostError::WrongStore);
        }
        Ok(ProtectedStoreKey::explicit_key_file(
            store,
            LocalStoreKey::from_bytes(raw),
        ))
    }
}

struct MemRecoveryState {
    card_bytes: Option<Vec<u8>>,
    fail_next_provision: Option<RecoveryMaterialError>,
    fail_next_read: Option<RecoveryMaterialError>,
}

/// Test-only in-memory `RecoveryMaterialHost`. Never used as a production fallback.
#[derive(Clone)]
pub struct MemRecoveryMaterialHost {
    target: RecoveryTargetId,
    state: Arc<Mutex<MemRecoveryState>>,
}

impl MemRecoveryMaterialHost {
    pub fn new(label: &str) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"noosalt-test-harness-recovery-target-v1");
        hasher.update(label.as_bytes());
        Self {
            target: RecoveryTargetId::from_bytes(*hasher.finalize().as_bytes()),
            state: Arc::new(Mutex::new(MemRecoveryState {
                card_bytes: None,
                fail_next_provision: None,
                fail_next_read: None,
            })),
        }
    }

    pub fn inject_provision_error(&self, error: RecoveryMaterialError) {
        if let Ok(mut s) = self.state.lock() {
            s.fail_next_provision = Some(error);
        }
    }

    pub fn inject_read_error(&self, error: RecoveryMaterialError) {
        if let Ok(mut s) = self.state.lock() {
            s.fail_next_read = Some(error);
        }
    }
}

impl RecoveryMaterialHost for MemRecoveryMaterialHost {
    fn target(&self) -> RecoveryTargetId {
        self.target
    }

    fn provision(
        &mut self,
        request: RecoverySetupRequest,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<RecoveryMaterial, RecoveryMaterialError> {
        if interaction != KeyHostInteraction::UserInitiated {
            return Err(RecoveryMaterialError::InteractionRequired);
        }
        if request.target != self.target {
            return Err(RecoveryMaterialError::WrongTarget);
        }
        let mut s = self
            .state
            .lock()
            .map_err(|_| RecoveryMaterialError::Unavailable)?;
        if let Some(err) = s.fail_next_provision.take() {
            return Err(err);
        }
        if let Some(bytes) = &s.card_bytes {
            let card =
                RecoveryCard::import(bytes).map_err(|_| RecoveryMaterialError::InvalidMaterial)?;
            if card.operation() != request.operation || card.binding().profile != request.profile {
                return Err(RecoveryMaterialError::Conflict);
            }
            return Ok(RecoveryMaterial::from_persisted_card(self.target, card));
        }
        let card = RecoveryCard::generate(request.operation, request.profile, entropy)
            .map_err(|_| RecoveryMaterialError::EntropyUnavailable)?;
        let exported = card.expose_bytes();
        s.card_bytes = Some(exported.as_bytes().to_vec());
        Ok(RecoveryMaterial::from_persisted_card(self.target, card))
    }

    fn read(
        &mut self,
        receipt: RecoveryMaterialReceipt,
        interaction: KeyHostInteraction,
    ) -> Result<RecoveryMaterial, RecoveryMaterialError> {
        if interaction != KeyHostInteraction::UserInitiated {
            return Err(RecoveryMaterialError::InteractionRequired);
        }
        if receipt.request.target != self.target {
            return Err(RecoveryMaterialError::WrongTarget);
        }
        let mut s = self
            .state
            .lock()
            .map_err(|_| RecoveryMaterialError::Unavailable)?;
        if let Some(err) = s.fail_next_read.take() {
            return Err(err);
        }
        let Some(bytes) = &s.card_bytes else {
            return Err(RecoveryMaterialError::UnknownMaterial);
        };
        let card =
            RecoveryCard::import(bytes).map_err(|_| RecoveryMaterialError::InvalidMaterial)?;
        let mat = RecoveryMaterial::from_persisted_card(self.target, card);
        if mat.receipt() != receipt {
            return Err(RecoveryMaterialError::InvalidMaterial);
        }
        Ok(mat)
    }
}
