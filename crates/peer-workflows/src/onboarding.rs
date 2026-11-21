use std::sync::Arc;

use protocol_crypto::{EntropySource, RecoveryMaterialBinding};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::{LocalPrivateKeyId, RecordRevision};
use protocol_types::{LocalStoreId, UserControlId};
use replica_kernel::repository::Repository;
use replica_kernel::{ControlCheckpoint, ControlTransition, Kernel, Subject};

use crate::journal::{SessionEntry, SessionEvent};
use crate::store::EncryptedStore;
use crate::{
    IntentError, KeyHostInteraction, PrivateKeyBinding, RecoveryMaterial, RecoveryMaterialError,
    RecoveryMaterialHost, RecoveryMaterialReceipt, RecoverySetupRequest,
};

/// Durable progress of the first user's recovery ceremony, not an identity,
/// verified material, independent custody, or completed onboarding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserSetupStatus {
    pub request: RecoverySetupRequest,
    pub material: Option<RecoveryMaterialReceipt>,
    pub identity: Option<UserSetupIdentity>,
}

/// Derived from the original genesis/three-key transaction, never a separately
/// asserted completion record or proof of current device qualification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserSetupIdentity {
    pub subject: Subject,
    pub genesis: UserControlId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryMaterialAction {
    Provision,
    Read,
}

/// One task from a live, unlocked setup session. Cancellation, replacement,
/// replay and lock invalidate acceptance, not any already-published artifact.
/// It is not a persisted permission or a recovery-material verification.
///
/// ```compile_fail
/// use peer_workflows::RecoveryMaterialRequest;
/// fn copy(request: &RecoveryMaterialRequest) -> RecoveryMaterialRequest { request.clone() }
/// ```
#[must_use = "return this request with its result, or cancel it"]
pub struct RecoveryMaterialRequest {
    pub(crate) store: LocalStoreId,
    pub(crate) status: UserSetupStatus,
    pub(crate) marker: Arc<()>,
}

impl RecoveryMaterialRequest {
    pub fn store_id(&self) -> LocalStoreId {
        self.store
    }

    pub fn setup(&self) -> RecoverySetupRequest {
        self.status.request
    }

    pub fn action(&self) -> RecoveryMaterialAction {
        if self.status.material.is_some() {
            RecoveryMaterialAction::Read
        } else {
            RecoveryMaterialAction::Provision
        }
    }

    /// Resolve outside the session actor, under the original approved target.
    /// A recorded artifact is only read; its disappearance never permits new
    /// entropy, even after a process restart.
    pub fn resolve(
        &self,
        host: &mut impl RecoveryMaterialHost,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<RecoveryMaterial, RecoveryMaterialError> {
        if host.target() != self.status.request.target {
            return Err(RecoveryMaterialError::WrongTarget);
        }
        match self.status.material {
            Some(receipt) => host.read(receipt, interaction),
            None => host.provision(self.status.request, interaction, entropy),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UserSetupEvent {
    Requested(RecoverySetupRequest),
    MaterialRecorded(RecoveryMaterialReceipt),
}

#[derive(Default)]
pub(crate) struct UserSetupState {
    pub status: Option<UserSetupStatus>,
}

impl UserSetupState {
    pub fn apply(&mut self, event: UserSetupEvent, kernel: &Kernel) -> Result<(), IntentError> {
        // These observations precede identity creation and confer no kernel
        // authority. Replaying them after an identity is never a reset path.
        if kernel.control_checkpoint() != ControlCheckpoint::default()
            || kernel.retained_fact_count() != 0
        {
            return Err(IntentError::InvalidUserSetup);
        }
        match event {
            UserSetupEvent::Requested(request) if self.status.is_none() => {
                self.status = Some(UserSetupStatus {
                    request,
                    material: None,
                    identity: None,
                });
            }
            UserSetupEvent::MaterialRecorded(receipt) => {
                let status = self.status.as_mut().ok_or(IntentError::InvalidUserSetup)?;
                if status.request != receipt.request
                    || status.material.is_some()
                    || receipt.material.profile != status.request.profile
                {
                    return Err(IntentError::InvalidUserSetup);
                }
                status.material = Some(receipt);
            }
            _ => return Err(IntentError::InvalidUserSetup),
        }
        Ok(())
    }

    pub fn observe_local_initialization(
        &mut self,
        entry: &SessionEntry,
        store: &EncryptedStore<impl Repository>,
    ) -> Result<(), IntentError> {
        let Some(status) = self.status.as_mut() else {
            return Ok(());
        };
        let Some(receipt) = status.material else {
            return Ok(());
        };
        let SessionEvent::Control(ControlTransition::InitializeUser { genesis, .. }) = &entry.event
        else {
            return Ok(());
        };
        if receipt.material
            != (RecoveryMaterialBinding {
                user: genesis.user,
                profile: genesis.profile,
                public_key: genesis.recovery_public_key,
            })
        {
            return Ok(());
        }
        let subject = genesis.device.subject;
        let key = |key| PrivateKeyBinding { subject, key }.record_key(store);
        let keys = [
            key(LocalPrivateKeyId::DeviceSigning(subject.device))?,
            key(LocalPrivateKeyId::Receiving(
                genesis.device.receiving_public_key,
            ))?,
            key(LocalPrivateKeyId::Management {
                scope: genesis.manager.scope,
                key: genesis.manager.public_key,
            })?,
        ];
        if !keys.iter().any(|key| entry.effects.contains_key(key)) {
            // Observing a remote genesis or later caching independent keys
            // cannot manufacture a local initialization handoff.
            return Ok(());
        }
        if keys.iter().any(|key| {
            !entry
                .effects
                .get(key)
                .is_some_and(|(revision, _)| *revision == RecordRevision::FIRST)
        }) {
            return Err(IntentError::InvalidUserSetup);
        }
        let identity = UserSetupIdentity {
            subject,
            genesis: genesis.id(),
        };
        if status.identity.is_some_and(|known| known != identity) {
            return Err(IntentError::InvalidUserSetup);
        }
        // The caller confirms all original ciphertext effects before exposing
        // this projection. No private key, root, or runtime Caller is retained.
        status.identity = Some(identity);
        Ok(())
    }

    pub fn encode_snapshot(&self, encoder: &mut Encoder) {
        match self.status {
            None => encoder.array(0),
            Some(status) => {
                encoder.array(1);
                encoder.array(4);
                SchemaVersion.encode(encoder);
                status.request.encode(encoder);
                match status.material {
                    Some(receipt) => receipt.encode(encoder),
                    None => encoder.null(),
                }
                match status.identity {
                    Some(identity) => {
                        encoder.array(1);
                        encoder.array(2);
                        identity.subject.encode(encoder);
                        identity.genesis.encode(encoder);
                    }
                    None => encoder.array(0),
                }
            }
        }
    }

    pub fn decode_snapshot(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.array_len()? {
            0 => Ok(Self { status: None }),
            1 => {
                decoder.array(4)?;
                SchemaVersion::decode(decoder)?;
                let request = RecoverySetupRequest::decode(decoder)?;
                let material: Option<RecoveryMaterialReceipt> = decoder.optional()?;
                if let Some(receipt) = material
                    && (receipt.request != request || receipt.material.profile != request.profile)
                {
                    return Err(DecodeError::InvalidValue);
                }
                let identity = match decoder.array_len()? {
                    0 => None,
                    1 => {
                        decoder.array(2)?;
                        let subject = Subject::decode(decoder)?;
                        let genesis = UserControlId::decode(decoder)?;
                        let Some(receipt) = material else {
                            return Err(DecodeError::InvalidValue);
                        };
                        if subject.user != receipt.material.user {
                            return Err(DecodeError::InvalidValue);
                        }
                        Some(UserSetupIdentity { subject, genesis })
                    }
                    _ => return Err(DecodeError::InvalidValue),
                };
                Ok(Self {
                    status: Some(UserSetupStatus {
                        request,
                        material,
                        identity,
                    }),
                })
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

impl WireValue for UserSetupEvent {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        encoder.bytes(b"resource-initial-user-recovery-v1");
        match self {
            Self::Requested(request) => {
                encoder.unsigned(0);
                request.encode(encoder);
            }
            Self::MaterialRecorded(receipt) => {
                encoder.unsigned(1);
                receipt.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        if decoder.bytes()? != b"resource-initial-user-recovery-v1" {
            return Err(DecodeError::UnsupportedProfile);
        }
        match decoder.unsigned()? {
            0 => Ok(Self::Requested(RecoverySetupRequest::decode(decoder)?)),
            1 => Ok(Self::MaterialRecorded(RecoveryMaterialReceipt::decode(
                decoder,
            )?)),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[cfg(test)]
mod tests;
