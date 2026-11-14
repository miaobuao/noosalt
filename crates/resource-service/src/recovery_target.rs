use std::fmt;

use resource_crypto::{EntropySource, RecoveryMaterialBinding};
use resource_identity::RecoveryCard;
use resource_types::{IdentityProfileId, OperationId, RecoveryCardId, RecoveryTargetId};

use crate::KeyHostInteraction;

/// Exact approved destination and setup intent. Neither an arbitrary path nor
/// a runtime permission; trusted UI assembly resolves the destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoverySetupRequest {
    pub target: RecoveryTargetId,
    pub operation: OperationId,
    pub profile: IdentityProfileId,
}

/// Confirmation of one exact approved artifact, not independence, continued
/// custody, completed onboarding, file saving or an encrypted backup receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryMaterialReceipt {
    pub request: RecoverySetupRequest,
    pub material: RecoveryMaterialBinding,
    pub card: RecoveryCardId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryMaterialError {
    InteractionRequired,
    WrongTarget,
    Busy,
    Conflict,
    Unavailable,
    UnknownMaterial,
    InvalidMaterial,
    EntropyUnavailable,
    /// Recover and verify the original artifact; never generate a replacement.
    OutcomeUnknown,
}

impl fmt::Display for RecoveryMaterialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for RecoveryMaterialError {}

/// Root material stays inside trusted initialization/recovery assembly. This
/// value has no generic serialization, Clone or Debug implementation.
pub struct RecoveryMaterial {
    receipt: RecoveryMaterialReceipt,
    card: RecoveryCard,
}

impl RecoveryMaterial {
    /// Adapter boundary after the artifact and its durability barriers have
    /// been checked. Construction alone is not proof of those platform effects.
    pub fn from_persisted_card(target: RecoveryTargetId, card: RecoveryCard) -> Self {
        Self {
            receipt: RecoveryMaterialReceipt {
                request: RecoverySetupRequest {
                    target,
                    operation: card.operation(),
                    profile: card.binding().profile,
                },
                material: card.binding(),
                card: card.id(),
            },
            card,
        }
    }

    pub fn receipt(&self) -> RecoveryMaterialReceipt {
        self.receipt
    }

    pub fn card(&self) -> &RecoveryCard {
        &self.card
    }
}

/// Explicit recovery-ceremony IO, not an ordinary repository or a daily key
/// host. The approved artifact can contain readable root material. Never infer
/// independence from the destination label or silently choose a target.
pub trait RecoveryMaterialHost {
    fn target(&self) -> RecoveryTargetId;

    /// Create only for a new explicit setup. Existing or uncertain writes must
    /// reuse the exact original material and request, without fresh entropy.
    fn provision(
        &mut self,
        request: RecoverySetupRequest,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<RecoveryMaterial, RecoveryMaterialError>;

    /// Existing setup/recovery never changes missing material into generation.
    /// Check the exact receipt; an artifact with another valid phrase is not it.
    fn read(
        &mut self,
        receipt: RecoveryMaterialReceipt,
        interaction: KeyHostInteraction,
    ) -> Result<RecoveryMaterial, RecoveryMaterialError>;
}
