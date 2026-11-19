use zeroize::Zeroizing;

use identity_root::RecoveryCard;
use peer_workflows::{
    KeyHostInteraction, RecoveryMaterial, RecoveryMaterialError as Error, RecoveryMaterialHost,
    RecoveryMaterialReceipt, RecoverySetupRequest,
};
use protocol_crypto::{EntropySource, RecoveryMaterialBinding};
use protocol_types::{IdentityProfileId, OperationId, RecoveryCardId, RecoveryTargetId};

const HANDOVER_TARGET_DOMAIN: &[u8] = b"resource-approved-recovery-handover-target-v1";

struct ProvisionedCard {
    binding: RecoveryMaterialBinding,
    card_id: RecoveryCardId,
    operation: OperationId,
    profile: IdentityProfileId,
    card_bytes: Zeroizing<Vec<u8>>,
}

/// In-memory pre-confirmed recovery card handover adapter so initial setup
/// validates and commits only recovery material that the user has already
/// generated, exported/copied, and explicitly confirmed.
pub struct HandoverRecoveryMaterialHost {
    target: RecoveryTargetId,
    provisioned: ProvisionedCard,
}

impl HandoverRecoveryMaterialHost {
    pub fn from_confirmed_bytes(bytes: Zeroizing<Vec<u8>>) -> Result<Self, Error> {
        let card = RecoveryCard::import(&bytes).map_err(|_| Error::InvalidMaterial)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(HANDOVER_TARGET_DOMAIN);
        Ok(Self {
            target: RecoveryTargetId::from_bytes(*hasher.finalize().as_bytes()),
            provisioned: ProvisionedCard {
                binding: card.binding(),
                card_id: card.id(),
                operation: card.operation(),
                profile: card.binding().profile,
                card_bytes: bytes,
            },
        })
    }

    pub fn operation(&self) -> OperationId {
        self.provisioned.operation
    }

    pub fn profile(&self) -> IdentityProfileId {
        self.provisioned.profile
    }

    pub fn binding(&self) -> RecoveryMaterialBinding {
        self.provisioned.binding
    }
}

impl RecoveryMaterialHost for HandoverRecoveryMaterialHost {
    fn target(&self) -> RecoveryTargetId {
        self.target
    }

    fn provision(
        &mut self,
        request: RecoverySetupRequest,
        interaction: KeyHostInteraction,
        _entropy: &mut impl EntropySource,
    ) -> Result<RecoveryMaterial, Error> {
        if interaction != KeyHostInteraction::UserInitiated {
            return Err(Error::InteractionRequired);
        }
        if request.target != self.target {
            return Err(Error::WrongTarget);
        }
        if self.provisioned.operation != request.operation
            || self.provisioned.profile != request.profile
        {
            return Err(Error::Conflict);
        }
        let card = RecoveryCard::import(&self.provisioned.card_bytes)
            .map_err(|_| Error::InvalidMaterial)?;
        Ok(RecoveryMaterial::from_persisted_card(self.target, card))
    }

    fn read(
        &mut self,
        receipt: RecoveryMaterialReceipt,
        interaction: KeyHostInteraction,
    ) -> Result<RecoveryMaterial, Error> {
        if interaction != KeyHostInteraction::UserInitiated {
            return Err(Error::InteractionRequired);
        }
        if receipt.request.target != self.target {
            return Err(Error::WrongTarget);
        }
        if self.provisioned.operation != receipt.request.operation
            || self.provisioned.profile != receipt.request.profile
            || self.provisioned.binding != receipt.material
            || self.provisioned.card_id != receipt.card
        {
            return Err(Error::Conflict);
        }
        let card = RecoveryCard::import(&self.provisioned.card_bytes)
            .map_err(|_| Error::InvalidMaterial)?;
        Ok(RecoveryMaterial::from_persisted_card(self.target, card))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DeterministicEntropy(u8);

    impl EntropySource for DeterministicEntropy {
        fn fill_256_bits(
            &mut self,
            out: &mut [u8; 32],
        ) -> std::result::Result<(), protocol_crypto::EntropyUnavailable> {
            out.fill(self.0);
            self.0 = self.0.wrapping_add(1);
            Ok(())
        }
    }

    #[test]
    fn confirmed_bytes_roundtrip_and_reject_mismatches_or_noninteractive() {
        let mut entropy = DeterministicEntropy(0x41);
        let operation = OperationId::from_bytes([0x11; 32]);
        let profile = IdentityProfileId::from_bytes([0x22; 32]);
        let card = RecoveryCard::generate(operation, profile, &mut entropy).unwrap();
        let expected_binding = card.binding();
        let expected_id = card.id();
        let raw = Zeroizing::new(card.expose_bytes().as_bytes().to_vec());

        let mut host = HandoverRecoveryMaterialHost::from_confirmed_bytes(raw).unwrap();
        assert_eq!(host.operation(), operation);
        assert_eq!(host.profile(), profile);
        assert_eq!(host.binding(), expected_binding);

        let setup = RecoverySetupRequest {
            target: host.target(),
            operation,
            profile,
        };
        assert_eq!(
            host.provision(setup, KeyHostInteraction::NonInteractive, &mut entropy)
                .err(),
            Some(Error::InteractionRequired)
        );
        assert_eq!(
            host.provision(
                RecoverySetupRequest {
                    target: RecoveryTargetId::from_bytes([0xff; 32]),
                    ..setup
                },
                KeyHostInteraction::UserInitiated,
                &mut entropy
            )
            .err(),
            Some(Error::WrongTarget)
        );
        assert_eq!(
            host.provision(
                RecoverySetupRequest {
                    operation: OperationId::from_bytes([0x99; 32]),
                    ..setup
                },
                KeyHostInteraction::UserInitiated,
                &mut entropy
            )
            .err(),
            Some(Error::Conflict)
        );
        assert_eq!(
            host.provision(
                RecoverySetupRequest {
                    profile: IdentityProfileId::from_bytes([0x88; 32]),
                    ..setup
                },
                KeyHostInteraction::UserInitiated,
                &mut entropy
            )
            .err(),
            Some(Error::Conflict)
        );

        let material = host
            .provision(setup, KeyHostInteraction::UserInitiated, &mut entropy)
            .unwrap();
        let receipt = material.receipt();
        assert_eq!(receipt.material, expected_binding);
        assert_eq!(receipt.card, expected_id);

        assert_eq!(
            host.read(receipt, KeyHostInteraction::NonInteractive).err(),
            Some(Error::InteractionRequired)
        );
        assert_eq!(
            host.read(
                RecoveryMaterialReceipt {
                    request: RecoverySetupRequest {
                        target: RecoveryTargetId::from_bytes([0xff; 32]),
                        ..receipt.request
                    },
                    ..receipt
                },
                KeyHostInteraction::UserInitiated
            )
            .err(),
            Some(Error::WrongTarget)
        );
        assert_eq!(
            host.read(
                RecoveryMaterialReceipt {
                    card: RecoveryCardId::from_bytes([0xee; 32]),
                    ..receipt
                },
                KeyHostInteraction::UserInitiated
            )
            .err(),
            Some(Error::Conflict)
        );
        let reread = host
            .read(receipt, KeyHostInteraction::UserInitiated)
            .unwrap();
        assert_eq!(reread.receipt(), receipt);

        assert_eq!(
            HandoverRecoveryMaterialHost::from_confirmed_bytes(Zeroizing::new(
                b"bad-card".to_vec()
            ))
            .err(),
            Some(Error::InvalidMaterial)
        );
    }
}
