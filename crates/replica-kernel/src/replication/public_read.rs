use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::seal::ResourceSealProof;
use protocol_types::{CanonicalSet, DomainControlId, FactId};

use super::{
    ReplicaDomainCatalogResponse, ReplicaDomainControlResponse, ReplicaDomainSealResponse,
    ReplicaDomainUserControlResponse,
};
use crate::files::SignedResourceFact;

/// Unverified read-only response served strictly for `DomainVisibility::PublicRead`
/// domains over `PUBLIC_READ_ALPN`. Decoding grants no authority or trust.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PublicReadResponse {
    Unavailable,
    DomainControl(ReplicaDomainControlResponse),
    DomainUserControl(ReplicaDomainUserControlResponse),
    DomainSeal(ReplicaDomainSealResponse),
    DomainCatalog(ReplicaDomainCatalogResponse),
    ResourceInventory(CanonicalSet<FactId>),
    ResourceFact(Box<SignedResourceFact>),
    ResourceSealProofs(Vec<(DomainControlId, ResourceSealProof)>),
    BodyObject(Box<CipherObjectV1>),
}

impl WireValue for PublicReadResponse {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self {
            Self::Unavailable => {
                encoder.unsigned(0);
                encoder.null();
            }
            Self::DomainControl(resp) => {
                encoder.unsigned(1);
                resp.encode(encoder);
            }
            Self::DomainUserControl(resp) => {
                encoder.unsigned(2);
                resp.encode(encoder);
            }
            Self::DomainSeal(resp) => {
                encoder.unsigned(3);
                resp.encode(encoder);
            }
            Self::DomainCatalog(resp) => {
                encoder.unsigned(4);
                resp.encode(encoder);
            }
            Self::ResourceInventory(facts) => {
                encoder.unsigned(5);
                facts.encode(encoder);
            }
            Self::ResourceFact(fact) => {
                encoder.unsigned(6);
                fact.encode(encoder);
            }
            Self::ResourceSealProofs(proofs) => {
                encoder.unsigned(7);
                encoder.array(proofs.len() as u64);
                for (control, proof) in proofs {
                    encoder.array(2);
                    control.encode(encoder);
                    proof.encode(encoder);
                }
            }
            Self::BodyObject(object) => {
                encoder.unsigned(8);
                object.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => {
                decoder.null()?;
                Ok(Self::Unavailable)
            }
            1 => Ok(Self::DomainControl(ReplicaDomainControlResponse::decode(
                decoder,
            )?)),
            2 => Ok(Self::DomainUserControl(
                ReplicaDomainUserControlResponse::decode(decoder)?,
            )),
            3 => Ok(Self::DomainSeal(ReplicaDomainSealResponse::decode(
                decoder,
            )?)),
            4 => Ok(Self::DomainCatalog(ReplicaDomainCatalogResponse::decode(
                decoder,
            )?)),
            5 => Ok(Self::ResourceInventory(CanonicalSet::decode(decoder)?)),
            6 => Ok(Self::ResourceFact(Box::new(SignedResourceFact::decode(
                decoder,
            )?))),
            7 => {
                let len = decoder.array_len()?;
                let mut proofs = Vec::new();
                for _ in 0..len {
                    decoder.array(2)?;
                    proofs.push((
                        DomainControlId::decode(decoder)?,
                        ResourceSealProof::decode(decoder)?,
                    ));
                }
                Ok(Self::ResourceSealProofs(proofs))
            }
            8 => Ok(Self::BodyObject(Box::new(CipherObjectV1::decode(decoder)?))),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
