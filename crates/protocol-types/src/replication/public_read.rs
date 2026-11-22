use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::{
    AccessDomainId, DomainControlId, EndpointId, FactId, ObjectId, ProtocolProfileId, ResourceId,
    ResourceKind, ResourceRef, SpaceId, UserId,
};

use super::{
    ReplicaDomainControlRequest, ReplicaDomainSealRequest, ReplicaDomainUserControlRequest,
};

const ANCHOR_TAG: &[u8] = b"noosalt-public-read-anchor-v1";

/// Public trust anchor for zero-credential `PublicRead` pull over `PUBLIC_READ_ALPN`.
/// Binds the domain ID, immutable genesis control ID, optional default-domain space,
/// publisher/seed endpoint, and protocol profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicReadAnchorV1 {
    pub domain: AccessDomainId,
    pub domain_genesis: DomainControlId,
    pub space: Option<SpaceId>,
    pub publisher: EndpointId,
    pub profile: ProtocolProfileId,
}

impl WireValue for PublicReadAnchorV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        encoder.bytes(ANCHOR_TAG);
        self.domain.encode(encoder);
        self.domain_genesis.encode(encoder);
        match self.space {
            Some(space) => space.encode(encoder),
            None => encoder.null(),
        }
        self.publisher.encode(encoder);
        self.profile.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        if decoder.bytes()? != ANCHOR_TAG {
            return Err(DecodeError::UnsupportedProfile);
        }
        let domain = AccessDomainId::decode(decoder)?;
        let domain_genesis = DomainControlId::decode(decoder)?;
        let space: Option<SpaceId> = decoder.optional()?;
        if space.is_some_and(|s| s.default_domain() != domain) {
            return Err(DecodeError::InvalidValue);
        }
        let publisher = EndpointId::decode(decoder)?;
        let profile = ProtocolProfileId::decode(decoder)?;
        Ok(Self {
            domain,
            domain_genesis,
            space,
            publisher,
            profile,
        })
    }
}

/// Untrusted read-only queries served strictly for `DomainVisibility::PublicRead`
/// domains over `PUBLIC_READ_ALPN`. Decoding grants no authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicReadRequest {
    DomainControl {
        domain: AccessDomainId,
        request: ReplicaDomainControlRequest,
    },
    DomainUserControl {
        domain: AccessDomainId,
        user: UserId,
        request: ReplicaDomainUserControlRequest,
    },
    DomainSeal {
        domain: AccessDomainId,
        request: ReplicaDomainSealRequest,
    },
    DomainCatalog {
        domain: AccessDomainId,
        after: Option<ResourceId>,
    },
    ResourceInventory {
        target: ResourceRef,
        kind: ResourceKind,
    },
    ResourceFact {
        target: ResourceRef,
        fact: FactId,
    },
    ResourceSealProofs {
        target: ResourceRef,
    },
    BodyObject {
        target: ResourceRef,
        version: FactId,
        object: ObjectId,
    },
}

impl PublicReadRequest {
    pub const MAX_ENCODED_LEN: usize = 4096;
}

impl WireValue for PublicReadRequest {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::DomainControl { domain, request } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                domain.encode(encoder);
                request.encode(encoder);
            }
            Self::DomainUserControl {
                domain,
                user,
                request,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                domain.encode(encoder);
                user.encode(encoder);
                request.encode(encoder);
            }
            Self::DomainSeal { domain, request } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                domain.encode(encoder);
                request.encode(encoder);
            }
            Self::DomainCatalog { domain, after } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                domain.encode(encoder);
                match after {
                    Some(id) => id.encode(encoder),
                    None => encoder.null(),
                }
            }
            Self::ResourceInventory { target, kind } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(4);
                target.encode(encoder);
                kind.encode(encoder);
            }
            Self::ResourceFact { target, fact } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(5);
                target.encode(encoder);
                fact.encode(encoder);
            }
            Self::ResourceSealProofs { target } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(6);
                target.encode(encoder);
            }
            Self::BodyObject {
                target,
                version,
                object,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(7);
                target.encode(encoder);
                version.encode(encoder);
                object.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (4, 0) => Ok(Self::DomainControl {
                domain: AccessDomainId::decode(decoder)?,
                request: ReplicaDomainControlRequest::decode(decoder)?,
            }),
            (5, 1) => Ok(Self::DomainUserControl {
                domain: AccessDomainId::decode(decoder)?,
                user: UserId::decode(decoder)?,
                request: ReplicaDomainUserControlRequest::decode(decoder)?,
            }),
            (4, 2) => Ok(Self::DomainSeal {
                domain: AccessDomainId::decode(decoder)?,
                request: ReplicaDomainSealRequest::decode(decoder)?,
            }),
            (4, 3) => Ok(Self::DomainCatalog {
                domain: AccessDomainId::decode(decoder)?,
                after: decoder.optional()?,
            }),
            (4, 4) => Ok(Self::ResourceInventory {
                target: ResourceRef::decode(decoder)?,
                kind: ResourceKind::decode(decoder)?,
            }),
            (4, 5) => Ok(Self::ResourceFact {
                target: ResourceRef::decode(decoder)?,
                fact: FactId::decode(decoder)?,
            }),
            (3, 6) => Ok(Self::ResourceSealProofs {
                target: ResourceRef::decode(decoder)?,
            }),
            (5, 7) => Ok(Self::BodyObject {
                target: ResourceRef::decode(decoder)?,
                version: FactId::decode(decoder)?,
                object: ObjectId::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UserControlId;

    #[test]
    fn public_read_anchor_and_request_codec_roundtrip_and_guards() {
        let space = SpaceId::from_bytes([1; 32]);
        let domain = space.default_domain();
        let anchor = PublicReadAnchorV1 {
            domain,
            domain_genesis: DomainControlId::from_object_id(ObjectId::from_bytes([2; 32])),
            space: Some(space),
            publisher: EndpointId::from_bytes([3; 32]),
            profile: ProtocolProfileId::from_bytes([4; 32]),
        };
        let bytes = anchor.to_canonical_bytes();
        assert_eq!(
            PublicReadAnchorV1::from_canonical_bytes(&bytes),
            Ok(anchor.clone())
        );
        for cut in 0..bytes.len() {
            assert!(PublicReadAnchorV1::from_canonical_bytes(&bytes[..cut]).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            PublicReadAnchorV1::from_canonical_bytes(&trailing),
            Err(DecodeError::TrailingData)
        );
        let mut bad_version = bytes;
        bad_version[1] = 2;
        assert_eq!(
            PublicReadAnchorV1::from_canonical_bytes(&bad_version),
            Err(DecodeError::UnsupportedProfile)
        );

        let mismatched = PublicReadAnchorV1 {
            domain: AccessDomainId::from_bytes([99; 32]),
            ..anchor
        };
        assert_eq!(
            PublicReadAnchorV1::from_canonical_bytes(&mismatched.to_canonical_bytes()),
            Err(DecodeError::InvalidValue)
        );

        let target = ResourceRef {
            domain,
            resource: ResourceId::from_bytes([5; 32]),
        };
        let requests = [
            PublicReadRequest::DomainControl {
                domain,
                request: ReplicaDomainControlRequest::Head,
            },
            PublicReadRequest::DomainUserControl {
                domain,
                user: UserId::from_bytes([6; 32]),
                request: ReplicaDomainUserControlRequest::Original(UserControlId::from_object_id(
                    ObjectId::from_bytes([7; 32]),
                )),
            },
            PublicReadRequest::DomainSeal {
                domain,
                request: ReplicaDomainSealRequest::Index(DomainControlId::from_object_id(
                    ObjectId::from_bytes([8; 32]),
                )),
            },
            PublicReadRequest::DomainCatalog {
                domain,
                after: Some(target.resource),
            },
            PublicReadRequest::ResourceInventory {
                target,
                kind: ResourceKind::File,
            },
            PublicReadRequest::ResourceFact {
                target,
                fact: FactId::from_object_id(ObjectId::from_bytes([9; 32])),
            },
            PublicReadRequest::ResourceSealProofs { target },
            PublicReadRequest::BodyObject {
                target,
                version: FactId::from_object_id(ObjectId::from_bytes([10; 32])),
                object: ObjectId::from_bytes([11; 32]),
            },
        ];
        for req in requests {
            let encoded = req.to_canonical_bytes();
            assert!(encoded.len() <= PublicReadRequest::MAX_ENCODED_LEN);
            assert_eq!(PublicReadRequest::from_canonical_bytes(&encoded), Ok(req));
            let mut bad_tag = encoded.clone();
            bad_tag[2] = 20;
            assert_eq!(
                PublicReadRequest::from_canonical_bytes(&bad_tag),
                Err(DecodeError::UnsupportedProfile)
            );
            let mut with_tail = encoded;
            with_tail.push(1);
            assert_eq!(
                PublicReadRequest::from_canonical_bytes(&with_tail),
                Err(DecodeError::TrailingData)
            );
        }
    }
}
