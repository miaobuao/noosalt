use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::{AccessDomainId, DomainControlId, ResourceId, ResourceKind};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct UserDomainAnchor {
    pub domain: AccessDomainId,
    pub genesis: DomainControlId,
}

impl WireValue for UserDomainAnchor {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.genesis.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            domain: AccessDomainId::decode(decoder)?,
            genesis: DomainControlId::decode(decoder)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicaUserCatalogRequest {
    Page { after: Option<AccessDomainId> },
}

impl ReplicaUserCatalogRequest {
    pub const MAX_ENCODED_LEN: usize = 64;
}

impl WireValue for ReplicaUserCatalogRequest {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Page { after: None } => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
            }
            Self::Page { after: Some(after) } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                after.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 if len == 2 => Ok(Self::Page { after: None }),
            1 if len == 3 => Ok(Self::Page {
                after: Some(AccessDomainId::decode(decoder)?),
            }),
            0 | 1 => Err(DecodeError::UnexpectedType),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplicaUserCatalogResponse {
    pub domains: Vec<UserDomainAnchor>,
    pub has_more: bool,
}

impl ReplicaUserCatalogResponse {
    pub const PAGE_LIMIT: usize = 2048;
    pub const MAX_ENCODED_LEN: usize = 256 * 1024;
}

impl WireValue for ReplicaUserCatalogResponse {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.array(self.domains.len() as u64);
        for anchor in &self.domains {
            anchor.encode(encoder);
        }
        encoder.boolean(self.has_more);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let len = decoder.array_len()?;
        let mut domains = Vec::new();
        for _ in 0..len {
            let anchor = UserDomainAnchor::decode(decoder)?;
            if domains
                .last()
                .is_some_and(|prev: &UserDomainAnchor| prev.domain >= anchor.domain)
            {
                return Err(DecodeError::NonCanonical);
            }
            domains.push(anchor);
        }
        let has_more = decoder.boolean()?;
        if has_more && domains.is_empty() {
            return Err(DecodeError::NonCanonical);
        }
        Ok(Self { domains, has_more })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DisclosedResourceEntry {
    pub resource: ResourceId,
    pub kind: ResourceKind,
}

impl WireValue for DisclosedResourceEntry {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.resource.encode(encoder);
        self.kind.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            resource: ResourceId::decode(decoder)?,
            kind: ResourceKind::decode(decoder)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicaDomainCatalogRequest {
    Page { after: Option<ResourceId> },
}

impl ReplicaDomainCatalogRequest {
    pub const MAX_ENCODED_LEN: usize = 64;
}

impl WireValue for ReplicaDomainCatalogRequest {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Page { after: None } => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
            }
            Self::Page { after: Some(after) } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                after.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 if len == 2 => Ok(Self::Page { after: None }),
            1 if len == 3 => Ok(Self::Page {
                after: Some(ResourceId::decode(decoder)?),
            }),
            0 | 1 => Err(DecodeError::UnexpectedType),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplicaDomainCatalogResponse {
    pub resources: Vec<DisclosedResourceEntry>,
    pub has_more: bool,
}

impl ReplicaDomainCatalogResponse {
    pub const PAGE_LIMIT: usize = 4096;
    pub const MAX_ENCODED_LEN: usize = 256 * 1024;
}

impl WireValue for ReplicaDomainCatalogResponse {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.array(self.resources.len() as u64);
        for entry in &self.resources {
            entry.encode(encoder);
        }
        encoder.boolean(self.has_more);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let len = decoder.array_len()?;
        let mut resources = Vec::new();
        for _ in 0..len {
            let entry = DisclosedResourceEntry::decode(decoder)?;
            if resources
                .last()
                .is_some_and(|prev: &DisclosedResourceEntry| prev.resource >= entry.resource)
            {
                return Err(DecodeError::NonCanonical);
            }
            resources.push(entry);
        }
        let has_more = decoder.boolean()?;
        if has_more && resources.is_empty() {
            return Err(DecodeError::NonCanonical);
        }
        Ok(Self {
            resources,
            has_more,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paginated_catalog_codecs_keep_schema_v1_and_reject_empty_has_more() {
        let dom = AccessDomainId::from_bytes([7; 32]);
        let res = ResourceId::from_bytes([9; 32]);
        for req in [
            ReplicaUserCatalogRequest::Page { after: None },
            ReplicaUserCatalogRequest::Page { after: Some(dom) },
        ] {
            let bytes = req.to_canonical_bytes();
            assert!(bytes.len() <= ReplicaUserCatalogRequest::MAX_ENCODED_LEN);
            assert_eq!(
                ReplicaUserCatalogRequest::from_canonical_bytes(&bytes),
                Ok(req)
            );
        }
        for req in [
            ReplicaDomainCatalogRequest::Page { after: None },
            ReplicaDomainCatalogRequest::Page { after: Some(res) },
        ] {
            let bytes = req.to_canonical_bytes();
            assert!(bytes.len() <= ReplicaDomainCatalogRequest::MAX_ENCODED_LEN);
            assert_eq!(
                ReplicaDomainCatalogRequest::from_canonical_bytes(&bytes),
                Ok(req)
            );
        }

        let empty_more_user = ReplicaUserCatalogResponse {
            domains: Vec::new(),
            has_more: true,
        }
        .to_canonical_bytes();
        assert_eq!(
            ReplicaUserCatalogResponse::from_canonical_bytes(&empty_more_user),
            Err(DecodeError::NonCanonical)
        );
        let empty_more_dom = ReplicaDomainCatalogResponse {
            resources: Vec::new(),
            has_more: true,
        }
        .to_canonical_bytes();
        assert_eq!(
            ReplicaDomainCatalogResponse::from_canonical_bytes(&empty_more_dom),
            Err(DecodeError::NonCanonical)
        );
    }
}
