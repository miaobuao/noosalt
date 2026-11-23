use std::collections::BTreeMap;

use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::seal::{HistorySealIndex, ResourceSealProof};
use protocol_types::{AccessDomainId, DomainControlId, ObjectId, ResourceId};
use replica_kernel::ControlEvidence;
use replica_kernel::files::SignedResourceFact;

pub const PUBLIC_READ_MIRROR_MAGIC: &[u8] = b"noosalt-public-read-mirror-v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicReadMirrorManifestV1 {
    pub domain: AccessDomainId,
    pub domain_genesis: DomainControlId,
    pub domain_control_head: DomainControlId,
    pub seal_control: Option<DomainControlId>,
    pub seal_root_hash: Option<[u8; 32]>,
    pub resource_count: u64,
    pub fact_count: u64,
    pub body_object_ids: Vec<ObjectId>,
}

impl WireValue for PublicReadMirrorManifestV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(10);
        SchemaVersion.encode(encoder);
        encoder.bytes(PUBLIC_READ_MIRROR_MAGIC);
        self.domain.encode(encoder);
        self.domain_genesis.encode(encoder);
        self.domain_control_head.encode(encoder);
        match self.seal_control {
            Some(control) => control.encode(encoder),
            None => encoder.null(),
        }
        match self.seal_root_hash {
            Some(root) => encoder.bytes(&root),
            None => encoder.null(),
        }
        encoder.unsigned(self.resource_count);
        encoder.unsigned(self.fact_count);
        encoder.array(self.body_object_ids.len() as u64);
        for id in &self.body_object_ids {
            id.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(10)?;
        SchemaVersion::decode(decoder)?;
        if decoder.bytes()? != PUBLIC_READ_MIRROR_MAGIC {
            return Err(DecodeError::UnsupportedProfile);
        }
        let domain = AccessDomainId::decode(decoder)?;
        let domain_genesis = DomainControlId::decode(decoder)?;
        let domain_control_head = DomainControlId::decode(decoder)?;
        let seal_control: Option<DomainControlId> = decoder.optional()?;
        let seal_root_hash: Option<[u8; 32]> = if seal_control.is_some() {
            Some(decoder.fixed_bytes()?)
        } else {
            decoder.null()?;
            None
        };
        let resource_count = decoder.unsigned()?;
        let fact_count = decoder.unsigned()?;
        let mut prev: Option<ObjectId> = None;
        let body_object_ids = decoder.decode_vec(|decoder| {
            let id = ObjectId::decode(decoder)?;
            if prev.is_some_and(|p| p >= id) {
                return Err(DecodeError::NonCanonical);
            }
            prev = Some(id);
            Ok(id)
        })?;
        Ok(Self {
            domain,
            domain_genesis,
            domain_control_head,
            seal_control,
            seal_root_hash,
            resource_count,
            fact_count,
            body_object_ids,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicReadMirrorBundleV1 {
    pub manifest: PublicReadMirrorManifestV1,
    pub domain_controls: Vec<ControlEvidence>,
    pub user_controls: Vec<ControlEvidence>,
    pub seal_index: Option<HistorySealIndex>,
    pub seal_facts: Vec<(DomainControlId, SignedResourceFact)>,
    pub facts: Vec<SignedResourceFact>,
    pub seal_proofs: Vec<(ResourceId, DomainControlId, ResourceSealProof)>,
    pub body_objects: Vec<CipherObjectV1>,
    pub extra_seal_indexes: Vec<(DomainControlId, HistorySealIndex)>,
}

impl PublicReadMirrorBundleV1 {
    pub fn validate_objects(&self) -> Result<(), DecodeError> {
        if self.body_objects.len() != self.manifest.body_object_ids.len() {
            return Err(DecodeError::InvalidValue);
        }
        let mut seen = BTreeMap::new();
        for (expected_id, object) in self.manifest.body_object_ids.iter().zip(&self.body_objects) {
            object.validate().map_err(|_| DecodeError::InvalidValue)?;
            let actual = ObjectId::for_stored_object(&object.to_canonical_bytes());
            if actual != *expected_id {
                return Err(DecodeError::InvalidValue);
            }
            if seen.insert(*expected_id, ()).is_some() {
                return Err(DecodeError::NonCanonical);
            }
        }
        Ok(())
    }
}

impl WireValue for PublicReadMirrorBundleV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(if self.extra_seal_indexes.is_empty() {
            9
        } else {
            10
        });
        SchemaVersion.encode(encoder);
        self.manifest.encode(encoder);
        encoder.array(self.domain_controls.len() as u64);
        for item in &self.domain_controls {
            item.encode(encoder);
        }
        encoder.array(self.user_controls.len() as u64);
        for item in &self.user_controls {
            item.encode(encoder);
        }
        match &self.seal_index {
            Some(index) => index.encode(encoder),
            None => encoder.null(),
        }
        encoder.array(self.seal_facts.len() as u64);
        for (control, fact) in &self.seal_facts {
            encoder.array(2);
            control.encode(encoder);
            fact.encode(encoder);
        }
        encoder.array(self.facts.len() as u64);
        for fact in &self.facts {
            fact.encode(encoder);
        }
        encoder.array(self.seal_proofs.len() as u64);
        for (resource, control, proof) in &self.seal_proofs {
            encoder.array(3);
            resource.encode(encoder);
            control.encode(encoder);
            proof.encode(encoder);
        }
        encoder.array(self.body_objects.len() as u64);
        for obj in &self.body_objects {
            obj.encode(encoder);
        }
        if !self.extra_seal_indexes.is_empty() {
            encoder.array(self.extra_seal_indexes.len() as u64);
            for (control, index) in &self.extra_seal_indexes {
                encoder.array(2);
                control.encode(encoder);
                index.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        if !matches!(len, 9 | 10) {
            return Err(DecodeError::UnsupportedProfile);
        }
        SchemaVersion::decode(decoder)?;
        let manifest = PublicReadMirrorManifestV1::decode(decoder)?;

        let domain_controls = decoder.decode_vec(ControlEvidence::decode)?;
        let user_controls = decoder.decode_vec(ControlEvidence::decode)?;

        let seal_index: Option<HistorySealIndex> = decoder.optional()?;

        let seal_facts = decoder.decode_vec(|decoder| {
            decoder.array(2)?;
            Ok((
                DomainControlId::decode(decoder)?,
                SignedResourceFact::decode(decoder)?,
            ))
        })?;

        let facts = decoder.decode_vec(SignedResourceFact::decode)?;

        let seal_proofs = decoder.decode_vec(|decoder| {
            decoder.array(3)?;
            Ok((
                ResourceId::decode(decoder)?,
                DomainControlId::decode(decoder)?,
                ResourceSealProof::decode(decoder)?,
            ))
        })?;

        let body_objects = decoder.decode_vec(CipherObjectV1::decode)?;

        let extra_seal_indexes = if len == 10 {
            let extra = decoder.decode_vec(|decoder| {
                decoder.array(2)?;
                Ok((
                    DomainControlId::decode(decoder)?,
                    HistorySealIndex::decode(decoder)?,
                ))
            })?;
            if extra.is_empty() {
                return Err(DecodeError::NonCanonical);
            }
            extra
        } else {
            Vec::new()
        };

        let bundle = Self {
            manifest,
            domain_controls,
            user_controls,
            seal_index,
            seal_facts,
            facts,
            seal_proofs,
            body_objects,
            extra_seal_indexes,
        };
        bundle.validate_objects()?;
        Ok(bundle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CRAFTED_GIANT_ARRAY_LENS: [u64; 3] = [u64::MAX, 1_000_000_000, (1_u64 << 32) + 1];

    fn empty_manifest() -> PublicReadMirrorManifestV1 {
        PublicReadMirrorManifestV1 {
            domain: AccessDomainId::from_bytes([0x11; 32]),
            domain_genesis: DomainControlId::from_object_id(ObjectId::from_bytes([0x22; 32])),
            domain_control_head: DomainControlId::from_object_id(ObjectId::from_bytes([0x33; 32])),
            seal_control: None,
            seal_root_hash: None,
            resource_count: 0,
            fact_count: 0,
            body_object_ids: Vec::new(),
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn mirror_manifest_decode_rejects_giant_array_lengths_without_oom() {
        let mut prefix = empty_manifest().to_canonical_bytes();
        assert_eq!(prefix.pop(), Some(0x80)); // empty body_object_ids array

        for declared_len in CRAFTED_GIANT_ARRAY_LENS {
            let mut tail = Encoder::default();
            tail.array(declared_len);
            let mut crafted = prefix.clone();
            crafted.extend_from_slice(&tail.into_bytes());
            assert_eq!(
                PublicReadMirrorManifestV1::from_canonical_bytes(&crafted),
                Err(DecodeError::Truncated)
            );
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn mirror_bundle_decode_rejects_giant_array_lengths_without_oom() {
        let manifest = empty_manifest();

        for declared_len in CRAFTED_GIANT_ARRAY_LENS {
            // Craft giant domain_controls array length.
            let mut enc = Encoder::default();
            enc.array(9);
            SchemaVersion.encode(&mut enc);
            manifest.encode(&mut enc);
            enc.array(declared_len);
            assert_eq!(
                PublicReadMirrorBundleV1::from_canonical_bytes(&enc.into_bytes()),
                Err(DecodeError::Truncated)
            );

            // Craft giant extra_seal_indexes array length on 10-element bundle.
            let mut enc = Encoder::default();
            enc.array(10);
            SchemaVersion.encode(&mut enc);
            manifest.encode(&mut enc);
            enc.array(0); // domain_controls
            enc.array(0); // user_controls
            enc.null(); // seal_index
            enc.array(0); // seal_facts
            enc.array(0); // facts
            enc.array(0); // seal_proofs
            enc.array(0); // body_objects
            enc.array(declared_len); // extra_seal_indexes
            assert_eq!(
                PublicReadMirrorBundleV1::from_canonical_bytes(&enc.into_bytes()),
                Err(DecodeError::Truncated)
            );
        }
    }
}
