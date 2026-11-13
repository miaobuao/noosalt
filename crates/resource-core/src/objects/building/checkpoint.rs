use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};

use super::*;

fn encode_frontier<T: WireValue>(entries: &VecDeque<T>, encoder: &mut Encoder) {
    encoder.array(entries.len() as u64);
    for entry in entries {
        entry.encode(encoder);
    }
}

fn decode_frontier<T: WireValue>(decoder: &mut Decoder<'_>) -> Result<VecDeque<T>, DecodeError> {
    let count = decoder.array_len()?;
    // A full frontier schedules a proposal before another entry is accepted.
    if count >= (MAX_MANIFEST_ENTRIES + MIN_MANIFEST_ENTRIES) as u64 {
        return Err(DecodeError::InvalidValue);
    }
    let mut entries = VecDeque::new();
    for _ in 0..count {
        entries.push_back(T::decode(decoder)?);
    }
    Ok(entries)
}

impl WireValue for PendingBuild {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        encoder.unsigned(self.level as u64);
        encoder.unsigned(u64::from(self.manifest.position == ManifestPosition::Child));
        self.manifest.node.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        let level =
            usize::try_from(decoder.unsigned()?).map_err(|_| DecodeError::IntegerOverflow)?;
        let position = match decoder.unsigned()? {
            0 => ManifestPosition::Root,
            1 => ManifestPosition::Child,
            _ => return Err(DecodeError::InvalidValue),
        };
        Ok(Self {
            level,
            manifest: PendingManifest {
                position,
                node: ManifestNode::decode(decoder)?,
            },
        })
    }
}

impl WireValue for ManifestBuilder {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        encoder.unsigned(self.length);
        encoder.unsigned(u64::from(self.finishing));
        encode_frontier(&self.chunks, encoder);
        encoder.array(self.branches.len() as u64);
        for entries in &self.branches {
            encode_frontier(entries, encoder);
        }
        if let Some(pending) = &self.pending {
            pending.encode(encoder);
        } else {
            encoder.null();
        }
        if let Some(root) = &self.root {
            root.encode(encoder);
        } else {
            encoder.null();
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let length = decoder.unsigned()?;
        let finishing = match decoder.unsigned()? {
            0 => false,
            1 => true,
            _ => return Err(DecodeError::InvalidValue),
        };
        let chunks = decode_frontier(decoder)?;
        let mut branches = Vec::new();
        let mut minimum_span = 1_u64;
        for _ in 0..decoder.array_len()? {
            // Occupancy and the declared u64 byte length bound useful levels;
            // a serialized count never authorizes arbitrary depth/allocation.
            minimum_span = minimum_span
                .checked_mul(MIN_MANIFEST_ENTRIES as u64)
                .filter(|span| *span <= length)
                .ok_or(DecodeError::InvalidValue)?;
            branches.push(decode_frontier(decoder)?);
        }
        let pending = decoder.optional()?;
        let builder = Self {
            domain,
            length,
            finishing,
            chunks,
            branches,
            pending,
            root: decoder.optional()?,
        };
        builder.check_checkpoint()?;
        Ok(builder)
    }
}

impl ManifestBuilder {
    fn check_checkpoint(&self) -> Result<(), DecodeError> {
        let invalid = || DecodeError::InvalidValue;
        let mut total = 0_u64;
        for chunk in &self.chunks {
            if chunk.binding().domain_id != self.domain {
                return Err(invalid());
            }
            total = total
                .checked_add(chunk.binding().plaintext_length)
                .ok_or_else(invalid)?;
        }
        let mut highest = 0;
        for (index, entries) in self.branches.iter().enumerate() {
            if !entries.is_empty() {
                highest = index + 1;
            }
            for descriptor in entries {
                if descriptor.binding().domain_id != self.domain
                    || descriptor.height() != index as u64
                {
                    return Err(invalid());
                }
                descriptor
                    .validate_position(ManifestPosition::Child)
                    .map_err(|_| invalid())?;
                total = total
                    .checked_add(descriptor.content_length())
                    .ok_or_else(invalid)?;
            }
        }
        let queues_empty = total == 0;
        if let Some(pending) = &self.pending {
            if pending.level > self.branches.len() {
                return Err(invalid());
            }
            let (height, length) = pending
                .manifest
                .node
                .summary(self.domain, pending.manifest.position)
                .map_err(|_| invalid())?;
            if height != pending.level as u64 {
                return Err(invalid());
            }
            if pending.manifest.position == ManifestPosition::Root {
                if !self.finishing || !queues_empty {
                    return Err(invalid());
                }
            } else {
                highest = highest.max(pending.level + 1);
            }
            total = total.checked_add(length).ok_or_else(invalid)?;
        }
        if self.chunks.len() < MIN_MANIFEST_ENTRIES && !self.chunks.is_empty() && highest > 0 {
            return Err(invalid());
        }
        for (index, entries) in self.branches.iter().enumerate() {
            if entries.len() < MIN_MANIFEST_ENTRIES && !entries.is_empty() && index + 1 < highest {
                return Err(invalid());
            }
        }
        if let Some(root) = &self.root {
            if !self.finishing
                || !queues_empty
                || self.pending.is_some()
                || root.binding().domain_id != self.domain
            {
                return Err(invalid());
            }
            root.validate_position(ManifestPosition::Root)
                .map_err(|_| invalid())?;
            total = root.content_length();
        } else if self.finishing && self.pending.is_none() {
            return Err(invalid());
        }
        if total != self.length {
            return Err(invalid());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use resource_crypto::{DomainIndexKey, ObjectBinding, ObjectKey};
    use resource_types::ObjectId;
    use resource_types::cipher::CipherKind;
    use zeroize::Zeroizing;

    use super::*;

    fn domain() -> AccessDomainId {
        AccessDomainId::from_bytes([1; 32])
    }

    fn chunk() -> ChunkDescriptor {
        ChunkDescriptor::new(
            ObjectBinding {
                object_id: ObjectId::from_bytes([2; 32]),
                domain_id: domain(),
                kind: CipherKind::DataChunk,
                plaintext_length: 1,
            },
            ObjectKey::from_bytes([3; 32]),
            DomainIndexKey::from_bytes(domain(), [4; 32]).fingerprint(b"x"),
        )
        .unwrap()
    }

    fn proposed() -> ManifestBuilder {
        let mut builder = ManifestBuilder::new(domain());
        for _ in 0..MAX_MANIFEST_ENTRIES + MIN_MANIFEST_ENTRIES {
            builder.push_chunk(chunk()).unwrap();
        }
        builder
    }

    fn rejected(builder: &ManifestBuilder) {
        assert!(
            ManifestBuilder::from_canonical_bytes(&Zeroizing::new(builder.to_canonical_bytes()))
                .is_err()
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn builder_checkpoint_rejects_inconsistent_progress_roles_domains_and_unbounded_frontiers() {
        let initial = ManifestBuilder::new(domain());
        let bytes = Zeroizing::new(initial.to_canonical_bytes());
        let mut expected = vec![0x88, 1, 0x58, 0x20];
        expected.extend_from_slice(domain().as_bytes());
        expected.extend_from_slice(&[0, 0, 0x80, 0x80, 0xf6, 0xf6]);
        assert_eq!(*bytes, expected);
        for end in 0..bytes.len() {
            assert!(ManifestBuilder::from_canonical_bytes(&bytes[..end]).is_err());
        }
        let mut unknown = Zeroizing::new(bytes.to_vec());
        unknown[1] = 2;
        assert!(ManifestBuilder::from_canonical_bytes(&unknown).is_err());
        let mut trailing = Zeroizing::new(bytes.to_vec());
        trailing.push(0);
        assert!(ManifestBuilder::from_canonical_bytes(&trailing).is_err());

        let mut builder = ManifestBuilder::new(domain());
        builder.length = 1;
        rejected(&builder);
        builder.length = 0;
        builder.finishing = true;
        rejected(&builder);
        builder.finishing = false;
        builder.branches.push(VecDeque::new());
        rejected(&builder);

        let mut builder = ManifestBuilder::new(domain());
        builder.push_chunk(chunk()).unwrap();
        builder.domain = AccessDomainId::from_bytes([5; 32]);
        rejected(&builder);
        builder.domain = domain();
        for _ in 1..MAX_MANIFEST_ENTRIES + MIN_MANIFEST_ENTRIES {
            builder.chunks.push_back(chunk());
            builder.length += 1;
        }
        rejected(&builder);

        let mut builder = proposed();
        builder.pending.as_mut().unwrap().level = usize::MAX;
        rejected(&builder);
        let mut builder = proposed();
        builder.pending.as_mut().unwrap().manifest.position = ManifestPosition::Root;
        rejected(&builder);
        let mut builder = proposed();
        builder.branches.push(VecDeque::new());
        builder.pending.as_mut().unwrap().level = 1;
        rejected(&builder);
        let mut builder = proposed();
        builder.chunks.pop_back();
        builder.length -= 1;
        rejected(&builder);
        let mut builder = proposed();
        builder.finishing = true;
        builder.pending = None;
        builder.length = builder.chunks.len() as u64;
        rejected(&builder);

        let mut builder = ManifestBuilder::new(domain());
        builder.finishing = true;
        builder.root = Some(
            ManifestDescriptor::new(
                ObjectBinding {
                    object_id: ObjectId::from_bytes([6; 32]),
                    domain_id: domain(),
                    kind: CipherKind::ManifestBranch,
                    plaintext_length: 3,
                },
                ObjectKey::from_bytes([7; 32]),
                0,
                0,
            )
            .unwrap(),
        );
        assert!(
            ManifestBuilder::from_canonical_bytes(&Zeroizing::new(builder.to_canonical_bytes()))
                .is_ok()
        );
        builder.chunks.push_back(chunk());
        builder.length = 1;
        rejected(&builder);

        for (child_domain, height, length) in [
            (AccessDomainId::from_bytes([8; 32]), 0, 64),
            (domain(), 1, 4096),
            (domain(), 0, u64::MAX),
        ] {
            let mut builder = ManifestBuilder::new(domain());
            for _ in 0..MIN_MANIFEST_ENTRIES {
                builder.push_chunk(chunk()).unwrap();
            }
            let descriptor = ManifestDescriptor::new(
                ObjectBinding {
                    object_id: ObjectId::from_bytes([9; 32]),
                    domain_id: child_domain,
                    kind: CipherKind::ManifestBranch,
                    plaintext_length: 3,
                },
                ObjectKey::from_bytes([10; 32]),
                height,
                length,
            )
            .unwrap();
            builder.branches.push(VecDeque::from([descriptor]));
            builder.length = length.saturating_add(MIN_MANIFEST_ENTRIES as u64);
            rejected(&builder);
        }

        // Huge declared counts fail before iterating or allocating their body.
        for huge_branches in [false, true] {
            let mut encoder = Encoder::default();
            encoder.array(8);
            SchemaVersion.encode(&mut encoder);
            domain().encode(&mut encoder);
            encoder.unsigned(0);
            encoder.unsigned(0);
            encoder.array(if huge_branches { 0 } else { u64::MAX });
            if huge_branches {
                encoder.array(u64::MAX);
            }
            assert!(ManifestBuilder::from_canonical_bytes(&encoder.into_bytes()).is_err());
        }
    }
}
