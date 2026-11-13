use std::collections::BTreeMap;

use resource_crypto::{DomainIndexKey, EntropySource, EntropyUnavailable, ObjectKey};
use resource_types::ObjectId;
use zeroize::Zeroizing;

use super::*;
use crate::objects::{seal_chunk, seal_manifest};

struct Entropy(u8);

impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(self.0);
        self.0 += 1;
        Ok(())
    }
}

fn copy<T: WireValue>(value: &T) -> T {
    T::from_canonical_bytes(&Zeroizing::new(value.to_canonical_bytes())).unwrap()
}

fn descriptor(
    original: &ManifestDescriptor,
    domain: AccessDomainId,
    height: u64,
    length: u64,
) -> ManifestDescriptor {
    let mut binding = original.binding();
    binding.domain_id = domain;
    ManifestDescriptor::new(
        binding,
        ObjectKey::from_bytes(*original.key().expose_secret()),
        height,
        length,
    )
    .unwrap()
}

fn fixture() -> (ManifestSplit, BTreeMap<ObjectId, CipherObjectV1>, Entropy) {
    let domain = AccessDomainId::from_bytes([1; 32]);
    let mut entropy = Entropy(10);
    let chunk = seal_chunk(
        &DomainIndexKey::from_bytes(domain, [2; 32]),
        b"x",
        &mut entropy,
    )
    .unwrap();
    let mut objects = BTreeMap::from([(chunk.object.id(), chunk.object)]);
    let mut child = seal_manifest(
        domain,
        &ManifestNode::Leaf((0..128).map(|_| copy(&chunk.descriptor)).collect()),
        ManifestPosition::Child,
        &mut entropy,
    )
    .unwrap();
    objects.insert(child.object.id(), child.object);
    for (count, position) in [(128, ManifestPosition::Child), (3, ManifestPosition::Root)] {
        child = seal_manifest(
            domain,
            &ManifestNode::Branch((0..count).map(|_| copy(&child.descriptor)).collect()),
            position,
            &mut entropy,
        )
        .unwrap();
        objects.insert(child.object.id(), child.object);
    }
    (
        ManifestSplit::new(child.descriptor, 129).unwrap(),
        objects,
        entropy,
    )
}

fn rejected(split: &ManifestSplit) {
    assert!(
        ManifestSplit::from_canonical_bytes(&Zeroizing::new(split.to_canonical_bytes())).is_err()
    );
}

fn reject_change(split: &ManifestSplit, change: impl FnOnce(&mut ManifestSplit)) {
    let mut changed = copy(split);
    change(&mut changed);
    rejected(&changed);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn split_checkpoints_bind_original_height_child_roles_and_exact_side_spans() {
    let (mut split, objects, _) = fixture();
    let restored: ManifestSplit = copy(&split);
    let ManifestInput::Root(reading) = &restored.reading.as_ref().unwrap().input else {
        unreachable!()
    };
    assert!(Arc::ptr_eq(reading, restored.source()));
    reject_change(&split, |bad| {
        bad.source = Arc::new(descriptor(
            bad.source(),
            bad.domain(),
            u64::MAX,
            bad.content_length(),
        ));
    });
    reject_change(&split, |bad| {
        bad.parts = Some(Parts {
            left: Part::Ready(Arc::clone(bad.source())),
            right: Part::Ready(Arc::clone(bad.source())),
        });
    });
    split
        .supply(&objects[&split.next_object().unwrap().object_id])
        .unwrap();
    assert_eq!(split.frames.len(), 1);
    reject_change(&split, |bad| {
        let input = &mut bad.reading.as_mut().unwrap().input;
        let ManifestInput::Child(child) = input else {
            unreachable!()
        };
        *input = ManifestInput::Root(Arc::new(copy(child)));
    });
    reject_change(&split, |bad| {
        bad.frames.clear();
    });
    reject_change(&split, |bad| {
        let frame = &mut bad.frames[0];
        std::mem::swap(&mut frame.before, &mut frame.after);
    });
    for wrong_height in [false, true] {
        reject_change(&split, |bad| {
            let ManifestInput::Child(child) = &mut bad.reading.as_mut().unwrap().input else {
                unreachable!()
            };
            *child = descriptor(
                child,
                if wrong_height {
                    child.binding().domain_id
                } else {
                    AccessDomainId::from_bytes([99; 32])
                },
                child.height() - u64::from(wrong_height),
                child.content_length(),
            );
        });
    }
    split
        .supply(&objects[&split.next_object().unwrap().object_id])
        .unwrap();
    assert_eq!(split.frames.len(), 2);
    reject_change(&split, |bad| {
        bad.frames[1].after.truncate(MIN_MANIFEST_ENTRIES - 3);
        // Keep both side spans exact so occupancy, not merely a length
        // mismatch, rejects this supposedly non-root parent.
        bad.source = Arc::new(descriptor(
            bad.source(),
            bad.domain(),
            2,
            bad.content_length() - 65 * 128,
        ));
    });
    reject_change(&split, |bad| {
        let child = &mut bad.frames[0].after[0];
        *child = descriptor(child, child.binding().domain_id, 0, child.content_length());
    });
    reject_change(&split, |bad| {
        bad.offset += 1;
    });
    reject_change(&split, |bad| {
        bad.reading.as_mut().unwrap().offset = 0;
    });
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn split_checkpoints_reject_attachment_direction_role_and_join_state_drift() {
    let (mut split, mut objects, mut entropy) = fixture();
    let mut promotion = false;
    let mut pending_attachment = false;
    let mut left_join = false;
    let mut right_join = false;
    let mut partial_batch = false;
    let mut last_child_height = None;
    let mut completed = false;
    loop {
        split = copy(&split);
        if let Some(parts) = &split.parts {
            if let Part::Pending { .. } = &parts.left {
                reject_change(&split, |bad| {
                    let parts = bad.parts.as_mut().unwrap();
                    std::mem::swap(&mut parts.left, &mut parts.right);
                });
                reject_change(&split, |bad| {
                    bad.parts.as_mut().unwrap().left = Part::Ready(Arc::clone(&bad.source));
                });
                if let Part::Pending { manifest, .. } = &parts.left
                    && matches!(manifest.node, ManifestNode::Leaf(_))
                {
                    reject_change(&split, |bad| {
                        let parts = bad.parts.as_mut().unwrap();
                        let Part::Pending { manifest: left, .. } = &mut parts.left else {
                            unreachable!()
                        };
                        let ManifestNode::Leaf(mut chunks) =
                            std::mem::replace(&mut left.node, ManifestNode::EmptyRoot)
                        else {
                            unreachable!()
                        };
                        let Part::Pending {
                            manifest: right, ..
                        } = &mut parts.right
                        else {
                            unreachable!()
                        };
                        let ManifestNode::Leaf(right) = &mut right.node else {
                            unreachable!()
                        };
                        bad.offset -= chunks
                            .iter()
                            .map(|chunk| chunk.binding().plaintext_length)
                            .sum::<u64>();
                        chunks.append(right);
                        *right = chunks;
                    });
                }
            }
            match parts.active() {
                Some(Part::Promoting { .. }) => {
                    promotion = true;
                    reject_change(&split, |bad| {
                        let Part::Promoting { attachment, .. } =
                            bad.parts.as_mut().unwrap().active_mut().unwrap()
                        else {
                            unreachable!()
                        };
                        attachment.as_mut().unwrap().prefix = false;
                    });
                    reject_change(&split, |bad| {
                        let Part::Promoting {
                            descriptor: child, ..
                        } = bad.parts.as_mut().unwrap().active_mut().unwrap()
                        else {
                            unreachable!()
                        };
                        *child =
                            descriptor(child, child.binding().domain_id, 1, child.content_length());
                    });
                }
                Some(Part::Pending {
                    attachment: Some(_),
                    ..
                }) => {
                    pending_attachment = true;
                    reject_change(&split, |bad| {
                        let Part::Pending { attachment, .. } =
                            bad.parts.as_mut().unwrap().active_mut().unwrap()
                        else {
                            unreachable!()
                        };
                        attachment.as_mut().unwrap().prefix = !attachment.as_ref().unwrap().prefix;
                    });
                    reject_change(&split, |bad| {
                        let height = bad.source.height() - bad.frames.len() as u64;
                        let Part::Pending { attachment, .. } =
                            bad.parts.as_mut().unwrap().active_mut().unwrap()
                        else {
                            unreachable!()
                        };
                        let edge = &mut attachment.as_mut().unwrap().edge;
                        *edge = Arc::new(descriptor(
                            edge,
                            edge.binding().domain_id,
                            height,
                            edge.content_length(),
                        ));
                    });
                }
                Some(Part::Joining(joining)) => {
                    let is_left = matches!(parts.left, Part::Joining(_));
                    left_join |= is_left;
                    right_join |= !is_left;
                    if let Some(pending) = joining.pending_manifest()
                        && pending.position() == ManifestPosition::Child
                    {
                        let height = pending
                            .node()
                            .summary(split.domain(), pending.position())
                            .unwrap()
                            .0;
                        partial_batch |= last_child_height == Some(height);
                        last_child_height = Some(height);
                    } else {
                        last_child_height = None;
                    }
                    reject_change(&split, |bad| {
                        let source = Arc::clone(bad.source());
                        let Part::Joining(joining) =
                            bad.parts.as_mut().unwrap().active_mut().unwrap()
                        else {
                            unreachable!()
                        };
                        **joining = ManifestConcat::new(Arc::clone(&source), source).unwrap();
                    });
                    if is_left {
                        reject_change(&split, |bad| {
                            let parts = bad.parts.as_mut().unwrap();
                            std::mem::swap(&mut parts.left, &mut parts.right);
                        });
                    }
                }
                None => {
                    completed = true;
                    reject_change(&split, |bad| {
                        let parts = bad.parts.as_mut().unwrap();
                        std::mem::swap(&mut parts.left, &mut parts.right);
                    });
                }
                _ => {}
            }
        }
        if let Some(binding) = split.next_object() {
            split.supply(&objects[&binding.object_id]).unwrap();
        } else if let Some(pending) = split.pending_manifest() {
            let sealed = seal_manifest(
                split.domain(),
                pending.node(),
                pending.position(),
                &mut entropy,
            )
            .unwrap();
            objects.insert(sealed.object.id(), sealed.object.clone());
            split.accept_manifest(sealed).unwrap();
        } else {
            break;
        }
    }
    assert!(
        promotion && pending_attachment && left_join && right_join && partial_batch && completed
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn split_checkpoint_envelopes_reject_offsets_modes_and_unbounded_paths_before_frame_bodies() {
    use resource_crypto::ObjectBinding;
    use resource_types::cipher::CipherKind;

    let source = Arc::new(
        ManifestDescriptor::new(
            ObjectBinding {
                object_id: ObjectId::from_bytes([1; 32]),
                domain_id: AccessDomainId::from_bytes([2; 32]),
                kind: CipherKind::ManifestBranch,
                plaintext_length: 3,
            },
            ObjectKey::from_bytes([3; 32]),
            0,
            0,
        )
        .unwrap(),
    );
    let mut split = ManifestSplit::new(source, 0).unwrap();
    let bytes = Zeroizing::new(split.to_canonical_bytes());
    for end in 0..bytes.len() {
        assert!(ManifestSplit::from_canonical_bytes(&bytes[..end]).is_err());
    }
    for (offset, value) in [(0, 0x85), (1, 2)] {
        let mut bad = Zeroizing::new(bytes.to_vec());
        bad[offset] = value;
        assert!(ManifestSplit::from_canonical_bytes(&bad).is_err());
    }
    for bytes in [&[0x82, 2, 0][..], &[0x83, 0][..]] {
        assert!(ReadCheckpoint::from_canonical_bytes(bytes).is_err());
    }
    for bytes in [&[0x82, 4][..], &[0x83, 0][..]] {
        assert!(Part::from_canonical_bytes(bytes).is_err());
    }
    assert!(Attachment::from_canonical_bytes(&[0x82, 2]).is_err());
    let mut trailing = Zeroizing::new(bytes.to_vec());
    trailing.push(0);
    assert!(ManifestSplit::from_canonical_bytes(&trailing).is_err());
    split.offset = 1;
    rejected(&split);
    split.offset = 0;
    split.reading.as_mut().unwrap().offset = 1;
    rejected(&split);
    split.reading = None;
    rejected(&split);

    let mut encoder = Encoder::default();
    encoder.array(6);
    SchemaVersion.encode(&mut encoder);
    split.source.encode(&mut encoder);
    encoder.unsigned(0);
    encoder.null();
    encoder.array(u64::MAX);
    assert!(matches!(
        ManifestSplit::from_canonical_bytes(&Zeroizing::new(encoder.into_bytes())),
        Err(DecodeError::InvalidValue)
    ));

    for after in [false, true] {
        let mut encoder = Encoder::default();
        encoder.array(2);
        encoder.array(if after { 0 } else { u64::MAX });
        if after {
            encoder.array(u64::MAX);
        }
        assert!(matches!(
            SplitFrame::from_canonical_bytes(&Zeroizing::new(encoder.into_bytes())),
            Err(DecodeError::InvalidValue)
        ));
    }
}
