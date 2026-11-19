use std::cell::Cell;

use super::*;
use crate::cipher::{CipherHeaderV1, CipherKind, CipherObjectV1, CipherProfile, ObjectNonce};
use crate::fact::{
    EncryptedFactMetadataV1, FactCipherHeaderV1, FactContextV1, SignedFactEnvelopeV1,
};
use crate::*;

thread_local! {
    pub(super) static BUFFERED_BYTES: Cell<usize> = const { Cell::new(0) };
}

fn buffered<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    BUFFERED_BYTES.with(|count| {
        count.set(0);
        let value = operation();
        (value, count.get())
    })
}

struct Primitives;

impl WireValue for Primitives {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        let unsigned = [
            0,
            23,
            24,
            255,
            256,
            65535,
            65536,
            u32::MAX as u64,
            (u32::MAX as u64) + 1,
            u64::MAX,
        ];
        encoder.array(unsigned.len() as u64);
        for value in unsigned {
            encoder.unsigned(value);
        }
        let negative = [-1, -24, -25, -256, -257, i64::MIN];
        encoder.array(negative.len() as u64);
        for value in negative {
            encoder.integer(value);
        }
        encoder.array(6);
        encoder.text("");
        encoder.text("\u{e9}");
        encoder.bytes(&[]);
        encoder.boolean(false);
        encoder.boolean(true);
        encoder.null();
        encoder.array(6);
        const BYTES: &[u8; 65536] = &[0xa5; 65536];
        for length in [23, 24, 255, 256, 65535, 65536] {
            encoder.bytes(&BYTES[..length]);
        }
    }

    fn decode(_: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Err(DecodeError::UnsupportedProfile)
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn hashing_and_buffering_share_every_cbor_primitive_without_payload_buffering() {
    let (bytes, copied) = buffered(|| Primitives.to_canonical_bytes());
    assert_eq!(copied, bytes.len());
    let (id, copied) = buffered(|| ObjectId::for_stored_value(&Primitives));
    assert_eq!(id, ObjectId::for_stored_object(&bytes));
    assert_eq!(copied, 0);
    assert!(std::mem::size_of::<Encoder>() <= 4 * std::mem::size_of::<usize>());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn ciphertext_and_signed_metadata_identity_do_not_copy_the_canonical_payload() {
    let profile = CipherProfile::from_canonical_bytes(&[1]).unwrap();
    let mut object = CipherObjectV1 {
        header: CipherHeaderV1 {
            kind: CipherKind::DataChunk,
            domain_id: AccessDomainId::from_bytes([1; 32]),
            cipher_profile: profile,
            plaintext_length: 4 * 1024 * 1024,
            storage_children: CanonicalSet::new(vec![]),
            nonce: ObjectNonce::from_bytes([2; 24]),
        },
        ciphertext: vec![0x91; 4 * 1024 * 1024 + 16],
    };
    assert_eq!(object.validate(), Ok(()));
    let bytes = object.to_canonical_bytes();
    let (id, copied) = buffered(|| object.id());
    assert_eq!(id, ObjectId::for_stored_object(&bytes));
    assert_eq!(copied, 0);
    object.header.plaintext_length = u64::MAX;
    assert!(object.validate().is_err());
    assert_ne!(object.id(), id);
    assert_eq!(
        object.id(),
        ObjectId::for_stored_object(&object.to_canonical_bytes()),
        "content addressing must not implicitly validate malformed input"
    );

    let mut envelope = SignedFactEnvelopeV1 {
        encrypted: EncryptedFactMetadataV1 {
            header: FactCipherHeaderV1 {
                context: FactContextV1 {
                    domain: object.header.domain_id,
                    resource: ResourceId::from_bytes([3; 32]),
                    profile: ProtocolProfileId::from_bytes([4; 32]),
                    author: DeviceRef {
                        subject: Subject {
                            user: UserId::from_bytes([5; 32]),
                            device: DeviceId::from_bytes([6; 32]),
                        },
                        control: UserControlId::from_object_id(ObjectId::from_bytes([7; 32])),
                    },
                    policy: DomainControlId::from_object_id(ObjectId::from_bytes([8; 32])),
                    parents: CanonicalSet::new(vec![]),
                    kind: ResourceKind::File,
                },
                cipher_profile: profile,
                plaintext_length: object.ciphertext.len() as u64 - 16,
                nonce: object.header.nonce,
            },
            ciphertext: object.ciphertext,
        },
        signature: Ed25519Signature::from_bytes([9; 64]),
    };
    let bytes = envelope.to_canonical_bytes();
    let (id, copied) = buffered(|| envelope.id());
    assert_eq!(id.object_id(), ObjectId::for_stored_object(&bytes));
    assert_eq!(copied, 0);
    envelope.signature = Ed25519Signature::from_bytes([10; 64]);
    assert_ne!(envelope.id(), id);
    assert_eq!(
        envelope.id().object_id(),
        ObjectId::for_stored_object(&envelope.to_canonical_bytes())
    );
}
