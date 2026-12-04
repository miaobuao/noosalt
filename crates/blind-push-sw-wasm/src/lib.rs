//! Ultra-lightweight Service Worker push frame unpacker & notification hint decryptor.
//!
//! Shares 100% identical Rust decryption and canonical CBOR validation logic with desktop and
//! mobile via `blind-push` (`default-features = false`, depending exclusively on
//! `chacha20poly1305` and `zeroize`).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub use blind_push::hint::{
    HintError, HintKind, NotificationHintV1, PUSH_BUCKET_HINT_LARGE_BYTES,
    PUSH_BUCKET_HINT_SMALL_BYTES, PUSH_BUCKET_TICKLE_BYTES, PushFrameV1,
    decrypt_stripped_notify_hint,
};

/// Decrypted result returned by [`decrypt_push_hint_raw`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SwDecryptOutcome {
    Tickle {
        mailbox_id: [u8; 32],
        pin_id: [u8; 32],
    },
    Hint {
        mailbox_id: [u8; 32],
        pin_id: [u8; 32],
        hint: NotificationHintV1,
    },
}

/// Pure Rust entry point unpacking and validating a fixed-bucket binary push frame (`256 B`,
/// `512 B`, or `1536 B`). Shared across Service Worker WASM, Android JNI, and native tests.
pub fn unpack_push_frame_raw(frame_bytes: &[u8]) -> Result<PushFrameV1, HintError> {
    PushFrameV1::unpack(frame_bytes)
}

/// Pure Rust entry point unpacking a fixed-bucket binary push frame and decrypting an
/// `EncryptedHint` frame with the 32-byte `notify_aead_key` and 32-byte `envelope_aad`.
pub fn decrypt_push_hint_raw(
    frame_bytes: &[u8],
    notify_aead_key: &[u8],
    envelope_aad: &[u8],
) -> Result<SwDecryptOutcome, HintError> {
    let key: &[u8; 32] = notify_aead_key
        .try_into()
        .map_err(|_| HintError::InvalidKeyOrAadLength)?;
    let aad: &[u8; 32] = envelope_aad
        .try_into()
        .map_err(|_| HintError::InvalidKeyOrAadLength)?;

    match PushFrameV1::unpack(frame_bytes)? {
        PushFrameV1::Tickle { mailbox_id, pin_id } => {
            Ok(SwDecryptOutcome::Tickle { mailbox_id, pin_id })
        }
        PushFrameV1::EncryptedHint {
            mailbox_id,
            pin_id,
            nonce,
            ciphertext,
        } => {
            let hint = decrypt_stripped_notify_hint(key, aad, &nonce, &ciphertext)?;
            Ok(SwDecryptOutcome::Hint {
                mailbox_id,
                pin_id,
                hint,
            })
        }
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use js_sys::{Object, Reflect, Uint8Array};
    use wasm_bindgen::prelude::*;
    use zeroize::Zeroizing;

    use super::{
        HintError, PushFrameV1, SwDecryptOutcome, decrypt_push_hint_raw, unpack_push_frame_raw,
    };

    fn set_prop(obj: &Object, key: &str, value: &JsValue) -> Result<(), JsValue> {
        let ok = Reflect::set(obj, &JsValue::from_str(key), value)?;
        if !ok {
            return Err(JsValue::from(JsError::new("failed to set JS property")));
        }
        Ok(())
    }

    fn err_to_js(err: impl std::fmt::Display) -> JsValue {
        JsValue::from(JsError::new(&err.to_string()))
    }

    /// Unpacks a fixed-bucket binary push frame into a plain JS object.
    #[wasm_bindgen]
    pub fn unpack_push_frame(frame_bytes: &[u8]) -> Result<JsValue, JsValue> {
        let frame = unpack_push_frame_raw(frame_bytes).map_err(err_to_js)?;
        let obj = Object::new();
        match frame {
            PushFrameV1::Tickle { mailbox_id, pin_id } => {
                set_prop(&obj, "kind", &JsValue::from_str("tickle"))?;
                set_prop(&obj, "mailboxId", &Uint8Array::from(&mailbox_id[..]).into())?;
                set_prop(&obj, "pinId", &Uint8Array::from(&pin_id[..]).into())?;
            }
            PushFrameV1::EncryptedHint {
                mailbox_id,
                pin_id,
                nonce,
                ciphertext,
            } => {
                set_prop(&obj, "kind", &JsValue::from_str("encrypted_hint"))?;
                set_prop(&obj, "mailboxId", &Uint8Array::from(&mailbox_id[..]).into())?;
                set_prop(&obj, "pinId", &Uint8Array::from(&pin_id[..]).into())?;
                set_prop(&obj, "nonce", &Uint8Array::from(&nonce[..]).into())?;
                set_prop(
                    &obj,
                    "ciphertext",
                    &Uint8Array::from(ciphertext.as_slice()).into(),
                )?;
            }
        }
        Ok(obj.into())
    }

    /// Unpacks a fixed-bucket binary push frame and decrypts an `EncryptedHint` into a plain JS
    /// object containing validated fields.
    ///
    /// Accepts `notify_aead_key` as a JS `Uint8Array` and copies directly into a stack-allocated
    /// `Zeroizing<[u8; 32]>` buffer so raw key bytes never linger in an unzeroized heap `Vec<u8>`
    /// inside WASM linear memory.
    #[wasm_bindgen]
    pub fn decrypt_push_hint(
        frame_bytes: &[u8],
        notify_aead_key: &Uint8Array,
        envelope_aad: &[u8],
    ) -> Result<JsValue, JsValue> {
        if notify_aead_key.length() != 32 {
            return Err(err_to_js(HintError::InvalidKeyOrAadLength));
        }
        let mut key_buf = Zeroizing::new([0u8; 32]);
        notify_aead_key.copy_to(&mut *key_buf);
        let outcome =
            decrypt_push_hint_raw(frame_bytes, &*key_buf, envelope_aad).map_err(err_to_js)?;
        let obj = Object::new();
        match outcome {
            SwDecryptOutcome::Tickle { mailbox_id, pin_id } => {
                set_prop(&obj, "kind", &JsValue::from_str("tickle"))?;
                set_prop(&obj, "mailboxId", &Uint8Array::from(&mailbox_id[..]).into())?;
                set_prop(&obj, "pinId", &Uint8Array::from(&pin_id[..]).into())?;
            }
            SwDecryptOutcome::Hint {
                mailbox_id,
                pin_id,
                hint,
            } => {
                set_prop(&obj, "kind", &JsValue::from_str("hint"))?;
                set_prop(&obj, "mailboxId", &Uint8Array::from(&mailbox_id[..]).into())?;
                set_prop(&obj, "pinId", &Uint8Array::from(&pin_id[..]).into())?;
                set_prop(
                    &obj,
                    "hintId",
                    &Uint8Array::from(&hint.hint_id()[..]).into(),
                )?;
                set_prop(&obj, "domain", &Uint8Array::from(&hint.domain()[..]).into())?;
                set_prop(&obj, "hintKind", &JsValue::from_str(hint.kind().as_str()))?;
                set_prop(&obj, "spaceTitle", &JsValue::from_str(hint.space_title()))?;
                let ch_val = match hint.channel_title() {
                    Some(ch) => JsValue::from_str(ch),
                    None => JsValue::NULL,
                };
                set_prop(&obj, "channelTitle", &ch_val)?;
                set_prop(&obj, "senderLabel", &JsValue::from_str(hint.sender_label()))?;
                set_prop(&obj, "excerpt", &JsValue::from_str(hint.excerpt()))?;
                let route_val = match hint.route_ref() {
                    Some(r) => JsValue::from_str(r),
                    None => JsValue::NULL,
                };
                set_prop(&obj, "routeRef", &route_val)?;
            }
        }
        Ok(obj.into())
    }
}

#[cfg(target_arch = "wasm32")]
pub use wasm::{decrypt_push_hint, unpack_push_frame};

#[cfg(test)]
mod tests {
    use blind_push::hint::{
        HintKind, NotificationHintV1, PushFrameV1, wrap_blind_notify_hint_plaintext,
    };
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};

    use super::*;

    #[test]
    fn sw_decryptor_round_trips_tickle_and_encrypted_hint() {
        let mailbox_id = [0x11; 32];
        let pin_id = [0x22; 32];
        let tickle = PushFrameV1::pack_tickle(mailbox_id, pin_id);
        assert_eq!(
            unpack_push_frame_raw(&tickle),
            Ok(PushFrameV1::Tickle { mailbox_id, pin_id })
        );
        assert_eq!(
            decrypt_push_hint_raw(&tickle, &[0xAA; 32], &[0xBB; 32]),
            Ok(SwDecryptOutcome::Tickle { mailbox_id, pin_id })
        );

        let hint = NotificationHintV1::new(
            [0x33; 16],
            [0x44; 32],
            HintKind::Mention,
            "Engineering".to_owned(),
            Some("alerts".to_owned()),
            "Alice".to_owned(),
            "Check deployment status".to_owned(),
            Some("/spaces/abc/chat/alerts".to_owned()),
        )
        .expect("valid hint");

        let key = [0x55; 32];
        let aad = [0x66; 32];
        let nonce = [0x77; 24];
        let plain = wrap_blind_notify_hint_plaintext(&hint);
        let cipher = XChaCha20Poly1305::new((&key).into());
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &aad,
                },
            )
            .expect("encrypt");
        let frame = PushFrameV1::pack_hint_or_downgrade(mailbox_id, pin_id, nonce, &ct);
        assert_eq!(frame.len(), PUSH_BUCKET_HINT_SMALL_BYTES);

        let out = decrypt_push_hint_raw(&frame, &key, &aad).expect("decrypt");
        assert_eq!(
            out,
            SwDecryptOutcome::Hint {
                mailbox_id,
                pin_id,
                hint
            }
        );

        // Wrong key length or AAD length must fail closed.
        assert_eq!(
            decrypt_push_hint_raw(&frame, &[0x55; 31], &aad),
            Err(HintError::InvalidKeyOrAadLength)
        );
        assert_eq!(
            decrypt_push_hint_raw(&frame, &key, &[0x66; 16]),
            Err(HintError::InvalidKeyOrAadLength)
        );
        // Wrong key must fail closed.
        assert_eq!(
            decrypt_push_hint_raw(&frame, &[0x99; 32], &aad),
            Err(HintError::DecryptFailed)
        );
    }
}
