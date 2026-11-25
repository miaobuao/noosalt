use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use device_session::DeviceConnection;
use hkdf::Hkdf;
use protocol_crypto::PhaseSecret;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::envelope::PhaseSecretCommitment;
use protocol_types::replication::ReplicaStreamScope;
use protocol_types::{ResourceRef, Subject};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::CrdtError;

pub const REALTIME_CRDT_HKDF_SALT: &[u8] = b"noosalt/realtime-crdt/1";
pub const MAX_REALTIME_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RealtimePlaintext {
    Delta {
        update: Vec<u8>,
    },
    Presence {
        author: Subject,
        cursor: u64,
        selection_end: u64,
        status: String,
    },
}

impl RealtimePlaintext {
    fn kind_byte(&self) -> u8 {
        match self {
            Self::Delta { .. } => 0,
            Self::Presence { .. } => 1,
        }
    }
}

impl WireValue for RealtimePlaintext {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Delta { update } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                encoder.bytes(update);
            }
            Self::Presence {
                author,
                cursor,
                selection_end,
                status,
            } => {
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                author.encode(encoder);
                encoder.unsigned(*cursor);
                encoder.unsigned(*selection_end);
                encoder.text(status);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (fields, tag) {
            (3, 0) => Ok(Self::Delta {
                update: decoder.bytes()?.to_vec(),
            }),
            (6, 1) => Ok(Self::Presence {
                author: Subject::decode(decoder)?,
                cursor: decoder.unsigned()?,
                selection_end: decoder.unsigned()?,
                status: decoder.text()?.to_owned(),
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RealtimeEnvelope {
    pub target: ResourceRef,
    pub phase_commitment: PhaseSecretCommitment,
    pub kind: u8,
    /// 192-bit XChaCha20-Poly1305 nonce safe for uncoordinated random generation
    /// across 10k-member collaborative realtime channels.
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

impl RealtimeEnvelope {
    fn aad(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.array(4);
        SchemaVersion.encode(&mut encoder);
        self.target.encode(&mut encoder);
        self.phase_commitment.encode(&mut encoder);
        encoder.unsigned(u64::from(self.kind));
        encoder.into_bytes()
    }
}

impl WireValue for RealtimeEnvelope {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.target.encode(encoder);
        self.phase_commitment.encode(encoder);
        encoder.unsigned(u64::from(self.kind));
        encoder.bytes(&self.nonce);
        encoder.bytes(&self.ciphertext);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let target = ResourceRef::decode(decoder)?;
        let phase_commitment = PhaseSecretCommitment::decode(decoder)?;
        let kind = u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        if kind > 1 {
            return Err(DecodeError::UnsupportedProfile);
        }
        let nonce = decoder.fixed_bytes()?;
        let ciphertext = decoder.bytes()?.to_vec();
        Ok(Self {
            target,
            phase_commitment,
            kind,
            nonce,
            ciphertext,
        })
    }
}

fn derive_realtime_key(
    phase_secret: &PhaseSecret,
    target: ResourceRef,
    phase_commitment: PhaseSecretCommitment,
) -> Result<Zeroizing<[u8; 32]>, CrdtError> {
    let mut info = Encoder::default();
    info.array(4);
    info.bytes(b"crdt-frame-v1");
    target.domain.encode(&mut info);
    target.resource.encode(&mut info);
    phase_commitment.encode(&mut info);
    let hkdf = Hkdf::<Sha256>::new(Some(REALTIME_CRDT_HKDF_SALT), phase_secret.expose_secret());
    let mut key = Zeroizing::new([0_u8; 32]);
    hkdf.expand(&info.into_bytes(), &mut *key)
        .map_err(|_| CrdtError::Crypto)?;
    Ok(key)
}

pub fn seal_realtime_payload(
    target: ResourceRef,
    phase_commitment: PhaseSecretCommitment,
    phase_secret: &PhaseSecret,
    nonce: [u8; 24],
    payload: &RealtimePlaintext,
) -> Result<RealtimeEnvelope, CrdtError> {
    let key = derive_realtime_key(phase_secret, target, phase_commitment)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let mut env = RealtimeEnvelope {
        target,
        phase_commitment,
        kind: payload.kind_byte(),
        nonce,
        ciphertext: Vec::new(),
    };
    let aad = env.aad();
    let plaintext = Zeroizing::new(payload.to_canonical_bytes());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| CrdtError::Crypto)?;
    env.ciphertext = ciphertext;
    Ok(env)
}

pub fn open_realtime_payload(
    envelope: &RealtimeEnvelope,
    phase_secret: &PhaseSecret,
) -> Result<RealtimePlaintext, CrdtError> {
    let key = derive_realtime_key(phase_secret, envelope.target, envelope.phase_commitment)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let aad = envelope.aad();
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&envelope.nonce),
                Payload {
                    msg: &envelope.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CrdtError::Crypto)?,
    );
    let decoded = RealtimePlaintext::from_canonical_bytes(&plaintext)?;
    if decoded.kind_byte() != envelope.kind {
        return Err(CrdtError::Crypto);
    }
    Ok(decoded)
}

pub fn decode_realtime_envelope_for_target(
    target: ResourceRef,
    frame: &[u8],
) -> Result<RealtimeEnvelope, CrdtError> {
    let envelope = RealtimeEnvelope::from_canonical_bytes(frame)?;
    if envelope.target != target {
        return Err(CrdtError::Unauthorized);
    }
    Ok(envelope)
}

pub async fn send_realtime_envelope(
    connection: &DeviceConnection,
    envelope: &RealtimeEnvelope,
) -> Result<(), CrdtError> {
    let scope = ReplicaStreamScope::RealtimeCrdt(envelope.target).to_canonical_bytes();
    let mut stream = connection
        .open_framed_stream(&scope)
        .await
        .map_err(|e| CrdtError::Transport(e.to_string()))?;
    stream
        .send_frame(&envelope.to_canonical_bytes(), std::future::pending())
        .await
        .map_err(|e| CrdtError::Transport(e.to_string()))?;
    stream
        .finish()
        .map_err(|e| CrdtError::Transport(e.to_string()))?;
    // Wait until the peer reads the frame and closes/drops the stream so
    // dropping the caller connection cannot reset the in-flight FIN.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "only awaiting peer stream close/EOF after our FIN was already sent"
    )]
    let _ = stream.recv_frame(16, std::future::pending()).await;
    Ok(())
}

pub async fn recv_realtime_envelope(
    connection: &DeviceConnection,
) -> Result<(ResourceRef, RealtimeEnvelope), CrdtError> {
    let (scope_bytes, mut stream) = connection
        .accept_framed_stream(ReplicaStreamScope::MAX_ENCODED_LEN)
        .await
        .map_err(|e| CrdtError::Transport(e.to_string()))?;
    let ReplicaStreamScope::RealtimeCrdt(target) =
        ReplicaStreamScope::from_canonical_bytes(&scope_bytes)?
    else {
        return Err(CrdtError::Unauthorized);
    };
    let Some(frame) = stream
        .recv_frame(MAX_REALTIME_FRAME_BYTES, std::future::pending())
        .await
        .map_err(|e| CrdtError::Transport(e.to_string()))?
    else {
        return Err(CrdtError::Transport(
            "unexpected empty realtime stream".into(),
        ));
    };
    let envelope = decode_realtime_envelope_for_target(target, &frame)?;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort FIN acknowledgement after valid envelope was already decoded"
    )]
    let _ = stream.finish();
    Ok((target, envelope))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use device_session::ObservedConnection;
    use identity_root::RecoveryPhrase;
    use iroh::RelayMode;
    use iroh::endpoint::{Builder, presets};
    use net_transport::NetEndpoint;
    use protocol_crypto::{
        DeviceSigningKey, EntropySource, EntropyUnavailable, HpkeReceivingKey, ManagementSigningKey,
    };
    use protocol_types::control::ControlScope;
    use protocol_types::{
        AccessDomainId, EndpointId, IdentityProfileId, ProtocolProfileId, ResourceId,
    };
    use replica_kernel::identity::{DeviceRegistration, Identity, UserGenesis};
    use replica_kernel::{Appointment, Kernel, Subject};

    use super::*;
    use crate::doc::CrdtDoc;

    struct TestEntropy(u8);
    impl EntropySource for TestEntropy {
        fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            output.fill(self.0);
            self.0 = self.0.wrapping_add(1);
            Ok(())
        }
    }

    fn loopback() -> Builder {
        iroh::Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
    }

    struct PeerFixture {
        subject: Subject,
        device: DeviceSigningKey,
        genesis: UserGenesis,
    }

    impl PeerFixture {
        fn new(seed: u8, endpoint: EndpointId) -> Self {
            let mut e = TestEntropy(seed);
            let root = RecoveryPhrase::generate(&mut e).unwrap();
            let device = DeviceSigningKey::generate(&mut e).unwrap();
            let manager =
                ManagementSigningKey::generate(ControlScope::User(root.user_id()), &mut e).unwrap();
            let receiving = HpkeReceivingKey::generate(&mut e).unwrap();
            let reg =
                DeviceRegistration::sign(root.user_id(), endpoint, receiving.public_key(), &device)
                    .unwrap();
            let subject = reg.subject;
            let genesis = UserGenesis::sign(
                IdentityProfileId::from_bytes([0xd0; 32]),
                reg,
                Appointment::new(0, subject, &manager).unwrap(),
                root.recovery_public_key(),
                &root,
            )
            .unwrap();
            Self {
                subject,
                device,
                genesis,
            }
        }
    }

    #[tokio::test]
    async fn realtime_crdt_quic_round_trip_wrong_secret_and_lock_abort() {
        let profile = ProtocolProfileId::from_bytes([0xc0; 32]);
        let id_profile = IdentityProfileId::from_bytes([0xd0; 32]);

        tokio::time::timeout(Duration::from_secs(10), async {
            const PEER_LINK_ALPN: &[u8] = b"noosalt/replication/1";
            let ep_a = NetEndpoint::bind_alpns(loopback(), vec![PEER_LINK_ALPN.to_vec()])
                .await
                .unwrap();
            let ep_b = NetEndpoint::bind_alpns(loopback(), vec![PEER_LINK_ALPN.to_vec()])
                .await
                .unwrap();
            let peer_a = PeerFixture::new(11, ep_a.id());
            let peer_b = PeerFixture::new(31, ep_b.id());

            let mut k_a = Kernel::new(&mut TestEntropy(0x70)).unwrap();
            let mut k_b = Kernel::new(&mut TestEntropy(0x80)).unwrap();
            for k in [&mut k_a, &mut k_b] {
                for p in [&peer_a, &peer_b] {
                    k.add_identity(
                        Identity::initialize(&p.genesis, p.subject.user, id_profile).unwrap(),
                    )
                    .unwrap();
                }
            }

            let (conn_a, conn_b) = tokio::join!(
                ep_a.connect_alpn(ep_b.addr(), PEER_LINK_ALPN),
                ep_b.accept(),
            );
            let (obs_a, wa) = ObservedConnection::observe(conn_a.unwrap());
            let (obs_b, wb) = ObservedConnection::observe(conn_b.unwrap().unwrap());
            let wa = tokio::spawn(wa);
            let wb = tokio::spawn(wb);

            let caller_a = k_a.authenticate(peer_a.subject, &peer_a.device).unwrap();
            let caller_b = k_b.authenticate(peer_b.subject, &peer_b.device).unwrap();
            let ha = obs_a
                .begin_device_session_for_alpn(
                    &k_a,
                    &caller_a,
                    profile,
                    peer_b.subject,
                    PEER_LINK_ALPN,
                    &mut TestEntropy(0x91),
                )
                .unwrap();
            let hb = obs_b
                .begin_device_session_for_alpn(
                    &k_b,
                    &caller_b,
                    profile,
                    peer_a.subject,
                    PEER_LINK_ALPN,
                    &mut TestEntropy(0x92),
                )
                .unwrap();
            let (ha, hb) = tokio::join!(ha.exchange_hello(), hb.exchange_hello());
            let pa = ha.unwrap().prove(&k_a, &peer_a.device).unwrap();
            let pb = hb.unwrap().prove(&k_b, &peer_b.device).unwrap();
            let (pa, pb) = tokio::join!(pa.exchange_proof(), pb.exchange_proof());
            let link_a = pa.unwrap().finish(&k_a).unwrap();
            let link_b = pb.unwrap().finish(&k_b).unwrap();

            let mut doc_a = CrdtDoc::new();
            let mut doc_b = CrdtDoc::new();
            let delta = doc_a.edit_text_insert(0, "live quic!").unwrap();
            let target = ResourceRef {
                domain: AccessDomainId::from_bytes([0x51; 32]),
                resource: ResourceId::from_bytes([0x52; 32]),
            };
            let phase_secret = PhaseSecret::from_bytes([0x77; 32]);
            let wrong_secret = PhaseSecret::from_bytes([0x88; 32]);
            let commitment = PhaseSecretCommitment::from_bytes([0x66; 32]);
            let env = seal_realtime_payload(
                target,
                commitment,
                &phase_secret,
                [0x42; 24],
                &RealtimePlaintext::Delta {
                    update: delta.clone(),
                },
            )
            .unwrap();

            // Wrong phase secret, tampered AAD fields, tampered nonce, and tampered ciphertext must all fail closed.
            assert_eq!(
                open_realtime_payload(&env, &wrong_secret),
                Err(CrdtError::Crypto)
            );
            let mut wrong_target = env.clone();
            wrong_target.target.resource = ResourceId::from_bytes([0x99; 32]);
            assert_eq!(
                open_realtime_payload(&wrong_target, &phase_secret),
                Err(CrdtError::Crypto)
            );
            let mut wrong_commitment = env.clone();
            wrong_commitment.phase_commitment = PhaseSecretCommitment::from_bytes([0x99; 32]);
            assert_eq!(
                open_realtime_payload(&wrong_commitment, &phase_secret),
                Err(CrdtError::Crypto)
            );
            let mut wrong_kind = env.clone();
            wrong_kind.kind = 1;
            assert_eq!(
                open_realtime_payload(&wrong_kind, &phase_secret),
                Err(CrdtError::Crypto)
            );
            let mut flipped_ct = env.clone();
            flipped_ct.ciphertext[0] ^= 0x01;
            assert_eq!(
                open_realtime_payload(&flipped_ct, &phase_secret),
                Err(CrdtError::Crypto)
            );
            let mut flipped_nonce = env.clone();
            flipped_nonce.nonce[23] ^= 0x80;
            assert_eq!(
                open_realtime_payload(&flipped_nonce, &phase_secret),
                Err(CrdtError::Crypto)
            );

            let (send_res, recv_res) = tokio::join!(
                send_realtime_envelope(&link_a, &env),
                recv_realtime_envelope(&link_b)
            );
            send_res.unwrap();
            let (recv_target, recv_env) = recv_res.unwrap();
            assert_eq!(recv_target, target);
            let opened = open_realtime_payload(&recv_env, &phase_secret).unwrap();
            let RealtimePlaintext::Delta { update } = opened else {
                panic!("expected delta");
            };
            doc_b.apply_update(&update).unwrap();
            assert_eq!(doc_b.text(), "live quic!");

            // Locking kernel B immediately invalidates and aborts subsequent realtime recv.
            drop(k_b);
            let aborted = recv_realtime_envelope(&link_b).await;
            assert!(aborted.is_err());

            drop(link_a);
            drop(link_b);
            let (res_a, res_b) = tokio::join!(wa, wb);
            let _ = (res_a.is_ok(), res_b.is_ok());
        })
        .await
        .unwrap();
    }
}
