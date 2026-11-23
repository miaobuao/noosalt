use std::future::Future;

use net_transport::{NetError, StreamPair, read_frame, write_frame};
use protocol_crypto::{DeviceSigner, EntropySource};
use protocol_types::codec::WireValue;
use protocol_types::replication::{DeviceSessionHello, DeviceSessionProof, SessionRole};
use protocol_types::{EndpointId, ProtocolProfileId};
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::{
    Caller, DeviceSession, DeviceSessionStart, Kernel, PendingDeviceSession, Subject,
};

use crate::{ObservedConnection, SessionError};

/// Unexchanged device authentication challenge bound to an [`ObservedConnection`].
///
/// ```compile_fail
/// use replica_kernel::Kernel;
/// use device_session::DeviceHandshake;
/// fn skip_proofs(start: DeviceHandshake, kernel: &Kernel) { start.finish(kernel); }
/// ```
#[must_use]
pub struct DeviceHandshake {
    observed: ObservedConnection,
    start: DeviceSessionStart,
}

/// Received hello bytes awaiting local kernel verification and proof signing.
#[must_use]
pub struct DeviceHello {
    observed: ObservedConnection,
    start: DeviceSessionStart,
    peer: DeviceSessionHello,
    streams: StreamPair,
}

/// Locally signed transcript ready to exchange with the peer.
#[must_use]
pub struct DeviceProof {
    observed: ObservedConnection,
    pending: PendingDeviceSession,
    streams: StreamPair,
}

/// Decoded peer proof awaiting final kernel verification.
#[must_use]
pub struct PeerProof {
    observed: ObservedConnection,
    pending: PendingDeviceSession,
    peer: DeviceSessionProof,
}

/// Mutually authenticated device connection guarded against kernel lock,
/// identity retirement, and connection closure.
///
/// ```compile_fail
/// use device_session::DeviceConnection;
/// fn copy(link: &DeviceConnection) -> DeviceConnection { link.clone() }
/// ```
#[must_use = "keep this owner alive while using its device session and resource qualifications"]
pub struct DeviceConnection {
    observed: ObservedConnection,
    session: DeviceSession,
}

/// Authenticated bidirectional framed stream guarded by `while_current`.
pub struct SessionStream<'c> {
    connection: &'c DeviceConnection,
    streams: StreamPair,
}

impl ObservedConnection {
    /// Begin mutual device session authentication over any registered ALPN.
    pub fn begin_device_session(
        self,
        kernel: &Kernel,
        caller: &Caller,
        profile: ProtocolProfileId,
        peer: Subject,
        entropy: &mut impl EntropySource,
    ) -> Result<DeviceHandshake, SessionError> {
        let start =
            kernel.begin_device_session(caller, self.observation(), profile, peer, entropy)?;
        Ok(DeviceHandshake {
            observed: self,
            start,
        })
    }

    /// Begin mutual device session authentication requiring an exact expected ALPN.
    pub fn begin_device_session_for_alpn(
        self,
        kernel: &Kernel,
        caller: &Caller,
        profile: ProtocolProfileId,
        peer: Subject,
        expected_alpn: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<DeviceHandshake, SessionError> {
        if self.alpn() != expected_alpn {
            return Err(SessionError::Net(NetError::WrongProtocol));
        }
        self.begin_device_session(kernel, caller, profile, peer, entropy)
    }
}

impl DeviceHandshake {
    pub async fn exchange_hello(self) -> Result<DeviceHello, SessionError> {
        let (peer, streams) = self
            .observed
            .while_current(self.start.invalidated(), async {
                let (mut send, mut recv) = match self.observed.role() {
                    SessionRole::Initiator => self.observed.net().open_bi().await?,
                    SessionRole::Responder => self.observed.net().accept_bi().await?,
                };
                let encoded = self.start.hello().to_canonical_bytes();
                let mut received = vec![0; encoded.len()];
                tokio::try_join!(
                    async { send.write_all(&encoded).await.map_err(NetError::Write) },
                    async {
                        recv.read_exact(&mut received)
                            .await
                            .map_err(NetError::ReadExact)
                    },
                )?;
                let peer = DeviceSessionHello::from_canonical_bytes(&received)?;
                Ok((peer, StreamPair::new(send, recv)))
            })
            .await?;
        Ok(DeviceHello {
            observed: self.observed,
            start: self.start,
            peer,
            streams,
        })
    }
}

impl DeviceHello {
    pub fn prove(
        self,
        kernel: &Kernel,
        signer: &impl DeviceSigner,
    ) -> Result<DeviceProof, SessionError> {
        self.observed.observation();
        let pending = kernel.prove_device_session(self.start, &self.peer, signer)?;
        Ok(DeviceProof {
            observed: self.observed,
            pending,
            streams: self.streams,
        })
    }
}

impl DeviceProof {
    pub async fn exchange_proof(mut self) -> Result<PeerProof, SessionError> {
        let encoded = self.pending.proof().to_canonical_bytes();
        let peer = self
            .observed
            .while_current(self.pending.invalidated(), async {
                let (mut send_half, recv) = self.streams.split_mut();
                let (_, received) = tokio::try_join!(
                    async {
                        send_half
                            .send
                            .write_all(&encoded)
                            .await
                            .map_err(NetError::Write)?;
                        send_half.finish()
                    },
                    async {
                        recv.read_to_end(encoded.len())
                            .await
                            .map_err(NetError::ReadToEnd)
                    },
                )?;
                Ok(DeviceSessionProof::from_canonical_bytes(&received)?)
            })
            .await?;
        Ok(PeerProof {
            observed: self.observed,
            pending: self.pending,
            peer,
        })
    }
}

impl PeerProof {
    pub fn finish(self, kernel: &Kernel) -> Result<DeviceConnection, SessionError> {
        self.observed.observation();
        let session = kernel.finish_device_session(self.pending, &self.peer)?;
        kernel.check_device_session(&session, self.observed.observation())?;
        Ok(DeviceConnection {
            observed: self.observed,
            session,
        })
    }
}

impl DeviceConnection {
    pub fn observed(&self) -> &ObservedConnection {
        &self.observed
    }

    pub fn observation(&self) -> &AuthenticatedConnection {
        self.observed.observation()
    }

    pub fn session(&self) -> &DeviceSession {
        &self.session
    }

    pub fn alpn(&self) -> &[u8] {
        self.observed.alpn()
    }

    pub fn local_endpoint(&self) -> EndpointId {
        self.observed.local_endpoint()
    }

    pub fn peer_endpoint(&self) -> EndpointId {
        self.observed.peer_endpoint()
    }

    pub fn close(&mut self) {
        self.session.close();
        self.observed.close();
    }

    pub fn is_closed(&self) -> bool {
        self.observed.is_closed()
    }

    pub fn into_observed(self) -> ObservedConnection {
        drop(self.session);
        self.observed
    }

    /// Open a framed stream tagged with `scope`, guarded against session invalidation.
    pub async fn open_framed_stream(
        &self,
        scope: &[u8],
    ) -> Result<SessionStream<'_>, SessionError> {
        let streams = self
            .observed
            .while_current(self.session.invalidated(), async {
                let (send, recv) = self.observed.net().open_bi().await?;
                let mut streams = StreamPair::new(send, recv);
                write_frame(&mut streams.send, scope).await?;
                Ok(streams)
            })
            .await?;
        Ok(SessionStream {
            connection: self,
            streams,
        })
    }

    /// Accept a framed stream and read its bounded scope header under invalidation guard.
    pub async fn accept_framed_stream(
        &self,
        maximum_scope_bytes: usize,
    ) -> Result<(Vec<u8>, SessionStream<'_>), SessionError> {
        let (scope, streams) = self
            .observed
            .while_current(self.session.invalidated(), async {
                let (send, recv) = self.observed.net().accept_bi().await?;
                let mut streams = StreamPair::new(send, recv);
                let scope = read_frame(&mut streams.recv, maximum_scope_bytes)
                    .await?
                    .ok_or(NetError::UnexpectedEnd)?;
                Ok((scope, streams))
            })
            .await?;
        Ok((
            scope,
            SessionStream {
                connection: self,
                streams,
            },
        ))
    }
}

async fn combine_invalidation(
    session_invalidated: impl Future<Output = ()>,
    invalidated: impl Future<Output = ()>,
) {
    tokio::select! {
        biased;
        () = session_invalidated => {}
        () = invalidated => {}
    }
}

impl<'c> SessionStream<'c> {
    pub fn connection(&self) -> &'c DeviceConnection {
        self.connection
    }

    pub async fn send_frame(
        &mut self,
        bytes: &[u8],
        invalidated: impl Future<Output = ()>,
    ) -> Result<(), SessionError> {
        let guard = combine_invalidation(self.connection.session().invalidated(), invalidated);
        let streams = &mut self.streams;
        self.connection
            .observed
            .while_current(guard, async {
                write_frame(&mut streams.send, bytes).await?;
                Ok(())
            })
            .await
    }

    pub async fn recv_frame(
        &mut self,
        maximum: usize,
        invalidated: impl Future<Output = ()>,
    ) -> Result<Option<Vec<u8>>, SessionError> {
        let guard = combine_invalidation(self.connection.session().invalidated(), invalidated);
        let streams = &mut self.streams;
        let maybe = self
            .connection
            .observed
            .while_current(guard, async {
                Ok(read_frame(&mut streams.recv, maximum).await?)
            })
            .await?;
        if maybe.is_none() {
            self.streams.finish()?;
        }
        Ok(maybe)
    }

    pub async fn exchange_frame(
        &mut self,
        request: &[u8],
        maximum_response: usize,
        invalidated: impl Future<Output = ()>,
    ) -> Result<Vec<u8>, SessionError> {
        let guard = combine_invalidation(self.connection.session().invalidated(), invalidated);
        let streams = &mut self.streams;
        self.connection
            .observed
            .while_current(guard, async {
                write_frame(&mut streams.send, request).await?;
                let bytes = read_frame(&mut streams.recv, maximum_response)
                    .await?
                    .ok_or(NetError::UnexpectedEnd)?;
                Ok(bytes)
            })
            .await
    }

    pub fn finish(&mut self) -> Result<(), SessionError> {
        Ok(self.streams.finish()?)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use identity_root::RecoveryPhrase;
    use iroh::RelayMode;
    use iroh::endpoint::{Builder, presets};
    use net_transport::NetEndpoint;
    use protocol_crypto::{
        DeviceSigningKey, EntropySource, EntropyUnavailable, HpkeReceivingKey, ManagementSigningKey,
    };
    use protocol_types::control::ControlScope;
    use protocol_types::{IdentityProfileId, ProtocolProfileId};
    use replica_kernel::identity::{DeviceRegistration, Identity, UserGenesis};
    use replica_kernel::{Appointment, Kernel, RuleError, Subject};

    use super::*;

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

    struct TestPeer {
        subject: Subject,
        device: DeviceSigningKey,
        genesis: UserGenesis,
    }

    impl TestPeer {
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
    async fn custom_alpn_authenticates_and_aborts_streams_on_kernel_lock() {
        const CUSTOM_ALPN: &[u8] = b"noosalt/custom-stream/1";
        let profile = ProtocolProfileId::from_bytes([0xc0; 32]);
        let id_profile = IdentityProfileId::from_bytes([0xd0; 32]);

        tokio::time::timeout(Duration::from_secs(10), async {
            let ep_a = NetEndpoint::bind_alpns(loopback(), vec![CUSTOM_ALPN.to_vec()])
                .await
                .unwrap();
            let ep_b = NetEndpoint::bind_alpns(loopback(), vec![CUSTOM_ALPN.to_vec()])
                .await
                .unwrap();
            let peer_a = TestPeer::new(10, ep_a.id());
            let peer_b = TestPeer::new(30, ep_b.id());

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

            let (conn_a, conn_b) =
                tokio::join!(ep_a.connect_alpn(ep_b.addr(), CUSTOM_ALPN), ep_b.accept(),);
            let (obs_a, wa) = ObservedConnection::observe(conn_a.unwrap());
            let (obs_b, wb) = ObservedConnection::observe(conn_b.unwrap().unwrap());
            let wa = tokio::spawn(wa);
            let wb = tokio::spawn(wb);

            let caller_a = k_a.authenticate(peer_a.subject, &peer_a.device).unwrap();
            let caller_b = k_b.authenticate(peer_b.subject, &peer_b.device).unwrap();

            let (wrong_a, wrong_b) =
                tokio::join!(ep_a.connect_alpn(ep_b.addr(), CUSTOM_ALPN), ep_b.accept(),);
            let _wrong_b = wrong_b.unwrap().unwrap();
            assert!(matches!(
                ObservedConnection::observe(wrong_a.unwrap())
                    .0
                    .begin_device_session_for_alpn(
                        &k_a,
                        &caller_a,
                        profile,
                        peer_b.subject,
                        b"noosalt/other/1",
                        &mut TestEntropy(0x90),
                    ),
                Err(SessionError::Net(NetError::WrongProtocol))
            ));

            let ha = obs_a
                .begin_device_session_for_alpn(
                    &k_a,
                    &caller_a,
                    profile,
                    peer_b.subject,
                    CUSTOM_ALPN,
                    &mut TestEntropy(0x91),
                )
                .unwrap();
            let hb = obs_b
                .begin_device_session_for_alpn(
                    &k_b,
                    &caller_b,
                    profile,
                    peer_a.subject,
                    CUSTOM_ALPN,
                    &mut TestEntropy(0x92),
                )
                .unwrap();
            let (ha, hb) = tokio::join!(ha.exchange_hello(), hb.exchange_hello());
            let pa = ha.unwrap().prove(&k_a, &peer_a.device).unwrap();
            let pb = hb.unwrap().prove(&k_b, &peer_b.device).unwrap();
            let (pa, pb) = tokio::join!(pa.exchange_proof(), pb.exchange_proof());
            let link_a = pa.unwrap().finish(&k_a).unwrap();
            let link_b = pb.unwrap().finish(&k_b).unwrap();

            let (s_a, s_b) = tokio::join!(
                link_a.open_framed_stream(b"scope-1"),
                link_b.accept_framed_stream(128),
            );
            let mut s_a = s_a.unwrap();
            let (scope, mut s_b) = s_b.unwrap();
            assert_eq!(scope, b"scope-1");

            s_a.send_frame(b"hello", std::future::pending())
                .await
                .unwrap();
            assert_eq!(
                s_b.recv_frame(128, std::future::pending())
                    .await
                    .unwrap()
                    .unwrap(),
                b"hello"
            );

            // Locking kernel immediately aborts subsequent reads/writes via while_current.
            k_a.lock().unwrap();
            assert!(matches!(
                s_a.send_frame(b"after-lock", std::future::pending()).await,
                Err(SessionError::Rule(RuleError::StaleGeneration))
            ));

            drop((s_a, s_b));
            drop((link_a, link_b));
            wa.await.unwrap();
            wb.await.unwrap();
            ep_a.close().await;
            ep_b.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn handshake_rejects_forged_proof_corrupted_hello_and_oversized_scope() {
        const TEST_ALPN: &[u8] = b"noosalt/adversarial-handshake/1";
        let profile = ProtocolProfileId::from_bytes([0xc1; 32]);
        let id_profile = IdentityProfileId::from_bytes([0xd0; 32]);

        tokio::time::timeout(Duration::from_secs(10), async {
            let ep_a = NetEndpoint::bind_alpns(loopback(), vec![TEST_ALPN.to_vec()])
                .await
                .unwrap();
            let ep_b = NetEndpoint::bind_alpns(loopback(), vec![TEST_ALPN.to_vec()])
                .await
                .unwrap();
            let peer_a = TestPeer::new(41, ep_a.id());
            let peer_b = TestPeer::new(61, ep_b.id());

            let mut k_a = Kernel::new(&mut TestEntropy(0xa0)).unwrap();
            let mut k_b = Kernel::new(&mut TestEntropy(0xb0)).unwrap();
            for k in [&mut k_a, &mut k_b] {
                for p in [&peer_a, &peer_b] {
                    k.add_identity(
                        Identity::initialize(&p.genesis, p.subject.user, id_profile).unwrap(),
                    )
                    .unwrap();
                }
            }
            let caller_a = k_a.authenticate(peer_a.subject, &peer_a.device).unwrap();
            let caller_b = k_b.authenticate(peer_b.subject, &peer_b.device).unwrap();

            // 1. Rogue responder sends garbage bytes instead of a canonical DeviceSessionHello.
            let (conn_a, conn_b) =
                tokio::join!(ep_a.connect_alpn(ep_b.addr(), TEST_ALPN), ep_b.accept());
            let (obs_a, wa) = ObservedConnection::observe(conn_a.unwrap());
            let wa = tokio::spawn(wa);
            let rogue_conn = conn_b.unwrap().unwrap();
            let ha = obs_a
                .begin_device_session_for_alpn(
                    &k_a,
                    &caller_a,
                    profile,
                    peer_b.subject,
                    TEST_ALPN,
                    &mut TestEntropy(0xc1),
                )
                .unwrap();
            let (res_a, _) = tokio::join!(ha.exchange_hello(), async move {
                let (mut send, _recv) = rogue_conn.accept_bi().await.unwrap();
                send.write_all(&[0xff_u8; 256]).await.unwrap();
                let _ = send.finish();
                let _ = rogue_conn.weak_closed().await;
            });
            let err_a = res_a.err();
            assert!(
                matches!(err_a, Some(SessionError::Decode(_))),
                "corrupted hello must fail decode, got {err_a:?}"
            );
            let _ = wa.await;

            // 2. Rogue responder completes hello, then sends a forged proof (flipped signature byte).
            let (conn_a, conn_b) =
                tokio::join!(ep_a.connect_alpn(ep_b.addr(), TEST_ALPN), ep_b.accept());
            let (obs_a, wa) = ObservedConnection::observe(conn_a.unwrap());
            let (obs_b, wb) = ObservedConnection::observe(conn_b.unwrap().unwrap());
            let wa = tokio::spawn(wa);
            let wb = tokio::spawn(wb);
            let ha = obs_a
                .begin_device_session_for_alpn(
                    &k_a,
                    &caller_a,
                    profile,
                    peer_b.subject,
                    TEST_ALPN,
                    &mut TestEntropy(0xc2),
                )
                .unwrap();
            let hb = obs_b
                .begin_device_session_for_alpn(
                    &k_b,
                    &caller_b,
                    profile,
                    peer_a.subject,
                    TEST_ALPN,
                    &mut TestEntropy(0xc3),
                )
                .unwrap();
            let (ha, hb) = tokio::join!(ha.exchange_hello(), hb.exchange_hello());
            let pa = ha.unwrap().prove(&k_a, &peer_a.device).unwrap();
            let mut pb = hb.unwrap().prove(&k_b, &peer_b.device).unwrap();
            let mut tampered_proof = pb.pending.proof().to_canonical_bytes();
            let last = tampered_proof.len() - 1;
            tampered_proof[last] ^= 0xff;
            let (pa_res, _) = tokio::join!(pa.exchange_proof(), async move {
                let (mut send_half, _recv) = pb.streams.split_mut();
                send_half.send.write_all(&tampered_proof).await.unwrap();
                send_half.finish().unwrap();
            });
            let finish_err = pa_res.unwrap().finish(&k_a).err();
            assert!(
                finish_err.is_some(),
                "forged signature proof must be rejected by kernel"
            );
            let (ra, rb) = tokio::join!(wa, wb);
            let _ = (ra.is_ok(), rb.is_ok());

            // 3. Authenticated peer opening a framed stream with scope > maximum_scope_bytes is rejected.
            let (conn_a, conn_b) =
                tokio::join!(ep_a.connect_alpn(ep_b.addr(), TEST_ALPN), ep_b.accept());
            let (obs_a, wa) = ObservedConnection::observe(conn_a.unwrap());
            let (obs_b, wb) = ObservedConnection::observe(conn_b.unwrap().unwrap());
            let wa = tokio::spawn(wa);
            let wb = tokio::spawn(wb);
            let ha = obs_a
                .begin_device_session_for_alpn(
                    &k_a,
                    &caller_a,
                    profile,
                    peer_b.subject,
                    TEST_ALPN,
                    &mut TestEntropy(0xc4),
                )
                .unwrap();
            let hb = obs_b
                .begin_device_session_for_alpn(
                    &k_b,
                    &caller_b,
                    profile,
                    peer_a.subject,
                    TEST_ALPN,
                    &mut TestEntropy(0xc5),
                )
                .unwrap();
            let (ha, hb) = tokio::join!(ha.exchange_hello(), hb.exchange_hello());
            let pa = ha.unwrap().prove(&k_a, &peer_a.device).unwrap();
            let pb = hb.unwrap().prove(&k_b, &peer_b.device).unwrap();
            let (pa, pb) = tokio::join!(pa.exchange_proof(), pb.exchange_proof());
            let link_a = pa.unwrap().finish(&k_a).unwrap();
            let link_b = pb.unwrap().finish(&k_b).unwrap();

            let huge_scope = vec![0xab; 512];
            let (_, accept_res) = tokio::join!(
                link_a.open_framed_stream(&huge_scope),
                link_b.accept_framed_stream(64),
            );
            assert!(matches!(
                accept_res,
                Err(SessionError::Net(NetError::ReceiveBudget { .. }))
            ));

            drop((link_a, link_b));
            let (ra, rb) = tokio::join!(wa, wb);
            let _ = (ra.is_ok(), rb.is_ok());
            ep_a.close().await;
            ep_b.close().await;
        })
        .await
        .unwrap();
    }
}
