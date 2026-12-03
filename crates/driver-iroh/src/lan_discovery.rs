//! Zero-dependency signed IPv4 LAN multicast discovery for native endpoints.
//!
//! Broadcasts short Ed25519-signed beacons scoped to the local subnet (TTL = 1)
//! so devices on the same Wi-Fi/Ethernet discover each other's direct UDP socket
//! without external relays or DNS. Strictly verifies the sender's Ed25519 key
//! and binds the discovered address to the packet's actual private IPv4 source
//! address so untrusted LAN peers cannot inject third-party IPs.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use iroh::address_lookup::memory::MemoryLookup;
use iroh::{Endpoint, EndpointAddr, PublicKey, TransportAddr};
use n0_future::task::{AbortOnDropHandle, spawn};
use node_substrate::hal::EndpointId;
use tokio::net::UdpSocket;
use web_time::{SystemTime, UNIX_EPOCH};

const BEACON_MAGIC: &[u8; 8] = b"SKLAN01\0";
const BEACON_SIGN_PREFIX: &[u8] = b"spacekernel/lan-beacon/v1";
const BEACON_LEN: usize = 8 + 8 + 2 + 2 + 32 + 64; // 116 bytes
const MULTICAST_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 89);
const MULTICAST_PORT: u16 = 41_235;
const BROADCAST_INTERVAL: Duration = Duration::from_secs(5);
const MAX_CLOCK_SKEW_SECS: u64 = 30;
const MAX_TRACKED_LAN_PEERS: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedLanBeacon {
    pub endpoint_id: EndpointId,
    pub direct_addr: SocketAddr,
    pub timestamp_secs: u64,
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_allowed_lan_source(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    ip.is_private() || ip.is_link_local() || (allow_loopback && ip.is_loopback())
}

/// Encodes and Ed25519-signs a 116-byte LAN discovery beacon.
pub fn encode_signed_beacon(
    secret_bytes: &[u8; 32],
    direct_udp_port: u16,
    timestamp_secs: u64,
) -> Option<[u8; BEACON_LEN]> {
    if direct_udp_port == 0 {
        return None;
    }
    let sk = SigningKey::from_bytes(secret_bytes);
    let pk_bytes = sk.verifying_key().to_bytes();

    let mut out = [0u8; BEACON_LEN];
    out[0..8].copy_from_slice(BEACON_MAGIC);
    out[8..16].copy_from_slice(&timestamp_secs.to_be_bytes());
    out[16..18].copy_from_slice(&direct_udp_port.to_be_bytes());
    // bytes 18..20 reserved = 0
    out[20..52].copy_from_slice(&pk_bytes);

    let mut sign_input = Vec::with_capacity(BEACON_SIGN_PREFIX.len() + 52);
    sign_input.extend_from_slice(BEACON_SIGN_PREFIX);
    sign_input.extend_from_slice(&out[0..52]);
    let sig = sk.sign(&sign_input);
    out[52..116].copy_from_slice(&sig.to_bytes());
    Some(out)
}

/// Parses and strictly verifies an incoming LAN beacon packet.
pub fn parse_and_verify_beacon(
    packet: &[u8],
    src_addr: SocketAddr,
    local_id: EndpointId,
    now_secs: u64,
    allow_loopback: bool,
) -> Option<VerifiedLanBeacon> {
    if packet.len() != BEACON_LEN {
        return None;
    }
    if &packet[0..8] != BEACON_MAGIC {
        return None;
    }
    let SocketAddr::V4(src_v4) = src_addr else {
        return None;
    };
    if !is_allowed_lan_source(*src_v4.ip(), allow_loopback) {
        return None;
    }
    let ts_bytes: [u8; 8] = packet[8..16].try_into().ok()?;
    let timestamp_secs = u64::from_be_bytes(ts_bytes);
    if now_secs.abs_diff(timestamp_secs) > MAX_CLOCK_SKEW_SECS {
        return None;
    }
    let port_bytes: [u8; 2] = packet[16..18].try_into().ok()?;
    let direct_udp_port = u16::from_be_bytes(port_bytes);
    if direct_udp_port == 0 {
        return None;
    }
    if packet[18..20] != [0, 0] {
        return None;
    }
    let pk_bytes: [u8; 32] = packet[20..52].try_into().ok()?;
    let endpoint_id = EndpointId::from_bytes(pk_bytes);
    if endpoint_id == local_id {
        return None;
    }
    let sig_bytes: [u8; 64] = packet[52..116].try_into().ok()?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).ok()?;
    let sig = Signature::from_bytes(&sig_bytes);

    let mut sign_input = Vec::with_capacity(BEACON_SIGN_PREFIX.len() + 52);
    sign_input.extend_from_slice(BEACON_SIGN_PREFIX);
    sign_input.extend_from_slice(&packet[0..52]);
    vk.verify_strict(&sign_input, &sig).ok()?;

    Some(VerifiedLanBeacon {
        endpoint_id,
        direct_addr: SocketAddr::V4(SocketAddrV4::new(*src_v4.ip(), direct_udp_port)),
        timestamp_secs,
    })
}

fn pick_ipv4_direct_port(endpoint: &Endpoint) -> Option<u16> {
    endpoint
        .bound_sockets()
        .into_iter()
        .find_map(|addr| match addr {
            SocketAddr::V4(v4) if v4.port() != 0 => Some(v4.port()),
            _ => None,
        })
}

/// Spawns the background IPv4 LAN multicast advertiser + listener for a live native `Endpoint`.
///
/// Failures to bind the shared multicast port (e.g. restricted sandbox or second local process)
/// degrade gracefully to send-only or no-op without failing node startup.
pub(crate) fn spawn_lan_discovery(
    endpoint: Endpoint,
    secret_bytes: [u8; 32],
    local_id: EndpointId,
    memory_lookup: MemoryLookup,
) -> AbortOnDropHandle<()> {
    AbortOnDropHandle::new(spawn(async move {
        let send_sock = match UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).await {
            Ok(sock) => {
                if sock.set_multicast_ttl_v4(1).is_err() {
                    // Best-effort TTL=1 hint; keep socket usable on platforms where multicast TTL is fixed.
                }
                Some(sock)
            }
            Err(_) => None,
        };

        let recv_sock =
            match UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MULTICAST_PORT)).await {
                Ok(sock) => {
                    if sock
                        .join_multicast_v4(MULTICAST_GROUP, Ipv4Addr::UNSPECIFIED)
                        .is_ok()
                    {
                        Some(sock)
                    } else {
                        None
                    }
                }
                Err(_) => None,
            };

        if send_sock.is_none() && recv_sock.is_none() {
            return;
        }

        let target = SocketAddr::V4(SocketAddrV4::new(MULTICAST_GROUP, MULTICAST_PORT));
        let mut interval = tokio::time::interval(BROADCAST_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut recv_buf = [0u8; 256];
        let mut recent_peers: VecDeque<EndpointId> = VecDeque::with_capacity(MAX_TRACKED_LAN_PEERS);

        loop {
            tokio::select! {
                _ = interval.tick(), if send_sock.is_some() => {
                    if let (Some(sock), Some(port)) =
                        (send_sock.as_ref(), pick_ipv4_direct_port(&endpoint))
                        && let Some(beacon) =
                            encode_signed_beacon(&secret_bytes, port, current_unix_secs())
                        && sock.send_to(&beacon, target).await.is_err()
                    {
                        // Transient LAN send error (e.g. interface offline); retry on next tick.
                    }
                }
                recv = async {
                    match recv_sock.as_ref() {
                        Some(sock) => sock.recv_from(&mut recv_buf).await.ok(),
                        None => std::future::pending().await,
                    }
                } => {
                    if let Some((len, src)) = recv
                        && let Some(verified) = parse_and_verify_beacon(
                            &recv_buf[..len],
                            src,
                            local_id,
                            current_unix_secs(),
                            false,
                        )
                        && let Ok(remote_pk) = PublicKey::from_bytes(verified.endpoint_id.as_bytes())
                    {
                        if let Some(pos) = recent_peers.iter().position(|id| *id == verified.endpoint_id) {
                            recent_peers.remove(pos);
                        } else if recent_peers.len() >= MAX_TRACKED_LAN_PEERS {
                            recent_peers.pop_front();
                        }
                        recent_peers.push_back(verified.endpoint_id);
                        let addr = EndpointAddr::from_parts(
                            remote_pk,
                            [TransportAddr::Ip(verified.direct_addr)],
                        );
                        memory_lookup.add_endpoint_info(addr);
                    }
                }
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_lan_beacon_verifies_and_blocks_spoofing_stale_and_public_ips() {
        let sender_secret = [0x42u8; 32];
        let local_id = EndpointId::from_bytes([0x11u8; 32]);
        let now = 1_700_000_000u64;

        let beacon = encode_signed_beacon(&sender_secret, 51_234, now).expect("encode");
        let private_src = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 25), 55555));

        let parsed = parse_and_verify_beacon(&beacon, private_src, local_id, now + 5, false)
            .expect("valid private LAN beacon");
        assert_eq!(
            parsed.direct_addr,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 25), 51_234))
        );

        // Public IPv4 source must be rejected even with valid signature.
        let public_src = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 55555));
        assert!(parse_and_verify_beacon(&beacon, public_src, local_id, now, false).is_none());

        // Stale timestamp beyond +/- 30s skew must be rejected.
        assert!(parse_and_verify_beacon(&beacon, private_src, local_id, now + 60, false).is_none());

        // Self-beacon must be ignored.
        assert!(
            parse_and_verify_beacon(&beacon, private_src, parsed.endpoint_id, now, false).is_none()
        );

        // Tampered port breaks Ed25519 signature.
        let mut tampered = beacon;
        tampered[17] ^= 0x01;
        assert!(parse_and_verify_beacon(&tampered, private_src, local_id, now, false).is_none());
    }
}
