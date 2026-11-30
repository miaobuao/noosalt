use std::num::NonZeroU16;

use space_vfs::VfsError;

use super::{ProcessManager, http_scheme_kind_from};
use crate::runtime_services::grants::{
    GrantState, HttpEndpointGrant, HttpEndpointScheme, normalize_endpoint_host,
};
use crate::runtime_services::manifest::http_host_matches_pattern;
use crate::runtime_services::model::HttpHostPolicyDecision;

fn parse_whatwg_ipv4_number(raw: &str) -> Option<u32> {
    if raw.is_empty() {
        return None;
    }
    if let Some(hex_part) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        return if hex_part.is_empty() {
            Some(0)
        } else {
            u32::from_str_radix(hex_part, 16).ok()
        };
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return u32::from_str_radix(&raw[1..], 8).ok();
    }
    raw.parse::<u32>().ok()
}

pub(crate) fn assemble_whatwg_ipv4_parts(parts: &[u32]) -> Option<std::net::Ipv4Addr> {
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let last_idx = parts.len() - 1;
    for &n in &parts[..last_idx] {
        if n > 255 {
            return None;
        }
    }
    let last_limit: u64 = 1u64 << (8 * (5 - parts.len()));
    let last_val = u64::from(parts[last_idx]);
    if last_val >= last_limit {
        return None;
    }
    let mut ipv4: u32 = parts[last_idx];
    for (idx, &n) in parts[..last_idx].iter().enumerate() {
        ipv4 |= n << (8 * (3 - idx));
    }
    Some(std::net::Ipv4Addr::from(ipv4))
}

pub(crate) fn parse_whatwg_ipv4_literal(host: &str) -> Option<std::net::Ipv4Addr> {
    let mut nums = [0u32; 4];
    let mut count = 0usize;
    for part in host.split('.') {
        if count >= nums.len() {
            return None;
        }
        nums[count] = parse_whatwg_ipv4_number(part)?;
        count += 1;
    }
    assemble_whatwg_ipv4_parts(&nums[..count])
}

pub(crate) fn is_non_public_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 0 // "this network" 0.0.0.0/8 (includes 0.0.0.0)
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol assignments 192.0.0.0/24
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmark 198.18.0.0/15
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
        || o[0] >= 240 // reserved 240.0.0.0/4
}

pub(crate) fn is_non_public_ipv6(v6: std::net::Ipv6Addr) -> bool {
    let s = v6.segments();
    // 6to4 (2002::/16): inspect the embedded IPv4 address in segments 1..=2.
    if s[0] == 0x2002 {
        let embedded = std::net::Ipv4Addr::new(
            (s[1] >> 8) as u8,
            (s[1] & 0xff) as u8,
            (s[2] >> 8) as u8,
            (s[2] & 0xff) as u8,
        );
        return is_non_public_ipv4(embedded);
    }
    // Strict public global-unicast allowlist (2000::/3 excluding 2001:db8::/32 documentation
    // and 2001:0000::/32 Teredo), rejecting IPv4-compatible, IPv4-mapped, IPv4-translated,
    // NAT64, discard, site-local, ULA, link-local, loopback, and multicast.
    let is_public_global =
        (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] == 0x0000));
    !is_public_global
}

pub fn is_loopback_or_private_literal(host: &str) -> bool {
    let mut norm = host.trim().to_ascii_lowercase();
    if norm.starts_with('[') && norm.ends_with(']') {
        norm = norm[1..norm.len() - 1].to_owned();
    }
    if let Some((before_zone, _)) = norm.split_once('%') {
        norm = before_zone.to_owned();
    }
    while norm.ends_with('.') {
        norm.pop();
    }
    if norm == "localhost" || norm.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = norm.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => is_non_public_ipv4(v4),
            std::net::IpAddr::V6(v6) => is_non_public_ipv6(v6),
        };
    }
    if let Some(v4) = parse_whatwg_ipv4_literal(&norm) {
        return is_non_public_ipv4(v4);
    }
    false
}

impl ProcessManager {
    /// Evaluates whether `pid` is authorized to send an outbound HTTP(S) request to `(scheme, host, port)`
    /// against its granted `io:http:<pattern>` allowlist and unified `GrantStore` scheme-bound
    /// endpoint grants `(Actor, ContextDomain, PackageRef, UnitId, scheme, host, port)`.
    pub async fn check_process_http_target(
        &self,
        pid: u64,
        scheme: HttpEndpointScheme,
        host: &str,
        port: NonZeroU16,
    ) -> Result<HttpHostPolicyDecision, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_http_egress() {
            return Ok(HttpHostPolicyDecision::Denied {
                reason: "process lacks io:http capability".into(),
            });
        }
        let norm_host = normalize_endpoint_host(host)?;
        let ep = HttpEndpointGrant::new(scheme, &norm_host, port)?;
        let is_local_or_private = is_loopback_or_private_literal(&ep.host);
        let subject = proc_ref.subject_key();

        // 1. Check explicit per-(subject, scheme, host, port) GrantStore entry
        //    (session overlaid on persistent; HTTPS approval never downgrades to HTTP).
        let snap = self
            .grants
            .snapshot_for_subject(&subject, Some(pid))
            .await?;
        if let Some(state) = snap.http_endpoints.get(&ep) {
            return match state {
                GrantState::Granted { .. } => Ok(HttpHostPolicyDecision::Allowed {
                    is_explicit_loopback: is_local_or_private,
                }),
                GrantState::Denied => Ok(HttpHostPolicyDecision::Denied {
                    reason: format!("endpoint '{}' denied by grant store", ep.canonical_key()),
                }),
                GrantState::Prompt => Ok(HttpHostPolicyDecision::RequiresApproval {
                    host: ep.host,
                    port,
                    scheme: http_scheme_kind_from(scheme),
                }),
            };
        }

        // 2. Loopback/private targets NEVER match static public allowlists (including "*")
        //    and always require explicit runtime scheme://host:port approval!
        if is_local_or_private {
            return Ok(HttpHostPolicyDecision::RequiresApproval {
                host: ep.host,
                port,
                scheme: http_scheme_kind_from(scheme),
            });
        }

        // 3. Non-loopback static targets require HTTPS by default.
        if scheme != HttpEndpointScheme::Https {
            return Ok(HttpHostPolicyDecision::RequiresApproval {
                host: ep.host,
                port,
                scheme: http_scheme_kind_from(scheme),
            });
        }

        if proc_ref
            .http_hosts()
            .iter()
            .any(|pat| http_host_matches_pattern(pat, &ep.host))
        {
            return Ok(HttpHostPolicyDecision::Allowed {
                is_explicit_loopback: false,
            });
        }

        Ok(HttpHostPolicyDecision::RequiresApproval {
            host: ep.host,
            port,
            scheme: http_scheme_kind_from(scheme),
        })
    }
}
