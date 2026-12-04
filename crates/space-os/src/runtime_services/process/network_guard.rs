use std::num::NonZeroU16;

pub use peer_fabric::{is_non_public_ip, is_non_public_ipv4, is_non_public_ipv6};
use space_fs::FsError;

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
        return is_non_public_ip(ip);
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
    ) -> Result<HttpHostPolicyDecision, FsError> {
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

        // 3. Public targets MUST match a declared `io:http` host allowlist pattern (exact,
        //    matching wildcard, or `*`). Undeclared public hosts are denied outright rather than
        //    triggering unsolicited approval prompts.
        let declared_matches = proc_ref
            .declared_capabilities()
            .iter()
            .any(|cap| match cap {
                crate::runtime_services::manifest::GrantedCapability::Io(
                    crate::runtime_services::manifest::IoGrant::Http(pat),
                ) => http_host_matches_pattern(&pat.as_pattern_string(), &ep.host),
                _ => false,
            });
        if !declared_matches {
            return Ok(HttpHostPolicyDecision::Denied {
                reason: format!("host '{}' is outside declared io:http allowlist", ep.host),
            });
        }

        // 4. Non-loopback static targets require HTTPS by default; plaintext HTTP to a declared
        //    host requires explicit runtime endpoint approval.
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

        // Declared in manifest but not currently granted (e.g. set to Prompt or Denied).
        let any_promptable = proc_ref.declared_capabilities().iter().any(|cap| {
            let crate::runtime_services::manifest::GrantedCapability::Io(
                crate::runtime_services::manifest::IoGrant::Http(pat),
            ) = cap
            else {
                return false;
            };
            http_host_matches_pattern(&pat.as_pattern_string(), &ep.host)
                && matches!(snap.capabilities.get(cap), Some(GrantState::Prompt))
        });
        if any_promptable {
            return Ok(HttpHostPolicyDecision::RequiresApproval {
                host: ep.host,
                port,
                scheme: http_scheme_kind_from(scheme),
            });
        }

        Ok(HttpHostPolicyDecision::Denied {
            reason: format!("host '{}' is not granted in io:http allowlist", ep.host),
        })
    }
}
