//! Push delivery abstraction (`PushDeliveryPort`), deterministic in-memory delivery adapter for
//! simulations (`MemoryPushDelivery`), and native SSRF-hardened Web Push HTTP delivery adapter
//! (`NativeHttpPushDelivery`, desktop/CLI only).

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use crate::rules::PushTargetRule;
use crate::wire::PushAgentMode;

/// Future returned by [`PushDeliveryPort::deliver`].
pub type PushDeliveryFuture<'a> = Pin<Box<dyn Future<Output = PushDeliveryOutcome> + Send + 'a>>;

/// Classified result of one outbound push delivery attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PushDeliveryOutcome {
    Delivered,
    Gone,
    PayloadTooLarge,
    RateLimited { retry_after_ms: Option<u64> },
    AuthRejected,
    TransientError(String),
}

/// Complete outbound push HTTP delivery specification produced by the Push Agent.
#[derive(Clone, Eq, PartialEq)]
pub struct PushDeliveryRequest {
    pub endpoint: String,
    pub encrypted_body: Vec<u8>,
    pub vapid_authorization: Option<String>,
    pub ttl_secs: u32,
    pub topic: Option<String>,
    pub mode: PushAgentMode,
    pub allowed_rules: Vec<PushTargetRule>,
    pub allow_private_lan_targets: bool,
}

impl fmt::Debug for PushDeliveryRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushDeliveryRequest")
            .field("endpoint_len", &self.endpoint.len())
            .field("encrypted_body_len", &self.encrypted_body.len())
            .field(
                "has_vapid_authorization",
                &self.vapid_authorization.is_some(),
            )
            .field("ttl_secs", &self.ttl_secs)
            .field("topic", &self.topic)
            .field("mode", &self.mode)
            .field("allowed_rules_len", &self.allowed_rules.len())
            .field("allow_private_lan_targets", &self.allow_private_lan_targets)
            .finish()
    }
}

/// Validates RFC 8030 Web Push `Topic` header syntax (`1..=32` URL-safe base64url characters).
pub fn is_valid_webpush_topic(topic: &str) -> bool {
    !topic.is_empty()
        && topic.len() <= 32
        && topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Port abstracting outbound Web Push / UnifiedPush HTTP delivery.
pub trait PushDeliveryPort: Send + Sync {
    fn deliver(&self, request: PushDeliveryRequest) -> PushDeliveryFuture<'_>;
}

/// Deterministic in-memory push delivery sink for unit tests and DST chaos simulations.
#[derive(Default)]
pub struct MemoryPushDelivery {
    sent: Mutex<Vec<PushDeliveryRequest>>,
    scripted_outcomes: Mutex<VecDeque<PushDeliveryOutcome>>,
}

impl MemoryPushDelivery {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues scripted delivery outcomes consumed in FIFO order; once empty, returns `Delivered`.
    pub fn push_outcomes(&self, outcomes: impl IntoIterator<Item = PushDeliveryOutcome>) {
        if let Ok(mut guard) = self.scripted_outcomes.lock() {
            guard.extend(outcomes);
        }
    }

    pub fn sent_requests(&self) -> Vec<PushDeliveryRequest> {
        self.sent.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn sent_count(&self) -> usize {
        self.sent.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn clear_sent(&self) {
        if let Ok(mut guard) = self.sent.lock() {
            guard.clear();
        }
    }
}

impl PushDeliveryPort for MemoryPushDelivery {
    fn deliver(&self, request: PushDeliveryRequest) -> PushDeliveryFuture<'_> {
        Box::pin(async move {
            if let Ok(mut guard) = self.sent.lock() {
                guard.push(request);
            }
            if let Ok(mut queue) = self.scripted_outcomes.lock()
                && let Some(next) = queue.pop_front()
            {
                return next;
            }
            PushDeliveryOutcome::Delivered
        })
    }
}

/// Parses an RFC 9110 integer-seconds `Retry-After` header into clamped milliseconds.
pub fn parse_retry_after_ms(raw: Option<&str>) -> Option<u64> {
    let trimmed = raw?.trim();
    let secs = trimmed.parse::<u64>().ok()?;
    let clamped_secs = secs.clamp(1, 3_600);
    Some(clamped_secs.saturating_mul(1_000))
}

/// Classifies an HTTP status code and optional `Retry-After` header into [`PushDeliveryOutcome`].
pub fn classify_push_http_status(status: u16, retry_after: Option<&str>) -> PushDeliveryOutcome {
    match status {
        200..=299 => PushDeliveryOutcome::Delivered,
        404 | 410 => PushDeliveryOutcome::Gone,
        413 => PushDeliveryOutcome::PayloadTooLarge,
        429 => PushDeliveryOutcome::RateLimited {
            retry_after_ms: parse_retry_after_ms(retry_after),
        },
        401 | 403 => PushDeliveryOutcome::AuthRejected,
        300..=399 => {
            PushDeliveryOutcome::TransientError(format!("push target redirected (HTTP {status})"))
        }
        other => PushDeliveryOutcome::TransientError(format!("push HTTP status {other}")),
    }
}

#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
mod native {
    use std::num::NonZeroU16;
    use std::sync::Arc;

    use url::Url;

    use super::{
        PushDeliveryFuture, PushDeliveryOutcome, PushDeliveryPort, PushDeliveryRequest,
        classify_push_http_status,
    };
    use crate::rules::validate_push_target_url;
    use crate::ssrf_http::{
        PinnedHttpClientPool, PushDnsResolver, SystemPushDnsResolver, send_pinned_post,
    };

    /// Production RFC 8030 / 8291 / 8292 Web Push HTTP delivery engine with DNS pinning, SSRF
    /// blocking, `.no_proxy()`, zero-redirect policy, and bounded response reads.
    pub struct NativeHttpPushDelivery {
        dns: Arc<dyn PushDnsResolver>,
        pool: Arc<PinnedHttpClientPool>,
    }

    impl Default for NativeHttpPushDelivery {
        fn default() -> Self {
            Self::new()
        }
    }

    impl NativeHttpPushDelivery {
        pub fn new() -> Self {
            Self {
                dns: Arc::new(SystemPushDnsResolver),
                pool: Arc::new(PinnedHttpClientPool::new()),
            }
        }

        pub fn with_dns_resolver(dns: Arc<dyn PushDnsResolver>) -> Self {
            Self {
                dns,
                pool: Arc::new(PinnedHttpClientPool::new()),
            }
        }

        pub fn build_push_headers(
            request: &PushDeliveryRequest,
        ) -> Result<Vec<(&'static str, String)>, String> {
            let mut headers = Vec::with_capacity(6);
            headers.push(("Content-Type", "application/octet-stream".to_owned()));
            headers.push(("Content-Encoding", "aes128gcm".to_owned()));
            headers.push(("TTL", request.ttl_secs.to_string()));
            headers.push(("Urgency", "high".to_owned()));
            if let Some(ref topic) = request.topic {
                if !super::is_valid_webpush_topic(topic) {
                    return Err("invalid RFC 8030 Topic header".to_owned());
                }
                headers.push(("Topic", topic.clone()));
            }
            if let Some(ref auth) = request.vapid_authorization {
                headers.push(("Authorization", auth.clone()));
            }
            Ok(headers)
        }

        /// Executes the outbound HTTP POST against an already-parsed `(url, host, port)` through
        /// the exact pinned-DNS SSRF-hardened client pool and maps the response to
        /// [`PushDeliveryOutcome`].
        pub async fn deliver_parsed_url(
            &self,
            url: &Url,
            host: &str,
            port: NonZeroU16,
            request: &PushDeliveryRequest,
            effective_allow_private_lan: bool,
        ) -> PushDeliveryOutcome {
            let headers = match Self::build_push_headers(request) {
                Ok(h) => h,
                Err(err) => return PushDeliveryOutcome::TransientError(err),
            };
            match send_pinned_post(
                url,
                host,
                port,
                &headers,
                request.encrypted_body.clone(),
                effective_allow_private_lan,
                self.dns.as_ref(),
                self.pool.as_ref(),
            )
            .await
            {
                Ok(resp) => classify_push_http_status(resp.status, resp.retry_after.as_deref()),
                Err(err) => PushDeliveryOutcome::TransientError(err.to_string()),
            }
        }
    }

    impl PushDeliveryPort for NativeHttpPushDelivery {
        fn deliver(&self, request: PushDeliveryRequest) -> PushDeliveryFuture<'_> {
            Box::pin(async move {
                let effective_private_lan =
                    matches!(request.mode, crate::wire::PushAgentMode::Private)
                        && request.allow_private_lan_targets;
                let validated = match validate_push_target_url(
                    &request.endpoint,
                    request.mode,
                    &request.allowed_rules,
                    effective_private_lan,
                ) {
                    Ok(v) => v,
                    Err(err) => return PushDeliveryOutcome::TransientError(err.to_string()),
                };
                self.deliver_parsed_url(
                    validated.url(),
                    validated.host(),
                    validated.port(),
                    &request,
                    effective_private_lan,
                )
                .await
            })
        }
    }
}

#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
pub use native::NativeHttpPushDelivery;
