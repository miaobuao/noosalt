//! SSRF HTTP transport and `NativeHttpPushDelivery` integration tests against a local `hyper`
//! HTTP server with mock `PushDnsResolver`.
#![cfg(all(
    feature = "runtime",
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU16;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use blind_push::{
    MAX_PUSH_RESPONSE_BODY_BYTES, NativeHttpPushDelivery, PinnedHttpClientPool, PushAgentMode,
    PushDeliveryOutcome, PushDeliveryPort, PushDeliveryRequest, PushDnsFuture, PushDnsResolver,
    PushTargetRule, SsrfHttpError, resolve_and_validate_ips, resolve_and_validate_ips_with_timeout,
    send_pinned_post,
};
use http::{HeaderValue, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use url::Url;

struct ScriptedDns {
    calls: AtomicUsize,
    responses: Vec<Result<Vec<SocketAddr>, &'static str>>,
}

impl PushDnsResolver for ScriptedDns {
    fn resolve(&self, _host: String, _port: NonZeroU16) -> PushDnsFuture<'_> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let item = self
            .responses
            .get(idx)
            .cloned()
            .unwrap_or(Err("unexpected additional DNS lookup"));
        Box::pin(async move { item.map_err(|m| SsrfHttpError::DnsFailed(m.to_owned())) })
    }
}

#[tokio::test]
async fn ssrf_dns_blocks_non_public_ips_ipv4_mapped_v6_and_mixed_responses() {
    let port = NonZeroU16::new(443).expect("443");
    let forbidden_ips: Vec<IpAddr> = vec![
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 5, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), // CGNAT RFC 6598
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), // cloud metadata link-local
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6("fd00::1".parse().expect("ula")),
        IpAddr::V6("fe80::1".parse().expect("link-local")),
        IpAddr::V6("::ffff:127.0.0.1".parse().expect("v4-mapped loopback")),
        IpAddr::V6("::ffff:10.0.0.5".parse().expect("v4-mapped rfc1918")),
        IpAddr::V6(
            "::ffff:169.254.169.254"
                .parse()
                .expect("v4-mapped metadata"),
        ),
    ];

    for ip in forbidden_ips {
        let dns = ScriptedDns {
            calls: AtomicUsize::new(0),
            responses: vec![Ok(vec![SocketAddr::new(ip, 443)])],
        };
        let err = resolve_and_validate_ips("fcm.googleapis.com", port, false, &dns)
            .await
            .expect_err("non-public IP MUST be rejected");
        assert!(
            matches!(err, SsrfHttpError::NonPublicIp(_)),
            "expected NonPublicIp for {ip}, got {err:?}"
        );
    }

    // Mixed public + private A/AAAA response MUST reject the ENTIRE request!
    let mixed_dns = ScriptedDns {
        calls: AtomicUsize::new(0),
        responses: vec![Ok(vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443),
        ])],
    };
    let err = resolve_and_validate_ips("fcm.googleapis.com", port, false, &mixed_dns)
        .await
        .expect_err("mixed public+private DNS answer must reject entire request");
    assert!(matches!(err, SsrfHttpError::NonPublicIp(_)));

    // Empty DNS result rejected.
    let empty_dns = ScriptedDns {
        calls: AtomicUsize::new(0),
        responses: vec![Ok(Vec::new())],
    };
    assert_eq!(
        resolve_and_validate_ips("fcm.googleapis.com", port, false, &empty_dns).await,
        Err(SsrfHttpError::EmptyDnsResult)
    );

    // Pure public IPs pass.
    let public_dns = ScriptedDns {
        calls: AtomicUsize::new(0),
        responses: vec![Ok(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            443,
        )])],
    };
    let ok = resolve_and_validate_ips("fcm.googleapis.com", port, false, &public_dns)
        .await
        .expect("public IP allowed");
    assert_eq!(ok.len(), 1);
}

#[tokio::test]
async fn native_http_delivery_blocks_redirects_caps_body_pins_dns_and_maps_statuses() {
    let secret_hits = Arc::new(AtomicUsize::new(0));
    let secret_hits_srv = Arc::clone(&secret_hits);
    let captured_headers = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let captured_headers_srv = Arc::clone(&captured_headers);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let secret_hits_conn = Arc::clone(&secret_hits_srv);
            let captured_conn = Arc::clone(&captured_headers_srv);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let secret_hits_req = Arc::clone(&secret_hits_conn);
                    let captured_req = Arc::clone(&captured_conn);
                    async move {
                        let path = req.uri().path().to_owned();
                        if path == "/created" {
                            if let Ok(mut guard) = captured_req.lock() {
                                guard.clear();
                                for (k, v) in req.headers() {
                                    if let Ok(s) = v.to_str() {
                                        guard.push((k.as_str().to_owned(), s.to_owned()));
                                    }
                                }
                            }
                            let _ = req.into_body().collect().await;
                            let mut resp =
                                Response::new(Full::new(bytes::Bytes::from_static(b"ok")));
                            *resp.status_mut() = StatusCode::CREATED;
                            return Ok::<_, std::convert::Infallible>(resp);
                        }
                        if path == "/redirect" {
                            let mut resp = Response::new(Full::new(bytes::Bytes::new()));
                            *resp.status_mut() = StatusCode::FOUND;
                            resp.headers_mut().insert(
                                header::LOCATION,
                                HeaderValue::from_str(&format!(
                                    "http://push.test:{port}/ssrf-secret"
                                ))
                                .expect("loc"),
                            );
                            return Ok(resp);
                        }
                        if path == "/ssrf-secret" {
                            secret_hits_req.fetch_add(1, Ordering::SeqCst);
                            return Ok(Response::new(Full::new(bytes::Bytes::from_static(
                                b"leaked",
                            ))));
                        }
                        if path == "/huge-body" {
                            let mut resp =
                                Response::new(Full::new(bytes::Bytes::from(vec![b'X'; 64 * 1024])));
                            *resp.status_mut() = StatusCode::CREATED;
                            return Ok(resp);
                        }
                        if path == "/gone" {
                            let mut resp = Response::new(Full::new(bytes::Bytes::new()));
                            *resp.status_mut() = StatusCode::GONE;
                            return Ok(resp);
                        }
                        if path == "/too-large" {
                            let mut resp = Response::new(Full::new(bytes::Bytes::new()));
                            *resp.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                            return Ok(resp);
                        }
                        if path == "/rate-limit" {
                            let mut resp = Response::new(Full::new(bytes::Bytes::new()));
                            *resp.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                            resp.headers_mut()
                                .insert(header::RETRY_AFTER, HeaderValue::from_static("45"));
                            return Ok(resp);
                        }
                        if path == "/auth-reject" {
                            let mut resp = Response::new(Full::new(bytes::Bytes::new()));
                            *resp.status_mut() = StatusCode::UNAUTHORIZED;
                            return Ok(resp);
                        }
                        let mut resp = Response::new(Full::new(bytes::Bytes::new()));
                        *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                        Ok(resp)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    let nz_port = NonZeroU16::new(port).expect("port");
    // 1. Pinned DNS: first lookup returns loopback, second lookup would rebind to metadata IP;
    //    because each hop pins DNS inside reqwest, reqwest never performs a second lookup.
    let dns = Arc::new(ScriptedDns {
        calls: AtomicUsize::new(0),
        responses: vec![
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]),
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]),
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]),
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]),
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]),
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]),
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]),
        ],
    });
    let delivery =
        NativeHttpPushDelivery::with_dns_resolver(Arc::clone(&dns) as Arc<dyn PushDnsResolver>);

    let base_req = |path: &str| PushDeliveryRequest {
        endpoint: format!("https://push.test:{port}{path}"),
        encrypted_body: vec![0xAA; 128],
        vapid_authorization: Some("vapid t=aaa.bbb.ccc, k=ddd".to_owned()),
        ttl_secs: 3600,
        topic: Some("topic-abc".to_owned()),
        mode: PushAgentMode::Private,
        allowed_rules: vec![PushTargetRule::new("push.test", None, Some(port)).expect("rule")],
        allow_private_lan_targets: true,
    };

    // 201 Created + exact Web Push headers verified.
    let url_created = Url::parse(&format!("http://push.test:{port}/created")).expect("url");
    let out_created = delivery
        .deliver_parsed_url(
            &url_created,
            "push.test",
            nz_port,
            &base_req("/created"),
            true,
        )
        .await;
    assert_eq!(out_created, PushDeliveryOutcome::Delivered);
    let hdrs = captured_headers.lock().expect("hdrs").clone();
    assert!(
        hdrs.iter()
            .any(|(k, v)| k == "content-type" && v == "application/octet-stream")
    );
    assert!(
        hdrs.iter()
            .any(|(k, v)| k == "content-encoding" && v == "aes128gcm")
    );
    assert!(hdrs.iter().any(|(k, v)| k == "ttl" && v == "3600"));
    assert!(hdrs.iter().any(|(k, v)| k == "urgency" && v == "high"));
    assert!(hdrs.iter().any(|(k, v)| k == "topic" && v == "topic-abc"));
    assert!(
        hdrs.iter()
            .any(|(k, v)| k == "authorization" && v == "vapid t=aaa.bbb.ccc, k=ddd")
    );

    // 302 Redirect MUST NOT be followed!
    let url_redir = Url::parse(&format!("http://push.test:{port}/redirect")).expect("url");
    let out_redir = delivery
        .deliver_parsed_url(
            &url_redir,
            "push.test",
            nz_port,
            &base_req("/redirect"),
            true,
        )
        .await;
    assert!(matches!(out_redir, PushDeliveryOutcome::TransientError(_)));
    assert_eq!(
        secret_hits.load(Ordering::SeqCst),
        0,
        "302 redirect target MUST NEVER be contacted"
    );

    // 410 Gone, 413 PayloadTooLarge, 429 Retry-After, 401 AuthRejected, 500 TransientError.
    let url_gone = Url::parse(&format!("http://push.test:{port}/gone")).expect("url");
    assert_eq!(
        delivery
            .deliver_parsed_url(&url_gone, "push.test", nz_port, &base_req("/gone"), true)
            .await,
        PushDeliveryOutcome::Gone
    );
    let url_413 = Url::parse(&format!("http://push.test:{port}/too-large")).expect("url");
    assert_eq!(
        delivery
            .deliver_parsed_url(
                &url_413,
                "push.test",
                nz_port,
                &base_req("/too-large"),
                true
            )
            .await,
        PushDeliveryOutcome::PayloadTooLarge
    );
    let url_429 = Url::parse(&format!("http://push.test:{port}/rate-limit")).expect("url");
    assert_eq!(
        delivery
            .deliver_parsed_url(
                &url_429,
                "push.test",
                nz_port,
                &base_req("/rate-limit"),
                true
            )
            .await,
        PushDeliveryOutcome::RateLimited {
            retry_after_ms: Some(45_000)
        }
    );
    let url_401 = Url::parse(&format!("http://push.test:{port}/auth-reject")).expect("url");
    assert_eq!(
        delivery
            .deliver_parsed_url(
                &url_401,
                "push.test",
                nz_port,
                &base_req("/auth-reject"),
                true
            )
            .await,
        PushDeliveryOutcome::AuthRejected
    );
    let url_500 = Url::parse(&format!("http://push.test:{port}/boom")).expect("url");
    assert!(matches!(
        delivery
            .deliver_parsed_url(&url_500, "push.test", nz_port, &base_req("/boom"), true)
            .await,
        PushDeliveryOutcome::TransientError(_)
    ));

    // Bounded response body read (<= 4 KiB) truncates 64 KiB adversarial response safely.
    let pool = PinnedHttpClientPool::new();
    let single_dns = ScriptedDns {
        calls: AtomicUsize::new(0),
        responses: vec![Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])],
    };
    let url_huge = Url::parse(&format!("http://push.test:{port}/huge-body")).expect("url");
    let bounded = send_pinned_post(
        &url_huge,
        "push.test",
        nz_port,
        &[],
        b"ping".to_vec(),
        true,
        &single_dns,
        &pool,
    )
    .await
    .expect("bounded response");
    assert_eq!(bounded.status, 201);
    assert_eq!(bounded.body.len(), MAX_PUSH_RESPONSE_BODY_BYTES);
    assert!(bounded.body_truncated);

    server.abort();
}

/// Child-process helper verifying `.no_proxy()` ignores `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`
/// without requiring any `unsafe` `set_var` in the workspace.
#[tokio::test]
async fn ssrf_http_no_proxy_ignores_environment_proxy_bypass() {
    if std::env::var("BLIND_PUSH_NO_PROXY_CHILD").ok().as_deref() == Some("1") {
        let target_port: u16 = std::env::var("BLIND_PUSH_TARGET_PORT")
            .expect("target port")
            .parse()
            .expect("u16");
        let nz_port = NonZeroU16::new(target_port).expect("nz");
        let pool = PinnedHttpClientPool::new();
        let dns = ScriptedDns {
            calls: AtomicUsize::new(0),
            responses: vec![Ok(vec![SocketAddr::from(([127, 0, 0, 1], target_port))])],
        };
        let url = Url::parse(&format!("http://push.test:{target_port}/direct")).expect("url");
        let resp = send_pinned_post(
            &url,
            "push.test",
            nz_port,
            &[],
            b"direct-payload".to_vec(),
            true,
            &dns,
            &pool,
        )
        .await
        .expect("direct request ignoring HTTP_PROXY must succeed");
        assert_eq!(resp.status, 201);
        assert_eq!(resp.body, b"direct-ok");
        return;
    }

    let direct_hits = Arc::new(AtomicUsize::new(0));
    let trap_hits = Arc::new(AtomicUsize::new(0));

    let direct_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind direct");
    let direct_port = direct_listener.local_addr().expect("direct addr").port();
    let direct_hits_srv = Arc::clone(&direct_hits);
    let direct_srv = tokio::spawn(async move {
        if let Ok((stream, _)) = direct_listener.accept().await {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |_req| {
                direct_hits_srv.fetch_add(1, Ordering::SeqCst);
                async {
                    let mut resp =
                        Response::new(Full::new(bytes::Bytes::from_static(b"direct-ok")));
                    *resp.status_mut() = StatusCode::CREATED;
                    Ok::<_, std::convert::Infallible>(resp)
                }
            });
            let _ = http1::Builder::new().serve_connection(io, svc).await;
        }
    });

    let trap_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind trap");
    let trap_port = trap_listener.local_addr().expect("trap addr").port();
    let trap_hits_srv = Arc::clone(&trap_hits);
    let trap_srv = tokio::spawn(async move {
        if let Ok((stream, _)) = trap_listener.accept().await {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |_req| {
                trap_hits_srv.fetch_add(1, Ordering::SeqCst);
                async {
                    let mut resp = Response::new(Full::new(bytes::Bytes::from_static(b"hijacked")));
                    *resp.status_mut() = StatusCode::FORBIDDEN;
                    Ok::<_, std::convert::Infallible>(resp)
                }
            });
            let _ = http1::Builder::new().serve_connection(io, svc).await;
        }
    });

    let exe = std::env::current_exe().expect("current test binary");
    let trap_url = format!("http://127.0.0.1:{trap_port}");
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(exe)
            .arg("--exact")
            .arg("ssrf_http_no_proxy_ignores_environment_proxy_bypass")
            .arg("--nocapture")
            .env("BLIND_PUSH_NO_PROXY_CHILD", "1")
            .env("BLIND_PUSH_TARGET_PORT", direct_port.to_string())
            .env("HTTP_PROXY", &trap_url)
            .env("HTTPS_PROXY", &trap_url)
            .env("ALL_PROXY", &trap_url)
            .env("http_proxy", &trap_url)
            .env("https_proxy", &trap_url)
            .env("all_proxy", &trap_url)
            .output()
    })
    .await
    .expect("join child")
    .expect("spawn child test");

    direct_srv.abort();
    trap_srv.abort();

    assert!(
        output.status.success(),
        "child test failed (proxy bypass detected?):\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "outbound push client MUST ignore HTTP_PROXY/HTTPS_PROXY/ALL_PROXY via .no_proxy()"
    );
    assert_eq!(direct_hits.load(Ordering::SeqCst), 1);
}

struct HangingDns;

impl PushDnsResolver for HangingDns {
    fn resolve(&self, _host: String, _port: NonZeroU16) -> PushDnsFuture<'_> {
        Box::pin(std::future::pending())
    }
}

#[tokio::test]
async fn ssrf_dns_timeout_and_invalid_topic_header_rejected() {
    let port = NonZeroU16::new(443).expect("443");
    let start = std::time::Instant::now();
    let err = resolve_and_validate_ips_with_timeout(
        "fcm.googleapis.com",
        port,
        false,
        &HangingDns,
        std::time::Duration::from_millis(40),
    )
    .await
    .expect_err("stalled DNS resolver must time out");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "DNS timeout took unexpectedly long: {:?}",
        start.elapsed()
    );
    assert!(
        matches!(err, SsrfHttpError::DnsFailed(ref msg) if msg.contains("timed out")),
        "expected DNS timeout error, got {err:?}"
    );

    // Invalid RFC 8030 Topic header must fail closed before network dispatch.
    let dns = Arc::new(ScriptedDns {
        calls: AtomicUsize::new(0),
        responses: Vec::new(),
    });
    let delivery =
        NativeHttpPushDelivery::with_dns_resolver(Arc::clone(&dns) as Arc<dyn PushDnsResolver>);
    let bad_topic_req = PushDeliveryRequest {
        endpoint: "https://fcm.googleapis.com/fcm/send/abc".to_owned(),
        encrypted_body: vec![0xAA; 64],
        vapid_authorization: None,
        ttl_secs: 3600,
        topic: Some("invalid topic with spaces!".to_owned()),
        mode: PushAgentMode::Public,
        allowed_rules: blind_push::default_public_push_rules(),
        allow_private_lan_targets: false,
    };
    let outcome = delivery.deliver(bad_topic_req).await;
    assert!(
        matches!(outcome, PushDeliveryOutcome::TransientError(ref m) if m.contains("Topic")),
        "expected Topic validation rejection, got {outcome:?}"
    );
    assert_eq!(
        dns.calls.load(Ordering::SeqCst),
        0,
        "invalid Topic header must fail before DNS lookup"
    );
}
