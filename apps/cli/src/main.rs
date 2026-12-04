#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

//! CLI host (`space-cli`).
//!
//! Runs the exact same `space-os` + `node-bootstrap` kernel stack without a local desktop
//! WebView, keeps accounts and Spaces synced in the background, and exposes the unified
//! Web host shell over an authenticated HTTP/WebSocket endpoint.

#[cfg(target_arch = "wasm32")]
fn main() {}

#[cfg(not(target_arch = "wasm32"))]
mod auth;
#[cfg(not(target_arch = "wasm32"))]
mod server;

#[cfg(not(target_arch = "wasm32"))]
fn main() -> std::process::ExitCode {
    native::run_cli()
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::io::Write;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::PathBuf;
    use std::process::ExitCode;

    use space_os::runtime_services::model::{
        AccountNodeState, MAX_BLIND_CACHE_MB, MAX_PUSH_AGENT_ALLOWED_RULES,
        MAX_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT, MIN_OFFLINE_SYNC_CACHE_MB,
        MIN_OFFLINE_SYNC_PER_MAILBOX_MB, MIN_PER_SOURCE_FILE_CACHE_MB,
        MIN_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT, NetworkPreferencesPatch, NodeIdentityState,
        PushAgentModeKind,
    };
    use space_os::runtime_services::{accounts, host};

    use crate::auth::{MIN_EXPLICIT_SECRET_LEN, generate_ephemeral_secret};
    use crate::server::{ServerConfig, has_embedded_web_assets, start_server};

    const DEFAULT_PORT: u16 = 8787;

    #[derive(Debug, Eq, PartialEq)]
    struct CreateBlindTokenSpec {
        label: String,
        quota_mb: Option<u64>,
    }

    #[derive(Debug, Eq, PartialEq)]
    struct CliArgs {
        data_dir: PathBuf,
        key_file: Option<PathBuf>,
        use_os_keychain: bool,
        listen_addr: Option<SocketAddr>,
        lan: bool,
        port: u16,
        secret: Option<String>,
        secret_file: Option<PathBuf>,
        web_dir: Option<PathBuf>,
        bind_addr: Option<String>,
        no_relay: bool,
        no_web: bool,
        trust_proxy: bool,
        assist_offline_sync: Option<bool>,
        offline_sync_cache_mb: Option<u64>,
        offline_sync_per_mailbox_mb: Option<u32>,
        blind_file_cache_mb: Option<u64>,
        per_source_file_cache_mb: Option<u32>,
        blind_custodian_whitelist_only: Option<bool>,
        auto_blind_file_max_mb: Option<u32>,
        blind_dedicated_only: Option<bool>,
        add_dedicated_blind: Vec<String>,
        create_blind_token: Vec<CreateBlindTokenSpec>,
        print_blind_uri: bool,
        push_agent_mode: Option<PushAgentModeKind>,
        push_agent_rules: Vec<String>,
        push_agent_max_mailboxes: Option<u16>,
        push_agent_vapid_subject: Option<String>,
        push_agent_allow_private_lan: Option<bool>,
        print_push_uri: bool,
        show_help: bool,
    }

    fn write_stdout(line: &str) {
        let mut out = std::io::stdout().lock();
        if out.write_all(line.as_bytes()).is_ok() && out.write_all(b"\n").is_err() {
            // Best-effort stdout logging.
        }
    }

    fn write_stderr(line: &str) {
        let mut err = std::io::stderr().lock();
        if err.write_all(line.as_bytes()).is_ok() && err.write_all(b"\n").is_err() {
            // Best-effort stderr logging.
        }
    }

    fn invoked_program_name() -> String {
        std::env::args()
            .next()
            .and_then(|arg0| {
                std::path::Path::new(&arg0)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(str::to_owned)
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "space-cli".to_owned())
    }

    fn print_usage() {
        let bin = invoked_program_name();
        write_stdout(&format!(
            "\
{bin} — CLI & Web console host for NAS / VPS / Docker

USAGE:
  {bin} [OPTIONS]

OPTIONS:
  --data-dir <PATH>        Persistent workspace directory (default: ~/.space-cli)
  --listen <IP:PORT>       Explicit HTTP listen address (overrides --lan and --port)
  --lan                    Bind HTTP server on 0.0.0.0 instead of 127.0.0.1
  --port <PORT>            HTTP listen port (default: 8787)
  --secret <TOKEN>         Explicit access secret (min 16 chars; auto-generated if omitted)
  --secret-file <PATH>     Read access secret from a file (min 16 chars)
  --web-dir <PATH>         Path to built apps/host/dist Web shell bundle
  --key-file <PATH>        Override local master key file prefix (default: <data-dir>/master.key)
  --use-os-keychain        Use OS keychain / Secret Service instead of local key file
  --bind <ADDR>            Explicit P2P UDP bind address (e.g. 0.0.0.0:0)
  --no-relay               Disable P2P relays (direct / LAN only)
  --no-web                 Run background sync workspace without starting HTTP server
  --trust-proxy            Trust X-Forwarded-Proto / Forwarded HTTPS headers from a reverse proxy
  --assist-offline-sync    Volunteer encrypted cache capacity to assist offline network sync
  --no-assist-offline-sync Disable offline sync blind custodian volunteering
  --offline-sync-cache-mb <MB>
                           Message mailbox pool capacity in MiB (>= 64, default: 512)
  --offline-sync-per-mailbox-mb <MB>
                           Per-mailbox FIFO ring cap in MiB (>= 1, default: 16)
  --blind-file-cache-mb <MB>
                           File chunk pool capacity in MiB (>= 0; 0 disables file hosting, default: 2048)
  --per-source-file-cache-mb <MB>
                           Per-source fair-share file chunk cap in MiB (>= 8, default: 64)
  --blind-whitelist-only   Stay off public DHT; serve only same-account devices and Access Tokens
  --no-blind-whitelist-only
                           Allow public Blind DHT participation when volunteering
  --auto-blind-file-max-mb <MB>
                           Auto background blind file push ceiling in MiB (>= 0; 0 = manual only, default: 64)
  --blind-dedicated-only   Route outbound blind traffic strictly to configured dedicated nodes
  --no-blind-dedicated-only
                           Allow public Blind DHT fallback alongside dedicated nodes
  --add-dedicated-blind <URI>
                           Add a dedicated blind custodian URI (blind://v1/...) on boot (repeatable)
  --create-blind-token <LABEL[:QUOTA_MB]>
                           Issue a whitelist Access Token and print its blind://v1/... URI on boot
  --print-blind-uri        Print this node's shareable same-account blind://v1/... URI on boot
  --push-agent-mode <off|private|public>
                           Blind Push Agent operating mode (default: off)
  --push-agent-rule <RULE> Allow outbound Web Push / UnifiedPush target rule (repeatable, e.g. 'ntfy.example.com/up*')
  --push-agent-max-mailboxes <N>
                           Maximum watched mailboxes per push client (1..=512, default: 128)
  --push-agent-vapid-subject <URI>
                           VAPID operator contact URI (mailto:... or https://...)
  --push-agent-allow-private-lan
                           Permit private/LAN UnifiedPush endpoints (private mode only)
  --no-push-agent-allow-private-lan
                           Forbid private/LAN UnifiedPush endpoints
  --print-push-uri         Print this node's token-free push-agent://v1/... URI and VAPID public key on boot
  -h, --help               Show this help message"
        ));
    }

    fn default_data_dir() -> PathBuf {
        #[cfg(windows)]
        {
            if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
                let trimmed = local_app_data.trim();
                if !trimmed.is_empty() {
                    return PathBuf::from(trimmed).join("space-cli");
                }
            }
            if let Ok(profile) = std::env::var("USERPROFILE") {
                let trimmed = profile.trim();
                if !trimmed.is_empty() {
                    return PathBuf::from(trimmed).join(".space-cli");
                }
            }
        }
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            let trimmed = xdg.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join("space-cli");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join(".space-cli");
            }
        }
        PathBuf::from("space-cli-data")
    }

    fn parse_create_blind_token_spec(raw: &str) -> Result<CreateBlindTokenSpec, String> {
        let (raw_label, quota_mb) = match raw.rsplit_once(':') {
            Some((lbl, quota_str)) => {
                let parsed_quota = quota_str
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| format!("invalid quota MiB in --create-blind-token '{raw}'"))?;
                let _ = host::validate_blind_quota_mb(Some(parsed_quota))
                    .map_err(|e| format!("invalid --create-blind-token '{raw}': {}", e.message))?;
                (lbl, Some(parsed_quota))
            }
            None => (raw, None),
        };
        let label = host::validate_blind_token_label(raw_label)
            .map_err(|e| format!("invalid --create-blind-token '{raw}': {}", e.message))?;
        Ok(CreateBlindTokenSpec { label, quota_mb })
    }

    fn parse_cli_args(args: impl IntoIterator<Item = String>) -> Result<CliArgs, String> {
        let mut iter = args.into_iter();
        let mut data_dir: Option<PathBuf> = None;
        let mut key_file: Option<PathBuf> = None;
        let mut use_os_keychain = false;
        let mut listen_addr: Option<SocketAddr> = None;
        let mut lan = false;
        let mut port = DEFAULT_PORT;
        let mut secret: Option<String> = None;
        let mut secret_file: Option<PathBuf> = None;
        let mut web_dir: Option<PathBuf> = None;
        let mut bind_addr: Option<String> = None;
        let mut no_relay = false;
        let mut no_web = false;
        let mut trust_proxy = false;
        let mut assist_offline_sync: Option<bool> = None;
        let mut offline_sync_cache_mb: Option<u64> = None;
        let mut offline_sync_per_mailbox_mb: Option<u32> = None;
        let mut blind_file_cache_mb: Option<u64> = None;
        let mut per_source_file_cache_mb: Option<u32> = None;
        let mut blind_custodian_whitelist_only: Option<bool> = None;
        let mut auto_blind_file_max_mb: Option<u32> = None;
        let mut blind_dedicated_only: Option<bool> = None;
        let mut add_dedicated_blind: Vec<String> = Vec::new();
        let mut create_blind_token: Vec<CreateBlindTokenSpec> = Vec::new();
        let mut print_blind_uri = false;
        let mut push_agent_mode: Option<PushAgentModeKind> = None;
        let mut push_agent_rules: Vec<String> = Vec::new();
        let mut push_agent_max_mailboxes: Option<u16> = None;
        let mut push_agent_vapid_subject: Option<String> = None;
        let mut push_agent_allow_private_lan: Option<bool> = None;
        let mut print_push_uri = false;
        let mut show_help = false;

        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "-h" | "--help" => show_help = true,
                "--data-dir" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--data-dir requires a path".to_owned())?;
                    data_dir = Some(PathBuf::from(val));
                }
                "--key-file" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--key-file requires a path".to_owned())?;
                    key_file = Some(PathBuf::from(val));
                }
                "--use-os-keychain" => use_os_keychain = true,
                "--listen" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--listen requires an IP:PORT address".to_owned())?;
                    let parsed = val
                        .parse::<SocketAddr>()
                        .map_err(|_| format!("invalid --listen address '{val}'"))?;
                    listen_addr = Some(parsed);
                }
                "--lan" => lan = true,
                "--port" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--port requires a port number".to_owned())?;
                    port = val
                        .parse::<u16>()
                        .map_err(|_| format!("invalid --port value '{val}'"))?;
                }
                "--secret" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--secret requires a token value".to_owned())?;
                    secret = Some(val);
                }
                "--secret-file" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--secret-file requires a path".to_owned())?;
                    secret_file = Some(PathBuf::from(val));
                }
                "--web-dir" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--web-dir requires a directory path".to_owned())?;
                    web_dir = Some(PathBuf::from(val));
                }
                "--bind" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--bind requires an address".to_owned())?;
                    bind_addr = Some(val);
                }
                "--no-relay" => no_relay = true,
                "--no-web" => no_web = true,
                "--trust-proxy" => trust_proxy = true,
                "--assist-offline-sync" => assist_offline_sync = Some(true),
                "--no-assist-offline-sync" => assist_offline_sync = Some(false),
                "--offline-sync-cache-mb" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--offline-sync-cache-mb requires a MiB value".to_owned())?;
                    let parsed = val
                        .parse::<u64>()
                        .map_err(|_| format!("invalid --offline-sync-cache-mb value '{val}'"))?;
                    if !(MIN_OFFLINE_SYNC_CACHE_MB..=MAX_BLIND_CACHE_MB).contains(&parsed) {
                        return Err(format!(
                            "--offline-sync-cache-mb must be between {MIN_OFFLINE_SYNC_CACHE_MB} and {MAX_BLIND_CACHE_MB}"
                        ));
                    }
                    offline_sync_cache_mb = Some(parsed);
                }
                "--offline-sync-per-mailbox-mb" => {
                    let val = iter.next().ok_or_else(|| {
                        "--offline-sync-per-mailbox-mb requires a MiB value".to_owned()
                    })?;
                    let parsed = val.parse::<u32>().map_err(|_| {
                        format!("invalid --offline-sync-per-mailbox-mb value '{val}'")
                    })?;
                    if parsed < MIN_OFFLINE_SYNC_PER_MAILBOX_MB {
                        return Err(format!(
                            "--offline-sync-per-mailbox-mb must be at least {MIN_OFFLINE_SYNC_PER_MAILBOX_MB}"
                        ));
                    }
                    offline_sync_per_mailbox_mb = Some(parsed);
                }
                "--blind-file-cache-mb" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--blind-file-cache-mb requires a MiB value".to_owned())?;
                    let parsed = val
                        .parse::<u64>()
                        .map_err(|_| format!("invalid --blind-file-cache-mb value '{val}'"))?;
                    if parsed > MAX_BLIND_CACHE_MB {
                        return Err(format!(
                            "--blind-file-cache-mb must be at most {MAX_BLIND_CACHE_MB}"
                        ));
                    }
                    blind_file_cache_mb = Some(parsed);
                }
                "--per-source-file-cache-mb" => {
                    let val = iter.next().ok_or_else(|| {
                        "--per-source-file-cache-mb requires a MiB value".to_owned()
                    })?;
                    let parsed = val
                        .parse::<u32>()
                        .map_err(|_| format!("invalid --per-source-file-cache-mb value '{val}'"))?;
                    if parsed < MIN_PER_SOURCE_FILE_CACHE_MB {
                        return Err(format!(
                            "--per-source-file-cache-mb must be at least {MIN_PER_SOURCE_FILE_CACHE_MB}"
                        ));
                    }
                    per_source_file_cache_mb = Some(parsed);
                }
                "--blind-whitelist-only" => blind_custodian_whitelist_only = Some(true),
                "--no-blind-whitelist-only" => blind_custodian_whitelist_only = Some(false),
                "--auto-blind-file-max-mb" => {
                    let val = iter.next().ok_or_else(|| {
                        "--auto-blind-file-max-mb requires a MiB value".to_owned()
                    })?;
                    let parsed = val
                        .parse::<u32>()
                        .map_err(|_| format!("invalid --auto-blind-file-max-mb value '{val}'"))?;
                    auto_blind_file_max_mb = Some(parsed);
                }
                "--blind-dedicated-only" => blind_dedicated_only = Some(true),
                "--no-blind-dedicated-only" => blind_dedicated_only = Some(false),
                "--add-dedicated-blind" => {
                    let val = iter.next().ok_or_else(|| {
                        "--add-dedicated-blind requires a blind://v1/... URI".to_owned()
                    })?;
                    let _ = host::validate_dedicated_blind_uri(&val)
                        .map_err(|e| format!("invalid --add-dedicated-blind URI: {}", e.message))?;
                    add_dedicated_blind.push(val);
                }
                "--create-blind-token" => {
                    let val = iter.next().ok_or_else(|| {
                        "--create-blind-token requires LABEL[:QUOTA_MB]".to_owned()
                    })?;
                    create_blind_token.push(parse_create_blind_token_spec(&val)?);
                }
                "--print-blind-uri" => print_blind_uri = true,
                "--push-agent-mode" => {
                    let val = iter.next().ok_or_else(|| {
                        "--push-agent-mode requires one of: off, private, public".to_owned()
                    })?;
                    let parsed = PushAgentModeKind::parse(&val).ok_or_else(|| {
                        format!(
                            "invalid --push-agent-mode '{val}' (expected off, private, or public)"
                        )
                    })?;
                    push_agent_mode = Some(parsed);
                }
                "--push-agent-rule" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--push-agent-rule requires a target rule".to_owned())?;
                    let canonical = host::validate_push_agent_rule_str(&val)
                        .map_err(|e| format!("invalid --push-agent-rule '{val}': {}", e.message))?;
                    if !push_agent_rules
                        .iter()
                        .any(|existing| existing == &canonical)
                    {
                        if push_agent_rules.len() >= MAX_PUSH_AGENT_ALLOWED_RULES {
                            return Err(format!(
                                "too many --push-agent-rule entries (max {MAX_PUSH_AGENT_ALLOWED_RULES})"
                            ));
                        }
                        push_agent_rules.push(canonical);
                    }
                }
                "--push-agent-max-mailboxes" => {
                    let val = iter.next().ok_or_else(|| {
                        "--push-agent-max-mailboxes requires an integer between 1 and 512"
                            .to_owned()
                    })?;
                    let parsed = val
                        .parse::<u16>()
                        .map_err(|_| format!("invalid --push-agent-max-mailboxes value '{val}'"))?;
                    if !(MIN_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT
                        ..=MAX_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT)
                        .contains(&parsed)
                    {
                        return Err(format!(
                            "--push-agent-max-mailboxes must be between {MIN_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT} and {MAX_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT}"
                        ));
                    }
                    push_agent_max_mailboxes = Some(parsed);
                }
                "--push-agent-vapid-subject" => {
                    let val = iter.next().ok_or_else(|| {
                        "--push-agent-vapid-subject requires a mailto:... or https://... URI"
                            .to_owned()
                    })?;
                    let canonical = host::validate_push_vapid_subject(&val).map_err(|e| {
                        format!("invalid --push-agent-vapid-subject '{val}': {}", e.message)
                    })?;
                    push_agent_vapid_subject = Some(canonical);
                }
                "--push-agent-allow-private-lan" => push_agent_allow_private_lan = Some(true),
                "--no-push-agent-allow-private-lan" => push_agent_allow_private_lan = Some(false),
                "--print-push-uri" => print_push_uri = true,
                other => return Err(format!("unknown argument '{other}'")),
            }
        }

        if secret.is_some() && secret_file.is_some() {
            return Err("cannot specify both --secret and --secret-file".to_owned());
        }
        if use_os_keychain && key_file.is_some() {
            return Err("cannot specify both --key-file and --use-os-keychain".to_owned());
        }
        if push_agent_allow_private_lan == Some(true)
            && matches!(
                push_agent_mode,
                Some(PushAgentModeKind::Public) | Some(PushAgentModeKind::Off)
            )
        {
            return Err(
                "--push-agent-allow-private-lan is only permitted with --push-agent-mode private"
                    .to_owned(),
            );
        }

        Ok(CliArgs {
            data_dir: data_dir.unwrap_or_else(default_data_dir),
            key_file,
            use_os_keychain,
            listen_addr,
            lan,
            port,
            secret,
            secret_file,
            web_dir,
            bind_addr,
            no_relay,
            no_web,
            trust_proxy,
            assist_offline_sync,
            offline_sync_cache_mb,
            offline_sync_per_mailbox_mb,
            blind_file_cache_mb,
            per_source_file_cache_mb,
            blind_custodian_whitelist_only,
            auto_blind_file_max_mb,
            blind_dedicated_only,
            add_dedicated_blind,
            create_blind_token,
            print_blind_uri,
            push_agent_mode,
            push_agent_rules,
            push_agent_max_mailboxes,
            push_agent_vapid_subject,
            push_agent_allow_private_lan,
            print_push_uri,
            show_help,
        })
    }

    fn resolve_listen_addr(args: &CliArgs) -> SocketAddr {
        if let Some(explicit) = args.listen_addr {
            return explicit;
        }
        let ip = if args.lan {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        SocketAddr::new(ip, args.port)
    }

    fn resolve_secret(args: &CliArgs) -> Result<(String, bool), String> {
        if let Some(ref raw) = args.secret {
            let trimmed = raw.trim().to_owned();
            if trimmed.len() < MIN_EXPLICIT_SECRET_LEN {
                return Err(format!(
                    "--secret must be at least {MIN_EXPLICIT_SECRET_LEN} characters long"
                ));
            }
            return Ok((trimmed, false));
        }
        if let Some(ref path) = args.secret_file {
            let raw = std::fs::read_to_string(path)
                .map_err(|e| format!("read --secret-file '{}': {e}", path.display()))?;
            let trimmed = raw.trim().to_owned();
            if trimmed.len() < MIN_EXPLICIT_SECRET_LEN {
                return Err(format!(
                    "secret in '{}' must be at least {MIN_EXPLICIT_SECRET_LEN} characters long",
                    path.display()
                ));
            }
            return Ok((trimmed, false));
        }
        let generated = generate_ephemeral_secret()?;
        Ok((generated, true))
    }

    fn detect_web_dir(explicit: Option<PathBuf>) -> Option<PathBuf> {
        if let Some(dir) = explicit {
            return Some(dir);
        }
        if let Ok(env_dir) = std::env::var("SPACE_WEB_DIR") {
            let trimmed = env_dir.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if p.join("index.html").is_file() {
                    return Some(p);
                }
            }
        }
        // When built with embedded Web shell assets, serve directly from the single binary
        // unless the user explicitly passed `--web-dir` or `SPACE_WEB_DIR`.
        if has_embedded_web_assets() {
            return None;
        }
        [
            PathBuf::from("apps/host/dist"),
            PathBuf::from("../host/dist"),
            PathBuf::from("dist"),
        ]
        .into_iter()
        .find(|candidate| candidate.join("index.html").is_file())
    }

    pub fn run_cli() -> ExitCode {
        let args = match parse_cli_args(std::env::args().skip(1)) {
            Ok(parsed) => parsed,
            Err(msg) => {
                write_stderr(&format!("Error: {msg}"));
                write_stderr("Run with --help for usage.");
                return ExitCode::from(2);
            }
        };

        if args.show_help {
            print_usage();
            return ExitCode::SUCCESS;
        }

        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                write_stderr(&format!("Failed to initialize async runtime: {e}"));
                return ExitCode::FAILURE;
            }
        };

        match rt.block_on(run_async(args)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => {
                write_stderr(&format!("Error: {msg}"));
                ExitCode::FAILURE
            }
        }
    }

    #[cfg(all(
        not(target_arch = "wasm32"),
        not(target_os = "android"),
        not(target_os = "ios")
    ))]
    fn apply_push_agent_cli_overrides(args: &CliArgs, patch: &mut NetworkPreferencesPatch) {
        patch.push_agent_mode = args.push_agent_mode;
        if !args.push_agent_rules.is_empty() {
            patch.push_agent_allowed_rules = Some(args.push_agent_rules.clone());
        }
        patch.push_agent_max_mailboxes_per_client = args.push_agent_max_mailboxes;
        patch.push_agent_vapid_subject = args.push_agent_vapid_subject.clone();
        patch.push_agent_allow_private_lan_targets = args.push_agent_allow_private_lan;
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    fn apply_push_agent_cli_overrides(_args: &CliArgs, _patch: &mut NetworkPreferencesPatch) {}

    #[cfg(all(
        not(target_arch = "wasm32"),
        not(target_os = "android"),
        not(target_os = "ios")
    ))]
    async fn print_push_agent_uri(active_node_id: u64) -> Result<(), String> {
        let push_status = host::push_agent_public_status(active_node_id)
            .await
            .map_err(|e| format!("read push agent status ({:?}): {}", e.code, e.message))?;
        if !push_status.platform_supported {
            return Err("Push Agent hosting is not supported on this platform".to_owned());
        }
        if push_status.mode == PushAgentModeKind::Off {
            return Err(
                "Push Agent is disabled (mode=off); pass --push-agent-mode private or --push-agent-mode public before using --print-push-uri"
                    .to_owned(),
            );
        }
        let uri = push_status.public_uri.ok_or_else(|| {
            "Push Agent public URI is not available yet (ensure node identity is unlocked and reachable)".to_owned()
        })?;
        let vapid_hex = push_status.vapid_public_key_hex.ok_or_else(|| {
            "Push Agent VAPID public key is not available yet (ensure node identity is unlocked)"
                .to_owned()
        })?;
        write_stdout(&format!(
            "Push Agent Public URI (token-free, mode={}): {uri}",
            push_status.mode.as_str()
        ));
        write_stdout(&format!("Push Agent VAPID Public Key (hex): {vapid_hex}"));
        Ok(())
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    async fn print_push_agent_uri(_active_node_id: u64) -> Result<(), String> {
        Err("Push Agent hosting is not supported on mobile platforms".to_owned())
    }

    fn validate_effective_push_agent_flags(
        args: &CliArgs,
        effective_mode: PushAgentModeKind,
    ) -> Result<(), String> {
        if args.push_agent_allow_private_lan == Some(true)
            && effective_mode != PushAgentModeKind::Private
        {
            return Err(format!(
                "--push-agent-allow-private-lan requires effective Push Agent mode 'private' (current mode is '{}'); pass --push-agent-mode private",
                effective_mode.as_str()
            ));
        }
        Ok(())
    }

    async fn execute_cli_startup_actions(
        args: &CliArgs,
        workspace: &space_os::runtime_services::model::AccountsWorkspace,
    ) -> Result<(), String> {
        validate_effective_push_agent_flags(args, workspace.preferences.network.push_agent_mode)?;

        if !args.add_dedicated_blind.is_empty()
            || !args.create_blind_token.is_empty()
            || args.print_blind_uri
            || args.print_push_uri
        {
            let active_node_id = workspace
                .accounts
                .iter()
                .find(|acct| acct.account_id == workspace.active_account_id)
                .and_then(|acct| match acct.node_state {
                    AccountNodeState::Open { node_id } => Some(node_id),
                    AccountNodeState::Closed | AccountNodeState::Failed { .. } => None,
                })
                .ok_or_else(|| {
                    "active account node is not open; cannot execute CLI node actions".to_owned()
                })?;

            if !args.add_dedicated_blind.is_empty()
                || !args.create_blind_token.is_empty()
                || args.print_push_uri
            {
                let status = host::node_status(active_node_id)
                    .await
                    .map_err(|e| format!("read node status ({:?}): {}", e.code, e.message))?;
                match status.identity {
                    NodeIdentityState::Unlocked { .. } => {}
                    NodeIdentityState::Locked => {
                        host::unlock_node(active_node_id).await.map_err(|e| {
                            format!("unlock active node ({:?}): {}", e.code, e.message)
                        })?;
                    }
                    NodeIdentityState::Uninitialized => {
                        return Err(
                            "active node identity is not initialized yet; initialize or recover an account first before using --add-dedicated-blind, --create-blind-token, or --print-push-uri"
                                .to_owned(),
                        );
                    }
                }
            }

            for uri in &args.add_dedicated_blind {
                let view = host::blind_add_dedicated_node(active_node_id, uri.clone())
                    .await
                    .map_err(|e| {
                        format!(
                            "add dedicated blind custodian ({:?}): {}",
                            e.code, e.message
                        )
                    })?;
                write_stdout(&format!(
                    "Dedicated blind custodian configured ({} total configured).",
                    view.nodes.len()
                ));
            }

            for spec in &args.create_blind_token {
                let issued = host::blind_create_access_token(
                    active_node_id,
                    spec.label.clone(),
                    spec.quota_mb,
                )
                .await
                .map_err(|e| {
                    format!(
                        "create blind access token '{}' ({:?}): {}",
                        spec.label, e.code, e.message
                    )
                })?;
                let quota_desc = match issued.quota_mb {
                    Some(mb) => format!("{mb} MiB"),
                    None => "unlimited".to_owned(),
                };
                write_stdout(&format!(
                    "Blind Access Token created [label='{}', id={}, quota={}]:",
                    issued.label, issued.token_id_hex, quota_desc
                ));
                write_stdout(&format!("  {}", issued.connection_uri));
            }

            if args.print_blind_uri {
                let blind_status =
                    host::blind_custodian_status(active_node_id)
                        .await
                        .map_err(|e| {
                            format!("read blind custodian status ({:?}): {}", e.code, e.message)
                        })?;
                write_stdout(&format!(
                    "Blind Custodian Self URI (same-account): {}",
                    blind_status.self_connection_uri
                ));
            }

            if args.print_push_uri {
                print_push_agent_uri(active_node_id).await?;
            }
        }
        Ok(())
    }

    async fn run_async(args: CliArgs) -> Result<(), String> {
        std::fs::create_dir_all(&args.data_dir)
            .map_err(|e| format!("create data directory '{}': {e}", args.data_dir.display()))?;

        let data_dir_str = args.data_dir.to_string_lossy().into_owned();
        let key_file_str = if args.use_os_keychain {
            None
        } else {
            let kf = args
                .key_file
                .clone()
                .unwrap_or_else(|| args.data_dir.join("master.key"));
            Some(kf.to_string_lossy().into_owned())
        };

        node_bootstrap::ensure_platform_driver_registered();

        // Apply any CLI blind custodian & Push Agent network overrides BEFORE opening account
        // nodes so whitelist-only, dedicated-only, volunteering, and Push Agent policy flags take
        // effect on tick zero.
        let mut network_overrides = NetworkPreferencesPatch {
            assist_offline_sync: args.assist_offline_sync,
            offline_sync_cache_mb: args.offline_sync_cache_mb,
            offline_sync_per_mailbox_mb: args.offline_sync_per_mailbox_mb,
            blind_file_cache_mb: args.blind_file_cache_mb,
            per_source_file_cache_mb: args.per_source_file_cache_mb,
            blind_custodian_whitelist_only: args.blind_custodian_whitelist_only,
            auto_blind_file_max_mb: args.auto_blind_file_max_mb,
            blind_dedicated_only: args.blind_dedicated_only,
            ..NetworkPreferencesPatch::default()
        };
        apply_push_agent_cli_overrides(&args, &mut network_overrides);

        // Boot the workspace immediately so syncing stays alive 24/7 even with zero browsers open.
        let workspace = accounts::open_accounts_workspace_with_network_overrides(
            data_dir_str.clone(),
            key_file_str.clone(),
            args.bind_addr.clone(),
            args.no_relay,
            network_overrides,
        )
        .await
        .map_err(|e| format!("open workspace ({:?}): {}", e.code, e.message))?;

        let run_result: Result<(), String> = async {
            execute_cli_startup_actions(&args, &workspace).await?;

            write_stdout(&format!(
                "Workspace ready: {} ({} account slot(s))",
                workspace.root_dir,
                workspace.accounts.len()
            ));

            let server_handle = if args.no_web {
                write_stdout("HTTP console disabled (--no-web); background sync running.");
                None
            } else {
                let listen_addr = resolve_listen_addr(&args);
                let (secret, generated) = resolve_secret(&args)?;
                let web_dir = detect_web_dir(args.web_dir.clone());
                let handle = start_server(ServerConfig {
                    listen_addr,
                    data_dir: data_dir_str.clone(),
                    key_file: key_file_str.clone(),
                    bind_addr: args.bind_addr.clone(),
                    no_relay: args.no_relay,
                    trust_proxy: args.trust_proxy,
                    web_dir: web_dir.clone(),
                    secret: secret.clone(),
                })
                .await?;

                let bound = handle.local_addr();
                if bound.ip().is_unspecified() {
                    write_stdout(&format!(
                        "Web console listening on LAN: http://0.0.0.0:{} (local: http://127.0.0.1:{})",
                        bound.port(),
                        bound.port()
                    ));
                    write_stderr(
                        "Notice: --lan exposes HTTP on your local network. Use only on a trusted LAN or behind a TLS reverse proxy / VPN.",
                    );
                } else {
                    write_stdout(&format!("Web console listening on: http://{bound}"));
                }
                if let Some(dir) = web_dir {
                    write_stdout(&format!("Serving Web UI override from: {}", dir.display()));
                } else if has_embedded_web_assets() {
                    write_stdout("Serving embedded single-binary Web UI bundle.");
                } else {
                    write_stderr(
                        "Warning: no embedded or local apps/host/dist found; run `mise run build-web` or pass --web-dir <PATH>.",
                    );
                }
                if generated {
                    write_stdout(&format!("Session access secret (generated): {secret}"));
                } else {
                    write_stdout("Session access secret: configured via CLI flag/file.");
                }
                Some(handle)
            };

            write_stdout("CLI host running (press Ctrl+C to stop)...");
            wait_for_shutdown_signal().await;
            write_stdout("Shutting down CLI host...");

            if let Some(handle) = server_handle {
                handle.shutdown().await;
            }
            Ok(())
        }
        .await;

        if let Err(err) = accounts::close_accounts_workspace(data_dir_str).await {
            write_stderr(&format!(
                "Warning: close workspace ({:?}): {}",
                err.code, err.message
            ));
        }
        run_result
    }

    async fn wait_for_shutdown_signal() {
        #[cfg(unix)]
        {
            let ctrl_c = tokio::signal::ctrl_c();
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut sigterm) => {
                    tokio::select! {
                        _ = ctrl_c => {}
                        _ = sigterm.recv() => {}
                    }
                }
                Err(_) => {
                    if ctrl_c.await.is_err() {
                        // Ignore signal listener shutdown errors.
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            if tokio::signal::ctrl_c().await.is_err() {
                // Ignore signal listener shutdown errors.
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parses_cs_server_flags_and_validates_secret() {
            let defaults = parse_cli_args(Vec::<String>::new()).expect("defaults");
            assert!(!defaults.lan);
            assert_eq!(defaults.port, DEFAULT_PORT);
            assert_eq!(
                resolve_listen_addr(&defaults),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_PORT)
            );

            let lan_args = parse_cli_args(vec![
                "--data-dir".to_owned(),
                "/tmp/s".to_owned(),
                "--lan".to_owned(),
                "--port".to_owned(),
                "9090".to_owned(),
                "--secret".to_owned(),
                "short".to_owned(),
            ])
            .expect("lan args");
            assert_eq!(
                resolve_listen_addr(&lan_args),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9090)
            );
            assert!(resolve_secret(&lan_args).is_err());

            let good = parse_cli_args(vec![
                "--secret".to_owned(),
                "a-very-strong-secret-token-1234".to_owned(),
            ])
            .expect("good secret");
            let (sec, generated) = resolve_secret(&good).expect("resolve");
            assert!(!generated);
            assert_eq!(sec, "a-very-strong-secret-token-1234");

            let assist = parse_cli_args(vec![
                "--assist-offline-sync".to_owned(),
                "--offline-sync-cache-mb".to_owned(),
                "1048576".to_owned(),
                "--offline-sync-per-mailbox-mb".to_owned(),
                "32".to_owned(),
                "--blind-file-cache-mb".to_owned(),
                "2097152".to_owned(),
                "--per-source-file-cache-mb".to_owned(),
                "128".to_owned(),
                "--blind-whitelist-only".to_owned(),
                "--auto-blind-file-max-mb".to_owned(),
                "0".to_owned(),
                "--blind-dedicated-only".to_owned(),
                "--create-blind-token".to_owned(),
                "Home NAS:4096".to_owned(),
                "--create-blind-token".to_owned(),
                "Family Phone".to_owned(),
                "--print-blind-uri".to_owned(),
            ])
            .expect("assist args");
            assert_eq!(assist.assist_offline_sync, Some(true));
            assert_eq!(assist.offline_sync_cache_mb, Some(1_048_576));
            assert_eq!(assist.offline_sync_per_mailbox_mb, Some(32));
            assert_eq!(assist.blind_file_cache_mb, Some(2_097_152));
            assert_eq!(assist.per_source_file_cache_mb, Some(128));
            assert_eq!(assist.blind_custodian_whitelist_only, Some(true));
            assert_eq!(assist.auto_blind_file_max_mb, Some(0));
            assert_eq!(assist.blind_dedicated_only, Some(true));
            assert!(assist.print_blind_uri);
            assert_eq!(
                assist.create_blind_token,
                vec![
                    CreateBlindTokenSpec {
                        label: "Home NAS".to_owned(),
                        quota_mb: Some(4096),
                    },
                    CreateBlindTokenSpec {
                        label: "Family Phone".to_owned(),
                        quota_mb: None,
                    },
                ]
            );

            // Toggle negations & message-only file cache (0 MiB)
            let toggles = parse_cli_args(vec![
                "--no-assist-offline-sync".to_owned(),
                "--blind-file-cache-mb".to_owned(),
                "0".to_owned(),
                "--no-blind-whitelist-only".to_owned(),
                "--no-blind-dedicated-only".to_owned(),
            ])
            .expect("toggle args");
            assert_eq!(toggles.assist_offline_sync, Some(false));
            assert_eq!(toggles.blind_file_cache_mb, Some(0));
            assert_eq!(toggles.blind_custodian_whitelist_only, Some(false));
            assert_eq!(toggles.blind_dedicated_only, Some(false));

            // Boundary rejections
            assert!(
                parse_cli_args(vec!["--offline-sync-cache-mb".to_owned(), "32".to_owned()])
                    .is_err()
            );
            assert!(
                parse_cli_args(vec![
                    "--offline-sync-cache-mb".to_owned(),
                    (MAX_BLIND_CACHE_MB + 1).to_string(),
                ])
                .is_err()
            );
            assert!(
                parse_cli_args(vec![
                    "--offline-sync-per-mailbox-mb".to_owned(),
                    "0".to_owned(),
                ])
                .is_err()
            );
            assert!(
                parse_cli_args(vec![
                    "--blind-file-cache-mb".to_owned(),
                    (MAX_BLIND_CACHE_MB + 1).to_string(),
                ])
                .is_err()
            );
            assert!(
                parse_cli_args(vec![
                    "--per-source-file-cache-mb".to_owned(),
                    "4".to_owned(),
                ])
                .is_err()
            );
            assert!(
                parse_cli_args(vec![
                    "--add-dedicated-blind".to_owned(),
                    "not-a-valid-uri".to_owned(),
                ])
                .is_err()
            );
            assert!(
                parse_cli_args(vec![
                    "--create-blind-token".to_owned(),
                    "Bad:notanumber".to_owned(),
                ])
                .is_err()
            );
            assert!(
                parse_cli_args(vec!["--create-blind-token".to_owned(), ":512".to_owned()]).is_err()
            );
        }

        #[test]
        fn parses_repeatable_add_dedicated_blind_uri_flag() {
            let uri_a = space_os::DedicatedBlindNodeConfig {
                endpoint: space_os::EndpointId::from_bytes([0x11; 32]),
                addrs: vec!["203.0.114.10:4433".to_owned()],
                token: None,
                label: Some("Home NAS".to_owned()),
            }
            .to_connection_uri();
            let uri_b = space_os::DedicatedBlindNodeConfig {
                endpoint: space_os::EndpointId::from_bytes([0x22; 32]),
                addrs: vec!["https://relay.example.org/".to_owned()],
                token: Some(space_os::BlindAccessTokenPair {
                    token_id: [0x33; 16],
                    token_secret: zeroize::Zeroizing::new([0x44; 32]),
                }),
                label: Some("Office VPS".to_owned()),
            }
            .to_connection_uri();

            let parsed = parse_cli_args(vec![
                "--add-dedicated-blind".to_owned(),
                uri_a.clone(),
                "--add-dedicated-blind".to_owned(),
                uri_b.clone(),
            ])
            .expect("valid repeatable --add-dedicated-blind");
            assert_eq!(parsed.add_dedicated_blind, vec![uri_a, uri_b]);
        }

        #[test]
        fn parses_push_agent_flags_and_enforces_invariants() {
            let parsed = parse_cli_args(vec![
                "--push-agent-mode".to_owned(),
                "private".to_owned(),
                "--push-agent-rule".to_owned(),
                "ntfy.example.com/up*".to_owned(),
                "--push-agent-rule".to_owned(),
                "*.push.services.mozilla.com".to_owned(),
                "--push-agent-rule".to_owned(),
                "ntfy.example.com/up*".to_owned(),
                "--push-agent-max-mailboxes".to_owned(),
                "256".to_owned(),
                "--push-agent-vapid-subject".to_owned(),
                "mailto:ops@example.com".to_owned(),
                "--push-agent-allow-private-lan".to_owned(),
                "--print-push-uri".to_owned(),
            ])
            .expect("valid private push agent flags");
            assert_eq!(parsed.push_agent_mode, Some(PushAgentModeKind::Private));
            assert_eq!(
                parsed.push_agent_rules,
                vec![
                    "ntfy.example.com/up*".to_owned(),
                    "*.push.services.mozilla.com".to_owned(),
                ]
            );
            assert_eq!(parsed.push_agent_max_mailboxes, Some(256));
            assert_eq!(
                parsed.push_agent_vapid_subject.as_deref(),
                Some("mailto:ops@example.com")
            );
            assert_eq!(parsed.push_agent_allow_private_lan, Some(true));
            assert!(parsed.print_push_uri);

            let public_parsed = parse_cli_args(vec![
                "--push-agent-mode".to_owned(),
                "public".to_owned(),
                "--push-agent-vapid-subject".to_owned(),
                "https://push.example.org/contact".to_owned(),
            ])
            .expect("valid public push agent flags");
            assert_eq!(
                public_parsed.push_agent_mode,
                Some(PushAgentModeKind::Public)
            );
            assert_eq!(public_parsed.push_agent_allow_private_lan, None);

            // Private LAN targets are forbidden in public and off modes.
            assert!(
                parse_cli_args(vec![
                    "--push-agent-mode".to_owned(),
                    "public".to_owned(),
                    "--push-agent-allow-private-lan".to_owned(),
                ])
                .is_err()
            );
            assert!(
                parse_cli_args(vec![
                    "--push-agent-mode".to_owned(),
                    "off".to_owned(),
                    "--push-agent-allow-private-lan".to_owned(),
                ])
                .is_err()
            );

            // Invalid mode, rules, mailbox bounds, and VAPID subject are rejected.
            assert!(
                parse_cli_args(vec!["--push-agent-mode".to_owned(), "hybrid".to_owned()]).is_err()
            );
            assert!(
                parse_cli_args(vec![
                    "--push-agent-max-mailboxes".to_owned(),
                    "0".to_owned()
                ])
                .is_err()
            );
            assert!(
                parse_cli_args(vec![
                    "--push-agent-max-mailboxes".to_owned(),
                    "513".to_owned(),
                ])
                .is_err()
            );
            assert!(
                parse_cli_args(vec![
                    "--push-agent-vapid-subject".to_owned(),
                    "http://insecure.example.com".to_owned(),
                ])
                .is_err()
            );
            assert!(
                parse_cli_args(vec![
                    "--push-agent-rule".to_owned(),
                    "not a valid rule!".to_owned(),
                ])
                .is_err()
            );

            // Effective-mode guard rejects --push-agent-allow-private-lan whenever persisted/effective
            // mode is not Private (e.g. omitted --push-agent-mode on an Off or Public workspace).
            let lan_only = parse_cli_args(vec!["--push-agent-allow-private-lan".to_owned()])
                .expect(
                    "standalone --push-agent-allow-private-lan parses for effective-mode check",
                );
            assert!(
                validate_effective_push_agent_flags(&lan_only, PushAgentModeKind::Off).is_err()
            );
            assert!(
                validate_effective_push_agent_flags(&lan_only, PushAgentModeKind::Public).is_err()
            );
            assert!(
                validate_effective_push_agent_flags(&lan_only, PushAgentModeKind::Private).is_ok()
            );
            assert!(
                validate_effective_push_agent_flags(&public_parsed, PushAgentModeKind::Public)
                    .is_ok()
            );
        }
    }
}
