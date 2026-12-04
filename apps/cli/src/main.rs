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

    use space_os::runtime_services::accounts;

    use crate::auth::{MIN_EXPLICIT_SECRET_LEN, generate_ephemeral_secret};
    use crate::server::{ServerConfig, has_embedded_web_assets, start_server};

    const DEFAULT_PORT: u16 = 8787;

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
        offline_sync_cache_mb: Option<u32>,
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
  --offline-sync-cache-mb <MB>
                           Maximum offline sync assist cache in MiB (64..=8192, default: 512)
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
        let mut offline_sync_cache_mb: Option<u32> = None;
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
                        .parse::<u32>()
                        .map_err(|_| format!("invalid --offline-sync-cache-mb value '{val}'"))?;
                    if !(64..=8192).contains(&parsed) {
                        return Err(
                            "--offline-sync-cache-mb must be between 64 and 8192".to_owned()
                        );
                    }
                    offline_sync_cache_mb = Some(parsed);
                }
                other => return Err(format!("unknown argument '{other}'")),
            }
        }

        if secret.is_some() && secret_file.is_some() {
            return Err("cannot specify both --secret and --secret-file".to_owned());
        }
        if use_os_keychain && key_file.is_some() {
            return Err("cannot specify both --key-file and --use-os-keychain".to_owned());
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

        // Boot the workspace immediately so syncing stays alive 24/7 even with zero browsers open.
        let mut workspace = accounts::open_accounts_workspace(
            data_dir_str.clone(),
            key_file_str.clone(),
            args.bind_addr.clone(),
            args.no_relay,
        )
        .await
        .map_err(|e| format!("open workspace ({:?}): {}", e.code, e.message))?;

        if args.assist_offline_sync.is_some() || args.offline_sync_cache_mb.is_some() {
            let mut next_prefs = workspace.preferences.clone();
            if let Some(enabled) = args.assist_offline_sync {
                next_prefs.network.assist_offline_sync = enabled;
            }
            if let Some(cache_mb) = args.offline_sync_cache_mb {
                next_prefs.network.offline_sync_cache_mb = cache_mb;
            }
            let updated = accounts::update_client_preferences(data_dir_str.clone(), next_prefs)
                .await
                .map_err(|e| {
                    format!("apply offline sync CLI flags ({:?}): {}", e.code, e.message)
                })?;
            workspace.preferences = updated;
        }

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
        if let Err(err) = accounts::close_accounts_workspace(data_dir_str).await {
            write_stderr(&format!(
                "Warning: close workspace ({:?}): {}",
                err.code, err.message
            ));
        }
        Ok(())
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
                "1024".to_owned(),
            ])
            .expect("assist args");
            assert_eq!(assist.assist_offline_sync, Some(true));
            assert_eq!(assist.offline_sync_cache_mb, Some(1024));
            assert!(
                parse_cli_args(vec!["--offline-sync-cache-mb".to_owned(), "32".to_owned(),])
                    .is_err()
            );
        }
    }
}
