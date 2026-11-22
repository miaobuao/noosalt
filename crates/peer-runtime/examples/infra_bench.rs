#![forbid(unsafe_code)]

#[cfg(target_arch = "wasm32")]
fn main() {}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    if let Err(err) = native::run() {
        eprintln!("infra_bench error: {err}");
        std::process::exit(1);
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::fmt::Write as _;
    use std::fs;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use iroh::RelayMode;
    use iroh::endpoint::presets;
    use local_repository::{FileObjectRepository, SqliteInstallationRepository, SqliteRepository};
    use peer_runtime::{
        ObservationBatch, ObserveScope, OsEntropy, ProductEvent, RuntimeConfig, RuntimeHandle,
    };
    use peer_transport::TransportEndpoint;
    use peer_workflows::{Host, KeyHostInteraction, RecoveryMaterialHost, RecoverySetupRequest};
    use platform_keyhost::{FileRecoveryMaterialHost, FileStoreKeyHost};
    use protocol_crypto::EntropySource;
    use protocol_types::{
        EntryName, FileImportId, IdentityProfileId, OperationId, ProtocolProfileId, ResourceId,
        ResourceRef, SpaceId,
    };
    use replica_kernel::authority::Role;
    use replica_kernel::{GrantAudience, Subject};

    const ID_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xb1; 32]);
    const PROTO_PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xc1; 32]);
    const USER: KeyHostInteraction = KeyHostInteraction::UserInitiated;

    static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct ScratchDir {
        path: PathBuf,
    }

    impl ScratchDir {
        fn new(tag: &str) -> Result<Self, String> {
            let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "noosalt-infra-bench-{}-{tag}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path)
                .map_err(|e| format!("create_dir_all {}: {e}", path.display()))?;
            Ok(Self { path })
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct BenchConfig {
        quick: bool,
        small_counts: [usize; 2],
        large_bytes: usize,
        sync_files: usize,
        delta_files: usize,
        history_edits: usize,
    }

    impl BenchConfig {
        fn from_args() -> Self {
            let quick = std::env::args().any(|arg| arg == "--quick");
            if quick {
                Self {
                    quick: true,
                    small_counts: [40, 100],
                    large_bytes: 2 * 1024 * 1024,
                    sync_files: 50,
                    delta_files: 5,
                    history_edits: 60,
                }
            } else {
                Self {
                    quick: false,
                    small_counts: [200, 1000],
                    large_bytes: 16 * 1024 * 1024,
                    sync_files: 300,
                    delta_files: 5,
                    history_edits: 300,
                }
            }
        }
    }

    struct DiskStats {
        sqlite_bytes: u64,
        object_bytes: u64,
        object_count: u64,
    }

    struct SmallWriteStats {
        count: usize,
        total_ms: f64,
        p50_ms: f64,
        p95_ms: f64,
        p99_ms: f64,
        files_per_sec: f64,
        disk: DiskStats,
        vm_rss_kib: u64,
        vm_hwm_kib: u64,
    }

    struct ColdStartStats {
        count: usize,
        compacted: bool,
        repo_open_ms: f64,
        host_open_unlock_ms: f64,
        first_list_ms: f64,
        total_ms: f64,
        sqlite_bytes: u64,
        vm_rss_kib: u64,
    }

    struct LargeFileStats {
        bytes: usize,
        write_ms: f64,
        write_mib_s: f64,
        cold_full_read_ms: f64,
        read_mib_s: f64,
        range_64k_ms: f64,
        disk: DiskStats,
        vm_rss_kib: u64,
        vm_hwm_kib: u64,
    }

    struct SyncStats {
        initial_files: usize,
        initial_sync_ms: f64,
        delta_files: usize,
        delta_sync_ms: f64,
        reconnect_1_delta_ms: f64,
        vm_rss_kib: u64,
        vm_hwm_kib: u64,
    }

    struct HistoryStats {
        edits: usize,
        early_avg_ms: f64,
        late_avg_ms: f64,
        list_history_ms: f64,
        pre_cold_ms: f64,
        post_cold_ms: f64,
        pre_sqlite_bytes: u64,
        post_sqlite_bytes: u64,
        vm_rss_kib: u64,
        vm_hwm_kib: u64,
    }

    fn rand_32(entropy: &mut OsEntropy) -> Result<[u8; 32], String> {
        let mut out = [0_u8; 32];
        entropy
            .fill_256_bits(&mut out)
            .map_err(|e| format!("entropy: {e:?}"))?;
        Ok(out)
    }

    fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut buf = vec![0_u8; len];
        let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        for chunk in buf.chunks_mut(8) {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        buf
    }

    fn ms(duration: Duration) -> f64 {
        duration.as_secs_f64() * 1000.0
    }

    fn percentile_ms(samples: &[f64], pct: f64) -> f64 {
        if samples.is_empty() {
            return 0.0;
        }
        let mut sorted = samples.to_vec();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let idx = ((sorted.len() as f64) * pct).ceil() as usize;
        let idx = idx.saturating_sub(1).min(sorted.len() - 1);
        sorted[idx]
    }

    fn sample_proc_mem_kib() -> (u64, u64) {
        let Ok(text) = fs::read_to_string("/proc/self/status") else {
            return (0, 0);
        };
        let mut rss = 0_u64;
        let mut hwm = 0_u64;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss = parse_kib(rest);
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                hwm = parse_kib(rest);
            }
        }
        (rss, hwm)
    }

    fn parse_kib(raw: &str) -> u64 {
        raw.split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    }

    fn walk_dir_bytes(path: &Path) -> Result<(u64, u64), String> {
        if !path.exists() {
            return Ok((0, 0));
        }
        let mut bytes = 0_u64;
        let mut count = 0_u64;
        let entries =
            fs::read_dir(path).map_err(|e| format!("read_dir {}: {e}", path.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
            let meta = entry.metadata().map_err(|e| format!("metadata: {e}"))?;
            if meta.is_dir() {
                let (sub_b, sub_c) = walk_dir_bytes(&entry.path())?;
                bytes += sub_b;
                count += sub_c;
            } else if meta.is_file() {
                bytes += meta.len();
                count += 1;
            }
        }
        Ok((bytes, count))
    }

    fn collect_disk_stats(dir: &Path) -> Result<DiskStats, String> {
        let mut sqlite_bytes = 0_u64;
        for suffix in [
            "store.sqlite",
            "store.sqlite-wal",
            "store.sqlite-shm",
            "store.sqlite-journal",
        ] {
            let p = dir.join(suffix);
            if let Ok(meta) = fs::metadata(p) {
                sqlite_bytes += meta.len();
            }
        }
        let (object_bytes, object_count) = walk_dir_bytes(&dir.join("objects"))?;
        Ok(DiskStats {
            sqlite_bytes,
            object_bytes,
            object_count,
        })
    }

    fn create_local_host(
        dir: &Path,
        entropy: &mut OsEntropy,
    ) -> Result<
        (
            Host<SqliteInstallationRepository, FileObjectRepository>,
            Subject,
        ),
        String,
    > {
        let db_path = dir.join("store.sqlite");
        let obj_path = dir.join("objects");
        let key_path = dir.join("store.key");
        let rec_path = dir.join("recovery.card");
        let mut key_host =
            FileStoreKeyHost::approve_target(&key_path).map_err(|e| format!("key_host: {e:?}"))?;
        let mut rec_host = FileRecoveryMaterialHost::approve_target(&rec_path)
            .map_err(|e| format!("rec_host: {e:?}"))?;
        let repo = SqliteRepository::discover(&db_path)
            .map_err(|e| format!("sqlite discover: {e:?}"))?
            .into_repository();
        let setup = RecoverySetupRequest {
            target: rec_host.target(),
            operation: OperationId::from_bytes(rand_32(entropy)?),
            profile: ID_PROFILE,
        };
        let ep = protocol_types::EndpointId::from_bytes(rand_32(entropy)?);
        let host = Host::create_installation(
            repo,
            |store| FileObjectRepository::create(&obj_path, store),
            &mut key_host,
            &mut rec_host,
            setup,
            ep,
            USER,
            entropy,
        )
        .map_err(|e| format!("create_installation: {e:?}"))?;
        let subject = host
            .status()
            .subject
            .ok_or_else(|| "missing subject".to_owned())?;
        Ok((host, subject))
    }

    fn reopen_host_timed(
        dir: &Path,
        subject: Subject,
        entropy: &mut OsEntropy,
    ) -> Result<
        (
            Host<SqliteInstallationRepository, FileObjectRepository>,
            f64,
            f64,
        ),
        String,
    > {
        let db_path = dir.join("store.sqlite");
        let obj_path = dir.join("objects");
        let key_path = dir.join("store.key");
        let mut key_host =
            FileStoreKeyHost::approve_target(&key_path).map_err(|e| format!("key_host: {e:?}"))?;

        let t0 = Instant::now();
        let repo = SqliteRepository::discover(&db_path)
            .map_err(|e| format!("sqlite discover: {e:?}"))?
            .into_repository();
        let repo_open_ms = ms(t0.elapsed());

        let t1 = Instant::now();
        let mut host = Host::open_existing(
            repo,
            |_| FileObjectRepository::open(&obj_path),
            &mut key_host,
            USER,
            entropy,
        )
        .map_err(|e| format!("open_existing: {e:?}"))?;
        host.unlock(subject, &mut key_host, USER, entropy)
            .map_err(|e| format!("unlock: {e:?}"))?;
        let host_open_unlock_ms = ms(t1.elapsed());
        Ok((host, repo_open_ms, host_open_unlock_ms))
    }

    fn bench_small_files_and_cold_start(
        count: usize,
        entropy: &mut OsEntropy,
    ) -> Result<(SmallWriteStats, ColdStartStats, ColdStartStats), String> {
        let dir = ScratchDir::new(&format!("small-{count}"))?;
        let (mut host, subject) = create_local_host(&dir.path, entropy)?;
        let space = SpaceId::from_bytes(rand_32(entropy)?);
        let summary = host
            .create_space(
                OperationId::from_bytes(rand_32(entropy)?),
                space,
                PROTO_PROFILE,
                EntryName::new("BenchSpace").map_err(|e| format!("name: {e:?}"))?,
                entropy,
            )
            .map_err(|e| format!("create_space: {e:?}"))?;
        let domain = summary.default_domain;
        let root_ref = space.root_ref();
        let payload = pseudo_random_bytes(count as u64, 4096);

        let mut per_file_ms = Vec::with_capacity(count);
        let t_all = Instant::now();
        for i in 0..count {
            let target = ResourceRef {
                domain,
                resource: ResourceId::from_bytes(rand_32(entropy)?),
            };
            let name = EntryName::new(&format!("f-{i:04}.bin"))
                .map_err(|e| format!("entry name: {e:?}"))?;
            let t_one = Instant::now();
            host.create_mounted_file(
                FileImportId::from_bytes(rand_32(entropy)?),
                OperationId::from_bytes(rand_32(entropy)?),
                root_ref,
                name,
                target,
                PROTO_PROFILE,
                &payload,
                entropy,
            )
            .map_err(|e| format!("create_mounted_file({i}): {e:?}"))?;
            per_file_ms.push(ms(t_one.elapsed()));
        }
        let total_ms = ms(t_all.elapsed());
        drop(host);

        let disk = collect_disk_stats(&dir.path)?;
        let (vm_rss_kib, vm_hwm_kib) = sample_proc_mem_kib();
        let write_stats = SmallWriteStats {
            count,
            total_ms,
            p50_ms: percentile_ms(&per_file_ms, 0.50),
            p95_ms: percentile_ms(&per_file_ms, 0.95),
            p99_ms: percentile_ms(&per_file_ms, 0.99),
            files_per_sec: if total_ms > 0.0 {
                (count as f64) / (total_ms / 1000.0)
            } else {
                0.0
            },
            disk,
            vm_rss_kib,
            vm_hwm_kib,
        };

        // Pre-compaction cold start.
        let pre_sqlite_bytes = collect_disk_stats(&dir.path)?.sqlite_bytes;
        let (mut host_pre, repo_open_ms, host_open_unlock_ms) =
            reopen_host_timed(&dir.path, subject, entropy)?;
        let t_list = Instant::now();
        let spaces = host_pre
            .list_spaces()
            .map_err(|e| format!("list_spaces: {e:?}"))?;
        if spaces.len() != 1 {
            return Err(format!("expected 1 space, got {}", spaces.len()));
        }
        let listing = host_pre
            .list_directory(root_ref)
            .map_err(|e| format!("list_directory: {e:?}"))?;
        if listing.entries.len() != count {
            return Err(format!(
                "expected {count} entries, got {}",
                listing.entries.len()
            ));
        }
        let first_list_ms = ms(t_list.elapsed());
        let (pre_rss, _) = sample_proc_mem_kib();
        let pre_cold = ColdStartStats {
            count,
            compacted: false,
            repo_open_ms,
            host_open_unlock_ms,
            first_list_ms,
            total_ms: repo_open_ms + host_open_unlock_ms + first_list_ms,
            sqlite_bytes: pre_sqlite_bytes,
            vm_rss_kib: pre_rss,
        };

        // Compact snapshot & drop before measuring post-compaction cold start.
        host_pre
            .with_session_and_objects(|session, _, _| {
                session.compact_snapshot(entropy)?;
                Ok(())
            })
            .map_err(|e| format!("compact_snapshot: {e:?}"))?;
        drop(host_pre);

        let post_sqlite_bytes = collect_disk_stats(&dir.path)?.sqlite_bytes;
        let (mut host_post, repo_open_ms, host_open_unlock_ms) =
            reopen_host_timed(&dir.path, subject, entropy)?;
        let t_list = Instant::now();
        let spaces = host_post
            .list_spaces()
            .map_err(|e| format!("list_spaces post: {e:?}"))?;
        if spaces.len() != 1 {
            return Err(format!("expected 1 space post, got {}", spaces.len()));
        }
        let listing = host_post
            .list_directory(root_ref)
            .map_err(|e| format!("list_directory post: {e:?}"))?;
        if listing.entries.len() != count {
            return Err(format!(
                "expected {count} entries post, got {}",
                listing.entries.len()
            ));
        }
        let first_list_ms = ms(t_list.elapsed());
        let (post_rss, _) = sample_proc_mem_kib();
        let post_cold = ColdStartStats {
            count,
            compacted: true,
            repo_open_ms,
            host_open_unlock_ms,
            first_list_ms,
            total_ms: repo_open_ms + host_open_unlock_ms + first_list_ms,
            sqlite_bytes: post_sqlite_bytes,
            vm_rss_kib: post_rss,
        };

        Ok((write_stats, pre_cold, post_cold))
    }

    fn bench_large_file(bytes: usize, entropy: &mut OsEntropy) -> Result<LargeFileStats, String> {
        let dir = ScratchDir::new("large-file")?;
        let (mut host, subject) = create_local_host(&dir.path, entropy)?;
        let space = SpaceId::from_bytes(rand_32(entropy)?);
        let summary = host
            .create_space(
                OperationId::from_bytes(rand_32(entropy)?),
                space,
                PROTO_PROFILE,
                EntryName::new("LargeSpace").map_err(|e| format!("name: {e:?}"))?,
                entropy,
            )
            .map_err(|e| format!("create_space: {e:?}"))?;
        let file_ref = ResourceRef {
            domain: summary.default_domain,
            resource: ResourceId::from_bytes(rand_32(entropy)?),
        };
        let payload = pseudo_random_bytes(0xdead_beef, bytes);

        let t_write = Instant::now();
        let (receipt, _, _) = host
            .create_mounted_file(
                FileImportId::from_bytes(rand_32(entropy)?),
                OperationId::from_bytes(rand_32(entropy)?),
                space.root_ref(),
                EntryName::new("blob.bin").map_err(|e| format!("entry name: {e:?}"))?,
                file_ref,
                PROTO_PROFILE,
                &payload,
                entropy,
            )
            .map_err(|e| format!("create_mounted_file large: {e:?}"))?;
        let write_ms = ms(t_write.elapsed());
        drop(host);

        let disk = collect_disk_stats(&dir.path)?;

        // Fresh reopen for cold full read.
        let (mut host_read, _, _) = reopen_host_timed(&dir.path, subject, entropy)?;
        let t_read = Instant::now();
        let read = host_read
            .read_file(file_ref)
            .map_err(|e| format!("read_file large: {e:?}"))?;
        let cold_full_read_ms = ms(t_read.elapsed());
        if read.bytes != payload {
            return Err("large file payload mismatch".to_owned());
        }
        drop(read);
        drop(host_read);

        // Fresh reopen for cold 64 KiB mid-file range read.
        let range_len = (64 * 1024).min(bytes);
        let start = (bytes / 2) - (range_len / 2);
        let end = start + range_len;
        let (mut host_range, _, _) = reopen_host_timed(&dir.path, subject, entropy)?;
        let t_range = Instant::now();
        let slice = host_range
            .read_file_range(file_ref, receipt.version, (start as u64)..(end as u64))
            .map_err(|e| format!("read_file_range: {e:?}"))?;
        let range_64k_ms = ms(t_range.elapsed());
        if slice != payload[start..end] {
            return Err("range slice payload mismatch".to_owned());
        }
        drop(host_range);

        let (vm_rss_kib, vm_hwm_kib) = sample_proc_mem_kib();
        let mib = (bytes as f64) / (1024.0 * 1024.0);
        Ok(LargeFileStats {
            bytes,
            write_ms,
            write_mib_s: if write_ms > 0.0 {
                mib / (write_ms / 1000.0)
            } else {
                0.0
            },
            cold_full_read_ms,
            read_mib_s: if cold_full_read_ms > 0.0 {
                mib / (cold_full_read_ms / 1000.0)
            } else {
                0.0
            },
            range_64k_ms,
            disk,
            vm_rss_kib,
            vm_hwm_kib,
        })
    }

    async fn bind_loopback(
        secret: iroh::SecretKey,
    ) -> Result<(TransportEndpoint, Vec<SocketAddr>), String> {
        let builder = iroh::Endpoint::builder(presets::Minimal)
            .secret_key(secret)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .map_err(|e| format!("bind_addr: {e}"))?;
        let endpoint = TransportEndpoint::bind(builder)
            .await
            .map_err(|e| format!("TransportEndpoint::bind: {e}"))?;
        let addrs = endpoint.addr().ip_addrs().copied().collect();
        Ok((endpoint, addrs))
    }

    async fn spawn_runtime_node(
        dir: &Path,
        secret: iroh::SecretKey,
    ) -> Result<
        (
            Subject,
            RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
            Vec<SocketAddr>,
        ),
        String,
    > {
        let db_path = dir.join("store.sqlite");
        let obj_path = dir.join("objects");
        let key_path = dir.join("store.key");
        let rec_path = dir.join("recovery.card");
        let mut entropy = OsEntropy::open().map_err(|e| format!("entropy: {e:?}"))?;
        let mut key_host =
            FileStoreKeyHost::approve_target(&key_path).map_err(|e| format!("key_host: {e:?}"))?;
        let mut rec_host = FileRecoveryMaterialHost::approve_target(&rec_path)
            .map_err(|e| format!("rec_host: {e:?}"))?;
        let (endpoint, addrs) = bind_loopback(secret).await?;
        let repo = SqliteRepository::discover(&db_path)
            .map_err(|e| format!("sqlite: {e:?}"))?
            .into_repository();
        let setup = RecoverySetupRequest {
            target: rec_host.target(),
            operation: OperationId::from_bytes(rand_32(&mut entropy)?),
            profile: ID_PROFILE,
        };
        let host = Host::create_installation(
            repo,
            |store| FileObjectRepository::create(&obj_path, store),
            &mut key_host,
            &mut rec_host,
            setup,
            endpoint.id(),
            USER,
            &mut entropy,
        )
        .map_err(|e| format!("create_installation: {e:?}"))?;
        let subject = host
            .status()
            .subject
            .ok_or_else(|| "no subject".to_owned())?;
        let mut config = RuntimeConfig::new(ID_PROFILE, PROTO_PROFILE);
        config.event_log_capacity = 4096;
        config.poll_interval = Duration::from_millis(80);
        let handle = RuntimeHandle::spawn(host, endpoint, config)
            .map_err(|e| format!("RuntimeHandle::spawn: {e}"))?;
        Ok((subject, handle, addrs))
    }

    async fn reopen_runtime_node(
        dir: &Path,
        subject: Subject,
        secret: iroh::SecretKey,
    ) -> Result<RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>, String> {
        let db_path = dir.join("store.sqlite");
        let obj_path = dir.join("objects");
        let key_path = dir.join("store.key");
        let mut entropy = OsEntropy::open().map_err(|e| format!("entropy: {e:?}"))?;
        let mut key_host =
            FileStoreKeyHost::approve_target(&key_path).map_err(|e| format!("key_host: {e:?}"))?;
        let (endpoint, _) = bind_loopback(secret).await?;
        let repo = SqliteRepository::discover(&db_path)
            .map_err(|e| format!("sqlite: {e:?}"))?
            .into_repository();
        let host = Host::open_existing(
            repo,
            |_| FileObjectRepository::open(&obj_path),
            &mut key_host,
            USER,
            &mut entropy,
        )
        .map_err(|e| format!("open_existing: {e:?}"))?;
        let mut config = RuntimeConfig::new(ID_PROFILE, PROTO_PROFILE);
        config.event_log_capacity = 4096;
        config.poll_interval = Duration::from_millis(80);
        let handle = RuntimeHandle::spawn(host, endpoint, config)
            .map_err(|e| format!("spawn reopen: {e}"))?;
        let _ = handle
            .unlock(subject, key_host, USER)
            .await
            .map_err(|(_, e)| format!("unlock reopen: {e}"))?;
        Ok(handle)
    }

    async fn poll_until_async<T>(
        label: &str,
        timeout: Duration,
        mut f: impl FnMut() -> Option<T>,
    ) -> Result<T, String> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(val) = f() {
                return Ok(val);
            }
            if Instant::now() >= deadline {
                return Err(format!("timed out waiting for: {label}"));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn bench_delta_reconnect_sync(
        initial_files: usize,
        delta_files: usize,
        entropy: &mut OsEntropy,
    ) -> Result<SyncStats, String> {
        let alice_dir = ScratchDir::new("sync-alice")?;
        let bob_dir = ScratchDir::new("sync-bob")?;
        let alice_secret = iroh::SecretKey::from_bytes(&rand_32(entropy)?);
        let bob_secret = iroh::SecretKey::from_bytes(&rand_32(entropy)?);

        let (_alice_subj, alice, alice_addrs) =
            spawn_runtime_node(&alice_dir.path, alice_secret).await?;
        let (bob_subj, bob, _) = spawn_runtime_node(&bob_dir.path, bob_secret.clone()).await?;
        let alice_ep = alice.endpoint_id();

        let space_id = SpaceId::from_bytes(rand_32(entropy)?);
        let summary = alice
            .create_space(
                OperationId::from_bytes(rand_32(entropy)?),
                space_id,
                EntryName::new("SyncSpace").map_err(|e| format!("name: {e:?}"))?,
            )
            .map_err(|e| format!("create_space: {e}"))?;
        let root_ref = summary.space.root_ref();
        let domain = summary.default_domain;
        let payload = pseudo_random_bytes(0x5555, 4096);

        let mut initial_targets = Vec::with_capacity(initial_files);
        for i in 0..initial_files {
            let target = ResourceRef {
                domain,
                resource: ResourceId::from_bytes(rand_32(entropy)?),
            };
            alice
                .create_mounted_file(
                    FileImportId::from_bytes(rand_32(entropy)?),
                    OperationId::from_bytes(rand_32(entropy)?),
                    root_ref,
                    EntryName::new(&format!("init-{i:04}.bin"))
                        .map_err(|e| format!("name: {e:?}"))?,
                    target,
                    &payload,
                )
                .map_err(|e| format!("create_mounted_file sync init({i}): {e}"))?;
            initial_targets.push(target);
        }
        if initial_targets.is_empty() {
            return Err("initial_files must be > 0".to_owned());
        }

        let inv = alice
            .create_space_invitation(
                space_id,
                Role::Editor,
                true,
                GrantAudience::Targeted(bob_subj.user),
                None,
            )
            .map_err(|e| format!("invite: {e}"))?;

        let t_init = Instant::now();
        bob.claim_invitation(inv, vec![(alice_ep, alice_addrs.clone())], None)
            .await
            .map_err(|e| format!("claim: {e}"))?;
        let mut remaining_initial = initial_targets;
        poll_until_async("initial sync", Duration::from_secs(120), || {
            let dom = bob.domain_summary(domain).ok()?;
            if !dom.crypto_ready {
                return None;
            }
            let listing = bob.list_directory(root_ref).ok()?;
            if listing.entries.len() < initial_files {
                return None;
            }
            remaining_initial.retain(|t| bob.read_file(*t).is_err());
            if !remaining_initial.is_empty() {
                return None;
            }
            Some(())
        })
        .await?;
        let initial_sync_ms = ms(t_init.elapsed());

        // Let pending background sync settle before starting delta clock.
        poll_until_async("settle initial progress", Duration::from_secs(15), || {
            bob.domain_sync_progress()
                .ok()
                .filter(|v| v.iter().all(|p| p.domain != domain))
                .map(|_| ())
        })
        .await?;

        let mut delta_targets = Vec::with_capacity(delta_files);
        for i in 0..delta_files {
            let target = ResourceRef {
                domain,
                resource: ResourceId::from_bytes(rand_32(entropy)?),
            };
            alice
                .create_mounted_file(
                    FileImportId::from_bytes(rand_32(entropy)?),
                    OperationId::from_bytes(rand_32(entropy)?),
                    root_ref,
                    EntryName::new(&format!("delta-{i:02}.bin"))
                        .map_err(|e| format!("name: {e:?}"))?,
                    target,
                    &payload,
                )
                .map_err(|e| format!("create_mounted_file delta({i}): {e}"))?;
            delta_targets.push(target);
        }
        if delta_targets.is_empty() {
            return Err("delta_files must be > 0".to_owned());
        }

        let t_delta = Instant::now();
        let _ = bob.sync_now();
        let mut remaining_delta = delta_targets;
        poll_until_async("delta sync", Duration::from_secs(60), || {
            let listing = bob.list_directory(root_ref).ok()?;
            if listing.entries.len() < initial_files + delta_files {
                return None;
            }
            remaining_delta.retain(|t| bob.read_file(*t).is_err());
            if !remaining_delta.is_empty() {
                return None;
            }
            Some(())
        })
        .await?;
        let delta_sync_ms = ms(t_delta.elapsed());

        // Let pending delta sync tasks settle before shutting Bob down so reopen sees clean baseline.
        poll_until_async("settle delta progress", Duration::from_secs(15), || {
            bob.domain_sync_progress()
                .ok()
                .filter(|v| v.iter().all(|p| p.domain != domain))
                .map(|_| ())
        })
        .await?;

        // Shut down Bob, write one offline sentinel delta on Alice, reopen Bob, and measure cold reconnect +1 delta sync.
        bob.shutdown().await;
        let sentinel_target = ResourceRef {
            domain,
            resource: ResourceId::from_bytes(rand_32(entropy)?),
        };
        alice
            .create_mounted_file(
                FileImportId::from_bytes(rand_32(entropy)?),
                OperationId::from_bytes(rand_32(entropy)?),
                root_ref,
                EntryName::new("reconnect-sentinel.bin").map_err(|e| format!("name: {e:?}"))?,
                sentinel_target,
                &payload,
            )
            .map_err(|e| format!("create_mounted_file sentinel: {e}"))?;

        let bob2 = reopen_runtime_node(&bob_dir.path, bob_subj, bob_secret).await?;
        if bob2.read_file(sentinel_target).is_ok() {
            return Err("bob2 unexpectedly synced sentinel before register_peer_addr".to_owned());
        }
        let mut cursor = bob2.latest_cursor();
        let t_reconnect = Instant::now();
        bob2.register_peer_addr(alice_ep, alice_addrs)
            .map_err(|e| format!("register_peer_addr: {e}"))?;
        bob2.sync_now().map_err(|e| format!("sync_now: {e}"))?;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let expected_entries = initial_files + delta_files + 1;
        loop {
            let batch =
                tokio::time::timeout_at(deadline, bob2.wait_for_events(ObserveScope::All, cursor))
                    .await
                    .map_err(|_| "timed out waiting for reconnect +1 delta PeerSynced".to_owned())?
                    .map_err(|e| format!("wait_for_events: {e}"))?;

            let mut done = false;
            match batch {
                ObservationBatch::Events {
                    events,
                    next_cursor,
                } => {
                    cursor = next_cursor;
                    for seq in events {
                        if matches!(
                            seq.event,
                            ProductEvent::PeerSynced {
                                endpoint,
                                changed: true
                            } if endpoint == alice_ep
                        ) && bob2.read_file(sentinel_target).is_ok()
                            && bob2
                                .list_directory(root_ref)
                                .is_ok_and(|l| l.entries.len() >= expected_entries)
                        {
                            done = true;
                            break;
                        }
                    }
                }
                ObservationBatch::Lagged {
                    skipped_through, ..
                } => {
                    cursor = skipped_through;
                    if bob2.read_file(sentinel_target).is_ok()
                        && bob2
                            .list_directory(root_ref)
                            .is_ok_and(|l| l.entries.len() >= expected_entries)
                        && bob2
                            .domain_sync_progress()
                            .is_ok_and(|v| v.iter().all(|p| p.domain != domain))
                    {
                        done = true;
                    }
                }
            }
            if done {
                break;
            }
        }
        let reconnect_1_delta_ms = ms(t_reconnect.elapsed());

        bob2.shutdown().await;
        alice.shutdown().await;

        let (vm_rss_kib, vm_hwm_kib) = sample_proc_mem_kib();
        Ok(SyncStats {
            initial_files,
            initial_sync_ms,
            delta_files,
            delta_sync_ms,
            reconnect_1_delta_ms,
            vm_rss_kib,
            vm_hwm_kib,
        })
    }

    fn bench_history_growth(edits: usize, entropy: &mut OsEntropy) -> Result<HistoryStats, String> {
        let dir = ScratchDir::new("history-growth")?;
        let (mut host, subject) = create_local_host(&dir.path, entropy)?;
        let space = SpaceId::from_bytes(rand_32(entropy)?);
        let summary = host
            .create_space(
                OperationId::from_bytes(rand_32(entropy)?),
                space,
                PROTO_PROFILE,
                EntryName::new("HistorySpace").map_err(|e| format!("name: {e:?}"))?,
                entropy,
            )
            .map_err(|e| format!("create_space: {e:?}"))?;
        let file_ref = ResourceRef {
            domain: summary.default_domain,
            resource: ResourceId::from_bytes(rand_32(entropy)?),
        };
        let mut payload = pseudo_random_bytes(0x7777, 4096);
        let (receipt, _, _) = host
            .create_mounted_file(
                FileImportId::from_bytes(rand_32(entropy)?),
                OperationId::from_bytes(rand_32(entropy)?),
                space.root_ref(),
                EntryName::new("growing.bin").map_err(|e| format!("name: {e:?}"))?,
                file_ref,
                PROTO_PROFILE,
                &payload,
                entropy,
            )
            .map_err(|e| format!("create_mounted_file: {e:?}"))?;
        let mut prev_ver = receipt.version;

        let mut edit_ms = Vec::with_capacity(edits);
        for step in 0..edits {
            payload[0..8].copy_from_slice(&(step as u64).to_le_bytes());
            let t = Instant::now();
            let rec = host
                .save_file(
                    FileImportId::from_bytes(rand_32(entropy)?),
                    file_ref,
                    prev_ver,
                    &payload,
                    entropy,
                )
                .map_err(|e| format!("save_file({step}): {e:?}"))?;
            edit_ms.push(ms(t.elapsed()));
            prev_ver = rec.version;
        }

        let window = (edits / 6).max(1);
        let early_avg_ms = edit_ms[..window].iter().sum::<f64>() / (window as f64);
        let late_avg_ms = edit_ms[(edits - window)..].iter().sum::<f64>() / (window as f64);

        let t_hist = Instant::now();
        let listing = host
            .list_file_history(file_ref)
            .map_err(|e| format!("list_file_history: {e:?}"))?;
        let list_history_ms = ms(t_hist.elapsed());
        if listing.versions.len() != edits + 1 {
            return Err(format!(
                "expected {} versions, got {}",
                edits + 1,
                listing.versions.len()
            ));
        }
        drop(host);

        let pre_sqlite_bytes = collect_disk_stats(&dir.path)?.sqlite_bytes;
        let (mut host_pre, repo_pre, unlock_pre) = reopen_host_timed(&dir.path, subject, entropy)?;
        let t_list = Instant::now();
        let _ = host_pre
            .list_spaces()
            .map_err(|e| format!("list_spaces: {e:?}"))?;
        let pre_cold_ms = repo_pre + unlock_pre + ms(t_list.elapsed());

        host_pre
            .with_session_and_objects(|session, _, _| {
                session.compact_snapshot(entropy)?;
                Ok(())
            })
            .map_err(|e| format!("compact_snapshot: {e:?}"))?;
        drop(host_pre);

        let post_sqlite_bytes = collect_disk_stats(&dir.path)?.sqlite_bytes;
        let (mut host_post, repo_post, unlock_post) =
            reopen_host_timed(&dir.path, subject, entropy)?;
        let t_list = Instant::now();
        let _ = host_post
            .list_spaces()
            .map_err(|e| format!("list_spaces post: {e:?}"))?;
        let post_cold_ms = repo_post + unlock_post + ms(t_list.elapsed());
        drop(host_post);

        let (vm_rss_kib, vm_hwm_kib) = sample_proc_mem_kib();
        Ok(HistoryStats {
            edits,
            early_avg_ms,
            late_avg_ms,
            list_history_ms,
            pre_cold_ms,
            post_cold_ms,
            pre_sqlite_bytes,
            post_sqlite_bytes,
            vm_rss_kib,
            vm_hwm_kib,
        })
    }

    pub fn run() -> Result<(), String> {
        let cfg = BenchConfig::from_args();
        let mut entropy = OsEntropy::open().map_err(|e| format!("OsEntropy::open: {e:?}"))?;

        let (small_a, cold_pre_a, cold_post_a) =
            bench_small_files_and_cold_start(cfg.small_counts[0], &mut entropy)?;
        let (small_b, cold_pre_b, cold_post_b) =
            bench_small_files_and_cold_start(cfg.small_counts[1], &mut entropy)?;
        let large = bench_large_file(cfg.large_bytes, &mut entropy)?;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .map_err(|e| format!("tokio build: {e}"))?;
        let sync = rt.block_on(bench_delta_reconnect_sync(
            cfg.sync_files,
            cfg.delta_files,
            &mut entropy,
        ))?;

        let history = bench_history_growth(cfg.history_edits, &mut entropy)?;

        println!("| Scenario | Key Metric | Measured | Secondary / Resource |");
        println!("| --- | --- | --- | --- |");
        for s in [&small_a, &small_b] {
            println!(
                "| `write_small_files` (N={}) | total `{:.1} ms` (`{:.1} files/s`) | p50 `{:.2}` / p95 `{:.2}` / p99 `{:.2} ms` | sqlite `{}` B, obj `{}` B ({} files), RSS `{} KiB`, HWM `{} KiB` |",
                s.count,
                s.total_ms,
                s.files_per_sec,
                s.p50_ms,
                s.p95_ms,
                s.p99_ms,
                s.disk.sqlite_bytes,
                s.disk.object_bytes,
                s.disk.object_count,
                s.vm_rss_kib,
                s.vm_hwm_kib,
            );
        }
        println!(
            "| `large_file_io` ({} MiB) | write `{:.1} ms` (`{:.2} MiB/s`) | cold read `{:.1} ms` (`{:.2} MiB/s`), 64K range `{:.2} ms` | sqlite `{}` B, obj `{}` B ({} files), RSS `{} KiB`, HWM `{} KiB` |",
            large.bytes / (1024 * 1024),
            large.write_ms,
            large.write_mib_s,
            large.cold_full_read_ms,
            large.read_mib_s,
            large.range_64k_ms,
            large.disk.sqlite_bytes,
            large.disk.object_bytes,
            large.disk.object_count,
            large.vm_rss_kib,
            large.vm_hwm_kib,
        );
        for c in [&cold_pre_a, &cold_post_a, &cold_pre_b, &cold_post_b] {
            let label = if c.compacted {
                "post-compact"
            } else {
                "pre-compact"
            };
            println!(
                "| `cold_start` (N={}, {label}) | total `{:.2} ms` | repo `{:.2}` + open/unlock `{:.2}` + list `{:.2} ms` | sqlite `{}` B, RSS `{} KiB` |",
                c.count,
                c.total_ms,
                c.repo_open_ms,
                c.host_open_unlock_ms,
                c.first_list_ms,
                c.sqlite_bytes,
                c.vm_rss_kib,
            );
        }
        println!(
            "| `delta_reconnect_sync` (N={}+{}) | init `{:.1} ms` | +{} delta `{:.1} ms`, reconnect +1 delta `{:.1} ms` | RSS `{} KiB`, HWM `{} KiB` |",
            sync.initial_files,
            sync.delta_files,
            sync.initial_sync_ms,
            sync.delta_files,
            sync.delta_sync_ms,
            sync.reconnect_1_delta_ms,
            sync.vm_rss_kib,
            sync.vm_hwm_kib,
        );
        println!(
            "| `history_growth` (K={} edits) | early `{:.2}` -> late `{:.2} ms/edit` | list_history `{:.2} ms`, cold pre `{:.2}` / post `{:.2} ms` | sqlite `{}` -> `{}` B, RSS `{} KiB`, HWM `{} KiB` |",
            history.edits,
            history.early_avg_ms,
            history.late_avg_ms,
            history.list_history_ms,
            history.pre_cold_ms,
            history.post_cold_ms,
            history.pre_sqlite_bytes,
            history.post_sqlite_bytes,
            history.vm_rss_kib,
            history.vm_hwm_kib,
        );

        let mut json = String::from("{");
        let _ = write!(
            json,
            "\"quick\":{},\"write_small_files\":[{{\"count\":{},\"total_ms\":{:.3},\"p50_ms\":{:.3},\"p95_ms\":{:.3},\"p99_ms\":{:.3},\"files_per_sec\":{:.3},\"sqlite_bytes\":{},\"object_bytes\":{},\"object_count\":{},\"vm_rss_kib\":{},\"vm_hwm_kib\":{}}},{{\"count\":{},\"total_ms\":{:.3},\"p50_ms\":{:.3},\"p95_ms\":{:.3},\"p99_ms\":{:.3},\"files_per_sec\":{:.3},\"sqlite_bytes\":{},\"object_bytes\":{},\"object_count\":{},\"vm_rss_kib\":{},\"vm_hwm_kib\":{}}}],",
            cfg.quick,
            small_a.count,
            small_a.total_ms,
            small_a.p50_ms,
            small_a.p95_ms,
            small_a.p99_ms,
            small_a.files_per_sec,
            small_a.disk.sqlite_bytes,
            small_a.disk.object_bytes,
            small_a.disk.object_count,
            small_a.vm_rss_kib,
            small_a.vm_hwm_kib,
            small_b.count,
            small_b.total_ms,
            small_b.p50_ms,
            small_b.p95_ms,
            small_b.p99_ms,
            small_b.files_per_sec,
            small_b.disk.sqlite_bytes,
            small_b.disk.object_bytes,
            small_b.disk.object_count,
            small_b.vm_rss_kib,
            small_b.vm_hwm_kib,
        );
        let _ = write!(
            json,
            "\"large_file_io\":{{\"bytes\":{},\"write_ms\":{:.3},\"write_mib_s\":{:.3},\"cold_full_read_ms\":{:.3},\"read_mib_s\":{:.3},\"range_64k_ms\":{:.3},\"sqlite_bytes\":{},\"object_bytes\":{},\"object_count\":{},\"vm_rss_kib\":{},\"vm_hwm_kib\":{}}},",
            large.bytes,
            large.write_ms,
            large.write_mib_s,
            large.cold_full_read_ms,
            large.read_mib_s,
            large.range_64k_ms,
            large.disk.sqlite_bytes,
            large.disk.object_bytes,
            large.disk.object_count,
            large.vm_rss_kib,
            large.vm_hwm_kib,
        );
        let _ = write!(json, "\"cold_start\":[");
        for (idx, c) in [&cold_pre_a, &cold_post_a, &cold_pre_b, &cold_post_b]
            .into_iter()
            .enumerate()
        {
            if idx > 0 {
                json.push(',');
            }
            let _ = write!(
                json,
                "{{\"count\":{},\"compacted\":{},\"repo_open_ms\":{:.3},\"host_open_unlock_ms\":{:.3},\"first_list_ms\":{:.3},\"total_ms\":{:.3},\"sqlite_bytes\":{},\"vm_rss_kib\":{}}}",
                c.count,
                c.compacted,
                c.repo_open_ms,
                c.host_open_unlock_ms,
                c.first_list_ms,
                c.total_ms,
                c.sqlite_bytes,
                c.vm_rss_kib,
            );
        }
        let _ = write!(
            json,
            "],\"delta_reconnect_sync\":{{\"initial_files\":{},\"initial_sync_ms\":{:.3},\"delta_files\":{},\"delta_sync_ms\":{:.3},\"reconnect_1_delta_ms\":{:.3},\"vm_rss_kib\":{},\"vm_hwm_kib\":{}}},",
            sync.initial_files,
            sync.initial_sync_ms,
            sync.delta_files,
            sync.delta_sync_ms,
            sync.reconnect_1_delta_ms,
            sync.vm_rss_kib,
            sync.vm_hwm_kib,
        );
        let _ = write!(
            json,
            "\"history_growth\":{{\"edits\":{},\"early_avg_ms\":{:.3},\"late_avg_ms\":{:.3},\"list_history_ms\":{:.3},\"pre_cold_ms\":{:.3},\"post_cold_ms\":{:.3},\"pre_sqlite_bytes\":{},\"post_sqlite_bytes\":{},\"vm_rss_kib\":{},\"vm_hwm_kib\":{}}}}}",
            history.edits,
            history.early_avg_ms,
            history.late_avg_ms,
            history.list_history_ms,
            history.pre_cold_ms,
            history.post_cold_ms,
            history.pre_sqlite_bytes,
            history.post_sqlite_bytes,
            history.vm_rss_kib,
            history.vm_hwm_kib,
        );
        println!("INFRA_BENCH_JSON={json}");
        Ok(())
    }
}
