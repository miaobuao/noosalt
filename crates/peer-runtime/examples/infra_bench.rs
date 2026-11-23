#![forbid(unsafe_code)]
#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::cast_sign_loss,
    clippy::exit,
    reason = "CLI benchmark harness prints JSON metrics and exits with status codes"
)]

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
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;
    use std::fs;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use iroh::RelayMode;
    use iroh::endpoint::presets;
    use local_repository::{FileObjectRepository, SqliteInstallationRepository, SqliteRepository};
    use peer_runtime::{
        BodySyncPolicy, DomainAreaSubscription, GcPolicy, ObservationBatch, ObserveScope,
        OsEntropy, ProductEvent, RuntimeConfig, RuntimeHandle,
    };
    use peer_transport::TransportEndpoint;
    use peer_workflows::{Host, KeyHostInteraction, RecoveryMaterialHost, RecoverySetupRequest};
    use platform_keyhost::{FileRecoveryMaterialHost, FileStoreKeyHost};
    use protocol_crypto::{
        DomainIndexKey, EntropySource, HpkeReceivingKey, PhaseSecret, open_index_envelope,
        open_key_envelope, seal_index_envelope, seal_key_envelope,
    };
    use protocol_types::envelope::{
        EnvelopeContextV1, EnvelopeRecipientV1, KEY_SHARD_TARGET_RECIPIENTS, KeyEnvelopeShardV1,
        SecretPurpose,
    };
    use protocol_types::{
        AccessDomainId, DeviceId, EntryName, FileImportId, IdentityProfileId, KeyContextId,
        ObjectId, OperationId, ProtocolProfileId, ReceivingKeyId, ResourceId, ResourceRef, SpaceId,
        UserControlId, UserId,
    };
    use replica_kernel::authority::Role;
    use replica_kernel::keys::KeyShardTree;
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

    struct OnDemandAreaStats {
        total_files: usize,
        area_files: usize,
        on_demand_meta_ms: f64,
        single_file_fetch_ms: f64,
        area_sync_ms: f64,
    }

    struct GcReclaimStats {
        reclaimed_objects: usize,
        reclaimed_bytes: u64,
        gc_ms: f64,
        before_obj_bytes: u64,
        after_obj_bytes: u64,
    }

    struct ConcurrentReadStats {
        read_p50_ms: f64,
        read_p99_ms: f64,
        list_p50_ms: f64,
        list_p99_ms: f64,
    }

    struct Membership10kStats {
        members: u32,
        shards: u32,
        keygen_ms: f64,
        hpke_seal_ms: f64,
        tree_build_ms: f64,
        proof_extract_us: f64,
        proof_verify_us: f64,
        hpke_open_us: f64,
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
        let target = (sorted.len() as f64) * pct;
        let idx = (0..sorted.len())
            .take_while(|i| ((*i + 1) as f64) < target)
            .count()
            .min(sorted.len() - 1);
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

    async fn bench_on_demand_and_area_sync(
        total_files: usize,
        area_files: usize,
        entropy: &mut OsEntropy,
    ) -> Result<OnDemandAreaStats, String> {
        let alice_dir = ScratchDir::new("od-alice")?;
        let bob_dir = ScratchDir::new("od-bob")?;
        let carol_dir = ScratchDir::new("od-carol")?;
        let alice_secret = iroh::SecretKey::from_bytes(&rand_32(entropy)?);
        let bob_secret = iroh::SecretKey::from_bytes(&rand_32(entropy)?);
        let carol_secret = iroh::SecretKey::from_bytes(&rand_32(entropy)?);

        let (_a_subj, alice, alice_addrs) =
            spawn_runtime_node(&alice_dir.path, alice_secret).await?;
        let (bob_subj, bob, _) = spawn_runtime_node(&bob_dir.path, bob_secret).await?;
        let (carol_subj, carol, _) = spawn_runtime_node(&carol_dir.path, carol_secret).await?;
        bob.set_body_sync_policy(BodySyncPolicy::OnDemand)
            .map_err(|e| format!("bob policy: {e}"))?;
        carol
            .set_body_sync_policy(BodySyncPolicy::OnDemand)
            .map_err(|e| format!("carol policy: {e}"))?;

        let space_id = SpaceId::from_bytes(rand_32(entropy)?);
        let summary = alice
            .create_space(
                OperationId::from_bytes(rand_32(entropy)?),
                space_id,
                EntryName::new("WillowAreaSpace").map_err(|e| format!("name: {e:?}"))?,
            )
            .map_err(|e| format!("create_space: {e}"))?;
        let domain = summary.default_domain;
        let root_ref = summary.space.root_ref();

        let area_a = ResourceRef {
            domain,
            resource: ResourceId::from_bytes(rand_32(entropy)?),
        };
        let area_b = ResourceRef {
            domain,
            resource: ResourceId::from_bytes(rand_32(entropy)?),
        };
        alice
            .create_mounted_directory(
                OperationId::from_bytes(rand_32(entropy)?),
                OperationId::from_bytes(rand_32(entropy)?),
                root_ref,
                EntryName::new("area_a").map_err(|e| format!("name: {e:?}"))?,
                area_a,
            )
            .map_err(|e| format!("area_a: {e}"))?;
        alice
            .create_mounted_directory(
                OperationId::from_bytes(rand_32(entropy)?),
                OperationId::from_bytes(rand_32(entropy)?),
                root_ref,
                EntryName::new("area_b").map_err(|e| format!("name: {e:?}"))?,
                area_b,
            )
            .map_err(|e| format!("area_b: {e}"))?;

        let payload = pseudo_random_bytes(0x5151, 8192);
        let mut area_a_files = Vec::with_capacity(area_files);
        let mut area_b_files = Vec::with_capacity(total_files.saturating_sub(area_files));
        for idx in 0..total_files {
            let parent = if idx < area_files { area_a } else { area_b };
            let target = ResourceRef {
                domain,
                resource: ResourceId::from_bytes(rand_32(entropy)?),
            };
            alice
                .create_mounted_file(
                    FileImportId::from_bytes(rand_32(entropy)?),
                    OperationId::from_bytes(rand_32(entropy)?),
                    parent,
                    EntryName::new(&format!("item-{idx:04}.bin"))
                        .map_err(|e| format!("name: {e:?}"))?,
                    target,
                    &payload,
                )
                .map_err(|e| format!("create_mounted_file: {e}"))?;
            if idx < area_files {
                area_a_files.push(target);
            } else {
                area_b_files.push(target);
            }
        }
        let target_b = area_b_files[0];
        let last_a = *area_a_files.last().ok_or("area_a empty")?;

        // 1) Bob joins in OnDemand mode: measure metadata-only convergence.
        let bob_inv = alice
            .create_space_invitation(
                space_id,
                Role::Viewer,
                true,
                GrantAudience::Targeted(bob_subj.user),
                None,
            )
            .map_err(|e| format!("bob inv: {e}"))?;
        let t_meta = Instant::now();
        bob.claim_invitation(
            bob_inv,
            vec![(alice.endpoint_id(), alice_addrs.clone())],
            None,
        )
        .await
        .map_err(|e| format!("bob claim: {e}"))?;
        bob.sync_now().map_err(|e| format!("bob sync: {e}"))?;
        let expected_b = total_files.saturating_sub(area_files);
        poll_until_async("bob on-demand metadata", Duration::from_secs(30), || {
            (bob.list_directory(area_a)
                .is_ok_and(|l| l.entries.len() == area_files)
                && bob
                    .list_directory(area_b)
                    .is_ok_and(|l| l.entries.len() == expected_b)
                && bob
                    .list_file_history(target_b)
                    .is_ok_and(|h| !h.versions.is_empty()))
            .then_some(())
        })
        .await?;
        let on_demand_meta_ms = ms(t_meta.elapsed());
        if bob.read_file(target_b).is_ok() {
            return Err("expected target_b body to remain un-fetched under OnDemand".to_owned());
        }

        // 2) Single-file transparent on-demand fetch on read.
        let t_fetch = Instant::now();
        let fetched = bob
            .read_file_committed(target_b)
            .await
            .map_err(|e| format!("on-demand read: {e}"))?;
        let single_file_fetch_ms = ms(t_fetch.elapsed());
        if fetched.bytes != payload {
            return Err("on-demand read payload mismatch".to_owned());
        }

        // 3) Carol subscribes ONLY to area_a subtree.
        carol
            .set_domain_area_subscription(
                domain,
                DomainAreaSubscription::Subtrees {
                    directories: BTreeSet::from([area_a.resource]),
                    files: BTreeSet::new(),
                },
            )
            .map_err(|e| format!("carol area: {e}"))?;
        let carol_inv = alice
            .create_space_invitation(
                space_id,
                Role::Viewer,
                true,
                GrantAudience::Targeted(carol_subj.user),
                None,
            )
            .map_err(|e| format!("carol inv: {e}"))?;
        let t_area = Instant::now();
        carol
            .claim_invitation(
                carol_inv,
                vec![(alice.endpoint_id(), alice_addrs.clone())],
                None,
            )
            .await
            .map_err(|e| format!("carol claim: {e}"))?;
        carol.sync_now().map_err(|e| format!("carol sync: {e}"))?;
        poll_until_async("carol area sync", Duration::from_secs(30), || {
            (carol.read_file(last_a).is_ok()
                && carol
                    .list_directory(area_b)
                    .is_ok_and(|l| l.entries.len() == expected_b))
            .then_some(())
        })
        .await?;
        let area_sync_ms = ms(t_area.elapsed());
        if carol.read_file(target_b).is_ok() {
            return Err("expected unsubscribed area_b body to remain lazy on Carol".to_owned());
        }

        carol.shutdown().await;
        bob.shutdown().await;
        alice.shutdown().await;

        Ok(OnDemandAreaStats {
            total_files,
            area_files,
            on_demand_meta_ms,
            single_file_fetch_ms,
            area_sync_ms,
        })
    }

    async fn bench_gc_reclamation(
        updates: usize,
        entropy: &mut OsEntropy,
    ) -> Result<GcReclaimStats, String> {
        let alice_dir = ScratchDir::new("gc-alice")?;
        let bob_dir = ScratchDir::new("gc-bob")?;
        let alice_secret = iroh::SecretKey::from_bytes(&rand_32(entropy)?);
        let bob_secret = iroh::SecretKey::from_bytes(&rand_32(entropy)?);

        let (_a_subj, alice, alice_addrs) =
            spawn_runtime_node(&alice_dir.path, alice_secret).await?;
        let (bob_subj, bob, _) = spawn_runtime_node(&bob_dir.path, bob_secret).await?;
        bob.set_gc_policy(GcPolicy {
            auto_collect_superseded: false,
            max_unprotected_bytes: None,
        })
        .map_err(|e| format!("gc policy: {e}"))?;

        let space_id = SpaceId::from_bytes(rand_32(entropy)?);
        let summary = alice
            .create_space(
                OperationId::from_bytes(rand_32(entropy)?),
                space_id,
                EntryName::new("GcBenchSpace").map_err(|e| format!("name: {e:?}"))?,
            )
            .map_err(|e| format!("create_space: {e}"))?;
        let domain = summary.default_domain;
        let root_ref = summary.space.root_ref();
        let target = ResourceRef {
            domain,
            resource: ResourceId::from_bytes(rand_32(entropy)?),
        };
        let mut body = pseudo_random_bytes(0x9090, 32 * 1024);
        let (v1, _, _) = alice
            .create_mounted_file(
                FileImportId::from_bytes(rand_32(entropy)?),
                OperationId::from_bytes(rand_32(entropy)?),
                root_ref,
                EntryName::new("churn.bin").map_err(|e| format!("name: {e:?}"))?,
                target,
                &body,
            )
            .map_err(|e| format!("create file: {e}"))?;

        let inv = alice
            .create_space_invitation(
                space_id,
                Role::Viewer,
                true,
                GrantAudience::Targeted(bob_subj.user),
                None,
            )
            .map_err(|e| format!("inv: {e}"))?;
        bob.claim_invitation(inv, vec![(alice.endpoint_id(), alice_addrs.clone())], None)
            .await
            .map_err(|e| format!("claim: {e}"))?;
        bob.sync_now().map_err(|e| format!("sync: {e}"))?;

        let mut prev_ver = v1.version;
        poll_until_async("bob initial v1", Duration::from_secs(20), || {
            bob.read_file(target)
                .is_ok_and(|r| r.version == prev_ver)
                .then_some(())
        })
        .await?;

        for step in 1..=updates {
            body[..8].copy_from_slice(&(step as u64).to_le_bytes());
            let rec = alice
                .save_file(
                    FileImportId::from_bytes(rand_32(entropy)?),
                    target,
                    prev_ver,
                    &body,
                )
                .map_err(|e| format!("save {step}: {e}"))?;
            prev_ver = rec.version;
            bob.sync_now().map_err(|e| format!("sync {step}: {e}"))?;
            poll_until_async("bob update", Duration::from_secs(20), || {
                bob.read_file(target)
                    .is_ok_and(|r| r.version == prev_ver)
                    .then_some(())
            })
            .await?;
        }

        let before_obj_bytes = collect_disk_stats(&bob_dir.path)?.object_bytes;
        let t_gc = Instant::now();
        let report = bob
            .collect_garbage_committed()
            .await
            .map_err(|e| format!("collect_garbage: {e}"))?;
        let gc_ms = ms(t_gc.elapsed());
        let after_obj_bytes = collect_disk_stats(&bob_dir.path)?.object_bytes;

        bob.shutdown().await;
        alice.shutdown().await;

        Ok(GcReclaimStats {
            reclaimed_objects: report.reclaimed_objects,
            reclaimed_bytes: report.reclaimed_bytes,
            gc_ms,
            before_obj_bytes,
            after_obj_bytes,
        })
    }

    async fn bench_concurrent_read_under_load(
        entropy: &mut OsEntropy,
    ) -> Result<ConcurrentReadStats, String> {
        let dir = ScratchDir::new("conc-read")?;
        let secret = iroh::SecretKey::from_bytes(&rand_32(entropy)?);
        let (_subj, handle, _) = spawn_runtime_node(&dir.path, secret).await?;
        let space_id = SpaceId::from_bytes(rand_32(entropy)?);
        let summary = handle
            .create_space(
                OperationId::from_bytes(rand_32(entropy)?),
                space_id,
                EntryName::new("ConcSpace").map_err(|e| format!("name: {e:?}"))?,
            )
            .map_err(|e| format!("create_space: {e}"))?;
        let domain = summary.default_domain;
        let root_ref = summary.space.root_ref();
        let read_target = ResourceRef {
            domain,
            resource: ResourceId::from_bytes(rand_32(entropy)?),
        };
        let read_payload = pseudo_random_bytes(0xaaaa, 2 * 1024 * 1024);
        handle
            .create_mounted_file(
                FileImportId::from_bytes(rand_32(entropy)?),
                OperationId::from_bytes(rand_32(entropy)?),
                root_ref,
                EntryName::new("hot-read.bin").map_err(|e| format!("name: {e:?}"))?,
                read_target,
                &read_payload,
            )
            .map_err(|e| format!("seed read file: {e}"))?;

        let write_target = ResourceRef {
            domain,
            resource: ResourceId::from_bytes(rand_32(entropy)?),
        };
        let write_payload = pseudo_random_bytes(0xbbbb, 4 * 1024 * 1024);
        let (mut write_ver, _, _) = handle
            .create_mounted_file(
                FileImportId::from_bytes(rand_32(entropy)?),
                OperationId::from_bytes(rand_32(entropy)?),
                root_ref,
                EntryName::new("heavy-write.bin").map_err(|e| format!("name: {e:?}"))?,
                write_target,
                &write_payload,
            )
            .map_err(|e| format!("seed write file: {e}"))?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_writer = Arc::clone(&stop);
        let writer_handle = handle.clone();
        let writer_task = tokio::spawn(async move {
            let mut buf = write_payload;
            let mut step = 0_u64;
            let mut ent = OsEntropy::open().expect("entropy");
            while !stop_writer.load(Ordering::Relaxed) {
                step += 1;
                buf[..8].copy_from_slice(&step.to_le_bytes());
                let mut imp = [0_u8; 32];
                ent.fill_256_bits(&mut imp).expect("entropy");
                if let Ok(rec) = writer_handle
                    .save_file_committed(
                        FileImportId::from_bytes(imp),
                        write_target,
                        write_ver.version,
                        &buf,
                    )
                    .await
                {
                    write_ver = rec;
                }
            }
        });

        let mut read_samples = Vec::with_capacity(24);
        let mut list_samples = Vec::with_capacity(24);
        for _ in 0..24 {
            let t_l = Instant::now();
            let _ = handle
                .list_directory_committed(root_ref)
                .await
                .map_err(|e| format!("list: {e}"))?;
            list_samples.push(ms(t_l.elapsed()));

            let t_r = Instant::now();
            let res = handle
                .read_file_committed(read_target)
                .await
                .map_err(|e| format!("read: {e}"))?;
            read_samples.push(ms(t_r.elapsed()));
            if res.bytes.len() != read_payload.len() {
                return Err("concurrent read length mismatch".to_owned());
            }
        }
        stop.store(true, Ordering::Relaxed);
        let _ = writer_task.await;
        handle.shutdown().await;

        Ok(ConcurrentReadStats {
            read_p50_ms: percentile_ms(&read_samples, 0.50),
            read_p99_ms: percentile_ms(&read_samples, 0.99),
            list_p50_ms: percentile_ms(&list_samples, 0.50),
            list_p99_ms: percentile_ms(&list_samples, 0.99),
        })
    }

    fn bench_large_membership_10k(
        total_members: u32,
        entropy: &mut OsEntropy,
    ) -> Result<Membership10kStats, String> {
        let target_recipients = u32::try_from(KEY_SHARD_TARGET_RECIPIENTS).unwrap();
        let shard_count = total_members.div_ceil(target_recipients);
        let user_id = |idx: u32| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&(idx + 1).to_be_bytes());
            b[31] = 0x55;
            UserId::from_bytes(b)
        };
        let ctrl_id = |idx: u32| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&(idx + 1).to_be_bytes());
            b[31] = 0x66;
            UserControlId::from_object_id(ObjectId::from_bytes(b))
        };

        let domain = AccessDomainId::from_bytes([0xaa; 32]);
        let plan = KeyContextId::from_bytes([0xbb; 32]);
        let phase_ctx = EnvelopeContextV1 {
            profile: PROTO_PROFILE,
            domain,
            phase: 1,
            plan,
            purpose: SecretPurpose::DomainPhase,
        };
        let index_ctx = EnvelopeContextV1 {
            profile: PROTO_PROFILE,
            domain,
            phase: 1,
            plan,
            purpose: SecretPurpose::DomainIndex,
        };
        let phase_secret =
            PhaseSecret::generate(entropy).map_err(|e| format!("PhaseSecret::generate: {e:?}"))?;
        let index_key = DomainIndexKey::generate(domain, entropy)
            .map_err(|e| format!("DomainIndexKey::generate: {e:?}"))?;

        // Real X25519 HPKE receiving key generation for every member.
        const PROBES: u32 = 100;
        let probe_indices: BTreeSet<u32> = (0..PROBES).map(|p| (p * 99) % total_members).collect();
        let mut probe_keys: BTreeMap<u32, (EnvelopeRecipientV1, HpkeReceivingKey)> =
            BTreeMap::new();
        let mut member_recipients = Vec::with_capacity(total_members as usize);

        let t_keygen = Instant::now();
        for i in 0..total_members {
            let rx = HpkeReceivingKey::generate(entropy)
                .map_err(|e| format!("HpkeReceivingKey::generate({i}): {e:?}"))?;
            let pub_key = rx.public_key();
            let mut dev = [0u8; 32];
            dev[..4].copy_from_slice(&i.to_be_bytes());
            let recipient = EnvelopeRecipientV1 {
                user: user_id(i),
                device: DeviceId::from_bytes(dev),
                key_id: ReceivingKeyId::from_bytes(pub_key),
                public_key: pub_key,
            };
            if probe_indices.contains(&i) {
                probe_keys.insert(i, (recipient.clone(), rx));
            }
            member_recipients.push(recipient);
        }
        let keygen_ms = ms(t_keygen.elapsed());

        // Real RFC 9180 HPKE single-shot sealing for both phase secret & domain index key.
        let t_seal = Instant::now();
        let mut shards = Vec::with_capacity(shard_count as usize);
        for s in 0..shard_count {
            let start = s * target_recipients;
            let end = (start + target_recipients).min(total_members);
            let mut identities = BTreeMap::new();
            let mut recipients = Vec::with_capacity((end - start) as usize);
            let mut envelopes = Vec::with_capacity((end - start) as usize);
            let mut index_envelopes = Vec::with_capacity((end - start) as usize);
            for i in start..end {
                let u = user_id(i);
                identities.insert(u, ctrl_id(i));
                let recipient = member_recipients[i as usize].clone();
                let phase_env = seal_key_envelope(&phase_ctx, &recipient, &phase_secret, entropy)
                    .map_err(|e| format!("seal_key_envelope({i}): {e:?}"))?;
                let index_env = seal_index_envelope(&index_ctx, &recipient, &index_key, entropy)
                    .map_err(|e| format!("seal_index_envelope({i}): {e:?}"))?;
                envelopes.push(phase_env);
                index_envelopes.push(index_env);
                recipients.push(recipient);
            }
            let first_user = *identities.first_key_value().unwrap().0;
            let last_user = *identities.last_key_value().unwrap().0;
            shards.push(KeyEnvelopeShardV1 {
                shard_index: s,
                first_user,
                last_user,
                identities,
                recipients,
                envelopes,
                index_envelopes,
            });
        }
        let hpke_seal_ms = ms(t_seal.elapsed());

        let t_build = Instant::now();
        let tree = KeyShardTree::from_shards(shards)
            .map_err(|e| format!("KeyShardTree::from_shards: {e:?}"))?;
        let tree_build_ms = ms(t_build.elapsed());
        let plan_root = tree.plan_root();
        let shards_root = tree.shards_root();
        let shard_count = tree.shard_count();
        let member_count = tree.member_count();
        let recipient_count = tree.recipient_count();

        let t_extract = Instant::now();
        let mut proofs = Vec::with_capacity(PROBES as usize);
        for p in 0..PROBES {
            let idx = (p * 99) % total_members;
            let member = user_id(idx);
            let proof = tree
                .proof_for_user(member)
                .ok_or_else(|| format!("missing proof for member {p}"))?;
            proofs.push((idx, proof));
        }
        let proof_extract_us = t_extract.elapsed().as_secs_f64() * 1_000_000.0 / (PROBES as f64);

        let t_verify = Instant::now();
        for (_, proof) in &proofs {
            if !proof.verify(
                plan_root,
                shards_root,
                shard_count,
                member_count,
                recipient_count,
            ) {
                return Err("proof verify returned false".to_owned());
            }
        }
        let proof_verify_us = t_verify.elapsed().as_secs_f64() * 1_000_000.0 / (PROBES as f64);

        // Real recipient-side HPKE opening & commitment check on sampled proofs.
        let t_open = Instant::now();
        for (idx, proof) in &proofs {
            let (expected_recipient, rx) = probe_keys
                .get(idx)
                .ok_or_else(|| format!("missing probe key for idx {idx}"))?;
            let phase_env = proof
                .shard
                .envelopes
                .iter()
                .find(|env| &env.recipient == expected_recipient)
                .ok_or_else(|| format!("missing phase envelope for idx {idx}"))?;
            let index_env = proof
                .shard
                .index_envelopes
                .iter()
                .find(|env| &env.recipient == expected_recipient)
                .ok_or_else(|| format!("missing index envelope for idx {idx}"))?;
            let opened_phase = open_key_envelope(&phase_ctx, expected_recipient, rx, phase_env)
                .map_err(|e| format!("open_key_envelope({idx}): {e:?}"))?;
            if !opened_phase.same_secret(&phase_secret) {
                return Err(format!("opened phase secret mismatch at idx {idx}"));
            }
            let opened_index = open_index_envelope(&index_ctx, expected_recipient, rx, index_env)
                .map_err(|e| format!("open_index_envelope({idx}): {e:?}"))?;
            if opened_index.commitment() != index_key.commitment() {
                return Err(format!("opened index key mismatch at idx {idx}"));
            }
        }
        let hpke_open_us = t_open.elapsed().as_secs_f64() * 1_000_000.0 / (PROBES as f64);
        let (vm_rss_kib, vm_hwm_kib) = sample_proc_mem_kib();

        Ok(Membership10kStats {
            members: total_members,
            shards: tree.shard_count(),
            keygen_ms,
            hpke_seal_ms,
            tree_build_ms,
            proof_extract_us,
            proof_verify_us,
            hpke_open_us,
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
        let (od_total, od_area, gc_updates) = if cfg.quick {
            (40, 10, 4)
        } else {
            (200, 20, 10)
        };
        let on_demand = rt.block_on(bench_on_demand_and_area_sync(
            od_total,
            od_area,
            &mut entropy,
        ))?;
        let gc = rt.block_on(bench_gc_reclamation(gc_updates, &mut entropy))?;
        let conc = rt.block_on(bench_concurrent_read_under_load(&mut entropy))?;
        let member_scale = if cfg.quick { 1_000 } else { 10_000 };
        let mem10k = bench_large_membership_10k(member_scale, &mut entropy)?;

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
        println!(
            "| `on_demand_area_sync` (N={}, area={}) | meta-only `{:.1} ms` | 1-file lazy fetch `{:.1} ms`, area sync `{:.1} ms` | 0 eager cold bodies |",
            on_demand.total_files,
            on_demand.area_files,
            on_demand.on_demand_meta_ms,
            on_demand.single_file_fetch_ms,
            on_demand.area_sync_ms,
        );
        println!(
            "| `gc_reclamation` | reclaimed `{}` objs (`{}` B) | GC `{:.2} ms` | obj `{}` -> `{}` B |",
            gc.reclaimed_objects,
            gc.reclaimed_bytes,
            gc.gc_ms,
            gc.before_obj_bytes,
            gc.after_obj_bytes,
        );
        println!(
            "| `concurrent_read_under_load` | 2 MiB read p50 `{:.2}` / p99 `{:.2} ms` | list_dir p50 `{:.2}` / p99 `{:.2} ms` | concurrent 4 MiB writer active |",
            conc.read_p50_ms, conc.read_p99_ms, conc.list_p50_ms, conc.list_p99_ms,
        );
        println!(
            "| `large_membership_hpke` (M={}, S={}) | keygen `{:.1} ms`, HPKE seal `{:.1} ms`, tree `{:.2} ms` | proof extract `{:.1} us`, verify `{:.1} us`, HPKE open `{:.1} us` | RSS `{} KiB`, HWM `{} KiB` |",
            mem10k.members,
            mem10k.shards,
            mem10k.keygen_ms,
            mem10k.hpke_seal_ms,
            mem10k.tree_build_ms,
            mem10k.proof_extract_us,
            mem10k.proof_verify_us,
            mem10k.hpke_open_us,
            mem10k.vm_rss_kib,
            mem10k.vm_hwm_kib,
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
            "\"history_growth\":{{\"edits\":{},\"early_avg_ms\":{:.3},\"late_avg_ms\":{:.3},\"list_history_ms\":{:.3},\"pre_cold_ms\":{:.3},\"post_cold_ms\":{:.3},\"pre_sqlite_bytes\":{},\"post_sqlite_bytes\":{},\"vm_rss_kib\":{},\"vm_hwm_kib\":{}}},\"on_demand_area_sync\":{{\"total_files\":{},\"area_files\":{},\"on_demand_meta_ms\":{:.3},\"single_file_fetch_ms\":{:.3},\"area_sync_ms\":{:.3}}},\"gc_reclamation\":{{\"reclaimed_objects\":{},\"reclaimed_bytes\":{},\"gc_ms\":{:.3},\"before_obj_bytes\":{},\"after_obj_bytes\":{}}},\"concurrent_read_under_load\":{{\"read_p50_ms\":{:.3},\"read_p99_ms\":{:.3},\"list_p50_ms\":{:.3},\"list_p99_ms\":{:.3}}},\"large_membership_10k\":{{\"members\":{},\"shards\":{},\"keygen_ms\":{:.3},\"hpke_seal_ms\":{:.3},\"tree_build_ms\":{:.3},\"proof_extract_us\":{:.3},\"proof_verify_us\":{:.3},\"hpke_open_us\":{:.3},\"vm_rss_kib\":{},\"vm_hwm_kib\":{}}}}}",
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
            on_demand.total_files,
            on_demand.area_files,
            on_demand.on_demand_meta_ms,
            on_demand.single_file_fetch_ms,
            on_demand.area_sync_ms,
            gc.reclaimed_objects,
            gc.reclaimed_bytes,
            gc.gc_ms,
            gc.before_obj_bytes,
            gc.after_obj_bytes,
            conc.read_p50_ms,
            conc.read_p99_ms,
            conc.list_p50_ms,
            conc.list_p99_ms,
            mem10k.members,
            mem10k.shards,
            mem10k.keygen_ms,
            mem10k.hpke_seal_ms,
            mem10k.tree_build_ms,
            mem10k.proof_extract_us,
            mem10k.proof_verify_us,
            mem10k.hpke_open_us,
            mem10k.vm_rss_kib,
            mem10k.vm_hwm_kib,
        );
        println!("INFRA_BENCH_JSON={json}");
        Ok(())
    }
}
