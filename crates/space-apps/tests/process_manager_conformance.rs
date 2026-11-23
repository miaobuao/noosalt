#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]

#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

mod formal {
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use iroh::RelayMode;
    use iroh::endpoint::presets;
    use local_repository::{FileObjectRepository, SqliteInstallationRepository, SqliteRepository};
    use peer_runtime::{OsEntropy, RuntimeConfig, RuntimeHandle};
    use peer_transport::TransportEndpoint;
    use peer_workflows::{Host, KeyHostInteraction, RecoveryMaterialHost, RecoverySetupRequest};
    use platform_keyhost::{FileRecoveryMaterialHost, FileStoreKeyHost};
    use protocol_crypto::EntropySource;
    use protocol_types::{EntryName, IdentityProfileId, OperationId, ProtocolProfileId, SpaceId};
    use space_apps::{AppProcess, PKG_FILES, PackageAvailabilityScope, ProcessManager, TargetKind};
    use space_vfs::{StaticTreeBackend, VfsError, VfsPath, VfsWritePolicy};

    use crate::trace_replay;

    const ID_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xb1; 32]);
    const PROTO_PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xb2; 32]);
    static NEXT_SEQ: AtomicU64 = AtomicU64::new(1);

    struct ScratchDir(PathBuf);
    impl ScratchDir {
        fn new() -> Self {
            let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "noosalt-pm-conformance-{}-{seq}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn rand_32(entropy: &mut OsEntropy) -> [u8; 32] {
        let mut b = [0_u8; 32];
        entropy.fill_256_bits(&mut b).unwrap();
        b
    }

    fn mock_sys_tree() -> Arc<StaticTreeBackend> {
        let assets: Vec<(&str, &[u8])> = vec![
            ("/sdk/noosalt.js", b"globalThis.noosalt={};"),
            ("/sdk/ui.css", b":root{}"),
            (
                "/apps/com.noosalt.desktop/manifest.json",
                br#"{"schema_version":1,"id":"com.noosalt.desktop","name":"Desktop","version":"1","units":[{"id":"main","kind":"surface","entry":"index.html","ui_kit":true,"launch_mode":"single_instance","provides":["com.noosalt.surface.desktop@1"],"capabilities":["com.noosalt.wm@1","com.noosalt.pkg@1:manage","com.noosalt.intent@1:open","com.noosalt.bindings@1"]}]}"#,
            ),
            ("/apps/com.noosalt.desktop/index.html", b"<h1>Desktop</h1>"),
            (
                "/apps/com.noosalt.files/manifest.json",
                br#"{"schema_version":1,"id":"com.noosalt.files","name":"Files","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"single_instance","capabilities":["com.noosalt.intent@1:pick_files","com.noosalt.intent@1:open"],"requested_mounts":[{"mount_point":"/space","space_subpath":"/","writable":true}]}"#,
            ),
            ("/apps/com.noosalt.files/index.html", b"<h1>Files</h1>"),
        ];
        Arc::new(StaticTreeBackend::from_assets(&assets).unwrap())
    }

    type ProdProcess = AppProcess<SqliteInstallationRepository, FileObjectRepository>;
    type ProdPm = ProcessManager<SqliteInstallationRepository, FileObjectRepository>;

    struct WorkerFixture {
        _dir: ScratchDir,
        rt: tokio::runtime::Runtime,
        handle: RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
        sys_tree: Arc<StaticTreeBackend>,
        spaces: [SpaceId; 2],
    }

    impl WorkerFixture {
        fn new() -> Self {
            let dir = ScratchDir::new();
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            let (handle, sys_tree, spaces) = rt.block_on(async {
                let mut entropy = OsEntropy::open().unwrap();
                let mut key_host = FileStoreKeyHost::approve_target(dir.0.join("store.key")).unwrap();
                let mut rec_host =
                    FileRecoveryMaterialHost::approve_target(dir.0.join("recovery.card")).unwrap();
                let builder = iroh::Endpoint::builder(presets::Minimal)
                    .relay_mode(RelayMode::Disabled)
                    .clear_ip_transports()
                    .bind_addr((Ipv4Addr::LOCALHOST, 0))
                    .unwrap();
                let endpoint = TransportEndpoint::bind(builder).await.unwrap();
                let repo = SqliteRepository::discover(dir.0.join("store.sqlite"))
                    .unwrap()
                    .into_repository();
                let obj_path = dir.0.join("objects");
                let setup = RecoverySetupRequest {
                    target: rec_host.target(),
                    operation: OperationId::from_bytes(rand_32(&mut entropy)),
                    profile: ID_PROFILE,
                };
                let host = Host::create_installation(
                    repo,
                    |store| FileObjectRepository::create(&obj_path, store),
                    &mut key_host,
                    &mut rec_host,
                    setup,
                    endpoint.id(),
                    KeyHostInteraction::UserInitiated,
                    &mut entropy,
                )
                .unwrap();
                let handle = RuntimeHandle::spawn(
                    host,
                    endpoint,
                    RuntimeConfig::new(ID_PROFILE, PROTO_PROFILE),
                )
                .unwrap();

                let sys_tree = mock_sys_tree();
                let pm = ProcessManager::new(handle.clone(), sys_tree.clone());
                let space0 = SpaceId::from_bytes(rand_32(&mut entropy));
                let space1 = SpaceId::from_bytes(rand_32(&mut entropy));
                for (sidx, &sp) in [space0, space1].iter().enumerate() {
                    let space_name = format!("Space{sidx}");
                    handle
                        .create_space(
                            OperationId::from_bytes(rand_32(&mut entropy)),
                            sp,
                            EntryName::new(&space_name).unwrap(),
                        )
                        .unwrap();
                    let desk = pm.spawn_desktop(sp, TargetKind::SpaceGraphical).await.unwrap();
                    let files = pm.spawn_app(desk.pid, PKG_FILES).await.unwrap();
                    let files_proc = pm.process(files.pid).unwrap();
                    for dir_idx in 0..2 {
                        let dpath = VfsPath::parse(&format!("/space/d{dir_idx}")).unwrap();
                        files_proc.namespace.mkdir(&dpath).await.unwrap();
                        let fpath = VfsPath::parse(&format!("/space/d{dir_idx}/file.txt")).unwrap();
                        files_proc
                            .namespace
                            .write(&fpath, format!("space:{sidx}:dir:{dir_idx}").as_bytes())
                            .await
                            .unwrap();
                    }
                    files_proc
                        .namespace
                        .mkdir_with_policy(
                            &VfsPath::parse("/space/apps").unwrap(),
                            VfsWritePolicy::ManagersOnly,
                        )
                        .await
                        .unwrap();
                    for app_idx in 0..2 {
                        let app_id = format!("u.pm.app{app_idx}");
                        let manifest = format!(
                            r#"{{"schema_version":1,"id":"{app_id}","name":"App{app_idx}","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"multi_instance","requested_mounts":[]}}"#
                        );
                        files_proc
                            .namespace
                            .mkdir(&VfsPath::parse(&format!("/space/apps/{app_id}")).unwrap())
                            .await
                            .unwrap();
                        files_proc
                            .namespace
                            .write(
                                &VfsPath::parse(&format!("/space/apps/{app_id}/manifest.json")).unwrap(),
                                manifest.as_bytes(),
                            )
                            .await
                            .unwrap();
                        files_proc
                            .namespace
                            .write(
                                &VfsPath::parse(&format!("/space/apps/{app_id}/index.html")).unwrap(),
                                b"<h1>PM</h1>",
                            )
                            .await
                            .unwrap();
                        pm.install_or_update_package_for_pid(
                            desk.pid,
                            None,
                            &app_id,
                            vec![],
                            vec![],
                            PackageAvailabilityScope::SpaceScoped,
                            1,
                        )
                        .await
                        .unwrap();
                    }
                    let _ = pm.kill_process(desk.pid);
                }
                (handle, sys_tree, [space0, space1])
            });
            Self {
                _dir: dir,
                rt,
                handle,
                sys_tree,
                spaces,
            }
        }
    }

    struct TraceWorld<'a> {
        fixture: &'a WorkerFixture,
        pm: ProdPm,
        desktops: [u64; 2],
        scenario: i64,
        proc_state: [i64; 2],
        proc_space: [i64; 2],
        pids: [Option<u64>; 2],
        procs: [Option<Arc<ProdProcess>>; 2],
        port_attached: [bool; 2],
        port_source: [i64; 2],
        revoked_mask: [i64; 2],
        handles: [[Vec<u64>; 2]; 2],
        pending_call: [bool; 2],
        last_result: i64,
    }

    impl<'a> TraceWorld<'a> {
        fn new(fixture: &'a WorkerFixture, scenario: i64) -> Self {
            let pm = ProcessManager::new(fixture.handle.clone(), fixture.sys_tree.clone());
            let desktops = fixture.rt.block_on(async {
                let d0 = pm
                    .spawn_desktop(fixture.spaces[0], TargetKind::SpaceGraphical)
                    .await
                    .unwrap()
                    .pid;
                let d1 = pm
                    .spawn_desktop(fixture.spaces[1], TargetKind::SpaceGraphical)
                    .await
                    .unwrap()
                    .pid;
                [d0, d1]
            });
            Self {
                fixture,
                pm,
                desktops,
                scenario,
                proc_state: [0, 0],
                proc_space: [-1, -1],
                pids: [None, None],
                procs: [None, None],
                port_attached: [false, false],
                port_source: [-1, -1],
                revoked_mask: [0, 0],
                handles: [[Vec::new(), Vec::new()], [Vec::new(), Vec::new()]],
                pending_call: [false, false],
                last_result: -1,
            }
        }

        fn dir_mask_for_mounts(&self, p: usize) -> i64 {
            let Some(proc_ref) = &self.procs[p] else {
                return 0;
            };
            let mounts = match proc_ref.namespace.mounts() {
                Ok(m) => m,
                Err(VfsError::SessionInvalidated) => return 0,
                Err(err) => panic!("unexpected namespace.mounts error: {err:?}"),
            };
            let mut mask = 0;
            for m in mounts {
                match m.mount_point.as_str() {
                    "/d0" => mask |= 1,
                    "/d1" => mask |= 2,
                    _ => {}
                }
            }
            mask
        }

        fn active_handles_mask(&self, p: usize) -> i64 {
            let Some(proc_ref) = &self.procs[p] else {
                return 0;
            };
            let active = match proc_ref.namespace.active_handle_mounts() {
                Ok(s) => s,
                Err(VfsError::SessionInvalidated) => return 0,
                Err(err) => panic!("unexpected active_handle_mounts error: {err:?}"),
            };
            let mut mask = 0;
            for mp in active {
                match mp.as_str() {
                    "/d0" => mask |= 1,
                    "/d1" => mask |= 2,
                    _ => {}
                }
            }
            mask
        }

        fn projection(&self) -> [i64; 13] {
            let pending_mask =
                i64::from(self.pending_call[0]) + 2 * i64::from(self.pending_call[1]);
            [
                self.scenario,
                self.proc_state[0],
                self.proc_state[1],
                self.proc_space[0],
                self.proc_space[1],
                self.dir_mask_for_mounts(0),
                self.dir_mask_for_mounts(1),
                self.revoked_mask[0],
                self.revoked_mask[1],
                self.active_handles_mask(0),
                self.active_handles_mask(1),
                pending_mask,
                self.last_result,
            ]
        }

        fn step(&mut self, event: [i64; 4]) {
            match event {
                [1, p, sp, app] => {
                    let p = usize::try_from(p).unwrap();
                    let s = usize::try_from(sp).unwrap();
                    let app_id = format!("u.pm.app{app}");
                    let launched = self
                        .fixture
                        .rt
                        .block_on(self.pm.spawn_app(self.desktops[s], &app_id))
                        .unwrap();
                    let proc_ref = self.pm.process(launched.pid).unwrap();
                    assert_eq!(proc_ref.space, self.fixture.spaces[s]);
                    self.pids[p] = Some(launched.pid);
                    self.procs[p] = Some(proc_ref);
                    assert_eq!(self.dir_mask_for_mounts(p), 0);
                    self.proc_state[p] = 1;
                    self.proc_space[p] = sp;
                    self.last_result = 1;
                }
                [2, p, source, 0] => {
                    let p = usize::try_from(p).unwrap();
                    let pid = self.pids[p].unwrap();
                    if self.pm.process(pid).is_err() {
                        self.last_result = 5;
                        return;
                    }
                    if source != 0 {
                        self.last_result = 2;
                        return;
                    }
                    if self.port_attached[p] {
                        self.last_result = 3;
                        return;
                    }
                    self.port_attached[p] = true;
                    self.port_source[p] = source;
                    self.proc_state[p] = 2;
                    self.last_result = 1;
                }
                [3, p, dir, 0] => {
                    let p = usize::try_from(p).unwrap();
                    let pid = self.pids[p].unwrap();
                    let mount = format!("/d{dir}");
                    self.fixture
                        .rt
                        .block_on(self.pm.grant_process_mount(pid, &mount, &mount, false))
                        .unwrap();
                    self.last_result = 1;
                }
                [4, p, dir, 0] => {
                    let p = usize::try_from(p).unwrap();
                    let pid = self.pids[p].unwrap();
                    let d = usize::try_from(dir).unwrap();
                    let mount = format!("/d{dir}");
                    let old_handles = std::mem::take(&mut self.handles[p][d]);
                    self.pm.revoke_process_mount(pid, &mount).unwrap();
                    let proc_ref = self.procs[p].as_ref().unwrap();
                    // Verify real namespace evicted every open handle under the revoked mount.
                    for h in old_handles {
                        assert_eq!(
                            self.fixture
                                .rt
                                .block_on(proc_ref.vfs_read_handle_range(h, 0, 64))
                                .err(),
                            Some(VfsError::NotFound),
                            "revoked handle {h} must fail with NotFound"
                        );
                    }
                    self.revoked_mask[p] |= 1 << d;
                    self.last_result = 1;
                }
                [5, p, space, dir] => {
                    let p = usize::try_from(p).unwrap();
                    let d = usize::try_from(dir).unwrap();
                    let pid = self.pids[p].unwrap();
                    let proc_ref = self.procs[p].as_ref().unwrap();
                    if self.pm.process(pid).is_err() {
                        assert!(proc_ref.namespace.is_invalidated());
                        assert_eq!(
                            self.fixture
                                .rt
                                .block_on(proc_ref.vfs_open_handle(
                                    &VfsPath::parse(&format!("/d{dir}/file.txt")).unwrap(),
                                    false
                                ))
                                .err(),
                            Some(VfsError::SessionInvalidated)
                        );
                        self.last_result = 5;
                        return;
                    }
                    if self.proc_state[p] != 2 || !self.port_attached[p] || self.port_source[p] != 0
                    {
                        self.last_result = 4;
                        return;
                    }
                    if space != self.proc_space[p] {
                        assert_ne!(
                            proc_ref.space,
                            self.fixture.spaces[usize::try_from(space).unwrap()]
                        );
                        self.last_result = 6;
                        return;
                    }
                    let vfs_path = VfsPath::parse(&format!("/d{dir}/file.txt")).unwrap();
                    match self
                        .fixture
                        .rt
                        .block_on(proc_ref.vfs_open_handle(&vfs_path, false))
                    {
                        Ok(h) => {
                            let expected_body = format!("space:{space}:dir:{dir}");
                            let chunk = self
                                .fixture
                                .rt
                                .block_on(proc_ref.vfs_read_handle_range(h, 0, 64))
                                .unwrap();
                            assert_eq!(chunk.data, expected_body.as_bytes());
                            self.handles[p][d].push(h);
                            self.pending_call[p] = true;
                            self.last_result = 1;
                        }
                        Err(VfsError::NotFound) => {
                            if (self.revoked_mask[p] & (1 << d)) != 0 {
                                self.last_result = 7;
                            } else {
                                self.last_result = 8;
                            }
                        }
                        Err(other) => panic!("unexpected vfs_open_handle error: {other:?}"),
                    }
                }
                [6, p, 0, 0] => {
                    let p = usize::try_from(p).unwrap();
                    assert!(self.pending_call[p]);
                    self.pending_call[p] = false;
                    self.last_result = 9;
                }
                [7, p, 0, 0] => {
                    let p = usize::try_from(p).unwrap();
                    let pid = self.pids[p].unwrap();
                    let pre_kill_mask = self.dir_mask_for_mounts(p);
                    let killed = self.pm.kill_process(pid).unwrap();
                    assert!(killed.contains(&pid));
                    assert!(self.pm.process(pid).is_err());
                    self.revoked_mask[p] |= pre_kill_mask;
                    let proc_ref = self.procs[p].as_ref().unwrap();
                    assert!(proc_ref.namespace.is_invalidated());
                    assert_eq!(
                        proc_ref.namespace.mounts().err(),
                        Some(VfsError::SessionInvalidated)
                    );
                    assert_eq!(
                        proc_ref.namespace.active_handle_mounts().err(),
                        Some(VfsError::SessionInvalidated)
                    );
                    self.proc_state[p] = 3;
                    self.port_attached[p] = false;
                    self.pending_call[p] = false;
                    self.handles[p][0].clear();
                    self.handles[p][1].clear();
                    self.last_result = 1;
                }
                other => panic!("unexpected ProcessManager trace action: {other:?}"),
            }
        }
    }

    #[test]
    #[ignore = "driven by verification/process-manager/check.mjs with NOOSALT_PROCESS_MANAGER_TRACES"]
    fn replays_tlc_process_manager_graph() {
        let trace_path = std::env::var("NOOSALT_PROCESS_MANAGER_TRACES")
            .expect("NOOSALT_PROCESS_MANAGER_TRACES must point to TLC trace artifact");
        let counts = trace_replay::replay(trace_path, WorkerFixture::new, |fixture, steps| {
            let init = &steps[0];
            assert_eq!(init.event[0], 0);
            let mut world = TraceWorld::new(fixture, init.event[1]);
            assert_eq!(
                world.projection(),
                init.observation,
                "TLC conformance mismatch at trace line {}: initial state mismatch",
                init.line
            );
            for step in &steps[1..] {
                world.step(step.event);
                assert_eq!(
                    world.projection(),
                    step.observation,
                    "TLC conformance mismatch at trace line {} (event {:?})",
                    step.line,
                    step.event
                );
            }
        });
        println!(
            "Replayed {} TLC traces and {} process-manager transitions on {} workers",
            counts.traces, counts.transitions, counts.workers
        );
    }
}
