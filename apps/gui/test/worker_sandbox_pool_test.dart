import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:gui/src/compositor/worker_pool_runtime.dart';
import 'package:gui/src/host/trusted_host_gateway.dart';
import 'package:gui/src/runtime/local_origin_server_io.dart';
import 'package:gui/src/runtime/worker_sandbox.dart';

HostLaunchedProcess _makeWorkerProcess(
  int pid, {
  String appId = 'org.example.worker',
  String entryPath = '/worker.js',
  String entryCode = 'export default {};',
}) {
  return HostLaunchedProcess(
    pid: pid,
    ppid: null,
    appId: appId,
    sourceSpaceHex: null,
    personalSpaceHex: '1111111111111111111111111111111111111111111111111111111111111111',
    name: {'en': appId},
    iconDataUrl: null,
    uiKit: false,
    launchType: 'singleton',
    treeHashHex: 'deadbeef',
    entryPath: entryPath,
    entryHtml: entryCode,
    appFiles: [
      HostAppBundleFile(
        path: entryPath.replaceFirst(RegExp(r'^/+'), ''),
        mime: 'text/javascript',
        bytes: Uint8List.fromList(utf8.encode(entryCode)),
      ),
    ],
    mounts: const [],
    capabilities: const ['srv:connect:kernel.media@1'],
    httpHosts: const [],
  );
}

class _FakeWorkerBackend implements WorkerPoolBackend {
  final List<({String workerId, int pid})> mounted = [];
  final List<({String workerId, int pid})> terminated = [];

  @override
  Future<void> mountWorker({
    required String workerId,
    required HostLaunchedProcess process,
  }) async {
    mounted.add((workerId: workerId, pid: process.pid));
  }

  @override
  Future<void> terminateWorker({
    required String workerId,
    required int pid,
  }) async {
    terminated.add((workerId: workerId, pid: pid));
  }

  @override
  void pushWorkerEvent(
    int pid,
    String eventName,
    Map<String, Object?> payload,
  ) {}
}

void main() {
  group('WorkerPoolRuntime concurrency caps, fail-fast eviction, and timers', () {
    test('enforces per-Domain cap <= 2 with LRU idle eviction and fail-fast when busy', () async {
      var now = DateTime.utc(2026, 1, 1, 12, 0, 0);
      final backend = _FakeWorkerBackend();
      final terminatedReasons = <(int, String)>[];
      final pool = WorkerPoolRuntime(
        backend: backend,
        clock: () => now,
        idleSweepInterval: Duration.zero,
        onWorkerTerminated: (pid, reason) =>
            terminatedReasons.add((pid, reason)),
      );
      addTearDown(pool.dispose);

      await pool.spawnWorker(
        process: _makeWorkerProcess(101),
        domainKey: 'dom_a',
        kind: HeadlessWorkerKind.service,
        unitId: 'svc_1',
        readyTimeout: Duration.zero,
      );
      now = now.add(const Duration(seconds: 5));
      await pool.spawnWorker(
        process: _makeWorkerProcess(102),
        domainKey: 'dom_a',
        kind: HeadlessWorkerKind.service,
        unitId: 'svc_2',
        readyTimeout: Duration.zero,
      );

      // Both slots in dom_a are busy -> spawning a 3rd MUST fail fast (no deadlock).
      pool.beginCall(101);
      pool.beginCall(102);
      await expectLater(
        () => pool.spawnWorker(
          process: _makeWorkerProcess(103),
          domainKey: 'dom_a',
          kind: HeadlessWorkerKind.service,
          unitId: 'svc_3',
          readyTimeout: Duration.zero,
        ),
        throwsA(isA<WorkerPoolExhaustedException>()),
      );

      // Release call on 101 -> 101 becomes idle LRU and is evicted cleanly for 103.
      pool.endCall(101);
      now = now.add(const Duration(seconds: 5));
      await pool.spawnWorker(
        process: _makeWorkerProcess(103),
        domainKey: 'dom_a',
        kind: HeadlessWorkerKind.service,
        unitId: 'svc_3',
        readyTimeout: Duration.zero,
      );
      expect(pool.slotForPid(101), isNull);
      expect(pool.slotForPid(102), isNotNull);
      expect(pool.slotForPid(103), isNotNull);
      expect(terminatedReasons, contains((101, 'domain_pool_evicted')));
    });

    test('enforces global cap <= 4 across domains and sweeps only idle services past TTL', () async {
      var now = DateTime.utc(2026, 1, 1, 12, 0, 0);
      final backend = _FakeWorkerBackend();
      final terminatedReasons = <(int, String)>[];
      final pool = WorkerPoolRuntime(
        backend: backend,
        clock: () => now,
        idleSweepInterval: Duration.zero,
        onWorkerTerminated: (pid, reason) =>
            terminatedReasons.add((pid, reason)),
      );
      addTearDown(pool.dispose);

      for (var i = 0; i < 4; i++) {
        await pool.spawnWorker(
          process: _makeWorkerProcess(200 + i),
          domainKey: 'dom_${i ~/ 2}',
          kind: HeadlessWorkerKind.service,
          unitId: 'svc_$i',
          readyTimeout: Duration.zero,
        );
        now = now.add(const Duration(seconds: 1));
      }
      for (var i = 0; i < 4; i++) {
        pool.beginCall(200 + i);
      }

      // All 4 global slots busy -> fail fast even in a fresh domain!
      await expectLater(
        () => pool.spawnWorker(
          process: _makeWorkerProcess(204),
          domainKey: 'dom_fresh',
          kind: HeadlessWorkerKind.service,
          unitId: 'svc_4',
          readyTimeout: Duration.zero,
        ),
        throwsA(isA<WorkerPoolExhaustedException>()),
      );

      // Make 201 idle -> global LRU evicts 201 cleanly for 204.
      pool.endCall(201);
      now = now.add(const Duration(seconds: 1));
      await pool.spawnWorker(
        process: _makeWorkerProcess(204),
        domainKey: 'dom_fresh',
        kind: HeadlessWorkerKind.service,
        unitId: 'svc_4',
        readyTimeout: Duration.zero,
      );
      expect(pool.slotForPid(201), isNull);
      expect(terminatedReasons, contains((201, 'global_pool_evicted')));

      // Advance clock past 300s idle timeout: 204 (idle) is swept, busy 200/202/203 stay alive.
      now = now.add(const Duration(seconds: 305));
      final swept = await pool.sweepIdleServices();
      expect(swept, [204]);
      expect(pool.slotForPid(200), isNotNull);
      expect(pool.slotForPid(204), isNull);
    });

    test('hard-kills workers on cold-start readyTimeout and oneshot maxLifetime', () async {
      final backend = _FakeWorkerBackend();
      final terminated = <(int, String)>[];
      final pool = WorkerPoolRuntime(
        backend: backend,
        idleSweepInterval: Duration.zero,
        onWorkerTerminated: (pid, reason) => terminated.add((pid, reason)),
      );
      addTearDown(pool.dispose);

      // 1. Worker that never signals ready gets killed after readyTimeout.
      await pool.spawnWorker(
        process: _makeWorkerProcess(301),
        domainKey: 'dom_t',
        kind: HeadlessWorkerKind.service,
        unitId: 'hang_boot',
        readyTimeout: const Duration(milliseconds: 30),
      );
      await Future<void>.delayed(const Duration(milliseconds: 80));
      expect(pool.slotForPid(301), isNull);
      expect(terminated, contains((301, 'ready_timeout')));

      // 2. Oneshot worker that signals ready still gets hard-killed at oneshotMaxLifetime.
      await pool.spawnWorker(
        process: _makeWorkerProcess(302),
        domainKey: 'dom_t',
        kind: HeadlessWorkerKind.oneshot,
        unitId: 'busy_loop',
        readyTimeout: const Duration(seconds: 5),
        lifetimeOverride: const Duration(milliseconds: 40),
      );
      expect(pool.markReady(302), isTrue);
      pool.beginCall(302);
      await Future<void>.delayed(const Duration(milliseconds: 90));
      expect(pool.slotForPid(302), isNull);
      expect(terminated, contains((302, 'oneshot_timeout')));
    });
  });

  group('Native LocalOriginServer worker isolation & CSP enforcement', () {
    test('enforces single-use worker-boot & worker-entry secrets, strict CSP, and PID-stamped RPC', () async {
      final recordedRpc = <(BigInt, String, Map<String, dynamic>)>[];
      final workerProc = _makeWorkerProcess(
        777,
        entryPath: '/worker.js',
        entryCode: 'export const ok = true;\n',
      );
      final server = await LocalOriginServer.startForWorkerHostProcess(
        process: workerProc,
        stagePort: 45123,
        workerId: 'wrk_777',
        sessionMetaBuilder: () => <String, Object?>{'pid': 777, 'appId': workerProc.appId},
        onRpc: (pid, method, params, {connectionId}) async {
          recordedRpc.add((pid, method, params));
          return <String, Object?>{'echo': params['msg']};
        },
        encodeError: (err) => (errorCode: 'Internal', errorMessage: '$err'),
      );
      addTearDown(server.close);

      final client = HttpClient();
      addTearDown(() => client.close(force: true));

      // 1. Single-use /_spacekernel/worker-boot/<secret> serves zero-app-code bootstrap HTML.
      final bootReq = await client.getUrl(Uri.parse(server.launchUrl));
      final bootResp = await bootReq.close();
      final bootBody = await utf8.decodeStream(bootResp);
      expect(bootResp.statusCode, HttpStatus.ok);
      final bootCsp = bootResp.headers.value('content-security-policy') ?? '';
      expect(bootCsp, contains("worker-src 'self'"));
      expect(bootCsp, contains("frame-ancestors http://localhost:45123"));
      expect(bootCsp, contains("frame-src 'none'"));
      expect(bootBody, isNot(contains('export const ok = true')));
      expect(bootBody, contains('w.terminate()'));

      // Replay of worker-boot MUST fail closed (403 Forbidden)!
      final bootReplayReq = await client.getUrl(Uri.parse(server.launchUrl));
      final bootReplayResp = await bootReplayReq.close();
      await bootReplayResp.drain<void>();
      expect(bootReplayResp.statusCode, HttpStatus.forbidden);

      // 2. Single-use /_spacekernel/worker-entry/<secret> enforces strict Worker CSP!
      final entryUrl = 'http://localhost:${server.port}/_spacekernel/worker-entry/${server.sdkBootSecret}';
      final entryReq = await client.getUrl(Uri.parse(entryUrl));
      final entryResp = await entryReq.close();
      final entryBody = await utf8.decodeStream(entryResp);
      expect(entryResp.statusCode, HttpStatus.ok);
      expect(
        entryResp.headers.value('content-security-policy'),
        kNativeWorkerScriptCsp,
      );
      expect(entryBody, contains('savedRevokeObjectURL'));
      expect(entryBody, contains("'Worker'"));
      expect(entryBody, contains("'SharedWorker'"));
      expect(entryBody, contains("'fetch'"));

      // Replay of worker-entry MUST fail closed (403 Forbidden)!
      final entryReplayReq = await client.getUrl(Uri.parse(entryUrl));
      final entryReplayResp = await entryReplayReq.close();
      await entryReplayResp.drain<void>();
      expect(entryReplayResp.statusCode, HttpStatus.forbidden);

      // 3. Static Worker JS module ALSO enforces kNativeWorkerScriptCsp!
      final modReq = await client.getUrl(
        Uri.parse('http://localhost:${server.port}/worker.js'),
      );
      final modResp = await modReq.close();
      final modBody = await utf8.decodeStream(modResp);
      expect(modResp.statusCode, HttpStatus.ok);
      expect(
        modResp.headers.value('content-security-policy'),
        kNativeWorkerScriptCsp,
      );
      expect(modBody, contains('export const ok = true;'));

      // 4. RPC requires valid Origin + X-SpaceKernel-Token and stamps PID 777.
      final badRpcReq = await client.postUrl(
        Uri.parse('http://localhost:${server.port}/_spacekernel/rpc'),
      );
      badRpcReq.headers.set('origin', 'http://evil.example');
      badRpcReq.headers.set('content-type', 'application/json');
      badRpcReq.write(jsonEncode(<String, Object?>{'method': 'ping', 'params': <String, Object?>{}}));
      final badRpcResp = await badRpcReq.close();
      await badRpcResp.drain<void>();
      expect(badRpcResp.statusCode, HttpStatus.forbidden);

      final rpcReq = await client.postUrl(
        Uri.parse('http://localhost:${server.port}/_spacekernel/rpc'),
      );
      rpcReq.headers.set('origin', server.origin);
      rpcReq.headers.set('content-type', 'application/json');
      rpcReq.headers.set('x-spacekernel-token', server.rpcToken);
      rpcReq.write(jsonEncode({'method': 'ping', 'params': {'msg': 'hi'}}));
      final rpcResp = await rpcReq.close();
      final rpcJson = jsonDecode(await utf8.decodeStream(rpcResp)) as Map<String, dynamic>;
      expect(rpcResp.statusCode, HttpStatus.ok);
      expect(rpcJson['ok'], isTrue);
      expect((rpcJson['result'] as Map)['echo'], 'hi');
      expect(recordedRpc, hasLength(1));
      expect(recordedRpc.single.$1, BigInt.from(777));
    });
  });

  group('Web opaque srcdoc bootstrap & controlled prelude invariants', () {
    test('bootstrap HTML enforces nonce CSP, opaque worker-src blob:, zero app code, and kill switch', () {
      final html = buildWebWorkerBootstrapHtml(
        bootNonce: 'nonce_abc123',
        attachNonce: 'attach_xyz789',
        workerId: 'wrk_42',
      );
      expect(html, contains("script-src 'nonce-nonce_abc123' blob: 'wasm-unsafe-eval'"));
      expect(html, contains("worker-src blob:; child-src blob:; connect-src 'none'; frame-src 'none';"));
      expect(html, contains('<script nonce="nonce_abc123">'));
      expect(html, contains('w.terminate()'));
      expect(html, contains('URL.revokeObjectURL(u)'));
    });

    test('prelude locks down Worker/SharedWorker/importScripts/network/storage and revokes blob URLs in finally', () {
      final prelude = buildIsolatedWorkerPreludeJs();
      for (final sym in const [
        "'Worker'",
        "'SharedWorker'",
        "'importScripts'",
        "'fetch'",
        "'XMLHttpRequest'",
        "'WebSocket'",
        "'EventSource'",
        "'WebTransport'",
        "'BroadcastChannel'",
        "'caches'",
        "'indexedDB'",
      ]) {
        expect(prelude, contains(sym));
      }
      expect(prelude, contains('self.onmessage = null;'));
      expect(prelude, contains('savedRevokeObjectURL(u)'));
      // Minified Rollup/Rolldown ES module imports (`import{...}from"./chunk.js"`) MUST match.
      expect(
        prelude,
        contains(r"(\b(?:import|export)\s*(?:[^'" '"`' r";]*?\bfrom\s*)?|\bimport\s*\(\s*)(['" '"' r"])([^'" '"' r"]+)\2"),
      );
    });
  });
}
