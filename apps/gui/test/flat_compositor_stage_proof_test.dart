import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:gui/src/compositor/compositor_controller.dart';
import 'package:gui/src/compositor/compositor_state.dart';
import 'package:gui/src/compositor/stage_page.dart';
import 'package:gui/src/compositor/stage_server_io.dart';
import 'package:gui/src/compositor/surface_frame_spec.dart';
import 'package:gui/src/host/trusted_host_gateway.dart';
import 'package:gui/src/runtime/host_http_proxy.dart';
import 'package:gui/src/runtime/local_origin_server_io.dart';

class _FakeStageBackend implements CompositorStageBackend {
  final List<
    ({String surfaceId, int pid, bool isWorkbench, HostLaunchedProcess process})
  >
  mounted = [];
  final List<({String surfaceId, int pid})> unmounted = [];
  final List<
    ({
      String shellLayer,
      List<Map<String, Object?>> surfaces,
      String? focusTarget,
      String? seatTarget,
    })
  >
      appliedFrames = [];
  final List<String> focusedTargets = [];
  final List<({int pid, String eventName, Map<String, Object?> payload})> events =
      [];
  List<Map<String, Object?>> shortcuts = [];

  @override
  Future<void> mountSurface({
    required String surfaceId,
    required HostLaunchedProcess process,
    required bool isWorkbench,
    Map<String, Object?>? launchTarget,
  }) async {
    mounted.add((
      surfaceId: surfaceId,
      pid: process.pid,
      isWorkbench: isWorkbench,
      process: process,
    ));
  }

  @override
  Future<void> unmountSurface({
    required String surfaceId,
    required int pid,
  }) async {
    unmounted.add((surfaceId: surfaceId, pid: pid));
  }

  final List<({String workerId, int pid, HostLaunchedProcess process})>
  mountedWorkers = [];
  final List<({String workerId, int pid})> terminatedWorkers = [];

  @override
  Future<void> mountWorker({
    required String workerId,
    required HostLaunchedProcess process,
  }) async {
    mountedWorkers.add((workerId: workerId, pid: process.pid, process: process));
  }

  @override
  Future<void> terminateWorker({
    required String workerId,
    required int pid,
  }) async {
    terminatedWorkers.add((workerId: workerId, pid: pid));
  }

  @override
  void pushWorkerEvent(
    int pid,
    String eventName,
    Map<String, Object?> payload,
  ) {
    events.add((pid: pid, eventName: eventName, payload: payload));
  }

  @override
  void applyFrame({
    required String shellLayer,
    required List<Map<String, Object?>> surfaces,
    required String? focusTarget,
    String? seatTarget,
  }) {
    appliedFrames.add((
      shellLayer: shellLayer,
      surfaces: surfaces,
      focusTarget: focusTarget,
      seatTarget: seatTarget,
    ));
  }

  @override
  void focusSurface(String target) {
    focusedTargets.add(target);
  }

  @override
  void pushProcessEvent(
    int pid,
    String eventName,
    Map<String, Object?> payload,
  ) {
    events.add((pid: pid, eventName: eventName, payload: payload));
  }

  @override
  void updateDesignTokens(
    Map<String, String> tokens, {
    required bool isDark,
  }) {}

  @override
  void registerInterceptedShortcuts(List<Map<String, Object?>> shortcuts) {
    this.shortcuts = shortcuts;
  }

  @override
  Future<Map<String, Object?>> startAudioCapture({required int pid}) async =>
      const <String, Object?>{'sampleRate': 16000};

  @override
  Future<Map<String, Object?>?> stopAudioCapture({required int pid}) async =>
      null;

  @override
  Future<void> cancelAudioCapture({required int pid}) async {}
}

class _FakeHostGateway implements TrustedHostGateway {
  int _nextPid = 10;
  int _nextInst = 1;
  final List<bool> spawnedSafeModes = [];
  final List<int> crashedPids = [];
  final List<String> closedInstances = [];
  final List<String> openedSecurityActions = [];
  final List<String> listInstalledInDomainCalls = [];
  final List<String> kernelRpcMethods = [];
  List<String> workbenchCapabilities = const [
    'srv:connect:kernel.wm@1',
    'srv:connect:kernel.spaces.read@1',
    'srv:connect:kernel.host.assets.read@1',
  ];
  List<String> childCapabilities = const [];
  Map<String, Object?> envData = const {
    'locale': 'en',
    'isDark': false,
    'hostAssets': {
      'workbench.backdrop': {'slot': 'workbench.backdrop', 'revision': 1},
    },
  };

  final StreamController<Map<String, Object?>> _hostUpdates =
      StreamController<Map<String, Object?>>.broadcast();
  final StreamController<List<HostSpaceSummary>> _spacesUpdates =
      StreamController<List<HostSpaceSummary>>.broadcast();
  final StreamController<int> _packagesChanged =
      StreamController<int>.broadcast();
  final StreamController<bool> _hostModal = StreamController<bool>.broadcast();
  final StreamController<void> _locked = StreamController<void>.broadcast();
  final StreamController<Map<String, Object?>> _wmEvents =
      StreamController<Map<String, Object?>>.broadcast();
  final StreamController<HostServiceDirectiveEvent> _serviceDirectives =
      StreamController<HostServiceDirectiveEvent>.broadcast();

  void emitHostModal(bool active) => _hostModal.add(active);
  void emitLocked() => _locked.add(null);
  void emitSpaces(List<HostSpaceSummary> spaces) => _spacesUpdates.add(spaces);
  void emitServiceDirective(HostServiceDirectiveEvent dir) =>
      _serviceDirectives.add(dir);

  @override
  Stream<HostServiceDirectiveEvent> get serviceDirectives =>
      _serviceDirectives.stream;

  @override
  Future<HostLaunchedProcess> spawnServiceUnit({
    required String appId,
    String? sourceSpaceHex,
    required String unitId,
    String? targetSpaceHex,
  }) async {
    final pid = _nextPid++;
    return HostLaunchedProcess(
      pid: pid,
      ppid: null,
      appId: appId,
      sourceSpaceHex: sourceSpaceHex,
      name: {'en': appId},
      iconDataUrl: null,
      scope: targetSpaceHex == null ? 'home' : 'space',
      uiKit: false,
      launchType: 'singleton',
      treeHashHex: 'hash_$pid',
      entryPath: '/app/worker.js',
      entryHtml: 'export {};',
      appFiles: const [],
      mounts: const [],
      capabilities: const [],
      httpHosts: const [],
    );
  }

  final List<({String requestId, String errorCode, String message})>
      providerLaunchErrors = [];

  @override
  Future<void> reportProviderLaunchError({
    required String requestId,
    required String errorCode,
    required String message,
  }) async {
    providerLaunchErrors.add((
      requestId: requestId,
      errorCode: errorCode,
      message: message,
    ));
  }

  @override
  Map<String, String> get currentTokens => const {'--ui-bg': '#ffffff'};
  @override
  Map<String, Object?> get currentEnv => envData;
  @override
  bool get isDark => false;

  @override
  Stream<Map<String, Object?>> get hostUpdates => _hostUpdates.stream;
  @override
  Stream<List<HostSpaceSummary>> get spacesUpdates => _spacesUpdates.stream;
  @override
  Stream<int> get packagesChanged => _packagesChanged.stream;
  @override
  Stream<bool> get hostModalActiveStream => _hostModal.stream;
  @override
  Stream<void> get sessionLockedStream => _locked.stream;
  @override
  Stream<Map<String, Object?>> get kernelWmEvents => _wmEvents.stream;
  @override
  Stream<HostDerivedSpawnEvent> get derivedChildSpawns => const Stream.empty();
  @override
  Stream<HostProcessEvent> get processEvents => const Stream.empty();

  @override
  Future<Uint8List> readSysAsset(String path) async => Uint8List(0);

  @override
  Future<HostLaunchedProcess> spawnWorkbench({required bool safeMode}) async {
    spawnedSafeModes.add(safeMode);
    final pid = _nextPid++;
    return HostLaunchedProcess(
      pid: pid,
      ppid: null,
      appId: 'sys.workbench',
      sourceSpaceHex: null,
      name: {'en': 'Workbench'},
      iconDataUrl: null,
      scope: 'home',
      uiKit: true,
      launchType: 'singleton',
      treeHashHex: 'aa' * 32,
      entryPath: 'index.html',
      entryHtml: '<!doctype html><html><head></head><body>wb</body></html>',
      appFiles: const [],
      mounts: const [],
      capabilities: List<String>.of(workbenchCapabilities),
      httpHosts: const [],
    );
  }

  @override
  Future<Map<String, Object?>> sessionSnapshot({
    required int workbenchPid,
  }) async => const {'wmSeq': 1, 'instances': <Object?>[]};

  @override
  Future<HostLaunchedInstanceResult> spawnInstanceInDomain({
    required int workbenchPid,
    required String appId,
    String? domainHex,
    String? sourceSpaceHex,
  }) async {
    final pid = _nextPid++;
    final instNum = _nextInst++;
    return HostLaunchedInstanceResult(
      instanceId: 'inst-$instNum',
      surfaceId: 'surf-$instNum',
      domainId: domainHex ?? 'home',
      domainKind: domainHex == null ? 'home' : 'space',
      reusedExisting: false,
      process: HostLaunchedProcess(
        pid: pid,
        ppid: workbenchPid,
        appId: appId,
        sourceSpaceHex: sourceSpaceHex,
        name: {'en': appId},
        iconDataUrl: null,
        scope: domainHex == null ? 'home' : 'space',
        uiKit: true,
        launchType: 'singleton',
        treeHashHex: 'bb' * 32,
        entryPath: 'index.html',
        entryHtml: '<!doctype html><html><head></head><body>app</body></html>',
        appFiles: const [],
        mounts: const [],
        capabilities: List<String>.of(childCapabilities),
        httpHosts: const [],
      ),
    );
  }

  @override
  Future<List<int>> closeInstance({
    required int workbenchPid,
    required String instanceId,
  }) async {
    closedInstances.add(instanceId);
    return const [];
  }

  @override
  Future<List<int>> reportSurfaceCrashed({
    required int pid,
    required String reason,
  }) async {
    crashedPids.add(pid);
    return [pid];
  }

  @override
  Future<List<HostSpaceSummary>> listSpacesForPid({required int pid}) async =>
      [
        HostSpaceSummary(
          spaceHex: '11' * 32,
          name: 'Personal',
          role: 'Owner',
          canWrite: true,
          isPersonal: true,
          memberCount: 1,
          syncState: 'synced',
        ),
      ];

  @override
  Future<List<Map<String, Object?>>> listInstalledInDomain({
    required int workbenchPid,
    required String domainHex,
  }) async {
    listInstalledInDomainCalls.add('$workbenchPid:$domainHex');
    return const [];
  }

  @override
  Future<List<int>> killProcess({required int pid}) async => [pid];

  @override
  Future<Object?> dispatchKernelRpc({
    required int pid,
    required String method,
    required Map<String, dynamic> params,
    String? connectionId,
  }) async {
    kernelRpcMethods.add('$pid:$method');
    return null;
  }

  @override
  void notifyFocusedPid(int? pid) {}

  @override
  HostHttpTargetPolicy httpTargetPolicyForPid(int pid) =>
      (uri, {bool isRedirect = false}) async =>
          const HostHttpTargetDecision.deny('test');

  @override
  ({String errorCode, String errorMessage}) encodeError(Object error) =>
      (errorCode: 'Internal', errorMessage: error.toString());

  Future<void> dispose() async {
    await _hostUpdates.close();
    await _spacesUpdates.close();
    await _packagesChanged.close();
    await _hostModal.close();
    await _locked.close();
    await _wmEvents.close();
  }
}

void main() {
  group('Flat compositor stage & loopback origin hardening proofs', () {
    test(
      'StageOriginServer + LocalOriginServer enforce single-use boot, frame-ancestors, Origin-Agent-Cluster, static HTML/Sec-Fetch-Dest blocking, SVG sandbox, and port non-reuse',
      () async {
        final received = <Map<String, dynamic>>[];
        final stage = await StageOriginServer.start(
          onStageMessage: received.add,
        );
        final client = HttpClient();
        try {
          expect(LocalOriginServer.isActiveServerPort(stage.port), isTrue);

          // 1. Single-use Stage entry + strict CSP
          final req1 = await client.getUrl(Uri.parse(stage.launchUrl));
          final res1 = await req1.close();
          expect(res1.statusCode, HttpStatus.ok);
          final csp = res1.headers.value('content-security-policy') ?? '';
          expect(csp, contains("frame-ancestors 'none'"));
          expect(csp, contains('frame-src http://localhost:*'));
          expect(res1.headers.value('origin-agent-cluster'), '?1');
          final body1 = await utf8.decodeStream(res1);
          expect(body1, contains('spacekernel-stage-root'));
          expect(body1, contains('createStageSceneRuntime'));
          expect(body1, isNot(contains('innerHTML')));
          expect(body1, contains('loadCount >= 2'));
          expect(body1, contains('contentWindow.length > 0'));

          // Second request to the same boot secret MUST be rejected (403).
          final req2 = await client.getUrl(Uri.parse(stage.launchUrl));
          final res2 = await req2.close();
          expect(res2.statusCode, HttpStatus.forbidden);
          await res2.drain<void>();

          // 2. Child LocalOriginServer bound to stage.port
          final childProc = HostLaunchedProcess(
            pid: 42,
            ppid: 1,
            appId: 'sys.files',
            sourceSpaceHex: null,
            name: {'en': 'Files'},
            iconDataUrl: null,
            scope: 'space',
            uiKit: false,
            launchType: 'singleton',
            treeHashHex: 'cc' * 32,
            entryPath: 'index.html',
            entryHtml: '<!doctype html><html><head></head><body>ok</body></html>',
            appFiles: [
              HostAppBundleFile(
                path: 'sneaky.html',
                mime: 'text/html',
                bytes: Uint8List.fromList(utf8.encode('<h1>x</h1>')),
              ),
              HostAppBundleFile(
                path: 'assets/icon.svg',
                mime: 'image/svg+xml',
                bytes: Uint8List.fromList(utf8.encode('<svg></svg>')),
              ),
              HostAppBundleFile(
                path: 'assets/app.js',
                mime: 'text/javascript',
                bytes: Uint8List.fromList(utf8.encode('console.log(1);')),
              ),
            ],
            mounts: const [],
            capabilities: const [],
            httpHosts: const [],
          );

          final child = await LocalOriginServer.startForHostProcess(
            process: childProc,
            stagePort: stage.port,
            sdkJsBytes: Uint8List.fromList(utf8.encode('// sdk')),
            tokens: const {},
            isDark: false,
            sessionMetaBuilder: () => const {},
            onRpc: (pid, method, params, {connectionId}) async => null,
            encodeError: (err) => (errorCode: 'Internal', errorMessage: '$err'),
          );
          try {
            expect(child.port, isNot(stage.port));
            expect(child.cspHeaderValue, contains('frame-ancestors http://localhost:${stage.port}'));
            expect(child.cspHeaderValue, contains("frame-src 'none'"));
            expect(child.cspHeaderValue, contains("object-src 'none'"));

            // Static HTML asset MUST be rejected (403).
            final htmlReq = await client.getUrl(
              Uri.parse('http://localhost:${child.port}/sneaky.html'),
            );
            final htmlRes = await htmlReq.close();
            expect(htmlRes.statusCode, HttpStatus.forbidden);
            await htmlRes.drain<void>();

            // Navigation Sec-Fetch-Dest: document to a JS asset MUST be rejected (403).
            final navReq = await client.getUrl(
              Uri.parse('http://localhost:${child.port}/assets/app.js'),
            );
            navReq.headers.set('sec-fetch-dest', 'document');
            final navRes = await navReq.close();
            expect(navRes.statusCode, HttpStatus.forbidden);
            await navRes.drain<void>();

            // Normal subresource JS succeeds with Origin-Agent-Cluster: ?1.
            final jsReq = await client.getUrl(
              Uri.parse('http://localhost:${child.port}/assets/app.js'),
            );
            jsReq.headers.set('sec-fetch-dest', 'script');
            final jsRes = await jsReq.close();
            expect(jsRes.statusCode, HttpStatus.ok);
            expect(jsRes.headers.value('origin-agent-cluster'), '?1');
            await jsRes.drain<void>();

            // SVG asset gets hardened sandbox CSP.
            final svgReq = await client.getUrl(
              Uri.parse('http://localhost:${child.port}/assets/icon.svg'),
            );
            svgReq.headers.set('sec-fetch-dest', 'image');
            final svgRes = await svgReq.close();
            expect(svgRes.statusCode, HttpStatus.ok);
            expect(
              svgRes.headers.value('content-security-policy'),
              "default-src 'none'; style-src 'unsafe-inline'; sandbox",
            );
            await svgRes.drain<void>();
          } finally {
            await child.close();
          }

          // Retired child port MUST remain marked previously used.
          expect(LocalOriginServer.isPortPreviouslyUsed(child.port), isTrue);
        } finally {
          client.close(force: true);
          await stage.close();
        }
      },
    );

    test(
      'Web flat srcdoc HTML forbids document.write, allows blob workers (no child-src none), blocks nested frames (frame-src none), and self-removes bootstrap script',
      () {
        final html = assembleFlatWebSrcdocHtml(
          rawHtml: '<!doctype html><html><head></head><body>hi</body></html>',
          tokensCss: ':root { color-scheme: light; }',
          sdkJs: 'window.__sdkLoaded = true;',
          stageAttachNonce: 'nonce-abc-123',
        );
        expect(html, contains("frame-src 'none'"));
        expect(html, isNot(contains("child-src 'none'")));
        expect(html, isNot(contains('document.write')));
        expect(html, contains('__SPACEKERNEL_STAGE_ATTACH_NONCE__'));
        expect(html, contains('document.currentScript.remove()'));
      },
    );

    test(
      'CompositorController enforces FocusGrant/StaleFocusGrant, host modal lock, Escape overlay close, two-level Back, and 30s crash-loop SessionRescue breaker',
      () async {
        final gw = _FakeHostGateway();
        final backend = _FakeStageBackend();
        final safeModeHistory = <bool>[];
        final ctrl = CompositorController(
          gateway: gw,
          backend: backend,
          onSafeModeChanged: safeModeHistory.add,
        );
        try {
          await ctrl.start();
          final wbPid = ctrl.workbenchPid!;
          expect(gw.spawnedSafeModes, [false]);
          expect(ctrl.state.controlEpoch, 1);

          // Launch two instances via wm.launch
          final r1 =
              await ctrl.dispatchRpc(wbPid, 'wm.launch', <String, dynamic>{
                    'appId': 'sys.files',
                    'domainHex': '11' * 32,
                  })
                  as Map<String, Object?>;
          final s1 =
              (r1['instance'] as Map<String, Object?>)['surfaceId'] as String;
          final grant1 = r1['grantId'] as String;

          final r2 =
              await ctrl.dispatchRpc(wbPid, 'wm.launch', <String, dynamic>{
                    'appId': 'sys.chat',
                    'domainHex': '11' * 32,
                  })
                  as Map<String, Object?>;
          final s2 =
              (r2['instance'] as Map<String, Object?>)['surfaceId'] as String;

          // Commit frame activating s1
          final ack1 =
              await ctrl.dispatchRpc(
                    wbPid,
                    'compositor.commitFrame',
                    <String, dynamic>{
                      'controlEpoch': ctrl.state.controlEpoch,
                      'revision': 1,
                      'viewportRevision': ctrl.state.viewportRevision,
                      'shellLayer': 'bottom',
                      'focusPolicy': 'on_demand',
                      'focusIntent': {
                        'kind': 'activate',
                        'target': s1,
                        'grantId': grant1,
                        'controlEpoch': ctrl.state.controlEpoch,
                      },
                      'surfaces': [
                        {
                          'surfaceId': s1,
                          'visible': true,
                          'zOrder': 1,
                          'rect': {'x': 0, 'y': 0, 'width': 600, 'height': 700},
                        },
                        {
                          'surfaceId': s2,
                          'visible': true,
                          'zOrder': 2,
                          'rect': {
                            'x': 600,
                            'y': 0,
                            'width': 600,
                            'height': 700,
                          },
                        },
                      ],
                    },
                  )
                  as Map<String, Object?>;
          expect(ack1['activeTarget'], s1);

          // Simulate user clicking s2 -> advances seatInteractionEpoch, invalidating grant1!
          ctrl.handleSurfaceInteracted(s2);
          expect(ctrl.state.seatTarget, s2);

          // Reusing stale grant1 MUST fail with StaleFocusGrant
          await expectLater(
            ctrl.dispatchRpc(wbPid, 'compositor.commitFrame', <String, dynamic>{
              'controlEpoch': ctrl.state.controlEpoch,
              'revision': 2,
              'viewportRevision': ctrl.state.viewportRevision,
              'shellLayer': 'bottom',
              'focusPolicy': 'on_demand',
              'focusIntent': {
                'kind': 'activate',
                'target': s1,
                'grantId': grant1,
                'controlEpoch': ctrl.state.controlEpoch,
              },
              'surfaces': [
                {
                  'surfaceId': s1,
                  'visible': true,
                  'zOrder': 1,
                  'rect': {'x': 0, 'y': 0, 'width': 600, 'height': 700},
                },
                {
                  'surfaceId': s2,
                  'visible': true,
                  'zOrder': 2,
                  'rect': {'x': 600, 'y': 0, 'width': 600, 'height': 700},
                },
              ],
            }),
            throwsA(
              isA<CompositorRpcError>().having(
                (e) => e.code,
                'code',
                'StaleFocusGrant',
              ),
            ),
          );

          // Two-level Back arbitration: focused app s2 opts in -> receives nav-back!
          final s2Pid = backend.mounted
              .firstWhere((m) => m.surfaceId == s2)
              .pid;
          await ctrl.dispatchRpc(s2Pid, 'nav.setCanGoBack', {'canGoBack': true});
          expect(ctrl.handleSystemBack(), isTrue);
          expect(
            backend.events.any(
              (e) => e.pid == s2Pid && e.eventName == 'nav-back',
            ),
            isTrue,
          );

          // App window metadata update: s2 reports dynamic title + dirty state -> forwarded to workbench
          await ctrl.dispatchRpc(s2Pid, 'window.setMeta', {
            'title': '  notes.md\n',
            'dirty': true,
          });
          final metaEvents = backend.events
              .where(
                (e) =>
                    e.pid == ctrl.workbenchPid &&
                    e.eventName == 'wm-instance-event' &&
                    (e.payload['payload'] as Map?)?['kind'] ==
                        'instance_meta_changed',
              )
              .toList();
          expect(metaEvents.length, 1);
          final metaPayload =
              metaEvents.last.payload['payload'] as Map<Object?, Object?>;
          expect(metaPayload['surfaceId'], s2);
          expect(metaPayload['windowTitle'], 'notes.md');
          expect(metaPayload['windowDirty'], isTrue);

          // Duplicate identical meta update is deduplicated
          await ctrl.dispatchRpc(s2Pid, 'window.setMeta', {
            'title': 'notes.md',
            'dirty': true,
          });
          expect(
            backend.events
                .where(
                  (e) =>
                      e.pid == ctrl.workbenchPid &&
                      e.eventName == 'wm-instance-event' &&
                      (e.payload['payload'] as Map?)?['kind'] ==
                          'instance_meta_changed',
                )
                .length,
            1,
          );

          // Host modal locks Seat to "host" and restores s2 on exit
          gw.emitHostModal(true);
          await Future<void>.delayed(Duration.zero);
          expect(ctrl.state.seatTarget, CompositorStateMachine.seatHost);
          gw.emitHostModal(false);
          await Future<void>.delayed(Duration.zero);
          expect(ctrl.state.seatTarget, s2);

          // Two WM crashes within 30s trip circuit breaker -> SessionRescue (safeMode=true)
          await ctrl.handleContainerViolation(
            surfaceId: CompositorStateMachine.seatWm,
            pid: ctrl.workbenchPid!,
            reason: 'unexpected_reload_or_navigation',
          );
          expect(ctrl.safeMode, isFalse);
          expect(ctrl.state.controlEpoch, 2);

          await ctrl.handleContainerViolation(
            surfaceId: CompositorStateMachine.seatWm,
            pid: ctrl.workbenchPid!,
            reason: 'nested_subframe_detected',
          );
          expect(ctrl.safeMode, isTrue);
          expect(safeModeHistory, [true]);
          expect(gw.spawnedSafeModes, [false, false, true]);
          expect(ctrl.state.controlEpoch, 3);
        } finally {
          await ctrl.dispose();
          await gw.dispose();
        }
      },
    );

    test(
      'CompositorController enforces explicit capabilities on active workbench for compositor.*, wm.*, cross-space pkg.listInstalled, spaces-changed, and host asset env isolation',
      () async {
        // 1. Active workbench holding sys:wm (without sys:spaces:read or sys:host:asset_read),
        //    and a child holding sys:spaces:read (without sys:host:asset_read).
        final gw1 = _FakeHostGateway()
          ..workbenchCapabilities = const ['srv:connect:kernel.wm@1']
          ..childCapabilities = const ['srv:connect:kernel.spaces.read@1'];
        final backend1 = _FakeStageBackend();
        final ctrl1 = CompositorController(gateway: gw1, backend: backend1);
        try {
          await ctrl1.start();
          final wbPid = ctrl1.workbenchPid!;

          // Launch a child holding sys:spaces:read via wm.launch (allowed by sys:wm)
          await ctrl1.dispatchRpc(wbPid, 'wm.launch', <String, dynamic>{
            'appId': 'org.example.reader',
            'domainHex': '11' * 32,
          });
          final childPid = backend1.mounted
              .firstWhere((m) => m.surfaceId != CompositorStateMachine.seatWm)
              .pid;

          // Emit spaces update: ONLY the child with sys:spaces:read receives spaces-changed,
          // NEVER the active workbench lacking sys:spaces:read.
          gw1.emitSpaces([
            HostSpaceSummary(
              spaceHex: '22' * 32,
              name: 'Team',
              role: 'Owner',
              canWrite: true,
              isPersonal: false,
              memberCount: 2,
              syncState: 'synced',
            ),
          ]);
          await Future<void>.delayed(Duration.zero);

          expect(
            backend1.events.any(
              (e) => e.pid == wbPid && e.eventName == 'spaces-changed',
            ),
            isFalse,
          );
          expect(
            backend1.events.any(
              (e) => e.pid == childPid && e.eventName == 'spaces-changed',
            ),
            isTrue,
          );

          // Host asset isolation: surfaces lacking sys:host:asset_read/write MUST NOT receive hostAssets in env.
          final wbProc = backend1.mounted
              .firstWhere((m) => m.pid == wbPid)
              .process;
          final childProc = backend1.mounted
              .firstWhere((m) => m.pid == childPid)
              .process;
          final wbMeta = ctrl1.buildSessionMeta(wbProc);
          final childMeta = ctrl1.buildSessionMeta(childProc);
          expect(
            (wbMeta['env'] as Map<String, Object?>).containsKey('hostAssets'),
            isFalse,
          );
          expect(
            (childMeta['env'] as Map<String, Object?>).containsKey('hostAssets'),
            isFalse,
          );
        } finally {
          await ctrl1.dispose();
          await gw1.dispose();
        }

        // 2. Active workbench lacking sys:wm (holding only sys:host:asset_read)
        final gw2 = _FakeHostGateway()
          ..workbenchCapabilities = const ['srv:connect:kernel.host.assets.read@1'];
        final backend2 = _FakeStageBackend();
        final ctrl2 = CompositorController(gateway: gw2, backend: backend2);
        try {
          await ctrl2.start();
          final wbPid = ctrl2.workbenchPid!;

          // hostAssets IS visible when process holds sys:host:asset_read.
          final wbProc = backend2.mounted
              .firstWhere((m) => m.pid == wbPid)
              .process;
          final wbMeta = ctrl2.buildSessionMeta(wbProc);
          expect(
            (wbMeta['env'] as Map<String, Object?>)['hostAssets'],
            isNotNull,
          );

          // Both compositor.* and wm.* RPCs MUST fail without sys:wm
          for (final method in const [
            'compositor.getViewport',
            'compositor.commitFrame',
            'compositor.registerGlobalShortcuts',
            'compositor.setCanHandleBack',
            'wm.snapshot',
            'wm.launch',
            'wm.close',
            'wm.resume',
          ]) {
            await expectLater(
              ctrl2.dispatchRpc(wbPid, method, const <String, dynamic>{
                'appId': 'sys.files',
                'instanceId': 'inst-1',
              }),
              throwsA(
                isA<CompositorRpcError>().having(
                  (e) => e.code,
                  'code',
                  'PermissionDenied',
                ),
              ),
              reason: '$method must require sys:wm',
            );
          }

          // Cross-space pkg.listInstalled MUST NOT route to listInstalledInDomain without sys:wm
          await ctrl2.dispatchRpc(wbPid, 'pkg.listInstalled', <String, dynamic>{
            'spaceHex': '11' * 32,
          });
          expect(gw2.listInstalledInDomainCalls, isEmpty);
          expect(gw2.kernelRpcMethods, contains('$wbPid:pkg.listInstalled'));
        } finally {
          await ctrl2.dispose();
          await gw2.dispose();
        }
      },
    );

    test(
      'assembleFlatWebSrcdocHtml resists HTML5 comment and bogus DOCTYPE CSP breakout differentials',
      () {
        for (final trickyHtml in const <String>[
          '<!--><head></head><script>alert(1)</script>',
          '<!---><head></head><script>alert(1)</script>',
          '<!doctype html "><head></head><script>alert(1)</script>',
        ]) {
          final assembled = assembleFlatWebSrcdocHtml(
            rawHtml: trickyHtml,
            sdkJs: '/*sdk*/',
            stageAttachNonce: 'nonce-1',
            tokensCss: ':root{}',
          );
          expect(
            assembled.startsWith('<!doctype html><html><head>'),
            isTrue,
            reason:
                'malformed preamble must fall back to clean head wrapper: $trickyHtml',
          );
          final cspIndex = assembled.indexOf('http-equiv="Content-Security-Policy"');
          final bodyIndex = assembled.indexOf(trickyHtml);
          expect(cspIndex, greaterThan(0));
          expect(cspIndex, lessThan(bodyIndex));
        }
      },
    );
    test(
      'HostOperation foreground focus gate rejects hidden/unfocused surfaces and enforces single-flight modals',
      () async {
        final gw = _FakeHostGateway();
        final backend = _FakeStageBackend();
        final ctrl = CompositorController(gateway: gw, backend: backend);
        try {
          await ctrl.start();
          final wbPid = ctrl.workbenchPid!;

          // Launch two surfaces s1 and s2
          final r1 = await ctrl.dispatchRpc(wbPid, 'wm.launch', <String, dynamic>{
            'appId': 'sys.files',
          }) as Map<String, Object?>;
          final s1 = (r1['instance'] as Map<String, Object?>)['surfaceId'] as String;
          final p1 = ((r1['instance'] as Map<String, Object?>)['lifecycle']
              as Map<String, Object?>)['pid'] as int;

          final r2 = await ctrl.dispatchRpc(wbPid, 'wm.launch', <String, dynamic>{
            'appId': 'sys.markdown',
          }) as Map<String, Object?>;
          final s2 = (r2['instance'] as Map<String, Object?>)['surfaceId'] as String;
          final p2 = ((r2['instance'] as Map<String, Object?>)['lifecycle']
              as Map<String, Object?>)['pid'] as int;

          // Commit frame: s1 visible, s2 hidden; focus on s1
          await ctrl.dispatchRpc(wbPid, 'compositor.commitFrame', <String, dynamic>{
            'controlEpoch': ctrl.state.controlEpoch,
            'revision': 1,
            'viewportRevision': ctrl.state.viewportRevision,
            'shellLayer': 'bottom',
            'focusPolicy': 'on_demand',
            'surfaces': [
              {
                'surfaceId': s1,
                'visible': true,
                'rect': {'x': 0, 'y': 0, 'width': 800, 'height': 600},
              },
              {
                'surfaceId': s2,
                'visible': false,
                'rect': {'x': 0, 'y': 0, 'width': 800, 'height': 600},
              },
            ],
            'focusIntent': {'kind': 'activate', 'target': s1, 'grantId': r1['grantId']},
          });

          // Hidden/unfocused s2 MUST be rejected for interactive HostOperations
          for (final method in const [
            'portal.pick',
            'permissions.request',
            'permissions.setByHost',
            'sys.saveAs',
            'sys.open',
            'sys.setHostAsset',
            'pkg.installFromSource',
            'host.openSecurityAction',
            'members.createInvite',
            'members.revokeGrant',
            'members.setRole',
            'members.removeMember',
            'members.transferOwnership',
          ]) {
            await expectLater(
              ctrl.dispatchRpc(p2, method, const <String, dynamic>{
                'action': 'manage_devices',
              }),
              throwsA(
                isA<CompositorRpcError>().having(
                  (e) => e.code,
                  'code',
                  'PermissionDenied',
                ),
              ),
              reason: 'hidden surface s2 must not initiate $method',
            );
          }

          // Foreground focused s1 MUST be allowed
          await ctrl.dispatchRpc(p1, 'portal.pick', const <String, dynamic>{});
          expect(gw.kernelRpcMethods, contains('$p1:portal.pick'));

          // While a host modal is active, even focused s1 MUST be rejected
          ctrl.state.enterHostModal();
          await expectLater(
            ctrl.dispatchRpc(p1, 'portal.pick', const <String, dynamic>{}),
            throwsA(
              isA<CompositorRpcError>().having(
                (e) => e.code,
                'code',
                'PermissionDenied',
              ),
            ),
          );
          ctrl.state.exitHostModal();

          // Non-interactive VFS RPC from hidden s2 still passes through normally
          await ctrl.dispatchRpc(p2, 'vfs.stat', const <String, dynamic>{
            'path': '/space',
          });
          expect(gw.kernelRpcMethods, contains('$p2:vfs.stat'));
        } finally {
          await ctrl.dispose();
          await gw.dispose();
        }
      },
    );

    test(
      'SurfaceFrameSpecParser enforces strict bounds, rejects CSS easing injection, and forwards declarative floating CSD window primitives',
      () async {
        // 1. Parser bounds & injection defense
        final malicious = SurfaceFrameSpecParser.parse(<String, Object?>{
          'surfaceId': 'surf-1',
          'visible': true,
          'zOrder': 99999,
          'rect': {'x': 10, 'y': 20, 'width': 640, 'height': 480},
          'style': {
            'borderRadius': 500,
            'elevation': 'floating',
            'opacity': 2.5,
            'clipRect': {'x': 0, 'y': 0, 'width': 600, 'height': 400},
          },
          'enterTransition': {
            'kind': 'arc',
            'originRect': {'x': 12, 'y': 12, 'width': 40, 'height': 40},
            'arcLiftPx': 9999,
            'durationMs': 99999,
            'easing': 'cubic-bezier(0.2, 0.8, 0.3, 1); background: url(evil)',
            'borderRadiusPx': 200,
            'elevation': true,
          },
          'relayoutTransition': {'kind': 'none'},
          'interceptInactivePointer': true,
        });
        expect(malicious, isNotNull);
        expect(malicious!.zOrder, 900);
        expect(malicious.style!.borderRadius, SurfaceFrameSpecParser.maxBorderRadiusPx);
        expect(malicious.style!.opacity, 1.0);
        expect(malicious.style!.elevation, SurfaceElevation.floating);
        expect(malicious.style!.clipRect, isNotNull);
        expect(malicious.interceptInactivePointer, isTrue);

        final enter = malicious.enterTransition! as ArcTransition;
        expect(enter.arcLiftPx, SurfaceFrameSpecParser.maxArcLiftPx);
        expect(enter.durationMs, SurfaceFrameSpecParser.maxDurationMs);
        expect(enter.borderRadiusPx, SurfaceFrameSpecParser.maxBorderRadiusPx);
        expect(enter.easing, 'cubic-bezier(0.22, 0.85, 0.32, 1)');
        expect(malicious.relayoutTransition, isA<NoneTransition>());

        // Invalid arc originRect collapses safely to NoneTransition
        final badArc = SurfaceFrameSpecParser.parseTransition(<String, Object?>{
          'kind': 'arc',
          'originRect': {'x': 0, 'y': 0, 'width': -5, 'height': 10},
          'durationMs': 300,
        });
        expect(badArc, isA<NoneTransition>());

        // Valid cubic-bezier passes verbatim
        expect(
          SurfaceFrameSpecParser.sanitizeEasing(
            'cubic-bezier(0.16, 1, 0.3, 1)',
            fallback: 'ease',
          ),
          'cubic-bezier(0.16, 1.0, 0.3, 1.0)',
        );
        // Out-of-range x1 > 1 is rejected
        expect(
          SurfaceFrameSpecParser.sanitizeEasing(
            'cubic-bezier(1.5, 0, 0.3, 1)',
            fallback: 'ease',
          ),
          'ease',
        );

        // 2. End-to-end overlapping floating CSD WM frame commit through CompositorController
        final gw = _FakeHostGateway();
        final backend = _FakeStageBackend();
        final ctrl = CompositorController(gateway: gw, backend: backend);
        try {
          await ctrl.start();
          final wbPid = ctrl.workbenchPid!;
          final r1 = await ctrl.dispatchRpc(wbPid, 'wm.launch', <String, dynamic>{
            'appId': 'sys.files',
            'domainHex': '11' * 32,
          }) as Map<String, Object?>;
          final s1 = (r1['instance'] as Map<String, Object?>)['surfaceId'] as String;

          final r2 = await ctrl.dispatchRpc(wbPid, 'wm.launch', <String, dynamic>{
            'appId': 'sys.chat',
            'domainHex': '11' * 32,
          }) as Map<String, Object?>;
          final s2 = (r2['instance'] as Map<String, Object?>)['surfaceId'] as String;

          final ack = await ctrl.dispatchRpc(
            wbPid,
            'compositor.commitFrame',
            <String, dynamic>{
              'controlEpoch': ctrl.state.controlEpoch,
              'revision': 1,
              'viewportRevision': ctrl.state.viewportRevision,
              'shellLayer': 'bottom',
              'focusPolicy': 'on_demand',
              'focusIntent': {
                'kind': 'activate',
                'target': s2,
                'grantId': r2['grantId'],
                'controlEpoch': ctrl.state.controlEpoch,
              },
              'surfaces': [
                {
                  'surfaceId': s1,
                  'visible': true,
                  'zOrder': 1,
                  'rect': {'x': 100, 'y': 80, 'width': 640, 'height': 480},
                  'style': {
                    'borderRadius': 12,
                    'elevation': 'floating',
                    'opacity': 0.96,
                    'clipRect': {'x': 100, 'y': 80, 'width': 640, 'height': 480},
                  },
                  'relayoutTransition': {'kind': 'none'},
                  'interceptInactivePointer': true,
                },
                {
                  'surfaceId': s2,
                  'visible': true,
                  'zOrder': 2,
                  'rect': {'x': 240, 'y': 140, 'width': 640, 'height': 480},
                  'style': {'borderRadius': 12, 'elevation': 'floating'},
                  'enterTransition': {
                    'kind': 'fade_scale',
                    'fromScale': 0.94,
                    'durationMs': 180,
                    'borderRadiusPx': 12,
                  },
                  'relayoutTransition': {'kind': 'none'},
                  'interceptInactivePointer': true,
                },
              ],
            },
          ) as Map<String, Object?>;

          expect(ack['activeTarget'], s2);
          final applied = backend.appliedFrames.last;
          expect(applied.seatTarget, s2);
          expect(applied.surfaces.length, 2);
          final wireS1 = applied.surfaces.firstWhere((s) => s['surfaceId'] == s1);
          final wireS2 = applied.surfaces.firstWhere((s) => s['surfaceId'] == s2);
          expect(wireS1['zOrder'], 1);
          expect(wireS2['zOrder'], 2);
          expect((wireS1['style'] as Map)['borderRadius'], 12.0);
          expect((wireS1['style'] as Map)['elevation'], 'floating');
          expect((wireS1['relayoutTransition'] as Map)['kind'], 'none');
          expect(wireS1['interceptInactivePointer'], isTrue);
          expect((wireS2['enterTransition'] as Map)['kind'], 'fade_scale');

          // Clicking the occluded floating window s1 via Stage shield raises Seat to s1
          ctrl.handleSurfaceInteracted(s1);
          expect(ctrl.state.seatTarget, s1);
        } finally {
          await ctrl.dispose();
          await gw.dispose();
        }
      },
    );

    test(
      'Compositor enforces foreground Seat gate on Surface /srv directives and fail-fast ResourceExhausted on busy worker pool',
      () async {
        final gw = _FakeHostGateway();
        final backend = _FakeStageBackend();
        final ctrl = CompositorController(gateway: gw, backend: backend);
        try {
          await ctrl.start();

          // 1. Background / non-focused caller requesting a Surface provider MUST be rejected by the compositor focus gate!
          gw.emitServiceDirective(
            const HostServiceDirectiveEvent(
              kind: 'ensure_provider_unit',
              requestId: 'req_bg_ui',
              contract: 'org.example.picker@1',
              appId: 'org.example.uipicker',
              unitId: 'main',
              unitKind: 'surface',
              callerPid: 9999,
              callerIsGui: true,
            ),
          );
          await Future<void>.delayed(const Duration(milliseconds: 20));
          expect(gw.providerLaunchErrors, hasLength(1));
          expect(gw.providerLaunchErrors.single.requestId, 'req_bg_ui');
          expect(gw.providerLaunchErrors.single.errorCode, 'PermissionDenied');

          // 2. Headless Service directive mounts into isolated WorkerPoolRuntime,
          //    tracks in-flight calls, disarms ready timer on srv.ready, and reports
          //    ResourceExhausted fail-fast when all per-domain slots are busy!
          gw.emitServiceDirective(
            const HostServiceDirectiveEvent(
              kind: 'ensure_provider_unit',
              requestId: 'req_w1',
              contract: 'org.example.llm@1',
              appId: 'org.example.llm1',
              unitId: 'svc',
              unitKind: 'service',
              targetSpaceHex: 'aa',
              callerPid: 10,
              callerIsGui: true,
            ),
          );
          gw.emitServiceDirective(
            const HostServiceDirectiveEvent(
              kind: 'ensure_provider_unit',
              requestId: 'req_w2',
              contract: 'org.example.llm@1',
              appId: 'org.example.llm2',
              unitId: 'svc',
              unitKind: 'service',
              targetSpaceHex: 'aa',
              callerPid: 10,
              callerIsGui: true,
            ),
          );
          await Future<void>.delayed(const Duration(milliseconds: 20));
          expect(ctrl.workerPool.activeSlots, hasLength(2));

          // Mark both workers busy with an active call so LRU eviction cannot reclaim either.
          for (final slot in ctrl.workerPool.activeSlots) {
            ctrl.workerPool.markReady(slot.pid);
            ctrl.workerPool.beginCall(slot.pid);
          }

          // 3rd worker in same domain MUST fail fast with ResourceExhausted back to kernel!
          gw.emitServiceDirective(
            const HostServiceDirectiveEvent(
              kind: 'ensure_provider_unit',
              requestId: 'req_w3_full',
              contract: 'org.example.llm@1',
              appId: 'org.example.llm3',
              unitId: 'svc',
              unitKind: 'service',
              targetSpaceHex: 'aa',
              callerPid: 10,
              callerIsGui: true,
            ),
          );
          await Future<void>.delayed(const Duration(milliseconds: 20));
          expect(gw.providerLaunchErrors.last.requestId, 'req_w3_full');
          expect(
            gw.providerLaunchErrors.last.errorCode,
            'ResourceExhausted',
          );
        } finally {
          await ctrl.dispose();
          await gw.dispose();
        }
      },
    );
  });
}
