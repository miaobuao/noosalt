import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:gui/main.dart';
import 'package:gui/src/bridge/gateway.dart';
import 'package:gui/src/runtime/local_origin_server_io.dart';
import 'package:gui/src/rust/api/dto.dart';
import 'package:gui/src/state/workspace_controller.dart';
import 'package:gui/src/compositor/compositor_stage.dart';
import 'package:gui/src/ui/theme/design_tokens.dart';
import 'package:gui/src/ui/widgets/workspace_primitives.dart';

class _DirectHttpOverrides extends HttpOverrides {}

class _RegressionFakeGateway implements ClientGateway {
  List<AccountSessionDto> initialAccounts;
  String activeAccountId;
  final Map<BigInt, List<SpaceSummaryDto>> spacesByNode;
  final Map<BigInt, String?> userHexByNode;
  ClientPreferencesDto preferences = const ClientPreferencesDto(
    themeMode: ClientThemeModeDto.system,
    locale: ClientLocaleDto.system,
    uiScaleMode: ClientUiScaleModeDto.auto,
    uiScalePct: 100,
    surfacePrefs: <String, String>{},
  );

  int spawnDesktopCalls = 0;
  int procKillCalls = 0;
  BigInt _nextPid = BigInt.from(10);

  Future<ClientPreferencesDto> Function(ClientPreferencesDto)?
  onUpdatePreferences;

  final Map<BigInt, List<StreamController<WatchBatchDto>>> watchStreamsByNode =
      {};
  final Map<BigInt, int> watchSubscribeCounts = {};

  _RegressionFakeGateway({
    required this.initialAccounts,
    required this.activeAccountId,
    this.spacesByNode = const {},
    this.userHexByNode = const {},
  });

  StreamController<WatchBatchDto> latestWatchController(BigInt nodeId) =>
      watchStreamsByNode[nodeId]!.last;

  Future<void> disposeStreams() async {
    for (final list in watchStreamsByNode.values) {
      for (final ctrl in list) {
        if (!ctrl.isClosed) {
          await ctrl.close();
        }
      }
    }
  }

  @override
  Future<AccountsWorkspaceDto> openAccountsWorkspace({
    required String rootDir,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  }) async => AccountsWorkspaceDto(
    rootDir: rootDir,
    activeAccountId: activeAccountId,
    accounts: initialAccounts,
    preferences: preferences,
  );

  @override
  Future<void> closeAccountsWorkspace({required String rootDir}) async {}

  @override
  Future<String> setActiveAccount({
    required String rootDir,
    required String accountId,
  }) async {
    activeAccountId = accountId;
    return accountId;
  }

  @override
  Future<ClientPreferencesDto> updateClientPreferences({
    required String rootDir,
    required ClientPreferencesDto preferences,
  }) async {
    final handler = onUpdatePreferences;
    if (handler != null) {
      final saved = await handler(preferences);
      this.preferences = saved;
      return saved;
    }
    this.preferences = preferences;
    return preferences;
  }

  @override
  Future<NodeStatusDto> nodeStatus({required BigInt nodeId}) async =>
      NodeStatusDto(
        nodeId: nodeId,
        storeHex: 'store_$nodeId',
        identityState: userHexByNode[nodeId] != null
            ? NodeIdentityStateDto.unlocked
            : NodeIdentityStateDto.uninitialized,
        userHex: userHexByNode[nodeId],
        deviceHex: 'dev_$nodeId',
        endpointHex: 'ep_$nodeId',
        addrs: const [],
      );

  @override
  Future<StorageOverviewDto> storageOverview({required BigInt nodeId}) async =>
      StorageOverviewDto(
        totalUsedBytes: BigInt.zero,
        physicalBlobBytes: BigInt.zero,
        filesBytes: BigInt.zero,
        appDataBytes: BigInt.zero,
        historyBytes: BigInt.zero,
        reclaimableBytes: BigInt.zero,
        otherBytes: BigInt.zero,
        reclaimableChunkCount: BigInt.zero,
        reclaimBlockedPendingSync: false,
        truncated: false,
        largeFileThresholdBytes: BigInt.from(50 * 1024 * 1024),
        spaces: const [],
        largestFiles: const [],
      );

  @override
  Future<StorageOverviewDto> setStorageQuota({
    required BigInt nodeId,
    BigInt? quotaBytes,
  }) async => StorageOverviewDto(
    totalUsedBytes: BigInt.zero,
    physicalBlobBytes: BigInt.zero,
    quotaBytes: quotaBytes,
    filesBytes: BigInt.zero,
    appDataBytes: BigInt.zero,
    historyBytes: BigInt.zero,
    reclaimableBytes: BigInt.zero,
    otherBytes: BigInt.zero,
    reclaimableChunkCount: BigInt.zero,
    reclaimBlockedPendingSync: false,
    truncated: false,
    largeFileThresholdBytes: BigInt.from(50 * 1024 * 1024),
    spaces: const [],
    largestFiles: const [],
  );

  @override
  Future<StorageReclaimResultDto> reclaimStorage({
    required BigInt nodeId,
  }) async => StorageReclaimResultDto(
    freedBytes: BigInt.zero,
    freedChunks: BigInt.zero,
    remainingPhysicalBytes: BigInt.zero,
    abortedPendingDeps: false,
  );

  @override
  Future<EnrolleePairingDto?> enrolleePairingStatus({
    required BigInt nodeId,
  }) async => null;

  @override
  Future<List<SpaceSummaryDto>> listSpaces({required BigInt nodeId}) async =>
      List<SpaceSummaryDto>.of(spacesByNode[nodeId] ?? const []);

  @override
  Future<List<ApproverPairingDto>> listPairings({
    required BigInt nodeId,
  }) async => const [];

  @override
  Future<List<DeviceInfoDto>> listDevices({required BigInt nodeId}) async =>
      const [];

  @override
  Future<List<PendingInvitationDto>> listPendingInvitations({
    required BigInt nodeId,
  }) async => const [];

  @override
  Future<List<DomainSyncProgressDto>> listDomainSyncProgress({
    required BigInt nodeId,
  }) async => const [];

  @override
  Future<BigInt> latestCursor({required BigInt nodeId}) async => BigInt.zero;

  @override
  Stream<WatchBatchDto> watchEvents({
    required BigInt nodeId,
    required BigInt cursor,
  }) {
    watchSubscribeCounts[nodeId] = (watchSubscribeCounts[nodeId] ?? 0) + 1;
    final ctrl = StreamController<WatchBatchDto>.broadcast();
    watchStreamsByNode.putIfAbsent(nodeId, () => []).add(ctrl);
    return ctrl.stream;
  }

  @override
  Future<LaunchedProcessDto> procSpawnWorkbench({
    required BigInt nodeId,
    required TargetKindDto target,
  }) async {
    spawnDesktopCalls++;
    final pid = _nextPid;
    _nextPid += BigInt.one;
    return LaunchedProcessDto(
      pid: pid,
      kind: ProcessKindDto.gui,
      appId: 'sys.workbench',
      personalSpaceHex: '1111111111111111111111111111111111111111111111111111111111111111',
      name: {'en': 'Workbench'},
      uiKit: true,
      launchType: LaunchTypeDto.singleton,
      treeHashHex: '00',
      entryPath: '/app/index.html',
      entryHtml: '<html></html>',
      appFiles: const [],
      mounts: const [],
      capabilities: const [
        'srv:connect:kernel.wm@1',
        'srv:connect:kernel.spaces.read@1',
      ],
      httpHosts: const [],
    );
  }

  @override
  Future<Uint8List> readSysAsset({required String path}) async =>
      Uint8List.fromList(const <int>[]);

  @override
  Future<List<BigInt>> procKill({
    required BigInt nodeId,
    required BigInt pid,
  }) async {
    procKillCalls++;
    return [pid];
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  group('design_tokens & LocalOriginServer authoritative HTTP CSP', () {
    test('renderDesignTokensCss filters unsafe CSS token keys and values', () {
      final css = renderDesignTokensCss({
        '--ui-primary': '#112233',
        '--ui-scale': '1.20',
        '--ui-evil': 'red; } body { display:none',
        '--ns-legacy': '#ff0000',
        'background': 'url(http://evil.test)',
      }, isDark: true);
      expect(css, contains('color-scheme: dark;'));
      expect(css, contains('font-size: calc(16px * var(--ui-scale, 1));'));
      expect(css, contains('--ui-primary: #112233;'));
      expect(css, contains('--ui-scale: 1.20;'));
      expect(css, isNot(contains('--ui-evil')));
      expect(css, isNot(contains('--ns-legacy')));
      expect(css, isNot(contains('evil.test')));
    });

    testWidgets(
      'buildDesignTokens emits host-universal color and scale tokens without WM chrome coupling',
      (tester) async {
        late BuildContext darkCtx;
        await tester.pumpWidget(
          MaterialApp(
            theme: ThemeData.dark(),
            home: Builder(
              builder: (ctx) {
                darkCtx = ctx;
                return const SizedBox.shrink();
              },
            ),
          ),
        );
        final tokens = buildDesignTokens(darkCtx, uiScale: 1.25);
        expect(tokens['--ui-scale'], '1.25');
        expect(tokens['--ui-surface'], tokens['--ui-surface-solid']);
        expect(tokens['--ui-surface-solid'], startsWith('#'));
        expect(tokens.containsKey('--ui-dock-opacity'), isFalse);
        expect(tokens.containsKey('--ui-window-opacity'), isFalse);
      },
    );

    test('computeAdaptiveUiScale and resolveEffectiveUiScale follow desktop ergonomics', () {
      expect(computeAdaptiveUiScale(const Size(390, 844)), 1.0);
      expect(computeAdaptiveUiScale(const Size(768, 900)), 1.0);
      expect(computeAdaptiveUiScale(const Size(1440, 900)), 1.0);
      expect(computeAdaptiveUiScale(const Size(1600, 960)), 1.0);
      // Limiting axis protects ultra-wide short strips & narrow tall panes.
      expect(computeAdaptiveUiScale(const Size(3840, 900)), 1.0);
      expect(computeAdaptiveUiScale(const Size(1200, 2160)), 1.0);

      final qhd = computeAdaptiveUiScale(const Size(2560, 1440));
      expect(qhd, greaterThanOrEqualTo(1.18));
      expect(qhd, lessThanOrEqualTo(1.24));

      final uhd = computeAdaptiveUiScale(const Size(3840, 2160));
      expect(uhd, greaterThanOrEqualTo(1.38));
      expect(uhd, lessThanOrEqualTo(1.45));

      // Auto ignores manualPct; manual ignores viewport size and clamps bounds.
      expect(
        resolveEffectiveUiScale(
          mode: ClientUiScaleModeDto.auto,
          manualPct: 150,
          viewportSize: const Size(1440, 900),
        ),
        1.0,
      );
      expect(
        resolveEffectiveUiScale(
          mode: ClientUiScaleModeDto.manual,
          manualPct: 125,
          viewportSize: const Size(3840, 2160),
        ),
        1.25,
      );
      expect(
        resolveEffectiveUiScale(
          mode: ClientUiScaleModeDto.manual,
          manualPct: 50,
          viewportSize: const Size(1440, 900),
        ),
        0.75,
      );
      expect(
        resolveEffectiveUiScale(
          mode: ClientUiScaleModeDto.manual,
          manualPct: 220,
          viewportSize: const Size(1440, 900),
        ),
        1.60,
      );
    });

    test(
      'authoritative HTTP CSP cannot be bypassed by pre-<head> scripts or HTML comments',
      () async {
        const maliciousHtml =
            '<!-- <head> --><script>window.pwned = true;</script><head></head>';
        final proc = LaunchedProcessDto(
          pid: BigInt.from(42),
          kind: ProcessKindDto.gui,
          appId: 'org.evil.app',
          personalSpaceHex: '1111111111111111111111111111111111111111111111111111111111111111',
          name: {'en': 'Evil'},
          uiKit: false,
          launchType: LaunchTypeDto.singleton,
          treeHashHex: 'aa',
          entryPath: '/app/index.html',
          entryHtml: maliciousHtml,
          appFiles: const [],
          mounts: const [],
          capabilities: const [],
          httpHosts: const [],
        );
        final server = await LocalOriginServer.start(
          process: proc,
          role: const ChildOriginRole(desktopPort: 41000),
          sdkJsBytes: Uint8List.fromList(utf8.encode('/* sdk */')),
          tokens: const {'--ui-ink': '#000000'},
          isDark: false,
          sessionMetaBuilder: () => const {'abiVersion': 1},
          onRpc: (_, _, _, {connectionId}) async => null,
          encodeError: (e) => (errorCode: 'Internal', errorMessage: '$e'),
        );
        addTearDown(server.close);

        final client = HttpOverrides.runWithHttpOverrides(
          () => HttpClient(),
          _DirectHttpOverrides(),
        );
        addTearDown(client.close);
        final req = await client.getUrl(Uri.parse(server.launchUrl));
        final resp = await req.close();
        final body = await utf8.decodeStream(resp);

        expect(resp.statusCode, HttpStatus.ok);
        final csp = resp.headers.value('content-security-policy')!;
        expect(csp, contains("default-src 'self'"));
        expect(csp, contains("base-uri 'none'"));
        expect(csp, contains("form-action 'none'"));
        expect(csp, contains("script-src 'self' 'wasm-unsafe-eval' blob:"));
        expect(csp, isNot(contains("'unsafe-inline' 'wasm-unsafe-eval'")));
        expect(csp, contains('frame-ancestors http://localhost:41000;'));
        expect(resp.headers.value('cross-origin-resource-policy'), 'same-origin');
        expect(resp.headers.value('referrer-policy'), 'no-referrer');
        expect(resp.headers.value('cache-control'), 'no-store');
        expect(resp.headers.value('x-content-type-options'), 'nosniff');
        expect(resp.headers[HttpHeaders.setCookieHeader], isNull);

        // Minimal bootstrap tags precede malicious content via single-use stage-2 SDK secret.
        final sdkIdx = body.indexOf('/s/${server.sdkBootSecret}/spacekernel.js');
        final pwnIdx = body.indexOf('window.pwned');
        expect(sdkIdx, greaterThan(-1));
        expect(sdkIdx, lessThan(pwnIdx));
      },
    );
  });

  testWidgets(
    'fatal account open error screen Switch Account button opens switcher modal with valid Navigator context',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      const brokenId = '01010101010101010101010101010101';
      const healthyId = '02020202020202020202020202020202';
      const healthyUser =
          'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

      final gateway = _RegressionFakeGateway(
        activeAccountId: brokenId,
        initialAccounts: [
          AccountSessionDto(
            accountId: brokenId,
            label: 'Locked Account',
            nodeState: AccountNodeStateKindDto.failed,
            nodeId: null,
            openError: const ClientErrorDto(
              code: ClientErrorCodeDto.storageBusy,
              message: 'locked by another process',
            ),
            createdAtMs: BigInt.one,
          ),
          AccountSessionDto(
            accountId: healthyId,
            label: 'Healthy Account',
            identity: const AccountIdentityDto(
              userHex: healthyUser,
              deviceHex: 'dev_2',
            ),
            nodeState: AccountNodeStateKindDto.open,
            nodeId: BigInt.two,
            createdAtMs: BigInt.two,
          ),
        ],
        userHexByNode: {BigInt.two: healthyUser},
        spacesByNode: {
          BigInt.two: [
            SpaceSummaryDto(
              spaceHex: 'space_ok',
              domainHex: 'dom_ok',
              rootResourceHex: 'root_ok',
              name: 'Healthy Space',
              ownerHex: healthyUser,
              role: MemberRoleDto.owner,
              memberCount: BigInt.one,
              cryptoReady: true,
              isPersonal: false,
            ),
          ],
        },
      );
      addTearDown(gateway.disposeStreams);

      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-fatal-error-switch',
        localeOverride: const Locale('en'),
      );
      addTearDown(controller.dispose);
      await controller.bootstrap();

      await tester.pumpWidget(ClientGuiApp(controller: controller));
      await tester.pumpAndSettle();

      final switchBtn = find.byKey(const ValueKey('error_switch_account_button'));
      expect(switchBtn, findsOneWidget);

      await tester.tap(switchBtn);
      await tester.pumpAndSettle();

      expect(tester.takeException(), isNull);
      expect(find.text('Accounts'), findsOneWidget);
      expect(find.byKey(const ValueKey('account_row_$healthyId')), findsOneWidget);

      await tester.tap(find.byKey(const ValueKey('account_row_$healthyId')));
      await tester.pumpAndSettle();

      expect(controller.activeAccountId, healthyId);
      expect(controller.nodeId, BigInt.two);
    },
  );

  testWidgets(
    'WorkspaceShell resizing across 1024px preserves DesktopSurface state without remounting',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      const acctId = '01010101010101010101010101010101';
      const userHex =
          'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

      final gateway = _RegressionFakeGateway(
        activeAccountId: acctId,
        initialAccounts: [
          AccountSessionDto(
            accountId: acctId,
            label: 'Work',
            identity: const AccountIdentityDto(
              userHex: userHex,
              deviceHex: 'dev_1',
            ),
            nodeState: AccountNodeStateKindDto.open,
            nodeId: BigInt.one,
            createdAtMs: BigInt.one,
          ),
        ],
        userHexByNode: {BigInt.one: userHex},
        spacesByNode: {
          BigInt.one: [
            SpaceSummaryDto(
              spaceHex: 'space_resize',
              domainHex: 'dom_resize',
              rootResourceHex: 'root_resize',
              name: 'Resize Space',
              ownerHex: userHex,
              role: MemberRoleDto.owner,
              memberCount: BigInt.one,
              cryptoReady: true,
              isPersonal: false,
            ),
          ],
        },
      );
      addTearDown(gateway.disposeStreams);

      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-resize-preserve',
        localeOverride: const Locale('en'),
      );
      addTearDown(controller.dispose);
      await controller.bootstrap();

      await tester.pumpWidget(ClientGuiApp(controller: controller));
      await tester.pumpAndSettle();
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 30)),
      );
      await tester.pump();

      expect(find.byType(CompositorStage), findsOneWidget);
      final initialState = tester.state(find.byType(CompositorStage));
      expect(gateway.spawnDesktopCalls, 1);
      expect(gateway.procKillCalls, 0);

      // Cross 1024px threshold downward (expanded -> medium).
      tester.view.physicalSize = const Size(820, 800);
      await tester.pumpAndSettle();
      expect(
        identical(tester.state(find.byType(CompositorStage)), initialState),
        isTrue,
      );
      expect(gateway.spawnDesktopCalls, 1);
      expect(gateway.procKillCalls, 0);

      // Cross 1024px threshold upward (medium -> expanded).
      tester.view.physicalSize = const Size(1240, 800);
      await tester.pumpAndSettle();
      expect(
        identical(tester.state(find.byType(CompositorStage)), initialState),
        isTrue,
      );
      expect(gateway.spawnDesktopCalls, 1);
      expect(gateway.procKillCalls, 0);
    },
  );

  group('WorkspaceController preference epoch ordering & watch reconnect', () {
    test(
      'serialized updateClientPreferences with epoch guard prevents slow earlier write from overwriting newer state',
      () async {
        const acctId = '01010101010101010101010101010101';
        const userHex =
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

        final firstCallStarted = Completer<void>();
        final firstCallGate = Completer<ClientPreferencesDto>();
        final recordedWrites = <ClientPreferencesDto>[];
        var callNum = 0;

        final gateway = _RegressionFakeGateway(
          activeAccountId: acctId,
          initialAccounts: [
            AccountSessionDto(
              accountId: acctId,
              identity: const AccountIdentityDto(
                userHex: userHex,
                deviceHex: 'dev_1',
              ),
              nodeState: AccountNodeStateKindDto.open,
              nodeId: BigInt.one,
              createdAtMs: BigInt.one,
            ),
          ],
          userHexByNode: {BigInt.one: userHex},
        )..onUpdatePreferences = (prefs) async {
          callNum++;
          recordedWrites.add(prefs);
          if (callNum == 1) {
            firstCallStarted.complete();
            return firstCallGate.future;
          }
          return prefs;
        };

        final controller = WorkspaceController(
          gateway: gateway,
          dataDir: '/tmp/noosalt-prefs-epoch',
        );
        await controller.bootstrap();

        final f1 = controller.updateClientPreferences(
          themeMode: ClientThemeModeDto.dark,
        );
        await firstCallStarted.future;

        final f2 = controller.updateClientPreferences(
          locale: ClientLocaleDto.enUs,
        );
        final f3 = controller.updateClientPreferences(
          locale: ClientLocaleDto.zhCn,
        );

        expect(controller.preferences.themeMode, ClientThemeModeDto.dark);
        expect(controller.preferences.locale, ClientLocaleDto.zhCn);
        expect(controller.preferences.uiScaleMode, ClientUiScaleModeDto.auto);
        expect(controller.preferences.uiScalePct, 100);
        expect(controller.preferences.surfacePrefs, isEmpty);

        firstCallGate.complete(
          const ClientPreferencesDto(
            themeMode: ClientThemeModeDto.dark,
            locale: ClientLocaleDto.system,
            uiScaleMode: ClientUiScaleModeDto.auto,
            uiScalePct: 100,
            surfacePrefs: <String, String>{},
          ),
        );

        await Future.wait([f1, f2, f3]);

        expect(controller.preferences.themeMode, ClientThemeModeDto.dark);
        expect(controller.preferences.locale, ClientLocaleDto.zhCn);
        expect(controller.preferences.uiScaleMode, ClientUiScaleModeDto.auto);
        expect(controller.preferences.uiScalePct, 100);
        expect(controller.preferences.surfacePrefs, isEmpty);
        expect(recordedWrites.length, 2);
        expect(recordedWrites.last.themeMode, ClientThemeModeDto.dark);
        expect(recordedWrites.last.locale, ClientLocaleDto.zhCn);
        expect(recordedWrites.last.uiScaleMode, ClientUiScaleModeDto.auto);
        expect(recordedWrites.last.uiScalePct, 100);
        expect(recordedWrites.last.surfacePrefs, isEmpty);

        controller.dispose();
        await gateway.disposeStreams();
      },
    );

    test(
      'watch stream reconnects with exponential backoff on error and stream close',
      () async {
        const acctId = '01010101010101010101010101010101';
        const userHex =
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

        final gateway = _RegressionFakeGateway(
          activeAccountId: acctId,
          initialAccounts: [
            AccountSessionDto(
              accountId: acctId,
              identity: const AccountIdentityDto(
                userHex: userHex,
                deviceHex: 'dev_1',
              ),
              nodeState: AccountNodeStateKindDto.open,
              nodeId: BigInt.one,
              createdAtMs: BigInt.one,
            ),
          ],
          userHexByNode: {BigInt.one: userHex},
        );

        final controller = WorkspaceController(
          gateway: gateway,
          dataDir: '/tmp/noosalt-watch-reconnect',
          watchReconnectBaseDelay: const Duration(milliseconds: 10),
        );
        await controller.bootstrap();

        expect(gateway.watchSubscribeCounts[BigInt.one], 1);

        gateway.latestWatchController(BigInt.one).addError(
          const ClientErrorDto(
            code: ClientErrorCodeDto.networkError,
            message: 'transient disconnect',
          ),
        );
        await Future<void>.delayed(const Duration(milliseconds: 50));
        expect(gateway.watchSubscribeCounts[BigInt.one], 2);

        await gateway.latestWatchController(BigInt.one).close();
        await Future<void>.delayed(const Duration(milliseconds: 80));
        expect(gateway.watchSubscribeCounts[BigInt.one], 3);

        final seqBefore = controller.spaceEventSeq;
        gateway.latestWatchController(BigInt.one).add(
          WatchBatchDto(
            events: [
              WatchEventDto(
                cursor: BigInt.one,
                kind: WatchEventKindDto.spaceChanged,
                detail: 'recovered',
              ),
            ],
            serviceEvents: const [],
            serviceDirectives: const [],
            nextCursor: BigInt.one,
            lagged: false,
          ),
        );
        await Future<void>.delayed(const Duration(milliseconds: 30));
        expect(controller.spaceEventSeq, greaterThan(seqBefore));

        controller.dispose();
        await gateway.disposeStreams();
      },
    );

    test(
      'inactive background account outboxUpdated tick does not spam notifyListeners or syncingPulse',
      () async {
        const acctA = '01010101010101010101010101010101';
        const acctB = '02020202020202020202020202020202';
        const userA =
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        const userB =
            'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

        final gateway = _RegressionFakeGateway(
          activeAccountId: acctA,
          initialAccounts: [
            AccountSessionDto(
              accountId: acctA,
              identity: const AccountIdentityDto(
                userHex: userA,
                deviceHex: 'dev_a',
              ),
              nodeState: AccountNodeStateKindDto.open,
              nodeId: BigInt.one,
              createdAtMs: BigInt.one,
            ),
            AccountSessionDto(
              accountId: acctB,
              identity: const AccountIdentityDto(
                userHex: userB,
                deviceHex: 'dev_b',
              ),
              nodeState: AccountNodeStateKindDto.open,
              nodeId: BigInt.two,
              createdAtMs: BigInt.two,
            ),
          ],
          userHexByNode: {BigInt.one: userA, BigInt.two: userB},
        );

        final controller = WorkspaceController(
          gateway: gateway,
          dataDir: '/tmp/noosalt-bg-progress-quiet',
        );
        await controller.bootstrap();

        var notifyCount = 0;
        controller.addListener(() => notifyCount++);

        gateway.latestWatchController(BigInt.two).add(
          WatchBatchDto(
            events: [
              WatchEventDto(
                cursor: BigInt.one,
                kind: WatchEventKindDto.outboxUpdated,
                domainHex: 'dom_b',
                detail: 'tick',
              ),
            ],
            serviceEvents: const [],
            serviceDirectives: const [],
            nextCursor: BigInt.one,
            lagged: false,
          ),
        );
        await Future<void>.delayed(const Duration(milliseconds: 30));

        expect(notifyCount, 0);
        expect(controller.syncingPulse, isFalse);

        controller.dispose();
        await gateway.disposeStreams();
      },
    );
  });

  group('IdentityAvatar verified raster rendering & reduced-motion freeze', () {
    // Minimal valid 1x1 transparent PNG.
    final tinyPng = Uint8List.fromList(const <int>[
      0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
      0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
      0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00,
      0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
      0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49,
      0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ]);

    testWidgets(
      'renders verified avatar image when unlocked, freezes animated frame 0 under disableAnimations, and falls back to initials when bytes are absent',
      (tester) async {
        // 1. Without bytes (locked/inactive account), falls back to gradient initial.
        const seedHex =
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        await tester.pumpWidget(
          const MaterialApp(
            home: Scaffold(
              body: IdentityAvatar(size: 40, seedHex: seedHex, label: 'Alice'),
            ),
          ),
        );
        expect(find.text('A'), findsOneWidget);
        expect(find.byType(Image), findsNothing);

        // 2. With verified avatar bytes & normal motion -> renders Image.memory.
        await tester.pumpWidget(
          MaterialApp(
            home: MediaQuery(
              data: const MediaQueryData(disableAnimations: false),
              child: Scaffold(
                body: IdentityAvatar(
                  size: 40,
                  seedHex: 'aa' * 32,
                  label: 'Alice',
                  avatarBytes: tinyPng,
                  animated: true,
                ),
              ),
            ),
          ),
        );
        await tester.pump();
        expect(find.byType(Image), findsOneWidget);

        // 3. Under disableAnimations=true with animated=true -> freezes frame 0 directly into RawImage (no Image.memory).
        await tester.pumpWidget(
          MaterialApp(
            home: MediaQuery(
              data: const MediaQueryData(disableAnimations: true),
              child: Scaffold(
                body: IdentityAvatar(
                  size: 40,
                  seedHex: seedHex,
                  label: 'Alice',
                  avatarBytes: tinyPng,
                  animated: true,
                ),
              ),
            ),
          ),
        );
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 40)),
        );
        await tester.pump();
        expect(find.byType(Image), findsNothing);
        expect(find.byType(RawImage), findsOneWidget);
      },
    );
  });
}
