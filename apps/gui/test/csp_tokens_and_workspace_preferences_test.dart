import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:gui/main.dart';
import 'package:gui/src/bridge/gateway.dart';
import 'package:gui/src/rust/api/dto.dart';
import 'package:gui/src/state/workspace_controller.dart';
import 'package:gui/src/ui/screens/desktop_surface.dart';
import 'package:gui/src/ui/theme/design_tokens.dart';

class _RegressionFakeGateway implements ClientGateway {
  List<AccountSessionDto> initialAccounts;
  String activeAccountId;
  final Map<BigInt, List<SpaceSummaryDto>> spacesByNode;
  final Map<BigInt, String?> userHexByNode;
  ClientPreferencesDto preferences = const ClientPreferencesDto(
    themeMode: ClientThemeModeDto.system,
    locale: ClientLocaleDto.system,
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
  }) async =>
      AccountsWorkspaceDto(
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
        lockState: LockStateDto.unlocked,
        userHex: userHexByNode[nodeId],
        deviceHex: 'dev_$nodeId',
        endpointHex: 'ep_$nodeId',
        addrs: const [],
      );

  @override
  Future<EnrolleePairingDto?> enrolleePairingStatus({
    required BigInt nodeId,
  }) async =>
      null;

  @override
  Future<List<SpaceSummaryDto>> listSpaces({required BigInt nodeId}) async =>
      List<SpaceSummaryDto>.of(spacesByNode[nodeId] ?? const []);

  @override
  Future<List<ApproverPairingDto>> listPairings({
    required BigInt nodeId,
  }) async =>
      const [];

  @override
  Future<List<DeviceInfoDto>> listDevices({required BigInt nodeId}) async =>
      const [];

  @override
  Future<List<PendingInvitationDto>> listPendingInvitations({
    required BigInt nodeId,
  }) async =>
      const [];

  @override
  Future<List<DomainSyncProgressDto>> listDomainSyncProgress({
    required BigInt nodeId,
  }) async =>
      const [];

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
  Future<LaunchedProcessDto> procSpawnDesktop({
    required BigInt nodeId,
    required String spaceHex,
    required TargetKindDto target,
  }) async {
    spawnDesktopCalls++;
    final pid = _nextPid;
    _nextPid += BigInt.one;
    return LaunchedProcessDto(
      pid: pid,
      kind: ProcessKindDto.gui,
      appId: 'com.noosalt.desktop',
      name: 'Desktop',
      uiKit: true,
      launchMode: LaunchModeDto.singleInstance,
      builtIn: true,
      treeHashHex: '00',
      entryPath: '/app/index.html',
      entryHtml: '<html></html>',
      appFiles: const [],
      mounts: const [],
      capabilities: const ['com.noosalt.wm@1'],
    );
  }

  @override
  Future<List<PackageSummaryDto>> pkgListInstalled({
    required BigInt nodeId,
    required BigInt pid,
  }) async =>
      const [];

  @override
  Future<List<BigInt>> procKill({
    required BigInt nodeId,
    required BigInt pid,
  }) async {
    procKillCalls++;
    return [pid];
  }

  @override
  Future<Uint8List> readSysAsset({required String path}) async => Uint8List(0);

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  group('injectAppShell adversarial CSP & escaping', () {
    test(
      'cannot be bypassed by HTML comment containing <head> before <script>',
      () {
        const malicious =
            '<!-- <head> --><script>window.pwned = true;</script><head></head>';
        final out = injectAppShell(
          rawHtml: malicious,
          tokensCss: ':root { --ns-ink: #000; }',
          sdkJs: 'window.__sdk = 1;',
        );

        final cspIdx = out.indexOf('http-equiv="Content-Security-Policy"');
        final scriptIdx = out.indexOf('window.pwned');
        final commentIdx = out.indexOf('<!-- <head> -->');
        expect(cspIdx, greaterThan(-1));
        expect(scriptIdx, greaterThan(-1));
        expect(cspIdx, lessThan(commentIdx));
        expect(cspIdx, lessThan(scriptIdx));
        expect(out, contains("base-uri 'none';"));
        expect(out, contains("form-action 'none';"));
      },
    );

    test(
      'cannot be bypassed by pre-<head> <script> tag',
      () {
        const malicious = '<script>steal()</script><head><title>x</title></head>';
        final out = injectAppShell(
          rawHtml: malicious,
          tokensCss: ':root {}',
          sdkJs: 'window.__sdk = 1;',
        );

        final cspIdx = out.indexOf('http-equiv="Content-Security-Policy"');
        final sdkIdx = out.indexOf('window.__sdk = 1;');
        final stealIdx = out.indexOf('steal()');
        expect(cspIdx, greaterThan(-1));
        expect(sdkIdx, greaterThan(cspIdx));
        expect(stealIdx, greaterThan(sdkIdx));
      },
    );

    test(
      'escapes quotes/angle brackets in bundle asset paths and </script in inline scripts',
      () {
        final evilCssPath = 'evil" onload="alert(1).css';
        final evilJsPath = 'mod" onerror="alert(2).js';
        final evilImgPath = 'pic"><img src=x>.png';
        final rawHtml = '''
<!doctype html>
<html lang="en">
<head>
  <link rel="stylesheet" href='$evilCssPath'>
  <script type="module" src='$evilJsPath'></script>
</head>
<body>
  <img src='$evilImgPath'>
</body>
</html>
''';
        final out = injectAppShell(
          rawHtml: rawHtml,
          tokensCss: ':root {}',
          sdkJs: 'const s = "</script><script>x";',
          loaderJs: 'const l = "</SCRIPT>";',
          appFiles: [
            AppBundleFileDto(
              path: 'index.html',
              mime: 'text/html',
              bytes: Uint8List.fromList(utf8.encode(rawHtml)),
            ),
            AppBundleFileDto(
              path: evilCssPath,
              mime: 'text/css',
              bytes: Uint8List.fromList(utf8.encode('body {}')),
            ),
            AppBundleFileDto(
              path: evilJsPath,
              mime: 'text/javascript',
              bytes: Uint8List.fromList(utf8.encode('export {};')),
            ),
            AppBundleFileDto(
              path: evilImgPath,
              mime: 'image/png',
              bytes: Uint8List.fromList([1, 2, 3]),
            ),
          ],
        );

        expect(
          out,
          contains('data-ns-href="evil&quot; onload=&quot;alert(1).css"'),
        );
        expect(
          out,
          contains('data-ns-src="mod&quot; onerror=&quot;alert(2).js"'),
        );
        expect(
          out,
          contains('data-ns-src="pic&quot;&gt;&lt;img src=x&gt;.png"'),
        );
        expect(out, isNot(contains('const s = "</script>')));
        expect(out, contains(r'const s = "<\/script><script>x";'));
        expect(out, isNot(contains('const l = "</SCRIPT>')));
        expect(out, contains(r'const l = "<\/SCRIPT>";'));
        // Normal head insertion preserves <html lang="en"> and injects CSP right after <head>.
        expect(out, contains('<html lang="en">'));
        expect(
          out.indexOf('http-equiv="Content-Security-Policy"'),
          lessThan(out.indexOf('data-ns-href=')),
        );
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
            nodeId: null,
            openErrorCode: ClientErrorCodeDto.storageBusy,
            openError: 'locked by another process',
            createdAtMs: BigInt.one,
          ),
          AccountSessionDto(
            accountId: healthyId,
            label: 'Healthy Account',
            userHex: healthyUser,
            deviceHex: 'dev_2',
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
            userHex: userHex,
            deviceHex: 'dev_1',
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

      expect(find.byType(DesktopSurface), findsOneWidget);
      final initialState = tester.state(find.byType(DesktopSurface));
      expect(gateway.spawnDesktopCalls, 1);
      expect(gateway.procKillCalls, 0);

      // Cross 1024px threshold downward (expanded -> medium).
      tester.view.physicalSize = const Size(820, 800);
      await tester.pumpAndSettle();
      expect(identical(tester.state(find.byType(DesktopSurface)), initialState), isTrue);
      expect(gateway.spawnDesktopCalls, 1);
      expect(gateway.procKillCalls, 0);

      // Cross 1024px threshold upward (medium -> expanded).
      tester.view.physicalSize = const Size(1240, 800);
      await tester.pumpAndSettle();
      expect(identical(tester.state(find.byType(DesktopSurface)), initialState), isTrue);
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
              userHex: userHex,
              deviceHex: 'dev_1',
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

        // While f1 is blocked in the gateway, fire two newer updates.
        final f2 = controller.updateClientPreferences(
          locale: ClientLocaleDto.enUs,
        );
        final f3 = controller.updateClientPreferences(
          locale: ClientLocaleDto.zhCn,
        );

        expect(
          controller.preferences,
          const ClientPreferencesDto(
            themeMode: ClientThemeModeDto.dark,
            locale: ClientLocaleDto.zhCn,
          ),
        );

        // Complete f1 with stale preferences -> must NOT overwrite newer zhCn state.
        firstCallGate.complete(
          const ClientPreferencesDto(
            themeMode: ClientThemeModeDto.dark,
            locale: ClientLocaleDto.system,
          ),
        );

        await Future.wait([f1, f2, f3]);

        expect(
          controller.preferences,
          const ClientPreferencesDto(
            themeMode: ClientThemeModeDto.dark,
            locale: ClientLocaleDto.zhCn,
          ),
        );
        // Intermediate superseded write (f2) was coalesced; final persisted write has {dark, zhCn}.
        expect(recordedWrites.length, 2);
        expect(
          recordedWrites.last,
          const ClientPreferencesDto(
            themeMode: ClientThemeModeDto.dark,
            locale: ClientLocaleDto.zhCn,
          ),
        );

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
              userHex: userHex,
              deviceHex: 'dev_1',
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

        // Trigger error on initial stream -> should reconnect automatically.
        gateway.latestWatchController(BigInt.one).addError(
              const ClientErrorDto(
                code: ClientErrorCodeDto.networkError,
                message: 'transient disconnect',
              ),
            );
        await Future<void>.delayed(const Duration(milliseconds: 50));
        expect(gateway.watchSubscribeCounts[BigInt.one], 2);

        // Close second stream cleanly (onDone) -> should also reconnect automatically.
        await gateway.latestWatchController(BigInt.one).close();
        await Future<void>.delayed(const Duration(milliseconds: 80));
        expect(gateway.watchSubscribeCounts[BigInt.one], 3);

        // Emit a valid batch on the 3rd stream -> resets backoff and updates spaceEventSeq.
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
      'inactive background account domainSyncProgress tick does not spam notifyListeners or syncingPulse',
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
              userHex: userA,
              deviceHex: 'dev_a',
              nodeId: BigInt.one,
              createdAtMs: BigInt.one,
            ),
            AccountSessionDto(
              accountId: acctB,
              userHex: userB,
              deviceHex: 'dev_b',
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
                    kind: WatchEventKindDto.domainSyncProgress,
                    domainHex: 'dom_b',
                    detail: 'tick',
                  ),
                ],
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
}
