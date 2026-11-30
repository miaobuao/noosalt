import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:gui/src/runtime/app_web_surface_driver.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('MethodChannelAppWebSurfaceDriver origin cleanup contract', () {
    final List<MethodCall> recorded = <MethodCall>[];

    setUp(() {
      recorded.clear();
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            MethodChannelAppWebSurfaceDriver.channel,
            (call) async {
              recorded.add(call);
              return null;
            },
          );
    });

    tearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            MethodChannelAppWebSurfaceDriver.channel,
            null,
          );
    });

    test('clearOriginData defaults allowHostWideWipe to false and forwards true explicitly', () async {
      const driver = MethodChannelAppWebSurfaceDriver();

      await driver.clearOriginData(
        viewId: 'stage-1',
        origin: 'http://localhost:41234',
      );
      await driver.clearOriginData(
        viewId: 'stage-1',
        origin: 'http://localhost:41234',
        allowHostWideWipe: true,
      );

      expect(recorded, hasLength(2));
      expect(recorded[0].method, 'clearOriginData');
      expect(recorded[0].arguments, <String, Object?>{
        'viewId': 'stage-1',
        'origin': 'http://localhost:41234',
        'allowHostWideWipe': false,
      });
      expect(recorded[1].method, 'clearOriginData');
      expect(recorded[1].arguments, <String, Object?>{
        'viewId': 'stage-1',
        'origin': 'http://localhost:41234',
        'allowHostWideWipe': true,
      });
    });
  });

  group('Five-platform native WebView plugin isolation parity', () {
    String readRunnerFile(String relativePath) {
      final file = File(relativePath);
      expect(
        file.existsSync(),
        isTrue,
        reason: 'Missing native runner source: $relativePath',
      );
      return file.readAsStringSync();
    }

    test('Linux WebKit2GTK guards host-wide wipe, awaits removal, and denies permissions', () {
      final src = readRunnerFile('linux/runner/space_webview_plugin.cc');
      expect(src, contains('GetBoolArg(args, "allowHostWideWipe", false)'));
      expect(src, contains('webkit_website_data_manager_remove_finish'));
      expect(src, contains('webkit_permission_request_deny'));
      expect(src, contains('webkit_settings_set_enable_hyperlink_auditing(settings, FALSE)'));
      expect(src, contains('webkit_settings_set_enable_webrtc(settings, FALSE)'));
    });

    test('macOS WKWebView guards host-wide wipe, installs content rules, and restricts media capture', () {
      final src = readRunnerFile('macos/Runner/MainFlutterWindow.swift');
      expect(src, contains('args["allowHostWideWipe"] as? Bool'));
      expect(src, contains('compileContentRuleList'));
      expect(src, contains('requestMediaCapturePermissionFor'));
      expect(src, contains('WKUIDelegate'));
      expect(src, contains('javaScriptCanOpenWindowsAutomatically = false'));
    });

    test('iOS WKWebView guards host-wide wipe, installs content rules, restricts media capture, and forwards keyCommands', () {
      final src = readRunnerFile('ios/Runner/AppDelegate.swift');
      expect(src, contains('args["allowHostWideWipe"] as? Bool'));
      expect(src, contains('compileContentRuleList'));
      expect(src, contains('requestMediaCapturePermissionFor'));
      expect(src, contains('override var keyCommands: [UIKeyCommand]?'));
      expect(src, contains('onNativeKeyIntercepted'));
    });

    test('Android WebView allows stage subresources, denies guest permissions, clears full host data, and intercepts keys', () {
      final pluginSrc = readRunnerFile(
        'android/app/src/main/kotlin/spacekernel/host/SpaceWebViewPlugin.kt',
      );
      final activitySrc = readRunnerFile(
        'android/app/src/main/kotlin/spacekernel/host/MainActivity.kt',
      );
      expect(pluginSrc, contains('isAllowedSubresource'));
      expect(pluginSrc, contains('onPermissionRequest'));
      expect(pluginSrc, contains('CookieManager.getInstance()'));
      expect(pluginSrc, contains('handleKeyEvent'));
      expect(activitySrc, contains('override fun dispatchKeyEvent'));
    });

    test('Windows WebView2 passes hardened environment options and guards permissions & subresources', () {
      final src = readRunnerFile('windows/runner/space_webview_plugin.cpp');
      expect(src, contains('ICoreWebView2EnvironmentOptions'));
      expect(src, contains('disable_non_proxied_udp'));
      expect(src, contains('AsyncDns,DnsOverHttps'));
      expect(src, contains('PermissionGuardHandler'));
      expect(src, contains('WebResourceGuardHandler'));
      expect(src, contains('AddWebResourceRequestedFilter'));
    });
  });
}
