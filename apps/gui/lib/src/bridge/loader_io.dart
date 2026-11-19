import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';

import '../rust/frb_generated.dart';

Future<void>? _initFuture;

Future<void> ensureBridgeInitialized() async {
  final pending = _initFuture;
  if (pending != null) {
    return pending;
  }
  final future = _doInit();
  _initFuture = future;
  try {
    await future;
  } catch (_) {
    if (identical(_initFuture, future)) {
      _initFuture = null;
    }
    rethrow;
  }
}

Future<void> _doInit() async {
  final externalLib = resolveBridgeExternalLibrary();
  await GuiBridgeLib.init(externalLibrary: externalLib);
}

ExternalLibrary resolveBridgeExternalLibrary() {
  if (!kReleaseMode) {
    final envLib = Platform.environment['GUI_BRIDGE_LIB_PATH'];
    if (envLib != null && envLib.isNotEmpty && File(envLib).existsSync()) {
      return ExternalLibrary.open(envLib);
    }
  }

  if (Platform.isIOS) {
    return ExternalLibrary.process(iKnowHowToUseIt: true);
  }

  if (Platform.isAndroid) {
    return ExternalLibrary.open('libgui_bridge.so');
  }

  final String libName = switch (Platform.operatingSystem) {
    'windows' => 'gui_bridge.dll',
    'macos' => 'libgui_bridge.dylib',
    _ => 'libgui_bridge.so',
  };

  final candidates = <String>[];
  final exeDir = File(Platform.resolvedExecutable).parent.path;
  if (Platform.isMacOS) {
    candidates.add('$exeDir/../Frameworks/$libName');
  } else if (Platform.isWindows) {
    candidates.add('$exeDir/$libName');
  } else {
    candidates.add('$exeDir/lib/$libName');
  }

  if (!kReleaseMode) {
    candidates.add('$exeDir/$libName');
    final cargoTarget = Platform.environment['CARGO_TARGET_DIR'];
    if (cargoTarget != null && cargoTarget.isNotEmpty) {
      if (kProfileMode) {
        candidates.add('$cargoTarget/release/$libName');
        candidates.add('$cargoTarget/debug/$libName');
      } else {
        candidates.add('$cargoTarget/debug/$libName');
        candidates.add('$cargoTarget/release/$libName');
      }
    }
  }

  for (final candidate in candidates) {
    if (File(candidate).existsSync()) {
      return ExternalLibrary.open(candidate);
    }
  }

  throw StateError(
    'Unable to locate bundled $libName next to ${Platform.resolvedExecutable}',
  );
}
