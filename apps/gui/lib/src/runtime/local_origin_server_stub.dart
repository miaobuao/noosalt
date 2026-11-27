import 'dart:typed_data';

import '../rust/api/dto.dart';

const String spaceKernelFrameMime = 'application/x-spacekernel-frame';

typedef LocalOriginRpcHandler = Future<Object?> Function(
  BigInt pid,
  String method,
  Map<String, dynamic> params,
);

typedef LocalOriginErrorEncoder =
    ({String errorCode, String errorMessage}) Function(Object error);

class LocalOriginServer {
  BigInt get pid => throw UnsupportedError('LocalOriginServer requires dart:io');
  int get port => throw UnsupportedError('LocalOriginServer requires dart:io');
  String get bootSecret =>
      throw UnsupportedError('LocalOriginServer requires dart:io');
  String get rpcToken =>
      throw UnsupportedError('LocalOriginServer requires dart:io');
  String get origin =>
      throw UnsupportedError('LocalOriginServer requires dart:io');
  String get launchUrl =>
      throw UnsupportedError('LocalOriginServer requires dart:io');
  String get cspHeaderValue =>
      throw UnsupportedError('LocalOriginServer requires dart:io');
  bool get isClosed => true;

  static Future<LocalOriginServer> start({
    required LaunchedProcessDto process,
    required bool isDesktop,
    int? desktopPort,
    required Uint8List sdkJsBytes,
    Uint8List? uiKitCssBytes,
    required Map<String, String> tokens,
    required bool isDark,
    required Map<String, Object?> Function() sessionMetaBuilder,
    required LocalOriginRpcHandler onRpc,
    required LocalOriginErrorEncoder encodeError,
  }) => Future.error(
    UnsupportedError('LocalOriginServer is only available on native IO'),
  );

  void updateTokens(Map<String, String> tokens, {required bool isDark}) {}

  void pushEvent(String eventName, Map<String, Object?> extra) {}

  Future<void> close() async {}
}
