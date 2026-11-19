import '../rust/frb_generated.dart';

Future<void>? _initFuture;

Future<void> ensureBridgeInitialized() async {
  final pending = _initFuture;
  if (pending != null) {
    return pending;
  }
  final future = GuiBridgeLib.init();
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
