import 'dart:async';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';

import 'download_helper_types.dart';

bool get supportsRecoveryCardFileSave => true;

Future<RecoveryCardSaveOutcome> saveRecoveryCardFile({
  required Uint8List bytes,
  required String fileName,
  String? dialogTitle,
}) async {
  final doc = globalContext['document'] as JSObject?;
  final urlApi = globalContext['URL'] as JSObject?;
  final blobCtor = globalContext['Blob'] as JSFunction?;
  final body = doc?['body'] as JSObject?;
  if (doc == null || urlApi == null || blobCtor == null || body == null) {
    return const RecoveryCardSaveFailed();
  }

  final parts = <JSAny>[bytes.toJS].toJS;
  final blob = blobCtor.callAsConstructor<JSObject>(parts);
  final objectUrl =
      urlApi.callMethod<JSString?>('createObjectURL'.toJS, blob);
  if (objectUrl == null) {
    return const RecoveryCardSaveFailed();
  }

  final anchor = doc.callMethod<JSObject?>('createElement'.toJS, 'a'.toJS);
  if (anchor == null) {
    urlApi.callMethod<JSAny?>('revokeObjectURL'.toJS, objectUrl);
    return const RecoveryCardSaveFailed();
  }

  try {
    anchor['href'] = objectUrl;
    anchor['download'] = fileName.toJS;
    final style = anchor['style'] as JSObject?;
    if (style != null) {
      style['display'] = 'none'.toJS;
    }
    body.callMethod<JSAny?>('appendChild'.toJS, anchor);
    anchor.callMethod<JSAny?>('click'.toJS);
    return const RecoveryCardSaved();
  } finally {
    try {
      body.callMethod<JSAny?>('removeChild'.toJS, anchor);
    } catch (_) {}
    Timer(const Duration(seconds: 60), () {
      try {
        urlApi.callMethod<JSAny?>('revokeObjectURL'.toJS, objectUrl);
      } catch (_) {}
    });
  }
}
