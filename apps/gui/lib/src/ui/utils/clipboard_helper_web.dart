import 'dart:js_interop';
import 'dart:js_interop_unsafe';

import 'package:flutter/services.dart';

bool _execCommandCopy(String text) {
  final doc = globalContext['document'] as JSObject?;
  final body = doc?['body'] as JSObject?;
  if (doc == null || body == null) {
    return false;
  }

  final textarea =
      doc.callMethod<JSObject?>('createElement'.toJS, 'textarea'.toJS);
  if (textarea == null) {
    return false;
  }

  try {
    textarea['value'] = text.toJS;
    textarea.callMethod<JSAny?>('setAttribute'.toJS, 'readonly'.toJS, ''.toJS);
    final style = textarea['style'] as JSObject?;
    if (style != null) {
      style['position'] = 'fixed'.toJS;
      style['top'] = '-9999px'.toJS;
      style['opacity'] = '0'.toJS;
    }

    body.callMethod<JSAny?>('appendChild'.toJS, textarea);
    textarea.callMethod<JSAny?>('focus'.toJS);
    textarea.callMethod<JSAny?>('select'.toJS);
    textarea.callMethod<JSAny?>(
      'setSelectionRange'.toJS,
      0.toJS,
      text.length.toJS,
    );

    final result = doc.callMethod<JSAny?>('execCommand'.toJS, 'copy'.toJS);
    return (result as JSBoolean?)?.toDart ?? false;
  } catch (_) {
    return false;
  } finally {
    try {
      body.callMethod<JSAny?>('removeChild'.toJS, textarea);
    } catch (_) {}
  }
}

Future<bool> copyTextToClipboard(String text) async {
  try {
    await Clipboard.setData(ClipboardData(text: text));
    return true;
  } catch (_) {
    return _execCommandCopy(text);
  }
}
