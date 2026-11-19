export 'clipboard_helper_stub.dart'
    if (dart.library.io) 'clipboard_helper_io.dart'
    if (dart.library.js_interop) 'clipboard_helper_web.dart';
