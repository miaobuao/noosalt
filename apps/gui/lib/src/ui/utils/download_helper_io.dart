import 'dart:io';
import 'dart:typed_data';

import 'package:file_selector/file_selector.dart';

bool get supportsRecoveryCardFileSave =>
    !(Platform.isAndroid || Platform.isIOS);

Future<String?> pickRecoveryCardSavePath(String fileName) async {
  if (!supportsRecoveryCardFileSave) {
    return null;
  }
  final location = await getSaveLocation(suggestedName: fileName);
  return location?.path;
}

Future<bool> saveRecoveryCardBytes(Uint8List bytes, String fileName) async {
  return false;
}
