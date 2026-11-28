import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart'
    show TargetPlatform, Uint8List, defaultTargetPlatform;

import 'download_helper_types.dart';

bool get supportsRecoveryCardFileSave => true;

bool get _isDesktopNative => switch (defaultTargetPlatform) {
  TargetPlatform.linux ||
  TargetPlatform.macOS ||
  TargetPlatform.windows => true,
  TargetPlatform.android ||
  TargetPlatform.iOS ||
  TargetPlatform.fuchsia => false,
};

Future<RecoveryCardSaveOutcome> saveRecoveryCardFile({
  required Uint8List bytes,
  required String fileName,
  String? dialogTitle,
}) async {
  final savedUri = await FilePicker.saveFile(
    fileName: fileName,
    bytes: bytes,
    mimeType: 'application/octet-stream',
    dialogTitle: dialogTitle,
  );
  if (savedUri == null) {
    return const RecoveryCardSaveCancelled();
  }
  if (_isDesktopNative && savedUri.scheme == 'file') {
    return RecoveryCardSaved(localPath: savedUri.toFilePath());
  }
  return const RecoveryCardSaved();
}
