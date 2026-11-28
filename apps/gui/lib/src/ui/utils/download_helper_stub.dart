import 'dart:typed_data';

import 'download_helper_types.dart';

bool get supportsRecoveryCardFileSave => false;

Future<RecoveryCardSaveOutcome> saveRecoveryCardFile({
  required Uint8List bytes,
  required String fileName,
  String? dialogTitle,
}) async {
  return const RecoveryCardSaveFailed();
}
