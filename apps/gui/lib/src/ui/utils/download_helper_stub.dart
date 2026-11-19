import 'dart:typed_data';

bool get supportsRecoveryCardFileSave => false;

Future<String?> pickRecoveryCardSavePath(String fileName) async => null;

Future<bool> saveRecoveryCardBytes(Uint8List bytes, String fileName) async {
  return false;
}
