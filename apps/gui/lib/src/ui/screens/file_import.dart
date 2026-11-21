import 'dart:typed_data';

class ImportedFilePayload {
  final String name;
  final List<int> bytes;

  const ImportedFilePayload({
    required this.name,
    required this.bytes,
  });
}

typedef FileImportHandler = Future<List<ImportedFilePayload>> Function();

typedef SpaceIconPicker = Future<({String name, Uint8List bytes})?> Function();
