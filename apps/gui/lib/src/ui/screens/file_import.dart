class ImportedFilePayload {
  final String name;
  final List<int> bytes;

  const ImportedFilePayload({
    required this.name,
    required this.bytes,
  });
}

typedef FileImportHandler = Future<List<ImportedFilePayload>> Function();
