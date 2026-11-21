import 'dart:typed_data';

import '../rust/api/dto.dart';
import 'web_shell_service_stub.dart'
    if (dart.library.js_interop) 'web_shell_service_web.dart' as impl;

class WebShellVfsBridge {
  final Future<VfsStatDto> Function(String path) stat;
  final Future<List<VfsDirEntryDto>> Function(String path) readdir;
  final Future<Uint8List> Function(String path) read;
  final Future<void> Function(String path, List<int> data) write;
  final Future<void> Function(String path) mkdir;
  final Future<void> Function(String path) remove;
  final Future<void> Function(String from, String to) rename;

  const WebShellVfsBridge({
    required this.stat,
    required this.readdir,
    required this.read,
    required this.write,
    required this.mkdir,
    required this.remove,
    required this.rename,
  });
}

class WebShellExecResult {
  final String stdout;
  final String stderr;
  final int exitCode;
  final String cwd;

  const WebShellExecResult({
    required this.stdout,
    required this.stderr,
    required this.exitCode,
    required this.cwd,
  });
}

class WebShellPtyOpenResult {
  final int ptyId;
  final String status;
  final int? exitCode;
  final Uint8List output;

  const WebShellPtyOpenResult({
    required this.ptyId,
    required this.status,
    required this.exitCode,
    required this.output,
  });
}

class WebShellPtyPollResult {
  final String status;
  final int? exitCode;
  final Uint8List output;

  const WebShellPtyPollResult({
    required this.status,
    required this.exitCode,
    required this.output,
  });
}

class WebShellTranscriptRecord {
  final String command;
  final String output;
  final bool outputTruncated;
  final int exitCode;

  const WebShellTranscriptRecord({
    required this.command,
    required this.output,
    required this.outputTruncated,
    required this.exitCode,
  });
}

class WebShellRpcException implements Exception {
  final ClientErrorCodeDto code;
  final String message;

  const WebShellRpcException(this.code, this.message);

  @override
  String toString() => '${clientErrorCodeWire(code)}: $message';
}

String clientErrorCodeWire(ClientErrorCodeDto code) => switch (code) {
  ClientErrorCodeDto.invalidInput => 'InvalidInput',
  ClientErrorCodeDto.notFound => 'NotFound',
  ClientErrorCodeDto.alreadyExists => 'AlreadyExists',
  ClientErrorCodeDto.duplicateAccount => 'DuplicateAccount',
  ClientErrorCodeDto.permissionDenied => 'PermissionDenied',
  ClientErrorCodeDto.keyHostUnavailable => 'KeyHostUnavailable',
  ClientErrorCodeDto.storageBusy => 'StorageBusy',
  ClientErrorCodeDto.storageCorrupt => 'StorageCorrupt',
  ClientErrorCodeDto.storageError => 'StorageError',
  ClientErrorCodeDto.missingObject => 'MissingObject',
  ClientErrorCodeDto.networkError => 'NetworkError',
  ClientErrorCodeDto.deviceRetired => 'DeviceRetired',
  ClientErrorCodeDto.conflict => 'Conflict',
  ClientErrorCodeDto.readOnly => 'ReadOnly',
  ClientErrorCodeDto.notADirectory => 'NotADirectory',
  ClientErrorCodeDto.isADirectory => 'IsADirectory',
  ClientErrorCodeDto.sessionInvalidated => 'SessionInvalidated',
  ClientErrorCodeDto.cancelled => 'Cancelled',
  ClientErrorCodeDto.unsupported => 'Unsupported',
  ClientErrorCodeDto.wrongPassword => 'InvalidInput',
  ClientErrorCodeDto.unsupportedCardType => 'InvalidInput',
  ClientErrorCodeDto.internal => 'Internal',
};

abstract interface class WebShellService {
  factory WebShellService() => impl.createWebShellService();

  Future<WebShellExecResult> exec(
    BigInt pid,
    WebShellVfsBridge bridge, {
    String? cwd,
    required String command,
  });

  Future<WebShellPtyOpenResult> ptyOpen(
    BigInt pid,
    WebShellVfsBridge bridge, {
    String? initialCwd,
    int rows = 24,
    int cols = 80,
  });

  Future<WebShellPtyPollResult> ptyWrite(
    BigInt pid,
    int ptyId,
    Uint8List input,
  );

  Future<void> ptyResize(BigInt pid, int ptyId, int rows, int cols);

  Future<List<WebShellTranscriptRecord>> ptyTranscript(BigInt pid, int ptyId);

  Future<void> ptyClose(BigInt pid, int ptyId);

  void invalidatePid(BigInt pid);

  void disposeAll();
}
