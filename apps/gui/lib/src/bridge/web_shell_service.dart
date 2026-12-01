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
  final Future<void> Function(String path, VfsWritePolicyDto policy)
  mkdirWithPolicy;
  final Future<void> Function(
    String path,
    List<int> data,
    VfsWritePolicyDto policy,
  )
  writeWithPolicy;
  final Future<void> Function(String path) remove;
  final Future<void> Function(String from, String to) rename;

  const WebShellVfsBridge({
    required this.stat,
    required this.readdir,
    required this.read,
    required this.write,
    required this.mkdir,
    required this.mkdirWithPolicy,
    required this.writeWithPolicy,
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

sealed class WebShellPtyStatus {
  const WebShellPtyStatus();
}

final class WebShellPtyIdle extends WebShellPtyStatus {
  const WebShellPtyIdle();
}

final class WebShellPtyExited extends WebShellPtyStatus {
  final int exitCode;

  const WebShellPtyExited(this.exitCode);
}

class WebShellPtyOpenResult {
  final int ptyId;
  final WebShellPtyStatus status;
  final Uint8List output;

  const WebShellPtyOpenResult({
    required this.ptyId,
    required this.status,
    required this.output,
  });
}

class WebShellPtyPollResult {
  final WebShellPtyStatus status;
  final Uint8List output;

  const WebShellPtyPollResult({
    required this.status,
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
  ClientErrorCodeDto.permissionPromptRequired => 'PermissionPromptRequired',
  ClientErrorCodeDto.resourceExhausted => 'ResourceExhausted',
  ClientErrorCodeDto.timeout => 'Timeout',
  ClientErrorCodeDto.keyHostUnavailable => 'KeyHostUnavailable',
  ClientErrorCodeDto.storageBusy => 'StorageBusy',
  ClientErrorCodeDto.storageCorrupt => 'StorageCorrupt',
  ClientErrorCodeDto.storageVersionTooNew => 'StorageVersionTooNew',
  ClientErrorCodeDto.diskFull => 'DiskFull',
  ClientErrorCodeDto.quotaExceeded => 'QuotaExceeded',
  ClientErrorCodeDto.indeterminateCommit => 'IndeterminateCommit',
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
  ClientErrorCodeDto.wrongPassword => 'WrongPassword',
  ClientErrorCodeDto.unsupportedCardType => 'UnsupportedCardType',
  ClientErrorCodeDto.internal => 'Internal',
};

ClientErrorCodeDto parseClientErrorCodeWire(String? raw) => switch (raw?.trim()) {
  'InvalidInput' => ClientErrorCodeDto.invalidInput,
  'NotFound' => ClientErrorCodeDto.notFound,
  'AlreadyExists' => ClientErrorCodeDto.alreadyExists,
  'DuplicateAccount' => ClientErrorCodeDto.duplicateAccount,
  'PermissionDenied' => ClientErrorCodeDto.permissionDenied,
  'PermissionPromptRequired' => ClientErrorCodeDto.permissionPromptRequired,
  'ResourceExhausted' => ClientErrorCodeDto.resourceExhausted,
  'Timeout' => ClientErrorCodeDto.timeout,
  'KeyHostUnavailable' => ClientErrorCodeDto.keyHostUnavailable,
  'StorageBusy' => ClientErrorCodeDto.storageBusy,
  'StorageCorrupt' => ClientErrorCodeDto.storageCorrupt,
  'StorageVersionTooNew' => ClientErrorCodeDto.storageVersionTooNew,
  'DiskFull' => ClientErrorCodeDto.diskFull,
  'QuotaExceeded' => ClientErrorCodeDto.quotaExceeded,
  'IndeterminateCommit' => ClientErrorCodeDto.indeterminateCommit,
  'StorageError' => ClientErrorCodeDto.storageError,
  'MissingObject' => ClientErrorCodeDto.missingObject,
  'NetworkError' => ClientErrorCodeDto.networkError,
  'DeviceRetired' => ClientErrorCodeDto.deviceRetired,
  'Conflict' => ClientErrorCodeDto.conflict,
  'ReadOnly' => ClientErrorCodeDto.readOnly,
  'NotADirectory' => ClientErrorCodeDto.notADirectory,
  'IsADirectory' => ClientErrorCodeDto.isADirectory,
  'SessionInvalidated' => ClientErrorCodeDto.sessionInvalidated,
  'Cancelled' => ClientErrorCodeDto.cancelled,
  'Unsupported' => ClientErrorCodeDto.unsupported,
  'WrongPassword' => ClientErrorCodeDto.wrongPassword,
  'UnsupportedCardType' => ClientErrorCodeDto.unsupportedCardType,
  _ => ClientErrorCodeDto.internal,
};

final RegExp _groupWritePolicyHexPattern = RegExp(r'^[0-9a-fA-F]{64}$');
final RegExp _groupWritePolicyWirePattern = RegExp(
  r'^group:([0-9a-fA-F]{64})$',
);

String? vfsWritePolicyWire(VfsWritePolicyDto? policy) {
  if (policy == null) {
    return null;
  }
  if (policy.kind == VfsWritePolicyKindDto.group) {
    final groupId = policy.groupId?.trim();
    if (groupId == null || !_groupWritePolicyHexPattern.hasMatch(groupId)) {
      throw ArgumentError(
        'invalid group writePolicy groupId: ${policy.groupId}',
      );
    }
    return 'group:${groupId.toLowerCase()}';
  }
  if (policy.groupId != null) {
    throw ArgumentError('groupId is only valid for group writePolicy');
  }
  return switch (policy.kind) {
    VfsWritePolicyKindDto.managersOnly => 'managers_only',
    VfsWritePolicyKindDto.authorOnly => 'author_only',
    VfsWritePolicyKindDto.domainEditors => 'domain_editors',
    VfsWritePolicyKindDto.group => throw StateError('unreachable'),
  };
}

VfsWritePolicyDto parseVfsWritePolicy(String raw) {
  final trimmed = raw.trim();
  switch (trimmed) {
    case 'managers_only':
    case 'ManagersOnly':
      return const VfsWritePolicyDto(kind: VfsWritePolicyKindDto.managersOnly);
    case 'author_only':
    case 'AuthorOnly':
      return const VfsWritePolicyDto(kind: VfsWritePolicyKindDto.authorOnly);
    case 'domain_editors':
    case 'DomainEditors':
      return const VfsWritePolicyDto(kind: VfsWritePolicyKindDto.domainEditors);
    default:
      final match = _groupWritePolicyWirePattern.firstMatch(trimmed);
      if (match != null) {
        return VfsWritePolicyDto(
          kind: VfsWritePolicyKindDto.group,
          groupId: match.group(1)!.toLowerCase(),
        );
      }
      throw ArgumentError('invalid writePolicy: $raw');
  }
}

abstract interface class WebShellService {
  factory WebShellService() => impl.createWebShellService();

  Future<WebShellExecResult> exec(
    BigInt pid,
    WebShellVfsBridge bridge, {
    String? cwd,
    required String command,
    bool readOnly = false,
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
