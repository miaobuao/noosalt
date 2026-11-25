import 'dart:typed_data';

import '../rust/api/dto.dart';
import 'web_shell_service.dart';

WebShellService createWebShellService() => _StubWebShellService();

class _StubWebShellService implements WebShellService {
  @override
  Future<WebShellExecResult> exec(
    BigInt pid,
    WebShellVfsBridge bridge, {
    String? cwd,
    required String command,
    bool readOnly = false,
  }) => Future.error(
    const WebShellRpcException(
      ClientErrorCodeDto.unsupported,
      'web shell service is only available on web',
    ),
  );

  @override
  Future<WebShellPtyOpenResult> ptyOpen(
    BigInt pid,
    WebShellVfsBridge bridge, {
    String? initialCwd,
    int rows = 24,
    int cols = 80,
  }) => Future.error(
    const WebShellRpcException(
      ClientErrorCodeDto.unsupported,
      'web shell service is only available on web',
    ),
  );

  @override
  Future<WebShellPtyPollResult> ptyWrite(
    BigInt pid,
    int ptyId,
    Uint8List input,
  ) => Future.error(
    const WebShellRpcException(
      ClientErrorCodeDto.unsupported,
      'web shell service is only available on web',
    ),
  );

  @override
  Future<void> ptyResize(BigInt pid, int ptyId, int rows, int cols) =>
      Future.error(
        const WebShellRpcException(
          ClientErrorCodeDto.unsupported,
          'web shell service is only available on web',
        ),
      );

  @override
  Future<List<WebShellTranscriptRecord>> ptyTranscript(BigInt pid, int ptyId) =>
      Future.error(
        const WebShellRpcException(
          ClientErrorCodeDto.unsupported,
          'web shell service is only available on web',
        ),
      );

  @override
  Future<void> ptyClose(BigInt pid, int ptyId) async {}

  @override
  void invalidatePid(BigInt pid) {}

  @override
  void disposeAll() {}
}
