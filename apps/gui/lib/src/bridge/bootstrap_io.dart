import 'dart:io';

import 'package:path_provider/path_provider.dart';

import '../state/workspace_controller.dart';
import 'gateway.dart';
import 'loader.dart';

Future<WorkspaceController> createDefaultController() async {
  await ensureBridgeInitialized();

  final envDir = Platform.environment['CLIENT_DATA_DIR'];
  final String dataDir;
  if (envDir != null && envDir.isNotEmpty) {
    dataDir = envDir;
  } else {
    final support = await getApplicationSupportDirectory();
    dataDir = '${support.path}/client-node';
  }
  await Directory(dataDir).create(recursive: true);

  final envKeyFile = Platform.environment['CLIENT_KEY_FILE'];
  final String? keyFile =
      (envKeyFile != null && envKeyFile.isNotEmpty) ? envKeyFile : null;

  return WorkspaceController(
    gateway: const FrbClientGateway(),
    dataDir: dataDir,
    keyFile: keyFile,
  );
}
