import 'dart:io';

import 'package:path_provider/path_provider.dart';

import 'bootstrap_config.dart';
import 'loader.dart';

Future<PlatformBootstrapConfig> resolvePlatformBootstrapConfig() async {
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

  return PlatformBootstrapConfig(dataDir: dataDir, keyFile: keyFile);
}
