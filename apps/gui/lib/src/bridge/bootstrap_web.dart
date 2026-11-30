import 'bootstrap_config.dart';
import 'loader.dart';

Future<PlatformBootstrapConfig> resolvePlatformBootstrapConfig() async {
  await ensureBridgeInitialized();

  final rawProfile = Uri.base.queryParameters['profile'] ?? '';
  final sanitized = rawProfile.replaceAll(RegExp(r'[^a-zA-Z0-9_-]'), '');
  final profile = sanitized.isEmpty ? 'default' : sanitized;

  return PlatformBootstrapConfig(dataDir: 'web-$profile');
}
