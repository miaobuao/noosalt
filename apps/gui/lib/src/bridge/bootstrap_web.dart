import '../state/workspace_controller.dart';
import 'gateway.dart';
import 'loader.dart';

Future<WorkspaceController> createDefaultController() async {
  await ensureBridgeInitialized();

  final rawProfile = Uri.base.queryParameters['profile'] ?? '';
  final sanitized = rawProfile.replaceAll(RegExp(r'[^a-zA-Z0-9_-]'), '');
  final profile = sanitized.isEmpty ? 'default' : sanitized;

  return WorkspaceController(
    gateway: const FrbClientGateway(),
    dataDir: 'web-$profile',
  );
}
