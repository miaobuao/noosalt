import '../bridge/bootstrap.dart';
import '../bridge/gateway.dart';
import '../state/workspace_controller.dart';

Future<WorkspaceController> createDefaultController() async {
  final config = await resolvePlatformBootstrapConfig();
  return WorkspaceController(
    gateway: const FrbClientGateway(),
    dataDir: config.dataDir,
    keyFile: config.keyFile,
  );
}
