/// Pure platform-resolved storage paths returned after initializing the Rust bridge.
class PlatformBootstrapConfig {
  final String dataDir;
  final String? keyFile;

  const PlatformBootstrapConfig({
    required this.dataDir,
    this.keyFile,
  });
}
