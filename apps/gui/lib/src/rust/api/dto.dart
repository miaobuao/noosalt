// Barrel re-export preserving `import '.../rust/api/dto.dart'` for GUI callers
// after splitting `crates/gui-bridge/src/api/dto/` into domain submodules.
export 'dto/accounts.dart';
export 'dto/common.dart';
export 'dto/runtime.dart';
export 'dto/services.dart';
export 'dto/shell.dart';
export 'dto/space.dart';
export 'dto/storage.dart';
export 'dto/vfs.dart';
