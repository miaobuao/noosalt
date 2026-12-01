import '../rust/api/dto.dart' show LaunchTypeDto, UnitKindDto;

enum PackageInstallStatusDto { notInstalled, installed, updateAvailable }

enum UnitActivationDto { manual, onDemand }

class FileHandlerDto {
  final String id;
  final List<String> actions;
  final List<String> mimeTypes;
  final List<String> extensions;

  const FileHandlerDto({
    required this.id,
    required this.actions,
    required this.mimeTypes,
    required this.extensions,
  });
}

class ServiceSpecDto {
  final String id;
  final String entry;
  final List<String> triggers;

  const ServiceSpecDto({
    required this.id,
    required this.entry,
    required this.triggers,
  });
}

class UnitSummaryDto {
  final String id;
  final UnitKindDto kind;
  final UnitActivationDto activation;
  final LaunchTypeDto launchType;
  final bool exported;
  final List<String> provides;

  const UnitSummaryDto({
    required this.id,
    required this.kind,
    required this.activation,
    required this.launchType,
    required this.exported,
    required this.provides,
  });
}

class PackageSummaryDto {
  final String appId;
  final String? sourceSpaceHex;
  final Map<String, String> name;
  final String version;
  final String entry;
  final String? iconDataUrl;
  final Map<String, String>? description;
  final bool uiKit;
  final LaunchTypeDto launchType;
  final String sourcePath;
  final PackageInstallStatusDto installStatus;
  final String? installedHashHex;
  final String? sourceHashHex;
  final String? permissionSetHashHex;
  final List<String> httpHosts;
  final List<String> requestedCapabilities;
  final List<String> approvedCapabilities;
  final Map<String, Map<String, String>> capabilityReasons;
  final List<FileHandlerDto> fileHandlers;
  final List<ServiceSpecDto> services;
  final List<String> provides;
  final List<UnitSummaryDto> units;

  const PackageSummaryDto({
    required this.appId,
    this.sourceSpaceHex,
    required this.name,
    required this.version,
    required this.entry,
    this.iconDataUrl,
    this.description,
    required this.uiKit,
    required this.launchType,
    required this.sourcePath,
    required this.installStatus,
    this.installedHashHex,
    this.sourceHashHex,
    this.permissionSetHashHex,
    required this.httpHosts,
    required this.requestedCapabilities,
    required this.approvedCapabilities,
    required this.capabilityReasons,
    required this.fileHandlers,
    required this.services,
    required this.provides,
    required this.units,
  });
}
