import 'dart:typed_data';

/// Pure host-to-compositor boundary file bundle entry (zero FRB imports).
class HostAppBundleFile {
  final String path;
  final String mime;
  final Uint8List bytes;

  const HostAppBundleFile({
    required this.path,
    required this.mime,
    required this.bytes,
  });
}

/// Pure host-to-compositor boundary representation of a launched guest process.
class HostLaunchedProcess {
  final int pid;
  final int? ppid;
  final String appId;
  final String? sourceSpaceHex;
  final String personalSpaceHex;
  final Map<String, String> name;
  final String? iconDataUrl;
  final bool uiKit;
  final String launchType;
  final String treeHashHex;
  final String entryPath;
  final String entryHtml;
  final List<HostAppBundleFile> appFiles;
  final List<Map<String, Object?>> mounts;
  final List<String> capabilities;
  final List<String> httpHosts;

  const HostLaunchedProcess({
    required this.pid,
    required this.ppid,
    required this.appId,
    required this.sourceSpaceHex,
    required this.personalSpaceHex,
    required this.name,
    required this.iconDataUrl,
    required this.uiKit,
    required this.launchType,
    required this.treeHashHex,
    required this.entryPath,
    required this.entryHtml,
    required this.appFiles,
    required this.mounts,
    required this.capabilities,
    required this.httpHosts,
  });
}
