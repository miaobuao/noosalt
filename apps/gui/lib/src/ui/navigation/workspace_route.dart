import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../../../l10n/app_localizations.dart';
import '../../state/workspace_controller.dart';
import '../screens/modals.dart';
import '../screens/onboarding_view.dart';
import '../screens/workspace_shell.dart';

class WorkspaceRoutePath {
  final String? spaceHex;
  final List<DirectoryCrumb> crumbs;
  final String? fileEntryHex;

  const WorkspaceRoutePath({
    this.spaceHex,
    this.crumbs = const [],
    this.fileEntryHex,
  });

  const WorkspaceRoutePath.root()
      : spaceHex = null,
        crumbs = const [],
        fileEntryHex = null;

  @override
  bool operator ==(Object other) {
    return other is WorkspaceRoutePath &&
        other.spaceHex == spaceHex &&
        other.fileEntryHex == fileEntryHex &&
        listEquals(other.crumbs, crumbs);
  }

  @override
  int get hashCode => Object.hash(
        spaceHex,
        fileEntryHex,
        Object.hashAll(crumbs),
      );
}

class WorkspaceRouteInformationParser
    extends RouteInformationParser<WorkspaceRoutePath> {
  const WorkspaceRouteInformationParser();

  @override
  Future<WorkspaceRoutePath> parseRouteInformation(
    RouteInformation routeInformation,
  ) {
    final segs = routeInformation.uri.pathSegments;
    if (segs.length >= 2 && segs[0] == 'spaces' && segs[1].isNotEmpty) {
      final crumbs = <DirectoryCrumb>[];
      final rawDir = routeInformation.uri.queryParameters['dir'];
      if (rawDir != null && rawDir.isNotEmpty) {
        try {
          final decoded = jsonDecode(rawDir);
          if (decoded is List) {
            for (final item in decoded) {
              if (item is List &&
                  item.length == 3 &&
                  item[0] is String &&
                  item[1] is String &&
                  item[2] is String) {
                crumbs.add(
                  DirectoryCrumb(
                    name: item[0] as String,
                    domainHex: item[1] as String,
                    resourceHex: item[2] as String,
                  ),
                );
              }
            }
          }
        } on FormatException {
          crumbs.clear();
        }
      }
      final fileHex = routeInformation.uri.queryParameters['file'];
      return SynchronousFuture(
        WorkspaceRoutePath(
          spaceHex: segs[1],
          crumbs: List<DirectoryCrumb>.unmodifiable(crumbs),
          fileEntryHex:
              (fileHex != null && fileHex.isNotEmpty) ? fileHex : null,
        ),
      );
    }
    return SynchronousFuture(const WorkspaceRoutePath.root());
  }

  @override
  RouteInformation? restoreRouteInformation(WorkspaceRoutePath configuration) {
    final spaceHex = configuration.spaceHex;
    if (spaceHex == null || spaceHex.isEmpty) {
      return RouteInformation(uri: Uri(path: '/'));
    }
    final params = <String, String>{};
    if (configuration.crumbs.isNotEmpty) {
      params['dir'] = jsonEncode([
        for (final c in configuration.crumbs) [c.name, c.domainHex, c.resourceHex],
      ]);
    }
    final fileHex = configuration.fileEntryHex;
    if (fileHex != null && fileHex.isNotEmpty) {
      params['file'] = fileHex;
    }
    return RouteInformation(
      uri: Uri(
        pathSegments: ['spaces', spaceHex],
        queryParameters: params.isEmpty ? null : params,
      ),
    );
  }
}

class WorkspaceRouterDelegate extends RouterDelegate<WorkspaceRoutePath>
    with ChangeNotifier, PopNavigatorRouterDelegateMixin<WorkspaceRoutePath> {
  final WorkspaceController controller;
  final FileImportHandler? onImportFiles;

  @override
  final GlobalKey<NavigatorState> navigatorKey = GlobalKey<NavigatorState>();
  bool _confirmingDiscard = false;

  WorkspaceRouterDelegate({
    required this.controller,
    this.onImportFiles,
  }) {
    controller.addListener(notifyListeners);
  }

  @override
  void dispose() {
    controller.removeListener(notifyListeners);
    super.dispose();
  }

  Future<bool> _confirmDiscardIfNeeded() async {
    if (!controller.hasUnsavedEdits) {
      return true;
    }
    if (_confirmingDiscard) {
      return false;
    }
    final ctx = navigatorKey.currentContext;
    if (ctx == null || !ctx.mounted) {
      return false;
    }
    _confirmingDiscard = true;
    try {
      final l10n = AppLocalizations.of(ctx)!;
      final name = controller.selectedEntry?.name ?? '';
      return await showConfirmDialog(
        ctx,
        title: l10n.discardChangesTitle,
        message: l10n.discardChangesBody(name),
        confirmLabel: l10n.discard,
        destructive: true,
      );
    } finally {
      _confirmingDiscard = false;
    }
  }

  @override
  WorkspaceRoutePath? get currentConfiguration => controller.currentRoutePath;

  @override
  Future<void> setNewRoutePath(WorkspaceRoutePath configuration) async {
    if (configuration == controller.currentRoutePath) {
      return;
    }
    if (controller.hasUnsavedEdits) {
      final discard = await _confirmDiscardIfNeeded();
      if (!discard) {
        notifyListeners();
        return;
      }
    }
    await controller.applyRoute(configuration);
  }

  @override
  Future<bool> popRoute() async {
    final nav = navigatorKey.currentState;
    if (nav != null && await nav.maybePop()) {
      return true;
    }
    if (controller.hasUnsavedEdits) {
      final discard = await _confirmDiscardIfNeeded();
      if (!discard) {
        return true;
      }
    }
    if (controller.selectedEntry != null) {
      controller.closeOpenedEntry();
      return true;
    }
    if (controller.breadcrumbs.isNotEmpty) {
      await controller.navigateBreadcrumb(controller.breadcrumbs.length - 1);
      return true;
    }
    if (controller.selectedSpace != null) {
      controller.clearSelectedSpace();
      return true;
    }
    return false;
  }

  @override
  Widget build(BuildContext context) {
    return Navigator(
      key: navigatorKey,
      onDidRemovePage: (_) {},
      pages: [
        MaterialPage<void>(
          key: const ValueKey('root_app_page'),
          child: Builder(
            builder: (ctx) {
              final cs = Theme.of(ctx).colorScheme;
              if (controller.initializing) {
                return Scaffold(
                  backgroundColor: cs.surfaceContainer,
                  body: const Center(
                    child: CircularProgressIndicator(),
                  ),
                );
              }
              return AnimatedSwitcher(
                duration: const Duration(milliseconds: 320),
                switchInCurve: Easing.emphasizedDecelerate,
                switchOutCurve: Easing.emphasizedAccelerate,
                child: controller.isOnboarded
                    ? WorkspaceShell(
                        key: const ValueKey('workspace_shell'),
                        controller: controller,
                        onImportFiles: onImportFiles,
                      )
                    : OnboardingView(
                        key: const ValueKey('onboarding_view'),
                        controller: controller,
                      ),
              );
            },
          ),
        ),
      ],
    );
  }
}
