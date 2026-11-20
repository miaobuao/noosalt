import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../../state/workspace_controller.dart';
import '../screens/onboarding_view.dart';
import '../screens/workspace_shell.dart';

class WorkspaceRoutePath {
  final String? spaceHex;

  const WorkspaceRoutePath({this.spaceHex});

  const WorkspaceRoutePath.root() : spaceHex = null;

  @override
  bool operator ==(Object other) {
    return other is WorkspaceRoutePath && other.spaceHex == spaceHex;
  }

  @override
  int get hashCode => spaceHex.hashCode;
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
      return SynchronousFuture(WorkspaceRoutePath(spaceHex: segs[1]));
    }
    return SynchronousFuture(const WorkspaceRoutePath.root());
  }

  @override
  RouteInformation? restoreRouteInformation(WorkspaceRoutePath configuration) {
    final spaceHex = configuration.spaceHex;
    if (spaceHex == null || spaceHex.isEmpty) {
      return RouteInformation(uri: Uri(path: '/'));
    }
    return RouteInformation(
      uri: Uri(pathSegments: ['spaces', spaceHex]),
    );
  }
}

class WorkspaceRouterDelegate extends RouterDelegate<WorkspaceRoutePath>
    with ChangeNotifier, PopNavigatorRouterDelegateMixin<WorkspaceRoutePath> {
  final WorkspaceController controller;
  final FileImportHandler? onImportFiles;

  @override
  final GlobalKey<NavigatorState> navigatorKey = GlobalKey<NavigatorState>();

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

  @override
  WorkspaceRoutePath? get currentConfiguration => controller.currentRoutePath;

  @override
  Future<void> setNewRoutePath(WorkspaceRoutePath configuration) async {
    if (configuration == controller.currentRoutePath) {
      return;
    }
    await controller.applyRoute(configuration);
  }

  @override
  Future<bool> popRoute() async {
    final nav = navigatorKey.currentState;
    if (nav != null && await nav.maybePop()) {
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
