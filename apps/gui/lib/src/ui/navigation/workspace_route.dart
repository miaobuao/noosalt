import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../../state/workspace_controller.dart';
import '../screens/onboarding_view.dart';
import '../screens/workspace_shell.dart';

sealed class WorkspaceRoutePath {
  const WorkspaceRoutePath();

  const factory WorkspaceRoutePath.root() = WorkspaceRootRoute;

  factory WorkspaceRoutePath.space(String spaceHex) = WorkspaceSpaceRoute;

  String? get spaceHex => switch (this) {
    WorkspaceRootRoute() => null,
    WorkspaceSpaceRoute(:final spaceHex) => spaceHex,
  };
}

final class WorkspaceRootRoute extends WorkspaceRoutePath {
  const WorkspaceRootRoute();

  @override
  bool operator ==(Object other) => other is WorkspaceRootRoute;

  @override
  int get hashCode => (WorkspaceRootRoute).hashCode;
}

final class WorkspaceSpaceRoute extends WorkspaceRoutePath {
  @override
  final String spaceHex;

  WorkspaceSpaceRoute(this.spaceHex) : assert(spaceHex.isNotEmpty) {
    if (spaceHex.isEmpty) {
      throw ArgumentError.value(spaceHex, 'spaceHex', 'must not be empty');
    }
  }

  @override
  bool operator ==(Object other) =>
      other is WorkspaceSpaceRoute && other.spaceHex == spaceHex;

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
      return SynchronousFuture(WorkspaceSpaceRoute(segs[1]));
    }
    return SynchronousFuture(const WorkspaceRootRoute());
  }

  @override
  RouteInformation? restoreRouteInformation(WorkspaceRoutePath configuration) {
    return switch (configuration) {
      WorkspaceRootRoute() => RouteInformation(uri: Uri(path: '/')),
      WorkspaceSpaceRoute(:final spaceHex) => RouteInformation(
        uri: Uri(pathSegments: ['spaces', spaceHex]),
      ),
    };
  }
}

class RootModalDepthObserver extends NavigatorObserver {
  final ValueNotifier<int> modalDepth;
  final List<Route<dynamic>> _routes = <Route<dynamic>>[];

  RootModalDepthObserver(this.modalDepth);

  void _sync() {
    final depth = _routes.length > 1 ? _routes.length - 1 : 0;
    if (modalDepth.value != depth) {
      modalDepth.value = depth;
    }
  }

  @override
  void didPush(Route<dynamic> route, Route<dynamic>? previousRoute) {
    _routes.add(route);
    _sync();
  }

  @override
  void didPop(Route<dynamic> route, Route<dynamic>? previousRoute) {
    _routes.remove(route);
    _sync();
  }

  @override
  void didRemove(Route<dynamic> route, Route<dynamic>? previousRoute) {
    _routes.remove(route);
    _sync();
  }

  @override
  void didReplace({Route<dynamic>? newRoute, Route<dynamic>? oldRoute}) {
    if (oldRoute != null) {
      final idx = _routes.indexOf(oldRoute);
      if (idx != -1) {
        if (newRoute != null) {
          _routes[idx] = newRoute;
        } else {
          _routes.removeAt(idx);
        }
      } else if (newRoute != null) {
        _routes.add(newRoute);
      }
    } else if (newRoute != null) {
      _routes.add(newRoute);
    }
    _sync();
  }
}

class WorkspaceRouterDelegate extends RouterDelegate<WorkspaceRoutePath>
    with ChangeNotifier, PopNavigatorRouterDelegateMixin<WorkspaceRoutePath> {
  final WorkspaceController controller;
  final FileImportHandler? onImportFiles;
  final SpaceIconPicker? onPickSpaceIcon;
  late final RootModalDepthObserver _modalObserver = RootModalDepthObserver(
    controller.rootModalDepth,
  );

  @override
  final GlobalKey<NavigatorState> navigatorKey = GlobalKey<NavigatorState>();

  WorkspaceRouterDelegate({
    required this.controller,
    this.onImportFiles,
    this.onPickSpaceIcon,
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
      observers: [_modalObserver],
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
                        key: ValueKey(
                          'workspace_shell_${controller.activeAccountId ?? 'default'}',
                        ),
                        controller: controller,
                        onImportFiles: onImportFiles,
                        onPickSpaceIcon: onPickSpaceIcon,
                      )
                    : OnboardingView(
                        key: ValueKey(
                          'onboarding_view_${controller.activeAccountId ?? 'default'}',
                        ),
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
