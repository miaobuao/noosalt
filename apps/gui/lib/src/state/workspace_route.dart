import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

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
