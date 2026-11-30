import 'package:flutter/material.dart';

import '../state/workspace_controller.dart';
import '../state/workspace_route.dart';
import '../ui/screens/file_import.dart';
import '../ui/screens/onboarding_view.dart';
import 'session_root.dart';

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
                    ? SessionRoot(
                        key: ValueKey(
                          'session_root_${controller.activeAccountId ?? 'default'}',
                        ),
                        controller: controller,
                        onImportFiles: onImportFiles,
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
