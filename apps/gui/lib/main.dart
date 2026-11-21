import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';

import 'l10n/app_localizations.dart';
import 'src/bridge/bootstrap.dart';
import 'src/state/workspace_controller.dart';
import 'src/ui/navigation/workspace_route.dart';
import 'src/ui/screens/modals.dart';
import 'src/ui/screens/workspace_shell.dart';
import 'src/ui/theme/app_theme.dart';
import 'src/ui/widgets/workspace_primitives.dart';

final ThemeData _lightTheme = buildExpressiveTheme(Brightness.light);
final ThemeData _darkTheme = buildExpressiveTheme(Brightness.dark);

Locale _resolveLocale(
  List<Locale>? locales,
  Iterable<Locale> supportedLocales, {
  Locale? override,
}) {
  if (override != null) {
    return override;
  }
  for (final loc in locales ?? const <Locale>[]) {
    final code = loc.languageCode.toLowerCase();
    if (code.startsWith('zh')) {
      return const Locale('zh');
    }
    if (code.startsWith('en')) {
      return const Locale('en');
    }
  }
  return const Locale('en');
}

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const NoosaltApp());
}

class NoosaltApp extends StatefulWidget {
  final FileImportHandler? onImportFiles;
  final SpaceIconPicker? onPickSpaceIcon;

  const NoosaltApp({
    super.key,
    this.onImportFiles,
    this.onPickSpaceIcon,
  });

  @override
  State<NoosaltApp> createState() => _NoosaltAppState();
}

class _NoosaltAppState extends State<NoosaltApp> with WidgetsBindingObserver {
  WorkspaceController? _controller;
  bool _starting = true;
  Object? _startupError;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    unawaited(_start());
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _controller?.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.detached) {
      _controller?.dispose();
      _controller = null;
    }
  }

  Future<void> _start() async {
    setState(() {
      _starting = true;
      _startupError = null;
    });
    try {
      final ctrl = await createDefaultController();
      if (!mounted) {
        ctrl.dispose();
        return;
      }
      _controller = ctrl;
      unawaited(ctrl.bootstrap());
      setState(() {
        _starting = false;
      });
    } catch (e) {
      if (!mounted) {
        return;
      }
      setState(() {
        _starting = false;
        _startupError = e;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = _controller;
    if (ctrl != null) {
      return ClientGuiApp(
        controller: ctrl,
        onImportFiles: widget.onImportFiles,
        onPickSpaceIcon: widget.onPickSpaceIcon,
      );
    }
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      localeListResolutionCallback: (locales, supported) =>
          _resolveLocale(locales, supported),
      localizationsDelegates: const [
        AppLocalizations.delegate,
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      supportedLocales: AppLocalizations.supportedLocales,
      onGenerateTitle: (ctx) => AppLocalizations.of(ctx)!.appTitle,
      theme: _lightTheme,
      darkTheme: _darkTheme,
      themeMode: ThemeMode.system,
      home: _StartupStage(
        starting: _starting,
        error: _startupError,
        onRetry: _start,
      ),
    );
  }
}

class _StartupStage extends StatelessWidget {
  final bool starting;
  final Object? error;
  final VoidCallback onRetry;

  const _StartupStage({
    required this.starting,
    required this.error,
    required this.onRetry,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    return Scaffold(
      backgroundColor: cs.surfaceContainer,
      body: Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 360),
            child: starting
                ? const Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      BrandLogo(size: 56),
                      SizedBox(height: 20),
                      CircularProgressIndicator(),
                    ],
                  )
                : Material(
                    color: cs.surface,
                    borderRadius: BorderRadius.circular(28),
                    child: Padding(
                      padding: const EdgeInsets.all(24),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Icon(
                            Icons.error_outline_rounded,
                            size: 36,
                            color: cs.error,
                          ),
                          const SizedBox(height: 12),
                          Text(
                            l10n.startupFailed,
                            textAlign: TextAlign.center,
                            style: TextStyle(
                              color: cs.onSurface,
                              fontSize: 15,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          const SizedBox(height: 18),
                          FilledButton.icon(
                            onPressed: onRetry,
                            icon: const Icon(Icons.refresh_rounded, size: 18),
                            label: Text(l10n.retry),
                          ),
                        ],
                      ),
                    ),
                  ),
          ),
        ),
      ),
    );
  }
}

class ClientGuiApp extends StatefulWidget {
  final WorkspaceController controller;
  final FileImportHandler? onImportFiles;
  final SpaceIconPicker? onPickSpaceIcon;

  const ClientGuiApp({
    super.key,
    required this.controller,
    this.onImportFiles,
    this.onPickSpaceIcon,
  });

  @override
  State<ClientGuiApp> createState() => _ClientGuiAppState();
}

class _ClientGuiAppState extends State<ClientGuiApp> {
  static const _routeParser = WorkspaceRouteInformationParser();
  late PlatformRouteInformationProvider _routeProvider;
  late WorkspaceRouterDelegate _routerDelegate;

  @override
  void initState() {
    super.initState();
    _routeProvider = PlatformRouteInformationProvider(
      initialRouteInformation: RouteInformation(
        uri: Uri.parse(
          WidgetsBinding.instance.platformDispatcher.defaultRouteName,
        ),
      ),
    );
    _routerDelegate = WorkspaceRouterDelegate(
      controller: widget.controller,
      onImportFiles: widget.onImportFiles,
      onPickSpaceIcon: widget.onPickSpaceIcon,
    );
  }

  @override
  void didUpdateWidget(covariant ClientGuiApp oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != widget.controller ||
        oldWidget.onImportFiles != widget.onImportFiles ||
        oldWidget.onPickSpaceIcon != widget.onPickSpaceIcon) {
      _routerDelegate.dispose();
      _routerDelegate = WorkspaceRouterDelegate(
        controller: widget.controller,
        onImportFiles: widget.onImportFiles,
        onPickSpaceIcon: widget.onPickSpaceIcon,
      );
    }
  }

  @override
  void dispose() {
    _routeProvider.dispose();
    _routerDelegate.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: widget.controller,
      builder: (context, _) {
        final ctrl = widget.controller;
        if (!ctrl.initializing && ctrl.nodeId == null && ctrl.hasError) {
          return MaterialApp(
            debugShowCheckedModeBanner: false,
            locale: ctrl.effectiveLocale,
            localeListResolutionCallback: (locales, supported) =>
                _resolveLocale(locales, supported, override: ctrl.effectiveLocale),
            localizationsDelegates: const [
              AppLocalizations.delegate,
              GlobalMaterialLocalizations.delegate,
              GlobalWidgetsLocalizations.delegate,
              GlobalCupertinoLocalizations.delegate,
            ],
            supportedLocales: AppLocalizations.supportedLocales,
            onGenerateTitle: (ctx) => AppLocalizations.of(ctx)!.appTitle,
            theme: _lightTheme,
            darkTheme: _darkTheme,
            themeMode: ctrl.themeMode,
            home: Builder(
              builder: (ctx) {
                final cs = Theme.of(ctx).colorScheme;
                final l10n = AppLocalizations.of(ctx)!;
                return Scaffold(
                  backgroundColor: cs.surfaceContainer,
                  body: Center(
                    child: Padding(
                      padding: const EdgeInsets.all(24),
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(maxWidth: 380),
                        child: Material(
                          color: cs.surface,
                          borderRadius: BorderRadius.circular(28),
                          child: Padding(
                            padding: const EdgeInsets.all(24),
                            child: Column(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                Icon(
                                  Icons.error_outline_rounded,
                                  size: 36,
                                  color: cs.error,
                                ),
                                const SizedBox(height: 12),
                                Text(
                                  localizeClientError(
                                    l10n,
                                    ctrl.errorCode,
                                    ctrl.errorDetail,
                                  ),
                                  textAlign: TextAlign.center,
                                  style: TextStyle(
                                    color: cs.onSurface,
                                    fontSize: 15,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                const SizedBox(height: 18),
                                Wrap(
                                  spacing: 10,
                                  runSpacing: 10,
                                  alignment: WrapAlignment.center,
                                  children: [
                                    FilledButton.icon(
                                      onPressed: () {
                                        final activeId = ctrl.activeAccountId;
                                        if (activeId != null &&
                                            ctrl.accounts.isNotEmpty) {
                                          unawaited(
                                            ctrl.retryOpenAccount(activeId),
                                          );
                                        } else {
                                          unawaited(ctrl.bootstrap());
                                        }
                                      },
                                      icon: const Icon(
                                        Icons.refresh_rounded,
                                        size: 18,
                                      ),
                                      label: Text(l10n.retry),
                                    ),
                                    if (ctrl.hasOtherAccounts)
                                      FilledButton.tonalIcon(
                                        key: const ValueKey(
                                          'error_switch_account_button',
                                        ),
                                        onPressed: () => unawaited(
                                          showAccountSwitcherModal(
                                            ctx,
                                            ctrl,
                                          ),
                                        ),
                                        icon: const Icon(
                                          Icons.switch_account_rounded,
                                          size: 18,
                                        ),
                                        label: Text(l10n.switchAccount),
                                      ),
                                  ],
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                );
              },
            ),
          );
        }
        return MaterialApp.router(
          debugShowCheckedModeBanner: false,
          locale: ctrl.effectiveLocale,
          localeListResolutionCallback: (locales, supported) =>
              _resolveLocale(locales, supported, override: ctrl.effectiveLocale),
          localizationsDelegates: const [
            AppLocalizations.delegate,
            GlobalMaterialLocalizations.delegate,
            GlobalWidgetsLocalizations.delegate,
            GlobalCupertinoLocalizations.delegate,
          ],
          supportedLocales: AppLocalizations.supportedLocales,
          onGenerateTitle: (ctx) => AppLocalizations.of(ctx)!.appTitle,
          theme: _lightTheme,
          darkTheme: _darkTheme,
          themeMode: ctrl.themeMode,
          routeInformationParser: _routeParser,
          routeInformationProvider: _routeProvider,
          routerDelegate: _routerDelegate,
        );
      },
    );
  }
}
