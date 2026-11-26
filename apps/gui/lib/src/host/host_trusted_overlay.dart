import 'package:flutter/material.dart';

import '../../../l10n/app_localizations.dart';

/// Thin trusted host overlay stacked physically above the compositor stage.
///
/// Responsible strictly for trusted system rescue controls (Safe Mode banner).
/// Contains ZERO Space sidebar, ZERO business app top bar, and ZERO app-specific drawers.
class HostTrustedOverlay extends StatelessWidget {
  final bool safeMode;
  final VoidCallback onExitSafeMode;

  const HostTrustedOverlay({
    super.key,
    required this.safeMode,
    required this.onExitSafeMode,
  });

  @override
  Widget build(BuildContext context) {
    if (!safeMode) {
      return const SizedBox.shrink();
    }
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    return Align(
      alignment: Alignment.topCenter,
      child: SafeArea(
        bottom: false,
        child: Material(
          key: const ValueKey('session_safe_mode_banner'),
          color: cs.tertiaryContainer,
          elevation: 2,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
            child: Row(
              children: [
                Icon(
                  Icons.shield_outlined,
                  size: 17,
                  color: cs.onTertiaryContainer,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    l10n.safeModeBanner,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      color: cs.onTertiaryContainer,
                      fontSize: 12.5,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
                TextButton(
                  key: const ValueKey('exit_session_safe_mode_button'),
                  style: TextButton.styleFrom(
                    foregroundColor: cs.onTertiaryContainer,
                    minimumSize: const Size(0, 30),
                    padding: const EdgeInsets.symmetric(horizontal: 10),
                  ),
                  onPressed: onExitSafeMode,
                  child: Text(l10n.exitSafeMode),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
