import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_svg/flutter_svg.dart';

import '../../../l10n/app_localizations.dart';
import '../../rust/api/dto.dart';
import '../theme/app_theme.dart';
import '../utils/clipboard_helper.dart';

const String kBrandLogoAsset = 'assets/brand/logo.svg';

class BrandLogo extends StatelessWidget {
  final double size;

  const BrandLogo({
    super.key,
    this.size = 28,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final isDark = cs.brightness == Brightness.dark;
    return SvgPicture.asset(
      kBrandLogoAsset,
      width: size,
      height: size,
      excludeFromSemantics: true,
      colorFilter: isDark
          ? const ColorFilter.mode(Color(0xFF759BFF), BlendMode.srcIn)
          : null,
    );
  }
}

class PaneHeaderBar extends StatelessWidget {
  final Widget child;
  final bool showDivider;
  final EdgeInsetsGeometry padding;

  const PaneHeaderBar({
    super.key,
    required this.child,
    this.showDivider = true,
    this.padding = const EdgeInsets.symmetric(horizontal: 16),
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Container(
      constraints: const BoxConstraints(minHeight: kPaneHeaderHeight),
      padding: padding,
      decoration: BoxDecoration(
        border: showDivider
            ? Border(
                bottom: BorderSide(
                  color: cs.outlineVariant.withValues(alpha: 0.45),
                  width: 1,
                ),
              )
            : null,
      ),
      alignment: Alignment.centerLeft,
      child: child,
    );
  }
}

class SyncBreathDot extends StatefulWidget {
  final bool active;
  final bool online;
  final String? tooltip;

  const SyncBreathDot({
    super.key,
    required this.active,
    required this.online,
    this.tooltip,
  });

  @override
  State<SyncBreathDot> createState() => _SyncBreathDotState();
}

class _SyncBreathDotState extends State<SyncBreathDot>
    with SingleTickerProviderStateMixin {
  late final AnimationController _controller;

  @override
  void initState() {
    super.initState();
    _controller = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 950),
    );
    if (widget.active) {
      unawaited(_controller.repeat(reverse: true));
    }
  }

  @override
  void didUpdateWidget(covariant SyncBreathDot oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.active == oldWidget.active) {
      return;
    }
    if (widget.active) {
      unawaited(_controller.repeat(reverse: true));
    } else {
      _controller.stop();
      _controller.reset();
    }
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final baseColor = widget.active
        ? cs.primary
        : widget.online
            ? emeraldAccent(cs)
            : cs.outline;
    final dot = ExcludeSemantics(
      child: AnimatedBuilder(
        animation: _controller,
        builder: (context, _) {
          final ringScale =
              widget.active ? 1.0 + 0.55 * _controller.value : 1.0;
          final ringOpacity =
              widget.active ? 0.35 * (1.0 - _controller.value) : 0.0;
          return SizedBox(
            width: 16,
            height: 16,
            child: Stack(
              alignment: Alignment.center,
              children: [
                Transform.scale(
                  scale: ringScale,
                  child: Container(
                    width: 10,
                    height: 10,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      color: baseColor.withValues(alpha: ringOpacity),
                    ),
                  ),
                ),
                AnimatedContainer(
                  duration: const Duration(milliseconds: 220),
                  width: 8,
                  height: 8,
                  decoration: BoxDecoration(
                    shape: BoxShape.circle,
                    color: baseColor,
                  ),
                ),
              ],
            ),
          );
        },
      ),
    );
    if (widget.tooltip != null && widget.tooltip!.isNotEmpty) {
      return Tooltip(
        message: widget.tooltip!,
        child: dot,
      );
    }
    return dot;
  }
}

class StatusPill extends StatelessWidget {
  final String label;
  final Color color;
  final bool monospace;

  const StatusPill({
    super.key,
    required this.label,
    required this.color,
    this.monospace = false,
  });

  @override
  Widget build(BuildContext context) {
    return ConstrainedBox(
      constraints: const BoxConstraints(minHeight: 26),
      child: DecoratedBox(
        decoration: ShapeDecoration(
          color: color.withValues(alpha: 0.12),
          shape: const StadiumBorder(),
        ),
        child: Padding(
          padding: const EdgeInsets.symmetric(
            horizontal: 10,
            vertical: 4,
          ),
          child: Center(
            widthFactor: 1,
            heightFactor: 1,
            child: Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                color: color,
                fontSize: 12,
                fontWeight: FontWeight.w600,
                fontFamily: monospace ? kMonoFontFallback.first : null,
                fontFamilyFallback: monospace ? kMonoFontFallback : null,
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class IdentityAvatar extends StatelessWidget {
  final double size;

  const IdentityAvatar({
    super.key,
    this.size = 32,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        shape: BoxShape.circle,
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            cs.primaryContainer,
            cs.tertiaryContainer,
          ],
        ),
      ),
      alignment: Alignment.center,
      child: Icon(
        Icons.person_rounded,
        size: size * 0.54,
        color: cs.onPrimaryContainer,
      ),
    );
  }
}

class IdentityKeyChip extends StatefulWidget {
  final String userHex;
  final bool compact;
  final bool filled;

  const IdentityKeyChip({
    super.key,
    required this.userHex,
    this.compact = false,
    this.filled = true,
  });

  @override
  State<IdentityKeyChip> createState() => _IdentityKeyChipState();
}

class _IdentityKeyChipState extends State<IdentityKeyChip> {
  bool _copied = false;
  Timer? _resetTimer;

  @override
  void dispose() {
    _resetTimer?.cancel();
    super.dispose();
  }

  Future<void> _handleCopy() async {
    await copyTextToClipboard(widget.userHex);
    if (!mounted) {
      return;
    }
    _resetTimer?.cancel();
    setState(() => _copied = true);
    _resetTimer = Timer(const Duration(milliseconds: 1200), () {
      if (mounted) {
        setState(() => _copied = false);
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final label = _copied ? l10n.copied : formatShortHex(widget.userHex);

    return Tooltip(
      message: l10n.copyIdentityTooltip,
      child: Semantics(
        button: true,
        label: '${l10n.copyCode}: ${widget.userHex}',
        child: ConstrainedBox(
          constraints: BoxConstraints(minHeight: widget.compact ? 32 : 36),
          child: Material(
            color: widget.filled
                ? cs.surfaceContainerHighest.withValues(alpha: 0.72)
                : const Color(0x00000000),
            shape: const StadiumBorder(),
            clipBehavior: Clip.antiAlias,
            child: InkWell(
              onTap: _handleCopy,
              child: Padding(
                padding: widget.filled
                    ? EdgeInsets.fromLTRB(
                        widget.compact ? 4 : 5,
                        4,
                        widget.compact ? 10 : 12,
                        4,
                      )
                    : const EdgeInsets.only(right: 4, top: 2, bottom: 2),
                child: Row(
                  children: [
                    IdentityAvatar(size: widget.compact ? 24 : 28),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        label,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          color:
                              _copied ? emeraldAccent(cs) : cs.onSurfaceVariant,
                          fontSize: widget.compact ? 12 : 12.5,
                          fontWeight: FontWeight.w600,
                          fontFamily: _copied ? null : kMonoFontFallback.first,
                          fontFamilyFallback:
                              _copied ? null : kMonoFontFallback,
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Icon(
                      _copied ? Icons.check_rounded : Icons.copy_rounded,
                      size: 14,
                      color: _copied ? emeraldAccent(cs) : cs.onSurfaceVariant,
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

String localizeRole(AppLocalizations l10n, MemberRoleDto role) {
  return switch (role) {
    MemberRoleDto.owner => l10n.roleOwner,
    MemberRoleDto.manager => l10n.roleManager,
    MemberRoleDto.editor => l10n.roleEditor,
    MemberRoleDto.viewer => l10n.roleViewer,
  };
}

String localizeClientError(
  AppLocalizations l10n,
  ClientErrorCodeDto? code,
  String? detail,
) {
  return switch (code) {
    ClientErrorCodeDto.invalidInput => l10n.errInvalidInput,
    ClientErrorCodeDto.notFound => l10n.errNotFound,
    ClientErrorCodeDto.alreadyExists => l10n.errAlreadyExists,
    ClientErrorCodeDto.permissionDenied => l10n.errPermissionDenied,
    ClientErrorCodeDto.keyHostUnavailable => l10n.errKeyHostUnavailable,
    ClientErrorCodeDto.storageBusy => l10n.errStorageBusy,
    ClientErrorCodeDto.storageCorrupt => l10n.errStorageCorrupt,
    ClientErrorCodeDto.storageError => l10n.errStorageError,
    ClientErrorCodeDto.missingObject => l10n.errMissingObject,
    ClientErrorCodeDto.networkError => l10n.errNetworkError,
    ClientErrorCodeDto.deviceRetired => l10n.errDeviceRetired,
    ClientErrorCodeDto.conflict => l10n.errConflict,
    ClientErrorCodeDto.internal => l10n.errInternal,
    null => (detail != null && detail.isNotEmpty) ? l10n.errInternal : '',
  };
}

String formatShortHex(String hex, {int head = 6, int tail = 6}) {
  final clean = hex.trim();
  if (clean.length <= head + tail + 2) {
    return clean;
  }
  return '${clean.substring(0, head)}…${clean.substring(clean.length - tail)}';
}

String formatHexGroups(String hex) {
  final clean = hex.trim();
  if (clean.isEmpty) {
    return '';
  }
  final out = StringBuffer();
  for (var i = 0; i < clean.length; i += 4) {
    if (i > 0) {
      out.write(' ');
    }
    final end = (i + 4 < clean.length) ? i + 4 : clean.length;
    out.write(clean.substring(i, end));
  }
  return out.toString();
}

String buildPairingVerificationSummary({
  required String? deviceHex,
  required String ceremonyHex,
  required String deviceLabel,
  required String ceremonyLabel,
}) {
  final lines = <String>[
    if (deviceHex != null && deviceHex.isNotEmpty)
      '$deviceLabel: ${formatHexGroups(deviceHex)}',
    '$ceremonyLabel: ${formatHexGroups(ceremonyHex)}',
  ];
  return lines.join('\n');
}

class VerificationIdBlock extends StatelessWidget {
  final String? deviceHex;
  final String ceremonyHex;
  final String deviceLabel;
  final String ceremonyLabel;

  const VerificationIdBlock({
    super.key,
    required this.deviceHex,
    required this.ceremonyHex,
    required this.deviceLabel,
    required this.ceremonyLabel,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final monoStyle = TextStyle(
      color: cs.onSurface,
      fontSize: 12,
      fontWeight: FontWeight.w600,
      height: 1.4,
      fontFamily: kMonoFontFallback.first,
      fontFamilyFallback: kMonoFontFallback,
    );
    final labelStyle = TextStyle(
      color: cs.onSurfaceVariant,
      fontSize: 11,
      fontWeight: FontWeight.w600,
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        if (deviceHex != null && deviceHex!.isNotEmpty) ...[
          Text(deviceLabel, style: labelStyle),
          const SizedBox(height: 2),
          SelectableText(
            formatHexGroups(deviceHex!),
            style: monoStyle,
          ),
          const SizedBox(height: 8),
        ],
        Text(ceremonyLabel, style: labelStyle),
        const SizedBox(height: 2),
        SelectableText(
          formatHexGroups(ceremonyHex),
          style: monoStyle,
        ),
      ],
    );
  }
}
