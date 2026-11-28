import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';
import 'dart:ui' as ui;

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
  final double dotSize;
  final Color? cutoutColor;
  final double cutoutWidth;

  const SyncBreathDot({
    super.key,
    required this.active,
    required this.online,
    this.tooltip,
    this.dotSize = 8,
    this.cutoutColor,
    this.cutoutWidth = 0,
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
          final boxSize =
              math.max(16.0, widget.dotSize + widget.cutoutWidth * 2 + 4);
          final coreDot = AnimatedContainer(
            duration: const Duration(milliseconds: 220),
            width: widget.dotSize,
            height: widget.dotSize,
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              color: baseColor,
            ),
          );
          final framedDot = (widget.cutoutColor != null && widget.cutoutWidth > 0)
              ? Container(
                  width: widget.dotSize + widget.cutoutWidth * 2,
                  height: widget.dotSize + widget.cutoutWidth * 2,
                  decoration: BoxDecoration(
                    shape: BoxShape.circle,
                    color: widget.cutoutColor,
                  ),
                  alignment: Alignment.center,
                  child: coreDot,
                )
              : coreDot;
          return SizedBox(
            width: boxSize,
            height: boxSize,
            child: Stack(
              alignment: Alignment.center,
              children: [
                if (widget.active)
                  Transform.scale(
                    scale: ringScale,
                    child: Container(
                      width: widget.dotSize + 2,
                      height: widget.dotSize + 2,
                      decoration: BoxDecoration(
                        shape: BoxShape.circle,
                        color: baseColor.withValues(alpha: ringOpacity),
                      ),
                    ),
                  ),
                framedDot,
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
    return Semantics(
      container: true,
      child: ConstrainedBox(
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
      ),
    );
  }
}

class IdentityAvatar extends StatelessWidget {
  final double size;
  final String? seedHex;
  final String? label;
  final Uint8List? avatarBytes;
  final bool animated;
  final bool showPresence;
  final bool online;
  final bool syncing;
  final Color? presenceCutoutColor;

  const IdentityAvatar({
    super.key,
    this.size = 32,
    this.seedHex,
    this.label,
    this.avatarBytes,
    this.animated = false,
    this.showPresence = false,
    this.online = false,
    this.syncing = false,
    this.presenceCutoutColor,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final palette = _palette(cs);
    final trimmedLabel = label?.trim() ?? '';
    final hexClean = seedHex?.trim() ?? '';
    final String? initial = trimmedLabel.isNotEmpty
        ? String.fromCharCode(trimmedLabel.runes.first).toUpperCase()
        : (RegExp(r'^[0-9a-fA-F]{2,}').hasMatch(hexClean)
            ? hexClean.substring(0, 2).toUpperCase()
            : null);
    final bool isTwoHex = trimmedLabel.isEmpty && initial != null;
    final fallbackCircle = Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        shape: BoxShape.circle,
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [palette.$1, palette.$2],
        ),
      ),
      alignment: Alignment.center,
      child: initial != null
          ? Text(
              initial,
              style: TextStyle(
                color: palette.$3,
                fontSize: size * (isTwoHex ? 0.36 : 0.44),
                fontWeight: FontWeight.w700,
                letterSpacing: isTwoHex ? -0.3 : null,
                fontFamily: isTwoHex ? kMonoFontFallback.first : null,
                fontFamilyFallback: isTwoHex ? kMonoFontFallback : null,
                height: 1,
              ),
            )
          : Icon(
              Icons.person_rounded,
              size: size * 0.54,
              color: palette.$3,
            ),
    );
    final bytes = avatarBytes;
    final Widget circle = (bytes != null && bytes.isNotEmpty)
        ? ClipOval(
            child: SizedBox(
              width: size,
              height: size,
              child: _IdentityAvatarImage(
                bytes: bytes,
                size: size,
                animated: animated,
                fallback: fallbackCircle,
              ),
            ),
          )
        : fallbackCircle;
    if (!showPresence) {
      return ExcludeSemantics(child: circle);
    }
    final dotSize = (size * 0.28).clamp(8.5, 13.0);
    return ExcludeSemantics(
      child: Stack(
        clipBehavior: Clip.none,
        children: [
          circle,
          Positioned(
            right: -3,
            bottom: -3,
            child: SyncBreathDot(
              key: const ValueKey('avatar_presence_badge'),
              active: syncing,
              online: online,
              dotSize: dotSize,
              cutoutWidth: 2,
              cutoutColor: presenceCutoutColor ?? cs.surfaceContainer,
            ),
          ),
        ],
      ),
    );
  }

  (Color, Color, Color) _palette(ColorScheme cs) {
    final raw = seedHex?.trim() ?? '';
    if (raw.isEmpty) {
      return (cs.primaryContainer, cs.tertiaryContainer, cs.onPrimaryContainer);
    }
    var hash = 0x811c9dc5;
    for (final unit in raw.codeUnits) {
      hash ^= unit;
      hash = (hash * 0x01000193) & 0x7fffffff;
    }
    final isDark = cs.brightness == Brightness.dark;
    return switch (hash % 5) {
      0 => (cs.primaryContainer, cs.tertiaryContainer, cs.onPrimaryContainer),
      1 => (cs.secondaryContainer, cs.primaryContainer, cs.onSecondaryContainer),
      2 => (cs.tertiaryContainer, cs.secondaryContainer, cs.onTertiaryContainer),
      3 => (
          emeraldAccent(cs).withValues(alpha: isDark ? 0.34 : 0.22),
          cs.secondaryContainer,
          cs.onSurface,
        ),
      _ => (
          cs.errorContainer.withValues(alpha: isDark ? 0.72 : 0.86),
          cs.tertiaryContainer,
          cs.onSurface,
        ),
    };
  }
}

class _IdentityAvatarImage extends StatefulWidget {
  final Uint8List bytes;
  final double size;
  final bool animated;
  final Widget fallback;

  const _IdentityAvatarImage({
    required this.bytes,
    required this.size,
    required this.animated,
    required this.fallback,
  });

  @override
  State<_IdentityAvatarImage> createState() => _IdentityAvatarImageState();
}

class _IdentityAvatarImageState extends State<_IdentityAvatarImage> {
  ui.Image? _frozenFrame;
  int _decodeGen = 0;
  bool _lastFrozen = false;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _syncFreezeMode();
  }

  @override
  void didUpdateWidget(covariant _IdentityAvatarImage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.bytes, widget.bytes) ||
        oldWidget.animated != widget.animated) {
      _disposeFrozenFrame();
      _syncFreezeMode(forceDecode: true);
    }
  }

  @override
  void dispose() {
    _decodeGen++;
    _disposeFrozenFrame();
    super.dispose();
  }

  void _disposeFrozenFrame() {
    _frozenFrame?.dispose();
    _frozenFrame = null;
  }

  void _syncFreezeMode({bool forceDecode = false}) {
    final shouldFreeze =
        widget.animated && MediaQuery.disableAnimationsOf(context);
    if (!shouldFreeze) {
      if (_lastFrozen || _frozenFrame != null) {
        _lastFrozen = false;
        _decodeGen++;
        _disposeFrozenFrame();
      }
      return;
    }
    if (!forceDecode && _lastFrozen && _frozenFrame != null) {
      return;
    }
    _lastFrozen = true;
    final gen = ++_decodeGen;
    unawaited(_decodeFirstFrame(widget.bytes, gen));
  }

  Future<void> _decodeFirstFrame(Uint8List bytes, int gen) async {
    ui.Codec? codec;
    try {
      codec = await ui.instantiateImageCodec(bytes);
      final frame = await codec.getNextFrame();
      if (!mounted || gen != _decodeGen) {
        frame.image.dispose();
        return;
      }
      final prev = _frozenFrame;
      setState(() {
        _frozenFrame = frame.image;
      });
      prev?.dispose();
    } catch (_) {
      // Fall back silently to gradient initials.
    } finally {
      codec?.dispose();
    }
  }

  @override
  Widget build(BuildContext context) {
    final shouldFreeze =
        widget.animated && MediaQuery.disableAnimationsOf(context);
    if (shouldFreeze) {
      final img = _frozenFrame;
      if (img == null) {
        return widget.fallback;
      }
      return RawImage(
        image: img,
        width: widget.size,
        height: widget.size,
        fit: BoxFit.cover,
      );
    }
    return Image.memory(
      widget.bytes,
      width: widget.size,
      height: widget.size,
      fit: BoxFit.cover,
      gaplessPlayback: true,
      errorBuilder: (_, _, _) => widget.fallback,
    );
  }
}

class CopyIdentityIconButton extends StatefulWidget {
  final String userHex;
  final bool tonal;
  final double iconSize;
  final String? tooltip;

  const CopyIdentityIconButton({
    super.key,
    required this.userHex,
    this.tonal = false,
    this.iconSize = 18,
    this.tooltip,
  });

  @override
  State<CopyIdentityIconButton> createState() => _CopyIdentityIconButtonState();
}

class _CopyIdentityIconButtonState extends State<CopyIdentityIconButton> {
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
    final emerald = emeraldAccent(cs);
    final tooltipMsg =
        _copied ? l10n.copied : (widget.tooltip ?? l10n.copyIdentityTooltip);
    final icon = AnimatedSwitcher(
      duration: const Duration(milliseconds: 160),
      transitionBuilder: (child, anim) => FadeTransition(
        opacity: anim,
        child: ScaleTransition(scale: anim, child: child),
      ),
      child: Icon(
        _copied ? Icons.check_rounded : Icons.copy_rounded,
        key: ValueKey(_copied ? 'copied' : 'copy'),
        size: widget.iconSize,
        color: _copied ? emerald : null,
      ),
    );
    if (widget.tonal) {
      return IconButton.filledTonal(
        onPressed: _handleCopy,
        tooltip: tooltipMsg,
        style: _copied
            ? IconButton.styleFrom(
                backgroundColor: emerald.withValues(alpha: 0.16),
                foregroundColor: emerald,
              )
            : null,
        icon: icon,
      );
    }
    return IconButton(
      onPressed: _handleCopy,
      tooltip: tooltipMsg,
      visualDensity: VisualDensity.compact,
      icon: icon,
    );
  }
}

class IdentityKeyChip extends StatefulWidget {
  final String userHex;
  final bool compact;
  final bool filled;
  final bool showAvatar;

  const IdentityKeyChip({
    super.key,
    required this.userHex,
    this.compact = false,
    this.filled = true,
    this.showAvatar = true,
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
                    if (widget.showAvatar)
                      IdentityAvatar(
                        size: widget.compact ? 24 : 28,
                        seedHex: widget.userHex,
                      )
                    else
                      Container(
                        width: widget.compact ? 24 : 28,
                        height: widget.compact ? 24 : 28,
                        decoration: BoxDecoration(
                          shape: BoxShape.circle,
                          color: cs.surfaceContainerHigh,
                        ),
                        alignment: Alignment.center,
                        child: Icon(
                          Icons.key_rounded,
                          size: widget.compact ? 14 : 15,
                          color: cs.onSurfaceVariant,
                        ),
                      ),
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

String localizeRole(AppLocalizations l10n, MemberRoleDto? role) {
  return switch (role) {
    MemberRoleDto.owner => l10n.roleOwner,
    MemberRoleDto.manager => l10n.roleManager,
    MemberRoleDto.editor => l10n.roleEditor,
    MemberRoleDto.viewer || null => l10n.roleViewer,
  };
}

String localizeGrantableRole(AppLocalizations l10n, GrantableRoleDto role) {
  return switch (role) {
    GrantableRoleDto.manager => l10n.roleManager,
    GrantableRoleDto.editor => l10n.roleEditor,
    GrantableRoleDto.viewer => l10n.roleViewer,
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
    ClientErrorCodeDto.duplicateAccount => l10n.errDuplicateAccount,
    ClientErrorCodeDto.permissionDenied => l10n.errPermissionDenied,
    ClientErrorCodeDto.keyHostUnavailable => l10n.errKeyHostUnavailable,
    ClientErrorCodeDto.storageBusy => l10n.errStorageBusy,
    ClientErrorCodeDto.storageCorrupt => l10n.errStorageCorrupt,
    ClientErrorCodeDto.storageVersionTooNew => l10n.errStorageVersionTooNew,
    ClientErrorCodeDto.storageError => l10n.errStorageError,
    ClientErrorCodeDto.missingObject => l10n.errMissingObject,
    ClientErrorCodeDto.networkError => l10n.errNetworkError,
    ClientErrorCodeDto.deviceRetired => l10n.errDeviceRetired,
    ClientErrorCodeDto.conflict => l10n.errConflict,
    ClientErrorCodeDto.readOnly => l10n.errReadOnly,
    ClientErrorCodeDto.notADirectory => l10n.errNotADirectory,
    ClientErrorCodeDto.isADirectory => l10n.errIsADirectory,
    ClientErrorCodeDto.sessionInvalidated => l10n.errSessionInvalidated,
    ClientErrorCodeDto.cancelled => l10n.errCancelled,
    ClientErrorCodeDto.unsupported => l10n.errUnsupported,
    ClientErrorCodeDto.wrongPassword => l10n.errWrongPassword,
    ClientErrorCodeDto.unsupportedCardType => l10n.errUnsupportedCardType,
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

class CopyableCodeBox extends StatelessWidget {
  final String label;
  final String code;
  final Key? copyButtonKey;
  final String copyLabel;
  final VoidCallback onCopy;

  const CopyableCodeBox({
    super.key,
    required this.label,
    required this.code,
    this.copyButtonKey,
    required this.copyLabel,
    required this.onCopy,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: cs.surfaceContainer,
        borderRadius: BorderRadius.circular(14),
      ),
      child: Row(
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    color: cs.onSurfaceVariant,
                    fontSize: 11,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 4),
                SelectableText(
                  code,
                  maxLines: 2,
                  style: TextStyle(
                    color: cs.onSurface,
                    fontSize: 12,
                    fontFamily: kMonoFontFallback.first,
                    fontFamilyFallback: kMonoFontFallback,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(width: 10),
          FilledButton.tonal(
            key: copyButtonKey,
            style: FilledButton.styleFrom(
              minimumSize: const Size(64, 36),
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
            ),
            onPressed: onCopy,
            child: Text(copyLabel),
          ),
        ],
      ),
    );
  }
}

const int _kDecodedIconCacheMaxEntries = 128;

final LinkedHashMap<String, ({Uint8List bytes, bool isSvg})>
    _decodedIconCache =
    LinkedHashMap<String, ({Uint8List bytes, bool isSvg})>();

({Uint8List bytes, bool isSvg})? _getOrDecodeIconBytes(String url) {
  final cached = _decodedIconCache.remove(url);
  if (cached != null) {
    _decodedIconCache[url] = cached;
    return cached;
  }
  ({Uint8List bytes, bool isSvg})? decoded;
  try {
    if (url.startsWith('data:image/svg+xml;base64,')) {
      decoded = (
        bytes: Uint8List.fromList(
          base64Decode(url.substring('data:image/svg+xml;base64,'.length)),
        ),
        isSvg: true,
      );
    } else {
      const rasterPrefixes = [
        'data:image/png;base64,',
        'data:image/jpeg;base64,',
        'data:image/webp;base64,',
      ];
      for (final prefix in rasterPrefixes) {
        if (url.startsWith(prefix)) {
          decoded = (
            bytes: Uint8List.fromList(
              base64Decode(url.substring(prefix.length)),
            ),
            isSvg: false,
          );
          break;
        }
      }
    }
  } catch (_) {
    return null;
  }
  if (decoded == null) {
    return null;
  }
  if (_decodedIconCache.length >= _kDecodedIconCacheMaxEntries) {
    _decodedIconCache.remove(_decodedIconCache.keys.first);
  }
  _decodedIconCache[url] = decoded;
  return decoded;
}

Widget? decodeSafeIconDataUrl(
  String? iconDataUrl, {
  required double size,
  BoxFit fit = BoxFit.cover,
}) {
  final url = iconDataUrl?.trim();
  if (url == null || url.isEmpty) {
    return null;
  }
  final decoded = _getOrDecodeIconBytes(url);
  if (decoded == null) {
    return null;
  }
  if (decoded.isSvg) {
    return SvgPicture.memory(
      decoded.bytes,
      width: size,
      height: size,
      fit: fit,
      excludeFromSemantics: true,
    );
  }
  return Image.memory(
    decoded.bytes,
    width: size,
    height: size,
    fit: fit,
    gaplessPlayback: true,
    excludeFromSemantics: true,
  );
}

const List<List<Color>> _spaceJewelPalettes = [
  [Color(0xFF38BDF8), Color(0xFF3B82F6), Color(0xFF4F46E5)], // Cobalt / Indigo
  [Color(0xFFC084FC), Color(0xFF8B5CF6), Color(0xFFD946EF)], // Violet / Fuchsia
  [Color(0xFF34D399), Color(0xFF10B981), Color(0xFF0D9488)], // Mint / Teal
  [Color(0xFFFB923C), Color(0xFFF43F5E), Color(0xFFE11D48)], // Coral / Crimson
  [Color(0xFFFDE047), Color(0xFFF59E0B), Color(0xFFEA580C)], // Amber / Sunset
  [Color(0xFF67E8F9), Color(0xFF06B6D4), Color(0xFF0284C7)], // Sky / Ocean
  [Color(0xFFA3E635), Color(0xFF22C55E), Color(0xFF059669)], // Lime / Jade
  [Color(0xFFFDA4AF), Color(0xFFEC4899), Color(0xFF9333EA)], // Peach / Plum
];

int _fnv1aHash(String input) {
  var hash = 0x811c9dc5;
  for (final unit in input.codeUnits) {
    hash ^= unit;
    hash = (hash * 0x01000193) & 0x7fffffff;
  }
  return hash;
}

String spaceMonogram(String name) {
  final trimmed = name.trim();
  if (trimmed.isEmpty) {
    return 'S';
  }
  return String.fromCharCode(trimmed.runes.first).toUpperCase();
}

Color spaceAccentColor(String spaceHex) {
  final hash = _fnv1aHash(spaceHex);
  return _spaceJewelPalettes[hash % _spaceJewelPalettes.length][1];
}

class _SpaceEmblemMotifPainter extends CustomPainter {
  final int variant;

  const _SpaceEmblemMotifPainter({required this.variant});

  @override
  void paint(Canvas canvas, Size size) {
    final fillPaint = Paint()
      ..color = Colors.white.withValues(alpha: 0.14)
      ..style = PaintingStyle.fill;
    final strokePaint = Paint()
      ..color = Colors.white.withValues(alpha: 0.18)
      ..style = PaintingStyle.stroke
      ..strokeWidth = math.max(1.2, size.width * 0.045);

    switch (variant % 4) {
      case 0:
        // Orbital rings
        canvas.drawCircle(
          Offset(size.width * 0.84, size.height * 0.84),
          size.width * 0.42,
          strokePaint,
        );
        canvas.drawCircle(
          Offset(size.width * 0.18, size.height * 0.18),
          size.width * 0.20,
          fillPaint,
        );
      case 1:
        // Tilted geometric facet
        canvas.save();
        canvas.translate(size.width * 0.78, size.height * 0.78);
        canvas.rotate(0.48);
        final rect = Rect.fromCenter(
          center: Offset.zero,
          width: size.width * 0.56,
          height: size.height * 0.56,
        );
        canvas.drawRRect(
          RRect.fromRectAndRadius(rect, Radius.circular(size.width * 0.12)),
          fillPaint,
        );
        canvas.restore();
        canvas.drawCircle(
          Offset(size.width * 0.24, size.height * 0.22),
          size.width * 0.12,
          strokePaint,
        );
      case 2:
        // Constellation bubbles
        canvas.drawCircle(
          Offset(size.width * 0.82, size.height * 0.24),
          size.width * 0.24,
          fillPaint,
        );
        canvas.drawCircle(
          Offset(size.width * 0.20, size.height * 0.82),
          size.width * 0.28,
          fillPaint,
        );
        canvas.drawCircle(
          Offset(size.width * 0.78, size.height * 0.82),
          size.width * 0.10,
          strokePaint,
        );
      default:
        // Diagonal prism ribbons
        canvas.save();
        canvas.translate(size.width * 0.5, size.height * 0.5);
        canvas.rotate(-0.55);
        final bandA = Rect.fromCenter(
          center: Offset(0, size.height * 0.24),
          width: size.width * 1.5,
          height: size.height * 0.22,
        );
        final bandB = Rect.fromCenter(
          center: Offset(0, -size.height * 0.30),
          width: size.width * 1.5,
          height: size.height * 0.14,
        );
        canvas.drawRect(bandA, fillPaint);
        canvas.drawRect(bandB, fillPaint);
        canvas.restore();
    }
  }

  @override
  bool shouldRepaint(covariant _SpaceEmblemMotifPainter oldDelegate) =>
      oldDelegate.variant != variant;
}

class SpaceAvatar extends StatelessWidget {
  final String spaceHex;
  final String name;
  final String? iconDataUrl;
  final bool isPersonal;
  final double size;
  final double? radius;

  static const List<Color> _personalPalette = [
    Color(0xFF6378F6),
    Color(0xFF3E52D9),
    Color(0xFF2836A6),
  ];

  const SpaceAvatar({
    super.key,
    required this.spaceHex,
    required this.name,
    this.iconDataUrl,
    this.isPersonal = false,
    this.size = 40,
    this.radius,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final isDark = cs.brightness == Brightness.dark;
    final effectiveRadius = radius ?? (size * 0.30);
    final trimmedUrl = iconDataUrl?.trim();
    final isSvg =
        trimmedUrl != null && trimmedUrl.startsWith('data:image/svg+xml;base64,');
    final decoded = decodeSafeIconDataUrl(
      trimmedUrl,
      size: isSvg ? size * 0.80 : size,
      fit: isSvg ? BoxFit.contain : BoxFit.cover,
    );

    if (decoded != null) {
      return ExcludeSemantics(
        child: Container(
          width: size,
          height: size,
          decoration: BoxDecoration(
            color:
                isDark ? cs.surfaceContainerHigh : cs.surfaceContainerLowest,
            borderRadius: BorderRadius.circular(effectiveRadius),
            border: Border.all(
              color: cs.outlineVariant.withValues(alpha: 0.55),
            ),
            boxShadow: [
              BoxShadow(
                color: Colors.black.withValues(alpha: isDark ? 0.24 : 0.08),
                blurRadius: 8,
                offset: const Offset(0, 2),
              ),
            ],
          ),
          child: ClipRRect(
            borderRadius: BorderRadius.circular(
              math.max(0.0, effectiveRadius - 1),
            ),
            child: isSvg
                ? Padding(
                    padding: EdgeInsets.all(size * 0.10),
                    child: Center(child: decoded),
                  )
                : decoded,
          ),
        ),
      );
    }

    final hash = _fnv1aHash(spaceHex);
    final palette = isPersonal
        ? _personalPalette
        : _spaceJewelPalettes[hash % _spaceJewelPalettes.length];
    final motifVariant = isPersonal ? 0 : (hash >> 4) % 4;

    return ExcludeSemantics(
      child: Container(
        width: size,
        height: size,
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(effectiveRadius),
          boxShadow: [
            BoxShadow(
              color: Colors.black.withValues(alpha: isDark ? 0.22 : 0.07),
              blurRadius: 2.5,
              offset: const Offset(0, 1),
            ),
          ],
        ),
        child: ClipRRect(
          borderRadius: BorderRadius.circular(effectiveRadius),
          child: Stack(
            fit: StackFit.expand,
            children: [
              DecoratedBox(
                decoration: BoxDecoration(
                  gradient: LinearGradient(
                    begin: Alignment.topLeft,
                    end: Alignment.bottomRight,
                    stops: const [0.0, 0.52, 1.0],
                    colors: palette,
                  ),
                ),
              ),
              DecoratedBox(
                decoration: BoxDecoration(
                  gradient: RadialGradient(
                    center: const Alignment(-0.55, -0.55),
                    radius: 0.95,
                    colors: [
                      Colors.white.withValues(alpha: 0.34),
                      Colors.white.withValues(alpha: 0.0),
                    ],
                  ),
                ),
              ),
              if (!isPersonal)
                CustomPaint(
                  painter: _SpaceEmblemMotifPainter(variant: motifVariant),
                ),
              DecoratedBox(
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(effectiveRadius),
                  border: Border.all(
                    color: Colors.white.withValues(alpha: 0.24),
                    width: 1,
                  ),
                ),
              ),
              Center(
                child: isPersonal
                    ? Icon(
                        Icons.home_rounded,
                        size: size * 0.54,
                        color: Colors.white,
                        shadows: [
                          Shadow(
                            color: Colors.black.withValues(alpha: 0.20),
                            blurRadius: 4,
                            offset: const Offset(0, 1),
                          ),
                        ],
                      )
                    : Text(
                        spaceMonogram(name),
                        style: TextStyle(
                          color: Colors.white,
                          fontSize: size * 0.44,
                          fontWeight: FontWeight.w800,
                          letterSpacing: -0.3,
                          height: 1,
                          shadows: [
                            Shadow(
                              color: Colors.black.withValues(alpha: 0.18),
                              blurRadius: 4,
                              offset: const Offset(0, 1),
                            ),
                          ],
                        ),
                      ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class AppIconBadge extends StatelessWidget {
  final String appId;
  final String? iconDataUrl;
  final String? accent;
  final double size;
  final double? radius;

  const AppIconBadge({
    super.key,
    required this.appId,
    this.iconDataUrl,
    this.accent,
    this.size = 36,
    this.radius,
  });

  static const List<List<Color>> _fallbackPalettes = [
    [Color(0xFF60A5FA), Color(0xFF2563EB)],
    [Color(0xFFFBBF24), Color(0xFFEA580C)],
    [Color(0xFF34D399), Color(0xFF059669)],
    [Color(0xFFA78BFA), Color(0xFF6D28D9)],
    [Color(0xFFFB7185), Color(0xFFE11D48)],
    [Color(0xFF38BDF8), Color(0xFF0284C7)],
  ];

  List<Color> _fallbackColors() {
    final raw = accent?.trim();
    if (raw != null && RegExp(r'^#[0-9a-fA-F]{6}$').hasMatch(raw)) {
      final rgb = int.parse(raw.substring(1), radix: 16);
      final base = Color(0xFF000000 | rgb);
      final lighter = Color.lerp(base, const Color(0xFFFFFFFF), 0.24) ?? base;
      return [lighter, base];
    }
    var hash = 0;
    for (var i = 0; i < appId.length; i++) {
      hash = (hash * 31 + appId.codeUnitAt(i)) & 0x7fffffff;
    }
    return _fallbackPalettes[hash % _fallbackPalettes.length];
  }

  Widget? _decodeIconWidget() => decodeSafeIconDataUrl(
        iconDataUrl,
        size: size,
        fit: BoxFit.cover,
      );

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final effectiveRadius = radius ?? (size * 0.25);
    final decoded = _decodeIconWidget();
    final colors = _fallbackColors();
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(effectiveRadius),
        gradient: decoded == null
            ? LinearGradient(
                begin: Alignment.topLeft,
                end: Alignment.bottomRight,
                colors: colors,
              )
            : null,
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: isDark ? 0.36 : 0.12),
            blurRadius: 8,
            offset: const Offset(0, 2),
          ),
        ],
      ),
      child: ClipRRect(
        borderRadius: BorderRadius.circular(effectiveRadius),
        child: Stack(
          fit: StackFit.expand,
          children: [
            decoded ??
                Center(
                  child: Icon(
                    Icons.apps_rounded,
                    size: size * 0.56,
                    color: Colors.white,
                  ),
                ),
            IgnorePointer(
              child: DecoratedBox(
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(effectiveRadius),
                  border: Border.all(
                    color: isDark
                        ? Colors.white.withValues(alpha: 0.13)
                        : Colors.black.withValues(alpha: 0.09),
                    width: 0.75,
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
