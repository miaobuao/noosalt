import 'package:flutter/material.dart';

import '../../../../l10n/app_localizations.dart';
import '../../../rust/api/dto.dart';
import '../../theme/app_theme.dart';

Future<AppMountSpecDto?> showDynamicMountGrantModal(
  BuildContext context, {
  required String appName,
  required String mountPoint,
  required String spaceSubpath,
  required bool writable,
}) {
  return showDialog<AppMountSpecDto>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => _DynamicMountGrantDialog(
      appName: appName,
      mountPoint: mountPoint,
      spaceSubpath: spaceSubpath,
      writable: writable,
    ),
  );
}

class _DynamicMountGrantDialog extends StatefulWidget {
  final String appName;
  final String mountPoint;
  final String spaceSubpath;
  final bool writable;

  const _DynamicMountGrantDialog({
    required this.appName,
    required this.mountPoint,
    required this.spaceSubpath,
    required this.writable,
  });

  @override
  State<_DynamicMountGrantDialog> createState() =>
      _DynamicMountGrantDialogState();
}

class _DynamicMountGrantDialogState extends State<_DynamicMountGrantDialog> {
  late final TextEditingController _mountController;
  late final TextEditingController _subpathController;
  late bool _writable;
  bool _showAdvanced = false;

  @override
  void initState() {
    super.initState();
    _mountController = TextEditingController(text: widget.mountPoint);
    _subpathController = TextEditingController(text: widget.spaceSubpath);
    _writable = widget.writable;
  }

  @override
  void dispose() {
    _mountController.dispose();
    _subpathController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    return Dialog(
      key: const ValueKey('mount_grant_dialog'),
      insetPadding: const EdgeInsets.all(20),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 440),
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    Container(
                      width: 36,
                      height: 36,
                      decoration: BoxDecoration(
                        color: cs.primaryContainer,
                        borderRadius: BorderRadius.circular(11),
                      ),
                      alignment: Alignment.center,
                      child: Icon(
                        Icons.folder_shared_outlined,
                        size: 20,
                        color: cs.onPrimaryContainer,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Text(
                        l10n.grantMountTitle,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          color: cs.onSurface,
                          fontSize: 18,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 14),
                Text(
                  '${widget.appName} — ${l10n.grantMountBody}',
                  style: TextStyle(
                    color: cs.onSurfaceVariant,
                    fontSize: 13.5,
                    height: 1.45,
                  ),
                ),
                const SizedBox(height: 14),
                Text(
                  l10n.spaceSubpathLabel,
                  style: TextStyle(
                    color: cs.onSurfaceVariant,
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 6),
                TextField(
                  controller: _subpathController,
                  decoration: const InputDecoration(
                    hintText: '/',
                  ),
                  style: TextStyle(
                    color: cs.onSurface,
                    fontSize: 13.5,
                    fontFamily: kMonoFontFallback.first,
                    fontFamilyFallback: kMonoFontFallback,
                  ),
                ),
                const SizedBox(height: 10),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  value: _writable,
                  onChanged: (v) => setState(() => _writable = v),
                  title: Text(
                    l10n.allowWriteLabel,
                    style: TextStyle(
                      color: cs.onSurface,
                      fontSize: 14,
                    ),
                  ),
                ),
                const SizedBox(height: 4),
                InkWell(
                  borderRadius: BorderRadius.circular(12),
                  onTap: () => setState(() => _showAdvanced = !_showAdvanced),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 2,
                      vertical: 6,
                    ),
                    child: Row(
                      children: [
                        Icon(
                          _showAdvanced
                              ? Icons.expand_less_rounded
                              : Icons.expand_more_rounded,
                          size: 18,
                          color: cs.onSurfaceVariant,
                        ),
                        const SizedBox(width: 6),
                        Text(
                          l10n.advancedOptions,
                          style: TextStyle(
                            color: cs.onSurfaceVariant,
                            fontSize: 12.5,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
                if (_showAdvanced) ...[
                  const SizedBox(height: 8),
                  Text(
                    l10n.mountPointLabel,
                    style: TextStyle(
                      color: cs.onSurfaceVariant,
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 6),
                  TextField(
                    controller: _mountController,
                    decoration: const InputDecoration(
                      hintText: '/space/shared',
                    ),
                    style: TextStyle(
                      color: cs.onSurface,
                      fontSize: 13.5,
                      fontFamily: kMonoFontFallback.first,
                      fontFamilyFallback: kMonoFontFallback,
                    ),
                  ),
                ],
                const SizedBox(height: 18),
                OverflowBar(
                  alignment: MainAxisAlignment.end,
                  overflowAlignment: OverflowBarAlignment.end,
                  spacing: 8,
                  overflowSpacing: 8,
                  children: [
                    TextButton(
                      key: const ValueKey('mount_grant_cancel'),
                      onPressed: () => Navigator.of(context).pop(null),
                      child: Text(l10n.cancel),
                    ),
                    FilledButton(
                      key: const ValueKey('mount_grant_confirm'),
                      onPressed: () => Navigator.of(context).pop(
                        AppMountSpecDto(
                          mountPoint: _mountController.text.trim(),
                          spaceSubpath: _subpathController.text.trim(),
                          writable: _writable,
                        ),
                      ),
                      child: Text(l10n.grantAccess),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
