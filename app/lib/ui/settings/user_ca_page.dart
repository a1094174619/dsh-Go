// CA 证书: the private certificates a person handed to the app, so the engine
// trusts a gateway they sign (a model API behind a self-signed certificate).
//
// The files are the whole state: the engine reads them back at every launch
// (`UserCaGuest` in the Kotlin layer writes one bundle into the runtime and
// hands Node `NODE_EXTRA_CA_CERTS`), and deleting one here stops trusting it
// from the next launch. This page never touches the system trust store, which
// Android 11+ only lets the system settings app write.

import 'dart:async';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:path_provider/path_provider.dart';

import '../../l10n/l10n.dart';
import '../../security/user_ca.dart';
import '../common/app_dialog.dart';
import '../common/brief_notice.dart';
import '../shell/page_frame.dart';
import '../theme/app_icons.dart';
import '../theme/theme.dart';
import 'settings_widgets.dart';

class UserCaPage extends StatefulWidget {
  const UserCaPage({super.key});

  @override
  State<UserCaPage> createState() => _UserCaPageState();
}

class _UserCaPageState extends State<UserCaPage> {
  UserCaSnapshot? _snapshot;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    unawaited(_reload());
  }

  /// `filesDir/ca`, the same directory the engine bundle is read from.
  Future<UserCaStore> _store() async =>
      UserCaStore(Directory('${(await getApplicationSupportDirectory()).path}/ca'));

  Future<void> _reload() async {
    UserCaSnapshot snapshot;
    try {
      snapshot = await (await _store()).read();
    } on Exception {
      snapshot = UserCaSnapshot.empty;
    }
    if (!mounted) return;
    setState(() => _snapshot = snapshot);
  }

  Future<void> _import() async {
    final l10n = context.l10n;
    if (!Platform.isAndroid) {
      showBriefNotice(context, l10n.userCaAndroidOnly);
      return;
    }
    setState(() => _busy = true);
    try {
      final picked = await FilePicker.pickFile();
      if (picked == null || !mounted) return;
      final store = await _store();
      final result = await store.import(await picked.readAsBytes(), fileName: picked.name);
      if (!mounted) return;
      showBriefNotice(context, switch (result.result) {
        UserCaImport.added => l10n.userCaAdded(result.added),
        UserCaImport.duplicate => l10n.userCaDuplicate,
        UserCaImport.noCertificate => l10n.userCaNoCertificate,
      });
    } on Exception {
      if (mounted) showBriefNotice(context, l10n.userCaNoCertificate);
    } finally {
      if (mounted) {
        setState(() => _busy = false);
        unawaited(_reload());
      }
    }
  }

  Future<void> _remove(UserCaCertificate cert) async {
    final l10n = context.l10n;
    final confirmed = await _confirm(context, l10n.userCaRemoveConfirmTitle, l10n.userCaRemoveConfirmBody);
    if (!confirmed) return;
    try {
      await (await _store()).remove(cert);
    } on Exception {
      // The list below reports what the directory actually holds.
    }
    await _reload();
  }

  Future<void> _clear() async {
    final l10n = context.l10n;
    final confirmed = await _confirm(context, l10n.userCaRemoveConfirmTitle, l10n.userCaRemoveConfirmBody);
    if (!confirmed) return;
    try {
      await (await _store()).clear();
    } on Exception {
      // Same: the next read tells the truth.
    }
    await _reload();
  }

  Future<bool> _confirm(BuildContext context, String title, String body) async {
    final l10n = context.l10n;
    final colors = DshColors.of(context);
    final ok = await showAppDialog<bool>(
      context: context,
      builder: (dialog) => AlertDialog(
        title: Text(title),
        content: Text(body),
        actions: [
          TextButton(onPressed: () => Navigator.pop(dialog, false), child: Text(l10n.commonCancel)),
          FilledButton(
            style: FilledButton.styleFrom(backgroundColor: colors.danger, foregroundColor: colors.onDanger),
            onPressed: () => Navigator.pop(dialog, true),
            child: Text(l10n.commonDelete),
          ),
        ],
      ),
    );
    return ok ?? false;
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final colors = DshColors.of(context);
    final snapshot = _snapshot;
    return AppPage.list(
      title: l10n.userCaTitle,
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(20, 0, 20, 4),
          child: Text(
            l10n.userCaIntro,
            style: theme.textTheme.bodySmall?.copyWith(color: colors.textTertiary, height: 1.55),
          ),
        ),
        SettingsSection(
          children: [
            if (snapshot != null && snapshot.certificates.isEmpty)
              SettingsTile(
                icon: AppIcons.redacted,
                title: l10n.userCaEmpty,
                subtitle: l10n.userCaEmptyHint,
                chevron: false,
              ),
            if (snapshot != null)
              for (final cert in snapshot.certificates)
                SettingsTile(
                  icon: AppIcons.redacted,
                  title: cert.title,
                  subtitle: _details(context, cert),
                  trailing: IconButton(
                    tooltip: l10n.userCaRemove,
                    icon: Icon(AppIcons.delete, color: colors.danger),
                    onPressed: () => unawaited(_remove(cert)),
                  ),
                ),
            if (snapshot != null && snapshot.unreadable.isNotEmpty)
              SettingsTile(
                icon: AppIcons.warning,
                title: l10n.userCaUnreadable(snapshot.unreadable.length),
                danger: true,
                chevron: false,
              ),
          ],
        ),
        SettingsSection(
          footer: Text(l10n.userCaRestart),
          children: [
            SettingsTile(
              icon: AppIcons.add,
              title: l10n.userCaImport,
              trailing: _busy
                  ? const SizedBox.square(dimension: 20, child: CircularProgressIndicator(strokeWidth: 2))
                  : null,
              onTap: _busy ? null : () => unawaited(_import()),
            ),
            if ((snapshot?.certificates.length ?? 0) > 1)
              SettingsTile(
                icon: AppIcons.delete,
                title: l10n.userCaRemoveAll,
                danger: true,
                onTap: () => unawaited(_clear()),
              ),
          ],
        ),
      ],
    );
  }

  /// 服务器证书 / CA 根证书 · 有效期 · 签发给谁.
  String _details(BuildContext context, UserCaCertificate cert) {
    final l10n = context.l10n;
    final now = DateTime.now();
    final parts = <String>[
      cert.isCertificateAuthority ? l10n.userCaAuthority : l10n.userCaLeaf,
      if (cert.notAfter != null)
        cert.expiredAt(now)
            ? l10n.userCaExpired(_date(cert.notAfter!))
            : cert.notBefore != null && cert.notYetValidAt(now)
            ? l10n.userCaNotYetValid(_date(cert.notBefore!))
            : l10n.userCaValidUntil(_date(cert.notAfter!)),
      if (cert.dnsNames.isNotEmpty || cert.ipAddresses.isNotEmpty) l10n.userCaNames(cert.names),
    ];
    return parts.join(' · ');
  }

  static String _date(DateTime time) {
    final local = time.toLocal();
    return '${local.year}-${_two(local.month)}-${_two(local.day)}';
  }

  static String _two(int value) => value.toString().padLeft(2, '0');
}
