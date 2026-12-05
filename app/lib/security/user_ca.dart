// Certificates a person imported into the app, and the DER reading needed to
// name them. No Flutter here: this file is pure dart:io so it can be reasoned
// about (and tested) without a device.
//
// Why the app keeps its own trust anchors: Android 11+ only lets the system
// store take CA certificates through 设置 → 安全 → 加密与凭据 (and some ROMs
// drop the menu). A person whose gateway is signed by a private CA can hand
// the certificate to the app instead, and only this app trusts it.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

/// One certificate read from a `.pem` file under the user CA directory.
class UserCaCertificate {
  const UserCaCertificate({
    required this.file,
    required this.pem,
    required this.der,
    required this.subject,
    required this.issuer,
    required this.commonName,
    required this.notBefore,
    required this.notAfter,
    required this.isCertificateAuthority,
    required this.dnsNames,
    required this.ipAddresses,
  });

  /// The file it lives in; deleting it stops trusting it.
  final File file;

  /// Its PEM text (one certificate), as handed to [SecurityContext].
  final String pem;

  /// The DER encoding the PEM wraps.
  final Uint8List der;

  /// Subject and issuer as one readable line (`CN=…, O=…`).
  final String subject;
  final String issuer;

  /// The subject's CN, the name most people recognise (SakuraFrp prints
  /// `CN=SakuraFrp Automatic TLS sn.…` here).
  final String? commonName;

  final DateTime? notBefore;
  final DateTime? notAfter;

  /// `basicConstraints: CA:TRUE`. A private gateway certificate is often a
  /// self-signed leaf (`CA:FALSE`) that signs nothing; trusting it still works
  /// for that one server.
  final bool isCertificateAuthority;

  /// Names the certificate is issued for (`subjectAltName`), for the warning
  /// when the gateway is reached by an address it does not name.
  final List<String> dnsNames;
  final List<String> ipAddresses;

  /// What the list shows.
  String get title => commonName ?? (subject.isNotEmpty ? subject : file.uri.pathSegments.last);

  bool expiredAt(DateTime now) => notAfter != null && notAfter!.isBefore(now);

  bool notYetValidAt(DateTime now) => notBefore != null && now.isBefore(notBefore!);

  /// Names every address this certificate covers, in one line.
  String get names => [...dnsNames, ...ipAddresses].join(', ');
}

/// How a certificate file fared when the person imported it.
enum UserCaImport {
  /// Written and now trusted.
  added,

  /// Same certificate already present; the file was not written twice.
  duplicate,

  /// The pick was a private key, a request, or something else without an
  /// X.509 certificate.
  noCertificate,
}

/// The directory of imported certificates: `*.pem`, one certificate each.
class UserCaStore {
  UserCaStore(this.directory);

  final Directory directory;

  /// Every usable certificate, by name. Files that no longer parse stay out
  /// of [certificates] but are listed by [unreadable] so the page can say so.
  Future<UserCaSnapshot> read() async {
    final certs = <UserCaCertificate>[];
    final bad = <File>[];
    if (!await directory.exists()) {
      return UserCaSnapshot(certificates: certs, unreadable: bad);
    }
    final files = await directory
        .list(followLinks: false)
        .where((entity) => entity is File && entity.path.toLowerCase().endsWith('.pem'))
        .cast<File>()
        .toList();
    files.sort((a, b) => a.path.toLowerCase().compareTo(b.path.toLowerCase()));
    for (final file in files) {
      final UserCaCertificate? cert;
      try {
        cert = parsePemCertificate(await file.readAsBytes(), file: file);
      } on Exception {
        bad.add(file);
        continue;
      }
      if (cert == null) {
        bad.add(file);
        continue;
      }
      certs.add(cert);
    }
    return UserCaSnapshot(certificates: certs, unreadable: bad);
  }

  /// Imports every X.509 certificate in [bytes] (PEM, possibly a bundle).
  ///
  /// [fileName] only names the file: a certificate the store already holds is
  /// not written twice, so importing a bundle twice is harmless.
  Future<({UserCaImport result, int added})> import(Uint8List bytes, {String? fileName}) async {
    final blocks = pemCertificates(bytes);
    if (blocks.isEmpty) return (result: UserCaImport.noCertificate, added: 0);
    await directory.create(recursive: true);
    final existing = {for (final cert in (await read()).certificates) base64.encode(cert.der): cert};
    var added = 0;
    for (final (index, der) in blocks.indexed) {
      if (existing.containsKey(base64.encode(der))) continue;
      final label = _fileLabel(bytes, fileName, index);
      final file = await _uniqueFile(label);
      final pem = _pemFor(der);
      await file.writeAsBytes(utf8.encode(pem), flush: true);
      added++;
    }
    return (result: added > 0 ? UserCaImport.added : UserCaImport.duplicate, added: added);
  }

  /// Deletes [cert]; false when the file was already gone.
  Future<bool> remove(UserCaCertificate cert) async {
    if (!await cert.file.exists()) return false;
    await cert.file.delete();
    return true;
  }

  /// Deletes every certificate ([File.delete] failures tolerated one by one).
  Future<void> clear() async {
    final snapshot = await read();
    for (final cert in snapshot.certificates) {
      try {
        await cert.file.delete();
      } on FileSystemException {
        // Another process may have removed it; the next read tells the truth.
      }
    }
    for (final file in snapshot.unreadable) {
      try {
        await file.delete();
      } on FileSystemException {
        // Same.
      }
    }
  }

  static String _fileLabel(Uint8List bytes, String? fileName, int index) {
    final name = fileName?.trim();
    if (name != null && name.isNotEmpty) {
      final base = name.replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '-');
      final dot = base.lastIndexOf('.');
      if (dot > 0) return base.substring(0, dot);
      return base;
    }
    return 'imported-${index + 1}';
  }

  Future<File> _uniqueFile(String label) async {
    var candidate = File('${directory.path}/$label.pem');
    var n = 2;
    while (await candidate.exists()) {
      candidate = File('${directory.path}/$label-$n.pem');
      n++;
    }
    return candidate;
  }
}

/// What [UserCaStore.read] found.
class UserCaSnapshot {
  const UserCaSnapshot({required this.certificates, required this.unreadable});

  final List<UserCaCertificate> certificates;

  /// `.pem` files with no certificate the app can read; shown, not trusted.
  final List<File> unreadable;

  static const empty = UserCaSnapshot(certificates: [], unreadable: []);

  bool get isEmpty => certificates.isEmpty && unreadable.isEmpty;
}

/// Every certificate in [bytes], as DER. Empty for keys and CSRs.
///
/// PEM is tried first; a file exported as DER is read too, because that is what
/// the Windows export dialog writes by default: a `.crt`/`.cer` holding one
/// certificate, or a PKCS#7 `.p7b` holding the chain.
List<Uint8List> pemCertificates(Uint8List bytes) {
  final text = _text(bytes);
  if (text != null) {
    final out = <Uint8List>[];
    for (final block in _pemBlocks(text)) {
      if (!block.label.toUpperCase().contains('CERTIFICATE')) continue;
      if (block.label.toUpperCase().contains('REQUEST')) continue;
      try {
        final der = base64.decode(block.body.replaceAll(RegExp(r'\s'), ''));
        // A certificate is always a DER SEQUENCE; anything else is not one.
        if (der.isEmpty || der[0] != 0x30) continue;
        out.add(Uint8List.fromList(der));
      } on FormatException {
        continue;
      }
    }
    if (out.isNotEmpty) return out;
  }
  return _derCertificates(bytes);
}

/// Certificates in a binary DER file: one certificate, or the certificates of a
/// PKCS#7 SignedData (`.p7b`). Anything else yields nothing.
List<Uint8List> _derCertificates(Uint8List bytes) {
  if (bytes.isEmpty || bytes[0] != 0x30) return const [];
  try {
    final outer = _Tlv.read(_Reader(bytes, 0, bytes.length));
    // A lone certificate is the whole file; trailing bytes mean it is not one.
    if (outer.end == bytes.length && _isCertificate(bytes)) {
      return [Uint8List.fromList(bytes)];
    }
  } on FormatException {
    // Not a lone certificate; a PKCS#7 container starts the same way.
  }
  return _pkcs7Certificates(bytes);
}

/// [der] is one whole certificate: its SEQUENCE header starts at index 0.
bool _isCertificate(Uint8List der) {
  try {
    _CertificateInfo.parse(der);
    return true;
  } on FormatException {
    return false;
  }
}

/// SignedData sits at ContentInfo → [0] EXPLICIT → SignedData → certificates
/// [0], so the certificate set is found by descending instead of by a fixed
/// path. Any SEQUENCE that parses as a certificate is taken, and no deeper.
List<Uint8List> _pkcs7Certificates(Uint8List bytes) {
  final out = <Uint8List>[];
  void walk(int offset, int end, int depth) {
    if (depth > 6) return;
    final reader = _Reader(bytes, offset, end);
    while (!reader.done) {
      final itemStart = reader.offset;
      final item = _Tlv.read(reader);
      if (item.tag != 0x30 && item.tag != 0xA0) continue;
      final view = Uint8List.sublistView(bytes, itemStart, item.end);
      if (item.tag == 0x30 && _isCertificate(view)) {
        out.add(view);
        continue;
      }
      walk(item.start, item.end, depth + 1);
    }
  }

  try {
    walk(0, bytes.length, 0);
  } on FormatException {
    // A container that does not walk is simply not one.
  }
  return out;
}

/// The first certificate in [bytes], read for its names; null when there is
/// none. Throws [FormatException] when the DER cannot be walked.
UserCaCertificate? parsePemCertificate(Uint8List bytes, {required File file}) {
  final blocks = pemCertificates(bytes);
  if (blocks.isEmpty) return null;
  final der = blocks.first;
  final info = _CertificateInfo.parse(der);
  final pem = _pemFor(der);
  return UserCaCertificate(
    file: file,
    pem: pem,
    der: der,
    subject: info.subject,
    issuer: info.issuer,
    commonName: info.commonName,
    notBefore: info.notBefore,
    notAfter: info.notAfter,
    isCertificateAuthority: info.isCertificateAuthority,
    dnsNames: info.dnsNames,
    ipAddresses: info.ipAddresses,
  );
}

String? _text(Uint8List bytes) {
  try {
    final text = utf8.decode(bytes, allowMalformed: true);
    return text.contains('-----BEGIN') ? text : null;
  } on Exception {
    return null;
  }
}

class _PemBlock {
  const _PemBlock(this.label, this.body);
  final String label;
  final String body;
}

Iterable<_PemBlock> _pemBlocks(String text) sync* {
  final pattern = RegExp(r'-----BEGIN ([A-Za-z0-9 ]+)-----(.*?)-----END \1-----', dotAll: true);
  for (final match in pattern.allMatches(text)) {
    yield _PemBlock(match.group(1)!, match.group(2)!);
  }
}

String _pemFor(Uint8List der) {
  final base64Body = base64.encode(der);
  final buffer = StringBuffer('-----BEGIN CERTIFICATE-----\n');
  for (var i = 0; i < base64Body.length; i += 64) {
    buffer.writeln(base64Body.substring(i, i + 64 > base64Body.length ? base64Body.length : i + 64));
  }
  buffer.write('-----END CERTIFICATE-----\n');
  return buffer.toString();
}
// ── DER, just enough of it ──────────────────────────────────────────────────
//
// Only the names, the validity window and the two extensions the page shows are
// read; the signature and the public key are skipped. Every walk is bounded by
// the value that contains it, so a truncated file is a FormatException instead
// of a read into neighbouring values.

final _oidCommonName = [0x55, 0x04, 0x03];
final _oidCountry = [0x55, 0x04, 0x06];
final _oidLocality = [0x55, 0x04, 0x07];
final _oidState = [0x55, 0x04, 0x08];
final _oidOrganization = [0x55, 0x04, 0x0A];
final _oidUnit = [0x55, 0x04, 0x0B];
final _oidBasicConstraints = [0x55, 0x1D, 0x13];
final _oidSubjectAltName = [0x55, 0x1D, 0x11];

class _CertificateInfo {
  _CertificateInfo({
    required this.subject,
    required this.issuer,
    required this.commonName,
    required this.notBefore,
    required this.notAfter,
    required this.isCertificateAuthority,
    required this.dnsNames,
    required this.ipAddresses,
  });

  final String subject;
  final String issuer;
  final String? commonName;
  final DateTime? notBefore;
  final DateTime? notAfter;
  final bool isCertificateAuthority;
  final List<String> dnsNames;
  final List<String> ipAddresses;

  /// Walks Certificate → TBSCertificate. Throws [FormatException] on anything
  /// that is not one.
  static _CertificateInfo parse(Uint8List der) {
    if (der.isEmpty || der[0] != 0x30) throw const FormatException('not a certificate');
    final certificate = _Tlv.read(_Reader(der, 0, der.length));
    final tbs = _Tlv.read(_Reader(der, certificate.start, certificate.end));
    if (tbs.tag != 0x30) throw const FormatException('no TBSCertificate');

    final reader = _Reader(der, tbs.start, tbs.end);
    // A v3 certificate wraps its version in [0] EXPLICIT, so the serial number is
    // the second item; a v1 certificate starts at the serial number, which the
    // first read already consumed.
    var next = _Tlv.read(reader);
    if (next.tag == 0xA0) next = _Tlv.read(reader); // serialNumber
    next = _Tlv.read(reader); // signature
    final issuer = _Tlv.read(reader); // issuer Name
    final validity = _Tlv.read(reader); // Validity
    final subject = _Tlv.read(reader); // subject Name
    next = _Tlv.read(reader); // subjectPublicKeyInfo
    // Whatever is left: issuerUniqueID [1], subjectUniqueID [2], extensions [3].

    var extensions = _Tlv(tag: 0x30, start: tbs.end, length: 0, end: tbs.end);
    while (!reader.done) {
      final item = _Tlv.read(reader);
      if (item.tag == 0xA3) extensions = item;
    }

    final validityReader = _Reader(der, validity.start, validity.end);
    final notBefore = _time(_Tlv.read(validityReader), der);
    final notAfter = _time(_Tlv.read(validityReader), der);

    var isCa = false;
    var dnsNames = <String>[];
    var ipAddresses = <String>[];
    if (extensions.length > 0) {
      final sequence = _Tlv.read(_Reader(der, extensions.start, extensions.end));
      final list = _Reader(der, sequence.start, sequence.end);
      while (!list.done) {
        final entry = _Tlv.read(list);
        final fields = _Reader(der, entry.start, entry.end);
        final oid = _Tlv.read(fields);
        if (oid.tag != 0x06) continue;
        var value = _Tlv.read(fields);
        if (value.tag == 0x01) value = _Tlv.read(fields); // critical BOOLEAN
        if (value.tag != 0x04) continue;
        final octets = Uint8List.sublistView(der, value.start, value.end);
        if (_sameOid(der, oid, _oidBasicConstraints)) {
          isCa = _caFlag(octets);
        } else if (_sameOid(der, oid, _oidSubjectAltName)) {
          final san = _subjectAltNames(octets);
          dnsNames = san.$1;
          ipAddresses = san.$2;
        }
      }
    }

    final subjectName = _name(der, subject);
    return _CertificateInfo(
      subject: subjectName.$1,
      issuer: _name(der, issuer).$1,
      commonName: subjectName.$2,
      notBefore: notBefore,
      notAfter: notAfter,
      isCertificateAuthority: isCa,
      dnsNames: dnsNames,
      ipAddresses: ipAddresses,
    );
  }

  static bool _sameOid(Uint8List der, _Tlv oid, List<int> expected) {
    if (oid.length != expected.length) return false;
    for (var i = 0; i < expected.length; i++) {
      if (der[oid.start + i] != expected[i]) return false;
    }
    return true;
  }

  static bool _caFlag(Uint8List octets) {
    try {
      final outer = _Tlv.read(_Reader(octets, 0, octets.length));
      if (outer.tag != 0x30) return false;
      final inner = _Reader(octets, outer.start, outer.end);
      // basicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, … }
      if (inner.done) return false;
      final first = _Tlv.read(inner);
      if (first.tag != 0x01) return false;
      return octets[first.start] != 0;
    } on FormatException {
      return false;
    }
  }

  static (List<String>, List<String>) _subjectAltNames(Uint8List octets) {
    final dns = <String>[];
    final ips = <String>[];
    try {
      final sequence = _Tlv.read(_Reader(octets, 0, octets.length));
      final reader = _Reader(octets, sequence.start, sequence.end);
      while (!reader.done) {
        final name = _Tlv.read(reader);
        final value = Uint8List.sublistView(octets, name.start, name.end);
        if (name.tag == 0x82) {
          dns.add(utf8.decode(value, allowMalformed: true));
        } else if (name.tag == 0x87) {
          ips.add(_ip(value));
        }
      }
    } on FormatException {
      return (dns, ips);
    }
    return (dns, ips);
  }

  static String _ip(Uint8List bytes) {
    if (bytes.length == 4) return bytes.join('.');
    if (bytes.length == 16) {
      final parts = <String>[];
      for (var i = 0; i < 16; i += 2) {
        parts.add(((bytes[i] << 8) | bytes[i + 1]).toRadixString(16));
      }
      return parts.join(':');
    }
    return '';
  }

  /// `Name` → one `CN=…, O=…` line and its CN.
  static (String, String?) _name(Uint8List der, _Tlv name) {
    final parts = <String>[];
    String? commonName;
    try {
      // Name content is the SETs themselves; each SET holds one SEQUENCE per
      // attribute and value.
      final sets = _Reader(der, name.start, name.end);
      while (!sets.done) {
        final set = _Tlv.read(sets);
        final atvs = _Reader(der, set.start, set.end);
        while (!atvs.done) {
          final atv = _Tlv.read(atvs);
          final fields = _Reader(der, atv.start, atv.end);
          final oid = _Tlv.read(fields);
          final value = _Tlv.read(fields);
          if (oid.tag != 0x06) continue;
          final label = _oidLabel(der, oid);
          if (label == null) continue;
          final text = _string(der, value);
          if (text.isEmpty) continue;
          if (label == 'CN') commonName ??= text;
          parts.add('$label=$text');
        }
      }
    } on FormatException {
      return (parts.join(', '), commonName);
    }
    return (parts.join(', '), commonName);
  }

  static String? _oidLabel(Uint8List der, _Tlv oid) {
    if (_sameOid(der, oid, _oidCommonName)) return 'CN';
    if (_sameOid(der, oid, _oidOrganization)) return 'O';
    if (_sameOid(der, oid, _oidUnit)) return 'OU';
    if (_sameOid(der, oid, _oidCountry)) return 'C';
    if (_sameOid(der, oid, _oidLocality)) return 'L';
    if (_sameOid(der, oid, _oidState)) return 'ST';
    return null;
  }

  static String _string(Uint8List der, _Tlv value) {
    final bytes = Uint8List.sublistView(der, value.start, value.end);
    if (value.tag == 0x1E) {
      // BMPString: UTF-16BE.
      final units = <int>[];
      for (var i = 0; i + 1 < bytes.length; i += 2) {
        units.add((bytes[i] << 8) | bytes[i + 1]);
      }
      return String.fromCharCodes(units);
    }
    return utf8.decode(bytes, allowMalformed: true);
  }

  /// UTCTime (`YYMMDD…`) or GeneralizedTime (`YYYYMMDD…`), both UTC here.
  static DateTime? _time(_Tlv tlv, Uint8List der) {
    final text = String.fromCharCodes(Uint8List.sublistView(der, tlv.start, tlv.end));
    try {
      if (tlv.tag == 0x17 && text.length >= 12) {
        final yy = int.parse(text.substring(0, 2));
        final year = yy >= 50 ? 1900 + yy : 2000 + yy;
        return DateTime.utc(
          year,
          int.parse(text.substring(2, 4)),
          int.parse(text.substring(4, 6)),
          int.parse(text.substring(6, 8)),
          int.parse(text.substring(8, 10)),
          int.parse(text.substring(10, 12)),
        );
      }
      if (tlv.tag == 0x18 && text.length >= 14) {
        return DateTime.utc(
          int.parse(text.substring(0, 4)),
          int.parse(text.substring(4, 6)),
          int.parse(text.substring(6, 8)),
          int.parse(text.substring(8, 10)),
          int.parse(text.substring(10, 12)),
          int.parse(text.substring(12, 14)),
        );
      }
    } on FormatException {
      return null;
    }
    return null;
  }
}

class _Tlv {
  const _Tlv({required this.tag, required this.start, required this.length, required this.end});
  final int tag;
  final int start;
  final int length;
  final int end;

  static _Tlv read(_Reader reader) {
    final bytes = reader.bytes;
    if (reader.offset >= reader.end) throw const FormatException('truncated DER');
    final tag = bytes[reader.offset++];
    if (reader.offset >= reader.end) throw const FormatException('truncated DER length');
    var length = bytes[reader.offset++];
    if (length & 0x80 != 0) {
      final count = length & 0x7F;
      if (count == 0 || count > 4) throw const FormatException('unsupported DER length');
      length = 0;
      for (var i = 0; i < count; i++) {
        if (reader.offset >= reader.end) throw const FormatException('truncated DER length');
        length = (length << 8) | bytes[reader.offset++];
      }
    }
    final start = reader.offset;
    final end = start + length;
    if (end > reader.end) throw const FormatException('truncated DER value');
    reader.offset = end;
    return _Tlv(tag: tag, start: start, length: length, end: end);
  }
}

/// A cursor over [bytes] that never walks past [end] — the end of the value it
/// was opened on.
class _Reader {
  _Reader(this.bytes, this.offset, this.end);
  final Uint8List bytes;
  int offset;
  final int end;
  bool get done => offset >= end;
}
