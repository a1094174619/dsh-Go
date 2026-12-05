// The certificate store behind 设置 → CA 证书: PEM reading, the names a row
// shows, and import/dedupe/delete over a real directory.

import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/security/user_ca.dart';
import 'package:flutter_test/flutter_test.dart';

// A self-signed server certificate (CA:FALSE), the shape a private gateway
// uses: SakuraFrp's tunnel certificate is exactly this.
const _selfSignedLeaf = r"""
-----BEGIN CERTIFICATE-----
MIIDeDCCAmCgAwIBAgIUcH5PoFbDgwZ/G679bo+qgc6nXdcwDQYJKoZIhvcNAQEL
BQAwKjEoMCYGA1UEAwwfU2FrdXJhRnJwIEF1dG9tYXRpYyBUTFMgc24uc2VsZjAe
Fw0yNjEyMDUxMjA1NTVaFw0yNzEyMDUxMjA1NTVaMCoxKDAmBgNVBAMMH1Nha3Vy
YUZycCBBdXRvbWF0aWMgVExTIHNuLnNlbGYwggEiMA0GCSqGSIb3DQEBAQUAA4IB
DwAwggEKAoIBAQCt5NE5SrBvVoVEZU9RbZ2rXnpsgm3bLvUPtxzZdQb8Ml+YPjHM
8/7dSBZLO2V8xi45T1iorAxr6JAHCqOV5ZG1E0Y0hWRYFZ+rChnH7LuIA4+xP9vj
ldjn6XcXoSlgaURn7aCWyaRF/OPHZUOhSTRMukTjJUNWsfqcKYP+NL+//Aurx38h
Lg9uNT4tNdhwL+p8N6yjVJkqb5mgZawy/wS2gPcObPOiiRTcXLtaW06GYvmmssxS
sM3UJPepyCgUBcjAOYYAKk1q0Oi0e1nTKiWcgGCsbB+nxVoO08BovR5WvLxckIaN
idrg6C0pTTsBE0sFguQ+Ae5yH22uUGrrfA+NAgMBAAGjgZUwgZIwHQYDVR0OBBYE
FNTtPVG+n9H53zg3FlR4dcjMQtVYMB8GA1UdIwQYMBaAFNTtPVG+n9H53zg3FlR4
dcjMQtVYMB0GA1UdEQQWMBSCDGdhdGV3YXkudGVzdIcEfwAAATAMBgNVHRMBAf8E
AjAAMA4GA1UdDwEB/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATANBgkqhkiG
9w0BAQsFAAOCAQEAqa9GKMp5uEcfWDL0QYxGJlp38azl1S0KpaEJS2X68QWIaPjz
eOmnxCWp4/s4T2MTpV+FIhxs+/CABjLEYKRlsDJVZ8PsaIT9PmcEHQag94MEhdla
eJ+N2tRLfccT+qnsNlMMZqT45xvb8xEN7C28xJNKObd5TKPe5HIizvi9x9wlYxbq
WhBTuFFoLItb85mWxBRIudDug7Ve0f2Hbi0Ksqj0hZt0BbY0N4CJrSicI42WMb/f
pq2ka33SoEPcscaEJENqMdsLKKxLvTNMM3Znmxvnlktf0507b83+9qkR4+WbayL2
MjIYew2cpyyEkswaV5wJN97OR5/Fl2habdGw5w==
-----END CERTIFICATE-----
""";

// A CA:TRUE root and a leaf it signed.
const _rootCa = r"""
-----BEGIN CERTIFICATE-----
MIIDKzCCAhOgAwIBAgIUQXuYX2XkY/TbxGFzCb2Ex+So2QwwDQYJKoZIhvcNAQEL
BQAwHTEbMBkGA1UEAwwSTXkgR2F0ZXdheSBSb290IENBMB4XDTI2MTIwNTEyMDU1
MVoXDTI3MTIwNTEyMDU1MVowHTEbMBkGA1UEAwwSTXkgR2F0ZXdheSBSb290IENB
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAq1uTJHD2/41Td+GD4wuL
5DPUJDsdqDU4xkiNEbcttrk7KshLOJsA7LmG5Er2fvj1rXY4SusaaTJQR7kOmlaf
XxopkzvsbemrC7F76BuW1gJdSXxgfoNJyKu6c4HbJSyCyiQeAU+H0GToYxDW2XUC
Hq8TMccIzzQdWJPQKLifPG0/hd5+iIlUYcoefzF8davaVafZMG/rfrx2b892Icnl
whX2xfHbxQ7YNa55SPA9ZmCOGRAFaJKL6CcB97N0DtaQAU4qUitjJlu0V8T2hynz
5+7CLR15Dk3Y2OyGbOsLaMiOM3xcaRvpt/OoyPzTTJt5cB7Jqk2zcM2simJ7B5Gb
ewIDAQABo2MwYTAdBgNVHQ4EFgQUMwvhy0JMP/NYImhygc4ZC4cy6pEwHwYDVR0j
BBgwFoAUMwvhy0JMP/NYImhygc4ZC4cy6pEwDwYDVR0TAQH/BAUwAwEB/zAOBgNV
HQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQADggEBADR3RuzcSAPIJSFO4Qcl8qZc
EJo6stiMvi+vVvqdrs7zO3/oDTUTWreKptgB8IFW4Cd2E4V0THn+96mrmLVK35Za
+KoAYG4qwA7IaG7GLi4lgwAp4mqv0chaJxiNyktO8jeJyLGIMoOOm2qLBfhVszai
ct8CvxuPJ5A/PA+4f/+lYgybl91SUPtB56KeanZOCIrcwYclPzT9MJFlZ3430rFN
SzRY4P1Qc685PjJBwUrzBVKg+EqNZjSvfNYZ9sMksispH3Q4lsouyV3g5e0HWqXv
D3s5aJtDy5nYlnk4J/1EyHbLmuMC3s+XTWGWSqgnjra4ebr7DTLPsC2744THLrs=
-----END CERTIFICATE-----
""";

const _caLeaf = r"""
-----BEGIN CERTIFICATE-----
MIIDLjCCAhagAwIBAgIUfNdz0g2u0Af5ZKGUGuaTI3x6jkQwDQYJKoZIhvcNAQEL
BQAwHTEbMBkGA1UEAwwSTXkgR2F0ZXdheSBSb290IENBMB4XDTI2MTIwNTEyMDU1
MVoXDTI3MTIwNTEyMDU1MVowFzEVMBMGA1UEAwwMZ2F0ZXdheS50ZXN0MIIBIjAN
BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnpVDi1HO1gs85pd1PW5UTsWa1zSg
gnTKUeyiIagnDhnVV2HNRyQQW/QlkhWXv9bXJ4QEPbkqP4IEU98rRGiaJ+77rdga
M1a+spLplirMBznhnsqy3BFNmIaoVFuZ7x8nFAd/nha7ThrHJF73nLQg80zcdPyt
q6+Vcw7r549Vg5yNJf1CoY/51Hw/y2YlNXCZb2BBRzPzahTK1kE2MH6HoirFauCe
aYL6FDTO9IG96dylJ5djYEULZ9VY7R56XrQeoIX4dEzCTl0ZOolEWJPDsDH042Wy
Q3LwjIZz0N141Hc7vXadZq5wHoX8VLWPuO2WOtP2QJ7tx8J3RtPLLAFAxQIDAQAB
o2wwajAdBgNVHREEFjAUggxnYXRld2F5LnRlc3SHBH8AAAEwCQYDVR0TBAIwADAd
BgNVHQ4EFgQU1Ven8+ggUV48IegUmPNqyY/SfsIwHwYDVR0jBBgwFoAUMwvhy0JM
P/NYImhygc4ZC4cy6pEwDQYJKoZIhvcNAQELBQADggEBAD6Hee9sw/pOBq7XrPWL
YOTee4TyKS8zGiEMdu07laZ3orJZFVjiBBE9AUsehsCdg5SUIvdylNj9zRZ6kW0V
iXBLY0U4NUdr6x72bIlrb/+3W0aQXTh3sifWmknYilvCitd/+BWaP1DFvsIokq0K
1Tg52821QY3Bk5fBv0scXns39IkI8kJSZ75FHoKaJPQ3PD+YqiyJDu5/uXDFZOH5
78R7AG5pHuasiH62ilh/MZ3z0AOUDFFt9mh/iA89kQq1t12VYa9QxT33k125+6fV
+NZ+c8PUAIrAck9pxw0R7VqaWE7BQS6014r8nFebEO64Z/WzgR5+LVuQAF1Y5wfT
d40=
-----END CERTIFICATE-----
""";

// Not certificates: import must ignore them.
const _publicKey = r"""
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAreTROUqwb1aFRGVPUW2d
q156bIJt2y71D7cc2XUG/DJfmD4xzPP+3UgWSztlfMYuOU9YqKwMa+iQBwqjleWR
tRNGNIVkWBWfqwoZx+y7iAOPsT/b45XY5+l3F6EpYGlEZ+2glsmkRfzjx2VDoUk0
TLpE4yVDVrH6nCmD/jS/v/wLq8d/IS4PbjU+LTXYcC/qfDeso1SZKm+ZoGWsMv8E
toD3DmzzookU3Fy7WltOhmL5prLMUrDN1CT3qcgoFAXIwDmGACpNatDotHtZ0yol
nIBgrGwfp8VaDtPAaL0eVry8XJCGjYna4OgtKU07ARNLBYLkPgHuch9trlBq63wP
jQIDAQAB
-----END PUBLIC KEY-----
""";

const _request = r"""
-----BEGIN CERTIFICATE REQUEST-----
MIICXDCCAUQCAQAwFzEVMBMGA1UEAwwMZ2F0ZXdheS50ZXN0MIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnpVDi1HO1gs85pd1PW5UTsWa1zSggnTKUeyi
IagnDhnVV2HNRyQQW/QlkhWXv9bXJ4QEPbkqP4IEU98rRGiaJ+77rdgaM1a+spLp
lirMBznhnsqy3BFNmIaoVFuZ7x8nFAd/nha7ThrHJF73nLQg80zcdPytq6+Vcw7r
549Vg5yNJf1CoY/51Hw/y2YlNXCZb2BBRzPzahTK1kE2MH6HoirFauCeaYL6FDTO
9IG96dylJ5djYEULZ9VY7R56XrQeoIX4dEzCTl0ZOolEWJPDsDH042WyQ3LwjIZz
0N141Hc7vXadZq5wHoX8VLWPuO2WOtP2QJ7tx8J3RtPLLAFAxQIDAQABoAAwDQYJ
KoZIhvcNAQELBQADggEBAGF2maQQlE7l+CVUnz40mn1tJuPWyzZC4nd4oKEAXw3R
y1c/YMYAfaJvWGezktYvqDd+uhMkWsedwJcLVlV0UKN7POC2idWjrSkLWIfSCDIj
e56KhHXiG4KGOY/tunPPY7CDyx+P0lt6yKoPsprsfPBluOqigO8eIQ0hjIE1kCRH
CQ2UIaCpWHJymqE0BRjGJMJEeY6xK1mleGjcjrR+9OVUFIGPivePaHT3Z3vpnnTK
loyTqOlrPuYykxtjsQF6A/Jnu7mY6xWV0D7szMemPvJ2v+wANvf+hGMFwTKTuGKp
owRK+9xx4J1fY/Eubg+VeG9O62LI7iR8ioFxesotHqs=
-----END CERTIFICATE REQUEST-----
""";

void main() {
  late Directory dir;
  late UserCaStore store;

  setUp(() async {
    dir = await Directory.systemTemp.createTemp('user-ca-test');
    store = UserCaStore(dir);
  });

  tearDown(() async {
    if (await dir.exists()) await dir.delete(recursive: true);
  });

  test('names a self-signed gateway certificate', () {
    final cert = parsePemCertificate(utf8.encode(_selfSignedLeaf), file: File('${dir.path}/leaf.pem'))!;
    expect(cert.title, 'SakuraFrp Automatic TLS sn.self');
    expect(cert.subject, contains('CN=SakuraFrp Automatic TLS sn.self'));
    expect(cert.isCertificateAuthority, isFalse);
    expect(cert.dnsNames, ['gateway.test']);
    expect(cert.ipAddresses, ['127.0.0.1']);
    expect(cert.notAfter!.year, cert.notBefore!.year + 1);
  });

  test('recognises a CA root and a leaf signed by it', () {
    final root = parsePemCertificate(utf8.encode(_rootCa), file: File('${dir.path}/root.pem'))!;
    expect(root.isCertificateAuthority, isTrue);
    expect(root.commonName, 'My Gateway Root CA');
    final leaf = parsePemCertificate(utf8.encode(_caLeaf), file: File('${dir.path}/srv.pem'))!;
    expect(leaf.isCertificateAuthority, isFalse);
    expect(leaf.commonName, 'gateway.test');
    expect(leaf.issuer, contains('CN=My Gateway Root CA'));
  });

  test('reads only certificates out of a PEM that mixes blocks', () {
    final mixed = '$_publicKey\n$_request\n$_selfSignedLeaf\n$_rootCa';
    expect(pemCertificates(utf8.encode(mixed)), hasLength(2));
    expect(pemCertificates(utf8.encode(_publicKey)), isEmpty);
    expect(pemCertificates(utf8.encode('not a pem')), isEmpty);
  });

  test('imports once, names the file, and never duplicates', () async {
    final first = await store.import(utf8.encode(_selfSignedLeaf), fileName: 'gateway.pem');
    expect(first.result, UserCaImport.added);
    expect(first.added, 1);
    expect(await File('${dir.path}/gateway.pem').exists(), isTrue);

    final again = await store.import(utf8.encode(_selfSignedLeaf), fileName: 'gateway.pem');
    expect(again.result, UserCaImport.duplicate);
    expect(again.added, 0);

    final snapshot = await store.read();
    expect(snapshot.certificates, hasLength(1));
    expect(snapshot.certificates.single.title, contains('SakuraFrp'));
    expect(snapshot.unreadable, isEmpty);
  });

  test('imports every certificate of a bundle', () async {
    final result = await store.import(utf8.encode('$_rootCa\n$_caLeaf'), fileName: 'bundle.pem');
    expect(result.result, UserCaImport.added);
    expect(result.added, 2);
    expect((await store.read()).certificates, hasLength(2));
  });

  test('refuses a file without a certificate', () async {
    final result = await store.import(utf8.encode(_request), fileName: 'request.pem');
    expect(result.result, UserCaImport.noCertificate);
    expect(result.added, 0);
    expect((await store.read()).certificates, isEmpty);
  });

  test('deleting one leaves the rest, and clear removes all', () async {
    await store.import(utf8.encode('$_rootCa\n$_caLeaf'), fileName: 'bundle.pem');
    final snapshot = await store.read();
    expect(await store.remove(snapshot.certificates.first), isTrue);
    expect((await store.read()).certificates, hasLength(1));
    await store.clear();
    expect((await store.read()).isEmpty, isTrue);
  });

  test('a file that no longer parses is reported, not trusted', () async {
    await File('${dir.path}/broken.pem').writeAsString('-----BEGIN CERTIFICATE-----\nzz\n-----END CERTIFICATE-----\n');
    final snapshot = await store.read();
    expect(snapshot.certificates, isEmpty);
    expect(snapshot.unreadable, hasLength(1));
    expect(snapshot.isEmpty, isFalse);
  });
}
