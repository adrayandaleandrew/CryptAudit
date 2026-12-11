import datetime as dt
import http.client
import http.server
import io
import ipaddress
import base64
import hashlib
import secrets
import string
import json
import os
import plistlib
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
import zipfile
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import crypto_audit as ca  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc)
# Live tests connect to the IPv4 literal: on Windows "localhost" resolves to ::1
# first and each connect then waits ~2s before falling back to 127.0.0.1, which
# made cipher enumeration (~150 handshakes) take minutes per test.
HOST = "127.0.0.1"
OPENSSL = shutil.which("openssl")


def statuses(res):
    return {f.check: f.status for f in res.findings}


def make_cert(key, days_before, days_after, h=hashes.SHA256()):
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    return (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key())
            .serial_number(1).not_valid_before(NOW + dt.timedelta(days_before))
            .not_valid_after(NOW + dt.timedelta(days_after))
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address(HOST))]), False)
            .sign(key, h))


# ---------------- certificate analysis ----------------
def test_cert_expired_and_small_rsa():
    r = ca.TargetResult("site", "x")
    ca.analyze_cert(r, make_cert(rsa.generate_private_key(65537, 1024), -10, -1))
    s = statuses(r)
    assert s["cert.expiry"] == ca.FAIL and s["cert.key"] == ca.FAIL and s["cert.sighash"] == ca.PASS


def test_cert_expiring_soon_and_not_yet_valid():
    r = ca.TargetResult("site", "x")
    ca.analyze_cert(r, make_cert(ec.generate_private_key(ec.SECP256R1()), 2, 10))
    s = statuses(r)
    assert s["cert.expiry"] == ca.WARN and s["cert.notbefore"] == ca.FAIL and s["cert.key"] == ca.PASS


@pytest.mark.parametrize("name,expected", [
    ("ECDHE-RSA-AES128-GCM-SHA256", ca.PASS),
    ("ECDHE-ECDSA-CHACHA20-POLY1305", ca.PASS),
    ("ECDHE-RSA-AES128-SHA", ca.WARN),
    ("AES256-GCM-SHA384", ca.WARN),
    ("DES-CBC3-SHA", ca.FAIL),
    ("RC4-SHA", ca.FAIL),
    ("NULL-MD5", ca.FAIL),
    ("ADH-AES128-SHA", ca.FAIL),
    ("EXP-RC4-MD5", ca.FAIL),
])
def test_classify_cipher(name, expected):
    assert ca.classify_cipher(name)[0] == expected


# ---------------- PQ check (mocked openssl) ----------------
def test_pq_negotiated(monkeypatch):
    monkeypatch.setattr(ca, "openssl_supports_mlkem", lambda b: True)
    monkeypatch.setattr(ca.shutil, "which", lambda b: "/usr/bin/openssl")
    monkeypatch.setattr(ca.subprocess, "run", lambda *a, **k: SimpleNamespace(
        returncode=0, stdout="Protocol version: TLSv1.3\nNegotiated TLS1.3 group: X25519MLKEM768\n", stderr=""))
    r = ca.TargetResult("site", "x")
    ca.check_pq(r, "h", 443)
    assert statuses(r)["pq.hybrid_kex"] == ca.PASS


def test_pq_not_negotiated_is_info_not_vuln(monkeypatch):
    monkeypatch.setattr(ca, "openssl_supports_mlkem", lambda b: True)
    monkeypatch.setattr(ca.shutil, "which", lambda b: "/usr/bin/openssl")
    monkeypatch.setattr(ca.subprocess, "run", lambda *a, **k: SimpleNamespace(
        returncode=1, stdout="", stderr="tls_construct_ch: no suitable key share\n"))
    r = ca.TargetResult("site", "x")
    ca.check_pq(r, "h", 443)
    assert statuses(r)["pq.hybrid_kex"] == ca.INFO


def test_pq_classical_group_is_info(monkeypatch):
    # handshake succeeds (rc 0) but server picked classical X25519 -> not PQ
    monkeypatch.setattr(ca, "openssl_supports_mlkem", lambda b: True)
    monkeypatch.setattr(ca.shutil, "which", lambda b: "/usr/bin/openssl")
    monkeypatch.setattr(ca.subprocess, "run", lambda *a, **k: SimpleNamespace(
        returncode=0, stdout="CONNECTION ESTABLISHED\nNegotiated TLS1.3 group: X25519\n", stderr=""))
    r = ca.TargetResult("site", "x")
    ca.check_pq(r, "h", 443)
    assert statuses(r)["pq.hybrid_kex"] == ca.INFO


def test_pq_skipped_without_openssl35(monkeypatch):
    monkeypatch.setattr(ca, "openssl_supports_mlkem", lambda b: False)
    r = ca.TargetResult("site", "x")
    ca.check_pq(r, "h", 443)
    assert statuses(r)["pq.hybrid_kex"] == ca.SKIP


# ---------------- Android ----------------
NS = "http://schemas.android.com/apk/res/android"


def manifest(**attrs):
    root = ET.Element("manifest")
    app = ET.SubElement(root, "application")
    for k, v in attrs.items():
        app.set(f"{{{NS}}}{k}", v)
    return root


def test_manifest_insecure():
    r = ca.TargetResult("apk", "x")
    ca.analyze_manifest(r, manifest(usesCleartextTraffic="true", debuggable="true"), 33)
    s = statuses(r)
    assert s["apk.cleartext"] == ca.FAIL and s["apk.debuggable"] == ca.FAIL and s["apk.allowBackup"] == ca.WARN


def test_manifest_cleartext_default_old_target_sdk():
    r = ca.TargetResult("apk", "x")
    ca.analyze_manifest(r, manifest(allowBackup="false"), 27)
    s = statuses(r)
    assert s["apk.cleartext"] == ca.FAIL and s["apk.allowBackup"] == ca.PASS


def test_manifest_secure():
    r = ca.TargetResult("apk", "x")
    nsc = ca.analyze_manifest(r, manifest(allowBackup="false", networkSecurityConfig="@7F110003"), 34)
    assert set(statuses(r).values()) == {ca.PASS} and nsc == "@7F110003"


def make_dex(strings: list[bytes]) -> bytes:
    """Minimal .dex with a real string table (header + string_ids + string_data).
    Strings are stored as they are in compiled apps: uleb128 length, bytes, NUL - no quotes."""
    header_size, ids_off = 0x70, 0x70
    data_off = ids_off + 4 * len(strings)
    ids, data = b"", b""
    for s in strings:
        ids += (data_off + len(data)).to_bytes(4, "little")
        n, enc = len(s), b""
        while True:
            b = n & 0x7F
            n >>= 7
            enc += bytes([b | (0x80 if n else 0)])
            if not n:
                break
        data += enc + s + b"\x00"
    hdr = bytearray(header_size)
    hdr[0:8] = b"dex\n035\x00"
    hdr[0x38:0x3C] = len(strings).to_bytes(4, "little")
    hdr[0x3C:0x40] = ids_off.to_bytes(4, "little")
    return bytes(hdr) + ids + data


RISKY_DEX = make_dex([
    b"AES/ECB/PKCS5Padding", b"DESede/CBC/PKCS5Padding", b"RC4", b"MD5", b"SHA-1",
    b"Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;", b"Lcom/example/TrustAllCerts;",
    b"http://api.example.com/v1", b"http://schemas.android.com/apk/res/android",
    b"-----BEGIN RSA PRIVATE KEY-----", b"AKIAABCDEFGHIJKLMNOP", b"AES",
    # a long string (>127 bytes) exercises multi-byte uleb128 lengths
    b"x" * 200,
])


def test_dex_string_table_parsed():
    strs = ca.dex_strings(RISKY_DEX)
    assert b"MD5" in strs and b"x" * 200 in strs and b"SHA-1" in strs
    assert ca.dex_strings(b"not a dex") is None


def test_string_scan_rules_on_real_dex_format():
    got = {f.check: f.status for f in ca.scan_bytes({"classes.dex": RISKY_DEX})}
    for rid in ("ecb", "des", "rc4", "md5", "sha1", "trust_all", "no_hostname", "http_url", "private_key", "aws_key"):
        assert f"code.{rid}" in got, rid
    assert got["code.aes_default"] == ca.INFO


def test_string_scan_no_false_positives_on_substrings():
    # names that merely *contain* MD5/DES/RC4 must not match
    dex = make_dex([b"AES/GCM/NoPadding", b"SHA-256", b"getMD5Checksum", b"DESCRIPTION", b"SRC4K", b"HmacSHA256"])
    out = ca.scan_bytes({"classes.dex": dex})
    assert [f.status for f in out] == [ca.PASS], out


def test_string_scan_clean_and_ignores_schema_urls():
    out = ca.scan_bytes({"a.xml": b"http://schemas.android.com/apk/res/android https://api.example.com"})
    assert [f.status for f in out] == [ca.PASS]


def test_scan_limit_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(ca, "MAX_SCAN", 1000)
    p = tmp_path / "big.apk"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("classes.dex", make_dex([b"MD5"]))
        z.writestr("assets/huge.json", b"{}" * 2000)
    s = statuses(ca.audit_apk(str(p)))
    assert s["code.scan_limit"] == ca.INFO and s["code.md5"] == ca.WARN  # dex scanned first


def test_audit_apk_zip(tmp_path):
    p = tmp_path / "app.apk"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00binary")
        z.writestr("classes.dex", make_dex([b"AES/ECB/NoPadding", b"http://staging.example.com"]))
    s = statuses(ca.audit_apk(str(p)))
    assert s["code.ecb"] == ca.FAIL and s["code.http_url"] == ca.WARN
    assert "apk.manifest" in s  # SKIP (no androguard) or INCONCLUSIVE (parse fail on fake manifest)
    # unreadable manifest: whether an NSC is referenced is unknown, never a guess
    assert s.get("apk.nsc") in (ca.INCONCLUSIVE, None)


def test_audit_apk_bad_file(tmp_path):
    p = tmp_path / "bad.apk"
    p.write_bytes(b"not a zip")
    assert statuses(ca.audit_apk(str(p)))["apk.open"] == ca.FAIL


# ---------------- iOS ----------------
def make_ipa(path, info, binary=b""):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
        z.writestr("Payload/Demo.app/Demo", binary)


def test_ipa_ats_insecure(tmp_path):
    p = tmp_path / "a.ipa"
    make_ipa(p, {"CFBundleExecutable": "Demo", "NSAppTransportSecurity": {
        "NSAllowsArbitraryLoads": True,
        "NSExceptionDomains": {"legacy.example.com": {
            "NSExceptionAllowsInsecureHTTPLoads": True, "NSExceptionMinimumTLSVersion": "TLSv1.0",
            "NSExceptionRequiresForwardSecrecy": False}}}},
        # Mach-O imported-symbol strings as they appear in a real binary
        binary=b"\xcf\xfa\xed\xfe\x00\x00_CC_MD5\x00_CC_SHA1\x00http://legacy.example.com/api\x00")
    s = statuses(ca.audit_ipa(str(p)))
    assert s["ios.ats.arbitrary"] == ca.FAIL
    assert s["ios.ats.domain.legacy.example.com"] == ca.FAIL
    assert s["ios.ats.tls.legacy.example.com"] == ca.FAIL
    assert s["ios.ats.fs.legacy.example.com"] == ca.WARN
    assert s["code.md5"] == ca.WARN and s["code.sha1"] == ca.WARN and s["code.http_url"] == ca.WARN


def test_ipa_secure(tmp_path):
    p = tmp_path / "b.ipa"
    make_ipa(p, {"CFBundleExecutable": "Demo"}, binary=b"https://api.example.com")
    s = statuses(ca.audit_ipa(str(p)))
    assert s.pop("ios.ats.pinning") == ca.INFO  # no NSPinnedDomains: optional, reported as a note
    assert set(s.values()) == {ca.PASS}


# ---------------- CLI helpers ----------------
def test_parse_targets(tmp_path):
    f = tmp_path / "t.txt"
    f.write_text("# comment\nsite api.example.com:8443\n\napk build/app.apk\nipa  My App.ipa\n")
    assert ca.parse_targets(str(f)) == [("site", "api.example.com:8443"), ("apk", "build/app.apk"), ("ipa", "My App.ipa")]
    f.write_text("host example.com\n")
    with pytest.raises(ValueError):
        ca.parse_targets(str(f))


@pytest.mark.parametrize("spec,expected", [
    ("api.example.com", ("api.example.com", 443)),
    ("api.example.com:8443", ("api.example.com", 8443)),
    ("[::1]:8443", ("::1", 8443)),
    ("[::1]", ("::1", 443)),
    ("::1", ("::1", 443)),
])
def test_parse_hostport(spec, expected):
    assert ca.parse_hostport(spec) == expected


def test_exit_codes():
    r = ca.TargetResult("site", "x")
    r.add("a", ca.WARN, "")
    assert ca.exit_code([r], "fail") == 0
    assert ca.exit_code([r], "warn") == 1
    assert ca.exit_code([r], "none") == 0
    r.add("b", ca.FAIL, "")
    assert ca.exit_code([r], "fail") == 1


# ---------------- integration: live local TLS servers ----------------
def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait(port):
    for _ in range(50):
        try:
            socket.create_connection((HOST, port), 0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("server did not start")


def _start_openssl_server(binary, args):
    """Start `openssl s_server`, wait until it listens, return (process, port)."""
    port = _free_port()
    p = subprocess.Popen([binary, "s_server", "-accept", f"{HOST}:{port}", "-www", "-quiet", *args],
                         stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait(port)
    except RuntimeError:
        _stop(p)
        raise
    return p, port


def _stop(p):
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()


def _write_pair(tmp, name, key, cert):
    c, k = tmp / f"{name}.crt", tmp / f"{name}.key"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                    serialization.NoEncryption()))
    return str(c), str(k)


@pytest.fixture(scope="module")
def strong_server(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("strong")
    key = ec.generate_private_key(ec.SECP256R1())
    crt, k = _write_pair(tmp, "s", key, make_cert(key, -1, 200))

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Set-Cookie", "sid=1; Secure; HttpOnly")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    port, hport = _free_port(), _free_port()

    class R(H):
        def do_GET(self):
            self.send_response(308)
            self.send_header("Location", f"https://{HOST}:{port}/")
            self.end_headers()

    class Quiet(http.server.ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass  # raw probes close connections mid-handshake on purpose

    srv = Quiet((HOST, port), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    ctx.load_cert_chain(crt, k)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    red = http.server.ThreadingHTTPServer((HOST, hport), R)
    for s in (srv, red):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield SimpleNamespace(port=port, hport=hport, crt=crt)
    for s in (srv, red):
        s.shutdown()
        s.server_close()


@pytest.fixture(scope="module")
def weak_server(tmp_path_factory):
    if not OPENSSL:
        pytest.skip("openssl CLI not on PATH")
    tmp = tmp_path_factory.mktemp("weak")
    key = rsa.generate_private_key(65537, 2048)
    crt, k = _write_pair(tmp, "w", key, make_cert(key, -1, 20))
    p, port = _start_openssl_server(OPENSSL, ["-cert", crt, "-key", k,
                                              "-cipher", "ALL:COMPLEMENTOFALL:@SECLEVEL=0", "-no_tls1_3"])
    yield SimpleNamespace(port=port, crt=crt)
    _stop(p)


def test_live_strong(strong_server):
    r = ca.audit_site(f"{HOST}:{strong_server.port}", cafile=strong_server.crt, http_port=strong_server.hport)
    s = statuses(r)
    assert s["cert.verify"] == ca.PASS
    # PASS = rejected by the server; SKIP = local OpenSSL can't even offer it
    assert s["tls.TLSv1.0"] in (ca.PASS, ca.SKIP) and s["tls.TLSv1.1"] in (ca.PASS, ca.SKIP)
    assert s["tls.TLSv1.3"] == ca.PASS
    assert all(v == ca.PASS for k, v in s.items() if k.startswith("cipher."))
    assert s["http.hsts"] == ca.PASS and s["cookie.sid"] == ca.PASS and s["http.redirect"] == ca.PASS
    assert ca.exit_code([r], "warn") == 0


def test_live_weak(weak_server):
    r = ca.audit_site(f"{HOST}:{weak_server.port}", insecure=True, http_port=0)
    s = statuses(r)
    assert s["cert.verify"] == ca.INFO          # self-signed + --insecure
    assert s["cert.expiry"] == ca.WARN          # 20 days left
    assert s["tls.TLSv1.3"] == ca.WARN
    assert s.get("tls.TLSv1.0") in (ca.FAIL, ca.SKIP)  # SKIP if local OpenSSL can't offer 1.0
    assert s.get("tls.TLSv1.1") in (ca.FAIL, ca.SKIP)
    assert s["cipher.weak"] == ca.FAIL     # anon/NULL suites
    assert s["cipher.no_fs"] == ca.WARN    # static RSA key exchange
    assert s["cipher.cbc"] == ca.WARN      # ECDHE-*-CBC
    assert s["cipher.strong"] == ca.PASS
    assert s["pq.hybrid_kex"] in (ca.INFO, ca.SKIP)   # never FAIL: forward-looking check
    assert s["http.hsts"] == ca.WARN
    assert ca.exit_code([r], "fail") == 1


# ---------------- live PQ check (needs OpenSSL 3.5+) ----------------
# CRYPTO_AUDIT_OPENSSL overrides; otherwise use the openssl on PATH (skipped
# below unless it is 3.5+ with ML-KEM).
OSSL35 = os.environ.get("CRYPTO_AUDIT_OPENSSL") or OPENSSL or "openssl"


@pytest.mark.skipif(not ca.openssl_supports_mlkem(OSSL35), reason="OpenSSL 3.5+ not available")
@pytest.mark.parametrize("groups,expected", [("X25519MLKEM768:X25519", ca.PASS), ("X25519", ca.INFO)])
def test_live_pq(tmp_path, groups, expected):
    key = ec.generate_private_key(ec.SECP256R1())
    crt, k = _write_pair(tmp_path, "pq", key, make_cert(key, -1, 200))
    p, port = _start_openssl_server(OSSL35, ["-cert", crt, "-key", k, "-groups", groups])
    try:
        r = ca.TargetResult("site", "x")
        ca.check_pq(r, HOST, port, OSSL35)
        assert statuses(r)["pq.hybrid_kex"] == expected, r.findings
    finally:
        _stop(p)


def test_unreachable_host():
    s = statuses(ca.audit_site(f"{HOST}:{_free_port()}"))
    assert s["connect"] == ca.FAIL


def test_live_untrusted_cert_fails_without_insecure(strong_server):
    # self-signed test cert, no --cafile, no --insecure -> FAIL (not INFO)
    r = ca.TargetResult("site", "x")
    ca.check_certificate(r, HOST, strong_server.port, cafile=None, insecure=False)
    assert statuses(r)["cert.verify"] == ca.FAIL


def test_cli_json_html(strong_server, tmp_path):
    j, h = tmp_path / "r.json", tmp_path / "r.html"
    rc = ca.main(["--site", f"{HOST}:{strong_server.port}", "--cafile", strong_server.crt,
                  "--http-port", str(strong_server.hport), "--json", str(j), "--html", str(h), "--no-color"])
    assert rc == 0
    data = json.loads(j.read_text())
    assert data[0]["kind"] == "site" and data[0]["findings"]
    assert "<table>" in h.read_text()


# ======================================================================
# Coverage for branches with no previous test
# ======================================================================

# ---------------- HTTP checks (no network: _http is faked) ----------------
def _headers(raw: str) -> http.client.HTTPMessage:
    return http.client.parse_headers(io.BytesIO(raw.replace("\n", "\r\n").encode() + b"\r\n"))


def _fake_http(monkeypatch, https=None, plain=None, paths=None):
    """https/plain: (status, header text[, body]) or an Exception to raise, for "/".
    paths: {path: spec} for other HTTPS paths; anything else is a 404."""
    def fake(host, port, path="/", tls=True, cafile=None, insecure=True, max_bytes=None):
        if path != "/":
            spec = (paths or {}).get(path, (404, ""))
        else:
            spec = https if tls else plain
        if isinstance(spec, Exception):
            raise spec
        body = spec[2] if len(spec) > 2 else b""
        return spec[0], _headers(spec[1]), body.encode() if isinstance(body, str) else body
    monkeypatch.setattr(ca, "_http", fake)


def test_http_hsts_short_max_age(monkeypatch):
    _fake_http(monkeypatch, https=(200, "Strict-Transport-Security: max-age=100\n"))
    r = ca.TargetResult("site", "x")
    ca.check_http(r, "h", 443, 0, None, False)
    assert statuses(r)["http.hsts"] == ca.WARN and "100s" in r.findings[0].detail


def test_http_hsts_missing(monkeypatch):
    _fake_http(monkeypatch, https=(200, ""))
    r = ca.TargetResult("site", "x")
    ca.check_http(r, "h", 443, 0, None, False)
    assert statuses(r)["http.hsts"] == ca.WARN


def test_http_cookie_flags(monkeypatch):
    _fake_http(monkeypatch, https=(200, "Set-Cookie: nosec=1; HttpOnly\n"
                                        "Set-Cookie: nohttp=1; Secure; Path=/\n"
                                        "Set-Cookie: good=1; secure; HTTPONLY\n"))
    r = ca.TargetResult("site", "x")
    ca.check_http(r, "h", 443, 0, None, False)
    s = statuses(r)
    assert s["cookie.nosec"] == ca.FAIL and s["cookie.nohttp"] == ca.WARN and s["cookie.good"] == ca.PASS


@pytest.mark.parametrize("plain,expected", [
    ((200, ""), ca.FAIL),                                    # served content over HTTP
    ((302, "Location: http://h/login\n"), ca.FAIL),          # redirects, but not to https
    ((301, "Location: HTTPS://h/\n"), ca.PASS),
    (ConnectionRefusedError("closed"), ca.PASS),             # port 80 not reachable
])
def test_http_redirect(monkeypatch, plain, expected):
    _fake_http(monkeypatch, https=(200, "Strict-Transport-Security: max-age=31536000\n"), plain=plain)
    r = ca.TargetResult("site", "x")
    ca.check_http(r, "h", 443, 80, None, False)
    assert statuses(r)["http.redirect"] == expected


def test_http_fetch_failure(monkeypatch):
    _fake_http(monkeypatch, https=OSError("reset"))
    r = ca.TargetResult("site", "x")
    ca.check_http(r, "h", 443, 80, None, False)
    assert statuses(r) == {"http.fetch": ca.INCONCLUSIVE}


# ---------------- certificate key / signature types ----------------
class _SigHashOverride:
    """Wrap a real cert but report a different signature hash. cryptography no
    longer *creates* SHA-1/MD5-signed certificates, but servers can still present them."""
    def __init__(self, cert, h):
        self._cert, self._h = cert, h

    def __getattr__(self, name):
        return getattr(self._cert, name)

    @property
    def signature_hash_algorithm(self):
        if isinstance(self._h, Exception):
            raise self._h
        return self._h


@pytest.mark.parametrize("h,expected", [(hashes.SHA1(), ca.FAIL), (hashes.MD5(), ca.FAIL)])
def test_cert_weak_signature_hash(h, expected):
    key = ec.generate_private_key(ec.SECP256R1())
    r = ca.TargetResult("site", "x")
    ca.analyze_cert(r, _SigHashOverride(make_cert(key, -1, 100), h))
    assert statuses(r)["cert.sighash"] == expected


def test_cert_unknown_signature_hash_does_not_crash():
    key = ec.generate_private_key(ec.SECP256R1())
    r = ca.TargetResult("site", "x")
    ca.analyze_cert(r, _SigHashOverride(make_cert(key, -1, 100), ValueError("unsupported")))
    assert statuses(r)["cert.sighash"] == ca.PASS and "unknown" in r.findings[-1].detail


@pytest.mark.filterwarnings("ignore:DSA is deprecated")
def test_cert_dsa_key():
    key = dsa.generate_private_key(2048)
    r = ca.TargetResult("site", "x")
    ca.analyze_cert(r, make_cert(key, -1, 100))
    assert statuses(r)["cert.key"] == ca.FAIL


def test_cert_ed25519_key():
    key = ed25519.Ed25519PrivateKey.generate()
    r = ca.TargetResult("site", "x")
    ca.analyze_cert(r, make_cert(key, -1, 100, h=None))
    s = statuses(r)
    assert s["cert.key"] == ca.PASS and s["cert.sighash"] == ca.PASS
    assert "Ed25519" in next(f.detail for f in r.findings if f.check == "cert.key")


def test_cert_small_ec_key():
    try:
        key = ec.generate_private_key(ec.SECP192R1())
    except Exception:
        pytest.skip("P-192 not supported by this OpenSSL build")
    r = ca.TargetResult("site", "x")
    ca.analyze_cert(r, make_cert(key, -1, 100))
    assert statuses(r)["cert.key"] == ca.FAIL


def test_cert_rsa_2048_passes_and_long_validity():
    r = ca.TargetResult("site", "x")
    ca.analyze_cert(r, make_cert(rsa.generate_private_key(65537, 2048), -1, 100))
    s = statuses(r)
    assert s["cert.key"] == ca.PASS and s["cert.expiry"] == ca.PASS and "cert.notbefore" not in s


# ---------------- iOS ATS ----------------
def test_ats_web_content_and_media_exceptions():
    r = ca.TargetResult("ipa", "x")
    ca.analyze_ats(r, {"NSAppTransportSecurity": {"NSAllowsArbitraryLoadsInWebContent": True,
                                                 "NSAllowsArbitraryLoadsForMedia": True}})
    s = statuses(r)
    assert s["ios.ats.arbitrary"] == ca.PASS
    assert s["ios.ats.NSAllowsArbitraryLoadsInWebContent"] == ca.WARN
    assert s["ios.ats.NSAllowsArbitraryLoadsForMedia"] == ca.WARN


def test_ats_temporary_exception_keys():
    r = ca.TargetResult("ipa", "x")
    ca.analyze_ats(r, {"NSAppTransportSecurity": {"NSExceptionDomains": {"old.example.com": {
        "NSTemporaryExceptionAllowsInsecureHTTPLoads": True,
        "NSTemporaryExceptionMinimumTLSVersion": "TLSv1.1"}}}})
    s = statuses(r)
    assert s["ios.ats.domain.old.example.com"] == ca.FAIL and s["ios.ats.tls.old.example.com"] == ca.FAIL


def test_ats_safe_domain_exception_has_no_findings():
    r = ca.TargetResult("ipa", "x")
    ca.analyze_ats(r, {"NSAppTransportSecurity": {"NSExceptionDomains": {"ok.example.com": {
        "NSIncludesSubdomains": True, "NSExceptionMinimumTLSVersion": "TLSv1.2"}}}})
    assert statuses(r) == {"ios.ats.arbitrary": ca.PASS, "ios.ats.pinning": ca.INFO}


def test_ats_missing_dict_is_secure():
    r = ca.TargetResult("ipa", "x")
    ca.analyze_ats(r, {"NSAppTransportSecurity": None})
    assert statuses(r) == {"ios.ats.arbitrary": ca.PASS, "ios.ats.pinning": ca.INFO}


def test_audit_ipa_bad_file(tmp_path):
    p = tmp_path / "bad.ipa"
    p.write_bytes(b"not a zip")
    assert statuses(ca.audit_ipa(str(p)))["ipa.open"] == ca.FAIL


def test_audit_ipa_without_info_plist(tmp_path):
    p = tmp_path / "noplist.ipa"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("Payload/Demo.app/Demo", b"binary")
        z.writestr("Payload/Demo.app/Frameworks/X.framework/Info.plist", b"nested, not the app's")
    assert statuses(ca.audit_ipa(str(p))) == {"ipa.plist": ca.FAIL}


def test_audit_ipa_scans_only_main_executable_and_known_ext(tmp_path):
    p = tmp_path / "c.ipa"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("Payload/Demo.app/Info.plist", plistlib.dumps({"CFBundleExecutable": "Demo"}))
        z.writestr("Payload/Demo.app/Demo", b"https://ok.example.com")
        z.writestr("Payload/Demo.app/OtherBinary", b"_CC_MD5")       # not the executable, no ext
        z.writestr("Payload/Demo.app/config.json", b'{"u": "http://cfg.example.com"}')
    s = statuses(ca.audit_ipa(str(p)))
    assert "code.md5" not in s and s["code.http_url"] == ca.WARN


# ---------------- Android Network Security Config ----------------
def test_audit_apk_with_nsc_file(tmp_path):
    p = tmp_path / "nsc.apk"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00binary")
        z.writestr("res/xml/network_security_config.xml", b"<network-security-config/>")
        z.writestr("classes.dex", make_dex([b"AES/GCM/NoPadding"]))
    s = statuses(ca.audit_apk(str(p)))
    # an NSC only applies if the manifest references it, which can't be read here
    assert s["apk.nsc"] in (ca.INCONCLUSIVE, ca.SKIP) and s["code.scan"] == ca.PASS


def test_audit_apk_ignores_meta_inf(tmp_path):
    p = tmp_path / "signed.apk"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("META-INF/CERT.txt", b"MD5\nhttp://signer.example.com")
        z.writestr("classes.dex", make_dex([b"SHA-256"]))
    s = statuses(ca.audit_apk(str(p)))
    assert "code.md5" not in s and "code.http_url" not in s


# ---------------- string-rule variants ----------------
@pytest.mark.parametrize("string,rule", [
    (b"ASIAABCDEFGHIJKLMNOP", "aws_key"),
    (b"PBEWithMD5AndDES", "des"),
    (b"PBEWithSHA1AndDESede", "des"),
    (b"DES/CBC/PKCS5Padding", "des"),
    (b"TripleDES", "des"),
    (b"ARC4", "rc4"),
    (b"ARCFOUR/ECB/NoPadding", "rc4"),
    (b"HmacMD5", "md5"),
    (b"MD5withRSA", "md5"),
    (b"_CC_MD5_Init", "md5"),
    (b"CC_MD5_Final", "md5"),
    (b"SHA1", "sha1"),
    (b"HmacSHA1", "sha1"),
    (b"SHA1withECDSA", "sha1"),
    (b"_CC_SHA1_Update", "sha1"),
    (b"Lorg/apache/http/conn/ssl/NoopHostnameVerifier;", "no_hostname"),
    (b"ALLOW_ALL_HOSTNAME_VERIFIER", "no_hostname"),
    (b"setAllowsAnyHTTPSCertificate:forHost:", "trust_all"),
    (b"-----BEGIN EC PRIVATE KEY-----", "private_key"),
    (b"-----BEGIN OPENSSH PRIVATE KEY-----", "private_key"),
    (b"-----BEGIN PRIVATE KEY-----", "private_key"),
    (b"-----BEGIN ENCRYPTED PRIVATE KEY-----", "private_key"),
    (b"Blowfish/ECB/PKCS5Padding", "ecb"),
])
def test_string_rule_variants(string, rule):
    got = {f.check for f in ca.scan_bytes({"classes.dex": make_dex([string])})}
    assert f"code.{rule}" in got, got


@pytest.mark.parametrize("string", [
    b"-----BEGIN PUBLIC KEY-----", b"-----BEGIN CERTIFICATE-----", b"AKIA1234", b"SHA-512",
    b"HmacSHA512", b"PBKDF2WithHmacSHA256", b"AES/CBC/PKCS5Padding",
])
def test_string_rule_non_matches(string):
    out = ca.scan_bytes({"classes.dex": make_dex([string])})
    assert [f.check for f in out] == ["code.scan"], out


@pytest.mark.parametrize("url", [
    b"http://localhost:8080/x", b"http://127.0.0.1/x", b"http://10.0.2.2:3000", b"http://www.w3.org/2000/svg",
    b"http://ns.adobe.com/xap/1.0/", b"http://www.apple.com/DTDs/PropertyList-1.0.dtd", b"http://xmlpull.org/v1",
])
def test_http_url_allowlist(url):
    out = ca.scan_bytes({"a.xml": url})
    assert [f.check for f in out] == ["code.scan"], out


def test_scan_sample_and_file_lists_are_capped():
    blobs = {f"f{i}.txt": f"http://h{i}.example.com".encode() for i in range(8)}
    (f,) = ca.scan_bytes(blobs)
    assert f.check == "code.http_url" and "..." in f.detail and f.detail.count("example.com") == 5


# ---------------- malformed dex robustness ----------------
def test_dex_header_claims_too_many_strings():
    dex = bytearray(make_dex([b"MD5"]))
    dex[0x38:0x3C] = (10_000).to_bytes(4, "little")
    assert ca.dex_strings(bytes(dex)) is None
    # falls back to printable-run extraction instead of crashing
    assert any(f.check == "code.md5" for f in ca.scan_bytes({"classes.dex": bytes(dex)}))


def test_dex_truncated_string_data_is_skipped():
    dex = make_dex([b"MD5", b"SHA-1-and-a-long-tail"])
    strs = ca.dex_strings(dex[:-5])  # last string loses its terminating NUL
    assert strs == [b"MD5"]


def test_dex_string_offset_out_of_range():
    dex = bytearray(make_dex([b"MD5", b"RC4"]))
    dex[0x70 + 4:0x70 + 8] = (0xFFFFFF).to_bytes(4, "little")  # second id points past EOF
    assert ca.dex_strings(bytes(dex)) == [b"MD5"]


@pytest.mark.parametrize("data", [b"", b"dex\n", b"dex\n035\x00" + b"\x00" * 10])
def test_dex_too_short(data):
    assert ca.dex_strings(data) is None


# ---------------- bad host:port input ----------------
@pytest.mark.parametrize("spec", ["host:abc", "[::1]:x", "host:"])
def test_parse_hostport_rejects_bad_port(spec):
    with pytest.raises(ValueError):
        ca.parse_hostport(spec)


@pytest.mark.xfail(strict=True, raises=ValueError,
                   reason="known bug: bad --site port crashes with a traceback instead of an argparse error")
def test_cli_bad_site_port_is_a_usage_error():
    with pytest.raises(SystemExit) as e:
        ca.main(["--site", "host:abc", "--no-color"])
    assert e.value.code == 2


# ---------------- openssl_supports_mlkem ----------------
def test_mlkem_probe_missing_binary(monkeypatch):
    monkeypatch.setattr(ca.shutil, "which", lambda b: None)
    assert ca.openssl_supports_mlkem("nope") is False


@pytest.mark.parametrize("out,expected", [
    ("  ML-KEM-512 @ default\n  ML-KEM-768 @ default\n  X25519MLKEM768 @ default\n", True),
    ("  RSA @ default\n  EC @ default\n", False),
    ("", False),
])
def test_mlkem_probe_parses_output(monkeypatch, out, expected):
    monkeypatch.setattr(ca.shutil, "which", lambda b: "/usr/bin/openssl")
    monkeypatch.setattr(ca.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=out, stderr="", returncode=0))
    assert ca.openssl_supports_mlkem() is expected


def test_mlkem_probe_subprocess_error(monkeypatch):
    def boom(*a, **k):
        raise subprocess.TimeoutExpired("openssl", 10)
    monkeypatch.setattr(ca.shutil, "which", lambda b: "/usr/bin/openssl")
    monkeypatch.setattr(ca.subprocess, "run", boom)
    assert ca.openssl_supports_mlkem() is False


@pytest.mark.parametrize("line", ["Server Temp Key: X25519MLKEM768, 1216 bits", "group: X25519MLKEM768"])
def test_pq_output_format_variants(monkeypatch, line):
    monkeypatch.setattr(ca, "openssl_supports_mlkem", lambda b: True)
    monkeypatch.setattr(ca.shutil, "which", lambda b: "/usr/bin/openssl")
    monkeypatch.setattr(ca.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=line + "\n", stderr="", returncode=0))
    r = ca.TargetResult("site", "x")
    ca.check_pq(r, "h", 443)
    assert statuses(r)["pq.hybrid_kex"] == ca.PASS


def test_pq_ipv6_host_is_bracketed(monkeypatch):
    seen = {}
    monkeypatch.setattr(ca, "openssl_supports_mlkem", lambda b: True)
    monkeypatch.setattr(ca.shutil, "which", lambda b: "/usr/bin/openssl")

    def run(cmd, **k):
        seen["cmd"] = cmd
        return SimpleNamespace(stdout="", stderr="", returncode=1)
    monkeypatch.setattr(ca.subprocess, "run", run)
    ca.check_pq(ca.TargetResult("site", "x"), "::1", 8443)
    assert seen["cmd"][seen["cmd"].index("-connect") + 1] == "[::1]:8443"


# ---------------- CLI and reports ----------------
def test_cli_no_targets_is_usage_error(capsys):
    with pytest.raises(SystemExit) as e:
        ca.main([])
    assert e.value.code == 2 and "no targets" in capsys.readouterr().err


def test_cli_targets_file_and_exit_codes(tmp_path, capsys):
    apk = tmp_path / "risky.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("classes.dex", make_dex([b"MD5"]))  # WARN only
    ipa = tmp_path / "secure.ipa"
    make_ipa(ipa, {"CFBundleExecutable": "Demo"}, binary=b"https://api.example.com")
    tf = tmp_path / "targets.txt"
    tf.write_text(f"apk {apk}   # trailing comment\nipa {ipa}\n")

    assert ca.main(["--targets", str(tf), "--no-color"]) == 0                     # default --fail-on fail
    assert ca.main(["--targets", str(tf), "--no-color", "--fail-on", "warn"]) == 1
    out = capsys.readouterr().out
    assert f"[apk] {apk}" in out and f"[ipa] {ipa}" in out and "code.md5" in out


def test_cli_bad_targets_file(tmp_path):
    tf = tmp_path / "t.txt"
    tf.write_text("site\n")  # kind with no value
    with pytest.raises(ValueError):
        ca.main(["--targets", str(tf)])


def _sample_results():
    r = ca.TargetResult("site", "<script>alert(1)</script>:443")
    r.add("cookie.<img src=x>", ca.FAIL, "detail with <b>tags</b> & \"quotes\"", "fix <now>")
    r.add("ok.check", ca.PASS, "all good")
    r.add("skipped", ca.SKIP, "not run")
    r.add("note", ca.INFO, "info only", "maybe do X")
    return [r]


def test_print_console_hides_pass_and_skip_unless_verbose(capsys):
    ca.print_console(_sample_results(), color=False)
    out = capsys.readouterr().out
    assert "cookie.<img src=x>" in out and "fix: fix <now>" in out and "fix: maybe do X" in out
    assert "ok.check" not in out and "skipped" not in out
    assert "summary: FAIL=1, WARN=0, INFO=1, PASS=1" in out
    assert "\033[" not in out

    ca.print_console(_sample_results(), color=False, verbose=True)
    out = capsys.readouterr().out
    assert "ok.check" in out and "skipped" in out


def test_print_console_color():
    buf = io.StringIO()
    old, sys.stdout = sys.stdout, buf
    try:
        ca.print_console(_sample_results(), color=True)
    finally:
        sys.stdout = old
    assert "\033[31mFAIL\033[0m" in buf.getvalue()


def test_html_report_escapes_untrusted_text(tmp_path):
    p = tmp_path / "r.html"
    ca.write_html(_sample_results(), str(p))
    doc = p.read_text(encoding="utf-8")
    assert "<script>" not in doc and "<img" not in doc and "<b>tags" not in doc
    assert "&lt;script&gt;" in doc and "&lt;img src=x&gt;" in doc and "&amp;" in doc
    assert doc.count("<tr class='FAIL'>") == 1


def test_json_report_shape(tmp_path):
    apk = tmp_path / "a.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("classes.dex", make_dex([b"RC4"]))
    j = tmp_path / "r.json"
    rc = ca.main(["--apk", str(apk), "--json", str(j), "--no-color"])
    data = json.loads(j.read_text(encoding="utf-8"))
    assert rc == 1 and data[0]["kind"] == "apk" and data[0]["worst"] == ca.FAIL
    assert {"check", "status", "detail", "fix"} <= set(data[0]["findings"][0])


def test_exit_code_edge_cases():
    assert ca.exit_code([], "warn") == 0
    r = ca.TargetResult("site", "x")
    assert r.worst == ca.PASS
    r.add("s", ca.SKIP, "")
    r.add("i", ca.INFO, "")
    assert r.worst == ca.INFO and ca.exit_code([r], "warn") == 0


# ---------------- F1: Finding refs/mode + Set-Cookie parser ----------------
def test_finding_defaults_are_passive_with_no_refs():
    r = ca.TargetResult("site", "x")
    r.add("c", ca.PASS, "d")
    f = r.findings[0]
    assert f.refs == [] and f.mode == ca.PASSIVE


def test_finding_refs_are_copied_not_shared():
    refs = ["CWE-614"]
    r = ca.TargetResult("site", "x")
    r.add("a", ca.FAIL, "d", refs=refs, mode=ca.LIGHT_ACTIVE)
    r.add("b", ca.FAIL, "d")
    refs.append("mutated")
    assert r.findings[0].refs == ["CWE-614"] and r.findings[0].mode == ca.LIGHT_ACTIVE
    assert r.findings[1].refs == []


@pytest.mark.parametrize("raw,expected", [
    ("sid=abc; Secure; HttpOnly",
     ("sid", "abc", {"secure": "", "httponly": ""})),
    ("__Host-s=v; Path=/; SameSite=Lax; Domain=Example.COM; Max-Age=3600",
     ("__Host-s", "v", {"path": "/", "samesite": "Lax", "domain": "Example.COM", "max-age": "3600"})),
    # Expires contains a comma; SimpleCookie-style splitting must not break on it
    ("id=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; secure",
     ("id", "1", {"expires": "Wed, 21 Oct 2026 07:28:00 GMT", "secure": ""})),
    # value containing '=' (base64 padding) stays intact
    ("tok=YWJj==; HttpOnly", ("tok", "YWJj==", {"httponly": ""})),
    # unknown attributes, odd spacing, empty segments, Partitioned flag
    ("  a = b ;;  Partitioned ; X-Custom=1 ;", ("a", "b", {"partitioned": "", "x-custom": "1"})),
    # first occurrence of a repeated attribute wins
    ("d=1; SameSite=None; SameSite=Strict", ("d", "1", {"samesite": "None"})),
    # nameless cookie (RFC 6265 5.2)
    ("justvalue; Secure", ("", "justvalue", {"secure": ""})),
])
def test_parse_set_cookie(raw, expected):
    assert ca.parse_set_cookie(raw) == expected


def test_cookie_findings_carry_cwe_refs(monkeypatch):
    _fake_http(monkeypatch, https=(200, "Set-Cookie: nosec=1; HttpOnly\n"
                                        "Set-Cookie: nohttp=1; Secure\n"
                                        "Set-Cookie: weird=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; HttpOnly\n"))
    r = ca.TargetResult("site", "x")
    ca.check_http(r, "h", 443, 0, None, False)
    by = {f.check: f for f in r.findings}
    assert by["cookie.nosec"].refs == ["CWE-614", "WSTG-SESS-02"]
    assert by["cookie.nohttp"].refs == ["CWE-1004", "WSTG-SESS-02"]
    assert by["cookie.weird"].status == ca.PASS


def test_refs_rendered_in_console_html_and_json(tmp_path, capsys):
    r = ca.TargetResult("site", "x")
    r.add("c", ca.FAIL, "d", "fix", refs=["CWE-<1>", "ASVS 3.4.1"])
    r.add("p", ca.PASS, "ok", refs=["CWE-2"])
    ca.print_console([r], color=False, verbose=True)
    out = capsys.readouterr().out
    assert "refs: CWE-<1>, ASVS 3.4.1" in out and "refs: CWE-2" not in out

    p = tmp_path / "r.html"
    ca.write_html([r], str(p))
    assert "refs: CWE-&lt;1&gt;, ASVS 3.4.1" in p.read_text(encoding="utf-8")

    data = json.loads(json.dumps([ca.asdict(r)]))
    assert data[0]["findings"][0]["refs"] == ["CWE-<1>", "ASVS 3.4.1"]
    assert data[0]["findings"][0]["mode"] == "passive"


# ---------------- X4: secret redaction ----------------
@pytest.mark.parametrize("secret", ["AKIAIOSFODNN7EXAMPLE", b"AKIAIOSFODNN7EXAMPLE",
                                    "sk_live_" + "a1B2" * 10, "short", "", "pässwörd-ünïcode-1234"])
def test_redact_never_contains_full_secret(secret):
    out = ca.redact(secret)
    text = secret.decode() if isinstance(secret, bytes) else secret
    if len(text) >= 4:
        assert text not in out
    assert "sha256:" in out and f"len {len(text.encode('utf-8').decode('latin-1'))}" in out


def test_redact_shape_and_fingerprint_stable():
    out = ca.redact("AKIAIOSFODNN7EXAMPLE")
    assert out.startswith("AKIA…MPLE (len 20, sha256:")
    assert ca.redact(b"AKIAIOSFODNN7EXAMPLE") == out  # str and bytes agree
    assert ca.redact("AKIAIOSFODNN7EXAMPLF") != out  # one char changes fingerprint


def test_redact_short_values_reveal_at_most_a_quarter():
    assert ca.redact("abc").startswith("… (len 3")  # nothing shown
    assert ca.redact("abcdefgh").startswith("ab…gh (len 8")  # 2 of 8 each side
    assert ca.redact("x" * 100, keep=4).startswith("xxxx…xxxx (len 100")


def test_scan_redacts_aws_keys_in_every_output(tmp_path, capsys):
    key = b"AKIAIOSFODNN7EXAMPLE"
    findings = ca.scan_bytes({"classes.dex": make_dex([key, b"AES/ECB/PKCS5Padding"])})
    by = {f.check: f for f in findings}
    assert key.decode() not in by["code.aws_key"].detail
    assert "AKIA…MPLE" in by["code.aws_key"].detail
    assert "AES/ECB/PKCS5Padding" in by["code.ecb"].detail  # non-secret rules unchanged

    r = ca.TargetResult("apk", "x.apk")
    r.findings.extend(findings)
    ca.print_console([r], color=False, verbose=True)
    p = tmp_path / "r.html"
    ca.write_html([r], str(p))
    blob = capsys.readouterr().out + p.read_text(encoding="utf-8") + json.dumps(ca.asdict(r))
    assert key.decode() not in blob


# ---------------- X5: inconclusive status ----------------
def test_inconclusive_never_fails_a_run_and_outranks_pass():
    r = ca.TargetResult("site", "x")
    r.add("ok", ca.PASS, "fine")
    r.add("net", ca.INCONCLUSIVE, "timed out")
    assert r.worst == ca.INCONCLUSIVE
    assert ca.exit_code([r], "fail") == 0 and ca.exit_code([r], "warn") == 0


def test_inconclusive_shown_in_console_and_html(tmp_path, capsys):
    r = ca.TargetResult("site", "x")
    r.add("net", ca.INCONCLUSIVE, "timed out", "retry later")
    ca.print_console([r], color=False)
    out = capsys.readouterr().out
    assert "INCONCLUSIVE  net: timed out" in out and "fix: retry later" in out
    assert out.rstrip().endswith("INCONCLUSIVE=1")
    p = tmp_path / "r.html"
    ca.write_html([r], str(p))
    assert "<tr class='INCONCLUSIVE'>" in p.read_text(encoding="utf-8")


def test_summary_omits_inconclusive_when_zero(capsys):
    r = ca.TargetResult("site", "x")
    r.add("ok", ca.PASS, "fine")
    ca.print_console([r], color=False)
    assert "INCONCLUSIVE" not in capsys.readouterr().out


def test_ipa_corrupt_plist_is_inconclusive_not_a_crash(tmp_path):
    p = tmp_path / "bad.ipa"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("Payload/Demo.app/Info.plist", b"\x00not a plist")
        z.writestr("Payload/Demo.app/Demo", b"")
    s = statuses(ca.audit_ipa(str(p)))
    assert s["ipa.plist"] == ca.INCONCLUSIVE and "code.scan" in s


# ---------------- X2: standards refs on every finding ----------------
@pytest.mark.parametrize("check,must_have", [
    ("tls.TLSv1.0", "ASVS 5.0 12.1.1"),
    ("cipher.cbc", "ASVS 5.0 12.1.2"),
    ("cert.key", "NIST IR 8547"),
    ("cert.sighash", "CWE-328"),
    ("http.hsts", "WSTG-CONF-07"),
    ("cookie.my.dotted.name", "WSTG-SESS-02"),
    ("ios.ats.tls.api.example.com", "MASVS-NETWORK-1"),  # dotted domain in id
    ("code.private_key", "CWE-321"),
    ("code.aws_key", "CWE-798"),
])
def test_refs_for_longest_prefix(check, must_have):
    assert must_have in ca.refs_for(check)


@pytest.mark.parametrize("check", ["connect", "http.fetch", "apk.open", "ipa.open", "code.scan", "code.scan_limit",
                                   "dns.lookup"])
def test_operational_results_have_no_refs(check):
    assert ca.refs_for(check) == []


def test_refs_are_well_formed_and_unique():
    rx = re.compile(r"^(CWE-\d+|ASVS 5\.0 \d+\.\d+\.\d+|WSTG-[A-Z]+-\d\d|PCI DSS \d+(\.\d+)*"
                    r"|NIST IR 8547|NIST SP 800-\d+[A-Za-z]*\d*|MASVS-[A-Z]+-\d|MASTG-TEST-\d{4}|CVE-\d{4}-\d{4,}|RFC \d{4,5})$")
    for key, refs in ca.REFS.items():
        # an empty list is an explicit "no refs" override of a broader prefix
        assert refs or any(key.startswith(k + ".") for k in ca.REFS), key
        assert len(refs) == len(set(refs)), key
        for ref in refs:
            assert rx.match(ref), (key, ref)


def test_every_string_rule_has_refs():
    for rid, *_ in ca.STRING_RULES:
        assert ca.refs_for(f"code.{rid}"), rid


def test_scan_findings_get_refs_without_going_through_add():
    by = {f.check: f for f in ca.scan_bytes({"classes.dex": RISKY_DEX})}
    assert "CWE-327" in by["code.ecb"].refs and "MASVS-CRYPTO-1" in by["code.ecb"].refs


def test_explicit_refs_merge_first_without_duplicates():
    f = ca.Finding("cert.key", ca.FAIL, "d", refs=["CWE-326", "X-EXTRA"])
    assert f.refs[:2] == ["CWE-326", "X-EXTRA"] and f.refs.count("CWE-326") == 1
    assert "NIST IR 8547" in f.refs


# ---------------- X1: profiles and --as-of ----------------
def test_profiles_available():
    assert ca.available_profiles() == ["baseline", "mozilla-intermediate", "mozilla-modern", "nist"]


def test_baseline_file_matches_builtin_defaults():
    loaded = ca.load_profile("baseline")
    for f in ("tls_versions", "tls12_ciphers", "cert_types", "rsa_min_bits", "hsts_min_age",
              "max_cert_lifetime_days", "pq_missing", "rules", "as_of"):
        assert getattr(loaded, f) == getattr(ca.BASELINE, f), f


def test_mozilla_profiles_load_from_vendored_json():
    inter = ca.load_profile("mozilla-intermediate")
    assert inter.tls_versions == ("TLSv1.2", "TLSv1.3")
    assert "ECDHE-RSA-AES128-GCM-SHA256" in inter.tls12_ciphers and len(inter.tls12_ciphers) == 6
    assert inter.hsts_min_age == 63072000 and inter.max_cert_lifetime_days == 366
    assert inter.rsa_min_bits == 2048 and inter.pq_missing == ca.WARN
    modern = ca.load_profile("mozilla-modern")
    assert modern.tls_versions == ("TLSv1.3",) and modern.tls12_ciphers == frozenset()
    assert modern.cert_types == ("ecdsa",) and modern.max_cert_lifetime_days == 90
    assert modern.rsa_min_bits == 2048  # Mozilla gives null; parent floor kept


def test_unknown_profile_and_bad_rules_rejected(tmp_path):
    with pytest.raises(ValueError, match="unknown profile"):
        ca.load_profile("nope")
    with pytest.raises(ValueError, match="unknown profile"):
        ca.load_profile("_comment")
    (tmp_path / "profiles.json").write_text(json.dumps({
        "a": {"extends": "b"}, "b": {"extends": "a"},
        "badstatus": {"rules": [{"id": "r", "check": "c", "status": "MAYBE", "detail": "d"}]},
        "badop": {"rules": [{"id": "r", "check": "c", "status": "WARN", "detail": "d", "match": {"x": {"approx": 1}}}]},
    }))
    with pytest.raises(ValueError, match="loop"):
        ca.load_profile("a", profile_dir=str(tmp_path))
    with pytest.raises(ValueError, match="bad status"):
        ca.load_profile("badstatus", profile_dir=str(tmp_path))
    with pytest.raises(ValueError, match="operator"):
        ca.load_profile("badop", profile_dir=str(tmp_path))


@pytest.mark.parametrize("match,facts,ok", [
    ({}, {}, True),
    ({"alg": ["rsa", "ecdsa"]}, {"alg": "rsa"}, True),
    ({"alg": ["rsa", "ecdsa"]}, {"alg": "dsa"}, False),
    ({"hybrid": False}, {"hybrid": False}, True),
    ({"hybrid": False}, {"hybrid": True}, False),
    ({"bits": {"lt": 2048}}, {"bits": 1024}, True),
    ({"bits": {"ge": 2048, "lt": 3072}}, {"bits": 3072}, False),
    ({"bits": {"lt": 2048}}, {}, False),  # missing fact never matches
])
def test_rule_matching(match, facts, ok):
    assert ca.Rule("r", "c", ca.WARN, "d", match).matches(facts) is ok


def test_rule_effective_window_is_half_open():
    r = ca.Rule("r", "c", ca.WARN, "d", effective_from=dt.date(2031, 1, 1), effective_until=dt.date(2036, 1, 1))
    assert not r.active(dt.date(2030, 12, 31))
    assert r.active(dt.date(2031, 1, 1)) and r.active(dt.date(2035, 12, 31))
    assert not r.active(dt.date(2036, 1, 1))


@pytest.mark.parametrize("as_of,expected", [
    (dt.date(2030, 12, 31), None),
    (dt.date(2031, 1, 1), ca.WARN),
    (dt.date(2036, 1, 1), ca.FAIL),
])
def test_nist_signature_rules_by_date(as_of, expected):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = make_cert(key, -1, 100)
    r = ca.TargetResult("site", "x")
    # pin the cert check to real time; only the dated rules move with as_of
    ca.analyze_cert(r, cert, now=NOW, profile=ca.load_profile("nist", as_of))
    s = statuses(r)
    dated = {k: v for k, v in s.items() if k.startswith("cert.key.nist_")}
    if expected is None:
        assert dated == {}
    else:
        assert list(dated.values()) == [expected]
        f = next(f for f in r.findings if f.check in dated)
        assert "NIST IR 8547 Table 2" in f.refs and "NIST IR 8547" in f.refs


def test_as_of_moves_certificate_expiry():
    cert = make_cert(ec.generate_private_key(ec.SECP256R1()), -1, 100)
    r = ca.TargetResult("site", "x")
    ca.analyze_cert(r, cert, profile=ca.load_profile("baseline", (NOW + dt.timedelta(days=200)).date()))
    assert statuses(r)["cert.expiry"] == ca.FAIL


def test_mozilla_modern_cert_type_and_lifetime():
    r = ca.TargetResult("site", "x")
    ca.analyze_cert(r, make_cert(rsa.generate_private_key(65537, 2048), -1, 200),
                    profile=ca.load_profile("mozilla-modern"))
    s = statuses(r)
    assert s["cert.type"] == ca.WARN and s["cert.lifetime"] == ca.WARN and s["cert.key"] == ca.PASS
    r = ca.TargetResult("site", "x")
    ca.analyze_cert(r, make_cert(ec.generate_private_key(ec.SECP256R1()), -1, 60),
                    profile=ca.load_profile("mozilla-modern"))
    assert "cert.type" not in statuses(r) and "cert.lifetime" not in statuses(r)


def test_baseline_adds_no_profile_findings():
    r = ca.TargetResult("site", "x")
    ca.analyze_cert(r, make_cert(rsa.generate_private_key(65537, 2048), -1, 500))
    assert set(statuses(r)) == {"cert.expiry", "cert.key", "cert.sighash"}


def test_cipher_profile_allowlist(monkeypatch):
    offered = ["ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-CCM", "AES128-SHA"]
    monkeypatch.setattr(ca, "_client_ciphers_tls12", lambda: offered)
    monkeypatch.setattr(ca, "_handshake", lambda *a, **k: ("TLSv1.2", None, b""))
    r = ca.TargetResult("site", "x")
    ca.check_ciphers(r, "h", 443, ["TLSv1.2"], profile=ca.load_profile("mozilla-intermediate"))
    by = {f.check: f for f in r.findings}
    # only *strong* ciphers outside the list go here; AES128-SHA is already cipher.no_fs
    assert by["cipher.profile"].status == ca.WARN
    assert "ECDHE-ECDSA-AES256-CCM" in by["cipher.profile"].detail
    assert "AES128-SHA" not in by["cipher.profile"].detail
    r = ca.TargetResult("site", "x")
    ca.check_ciphers(r, "h", 443, ["TLSv1.2"])
    assert "cipher.profile" not in statuses(r)


def test_hsts_threshold_follows_profile(monkeypatch):
    _fake_http(monkeypatch, https=(200, "Strict-Transport-Security: max-age=31536000\n"))
    r = ca.TargetResult("site", "x")
    ca.check_http(r, "h", 443, 0, None, False)
    assert statuses(r)["http.hsts"] == ca.PASS
    r = ca.TargetResult("site", "x")
    ca.check_http(r, "h", 443, 0, None, False, profile=ca.load_profile("mozilla-intermediate"))
    f = next(f for f in r.findings if f.check == "http.hsts")
    assert f.status == ca.WARN and "63072000 (730 days)" in f.fix


def test_pq_missing_status_and_nist_kex_rule(monkeypatch):
    monkeypatch.setattr(ca, "openssl_supports_mlkem", lambda b: True)
    monkeypatch.setattr(ca.shutil, "which", lambda b: "/usr/bin/openssl")
    monkeypatch.setattr(ca.subprocess, "run", lambda *a, **k: SimpleNamespace(
        returncode=0, stdout="Negotiated TLS1.3 group: X25519\n", stderr=""))
    r = ca.TargetResult("site", "x")
    ca.check_pq(r, "h", 443, profile=ca.load_profile("mozilla-intermediate"))
    assert statuses(r) == {"pq.hybrid_kex": ca.WARN}
    r = ca.TargetResult("site", "x")
    ca.check_pq(r, "h", 443, profile=ca.load_profile("nist", dt.date(2033, 6, 1)))
    assert statuses(r) == {"pq.hybrid_kex": ca.INFO, "pq.hybrid_kex.nist_kex_deprecated": ca.WARN}


def test_pq_skip_never_triggers_dated_rules(monkeypatch):
    monkeypatch.setattr(ca, "openssl_supports_mlkem", lambda b: False)
    r = ca.TargetResult("site", "x")
    ca.check_pq(r, "h", 443, profile=ca.load_profile("nist", dt.date(2040, 1, 1)))
    assert statuses(r) == {"pq.hybrid_kex": ca.SKIP}


def test_live_mozilla_modern(strong_server):
    r = ca.audit_site(f"{HOST}:{strong_server.port}", cafile=strong_server.crt,
                      http_port=strong_server.hport, profile=ca.load_profile("mozilla-modern"))
    s = statuses(r)
    assert s["profile"] == ca.INFO
    assert s["tls.TLSv1.2"] == ca.WARN       # modern = TLS 1.3 only
    assert s["http.hsts"] == ca.WARN         # 1 year < 2 years
    assert s["cert.lifetime"] == ca.WARN     # 201 days > 90
    assert "cert.type" not in s              # ECDSA is fine


def test_cli_profile_and_as_of(strong_server, tmp_path):
    out = tmp_path / "r.json"
    code = ca.main(["--site", f"{HOST}:{strong_server.port}", "--cafile", strong_server.crt,
                    "--http-port", str(strong_server.hport), "--profile", "nist",
                    "--as-of", "2036-06-01", "--json", str(out), "--no-color"])
    checks = {f["check"]: f["status"] for f in json.loads(out.read_text())[0]["findings"]}
    assert checks["cert.key.nist_sig_disallowed"] == ca.FAIL and code == 1
    assert checks["cert.expiry"] == ca.FAIL  # 200-day cert, evaluated in 2036


@pytest.mark.parametrize("args", [["--as-of", "2031-13-01"], ["--profile", "nope"]])
def test_cli_profile_usage_errors(args):
    with pytest.raises(SystemExit) as e:
        ca.main(["--site", "localhost", *args])
    assert e.value.code == 2


def test_missing_profiles_dir_falls_back_to_baseline(tmp_path):
    assert ca.available_profiles(str(tmp_path)) == ["baseline"]
    p = ca.load_profile("baseline", dt.date(2031, 1, 1), profile_dir=str(tmp_path))
    assert p.rules == () and p.hsts_min_age == ca.BASELINE.hsts_min_age and p.as_of.year == 2031
    with pytest.raises(ValueError, match="needs"):
        ca.load_profile("nist", profile_dir=str(tmp_path))


# ---------------- M5: FairPlay / Mach-O encryption ----------------
def make_macho(cryptid=None, is64=True, big=False, payload=b""):
    e = ">" if big else "<"
    magic = 0xFEEDFACF if is64 else 0xFEEDFACE
    cmds = struct.pack(e + "II", 0x1B, 24) + b"\0" * 16  # LC_UUID first, so we must walk past it
    if cryptid is not None:
        cmd, size = (0x2C, 24) if is64 else (0x21, 20)
        cmds += struct.pack(e + "IIIII", cmd, size, 0x4000, 0x1000, cryptid) + (b"\0" * 4 if is64 else b"")
    ncmds = 2 if cryptid is not None else 1
    hdr = struct.pack(e + "IiiIIII", magic, 0x0100000C, 0, 2, ncmds, len(cmds), 0) + (b"\0" * 4 if is64 else b"")
    return hdr + cmds + payload


def make_fat(*slices, fat64=False):
    n, step = len(slices), 0x1000
    out = struct.pack(">II", 0xCAFEBABF if fat64 else 0xCAFEBABE, n)
    for i, sl in enumerate(slices):
        off = step * (i + 1)
        out += (struct.pack(">iiQQII", 0, 0, off, len(sl), 12, 0) if fat64
                else struct.pack(">iiIII", 0, 0, off, len(sl), 12))
    body = bytearray(step * (n + 1))
    for i, sl in enumerate(slices):
        body[step * (i + 1): step * (i + 1) + len(sl)] = sl
    body[:len(out)] = out
    return bytes(body)


@pytest.mark.parametrize("data,expected", [
    (make_macho(1), [1]),
    (make_macho(0), [0]),
    (make_macho(None), [0]),                       # no LC_ENCRYPTION_INFO at all
    (make_macho(1, is64=False), [1]),
    (make_macho(1, big=True), [1]),
    (make_macho(1, is64=False, big=True), [1]),
    (make_fat(make_macho(0), make_macho(1)), [0, 1]),
    (make_fat(make_macho(1), fat64=True), [1]),
    (b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\0" * 64, None),  # Java class file, same magic
    (make_macho(1)[:30], None),                    # truncated
    (b"just some bytes", None),
    (b"", None),
])
def test_macho_encryption(data, expected):
    assert ca.macho_encryption(data) == expected


def test_ipa_fairplay_encrypted_binary_is_inconclusive_not_clean(tmp_path):
    p = tmp_path / "store.ipa"
    # strings inside an encrypted binary are ciphertext noise and must not be reported
    make_ipa(p, {"CFBundleExecutable": "Demo"}, make_macho(1, payload=b"\0AKIAABCDEFGHIJKLMNOP\0"))
    r = ca.audit_ipa(str(p))
    s = statuses(r)
    assert s["ipa.fairplay"] == ca.INCONCLUSIVE
    assert s["code.scan"] == ca.INCONCLUSIVE and "code.aws_key" not in s
    assert r.worst == ca.INCONCLUSIVE


def test_ipa_plain_binary_passes_fairplay_and_is_scanned(tmp_path):
    p = tmp_path / "dev.ipa"
    make_ipa(p, {"CFBundleExecutable": "Demo"}, make_macho(0, payload=b"\0AKIAABCDEFGHIJKLMNOP\0"))
    s = statuses(ca.audit_ipa(str(p)))
    assert s["ipa.fairplay"] == ca.PASS and s["code.aws_key"] == ca.FAIL


def test_ipa_non_macho_binary_has_no_fairplay_finding(tmp_path):
    p = tmp_path / "x.ipa"
    make_ipa(p, {"CFBundleExecutable": "Demo"}, b"not mach-o")
    assert "ipa.fairplay" not in statuses(ca.audit_ipa(str(p)))


# ---------------- M3: Cipher.getInstance argument resolution ----------------
CIPHER_STRINGS = [b"Ljavax/crypto/Cipher;", b"getInstance", b"Lcom/app/A;", b"run", b"helper", b"other",
                  b"AES", b"AES/GCM/NoPadding", b"RSA/ECB/PKCS1Padding", b"DESede/CBC/PKCS5Padding"]
S = {s.decode(): i for i, s in enumerate(CIPHER_STRINGS)}
GET_INSTANCE, OTHER_STATIC = 0, 3  # method ids below


def const_string(reg, sidx):
    return [0x1A | reg << 8, sidx]


def const_string_jumbo(reg, sidx):
    return [0x1B | reg << 8, sidx & 0xFFFF, sidx >> 16]


def invoke_static(midx, *regs):
    r = list(regs) + [0] * (5 - len(regs))
    return [0x71 | len(regs) << 12 | r[4] << 8, midx, r[0] | r[1] << 4 | r[2] << 8 | r[3] << 12]


def invoke_static_range(midx, first, count):
    return [0x77 | count << 8, midx, first]


def move_object(dst, src):
    return [0x07 | (src << 4 | dst) << 8]


def sget_object(reg, field=0):
    return [0x62 | reg << 8, field]


RETURN_VOID = [0x0E]


def make_code_dex(methods, strings=CIPHER_STRINGS):
    """methods: {name: insn units} for class Lcom/app/A; (direct methods).

    Tables: types [Cipher, A]; method ids [Cipher.getInstance, A.run, A.helper, A.other].
    """
    names = {"run": 1, "helper": 2, "other": 3}
    types = [S["Ljavax/crypto/Cipher;"], S["Lcom/app/A;"]]
    mids = [(0, S["getInstance"]), (1, S["run"]), (1, S["helper"]), (1, S["other"])]
    str_ids_off = 0x70
    type_ids_off = str_ids_off + 4 * len(strings)
    mids_off = type_ids_off + 4 * len(types)
    cdefs_off = mids_off + 8 * len(mids)
    data_off = cdefs_off + 32
    data = bytearray()

    def uleb(n):
        out = b""
        while True:
            b, n = n & 0x7F, n >> 7
            out += bytes([b | (0x80 if n else 0)])
            if not n:
                return out

    sids = []
    for s in strings:
        sids.append(data_off + len(data))
        data += uleb(len(s)) + s + b"\0"
    code_offs = {}
    for name, insns in methods.items():
        while (data_off + len(data)) % 4:
            data += b"\0"
        code_offs[name] = data_off + len(data)
        data += struct.pack("<HHHHII", 4, 0, 2, 0, 0, len(insns)) + struct.pack(f"<{len(insns)}H", *insns)
    cdata_off = data_off + len(data)
    ordered = sorted(methods, key=lambda n: names[n])
    data += uleb(0) + uleb(0) + uleb(len(ordered)) + uleb(0)
    prev = 0
    for name in ordered:
        data += uleb(names[name] - prev) + uleb(9) + uleb(code_offs[name])
        prev = names[name]
    hdr = bytearray(0x70)
    hdr[0:8] = b"dex\n035\0"
    struct.pack_into("<II", hdr, 0x38, len(strings), str_ids_off)
    struct.pack_into("<8I", hdr, 0x40, len(types), type_ids_off, 0, 0, 0, 0, len(mids), mids_off)
    struct.pack_into("<II", hdr, 0x60, 1, cdefs_off)
    body = b"".join(struct.pack("<I", o) for o in sids)
    body += b"".join(struct.pack("<I", t) for t in types)
    body += b"".join(struct.pack("<HHI", c, 0, n) for c, n in mids)
    body += struct.pack("<8I", 1, 1, 0, 0, 0, 0, cdata_off, 0)
    return bytes(hdr) + body + bytes(data)


def _calls(methods):
    return sorted(ca.dex_cipher_calls(make_code_dex(methods)), key=str)


def test_dex_resolves_const_string_argument():
    assert _calls({"run": const_string(0, S["AES/GCM/NoPadding"]) + invoke_static(GET_INSTANCE, 0) + RETURN_VOID}) \
        == [("AES/GCM/NoPadding", "Lcom/app/A;->run")]


def test_dex_resolves_jumbo_range_and_move_object():
    calls = _calls({
        "run": const_string_jumbo(2, S["AES"]) + invoke_static_range(GET_INSTANCE, 2, 1) + RETURN_VOID,
        "helper": const_string(1, S["RSA/ECB/PKCS1Padding"]) + move_object(3, 1)
        + invoke_static(GET_INSTANCE, 3) + RETURN_VOID,
    })
    assert calls == [("AES", "Lcom/app/A;->run"), ("RSA/ECB/PKCS1Padding", "Lcom/app/A;->helper")]


def test_dex_overwritten_register_is_unresolved_not_stale():
    calls = _calls({"run": const_string(0, S["AES/GCM/NoPadding"]) + sget_object(0)
                    + invoke_static(GET_INSTANCE, 0) + RETURN_VOID})
    assert calls == [(None, "Lcom/app/A;->run")]


def test_dex_uses_first_argument_register_only():
    # getInstance(transformation=v1, provider=v0)
    calls = _calls({"run": const_string(0, S["AES"]) + const_string(1, S["AES/GCM/NoPadding"])
                    + invoke_static(GET_INSTANCE, 1, 0) + RETURN_VOID})
    assert calls == [("AES/GCM/NoPadding", "Lcom/app/A;->run")]


def test_dex_ignores_other_static_calls():
    assert _calls({"run": const_string(0, S["AES"]) + invoke_static(OTHER_STATIC, 0) + RETURN_VOID}) == []


def test_dex_skips_payload_that_looks_like_code():
    # fill-array-data payload whose data units decode as "const-string v0, AES" if mis-walked
    payload = [0x0300, 2, 2, 0, 0x001A, S["AES"]]
    calls = _calls({"run": const_string(0, S["AES/GCM/NoPadding"]) + [0x28 | (1 + len(payload)) << 8]
                    + payload + invoke_static(GET_INSTANCE, 0) + RETURN_VOID})
    assert calls == [("AES/GCM/NoPadding", "Lcom/app/A;->run")]


def test_dex_without_cipher_and_garbage():
    assert ca.dex_cipher_calls(make_dex([b"AES"])) == []
    assert ca.dex_cipher_calls(b"not a dex") is None
    good = make_code_dex({"run": const_string(0, S["AES"]) + invoke_static(GET_INSTANCE, 0) + RETURN_VOID})
    assert ca.dex_cipher_calls(good[:-12]) is None  # truncated class data / code


@pytest.mark.parametrize("t,key,status", [
    ("AES", "aes_default", ca.FAIL),
    ("aes", "aes_default", ca.FAIL),
    ("AES/ECB/PKCS5Padding", "ecb", ca.FAIL),
    ("AES_256/GCM/NoPadding", "strong", ca.PASS),
    ("AES/GCM/NoPadding", "strong", ca.PASS),
    ("AES/GCM-SIV/NoPadding", "strong", ca.PASS),
    ("AES/CBC/PKCS7Padding", "unauthenticated", ca.INFO),
    ("AES/CTR/NoPadding", "unauthenticated", ca.INFO),
    ("ChaCha20/Poly1305/NoPadding", "strong", ca.PASS),
    ("ChaCha20-Poly1305", "strong", ca.PASS),
    ("RSA", "rsa_pkcs1", ca.WARN),
    ("RSA/ECB/PKCS1Padding", "rsa_pkcs1", ca.WARN),
    ("RSA/ECB/NoPadding", "rsa_nopad", ca.FAIL),
    ("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "strong", ca.PASS),
    ("DESede/CBC/PKCS5Padding", "legacy", ca.FAIL),
    ("RC4", "legacy", ca.FAIL),
    ("PBEWithMD5AndDES", "legacy", ca.FAIL),
    ("Foo/Bar", "other", ca.INFO),
    (None, "unresolved", ca.INFO),
])
def test_classify_transformation(t, key, status):
    assert ca.classify_transformation(t) == (key, status)


def test_cipher_call_findings_group_order_and_refs():
    fs = ca.cipher_call_findings([("AES/GCM/NoPadding", "La;->x"), ("AES", "Lb;->y"), (None, "Lc;->z"),
                                  ("RSA/ECB/PKCS1Padding", "Ld;->w"), ("AES", "Le;->v")])
    assert [f.check for f in fs] == ["code.cipher.aes_default", "code.cipher.rsa_pkcs1",
                                     "code.cipher.unresolved", "code.cipher.strong"]
    assert "2 call site(s)" in fs[0].detail and "Lb;->y" in fs[0].detail and "Le;->v" in fs[0].detail
    assert "CWE-327" in fs[0].refs and "CWE-780" in fs[1].refs and fs[2].refs == []


def test_apk_cipher_calls_replace_bare_aes_string_rule(tmp_path):
    p = tmp_path / "c.apk"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("classes.dex", make_code_dex({"run": const_string(0, S["AES"])
                                                 + invoke_static(GET_INSTANCE, 0) + RETURN_VOID}))
    s = statuses(ca.audit_apk(str(p)))
    assert s["code.cipher.aes_default"] == ca.FAIL
    assert "code.aes_default" not in s  # the old string heuristic is superseded


def test_apk_without_cipher_calls_passes_and_bad_dex_is_inconclusive(tmp_path):
    p = tmp_path / "c.apk"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("classes.dex", make_dex([b"MD5"]))
        z.writestr("classes2.dex", b"dex\n035\0" + b"\xff" * 0x80)  # header points nowhere
    s = statuses(ca.audit_apk(str(p)))
    assert s["code.cipher"] in (ca.PASS, ca.INCONCLUSIVE)
    r = ca.audit_apk(str(p))
    by = [f for f in r.findings if f.check == "code.cipher"]
    assert {f.status for f in by} == {ca.PASS, ca.INCONCLUSIVE}
    assert any("classes2.dex" in f.detail for f in by)


# ---------------- M1: Network Security Config ----------------
TODAY = dt.date(2026, 12, 10)


def nsc(xml, target_sdk=34, min_sdk=26, debuggable=False, anchors=None):
    r = ca.TargetResult("apk", "x")
    ca.analyze_nsc(r, ET.fromstring(xml), target_sdk=target_sdk, min_sdk=min_sdk, debuggable=debuggable,
                   today=TODAY, read_anchor=lambda src: (anchors or {}).get(src))
    return r


def nsc_by(r):
    out = {}
    for f in r.findings:
        out.setdefault(f.check, []).append(f)
    return out


def test_nsc_secure_config():
    r = nsc("""<network-security-config>
      <base-config cleartextTrafficPermitted="false">
        <trust-anchors><certificates src="system"/></trust-anchors>
      </base-config>
      <domain-config><domain includeSubdomains="true">api.example.com</domain>
        <pin-set expiration="2027-06-01"><pin digest="SHA-256">AAAA</pin><pin digest="SHA-256">BBBB</pin></pin-set>
      </domain-config>
    </network-security-config>""")
    assert statuses(r) == {"apk.cleartext": ca.PASS, "nsc.pinning": ca.PASS}
    assert "api.example.com/*" in nsc_by(r)["nsc.pinning"][0].detail


@pytest.mark.parametrize("xml,tsdk,expected", [
    ('<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>', 34, ca.FAIL),
    ("<network-security-config/>", 27, ca.FAIL),   # default for targetSdk < 28 is cleartext on
    ("<network-security-config/>", 28, ca.PASS),
    ('<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>', 23, ca.PASS),
])
def test_nsc_base_cleartext(xml, tsdk, expected):
    assert statuses(nsc(xml, target_sdk=tsdk))["apk.cleartext"] == expected


def test_nsc_cleartext_domains_inherit_through_nesting():
    r = nsc("""<network-security-config>
      <domain-config cleartextTrafficPermitted="true"><domain>legacy.example.com</domain>
        <domain-config><domain>inner.legacy.example.com</domain></domain-config>
        <domain-config cleartextTrafficPermitted="false"><domain>secure.legacy.example.com</domain></domain-config>
      </domain-config>
      <domain-config><domain>api.example.com</domain></domain-config>
    </network-security-config>""")
    f = nsc_by(r)["nsc.cleartext_domains"][0]
    assert f.status == ca.WARN
    assert "legacy.example.com" in f.detail and "inner.legacy.example.com" in f.detail
    assert "secure.legacy" not in f.detail and "api.example.com" not in f.detail
    assert "MASTG-TEST-0235" in f.refs


def test_nsc_user_ca_and_override_pins_outside_debug():
    r = nsc("""<network-security-config>
      <base-config><trust-anchors><certificates src="system"/><certificates src="user"/></trust-anchors></base-config>
      <domain-config><domain>api.example.com</domain>
        <trust-anchors><certificates src="system" overridePins="true"/></trust-anchors>
      </domain-config>
    </network-security-config>""")
    s = nsc_by(r)
    assert s["nsc.user_ca"][0].status == ca.FAIL and "base-config" in s["nsc.user_ca"][0].detail
    assert s["nsc.override_pins"][0].status == ca.FAIL and "api.example.com" in s["nsc.override_pins"][0].detail


@pytest.mark.parametrize("debuggable,expected", [(True, ca.FAIL), (False, ca.INFO)])
def test_nsc_debug_overrides(debuggable, expected):
    r = nsc("""<network-security-config><debug-overrides>
      <trust-anchors><certificates src="user"/></trust-anchors></debug-overrides></network-security-config>""",
            debuggable=debuggable)
    s = statuses(r)
    assert s["nsc.debug_overrides"] == expected
    assert "nsc.user_ca" not in s  # user CAs inside debug-overrides are the sanctioned pattern


def test_nsc_pin_expired_and_single_pin():
    r = nsc("""<network-security-config><domain-config><domain>api.example.com</domain>
      <pin-set expiration="2026-01-01"><pin digest="SHA-256">AAAA</pin></pin-set>
    </domain-config></network-security-config>""")
    s = statuses(r)
    assert s["nsc.pin_expired"] == ca.WARN and s["nsc.pin_backup"] == ca.INFO and s["nsc.pinning"] == ca.PASS
    assert "MASTG-TEST-0243" in nsc_by(r)["nsc.pin_expired"][0].refs


def test_nsc_bad_pin_expiration_is_inconclusive():
    r = nsc("""<network-security-config><domain-config><domain>a.example</domain>
      <pin-set expiration="soon"><pin digest="SHA-256">A</pin><pin digest="SHA-256">B</pin></pin-set>
    </domain-config></network-security-config>""")
    assert statuses(r)["nsc.pin_expired"] == ca.INCONCLUSIVE


def test_nsc_no_pinning_is_info():
    assert statuses(nsc("<network-security-config/>"))["nsc.pinning"] == ca.INFO


@pytest.mark.parametrize("tsdk,anchors,expected", [
    (23, "", ca.WARN),
    (23, '<base-config><trust-anchors><certificates src="system"/></trust-anchors></base-config>', None),
    (24, "", None),
])
def test_nsc_user_ca_default_by_target_sdk(tsdk, anchors, expected):
    s = statuses(nsc(f"<network-security-config>{anchors}</network-security-config>", target_sdk=tsdk))
    assert s.get("nsc.user_ca_default") == expected


@pytest.mark.parametrize("tsdk,expected", [(37, ca.WARN), (36, None)])
def test_nsc_ct_disabled_matters_from_api_37(tsdk, expected):
    s = statuses(nsc("""<network-security-config><base-config>
      <certificateTransparency enabled="false"/></base-config></network-security-config>""", target_sdk=tsdk))
    assert s.get("nsc.ct") == expected


def test_nsc_ech_disabled_is_info():
    s = statuses(nsc("""<network-security-config><domain-config><domain>a.example</domain>
      <domainEncryption mode="disabled"/></domain-config></network-security-config>"""))
    assert s["nsc.ech"] == ca.INFO


def _pem(key, days_before, days_after):
    return make_cert(key, days_before, days_after).public_bytes(serialization.Encoding.PEM)


def test_nsc_raw_anchors_parsed_and_graded():
    ok = _pem(ec.generate_private_key(ec.SECP256R1()), -10, 300)
    expired = _pem(ec.generate_private_key(ec.SECP256R1()), -400, -30)
    weak_der = make_cert(rsa.generate_private_key(65537, 1024), -10, 300).public_bytes(serialization.Encoding.DER)
    xml = """<network-security-config><base-config><trust-anchors>
      <certificates src="@7F110000"/><certificates src="@7F110001"/>
      <certificates src="@7F110002"/><certificates src="@7F110003"/><certificates src="@7F110004"/>
    </trust-anchors></base-config></network-security-config>"""
    # TODAY is fixed; make_cert dates are relative to the real now
    r = ca.TargetResult("apk", "x")
    ca.analyze_nsc(r, ET.fromstring(xml), target_sdk=34, min_sdk=26, debuggable=False,
                   today=NOW.date(), read_anchor={"@7F110000": ok, "@7F110001": expired,
                                                  "@7F110002": weak_der, "@7F110003": b"garbage"}.get)
    anchors = [f for f in r.findings if f.check == "nsc.anchor"]
    assert [f.status for f in anchors] == [ca.INFO, ca.WARN, ca.WARN, ca.INCONCLUSIVE, ca.INFO]
    assert "EXPIRED" in anchors[1].detail and "RSA 1024-bit" in anchors[2].detail
    assert "not resolved" in anchors[4].detail


def test_nsc_ignores_xml_comments():
    # lxml yields comments as children; they must not crash or count as configs
    import xml.etree.ElementTree as ETmod
    root = ETmod.fromstring("<network-security-config><base-config/></network-security-config>")
    root.insert(0, ETmod.Comment("note"))
    r = ca.TargetResult("apk", "x")
    ca.analyze_nsc(r, root, target_sdk=34, min_sdk=26, debuggable=False, today=TODAY)
    assert statuses(r)["apk.cleartext"] == ca.PASS


# ----- check_nsc: reference resolution and manifest interplay -----
class FakeArsc:
    def __init__(self, table):
        self.table = table

    def get_resolved_res_configs(self, rid):
        return [(None, self.table[rid])] if rid in self.table else []


class FakeApk:
    def __init__(self, table):
        self.arsc = FakeArsc(table)

    def get_android_resources(self):
        return self.arsc


def _nsc_zip(tmp_path, files):
    p = tmp_path / "n.zip"
    with zipfile.ZipFile(p, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
    return zipfile.ZipFile(p)


def test_check_nsc_resolves_obfuscated_reference(tmp_path, monkeypatch):
    monkeypatch.setattr(ca, "_parse_axml", ET.fromstring)
    anchor = _pem(ec.generate_private_key(ec.SECP256R1()), -1, 300)
    z = _nsc_zip(tmp_path, {
        "res/0M.xml": b"""<network-security-config><base-config cleartextTrafficPermitted="true">
          <trust-anchors><certificates src="@7F110000"/></trust-anchors></base-config></network-security-config>""",
        "res/Zq.crt": anchor,
    })
    r = ca.TargetResult("apk", "x")
    ca.check_nsc(r, FakeApk({0x7F150001: "res/0M.xml", 0x7F110000: "res/Zq.crt"}), z, "@7F150001",
                 target_sdk=34, min_sdk=26, debuggable=False, today=NOW.date())
    s = statuses(r)
    assert s["apk.nsc"] == ca.PASS and "res/0M.xml" in nsc_by(r)["apk.nsc"][0].detail
    assert s["apk.cleartext"] == ca.FAIL and s["nsc.anchor"] == ca.INFO


@pytest.mark.parametrize("files,ref", [
    ({}, "@7F150001"),                                                 # unresolvable id, no file
    ({"res/0M.xml": b"<selector/>"}, "@7F150001"),                     # wrong root element
])
def test_check_nsc_unreadable_is_inconclusive(tmp_path, monkeypatch, files, ref):
    monkeypatch.setattr(ca, "_parse_axml", ET.fromstring)
    r = ca.TargetResult("apk", "x")
    ca.check_nsc(r, FakeApk({0x7F150001: "res/0M.xml"} if files else {}), _nsc_zip(tmp_path, files), ref,
                 target_sdk=34, min_sdk=26, debuggable=False, today=TODAY)
    assert statuses(r) == {"apk.nsc": ca.INCONCLUSIVE}


def test_check_nsc_absent_and_legacy_devices(tmp_path):
    r = ca.TargetResult("apk", "x")
    ca.check_nsc(r, FakeApk({}), _nsc_zip(tmp_path, {}), None, target_sdk=23, min_sdk=21,
                 debuggable=False, today=TODAY)
    s = statuses(r)
    assert s == {"nsc.legacy_devices": ca.INFO, "apk.nsc": ca.INFO, "nsc.user_ca_default": ca.WARN}


def _fake_androguard(monkeypatch, manifest_xml, tsdk, msdk, table):
    class A(FakeApk):
        def __init__(self, path):
            super().__init__(table)

        def get_android_manifest_xml(self):
            return ET.fromstring(manifest_xml)

        def get_target_sdk_version(self):
            return str(tsdk)

        def get_min_sdk_version(self):
            return str(msdk)

    mod = SimpleNamespace(APK=A)
    monkeypatch.setitem(sys.modules, "androguard", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "androguard.core", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "androguard.core.apk", mod)
    monkeypatch.setattr(ca, "_parse_axml", ET.fromstring)


AND = 'xmlns:android="http://schemas.android.com/apk/res/android"'


@pytest.mark.parametrize("msdk,legacy", [(26, None), (21, ca.FAIL)])
def test_audit_apk_nsc_overrides_manifest_cleartext(tmp_path, monkeypatch, msdk, legacy):
    _fake_androguard(monkeypatch, f"""<manifest {AND}><application android:usesCleartextTraffic="true"
        android:networkSecurityConfig="@7F150001"/></manifest>""", 34, msdk, {0x7F150001: "res/0M.xml"})
    p = tmp_path / "a.apk"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("res/0M.xml", '<network-security-config><base-config cleartextTrafficPermitted="false"/>'
                                 "</network-security-config>")
    r = ca.audit_apk(str(p))
    s = statuses(r)
    # the manifest's cleartext=true is overridden by the NSC on API 24+
    assert [f.status for f in r.findings if f.check == "apk.cleartext"] == [ca.PASS]
    assert s.get("apk.cleartext.legacy") == legacy
    assert s["apk.nsc"] == ca.PASS


def test_audit_apk_debuggable_activates_debug_overrides(tmp_path, monkeypatch):
    _fake_androguard(monkeypatch, f"""<manifest {AND}><application android:debuggable="true"
        android:networkSecurityConfig="@7F150001"/></manifest>""", 34, 26, {0x7F150001: "res/0M.xml"})
    p = tmp_path / "a.apk"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("res/0M.xml", '<network-security-config><debug-overrides><trust-anchors>'
                                 '<certificates src="user"/></trust-anchors></debug-overrides></network-security-config>')
    s = statuses(ca.audit_apk(str(p)))
    assert s["apk.debuggable"] == ca.FAIL and s["nsc.debug_overrides"] == ca.FAIL


def test_audit_apk_pin_expiry_follows_as_of(tmp_path, monkeypatch):
    _fake_androguard(monkeypatch, f"""<manifest {AND}><application
        android:networkSecurityConfig="@7F150001"/></manifest>""", 34, 26, {0x7F150001: "res/0M.xml"})
    p = tmp_path / "a.apk"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("res/0M.xml", '<network-security-config><domain-config><domain>a.example</domain>'
                                 '<pin-set expiration="2030-01-01"><pin digest="SHA-256">A</pin>'
                                 '<pin digest="SHA-256">B</pin></pin-set></domain-config></network-security-config>')
    assert "nsc.pin_expired" not in statuses(ca.audit_apk(str(p), ca.load_profile("baseline", dt.date(2029, 1, 1))))
    assert statuses(ca.audit_apk(str(p), ca.load_profile("baseline", dt.date(2031, 1, 1))))["nsc.pin_expired"] == ca.WARN


# ---------------- M6: APK signing ----------------
from cryptography.hazmat.primitives.serialization import pkcs7 as _pkcs7


def signer_cert(key, cn="Release", h=hashes.SHA256()):
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    return (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key())
            .serial_number(7).not_valid_before(NOW - dt.timedelta(days=1))
            .not_valid_after(NOW + dt.timedelta(days=9000)).sign(key, h))


_RSA2048 = rsa.generate_private_key(65537, 2048)
REL = signer_cert(_RSA2048)


def _lpb(b):
    return struct.pack("<I", len(b)) + b


def sig_value(certs, v3=False, attrs=(), alg=0x0103):
    sdk = struct.pack("<II", 24, 0x7FFFFFFF) if v3 else b""
    digests = _lpb(_lpb(struct.pack("<I", alg) + _lpb(b"\0" * 32)))
    certs_b = _lpb(b"".join(_lpb(c.public_bytes(serialization.Encoding.DER)) for c in certs))
    attrs_b = _lpb(b"".join(_lpb(struct.pack("<I", a) + b"x") for a in attrs))
    signed = digests + certs_b + sdk + attrs_b
    sigs = _lpb(_lpb(struct.pack("<I", alg) + _lpb(b"sig")))
    return _lpb(_lpb(_lpb(signed) + sdk + sigs + _lpb(b"pubkey")))


def with_sig_block(zip_bytes, blocks):
    eocd = zip_bytes.rfind(b"PK\x05\x06")
    cd = struct.unpack_from("<I", zip_bytes, eocd + 16)[0]
    pairs = b"".join(struct.pack("<QI", len(v) + 4, i) + v for i, v in blocks.items())
    size = len(pairs) + 8 + 16
    block = struct.pack("<Q", size) + pairs + struct.pack("<Q", size) + b"APK Sig Block 42"
    out = bytearray(zip_bytes[:cd] + block + zip_bytes[cd:])
    struct.pack_into("<I", out, eocd + len(block) + 16, cd + len(block))
    return bytes(out)


def v1_files(cert, key, digests=("SHA-256",)):
    sf = b"Signature-Version: 1.0\r\n" + b"".join(f"{d}-Digest-Manifest: AAAA\r\n".encode() for d in digests)
    sf += b"\r\nName: classes.dex\r\nSHA-256-Digest: BBBB\r\n"
    p7 = (_pkcs7.PKCS7SignatureBuilder().set_data(sf).add_signer(cert, key, hashes.SHA256())
          .sign(serialization.Encoding.DER, [_pkcs7.PKCS7Options.DetachedSignature]))
    return {"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\r\n", "META-INF/CERT.SF": sf, "META-INF/CERT.RSA": p7}


def make_signed_apk(path, v1=None, blocks=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("classes.dex", make_dex([b"AES/GCM/NoPadding"]))
        for n, d in (v1 or {}).items():
            z.writestr(n, d)
    data = buf.getvalue()
    if blocks:
        data = with_sig_block(data, blocks)
    path.write_bytes(data)
    return str(path)


V2, V3, V31 = 0x7109871A, 0xF05368C0, 0x1B93AD61


def signing(path, min_sdk):
    r = ca.TargetResult("apk", "x")
    with zipfile.ZipFile(path) as z:
        ca.check_signing(r, path, z, min_sdk)
    return r


def test_signing_block_roundtrip_and_zip_still_readable(tmp_path):
    p = make_signed_apk(tmp_path / "a.apk", blocks={V2: sig_value([REL]), V3: sig_value([REL], v3=True)})
    assert set(ca.apk_signing_blocks(p)) == {"v2", "v3"}
    with zipfile.ZipFile(p) as z:
        assert z.read("classes.dex").startswith(b"dex\n")
    signers = ca.parse_v2v3_signers(ca.apk_signing_blocks(p)["v3"], v3=True)
    assert signers[0]["certs"][0] == REL and signers[0]["sig_algs"] == [0x0103]


def test_signing_v2_v3_clean(tmp_path):
    p = make_signed_apk(tmp_path / "a.apk", blocks={V2: sig_value([REL]), V3: sig_value([REL], v3=True)})
    s = statuses(signing(p, 26))
    assert s == {"apk.signing.schemes": ca.PASS, "apk.signing.key": ca.PASS}  # same cert reported once


@pytest.mark.parametrize("min_sdk,expected", [(21, ca.FAIL), (25, ca.FAIL), (26, ca.WARN), (None, ca.FAIL)])
def test_signing_v1_only_janus(tmp_path, min_sdk, expected):
    p = make_signed_apk(tmp_path / "a.apk", v1=v1_files(REL, _RSA2048))
    r = signing(p, min_sdk)
    s = statuses(r)
    assert s["apk.signing.schemes"] == ca.WARN and s["apk.signing.janus"] == expected
    assert "CWE-347" in next(f for f in r.findings if f.check == "apk.signing.janus").refs


@pytest.mark.parametrize("min_sdk,expected", [(21, ca.INFO), (24, None)])
def test_signing_v1_plus_v2_old_devices(tmp_path, min_sdk, expected):
    p = make_signed_apk(tmp_path / "a.apk", v1=v1_files(REL, _RSA2048), blocks={V2: sig_value([REL])})
    assert statuses(signing(p, min_sdk)).get("apk.signing.janus") == expected


@pytest.mark.parametrize("digests,blocks,min_sdk,expected", [
    (("SHA1",), None, 26, ca.WARN),
    (("MD5", "SHA1"), None, 26, ca.FAIL),
    (("SHA-256",), None, 26, None),
    (("SHA1", "SHA-256"), None, 26, None),       # SHA-256 present
    (("SHA1",), {V2: None}, 26, None),           # v2 covers API 24+ devices
    (("SHA1",), {V2: None}, 21, ca.WARN),        # ...but not API <= 23
])
def test_signing_v1_digest(tmp_path, digests, blocks, min_sdk, expected):
    blocks = {k: sig_value([REL]) for k in blocks} if blocks else None
    p = make_signed_apk(tmp_path / "a.apk", v1=v1_files(REL, _RSA2048, digests), blocks=blocks)
    assert statuses(signing(p, min_sdk)).get("apk.signing.v1_digest") == expected


def test_signing_weak_key_and_debug_cert(tmp_path):
    k = rsa.generate_private_key(65537, 1024)
    dbg = signer_cert(k, "Android Debug")
    p = make_signed_apk(tmp_path / "a.apk", blocks={V2: sig_value([dbg])})
    r = signing(p, 26)
    s = statuses(r)
    assert s["apk.signing.key"] == ca.FAIL and s["apk.signing.debug_cert"] == ca.FAIL
    assert "apk.signing.cert_hash" not in s
    assert "MASTG-TEST-0225" in next(f for f in r.findings if f.check == "apk.signing.key").refs


@pytest.mark.parametrize("h,expected", [(hashes.SHA1(), ca.INFO), (hashes.MD5(), ca.INFO),
                                        (ValueError("unsupported"), None)])
def test_signing_cert_self_signature_hash_is_info_only(h, expected):
    r = ca.TargetResult("apk", "x")
    ca.analyze_signing(r, {"v2": [{"certs": [_SigHashOverride(REL, h)], "attrs": []}]}, 26)
    s = statuses(r)
    assert s.get("apk.signing.cert_hash") == expected and s["apk.signing.key"] == ca.PASS


def test_signing_rotation_info(tmp_path):
    p = make_signed_apk(tmp_path / "a.apk", blocks={V3: sig_value([REL], v3=True, attrs=[0x3BA06F8C])})
    assert statuses(signing(p, 28))["apk.signing.rotation"] == ca.INFO
    p = make_signed_apk(tmp_path / "b.apk", blocks={V3: sig_value([REL], v3=True), V31: sig_value([REL], v3=True)})
    s = statuses(signing(p, 28))
    assert s["apk.signing.rotation"] == ca.INFO and s["apk.signing.schemes"] == ca.PASS


def test_signing_unsigned_and_corrupt(tmp_path):
    p = make_signed_apk(tmp_path / "u.apk")
    assert statuses(signing(p, 26)) == {"apk.signing.schemes": ca.WARN}
    p = make_signed_apk(tmp_path / "c.apk", blocks={V2: _lpb(_lpb(b"\xff\xff\xff\x7f"))})
    assert statuses(signing(p, 26)) == {"apk.signing": ca.INCONCLUSIVE}


def test_signing_block_absent_or_not_a_zip(tmp_path):
    p = tmp_path / "x.bin"
    p.write_bytes(b"no zip here" * 10)
    assert ca.apk_signing_blocks(str(p)) == {}


def test_audit_apk_runs_signing_checks(tmp_path):
    p = make_signed_apk(tmp_path / "a.apk", v1=v1_files(REL, _RSA2048))
    s = statuses(ca.audit_apk(p))
    assert s["apk.signing.janus"] == ca.FAIL  # minSdk unknown in this fake (manifest unreadable) -> assume old


# ---------------- M11: ATS per extension / framework, NSPinnedDomains ----------------
def make_ipa_tree(path, files):
    with zipfile.ZipFile(path, "w") as z:
        for n, d in files.items():
            z.writestr(n, plistlib.dumps(d, fmt=plistlib.FMT_BINARY) if isinstance(d, dict) else d)
    return str(path)


APP = "Payload/Demo.app"
INSECURE_ATS = {"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}


def test_appex_and_watch_app_ats_graded_like_the_app(tmp_path):
    p = make_ipa_tree(tmp_path / "a.ipa", {
        f"{APP}/Info.plist": {"CFBundleExecutable": "Demo"}, f"{APP}/Demo": b"",
        f"{APP}/PlugIns/Share.appex/Info.plist": {"CFBundleExecutable": "Share", **INSECURE_ATS},
        f"{APP}/PlugIns/Share.appex/Share": b"",
        f"{APP}/Watch/W.app/Info.plist": {"NSAppTransportSecurity": {"NSExceptionDomains": {
            "old.example.com": {"NSExceptionMinimumTLSVersion": "TLSv1.0"}}}},
    })
    r = ca.audit_ipa(p)
    arb = [f for f in r.findings if f.check == "ios.ats.arbitrary"]
    assert [f.status for f in arb] == [ca.PASS, ca.FAIL]  # app ok, extension not
    assert arb[1].detail.startswith("PlugIns/Share.appex:")
    tls = next(f for f in r.findings if f.check == "ios.ats.tls.old.example.com")
    assert tls.status == ca.FAIL and tls.detail.startswith("Watch/W.app:") and "MASTG-TEST-0342" in tls.refs


def test_framework_ats_keys_are_info_not_fail(tmp_path):
    p = make_ipa_tree(tmp_path / "a.ipa", {
        f"{APP}/Info.plist": {"CFBundleExecutable": "Demo"}, f"{APP}/Demo": b"",
        f"{APP}/Frameworks/Ads.framework/Info.plist": {"NSAppTransportSecurity": {
            "NSAllowsArbitraryLoads": True,
            "NSExceptionDomains": {"cdn.ads.example": {"NSExceptionAllowsInsecureHTTPLoads": True}}}},
        f"{APP}/Frameworks/Ads.framework/Ads.bundle/Info.plist": INSECURE_ATS,  # resource bundle: ignored
    })
    r = ca.audit_ipa(p)
    fw = [f for f in r.findings if f.check == "ios.ats.framework"]
    assert len(fw) == 1 and fw[0].status == ca.INFO
    assert "NSAllowsArbitraryLoads" in fw[0].detail and "cdn.ads.example" in fw[0].detail
    assert all(f.status != ca.FAIL for f in r.findings)


@pytest.mark.parametrize("pins,expected", [
    ({"api.example.com": {"NSPinnedLeafIdentities": [{"SPKI-SHA256-BASE64": "A"}, {"SPKI-SHA256-BASE64": "B"}]}},
     {"ios.ats.arbitrary": ca.PASS, "ios.ats.pinning": ca.PASS}),
    ({"api.example.com": {"NSPinnedCAIdentities": [{"SPKI-SHA256-BASE64": "A"}]}},
     {"ios.ats.arbitrary": ca.PASS, "ios.ats.pinning": ca.PASS, "ios.ats.pin_backup": ca.INFO}),
    ({"api.example.com": "not a dict"},
     {"ios.ats.arbitrary": ca.PASS, "ios.ats.pinning": ca.PASS, "ios.ats.pin_backup": ca.INFO}),
])
def test_ns_pinned_domains(pins, expected):
    r = ca.TargetResult("ipa", "x")
    ca.analyze_ats(r, {"NSAppTransportSecurity": {"NSPinnedDomains": pins}})
    assert statuses(r) == expected
    if "ios.ats.pinning" in expected:
        assert "MASTG-TEST-0385" in next(f for f in r.findings if f.check == "ios.ats.pinning").refs


def test_extension_without_pinning_adds_no_note():
    r = ca.TargetResult("ipa", "x")
    ca.analyze_ats(r, {}, where="PlugIns/X.appex", main=False)
    assert r.findings == []


def test_nested_plist_unreadable_is_inconclusive(tmp_path):
    p = make_ipa_tree(tmp_path / "a.ipa", {
        f"{APP}/Info.plist": {"CFBundleExecutable": "Demo"}, f"{APP}/Demo": b"",
        f"{APP}/PlugIns/Bad.appex/Info.plist": b"\x00garbage",
    })
    f = next(f for f in ca.audit_ipa(p).findings if f.check == "ipa.plist")
    assert f.status == ca.INCONCLUSIVE and "Bad.appex" in f.detail


# ---------------- M15 (iOS): nested binaries scanned; SDK-only hits downgraded ----------------
def test_appex_and_framework_binaries_are_scanned(tmp_path):
    p = make_ipa_tree(tmp_path / "a.ipa", {
        f"{APP}/Info.plist": {"CFBundleExecutable": "Demo"}, f"{APP}/Demo": b"clean",
        f"{APP}/PlugIns/Share.appex/Info.plist": {"CFBundleExecutable": "Share"},
        f"{APP}/PlugIns/Share.appex/Share": b"\0AKIAABCDEFGHIJKLMNOP\0",
        f"{APP}/Frameworks/Sdk.framework/Info.plist": {"CFBundleExecutable": "Sdk"},
        f"{APP}/Frameworks/Sdk.framework/Sdk": b"\0MD5\0-----BEGIN PRIVATE KEY-----\0",
        f"{APP}/Frameworks/App.framework/Info.plist": {"CFBundleExecutable": "App"},
        f"{APP}/Frameworks/App.framework/App": b"\0RC4\0",
    })
    by = {f.check: f for f in ca.audit_ipa(p).findings}
    assert by["code.aws_key"].status == ca.FAIL and "Share.appex" in by["code.aws_key"].detail
    assert by["code.private_key"].status == ca.FAIL          # secrets keep severity inside an SDK
    assert by["code.md5"].status == ca.INFO and by["code.md5"].detail.startswith("Only in bundled SDK")
    assert by["code.rc4"].status == ca.FAIL                   # App.framework = the app's own Dart code


def test_same_rule_in_app_and_sdk_keeps_app_severity():
    fs = ca.scan_ipa_blobs({f"{APP}/Demo": b"\0MD5\0", f"{APP}/Frameworks/X.framework/X": b"\0MD5\0"})
    assert [(f.check, f.status) for f in fs] == [("code.md5", ca.WARN)]
    assert ca.scan_ipa_blobs({f"{APP}/Demo": b"clean"})[0].check == "code.scan"


def test_main_binary_scanned_first_under_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(ca, "MAX_SCAN", 200)
    p = make_ipa_tree(tmp_path / "a.ipa", {
        f"{APP}/Info.plist": {"CFBundleExecutable": "Demo"},
        f"{APP}/Demo": b"\0AKIAABCDEFGHIJKLMNOP\0" + b"x" * 150,
        f"{APP}/a.json": b"{}" * 30, f"{APP}/b.json": b"{}" * 30,
    })
    s = statuses(ca.audit_ipa(p))
    assert s["code.aws_key"] == ca.FAIL and s["code.scan_limit"] == ca.INFO


# ---------------- M15 (Android): AAB and split-APK sets ----------------
def _apk_bytes(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
    return buf.getvalue()


AES_CALL_DEX = make_code_dex({"run": const_string(0, S["AES"]) + invoke_static(GET_INSTANCE, 0) + RETURN_VOID})


def test_aab_scans_dex_and_skips_upload_signature_janus(tmp_path):
    p = tmp_path / "app.aab"
    p.write_bytes(_apk_bytes({
        "BundleConfig.pb": b"\x0a\x00", "base/manifest/AndroidManifest.xml": b"\x0a\x02proto",
        "base/dex/classes.dex": AES_CALL_DEX, **v1_files(REL, _RSA2048),
    }))
    s = statuses(ca.audit_apk(str(p)))
    assert s["apk.container"] == ca.INFO and s["code.cipher.aes_default"] == ca.FAIL
    assert not any(k.startswith("apk.signing") for k in s)   # upload key, Play re-signs
    assert "apk.manifest" not in s and "apk.nsc" not in s


def test_apks_set_full_audit_on_base_code_and_signing_on_splits(tmp_path):
    base = _apk_bytes({"AndroidManifest.xml": b"\x03\x00binary", "classes.dex": AES_CALL_DEX})
    split = _apk_bytes({"AndroidManifest.xml": b"\x03\x00binary", "classes.dex": make_dex([b"AES/ECB/NoPadding"]),
                        **v1_files(REL, _RSA2048)})
    p = tmp_path / "app.apks"
    p.write_bytes(_apk_bytes({"toc.pb": b"", "splits/base-master.apk": base,
                              "splits/feature-pay.apk": split}))
    r = ca.audit_apk(str(p))
    by = {}
    for f in r.findings:
        by.setdefault(f.check, []).append(f)
    assert by["apk.container"][0].status == ca.INFO and "base splits/base-master.apk" in by["apk.container"][0].detail
    assert any(f.detail.startswith("[splits/base-master.apk]") for f in by["code.cipher.aes_default"])
    assert any(f.detail.startswith("[splits/feature-pay.apk]") for f in by["code.ecb"])  # split code is scanned
    assert any(f.detail.startswith("[splits/feature-pay.apk]") for f in by["apk.signing.janus"])
    # splits get no manifest checks (stub manifests would give false allowBackup etc.)
    assert all(f.detail.startswith("[splits/base-master.apk]") for f in by.get("apk.manifest", []))


def test_xapk_base_from_manifest_json(tmp_path):
    base = _apk_bytes({"AndroidManifest.xml": b"x", "classes.dex": make_dex([b"MD5"])})
    other = _apk_bytes({"AndroidManifest.xml": b"x", "classes.dex": make_dex([b"SHA-256"])})
    p = tmp_path / "app.xapk"
    p.write_bytes(_apk_bytes({"manifest.json": json.dumps({"package_name": "com.example.pay"}),
                              "com.example.pay.apk": base, "config.arm64_v8a.apk": other + b"\0" * 5000}))
    f = next(f for f in ca.audit_apk(str(p)).findings if f.check == "apk.container")
    assert "base com.example.pay.apk" in f.detail  # not the larger split


def test_apk_set_unreadable_member_is_inconclusive(tmp_path):
    good = _apk_bytes({"AndroidManifest.xml": b"x", "classes.dex": make_dex([b"MD5"])})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        z.writestr("base.apk", good)
        z.writestr("split_bad.apk", b"PAYLOAD-THAT-WILL-BE-CORRUPTED")
    data = bytearray(buf.getvalue())
    i = data.index(b"PAYLOAD-THAT")
    data[i] ^= 0xFF  # CRC mismatch on read
    p = tmp_path / "x.apks"
    p.write_bytes(bytes(data))
    fs = [f for f in ca.audit_apk(str(p)).findings if f.check == "apk.container"]
    assert {f.status for f in fs} == {ca.INFO, ca.INCONCLUSIVE}
    assert any("split_bad.apk" in f.detail for f in fs if f.status == ca.INCONCLUSIVE)


def test_container_detection():
    assert ca._android_container({"AndroidManifest.xml", "classes.dex"}) == "apk"
    assert ca._android_container({"AndroidManifest.xml", "assets/inner.apk"}) == "apk"  # an APK shipping an APK
    assert ca._android_container({"toc.pb", "splits/base-master.apk"}) == "set"
    assert ca._android_container({"BundleConfig.pb", "base/dex/classes.dex"}) == "aab"


# ---------------- T1/T2/T3: lifetime, chain, distrust ----------------
def _name(cn, o=None, ou=None):
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)] if cn else []
    if ou:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou))
    if o:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, o))
    return x509.Name(attrs)


def issue(subject, key, issuer_name, issuer_key, nb, na, ca=False, san=False):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(nb).not_valid_after(na)
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False)
         .add_extension(x509.KeyUsage(digital_signature=not ca, content_commitment=False, key_encipherment=False,
                                      data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                                      encipher_only=False, decipher_only=False), True))
    if san:
        b = b.add_extension(x509.SubjectAlternativeName([
            x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address(HOST))]), False)
    return b.sign(issuer_key, hashes.SHA256())


def make_pki(root_name=None, inter_expired=False, leaf_nb=None, leaf_days=90):
    rk, ik, lk = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
    rn = root_name or _name("Test Root", "Test")
    root = issue(rn, rk, rn, rk, NOW - dt.timedelta(days=3000), NOW + dt.timedelta(days=3000), ca=True)
    i_na = NOW - dt.timedelta(days=1) if inter_expired else NOW + dt.timedelta(days=1000)
    inter = issue(_name("Test Intermediate", "Test"), ik, rn, rk, NOW - dt.timedelta(days=2000), i_na, ca=True)
    nb = leaf_nb or NOW - dt.timedelta(days=1)
    leaf = issue(_name("localhost"), lk, inter.subject, ik, nb, nb + dt.timedelta(days=leaf_days), san=True)
    return SimpleNamespace(root=root, inter=inter, leaf=leaf, leaf_key=lk)


PKI = make_pki()
D = lambda *a: dt.datetime(*a, tzinfo=dt.timezone.utc)


# T1
@pytest.mark.parametrize("nb,days", [
    (D(2017, 6, 1), None), (D(2019, 1, 1), 825), (D(2026, 3, 14, 23, 59, 59), 398),
    (D(2026, 3, 15), 200), (D(2027, 3, 15), 100), (D(2029, 3, 15), 47), (D(2035, 1, 1), 47),
])
def test_cab_max_days(nb, days):
    assert ca.cab_max_days(nb) == days


def _dated(nb, na):
    k = ec.generate_private_key(ec.SECP256R1())
    return issue(_name("x"), k, _name("x"), k, nb, na)


@pytest.mark.parametrize("na,public,expected", [
    (D(2026, 4, 1) + dt.timedelta(days=200) - dt.timedelta(seconds=1), True, ca.PASS),   # exactly 200 days
    (D(2026, 4, 1) + dt.timedelta(days=200), True, ca.FAIL),                              # one second over
    (D(2026, 4, 1) + dt.timedelta(days=398), False, ca.INFO),                             # private CA
    (D(2026, 4, 1) + dt.timedelta(days=100), False, None),                                # private, within
])
def test_cab_lifetime(na, public, expected):
    r = ca.TargetResult("site", "x")
    ca.analyze_lifetime(r, _dated(D(2026, 4, 1), na), public=public, now=D(2026, 5, 1))
    assert statuses(r).get("cert.cab_lifetime") == expected


def test_cab_lifetime_notes_next_limit():
    r = ca.TargetResult("site", "x")
    ca.analyze_lifetime(r, _dated(D(2026, 12, 1), D(2026, 12, 1) + dt.timedelta(days=199)), True, D(2026, 12, 10))
    f = r.findings[0]
    assert f.status == ca.INFO and "2027-03-15 are limited to 100 days" in f.detail


# T2: chain structure
def chain_findings(chain, verify_error=None):
    r = ca.TargetResult("site", "x")
    ca.analyze_chain(r, chain, NOW, verify_error)
    return statuses(r)


def test_chain_complete():
    assert chain_findings([PKI.leaf, PKI.inter]) == {"cert.chain": ca.PASS}


def test_chain_leaf_only_is_incomplete():
    assert chain_findings([PKI.leaf]) == {"cert.chain.incomplete": ca.WARN}


def test_chain_self_signed_leaf_is_fine():
    assert chain_findings([make_cert(ec.generate_private_key(ec.SECP256R1()), -1, 30)]) == {"cert.chain": ca.PASS}


def test_chain_root_sent_and_order():
    assert chain_findings([PKI.leaf, PKI.inter, PKI.root]) == {"cert.chain": ca.PASS, "cert.chain.root_sent": ca.INFO}
    assert chain_findings([PKI.leaf, PKI.root, PKI.inter]) == {"cert.chain.order": ca.WARN,
                                                                "cert.chain.root_sent": ca.INFO}


def test_chain_extra_and_wrong_intermediate():
    other = make_pki()
    assert chain_findings([PKI.leaf, PKI.inter, other.inter]) == {"cert.chain": ca.PASS, "cert.chain.extra": ca.INFO}
    # the wrong intermediate: leaf's issuer missing, and OpenSSL could not find it either
    s = chain_findings([PKI.leaf, other.inter], "unable to get local issuer certificate")
    assert s == {"cert.chain.incomplete": ca.WARN, "cert.chain.extra": ca.INFO}


def test_chain_expired_intermediate():
    pki = make_pki(inter_expired=True)
    assert chain_findings([pki.leaf, pki.inter]) == {"cert.chain.expired": ca.WARN}


def _serve_chain(tmp_path, certs, key):
    pem = tmp_path / "chain.pem"
    pem.write_bytes(b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs))
    kp = tmp_path / "key.pem"
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(pem), str(kp))
    srv = socket.create_server((HOST, 0))
    stop = threading.Event()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                with ctx.wrap_socket(conn, server_side=True) as s:
                    s.recv(1)
            except (OSError, ssl.SSLError):
                pass

    threading.Thread(target=loop, daemon=True).start()
    return srv, stop


@pytest.mark.skipif(not hasattr(ssl.SSLSocket, "get_unverified_chain"), reason="needs Python 3.13+")
@pytest.mark.parametrize("served,expected", [("full", "cert.chain"), ("leaf", "cert.chain.incomplete")])
def test_live_chain(tmp_path, served, expected):
    certs = [PKI.leaf, PKI.inter] if served == "full" else [PKI.leaf]
    srv, stop = _serve_chain(tmp_path, certs, PKI.leaf_key)
    root = tmp_path / "root.pem"
    root.write_bytes(PKI.root.public_bytes(serialization.Encoding.PEM))
    try:
        assert len(ca._peer_chain(HOST, srv.getsockname()[1])) == len(certs)
        r = ca.TargetResult("site", "x")
        ca.check_certificate(r, HOST, srv.getsockname()[1], str(root), False)
        s = statuses(r)
        assert expected in s
        assert s["cert.verify"] == (ca.PASS if served == "full" else ca.FAIL)
        assert "cert.cab_lifetime" not in s  # --cafile = private CA, within limits: no note
    finally:
        stop.set()
        srv.close()


def test_chain_skipped_without_api(monkeypatch):
    monkeypatch.setattr(ca, "_peer_chain", lambda h, p: None)
    monkeypatch.setattr(ca, "_handshake", lambda h, p, ctx, sni=True: (
        "TLSv1.3", None, PKI.leaf.public_bytes(serialization.Encoding.DER)))
    r = ca.TargetResult("site", "x")
    ca.check_certificate(r, "h", 443, None, False)
    assert statuses(r)["cert.chain"] == ca.SKIP


# T3: distrust
ENTRUST_G2 = _name("Entrust Root Certification Authority - G2", "Entrust, Inc.", "See www.entrust.net/legal-terms")


def distrust(chain, now=NOW, sct=None, monkeypatch=None):
    if monkeypatch is not None:
        monkeypatch.setattr(ca, "earliest_sct", lambda c: sct)
    r = ca.TargetResult("site", "x")
    ca.analyze_distrust(r, chain, now)
    return r


def test_distrust_table_loads():
    entries = ca.load_distrust()
    assert [e["id"] for e in entries] == ["chrome-entrust-2024", "chrome-chunghwa-netlock-2025"]
    assert sum(len(e["roots"]) for e in entries) == 12
    for e in entries:
        assert e["source"].startswith("https://") and e["action"] == "distrust_sct_after"


def test_distrust_after_cutoff_from_not_before():
    pki = make_pki(ENTRUST_G2, leaf_nb=D(2025, 2, 1))
    f = distrust([pki.leaf, pki.inter]).findings
    assert [x.status for x in f] == [ca.FAIL] and "no embedded SCTs" in f[0].detail and "Chrome 131" in f[0].detail


def test_distrust_uses_earliest_sct(monkeypatch):
    pki = make_pki(ENTRUST_G2, leaf_nb=D(2024, 10, 1))
    assert statuses(distrust([pki.leaf, pki.inter], sct=D(2024, 10, 1), monkeypatch=monkeypatch)) \
        == {"cert.distrust": ca.WARN}  # predates cutoff: trusted, renewals won't be
    assert statuses(distrust([pki.leaf, pki.inter], sct=D(2024, 11, 12), monkeypatch=monkeypatch)) \
        == {"cert.distrust": ca.FAIL}
    assert statuses(distrust([pki.leaf, pki.inter], sct=None, monkeypatch=monkeypatch)) \
        == {"cert.distrust": ca.INCONCLUSIVE}  # notBefore before cutoff and no SCTs to check


def test_distrust_before_enforcement_is_warn():
    pki = make_pki(ENTRUST_G2, leaf_nb=D(2025, 2, 1))
    assert statuses(distrust([pki.leaf, pki.inter], now=D(2024, 11, 1))) == {"cert.distrust": ca.WARN}


@pytest.mark.parametrize("root_name", [
    _name(None, "Chunghwa Telecom Co., Ltd.", "ePKI Root Certification Authority"),   # OU-only root
    _name("NetLock Arany (Class Gold) Főtanúsítvány", "NetLock Kft."),               # accented name
])
def test_distrust_chunghwa_netlock(root_name):
    pki = make_pki(root_name, leaf_nb=D(2025, 9, 1))
    assert statuses(distrust([pki.leaf, pki.inter])) == {"cert.distrust": ca.FAIL}


def test_distrust_requires_all_match_attributes():
    pki = make_pki(_name("Entrust Root Certification Authority - G2", "Not Entrust"), leaf_nb=D(2025, 2, 1))
    assert distrust([pki.leaf, pki.inter]).findings == []
    assert distrust([PKI.leaf, PKI.inter]).findings == []


def test_earliest_sct_min_and_utc():
    fake = SimpleNamespace(extensions=SimpleNamespace(get_extension_for_class=lambda c: SimpleNamespace(value=[
        SimpleNamespace(timestamp=dt.datetime(2025, 3, 2, 10)), SimpleNamespace(timestamp=dt.datetime(2025, 3, 1, 9))])))
    assert ca.earliest_sct(fake) == D(2025, 3, 1, 9)
    assert ca.earliest_sct(PKI.leaf) is None


# ---------------- T10: cipher precondition tags ----------------
@pytest.mark.parametrize("name,kx", [
    ("AES128-SHA", "rsa"), ("AES256-GCM-SHA384", "rsa"), ("DES-CBC3-SHA", "rsa"), ("RC4-SHA", "rsa"),
    ("CAMELLIA128-SHA", "rsa"), ("ECDHE-RSA-AES128-GCM-SHA256", "other"), ("DHE-RSA-AES256-SHA", "other"),
    ("EDH-RSA-DES-CBC3-SHA", "other"), ("ADH-AES128-SHA", "other"), ("AECDH-NULL-SHA", "other"),
    ("PSK-AES128-CBC-SHA", "other"), ("SRP-AES-128-CBC-SHA", "other"),
    ("DH-RSA-AES128-SHA", "static-dh"), ("ECDH-ECDSA-AES128-SHA", "static-dh"),
])
def test_cipher_kx(name, kx):
    assert ca.cipher_kx(name) == kx


def test_cipher_precondition_tags_are_info_and_named():
    r = ca.TargetResult("site", "x")
    ca.tag_cipher_preconditions(r, {"AES128-SHA", "DES-CBC3-SHA", "ECDH-RSA-AES128-SHA", "ECDHE-RSA-AES128-GCM-SHA256"})
    by = {f.check: f for f in r.findings}
    assert {k: f.status for k, f in by.items()} == {"cipher.robot": ca.INFO, "cipher.raccoon": ca.INFO,
                                                    "cipher.sweet32": ca.INFO}
    assert "ROBOT precondition" in by["cipher.robot"].detail and "not a test" in by["cipher.robot"].detail
    assert "CVE-2020-1968" in by["cipher.raccoon"].refs and "CVE-2016-2183" in by["cipher.sweet32"].refs
    r = ca.TargetResult("site", "x")
    ca.tag_cipher_preconditions(r, {"ECDHE-RSA-AES128-GCM-SHA256"})
    assert r.findings == []


# ---------------- H13: HSTS preload ----------------
@pytest.mark.parametrize("hsts,expected", [
    ("max-age=63072000; includeSubDomains; preload", ca.PASS),
    ('max-age="31536000"; includesubdomains; preload', ca.PASS),   # quoted, case-insensitive
    ("max-age=15552000; includeSubDomains; preload", ca.WARN),
    ("max-age=63072000; preload", ca.WARN),
    ("max-age=63072000; includeSubDomains", None),                  # not requested: no finding
])
def test_hsts_preload(hsts, expected):
    r = ca.TargetResult("site", "x")
    ca.check_hsts_preload(r, hsts)
    assert statuses(r).get("http.hsts_preload") == expected


# ---------------- H2: cookie scoping ----------------
@pytest.mark.parametrize("raw,expected", [
    ("__Host-sid=1; Secure; HttpOnly; Path=/; SameSite=Lax", {}),
    ("__Host-sid=1; Secure; HttpOnly; Path=/app; SameSite=Lax", {"cookie.__Host-sid.prefix": ca.WARN}),
    ("__Host-sid=1; Secure; Path=/; Domain=example.com; SameSite=Lax",
     {"cookie.__Host-sid.prefix": ca.WARN, "cookie.__Host-sid.domain": ca.INFO}),
    ("__Secure-x=1; Path=/", {"cookie.__Secure-x.prefix": ca.WARN}),
    ("pref=1; SameSite=None", {"cookie.pref.samesite": ca.WARN}),
    ("session_id=1; Secure; HttpOnly", {"cookie.session_id.samesite": ca.INFO}),
    ("auth=1; Secure; HttpOnly; SameSite=Lax; Domain=.example.com", {"cookie.auth.domain": ca.INFO}),
    ("JSESSIONID=1; Secure; HttpOnly; SameSite=Strict", {"cookie.JSESSIONID.default_name": ca.INFO}),
    ("theme=dark", {}),                                              # not session-like: no SameSite note
])
def test_cookie_scope(raw, expected):
    r = ca.TargetResult("site", "x")
    ca.check_cookie_scope(r, *ca.parse_set_cookie(raw))
    assert statuses(r) == expected


def test_cookie_scope_runs_in_check_http(monkeypatch):
    _fake_http(monkeypatch, https=(200, "Set-Cookie: PHPSESSID=1; Secure; HttpOnly\n"))
    r = ca.TargetResult("site", "x")
    ca.check_http(r, "h", 443, 0, None, False)
    s = statuses(r)
    assert s["cookie.PHPSESSID"] == ca.PASS and s["cookie.PHPSESSID.samesite"] == ca.INFO
    assert s["cookie.PHPSESSID.default_name"] == ca.INFO
    assert "WSTG-SESS-02" in next(f for f in r.findings if f.check == "cookie.PHPSESSID.samesite").refs


# ---------------- H15: header hygiene ----------------
@pytest.mark.parametrize("hdrs,body,expected", [
    ("Expect-CT: max-age=0\nPublic-Key-Pins: pin-sha256=\"x\"\n", b"",
     {"http.header.expect-ct": ca.INFO, "http.header.public-key-pins": ca.INFO}),
    ("Referrer-Policy: unsafe-url\n", b"", {"http.referrer_policy": ca.WARN}),
    ("Referrer-Policy: no-referrer-when-downgrade\n", b"", {"http.referrer_policy": ca.INFO}),
    ("Referrer-Policy: unsafe-url, strict-origin-when-cross-origin\n", b"", {}),  # last known value wins
    ("Referrer-Policy: strict-origin-when-cross-origin\n", b"", {}),
    ("Content-Encoding: gzip\n", b'<form><input type="hidden" name="csrf_token" value="abc"></form>',
     {"http.breach": ca.INFO}),
    ("Content-Encoding: gzip\n", b"<p>no forms</p>", {}),
    ("", b'<input name="csrf_token">', {}),                       # not compressed
])
def test_header_hygiene(hdrs, body, expected):
    r = ca.TargetResult("site", "x")
    ca.check_header_hygiene(r, _headers(hdrs), body)
    assert statuses(r) == expected


def test_http_decompresses_gzip_body(strong_server):
    status, headers, body = ca._http(HOST, strong_server.port)
    assert status == 200 and body == b"ok"


# ---------------- H1: credentials over insecure channels ----------------
def creds(body, hdrs="Content-Type: text/html\n", url="https://h:443/", over_http=False):
    r = ca.TargetResult("site", "x")
    ca.check_credentials(r, url, _headers(hdrs), body.encode(), over_http)
    return r


@pytest.mark.parametrize("body,expected", [
    ('<form method="post" action="/login"><input type="password" name="p"></form>', {}),
    ('<form method="post" action="http://h/login"><input type="password"></form>', {"http.credentials.form": ca.FAIL}),
    ('<base href="http://h/"><form method="post" action="login"><input type="password"></form>',
     {"http.credentials.form": ca.FAIL}),                                   # relative action resolved via <base>
    ('<form action="/login"><input type="PASSWORD"></form>', {"http.credentials.get": ca.WARN}),
    ('<form method="get" action="http://h/q"><input type="text"></form>', {}),  # no password field
    ('<a href="/reset?token=abc&x=1">r</a><img src="/i.png;jsessionid=XYZ">', {"http.credentials.url": ca.WARN}),
    ('<a href="/search?q=password">s</a>', {}),                             # value, not key
    ("<form><input type=password><p>cut off", {"http.credentials.get": ca.WARN}),  # unclosed form still parsed
])
def test_credentials(body, expected):
    assert statuses(creds(body)) == expected


def test_credentials_url_detail_and_location():
    r = creds("", hdrs="Location: https://h/cb?access_token=x&state=1\n")
    assert statuses(r) == {"http.credentials.url": ca.WARN} and "access_token" in r.findings[0].detail
    assert "CWE-598" in r.findings[0].refs
    assert statuses(creds('<a href="/x?token=1">', hdrs="Content-Type: application/json\n")) == {}  # not HTML


def test_credentials_over_http():
    r = creds('<form method="post" action="/l"><input type="password"></form>', url="http://h:80/", over_http=True,
              hdrs="Content-Type: text/html\nWWW-Authenticate: Basic realm=x\n")
    assert statuses(r) == {"http.credentials.form": ca.FAIL, "http.credentials.basic": ca.FAIL}


def test_credentials_wired_into_check_http(monkeypatch):
    _fake_http(monkeypatch, https=(200, "Content-Type: text/html\n", '<a href="/x?api_key=1">'),
               plain=(200, "Content-Type: text/html\n", '<form action="/l"><input type="password"></form>'))
    r = ca.TargetResult("site", "x")
    ca.check_http(r, "h", 443, 80, None, False)
    s = statuses(r)
    assert s["http.credentials.url"] == ca.WARN and s["http.credentials.form"] == ca.FAIL
    assert s["http.redirect"] == ca.FAIL


# ---------------- H3a: JWT decode-only ----------------
def b64j(d):
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def jwt(header, payload, sig="c2lnbmF0dXJlLXZhbHVl"):
    return f"{b64j(header)}.{b64j(payload)}.{sig}"


GOOD_CLAIMS = {"sub": "1", "aud": "api", "iat": 1_700_000_000, "exp": 1_700_000_900}


def jwt_findings(token, where="response body"):
    r = ca.TargetResult("site", "x")
    ca.analyze_jwt(r, token, where, NOW)
    return r


def test_jwt_clean_es256_is_info_only():
    r = jwt_findings(jwt({"alg": "ES256", "typ": "JWT"}, GOOD_CLAIMS))
    assert statuses(r) == {"jwt.found": ca.INFO}


@pytest.mark.parametrize("header,payload,check,status", [
    ({"alg": "none"}, GOOD_CLAIMS, "jwt.alg_none", ca.FAIL),
    ({"alg": "HS256"}, GOOD_CLAIMS, "jwt.alg", ca.INFO),
    ({"alg": "RS256", "jku": "https://evil/k"}, GOOD_CLAIMS, "jwt.key_header", ca.WARN),
    ({"alg": "RS256", "kid": "../../dev/null"}, GOOD_CLAIMS, "jwt.kid", ca.WARN),
    ({"alg": "RS256", "kid": "x' UNION SELECT 1--"}, GOOD_CLAIMS, "jwt.kid", ca.WARN),
    ({"alg": "RS256"}, {"sub": "1", "aud": "a"}, "jwt.exp", ca.WARN),
    ({"alg": "RS256"}, {**GOOD_CLAIMS, "exp": 1_700_000_000 + 30 * 86400}, "jwt.lifetime", ca.INFO),
    ({"alg": "RS256"}, {"sub": "1", "iat": 1, "exp": 900}, "jwt.aud", ca.INFO),
    ({"alg": "RS256"}, {**GOOD_CLAIMS, "email": "a@b.c"}, "jwt.pii", ca.INFO),
])
def test_jwt_flags(header, payload, check, status):
    assert statuses(jwt_findings(jwt(header, payload))).get(check) == status


def test_jwt_kid_plain_is_fine():
    assert "jwt.kid" not in statuses(jwt_findings(jwt({"alg": "RS256", "kid": "2024-key_1"}, GOOD_CLAIMS)))


def test_jwt_signature_redacted_and_in_url():
    t = jwt({"alg": "ES256"}, GOOD_CLAIMS)
    r = jwt_findings(t, "URL in page")
    assert statuses(r)["jwt.in_url"] == ca.WARN
    assert all(t not in f.detail and "c2lnbmF0dXJl" not in f.detail for f in r.findings)


def test_jwe():
    hdr = b64j({"alg": "RSA1_5", "enc": "A128GCM", "zip": "DEF"})
    r = jwt_findings(f"{hdr}.ZW5jcnlwdGVka2V5.aXY.Y2lwaGVy.dGFn")
    s = [f.status for f in r.findings if f.check == "jwt.jwe"]
    assert s == [ca.WARN, ca.WARN] and statuses(r)["jwt.found"] == ca.INFO


def test_find_jwts_sources_and_dedupe(monkeypatch):
    t = jwt({"alg": "ES256"}, GOOD_CLAIMS)
    body = f'<script>var a="{t}"; var b="{t}"; var c="eyJnot.a.jwt"</script>'
    _fake_http(monkeypatch, https=(200, f"Content-Type: text/html\nSet-Cookie: id={t}; Secure; HttpOnly\n", body))
    r = ca.TargetResult("site", "x")
    ca.check_http(r, "h", 443, 0, None, False)
    found = [f for f in r.findings if f.check == "jwt.found"]
    assert len(found) == 1 and "cookie id" in found[0].detail


def test_jwt_garbage_header_ignored():
    assert jwt_findings("eyJxxxxxxxx.eyJyyyyyyyy.zzz").findings == []


# ---------------- H4: OIDC discovery and JWKS ----------------
def rsa_jwk(bits, kid, **extra):
    n = rsa.generate_private_key(65537, bits).public_key().public_numbers().n
    return {"kty": "RSA", "kid": kid, "e": "AQAB",
            "n": base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).rstrip(b"=").decode(), **extra}


RSA2048_JWK = rsa_jwk(2048, "a")


def oidc_run(monkeypatch, conf, jwks=None, jwks_path="/jwks"):
    paths = {ca.OIDC_PATH: (200, "Content-Type: application/json\n", json.dumps(conf))}
    if jwks is not None:
        paths[jwks_path] = (200, "Content-Type: application/json\n", json.dumps(jwks))
    _fake_http(monkeypatch, https=(200, ""), paths=paths)
    r = ca.TargetResult("site", "x")
    ca.check_oidc(r, "h", 443, None)
    return r


def test_oidc_clean(monkeypatch):
    r = oidc_run(monkeypatch, {"issuer": "https://h", "jwks_uri": "https://h/jwks",
                               "id_token_signing_alg_values_supported": ["RS256"]}, {"keys": [RSA2048_JWK]})
    assert statuses(r) == {"oidc.discovery": ca.PASS, "oidc.jwks": ca.PASS}


def test_oidc_absent_is_silent(monkeypatch):
    _fake_http(monkeypatch, https=(200, ""))
    r = ca.TargetResult("site", "x")
    ca.check_oidc(r, "h", 443, None)
    assert r.findings == []


def test_oidc_bad_algs(monkeypatch):
    r = oidc_run(monkeypatch, {"id_token_signing_alg_values_supported": ["RS256", "none"],
                               "id_token_encryption_alg_values_supported": ["RSA1_5", "RSA-OAEP"]})
    assert statuses(r) == {"oidc.alg_none": ca.FAIL, "oidc.rsa1_5": ca.WARN}


def test_jwks_private_small_and_duplicate(monkeypatch):
    keys = [rsa_jwk(1024, "old"), {**RSA2048_JWK, "d": "secret", "p": "x"}, {"kty": "oct", "kid": "old", "k": "c2Vj"}]
    r = oidc_run(monkeypatch, {"jwks_uri": "https://h:443/jwks"}, {"keys": keys})
    s = statuses(r)
    assert s["oidc.jwks_private"] == ca.FAIL and s["oidc.jwks_rsa"] == ca.FAIL and s["oidc.jwks_kid"] == ca.WARN
    d = next(f.detail for f in r.findings if f.check == "oidc.jwks_private")
    assert "kid a: d, p" in d and "kid old: k" in d and "secret" not in d
    assert "1024 bits" in next(f.detail for f in r.findings if f.check == "oidc.jwks_rsa")


def test_jwks_other_origin_not_fetched(monkeypatch):
    for uri in ("https://idp.example/jwks", "http://h/jwks", "https://h:8443/jwks"):
        r = oidc_run(monkeypatch, {"jwks_uri": uri}, {"keys": [RSA2048_JWK]})
        asked = []
        fake = ca._http
        monkeypatch.setattr(ca, "_http", lambda h, p, path="/", **k: asked.append(path) or fake(h, p, path, **k))
        r = ca.TargetResult("site", "x")
        ca.check_oidc(r, "h", 443, None)
        assert asked == [ca.OIDC_PATH], uri
        assert statuses(r)["oidc.jwks"] == ca.INFO and "another origin" in r.findings[-1].detail


def test_jwks_not_json(monkeypatch):
    paths = {ca.OIDC_PATH: (200, "", json.dumps({"jwks_uri": "https://h/jwks"})), "/jwks": (200, "", "<html>")}
    _fake_http(monkeypatch, https=(200, ""), paths=paths)
    r = ca.TargetResult("site", "x")
    ca.check_oidc(r, "h", 443, None)
    assert statuses(r)["oidc.jwks"] == ca.INCONCLUSIVE


def test_oidc_wired_into_check_http(monkeypatch):
    paths = {ca.OIDC_PATH: (200, "", json.dumps({"id_token_signing_alg_values_supported": ["none"]}))}
    _fake_http(monkeypatch, https=(200, ""), paths=paths)
    r = ca.TargetResult("site", "x")
    ca.check_http(r, "h", 443, 0, None, False)
    assert statuses(r)["oidc.alg_none"] == ca.FAIL


# ---------------- E1: raw TLS engine ----------------
from cryptography.hazmat.primitives.asymmetric import x25519 as _x25519  # noqa: E402


def x25519_share():
    return _x25519.X25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def server_hello(version=0x0303, cipher=0xC02F, compression=0, exts=b"", random=None, sid=b"\x11" * 32):
    body = (struct.pack("!H", version) + (random or os.urandom(32)) + bytes([len(sid)]) + sid
            + struct.pack("!HB", cipher, compression) + (struct.pack("!H", len(exts)) + exts if exts is not None else b""))
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, 0x0303, len(hs)) + hs


HELLO_DONE = struct.pack("!BHH", 22, 0x0303, 4) + b"\x0e\x00\x00\x00"


def alert(desc):
    return struct.pack("!BHHBB", 21, 0x0303, 2, 2, desc)


@pytest.fixture
def canned():
    """Start a one-reply TCP server: canned(reply_bytes or callable(request) -> bytes) -> port."""
    servers = []

    def start(reply):
        srv = socket.create_server((HOST, 0))
        srv.settimeout(5)

        def run():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with conn:
                    conn.settimeout(2)
                    try:
                        req = conn.recv(65536)
                        conn.sendall(reply(req) if callable(reply) else reply)
                    except OSError:
                        pass

        threading.Thread(target=run, daemon=True).start()
        servers.append(srv)
        return srv.getsockname()[1]

    yield start
    for s in servers:
        s.close()


def test_client_hello_is_well_formed():
    rec = ca.tls12_hello("example.com", compression=(1, 0))
    ctype, rver, ln = struct.unpack_from("!BHH", rec)
    assert (ctype, rver, ln) == (22, 0x0301, len(rec) - 5) and rec[5] == 1
    body = rec[9:]
    assert int.from_bytes(rec[6:9], "big") == len(body) and body[:2] == b"\x03\x03"
    i = 34 + 1 + body[34]
    n = struct.unpack_from("!H", body, i)[0]
    assert n == 2 * len(ca.TLS12_SUITES)
    i += 2 + n
    assert body[i:i + 3] == b"\x02\x01\x00"                      # compression DEFLATE, null
    exts = ca.parse_extensions(body[i + 5:])
    assert {ca.EXT_SNI, ca.EXT_RENEG, ca.EXT_EMS, ca.EXT_GROUPS} <= set(exts)
    assert b"example.com" in exts[ca.EXT_SNI]
    assert ca.EXT_SNI not in ca.parse_extensions(ca.tls12_hello("127.0.0.1")[9 + 38 + 2 + 2 * len(ca.TLS12_SUITES) + 4:])


def test_sslv2_hello_format():
    h = ca.sslv2_hello()
    assert h[0] & 0x80 and ((h[0] & 0x7F) << 8 | h[1]) == len(h) - 2
    assert h[2] == 1 and h[3:5] == b"\x00\x02" and struct.unpack_from("!HHH", h, 5) == (21, 0, 16)


def test_raw_tls12_against_local_server(strong_server):
    r = ca.raw_tls(HOST, strong_server.port, ca.tls12_hello(HOST, compression=(1, 0)))
    assert r.outcome == "hello" and r.version == 0x0303 and not r.hrr
    assert r.compression == 0 and r.cipher in (0xC02B, 0xC02C, 0xCCA9)  # ECDSA cert, ECDHE AEAD only
    assert ca.EXT_RENEG in r.extensions and ca.EXT_EMS in r.extensions
    assert [t for t, _ in r.messages][-1] == 14 and 11 in [t for t, _ in r.messages]  # ... Certificate, ServerHelloDone


def test_raw_tls13_and_hrr_against_local_server(strong_server):
    r = ca.raw_tls(HOST, strong_server.port, ca.tls13_hello(HOST, [0x001D], [(0x001D, x25519_share())]))
    assert r.outcome == "hello" and r.version == 0x0304 and r.cipher in ca.TLS13_SUITES and not r.hrr
    assert r.extensions[ca.EXT_KEY_SHARE][:2] == b"\x00\x1d"
    # Offer P-256 with an empty key_share list (RFC 8446 4.2.8): the server must answer HRR selecting P-256.
    r = ca.raw_tls(HOST, strong_server.port, ca.tls13_hello(HOST, [0x0017], []))
    assert r.hrr and r.extensions[ca.EXT_KEY_SHARE] == b"\x00\x17"
    # A key share for a group that was not offered is illegal: the engine reports the alert.
    r = ca.raw_tls(HOST, strong_server.port, ca.tls13_hello(HOST, [0x0017], [(0x001D, x25519_share())]))
    assert r.describe() == "alert illegal_parameter"


def test_raw_tls_outcomes(canned):
    assert ca.raw_tls(HOST, canned(alert(70)), b"x").describe() == "alert protocol_version"
    assert ca.raw_tls(HOST, canned(b""), b"x").outcome == "closed"
    assert ca.raw_tls(HOST, canned(b"HTTP/1.1 400 Bad Request\r\n\r\n"), b"x").outcome == "not_tls"
    # handshake messages split across records are reassembled
    rec = server_hello() + HELLO_DONE
    hs = rec[5:-9] + HELLO_DONE[5:]
    split = b"".join(struct.pack("!BHH", 22, 0x0303, len(c)) + c for c in (hs[:10], hs[10:]))
    r = ca.raw_tls(HOST, canned(split), b"x")
    assert r.outcome == "hello" and [t for t, _ in r.messages] == [2, 14]


def test_parse_server_hello_hrr_and_versions():
    r = ca.RawHello()
    ca.parse_server_hello(r, server_hello(random=ca.HRR_RANDOM, exts=ca.ext(ca.EXT_VERSIONS, b"\x03\x04"))[9:])
    assert r.hrr and r.version == 0x0304 and r.legacy_version == 0x0303
    r = ca.RawHello()
    ca.parse_server_hello(r, server_hello(version=0x0300, exts=None)[9:])  # SSLv3: no extensions block
    assert r.version == 0x0300 and r.extensions == {}


# ---------------- T7, T11, T12, T13, T16 ----------------
def run_check(fn, port):
    r = ca.TargetResult("site", "x")
    fn(r, HOST, port)
    return statuses(r)


def test_legacy_ssl_rejected_by_local_server(strong_server):
    assert run_check(ca.check_legacy_ssl, strong_server.port) == {"tls.SSLv2": ca.PASS, "tls.SSLv3": ca.PASS}


def test_legacy_ssl_accepted(canned):
    body = b"\x04\x00\x01\x00\x02" + struct.pack("!HHH", 0, 6, 16) + bytes.fromhex("010080" "0700c0") + os.urandom(16)
    sslv2_reply = struct.pack("!H", 0x8000 | len(body)) + body

    def reply(req):
        return sslv2_reply if req[0] & 0x80 else server_hello(version=0x0300, cipher=0x000A, exts=None)
    s = run_check(ca.check_legacy_ssl, canned(reply))
    assert s == {"tls.SSLv2": ca.FAIL, "tls.SSLv3": ca.FAIL}


def test_sslv3_downgraded_answer_is_rejection(canned):
    s = run_check(ca.check_legacy_ssl, canned(lambda req: alert(40) if req[0] & 0x80 else server_hello(0x0303)))
    assert s == {"tls.SSLv2": ca.PASS, "tls.SSLv3": ca.PASS}


def test_tls12_extensions_local_server(strong_server):
    s = run_check(ca.check_tls12_extensions, strong_server.port)
    assert s == {"tls.compression": ca.PASS, "tls.renegotiation": ca.PASS, "tls.ems": ca.PASS}


def test_tls12_extensions_old_stack(canned):
    exts = ca.ext(ca.EXT_HEARTBEAT, b"\x01")      # heartbeat echoed; no renegotiation_info, no EMS
    s = run_check(ca.check_tls12_extensions, canned(server_hello(compression=1, exts=exts) + HELLO_DONE))
    assert s == {"tls.compression": ca.FAIL, "tls.renegotiation": ca.WARN, "tls.ems": ca.WARN,
                 "tls.heartbeat": ca.INFO}


@pytest.mark.parametrize("reply", [alert(70), server_hello(exts=ca.ext(ca.EXT_VERSIONS, b"\x03\x04"))])
def test_tls12_extensions_skipped_without_tls12(canned, reply):
    assert run_check(ca.check_tls12_extensions, canned(reply)) == {"tls.ext": ca.SKIP}


# ---------------- T8 / T9: DHE parameters, named groups, PQ ----------------
def tls_server(ctx):
    """Serve handshakes with ctx on a free port until the test ends (returns (port, stop))."""
    srv = socket.create_server((HOST, 0))
    srv.settimeout(0.2)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                conn.settimeout(3)
                with ctx.wrap_socket(conn, server_side=True) as s:
                    s.recv(1)
            except (OSError, ssl.SSLError):
                pass
        srv.close()

    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1], stop


@pytest.fixture
def server_ctx(tmp_path):
    stops = []

    def make(key=None, groups=None, dh=None, ciphers=None, max_version=None, min_version=None):
        key = key or ec.generate_private_key(ec.SECP256R1())
        crt, k = _write_pair(tmp_path, f"k{len(stops)}", key, make_cert(key, -1, 30))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, k)
        if ciphers:
            ctx.set_ciphers(ciphers)  # before DH params: @SECLEVEL=0 must be in force to load small groups
        if groups:
            ctx.set_groups(groups)
        if dh:
            pem = tmp_path / f"dh{len(stops)}.pem"
            if not OPENSSL:
                pytest.skip("openssl CLI needed to generate DH parameters")
            subprocess.run([OPENSSL, "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", f"group:{dh}",
                            "-out", str(pem)], check=True, capture_output=True)
            ctx.load_dh_params(str(pem))
        if max_version:
            ctx.maximum_version = max_version
        if min_version:
            ctx.minimum_version = min_version
        port, stop = tls_server(ctx)
        stops.append(stop)
        return port

    yield make
    for s in stops:
        s.set()


needs_groups = pytest.mark.skipif(not hasattr(ssl.SSLContext, "set_groups") or "X25519MLKEM768" not in
                                  ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).get_groups(),
                                  reason="needs Python 3.15 with OpenSSL 3.5+")


@needs_groups
def test_groups_enumeration_hybrid(server_ctx):
    port = server_ctx(groups="X25519MLKEM768:x25519:secp256r1")
    r = ca.TargetResult("site", "x")
    groups = ca.check_groups(r, HOST, port)
    assert groups == [0x001D, 0x0017, 0x11EC]
    s = statuses(r)
    assert s["tls.groups"] == ca.INFO and s["pq.preference"] == ca.INFO and "tls.curves.legacy" not in s
    assert "prefers X25519MLKEM768" in next(f.detail for f in r.findings if f.check == "pq.preference")
    r = ca.TargetResult("site", "x")
    ca.check_pq(r, HOST, port, "no-openssl-needed", groups=groups)
    assert statuses(r) == {"pq.hybrid_kex": ca.PASS}


@needs_groups
@pytest.mark.parametrize("key", [ec.generate_private_key(ec.SECP256R1()), rsa.generate_private_key(65537, 2048)],
                         ids=["ecdsa-cert", "rsa-cert"])
def test_groups_classical_only_and_legacy_curve(server_ctx, key):
    # Server preference puts secp224r1 first: with an ECDSA cert only the fallback offer (g + P-256...) can see it.
    port = server_ctx(key=key, groups="secp224r1:secp256r1", ciphers="ECDHE:@SECLEVEL=0")
    r = ca.TargetResult("site", "x")
    groups = ca.check_groups(r, HOST, port)
    assert groups == [0x0017]
    assert statuses(r)["tls.curves.legacy"] == ca.WARN and "secp224r1" in r.findings[-1].detail
    r = ca.TargetResult("site", "x")
    ca.check_pq(r, HOST, port, profile=ca.load_profile("mozilla-intermediate"), groups=groups)
    assert statuses(r) == {"pq.hybrid_kex": ca.WARN}


def test_groups_skip_without_tls13(server_ctx):
    port = server_ctx(max_version=ssl.TLSVersion.TLSv1_2)
    r = ca.TargetResult("site", "x")
    assert ca.check_groups(r, HOST, port) is None
    assert statuses(r) == {"tls.groups": ca.SKIP} and "not supported" in r.findings[0].detail


def test_kyber_draft_only(monkeypatch):
    monkeypatch.setattr(ca, "enumerate_tls13_groups", lambda h, p: ([0x001D, 0x6399], ""))
    monkeypatch.setattr(ca, "raw_tls", lambda h, p, hello: ca.RawHello(outcome="alert", alert=40))
    r = ca.TargetResult("site", "x")
    ca.check_groups(r, "h", 443)
    assert statuses(r) == {"tls.groups": ca.INFO, "pq.kyber_draft": ca.WARN}


@pytest.mark.parametrize("group,bits,status,prime", [
    ("modp_1536", 1536, ca.WARN, None),       # RFC 3526: well-known, safe prime, < 2048
    ("ffdhe2048", 2048, ca.PASS, None),       # RFC 7919
    ("dh_1024_160", 1024, ca.WARN, ca.WARN),  # RFC 5114: not a safe prime
])
def test_dhe_params_live(server_ctx, group, bits, status, prime):
    port = server_ctx(key=rsa.generate_private_key(65537, 2048), dh=group, ciphers="DHE+AESGCM:@SECLEVEL=0",
                      max_version=ssl.TLSVersion.TLSv1_2)
    r = ca.TargetResult("site", "x")
    ca.check_dhe(r, HOST, port)
    s = statuses(r)
    assert s["tls.dhe"] == status and s.get("tls.dhe.prime") == prime
    d = next(f.detail for f in r.findings if f.check == "tls.dhe")
    assert f"{bits} bits" in d and ("well-known" in d) == (group != "dh_1024_160")


def test_dhe_not_enabled(strong_server):
    r = ca.TargetResult("site", "x")
    ca.check_dhe(r, HOST, strong_server.port)
    assert statuses(r) == {"tls.dhe": ca.PASS}


def test_dhe_tiny_custom_prime_from_canned_ske(canned):
    p = 0xFFFFFFFFFFFFFFC5  # 64-bit prime, not a safe prime
    pb = p.to_bytes(8, "big")
    ske_body = struct.pack("!H", 8) + pb + b"\x00\x01\x02" + b"\x00\x01\x05"
    ske = struct.pack("!BHH", 22, 0x0303, 4 + len(ske_body)) + b"\x0c" + len(ske_body).to_bytes(3, "big") + ske_body
    r = ca.TargetResult("site", "x")
    ca.check_dhe(r, HOST, canned(server_hello(cipher=0x009E) + ske + HELLO_DONE))
    s = statuses(r)
    assert s == {"tls.dhe": ca.FAIL, "tls.dhe.prime": ca.WARN}
    assert "custom prime" in r.findings[0].detail


def test_probable_prime_and_shape():
    assert ca._is_probable_prime(2**127 - 1) and not ca._is_probable_prime(2**127 + 1)
    assert not ca._is_probable_prime(561)  # Carmichael number
    assert ca._well_known_shape((1 << 1024) - 1) and not ca._well_known_shape((1 << 1023) + 1)


# ---------------- T17: TLS 1.3 suites, fallback SCSV, preference, GREASE ----------------
def test_tls13_suites_local(strong_server):
    r = ca.TargetResult("site", "x")
    ca.check_tls13_suites(r, HOST, strong_server.port)
    assert r.facts["tls13_suites"] == ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384",
                                       "TLS_CHACHA20_POLY1305_SHA256"]
    assert statuses(r) == {"tls13.suites": ca.INFO}


def test_tls13_ccm8_and_skip(monkeypatch):
    def fake(h, p, hello):
        code = struct.unpack_from("!H", hello, 9 + 2 + 32 + 1 + 32 + 2)[0]  # the single suite offered
        return ca.RawHello(outcome="hello", cipher=code, hrr=True, version=0x0304)
    monkeypatch.setattr(ca, "raw_tls", fake)
    r = ca.TargetResult("site", "x")
    ca.check_tls13_suites(r, "h", 443)
    assert statuses(r) == {"tls13.suites": ca.INFO, "tls13.ccm8": ca.WARN}
    monkeypatch.setattr(ca, "raw_tls", lambda h, p, hello: ca.RawHello(outcome="alert", alert=70))
    r = ca.TargetResult("site", "x")
    ca.check_tls13_suites(r, "h", 443)
    assert statuses(r) == {"tls13.suites": ca.SKIP} and "tls13_suites" not in r.facts


def test_fallback_scsv(strong_server, server_ctx, canned):
    r = ca.TargetResult("site", "x")
    ca.check_fallback_scsv(r, HOST, strong_server.port, ["TLSv1.2", "TLSv1.3"])  # TLS 1.1 off: refused anyway
    assert statuses(r) == {"tls.fallback_scsv": ca.PASS} and "protocol_version" in r.findings[0].detail
    # A server that still allows TLS 1.1 refuses the downgraded hello only because of the SCSV.
    port = server_ctx(ciphers="ALL:@SECLEVEL=0", min_version=ssl.TLSVersion.TLSv1_1)
    r = ca.TargetResult("site", "x")
    ca.check_fallback_scsv(r, HOST, port, ["TLSv1.1", "TLSv1.2", "TLSv1.3"])
    assert statuses(r) == {"tls.fallback_scsv": ca.PASS} and "honoured" in r.findings[0].detail
    r = ca.TargetResult("site", "x")
    ca.check_fallback_scsv(r, HOST, canned(server_hello(version=0x0302) + HELLO_DONE), ["TLSv1.2"])
    assert statuses(r) == {"tls.fallback_scsv": ca.INFO}
    r = ca.TargetResult("site", "x")
    ca.check_fallback_scsv(r, HOST, 1, ["TLSv1.1"])          # nothing above 1.1: not applicable
    assert r.findings == []


def test_server_preference_enforced(strong_server):
    r = ca.TargetResult("site", "x")
    ca.check_server_preference(r, HOST, strong_server.port)
    assert statuses(r) == {"tls.server_preference": ca.PASS} and r.facts["server_preference"] is True


@pytest.mark.parametrize("ciphers,expected", [("ECDHE+AESGCM", ca.INFO), ("ECDHE+AESGCM:ECDHE+AES+SHA", ca.WARN)])
def test_server_preference_client_order(server_ctx, monkeypatch, ciphers, expected):
    orig = ssl.SSLContext.load_cert_chain

    def no_pref(self, *a, **k):  # Python servers default to server preference; turn it off
        self.options &= ~ssl.OP_CIPHER_SERVER_PREFERENCE
        return orig(self, *a, **k)
    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", no_pref)
    port = server_ctx(ciphers=ciphers, max_version=ssl.TLSVersion.TLSv1_2)
    r = ca.TargetResult("site", "x")
    ca.check_server_preference(r, HOST, port)
    assert statuses(r) == {"tls.server_preference": expected} and r.facts["server_preference"] is False


def test_grease(strong_server, canned):
    r = ca.TargetResult("site", "x")
    ca.check_grease(r, HOST, strong_server.port)
    assert statuses(r) == {"tls.grease": ca.PASS}
    port = canned(lambda req: alert(47) if b"\x0a\x0a" in req else server_hello() + HELLO_DONE)
    r = ca.TargetResult("site", "x")
    ca.check_grease(r, HOST, port)
    assert statuses(r) == {"tls.grease": ca.WARN}


# ---------------- T14: resumption ----------------
def test_resumption_local(strong_server):
    r = ca.TargetResult("site", "x")
    ca.check_resumption(r, HOST, strong_server.port, ["TLSv1.2", "TLSv1.3"])
    s = statuses(r)
    assert s["tls.resumption.TLSv1.2"] == ca.INFO and s["tls.resumption.TLSv1.3"] == ca.INFO
    assert all("resumption works" in f.detail for f in r.findings if f.check.startswith("tls.resumption"))
    assert s.get("tls.ticket_lifetime.TLSv1.3") == ca.PASS


@pytest.mark.parametrize("hint,expected", [(7200, ca.PASS), (172800, ca.WARN)])
def test_ticket_lifetime(hint, expected):
    r = ca.TargetResult("site", "x")
    ca.analyze_resumption(r, "TLSv1.2", SimpleNamespace(has_ticket=True, ticket_lifetime_hint=hint), True)
    assert statuses(r) == {"tls.resumption.TLSv1.2": ca.INFO, "tls.ticket_lifetime.TLSv1.2": expected}
    r = ca.TargetResult("site", "x")
    ca.analyze_resumption(r, "TLSv1.2", SimpleNamespace(has_ticket=False, ticket_lifetime_hint=0), False)
    assert statuses(r) == {"tls.resumption.TLSv1.2": ca.INFO} and "not resumed" in r.findings[0].detail


# ---------------- T21: profile compliance ----------------
MOZ_OK = {"tls_versions": ["TLSv1.2", "TLSv1.3"], "tls12_ciphers": ["ECDHE-ECDSA-AES128-GCM-SHA256"],
          "tls13_suites": ["TLS_AES_128_GCM_SHA256"], "groups": ["x25519", "secp256r1", "X25519MLKEM768"],
          "cert_alg": "ecdsa", "cert_curve": "secp256r1", "cert_bits": 256, "cert_sigalg": "ecdsa-with-SHA256",
          "cert_lifetime_days": 90, "dhe_bits": 0, "hsts_age": 63072000}


def compliance(facts, profile="mozilla-intermediate"):
    r = ca.TargetResult("site", "x")
    r.facts.update(facts)
    ca.check_compliance(r, ca.load_profile(profile))
    return r


def test_compliance_pass_and_not_evaluated():
    r = compliance(MOZ_OK)
    assert statuses(r) == {"profile.compliance": ca.PASS}
    assert "Not evaluated: OCSP stapling" in r.findings[0].detail


def test_compliance_deviations():
    bad = {**MOZ_OK, "tls_versions": ["TLSv1.1", "TLSv1.2"], "groups": ["x25519", "secp521r1"],
           "dhe_bits": 1024, "hsts_age": 0}
    d = compliance(bad).findings[0]
    assert d.status == ca.WARN and "on 4 of" in d.detail
    for part in ("protocols (TLSv1.1)", "key exchange groups (secp521r1)", "DHE parameters (DHE 1024 bits)",
                 "HSTS max-age (0s"):
        assert part in d.detail


def test_compliance_modern_rejects_rsa_and_tls12():
    d = compliance({**MOZ_OK, "cert_alg": "rsa", "cert_bits": 2048, "cert_sigalg": "sha256WithRSAEncryption"},
                   "mozilla-modern").findings[0]
    assert d.status == ca.WARN and "protocols (TLSv1.2)" in d.detail and "certificate type (rsa)" in d.detail


def test_compliance_only_for_mozilla_profiles():
    assert compliance(MOZ_OK, "baseline").findings == [] and compliance(MOZ_OK, "nist").findings == []


def test_compliance_missing_facts_not_evaluated():
    d = compliance({"tls_versions": ["TLSv1.3"]}).findings[0]
    assert d.status == ca.PASS and "Meets all 1 evaluated" in d.detail and "TLS 1.2 ciphers" in d.detail


def test_cert_facts_recorded():
    r = ca.TargetResult("site", "x")
    ca.analyze_cert(r, make_cert(ec.generate_private_key(ec.SECP256R1()), -1, 30), now=NOW)
    f = r.facts
    assert f["cert_alg"] == "ecdsa" and f["cert_curve"] == "secp256r1" and f["cert_sigalg"] == "ecdsa-with-SHA256"
    assert f["cert_lifetime_days"] == 31 and len(f["cert_sha256"]) == 64


# ---------------- X3: CBOM (CycloneDX 1.6) ----------------
# Constraints copied from bom-1.6.schema.json (CycloneDX/specification, tag 1.6): every crypto object has
# additionalProperties false, so unknown keys would make the BOM invalid.
CDX = {
    "top": {"$schema", "bomFormat", "specVersion", "serialNumber", "version", "metadata", "components", "services",
            "externalReferences", "dependencies", "compositions", "vulnerabilities", "annotations", "formulation",
            "declarations", "definitions", "properties", "signature"},
    "cryptoProperties": {"assetType", "algorithmProperties", "certificateProperties",
                         "relatedCryptoMaterialProperties", "protocolProperties", "oid"},
    "algorithmProperties": {"primitive", "parameterSetIdentifier", "curve", "executionEnvironment",
                            "implementationPlatform", "certificationLevel", "mode", "padding", "cryptoFunctions",
                            "classicalSecurityLevel", "nistQuantumSecurityLevel"},
    "certificateProperties": {"subjectName", "issuerName", "notValidBefore", "notValidAfter", "signatureAlgorithmRef",
                              "subjectPublicKeyRef", "certificateFormat", "certificateExtension"},
    "protocolProperties": {"type", "version", "cipherSuites", "ikev2TransformTypes", "cryptoRefArray"},
    "cipherSuite": {"name", "algorithms", "identifiers"},
    "dependency": {"ref", "dependsOn", "provides"},
    "assetType": {"algorithm", "certificate", "protocol", "related-crypto-material"},
    "primitive": {"drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf",
                  "key-agree", "kem", "ae", "combiner", "other", "unknown"},
    "mode": {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown"},
    "cryptoFunctions": {"generate", "keygen", "encrypt", "decrypt", "digest", "tag", "keyderive", "sign", "verify",
                        "encapsulate", "decapsulate", "other", "unknown"},
    "executionEnvironment": {"software-plain-ram", "software-encrypted-ram", "software-tee", "hardware", "other",
                             "unknown"},
    "implementationPlatform": {"generic", "x86_32", "x86_64", "armv7-a", "armv7-m", "armv8-a", "armv8-m", "armv9-a",
                               "armv9-m", "s390x", "ppc64", "ppc64le", "other", "unknown"},
    "protocolType": {"tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other", "unknown"},
}


def validate_cbom(bom):
    assert set(bom) <= CDX["top"] and bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    assert re.fullmatch(r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", bom["serialNumber"])
    assert set(bom["metadata"]["tools"]) <= {"components", "services"}   # 1.6 object form, not the legacy array
    refs = [c["bom-ref"] for c in bom["components"]] + [s["bom-ref"] for s in bom["services"]]
    assert len(refs) == len(set(refs)), "bom-refs must be unique"
    refs = set(refs)
    for c in bom["components"]:
        assert c["type"] == "cryptographic-asset" and c["name"]
        cp = c["cryptoProperties"]
        assert set(cp) <= CDX["cryptoProperties"] and cp["assetType"] in CDX["assetType"]
        for p in c.get("properties", []):
            assert set(p) <= {"name", "value"} and isinstance(p["value"], str)
        if "algorithmProperties" in cp:
            ap = cp["algorithmProperties"]
            assert set(ap) <= CDX["algorithmProperties"] and ap["primitive"] in CDX["primitive"]
            assert ap.get("mode", "cbc") in CDX["mode"] and set(ap["cryptoFunctions"]) <= CDX["cryptoFunctions"]
            assert ap["executionEnvironment"] in CDX["executionEnvironment"]
            assert ap["implementationPlatform"] in CDX["implementationPlatform"]
            assert isinstance(ap.get("classicalSecurityLevel", 0), int) and ap.get("classicalSecurityLevel", 0) >= 0
            assert 0 <= ap.get("nistQuantumSecurityLevel", 0) <= 6
        if "protocolProperties" in cp:
            pp = cp["protocolProperties"]
            assert set(pp) <= CDX["protocolProperties"] and pp["type"] in CDX["protocolType"]
            for cs in pp.get("cipherSuites", []):
                assert set(cs) <= CDX["cipherSuite"] and set(cs["algorithms"]) <= refs
            assert set(pp.get("cryptoRefArray", [])) <= refs
        if "certificateProperties" in cp:
            cert = cp["certificateProperties"]
            assert set(cert) <= CDX["certificateProperties"]
            assert {cert["signatureAlgorithmRef"], cert["subjectPublicKeyRef"]} <= refs
            for k in ("notValidBefore", "notValidAfter"):
                dt.datetime.fromisoformat(cert[k])
    for s in bom["services"]:
        assert set(s) <= {"bom-ref", "name", "endpoints"} and s["name"]
    for d in bom["dependencies"]:
        assert set(d) <= CDX["dependency"] and d["ref"] in refs and set(d["dependsOn"]) <= refs
        assert len(d["dependsOn"]) == len(set(d["dependsOn"]))   # uniqueItems
    json.dumps(bom)


@pytest.mark.parametrize("name,algs", [
    ("ECDHE-ECDSA-AES128-GCM-SHA256", ["ECDHE", "ECDSA", "AES-128-GCM", "SHA-256"]),
    ("ECDHE-RSA-CHACHA20-POLY1305", ["ECDHE", "RSA", "ChaCha20-Poly1305", "SHA-256"]),
    ("DHE-RSA-AES256-SHA256", ["DHE", "RSA", "AES-256-CBC", "HMAC-SHA256"]),
    ("AES128-SHA", ["RSA key transport", "AES-128-CBC", "HMAC-SHA1"]),
    ("DES-CBC3-SHA", ["RSA key transport", "3DES-CBC", "HMAC-SHA1"]),
    ("RC4-MD5", ["RSA key transport", "RC4", "HMAC-MD5"]),
    ("AES256-GCM-SHA384", ["RSA key transport", "AES-256-GCM", "SHA-384"]),
    ("TLS_AES_256_GCM_SHA384", ["AES-256-GCM", "SHA-384"]),
    ("TLS_CHACHA20_POLY1305_SHA256", ["ChaCha20-Poly1305", "SHA-256"]),
])
def test_suite_algorithms(name, algs):
    assert ca.suite_algorithms(name) == algs


def site_result_with_facts():
    r = ca.TargetResult("site", "example.test:443")
    ca.analyze_cert(r, make_cert(ec.generate_private_key(ec.SECP256R1()), -1, 30), now=NOW)
    r.facts.update(tls_versions=["TLSv1.2", "TLSv1.3"],
                   tls12_ciphers=["ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES128-SHA", "DES-CBC3-SHA"],
                   tls13_suites=["TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"],
                   groups=["x25519", "secp256r1", "X25519MLKEM768"])
    r.add("tls.TLSv1.2", ca.PASS, "")
    r.add("tls.SSLv3", ca.FAIL, "")
    return r


def test_cbom_structure_and_content():
    bom = ca.build_cbom([site_result_with_facts(), ca.TargetResult("apk", "x.apk")])
    validate_cbom(bom)
    comps = {c["bom-ref"]: c for c in bom["components"]}
    t = "example.test:443"
    assert {f"{t}/protocol/TLSv1.2", f"{t}/protocol/TLSv1.3", f"{t}/protocol/SSLv3"} <= set(comps)
    status = lambda ref: comps[ref]["properties"][0]["value"]
    assert status(f"{t}/protocol/SSLv3") == ca.FAIL
    assert status(f"{t}/algorithm/3DES-CBC") == ca.FAIL and status(f"{t}/algorithm/AES-128-GCM") == ca.PASS
    # an algorithm's status is its own, not the worst suite it appears in (HMAC-SHA1 is also in the 3DES suite)
    assert status(f"{t}/algorithm/HMAC-SHA1") == ca.PASS and status(f"{t}/algorithm/AES-128-CBC") == ca.WARN
    assert status(f"{t}/algorithm/RSA key transport") == ca.WARN
    pq = comps[f"{t}/algorithm/X25519MLKEM768"]["cryptoProperties"]["algorithmProperties"]
    assert pq["primitive"] == "kem" and pq["nistQuantumSecurityLevel"] == 3
    assert comps[f"{t}/algorithm/x25519"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    tls12 = comps[f"{t}/protocol/TLSv1.2"]["cryptoProperties"]["protocolProperties"]
    assert tls12["version"] == "1.2" and tls12["cipherSuites"][0]["identifiers"] == ["0xC0", "0x2B"]
    tls13 = comps[f"{t}/protocol/TLSv1.3"]["cryptoProperties"]["protocolProperties"]
    assert f"{t}/algorithm/X25519MLKEM768" in tls13["cryptoRefArray"]
    cert = next(c for c in bom["components"] if c["cryptoProperties"]["assetType"] == "certificate")
    cp = cert["cryptoProperties"]["certificateProperties"]
    assert cp["signatureAlgorithmRef"] == f"{t}/algorithm/ecdsa-with-SHA256"
    assert cp["subjectPublicKeyRef"] == f"{t}/algorithm/ECDSA-secp256r1"
    svc = next(d for d in bom["dependencies"] if d["ref"] == f"{t}/service")
    assert cert["bom-ref"] in svc["dependsOn"] and f"{t}/protocol/TLSv1.3" in svc["dependsOn"]
    assert bom["services"] == [{"bom-ref": f"{t}/service", "name": t, "endpoints": [f"https://{t}"]}]


def test_cbom_empty_and_cli(strong_server, tmp_path):
    validate_cbom(ca.build_cbom([]))
    out = tmp_path / "cbom.json"
    ca.main(["--site", f"{HOST}:{strong_server.port}", "--insecure", "--http-port", "0", "--cbom", str(out),
             "--no-color"])
    bom = json.loads(out.read_text(encoding="utf-8"))
    validate_cbom(bom)
    names = {c["name"] for c in bom["components"]}
    assert {"TLSv1.2", "TLSv1.3", "AES-128-GCM", "ECDHE", "x25519"} <= names


# ---------------- Phase 3 DNS: D1 DNSSEC, D2 algorithms, D6 CAA, D10 HTTPS RR ----------------
import dns.dnssec  # noqa: E402
import dns.name  # noqa: E402
import dns.rdata  # noqa: E402
import dns.rrset  # noqa: E402

ZONE = "example.test"
ZN = dns.name.from_text(ZONE)
SOA_TEXT = "ns1.example.test. host.example.test. 1 7200 3600 1209600 3600"


def rrset(name, rtype, *texts):
    return dns.rrset.from_text(name if name.endswith(".") else name + ".", 3600, "IN", rtype, *texts)


def signed(rrs, key, dnskey, days_left=20):
    sig = dns.dnssec.sign(rrs, key, ZN, dnskey, inception=NOW - dt.timedelta(days=1),
                          expiration=NOW + dt.timedelta(days=days_left))
    return dns.rrset.from_rdata(rrs.name, 3600, sig)


def make_zone(alg=13, days_left=20, ds_from_other_key=False, soa_signed_by_other=False, ds=True,
              nsec3=None, extra=None):
    key = ec.generate_private_key(ec.SECP256R1())
    dnskey = dns.dnssec.make_dnskey(key.public_key(), alg, flags=257)
    keys = dns.rrset.from_rdata(ZN, 3600, dnskey)
    soa = rrset(ZONE, "SOA", SOA_TEXT)
    other = ec.generate_private_key(ec.SECP256R1())
    other_key = dns.dnssec.make_dnskey(other.public_key(), alg, flags=257)
    z = {(ZONE, "DNSKEY"): ca.DnsAnswer("ok", keys, signed(keys, key, dnskey, days_left)),
         (ZONE, "SOA"): ca.DnsAnswer("ok", soa, signed(soa, other if soa_signed_by_other else key,
                                                     other_key if soa_signed_by_other else dnskey, days_left))}
    if ds:
        d = dns.dnssec.make_ds(ZN, other_key if ds_from_other_key else dnskey, "SHA256")
        z[(ZONE, "DS")] = ca.DnsAnswer("ok", dns.rrset.from_rdata(ZN, 3600, d))
    if nsec3:
        z[(ZONE, "NSEC3PARAM")] = ca.DnsAnswer("ok", rrset(ZONE, "NSEC3PARAM", nsec3))
    z.update(extra or {})
    return z


def fake_dns(monkeypatch, zone):
    def lookup(name, rtype, dnssec=False):
        a = zone.get((name.rstrip("."), rtype))
        if isinstance(a, ca.DnsAnswer):
            return a
        return ca.DnsAnswer(a or "nodata")
    monkeypatch.setattr(ca, "dns_lookup", lookup)


def dnssec_result(monkeypatch, zone, now=NOW):
    fake_dns(monkeypatch, zone)
    r = ca.TargetResult("dns", ZONE)
    ca.analyze_dnssec(r, ZONE, now)
    return r


def test_dnssec_valid(monkeypatch):
    s = statuses(dnssec_result(monkeypatch, make_zone()))
    assert s == {"dns.dnssec": ca.PASS, "dns.dnssec.alg.13": ca.PASS, "dns.dnssec.nsec3": ca.INFO}


def test_dnssec_expiring_soon(monkeypatch):
    # 30-day signatures with 2 days left: stale signer
    z = make_zone(days_left=30)
    assert statuses(dnssec_result(monkeypatch, z, now=NOW + dt.timedelta(days=27)))["dns.dnssec.expiry"] == ca.WARN
    # online signer: 3-day window (inception -1 d, expiry +2 d) with 2 days left is normal
    assert "dns.dnssec.expiry" not in statuses(dnssec_result(monkeypatch, make_zone(days_left=2)))


@pytest.mark.parametrize("kw,expected", [
    ({"ds_from_other_key": True}, ca.FAIL),     # DS matches no DNSKEY
    ({"soa_signed_by_other": True}, ca.FAIL),   # signature by a key not in the DNSKEY set
    ({"ds": False}, ca.WARN),                   # island: no DS at the parent
])
def test_dnssec_broken(monkeypatch, kw, expected):
    r = dnssec_result(monkeypatch, make_zone(**kw))
    first = next(f for f in r.findings if f.check == "dns.dnssec")
    assert first.status == expected


def test_dnssec_expired_signature_is_bogus(monkeypatch):
    r = dnssec_result(monkeypatch, make_zone(), now=NOW + dt.timedelta(days=40))
    assert statuses(r)["dns.dnssec"] == ca.FAIL and "does not validate" in r.findings[-1].detail


def test_dnssec_unsigned_and_ds_without_dnskey(monkeypatch):
    assert statuses(dnssec_result(monkeypatch, {})) == {"dns.dnssec": ca.WARN}
    z = make_zone()
    del z[(ZONE, "DNSKEY")]
    assert statuses(dnssec_result(monkeypatch, z)) == {"dns.dnssec": ca.FAIL}
    assert statuses(dnssec_result(monkeypatch, {(ZONE, "DS"): ca.DnsAnswer("error", error="timeout")})) \
        == {"dns.dnssec": ca.INCONCLUSIVE}


def test_dnssec_rsasha1_only_is_insecure(monkeypatch):
    rk = rsa.generate_private_key(65537, 1024)
    dnskey = dns.dnssec.make_dnskey(rk.public_key(), 5, flags=257)
    keys = dns.rrset.from_rdata(ZN, 3600, dnskey)
    ds = rrset(ZONE, "DS", f"{dns.dnssec.key_id(dnskey)} 5 1 {'ab' * 20}")
    r = dnssec_result(monkeypatch, {(ZONE, "DNSKEY"): ca.DnsAnswer("ok", keys), (ZONE, "DS"): ca.DnsAnswer("ok", ds)})
    s = statuses(r)
    assert s["dns.dnssec"] == ca.WARN and "effectively unsigned" in r.findings[-1].detail
    assert s["dns.dnssec.alg.5"] == ca.FAIL and s["dns.dnssec.rsa_size"] == ca.WARN
    assert s["dns.dnssec.ds_digest"] == ca.WARN                      # SHA-1 DS only
    assert ca.dnskey_rsa_bits(dnskey) == 1024


@pytest.mark.parametrize("alg,status", [(8, ca.PASS), (10, ca.WARN), (15, ca.PASS), (1, ca.FAIL), (12, ca.FAIL)])
def test_dnssec_algorithm_table(alg, status, monkeypatch):
    fake_dns(monkeypatch, {})
    key = rrset(ZONE, "DNSKEY", f"257 3 {alg} AwEAAQ==")
    r = ca.TargetResult("dns", ZONE)
    ca.analyze_dnssec_algorithms(r, ZONE, [], list(key))
    assert statuses(r)[f"dns.dnssec.alg.{alg}"] == status


@pytest.mark.parametrize("param,expected", [
    ("1 0 0 -", {"dns.dnssec.nsec3": ca.PASS}),
    ("1 0 0 aabbcc", {"dns.dnssec.nsec3": ca.INFO}),
    ("1 0 10 aabbcc", {"dns.dnssec.nsec3": ca.WARN}),
    ("1 0 150 -", {"dns.dnssec.nsec3": ca.FAIL}),
    ("1 1 0 -", {"dns.dnssec.nsec3": ca.PASS, "dns.dnssec.nsec3_optout": ca.INFO}),
])
def test_nsec3_params(monkeypatch, param, expected):
    fake_dns(monkeypatch, {(ZONE, "NSEC3PARAM"): ca.DnsAnswer("ok", rrset(ZONE, "NSEC3PARAM", param))})
    r = ca.TargetResult("dns", ZONE)
    ca.analyze_dnssec_algorithms(r, ZONE, [], [])
    assert statuses(r) == expected


def test_ds_digest_mix(monkeypatch):
    fake_dns(monkeypatch, {})
    ds = list(rrset(ZONE, "DS", f"1 13 1 {'ab' * 20}", f"1 13 2 {'cd' * 32}"))
    r = ca.TargetResult("dns", ZONE)
    ca.analyze_dnssec_algorithms(r, ZONE, ds, [])
    assert statuses(r)["dns.dnssec.ds_digest"] == ca.INFO


def caa(monkeypatch, zone, domain="www.example.test"):
    fake_dns(monkeypatch, zone)
    r = ca.TargetResult("dns", domain)
    ca.analyze_caa(r, domain)
    return r


def test_caa_inherited_from_parent(monkeypatch):
    r = caa(monkeypatch, {("example.test", "CAA"): ca.DnsAnswer("ok", rrset(
        "example.test", "CAA", '0 issue "letsencrypt.org"', '0 issuewild ";"', '0 iodef "mailto:s@example.test"'))})
    assert statuses(r) == {"dns.caa": ca.PASS}
    d = r.findings[0].detail
    assert "inherited from example.test" in d and "letsencrypt.org" in d and "issuewild none" in d


def test_caa_none_critical_and_no_iodef(monkeypatch):
    assert statuses(caa(monkeypatch, {})) == {"dns.caa": ca.INFO}
    r = caa(monkeypatch, {("www.example.test", "CAA"): ca.DnsAnswer("ok", rrset(
        "www.example.test", "CAA", '0 issue "pki.goog"', '128 futuretag "x"'))})
    assert statuses(r) == {"dns.caa": ca.PASS, "dns.caa.critical": ca.WARN, "dns.caa.iodef": ca.INFO}


def ech_config_list(public_name="cover.example.test"):
    pk = bytes(32)
    contents = (b"\x07" + struct.pack("!H", 0x0020) + struct.pack("!H", len(pk)) + pk
                + struct.pack("!H", 8) + struct.pack("!HH", 1, 1) + struct.pack("!HH", 1, 3)
                + b"\x00" + bytes([len(public_name)]) + public_name.encode() + b"\x00\x00")
    cfg = struct.pack("!HH", 0xFE0D, len(contents)) + contents
    return struct.pack("!H", len(cfg)) + cfg


def test_parse_ech_configs():
    assert ca.parse_ech_configs(ech_config_list()) == [{
        "version": 0xFE0D, "kem": "DHKEM(X25519)", "public_name": "cover.example.test",
        "suites": ["HKDF-SHA256/AES-128-GCM", "HKDF-SHA256/ChaCha20Poly1305"]}]


def test_https_rr_with_ech(monkeypatch):
    ech = base64.b64encode(ech_config_list()).decode()
    fake_dns(monkeypatch, {(ZONE, "HTTPS"): ca.DnsAnswer("ok", rrset(ZONE, "HTTPS", f"1 . alpn=h3,h2 ech={ech}"))})
    r = ca.TargetResult("dns", ZONE)
    ca.analyze_https_rr(r, ZONE)
    assert statuses(r) == {"dns.https_rr": ca.INFO, "dns.ech": ca.INFO}
    assert "ALPN h3, h2" in r.findings[0].detail and "cover.example.test DHKEM(X25519)" in r.findings[1].detail
    fake_dns(monkeypatch, {})
    r = ca.TargetResult("dns", ZONE)
    ca.analyze_https_rr(r, ZONE)
    assert statuses(r) == {"dns.https_rr": ca.INFO} and "No HTTPS" in r.findings[0].detail


def test_audit_dns(monkeypatch):
    z = make_zone(extra={(ZONE, "CAA"): ca.DnsAnswer("ok", rrset(ZONE, "CAA", '0 issue "letsencrypt.org"'))})
    fake_dns(monkeypatch, z)
    monkeypatch.setattr(ca, "BASELINE", ca.Profile(as_of=NOW))
    r = ca.audit_dns("Example.Test.")
    assert r.kind == "dns" and r.target == ZONE and r.worst == ca.INFO
    fake_dns(monkeypatch, {(ZONE, "SOA"): "nxdomain"})
    assert statuses(ca.audit_dns(ZONE)) == {"dns.lookup": ca.FAIL}
    monkeypatch.setattr(ca, "dns", None)
    assert statuses(ca.audit_dns(ZONE)) == {"dns.lookup": ca.SKIP}


def test_cli_dns_and_targets_file(monkeypatch, tmp_path):
    fake_dns(monkeypatch, {})
    assert ca.main(["--dns", ZONE, "--no-color", "--fail-on", "warn"]) == 1   # unsigned zone: WARN
    t = tmp_path / "t.txt"
    t.write_text(f"dns {ZONE}\n")
    assert ca.parse_targets(str(t)) == [("dns", ZONE)]


# ---------------- Phase 3 email: D9 SPF/DMARC, D7 TLS-RPT, D3 MTA-STS, D5 DKIM, D4 SMTP, D8 DANE ----------------
DOM = "example.test"


def txt(name, *values):
    quoted = [" ".join(f'"{v[i:i + 200]}"' for i in range(0, len(v), 200)) for v in values]
    return {(name, "TXT"): ca.DnsAnswer("ok", rrset(name, "TXT", *quoted))}


def email_result(monkeypatch, zone, fn, *args):
    fake_dns(monkeypatch, zone)
    r = ca.TargetResult("email", DOM)
    fn(r, *args)
    return r


@pytest.mark.parametrize("spf,expected", [
    ("v=spf1 mx -all", ca.PASS),
    ("v=spf1 include:_spf.example.test ~all", ca.PASS),
    ("v=spf1 +all", ca.FAIL),
    ("v=spf1 a mx ?all", ca.WARN),
    ("v=spf1 mx", ca.WARN),                         # no all, no redirect: neutral
    ("v=spf1 redirect=_spf.example.test", ca.PASS),
    (None, ca.WARN),
])
def test_spf(monkeypatch, spf, expected):
    zone = {**(txt(DOM, spf) if spf else {}), **txt("_spf.example.test", "v=spf1 ip4:192.0.2.0/24 -all"),
            **txt(f"_dmarc.{DOM}", "v=DMARC1; p=reject")}
    assert statuses(email_result(monkeypatch, zone, ca.analyze_spf_dmarc, DOM))["email.spf"] == expected


def test_spf_lookup_limit_and_duplicates(monkeypatch):
    zone = {**txt(DOM, "v=spf1 " + " ".join(f"include:i{n}.test" for n in range(6)) + " -all")}
    for n in range(6):
        zone.update(txt(f"i{n}.test", "v=spf1 a mx -all"))            # 6 + 12 = 18 lookups
    r = email_result(monkeypatch, zone, ca.analyze_spf_dmarc, DOM)
    assert statuses(r)["email.spf"] == ca.FAIL and "18 DNS lookups" in r.findings[0].detail
    r = email_result(monkeypatch, txt(DOM, "v=spf1 -all", "v=spf1 mx -all"), ca.analyze_spf_dmarc, DOM)
    assert statuses(r)["email.spf"] == ca.FAIL and "2 SPF records" in r.findings[0].detail
    r = email_result(monkeypatch, txt(DOM, "v=spf1 ptr -all"), ca.analyze_spf_dmarc, DOM)
    assert statuses(r)["email.spf.ptr"] == ca.INFO


@pytest.mark.parametrize("dmarc,expected", [
    (["v=DMARC1; p=reject; rua=mailto:d@example.test"], {"email.dmarc": ca.PASS}),
    (["v=DMARC1; p=none"], {"email.dmarc": ca.WARN}),
    (["v=DMARC1; rua=mailto:x@example.test"], {"email.dmarc": ca.FAIL}),
    (["v=DMARC1; p=reject", "v=DMARC1; p=none"], {"email.dmarc": ca.FAIL}),
    (["v=DMARC1; p=quarantine; pct=25; sp=none"], {"email.dmarc": ca.PASS, "email.dmarc.pct": ca.INFO,
                                                   "email.dmarc.sp": ca.INFO}),
    ([], {"email.dmarc": ca.WARN}),
])
def test_dmarc(monkeypatch, dmarc, expected):
    zone = {**txt(DOM, "v=spf1 -all"), **(txt(f"_dmarc.{DOM}", *dmarc) if dmarc else {})}
    s = statuses(email_result(monkeypatch, zone, ca.analyze_spf_dmarc, DOM))
    assert {k: v for k, v in s.items() if k.startswith("email.dmarc")} == expected


@pytest.mark.parametrize("rec,expected", [
    ("v=TLSRPTv1; rua=mailto:tls@example.test,https://r.example.test/x", ca.PASS),
    ("v=TLSRPTv1; rua=tls@example.test", ca.WARN),
    ("v=TLSRPTv1;", ca.WARN),
    (None, ca.INFO),
])
def test_tlsrpt(monkeypatch, rec, expected):
    zone = txt(f"_smtp._tls.{DOM}", rec) if rec else {}
    assert statuses(email_result(monkeypatch, zone, ca.analyze_tlsrpt, DOM)) == {"email.tlsrpt": expected}


@pytest.mark.parametrize("host,patterns,ok", [
    ("mx1.example.test", ["mx1.example.test"], True), ("mx1.example.test", ["*.example.test"], True),
    ("a.mx1.example.test", ["*.example.test"], False), ("example.test", ["*.example.test"], False),
    ("mx1.example.test", ["mx2.example.test"], False),
])
def test_mta_sts_matches(host, patterns, ok):
    assert ca.mta_sts_matches(host, patterns) is ok


STS_REC = txt(f"_mta-sts.{DOM}", "v=STSv1; id=20261210")


def mta_sts(monkeypatch, policy=None, exc=None, status=200, mx=("mx1.example.test",)):
    spec = exc if exc else (status, "Content-Type: text/plain\n", policy or "")
    _fake_http(monkeypatch, https=(404, ""), paths={"/.well-known/mta-sts.txt": spec})
    return email_result(monkeypatch, STS_REC, ca.analyze_mta_sts, DOM, list(mx))


def test_mta_sts_enforce(monkeypatch):
    r = mta_sts(monkeypatch, "version: STSv1\nmode: enforce\nmx: *.example.test\nmax_age: 1209600\n")
    assert statuses(r) == {"email.mta_sts": ca.PASS}


def test_mta_sts_problems(monkeypatch):
    s = statuses(mta_sts(monkeypatch, "version: STSv1\nmode: enforce\nmx: mx9.example.test\nmax_age: 3600\n"))
    assert s == {"email.mta_sts.mx": ca.FAIL, "email.mta_sts": ca.PASS, "email.mta_sts.max_age": ca.WARN}
    s = statuses(mta_sts(monkeypatch, "version: STSv1\nmode: testing\nmx: mx9.example.test\nmax_age: 604800\n"))
    assert s == {"email.mta_sts.mx": ca.WARN, "email.mta_sts": ca.WARN}
    assert statuses(mta_sts(monkeypatch, "mode: enforce\n")) == {"email.mta_sts": ca.FAIL}      # malformed
    assert statuses(mta_sts(monkeypatch, status=301)) == {"email.mta_sts": ca.FAIL}
    e = ssl.SSLCertVerificationError("bad cert")
    e.verify_message = "certificate has expired"
    r = mta_sts(monkeypatch, exc=e)
    assert statuses(r) == {"email.mta_sts": ca.FAIL} and "certificate has expired" in r.findings[0].detail
    assert statuses(mta_sts(monkeypatch, exc=ConnectionRefusedError("refused"))) == {"email.mta_sts": ca.FAIL}


def test_mta_sts_absent(monkeypatch):
    r = ca.TargetResult("email", DOM)
    fake_dns(monkeypatch, {})
    ca.analyze_mta_sts(r, DOM, ["mx1.example.test"])
    assert statuses(r) == {"email.mta_sts": ca.INFO}


def dkim_txt(key=None, extra=""):
    if key is None:
        return f"v=DKIM1; k=rsa; p={extra}"
    if isinstance(key, ed25519.Ed25519PrivateKey):
        raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return f"v=DKIM1; k=ed25519; p={base64.b64encode(raw).decode()}{extra}"
    pub = key if isinstance(key, rsa.RSAPublicKey) else key.public_key()
    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return f"v=DKIM1; k=rsa; p={base64.b64encode(der).decode()}{extra}"


@pytest.mark.parametrize("record,status,text", [
    (dkim_txt(rsa.generate_private_key(65537, 2048)), ca.PASS, "RSA 2048"),
    (dkim_txt(rsa.generate_private_key(65537, 1024)), ca.WARN, "RSA 1024"),
    (dkim_txt(rsa.RSAPublicNumbers(65537, (1 << 511) | 0x1234567).public_key()), ca.FAIL, "RSA 512"),  # can't generate <1024
    (dkim_txt(ed25519.Ed25519PrivateKey.generate()), ca.PASS, "Ed25519"),
    (dkim_txt(None), ca.INFO, "revoked"),
    ("v=DKIM1; p=!!!notbase64", ca.FAIL, "base64"),
])
def test_dkim_key_strength(record, status, text):
    st, detail, _ = ca.dkim_key_strength(record)
    assert st == status and text in detail


def test_dkim_selectors_and_guessing(monkeypatch):
    monkeypatch.setattr(ca, "DKIM_DELAY", 0)
    k = rsa.generate_private_key(65537, 2048)
    zone = {**txt(f"selector1._domainkey.{DOM}", dkim_txt(k, "; h=sha1; t=y")),
            **txt(f"mine._domainkey.{DOM}", dkim_txt(k))}
    s = statuses(email_result(monkeypatch, zone, ca.analyze_dkim, DOM, ["mine", "gone"], True))
    assert s == {"email.dkim.mine": ca.PASS, "email.dkim.gone": ca.WARN, "email.dkim.selector1": ca.PASS,
                 "email.dkim.selector1.hash": ca.WARN, "email.dkim.selector1.testing": ca.INFO}
    r = email_result(monkeypatch, {}, ca.analyze_dkim, DOM, [], True)
    assert statuses(r) == {"email.dkim": ca.INCONCLUSIVE} and f"among {len(ca.DKIM_GUESSES)} selector" in \
        r.findings[0].detail
    r = email_result(monkeypatch, zone, ca.analyze_dkim, DOM, [], False)   # --no-dkim-guess, no selectors
    assert statuses(r) == {"email.dkim": ca.SKIP}


class FakeSMTP:
    """Minimal ESMTP responder with STARTTLS; records every command it receives."""

    def __init__(self, ctx, starttls=True):
        self.ctx, self.starttls, self.commands = ctx, starttls, []
        self.srv = socket.create_server((HOST, 0))
        self.srv.settimeout(0.2)
        self.port = self.srv.getsockname()[1]
        self.stop = threading.Event()
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.srv.accept()
            except OSError:
                continue
            try:
                self.handle(conn)
            except (OSError, ssl.SSLError):
                pass
        self.srv.close()

    def handle(self, conn):
        conn.settimeout(5)
        tls = False
        f = conn.makefile("rb")
        conn.sendall(b"220 fake ESMTP\r\n")
        while True:
            line = f.readline()
            if not line:
                return
            cmd = line.strip().decode()
            self.commands.append(cmd)
            u = cmd.upper()
            if u.startswith(("EHLO", "HELO")):
                conn.sendall(b"250-fake\r\n" + (b"250-STARTTLS\r\n" if self.starttls and not tls else b"")
                             + b"250 SIZE 1000\r\n")
            elif u == "STARTTLS":
                conn.sendall(b"220 go ahead\r\n")
                conn = self.ctx.wrap_socket(conn, server_side=True)
                f, tls = conn.makefile("rb"), True
            elif u == "QUIT":
                conn.sendall(b"221 bye\r\n")
                conn.close()
                return
            else:
                conn.sendall(b"502 not implemented\r\n")


@pytest.fixture
def smtp_server(tmp_path, monkeypatch):
    servers = []

    def make(starttls=True, chain=(PKI.leaf, PKI.inter), key=PKI.leaf_key):
        pem = tmp_path / f"c{len(servers)}.pem"
        pem.write_bytes(b"".join(c.public_bytes(serialization.Encoding.PEM) for c in chain))
        kp = tmp_path / f"k{len(servers)}.pem"
        kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(pem), str(kp))
        srv = FakeSMTP(ctx, starttls)
        servers.append(srv)
        monkeypatch.setattr(ca, "SMTP_PORT", srv.port)
        return srv

    yield make
    for s in servers:
        s.stop.set()


@pytest.fixture
def pki_root(tmp_path):
    p = tmp_path / "root.pem"
    p.write_bytes(PKI.root.public_bytes(serialization.Encoding.PEM))
    return str(p)


def tlsa(host, *records):
    return {(f"_25._tcp.{host}", "TLSA"): ca.DnsAnswer("ok", rrset(f"_25._tcp.{host}", "TLSA", *records))}


def spki_sha256(cert):
    return hashlib.sha256(cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def test_smtp_starttls_verified_with_dane(monkeypatch, smtp_server, pki_root):
    srv = smtp_server()
    zone = tlsa(HOST, f"3 1 1 {spki_sha256(PKI.leaf)}", f"2 0 1 {hashlib.sha256(PKI.inter.public_bytes(serialization.Encoding.DER)).hexdigest()}")
    r = email_result(monkeypatch, zone, ca.check_mx_tls, DOM, [HOST], pki_root)
    s = statuses(r)
    assert s[f"email.smtp.{HOST}"] == ca.PASS and f"email.smtp.{HOST}.cert" not in s
    assert s[f"email.dane.{HOST}"] == ca.PASS
    assert not any(c.upper().startswith(("MAIL", "RCPT", "DATA")) for c in srv.commands)
    assert [c.split()[0].upper() for c in srv.commands] == ["EHLO", "STARTTLS", "EHLO", "QUIT"]


def test_smtp_untrusted_cert_and_dane_mismatch(monkeypatch, smtp_server):
    smtp_server()
    other = make_pki()
    r = email_result(monkeypatch, tlsa(HOST, f"3 1 1 {spki_sha256(other.leaf)}", "1 1 1 " + "00" * 32),
                     ca.check_mx_tls, DOM, [HOST])
    s = statuses(r)
    assert s[f"email.smtp.{HOST}"] == ca.PASS and s[f"email.smtp.{HOST}.cert"] == ca.WARN
    assert s[f"email.dane.{HOST}"] == ca.FAIL and s[f"email.dane.{HOST}.usage"] == ca.WARN


def test_smtp_no_starttls(monkeypatch, smtp_server):
    smtp_server(starttls=False)
    s = statuses(email_result(monkeypatch, {}, ca.check_mx_tls, DOM, [HOST]))
    assert s == {f"email.smtp.{HOST}": ca.FAIL}


def test_smtp_old_tls_and_hosted_label(monkeypatch):
    monkeypatch.setattr(ca, "_smtp_tls", lambda host, ctx: ("TLSv1", ("ECDHE-RSA-AES128-SHA", "TLSv1", 128),
                                                            PKI.leaf.public_bytes(serialization.Encoding.DER), []))
    r = email_result(monkeypatch, {}, ca.check_mx_tls, DOM, ["aspmx.l.google.com"])
    assert statuses(r) == {"email.smtp.aspmx.l.google.com": ca.FAIL} and "hosted by Google" in r.findings[0].detail


def test_smtp_unreachable_is_inconclusive(monkeypatch):
    def boom(host, ctx):
        raise TimeoutError("timed out")
    monkeypatch.setattr(ca, "_smtp_tls", boom)
    s = statuses(email_result(monkeypatch, {}, ca.check_mx_tls, DOM, ["mx1.example.test"]))
    assert s == {"email.smtp.mx1.example.test": ca.INCONCLUSIVE, "email.smtp": ca.INCONCLUSIVE}


def test_audit_email(monkeypatch):
    monkeypatch.setattr(ca, "DKIM_DELAY", 0)
    zone = {(DOM, "MX"): ca.DnsAnswer("ok", rrset(DOM, "MX", "10 mx1.example.test.")),
            **txt(DOM, "v=spf1 mx -all"), **txt(f"_dmarc.{DOM}", "v=DMARC1; p=reject")}
    fake_dns(monkeypatch, zone)
    r = ca.audit_email(DOM, smtp=False, dkim_guess=False)
    s = statuses(r)
    assert s["email.mx"] == ca.INFO and s["email.spf"] == ca.PASS and s["email.dmarc"] == ca.PASS
    assert s["email.smtp"] == ca.SKIP and s["email.mta_sts"] == ca.INFO and s["email.tlsrpt"] == ca.INFO
    fake_dns(monkeypatch, {(DOM, "MX"): ca.DnsAnswer("ok", rrset(DOM, "MX", "0 .")), **txt(DOM, "v=spf1 -all")})
    s = statuses(ca.audit_email(DOM, dkim_guess=False))
    assert "null MX" in ca.audit_email(DOM, dkim_guess=False).findings[0].detail
    assert "email.smtp" not in s and "email.mta_sts" not in s
    assert s["email.dkim"] == ca.INFO   # null MX + "v=spf1 -all": parked domain, DKIM not looked for
    monkeypatch.setattr(ca, "dns", None)
    assert statuses(ca.audit_email(DOM)) == {"email.lookup": ca.SKIP}


def test_cli_email(monkeypatch):
    seen = {}
    monkeypatch.setattr(ca, "audit_email", lambda d, p, sels, guess, smtp: seen.update(d=d, sels=sels, guess=guess,
                                                                                    smtp=smtp) or ca.TargetResult("email", d))
    ca.main(["--email", DOM, "--dkim-selector", "s1", "--no-dkim-guess", "--no-smtp", "--no-color"])
    assert seen == {"d": DOM, "sels": ["s1"], "guess": False, "smtp": False}


# ---------------- D13 security.txt, BIMI; D12 HSTS preload list ----------------
def sectxt(monkeypatch, spec):
    _fake_http(monkeypatch, https=(200, ""), paths={"/.well-known/security.txt": spec})
    r = ca.TargetResult("site", "x")
    ca.check_security_txt(r, "h", 443, None, NOW)
    return r


def iso(days):
    return (NOW + dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


@pytest.mark.parametrize("body,ctype,expected", [
    (f"Contact: mailto:security@example.test\nExpires: {iso(200)}\n", "text/plain", ca.PASS),
    (f"Contact: mailto:s@example.test\nExpires: {iso(-5)}\n", "text/plain", ca.WARN),
    (f"Contact: mailto:s@example.test\nExpires: {iso(800)}\n", "text/plain", ca.INFO),
    ("Contact: mailto:s@example.test\n", "text/plain", ca.WARN),                       # no Expires
    ("Contact: mailto:s@example.test\nExpires: next year\n", "text/plain", ca.WARN),
    ("<html>Contact: us</html>", "text/html", ca.INFO),                                 # soft-404 page
    ("", "text/plain", ca.INFO),
])
def test_security_txt(monkeypatch, body, ctype, expected):
    r = sectxt(monkeypatch, (200, f"Content-Type: {ctype}\n", body))
    assert statuses(r) == {"http.security_txt": expected}


def test_security_txt_missing_and_wired(monkeypatch):
    assert statuses(sectxt(monkeypatch, (404, ""))) == {"http.security_txt": ca.INFO}
    _fake_http(monkeypatch, https=(200, ""))
    r = ca.TargetResult("site", "x")
    ca.check_http(r, "h", 443, 0, None, False)
    assert statuses(r)["http.security_txt"] == ca.INFO


@pytest.mark.parametrize("api,hsts,expected", [
    ({"status": "preloaded", "preloadedDomain": "example.test"}, "max-age=63072000; includeSubDomains; preload",
     {"http.hsts_preload_list": ca.PASS}),
    ({"status": "preloaded", "preloadedDomain": "example.test"}, "max-age=300",
     {"http.hsts_preload_list": ca.PASS, "http.hsts_preload_list.header": ca.WARN}),
    ({"status": "preloaded", "preloadedDomain": "test"}, "", {"http.hsts_preload_list": ca.PASS}),  # via parent
    ({"status": "unknown", "preloadedDomain": ""}, "max-age=63072000; preload", {"http.hsts_preload_list": ca.INFO}),
    ({"status": "pending"}, "", {"http.hsts_preload_list": ca.INFO}),
])
def test_hsts_preload_list(monkeypatch, api, hsts, expected):
    monkeypatch.setattr(ca, "hstspreload_status", lambda d: api)
    r = ca.TargetResult("site", "x")
    ca.check_hsts_preload_list(r, "example.test", hsts)
    assert statuses(r) == expected


def test_hsts_preload_list_errors_and_ip(monkeypatch):
    def boom(d):
        raise OSError("offline")
    monkeypatch.setattr(ca, "hstspreload_status", boom)
    r = ca.TargetResult("site", "x")
    ca.check_hsts_preload_list(r, "example.test", "")
    assert statuses(r) == {"http.hsts_preload_list": ca.INCONCLUSIVE}
    r = ca.TargetResult("site", "x")
    ca.check_hsts_preload_list(r, "192.0.2.1", "")            # IPs are never sent
    assert r.findings == []


def test_hsts_preload_api_is_opt_in(monkeypatch):
    calls = []
    monkeypatch.setattr(ca, "audit_site", lambda *a: calls.append(a) or ca.TargetResult("site", "x"))
    ca.main(["--site", "example.test", "--no-color"])
    ca.main(["--site", "example.test", "--no-color", "--hsts-preload-api"])
    assert [c[-1] for c in calls] == [False, True]


def bimi(monkeypatch, record, vmc=None):
    zone = txt(f"default._bimi.{DOM}", record) if record else {}
    paths = {"/vmc.pem": vmc} if vmc else {}
    _fake_http(monkeypatch, https=(404, ""), paths=paths)
    return email_result(monkeypatch, zone, ca.analyze_bimi, DOM)


def test_bimi(monkeypatch):
    k = ec.generate_private_key(ec.SECP256R1())
    good = make_cert(k, -1, 300).public_bytes(serialization.Encoding.PEM)
    old = make_cert(k, -400, -10).public_bytes(serialization.Encoding.PEM)
    rec = f"v=BIMI1; l=https://{DOM}/logo.svg; a=https://bimi.{DOM}/vmc.pem"
    assert bimi(monkeypatch, None).findings == []
    assert statuses(bimi(monkeypatch, rec, (200, "", good))) == {"email.bimi": ca.PASS}
    assert statuses(bimi(monkeypatch, rec, (200, "", old))) == {"email.bimi": ca.FAIL}
    assert statuses(bimi(monkeypatch, rec, (200, "", "not pem"))) == {"email.bimi": ca.WARN}
    assert statuses(bimi(monkeypatch, f"v=BIMI1; l=http://{DOM}/l.svg; a=")) == {"email.bimi": ca.WARN}
    assert statuses(bimi(monkeypatch, f"v=BIMI1; l=https://{DOM}/l.svg; a=")) == {"email.bimi": ca.INFO}
    r = bimi(monkeypatch, f"v=BIMI1; l=https://{DOM}/l.svg; a=https://vmc.issuer.example/x.pem")
    assert statuses(r) == {"email.bimi": ca.INFO} and "not fetched" in r.findings[0].detail


# ---------------- Phase 4 page assets: H10, H11, H12, H14, H6, H7, H8, H3b ----------------
# Provider-format test secrets are derived at runtime from a hash, so the repo holds no
# key-shaped literal for secret scanners (GitGuardian etc.) to flag.
def fake_value(label: str, n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    digest = hashlib.sha256(label.encode()).digest() * 4
    return "".join(alphabet[b % len(alphabet)] for b in digest[:n])


FAKE = {
    "aws": "AK" + "IA" + fake_value("aws", 16, string.ascii_uppercase + string.digits),
    "stripe": "sk" + "_live_" + fake_value("stripe", 24),
    "github": "gh" + "p_" + "x" * 36,
    "google": "AI" + "za" + fake_value("google", 35),
    "generic": fake_value("generic", 20),
}


def page_assets(monkeypatch, html_body, paths=None, headers="Content-Type: text/html\n", host="h"):
    _fake_http(monkeypatch, https=(200, headers, html_body), paths=paths or {})
    r = ca.TargetResult("site", "x")
    ca.check_page_assets(r, host, 443, f"https://{host}:443/", _headers(headers), html_body.encode(), None, NOW)
    return r


def test_first_party():
    assert ca._first_party("www.example.test", "cdn.example.test") and ca._first_party("example.test", "a.example.test")
    assert not ca._first_party("www.example.test", "example.test.evil") and not ca._first_party("h", "cdn.other")


def test_mixed_content_and_sri(monkeypatch):
    body = ('<script src="http://h/app.js"></script><img src="http://h/i.png">'
            '<script src="https://cdn.other.example/lib.js"></script>'
            '<script src="https://cdn.other.example/pinned.js" integrity="sha384-x"></script>'
            '<link rel="stylesheet" href="http://h/s.css">')
    s = statuses(page_assets(monkeypatch, body))
    assert s["http.mixed_content"] == ca.WARN and s["http.mixed_content.passive"] == ca.INFO
    assert s["http.sri"] == ca.INFO


@pytest.mark.parametrize("hdr,expected", [
    ("Set-Cookie: sessionid=1; Secure\nCache-Control: public, max-age=600\n", ca.WARN),
    ("Set-Cookie: sessionid=1; Secure\n", ca.INFO),
    ("Set-Cookie: sessionid=1; Secure\nCache-Control: private\n", ca.INFO),
    ("Set-Cookie: sessionid=1; Secure\nCache-Control: no-store\n", None),
    ("Set-Cookie: theme=dark\nCache-Control: public, max-age=600\n", None),     # not a session cookie
])
def test_cache_control(hdr, expected):
    r = ca.TargetResult("site", "x")
    ca.check_cache_control(r, _headers(hdr))
    assert statuses(r).get("http.cache_control") == expected


def test_hash_and_viewstate_disclosure(monkeypatch):
    bcrypt = "$2b$12$" + "a" * 53
    vs = base64.b64encode(b"\xff\x01" + b"secret stuff").decode()
    body = (f'<p>{bcrypt}</p><script>var user={{"password":"{"ab12" * 16}"}}</script>'
            f'<input type="hidden" name="__VIEWSTATE" value="{vs}">')
    r = page_assets(monkeypatch, body)
    s = statuses(r)
    assert s["http.hash_disclosure"] == ca.WARN and s["http.hash_disclosure.hex"] == ca.INFO
    assert s["http.viewstate"] == ca.INFO
    assert bcrypt not in " ".join(f.detail for f in r.findings)


def test_password_fields(monkeypatch):
    body = ('<form method="post"><input type="password" name="pw" maxlength="12" autocomplete="off">'
            '<input type="password" name="pw2" maxlength="128" onpaste="return false"></form>')
    s = statuses(page_assets(monkeypatch, body))
    assert s == {"http.password_field.pw": ca.WARN, "http.password_field.pw.managers": ca.INFO,
                 "http.password_field.pw2.managers": ca.INFO}
    assert statuses(page_assets(monkeypatch, '<input type="password" name="p" maxlength="64">')) == {}


def test_scan_secrets_masks_values():
    text = (f'const a="{FAKE["aws"]}"; s="{FAKE["stripe"]}"; g="{FAKE["github"]}"; k="{FAKE["google"]}";'
            f'var cfg={{apiKey:"{FAKE["generic"]}"}}; var x={{password:"changeme123456789"}};')
    found = {rid: (st, val) for rid, st, _, val in ca.scan_secrets(text)}
    assert found["aws_key"][0] == ca.FAIL and found["stripe_secret"][0] == ca.FAIL
    assert found["github_token"][0] == ca.FAIL and found["google_api_key"][0] == ca.INFO
    assert found["generic_secret"][0] == ca.WARN            # high-entropy apiKey; "changeme..." is a stopword
    assert sum(1 for rid, *_ in ca.scan_secrets(text) if rid == "generic_secret") == 1
    for v in FAKE.values():
        assert all(v not in val for _, val in found.values())


@pytest.mark.parametrize("js,rid,status", [
    ('CryptoJS.AES.encrypt(data, "my-static-key-123")', "cryptojs_literal_key", ca.WARN),
    ("CryptoJS.TripleDES.encrypt(m, k)", "cryptojs_weak_cipher", ca.WARN),
    ("{mode: CryptoJS.mode.ECB, padding: p}", "cryptojs_ecb", ca.WARN),
    ('{iv: CryptoJS.enc.Utf8.parse("0000000000000000")}', "cryptojs_literal_iv", ca.WARN),
    ('crypto.subtle.importKey("raw", new TextEncoder().encode("k"), "AES-GCM")', "webcrypto_literal_key", ca.WARN),
    ("var token = Math.random().toString(36)", "math_random_token", ca.INFO),
])
def test_client_crypto(js, rid, status):
    hits = {r: (st, snip) for r, st, _, snip in ca.scan_client_crypto(js)}
    assert hits[rid][0] == status
    assert "my-static-key-123" not in hits[rid][1]


def test_math_random_without_token_context_is_ignored():
    assert ca.scan_client_crypto("var x = Math.random() * width;") == []


def test_scripts_sourcemaps_and_jwts(monkeypatch):
    tok = jwt({"alg": "none"}, GOOD_CLAIMS, sig="")
    app = f'var k="{FAKE["aws"]}"; var t="{tok}";\n//# sourceMappingURL=app.js.map'
    smap = json.dumps({"version": 3, "sources": ["src/a.ts"], "sourcesContent": [f'const s = "{FAKE["stripe"]}";']})
    body = ('<script src="/static/app.js"></script><script src="https://cdn.other.example/x.js"></script>'
            '<script src="/static/lib.js"></script>')
    r = page_assets(monkeypatch, body, paths={"/static/app.js": (200, "", app), "/static/app.js.map": (200, "", smap),
                                              "/static/lib.js": (200, "", "function f(){}"),
                                              "/static/lib.js.map": (404, "")})
    s = statuses(r)
    assert s["http.js_secret.aws_key"] == ca.FAIL and s["http.js_secret.stripe_secret"] == ca.FAIL
    assert s["http.sourcemap"] == ca.WARN and s["jwt.alg_none"] == ca.FAIL
    assert "2 first-party script(s)" in next(f.detail for f in r.findings if f.check == "http.js_scan")
    stripe = next(f.detail for f in r.findings if f.check == "http.js_secret.stripe_secret")
    assert "source map https://h:443/static/app.js.map" in stripe and FAKE["stripe"] not in stripe


def test_script_cap_and_third_party_not_fetched(monkeypatch):
    asked = []
    monkeypatch.setattr(ca, "fetch_url", lambda url, cafile=None, max_bytes=None: asked.append(url) or (404, _headers(""), b""))
    body = "".join(f'<script src="/s{i}.js"></script>' for i in range(30)) + '<script src="https://evil.example/e.js"></script>'
    page_assets(monkeypatch, body)
    assert len(asked) == ca.MAX_SCRIPTS and not any("evil" in u for u in asked)


# ---------------- H9 exposure probe ----------------
@pytest.mark.parametrize("path,body,expected", [
    ("/.env", "APP_KEY=x\nDB_HOST=db\nDB_PASSWORD=y\n", ca.FAIL),
    ("/.git/HEAD", "ref: refs/heads/main\n", ca.FAIL),
    ("/.git/config", "[core]\n\trepositoryformatversion = 0\n", ca.FAIL),
    ("/.DS_Store", b"\x00\x00\x00\x01Bud1\x00\x00", ca.WARN),
    ("/.htpasswd", "admin:$apr1$abc$def\n", ca.FAIL),
    ("/server-status", "<h1>Apache Server Status for h</h1>", ca.WARN),
])
def test_exposure_detects_real_files(monkeypatch, path, body, expected):
    _fake_http(monkeypatch, https=(200, ""), paths={path: (200, "", body)})
    r = ca.TargetResult("site", "x")
    ca.check_exposure(r, "h", 443, None)
    assert statuses(r) == {f"exposure{path}": expected}
    assert "DB_PASSWORD=y" not in r.findings[0].detail


def test_exposure_ignores_spa_catch_all(monkeypatch):
    spa = (200, "Content-Type: text/html\n", "<!doctype html><html><body><div id=app></div></body></html>")
    _fake_http(monkeypatch, https=(200, ""), paths={p: spa for p, *_ in ca.EXPOSURE_PATHS})
    r = ca.TargetResult("site", "x")
    ca.check_exposure(r, "h", 443, None)
    assert statuses(r) == {"exposure": ca.PASS}


def test_exposure_probe_default_on_and_opt_out(monkeypatch):
    calls = []
    monkeypatch.setattr(ca, "audit_site", lambda *a: calls.append(a) or ca.TargetResult("site", "x"))
    ca.main(["--site", "example.test", "--no-color"])
    ca.main(["--site", "example.test", "--no-color", "--no-exposure-probe"])
    assert [c[-2] for c in calls] == [True, False]


# ---------------- H5 session tokens ----------------
def rand_tokens(n=20, nbytes=32):
    return [secrets.token_hex(nbytes) for _ in range(n)]


def tok_result(tokens, users=()):
    r = ca.TargetResult("tokens", "x")
    ca.analyze_tokens(r, tokens, list(users), NOW)
    return r


def test_tokens_random_pass_wording():
    r = tok_result(rand_tokens())
    assert statuses(r) == {"token": ca.PASS}
    assert "No obvious weakness" in r.findings[0].detail and "not prove" in r.findings[0].detail


def test_tokens_short_and_fixed_positions():
    assert statuses(tok_result(rand_tokens(nbytes=6)))["token.length"] == ca.FAIL          # 48 bits
    assert statuses(tok_result(rand_tokens(nbytes=12)))["token.length"] == ca.WARN         # 96 bits
    prefixed = ["0" * 40 + secrets.token_hex(6) for _ in range(20)]                         # 40 fixed chars
    r = tok_result(prefixed)
    assert statuses(r)["token.length"] == ca.FAIL and "40 fixed positions" in r.findings[0].detail


def test_tokens_sequential_duplicate():
    base = secrets.randbelow(10 ** 12) + 10 ** 15
    s = statuses(tok_result([str(base + 7 * i) for i in range(10)]))
    assert s["token.sequential"] == ca.FAIL
    t = secrets.token_hex(32)
    assert statuses(tok_result([t, t, secrets.token_hex(32)]))["token.duplicate"] == ca.FAIL


def test_tokens_timestamp_ecb_user_derived_readable():
    ts = int(NOW.timestamp())
    s = statuses(tok_result([secrets.token_hex(16) + str(ts + i) for i in range(5)]))
    assert s["token.timestamp"] == ca.WARN
    block = secrets.token_bytes(16)
    ecb = [(block + block + secrets.token_bytes(16)).hex() for _ in range(3)]
    assert statuses(tok_result(ecb))["token.ecb"] == ca.FAIL
    user = "auditor@example.test"
    derived = [hashlib.md5(user.encode()).hexdigest() + secrets.token_hex(16) for _ in range(3)]
    assert statuses(tok_result(derived, [user]))["token.user_derived"] == ca.FAIL
    readable = [base64.urlsafe_b64encode(json.dumps({"u": user, "n": secrets.token_hex(8)}).encode()).decode()
                for _ in range(3)]
    s = statuses(tok_result(readable, [user]))
    assert s["token.readable"] == ca.WARN and s["token.user_derived"] == ca.WARN


def test_tokens_jwt_routed_and_cli(tmp_path):
    r = tok_result([jwt({"alg": "none"}, GOOD_CLAIMS, sig="")])
    assert statuses(r)["token.jwt"] == ca.INFO and statuses(r)["jwt.alg_none"] == ca.FAIL
    f = tmp_path / "tokens.txt"
    f.write_text("# collected\n" + "\n".join(rand_tokens()))
    res = ca.audit_tokens(str(f), [])
    assert statuses(res) == {"token": ca.PASS} and res.kind == "tokens"
    assert ca.main(["--session-tokens", str(f), "--no-color"]) == 0


# ---------------- H16 reset email ----------------
def reset_msg(body, html_body=None, to="auditor@example.test"):
    from email.message import EmailMessage
    m = EmailMessage()
    m["To"], m["From"], m["Subject"] = to, "noreply@example.test", "Reset your password"
    m.set_content(body)
    if html_body:
        m.add_alternative(html_body, subtype="html")
    return m


def reset_result(msg, password=None):
    r = ca.TargetResult("reset", "x")
    ca.analyze_reset_email(r, msg, password, NOW)
    return r


def test_reset_password_in_email():
    pw = secrets.token_urlsafe(12)
    tok = secrets.token_urlsafe(32)
    link = f"https://example.test/reset?token={tok}"
    assert statuses(reset_result(reset_msg(f"Click {link}"), pw)) == {"reset.password_in_email": ca.PASS,
                                                                       "reset.token": ca.PASS}
    r = reset_result(reset_msg("Hi", f"<p>Reminder: your current login is <b>{pw}</b></p>"), pw)
    assert statuses(r)["reset.password_in_email"] == ca.FAIL and pw not in " ".join(f.detail for f in r.findings)


def test_reset_password_sent_http_link_weak_token():
    pw = secrets.token_urlsafe(9)
    r = reset_result(reset_msg(f"Your new password is: {pw}\nLogin at http://example.test/reset?code=123456"))
    s = statuses(r)
    assert s["reset.password_sent"] == ca.WARN and s["reset.http_link"] == ca.FAIL
    assert s["reset.token.length"] == ca.FAIL and pw not in " ".join(f.detail for f in r.findings)
    assert statuses(reset_result(reset_msg("Nothing to click"))) == {"reset.link": ca.INFO}


def test_reset_email_cli(tmp_path, monkeypatch):
    pw = secrets.token_urlsafe(12)
    f = tmp_path / "reset.eml"
    f.write_bytes(bytes(reset_msg(f"Your password: {pw}")))
    monkeypatch.setenv("CRYPTO_AUDIT_PASSWORD", pw)
    res = ca.audit_reset_email(str(f))
    assert statuses(res)["reset.password_in_email"] == ca.FAIL and res.kind == "reset"
