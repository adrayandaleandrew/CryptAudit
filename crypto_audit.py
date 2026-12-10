#!/usr/bin/env python3
"""crypto_audit.py - outside-in encryption configuration audit for your own
web apps, APIs and mobile apps (Android APK / iOS IPA).

Only performs configuration and static checks against systems you are
authorized to test. No exploitation, no brute force, no server-side access.

Requires: Python 3.10+, `cryptography`. Optional: `androguard` (APK manifest),
OpenSSL 3.5+ CLI on PATH (hybrid ML-KEM check).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import ipaddress
import html.parser
import base64
import http.client
import json
import email
import email.policy
import email.utils
import string
import math
import operator
import os
import plistlib
import re
import shutil
import smtplib
import socket
import ssl
import struct
import subprocess
import sys
import time
import warnings
import zipfile
import zlib
import urllib.parse
import uuid
from dataclasses import asdict, dataclass, field

try:  # optional: DNS / email checks (--dns, --email)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # dnspython's DSA support triggers a cryptography deprecation warning
        import dns.dnssec
        import dns.exception
        import dns.flags
        import dns.name
        import dns.rdataclass
        import dns.rdatatype
        import dns.resolver
except ImportError:
    dns = None

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

# Probing legacy TLS versions is the point of this tool; silence the stdlib warning.
warnings.filterwarnings("ignore", category=DeprecationWarning, message=r"ssl\.TLSVersion")

PASS, INFO, WARN, FAIL, SKIP = "PASS", "INFO", "WARN", "FAIL", "SKIP"
# INCONCLUSIVE: the check ran but could not reach a verdict (network error,
# blocked port, unparseable input). Never reported as PASS, never fails a run.
# SKIP, by contrast, means the check was not attempted (local tool missing).
INCONCLUSIVE = "INCONCLUSIVE"
SEVERITY_ORDER = {PASS: 0, SKIP: 0, INFO: 1, INCONCLUSIVE: 2, WARN: 3, FAIL: 4}  # INCONCLUSIVE > INFO: "unknown" outranks a note
TOOL_VERSION = "1.0"
TIMEOUT = 8.0
MAX_BODY = 1024 * 1024  # bytes of an HTTP response body to read / decompress


PASSIVE, LIGHT_ACTIVE, INTRUSIVE = "passive", "light-active", "intrusive"


@dataclass
class Finding:
    check: str
    status: str
    detail: str
    fix: str = ""
    refs: list[str] = field(default_factory=list)  # e.g. "CWE-614", "ASVS 5.0 12.1.1", "MASVS-NETWORK-1"
    mode: str = PASSIVE  # how the evidence was gathered: passive | light-active | intrusive

    def __post_init__(self):
        # Explicit refs first, then the standard ones for this check id.
        self.refs = list(dict.fromkeys([*self.refs, *refs_for(self.check)]))


# Standards references per check id (X2). Keys match a check id exactly or as a
# dotted prefix; the longest match wins, so "code.ecb" beats "code".
# Operational results (connect, http.fetch, *.open, code.scan) carry none.
# MASVS v2 control IDs are from background knowledge; see ROADMAP "unverified".
_TLS = ["WSTG-CRYP-01", "PCI DSS 4.2.1"]
REFS: dict[str, list[str]] = {
    "tls":            ["CWE-327", "ASVS 5.0 12.1.1", *_TLS],
    "cipher":         ["CWE-327", "ASVS 5.0 12.1.2", *_TLS],
    "cert.verify":    _TLS,
    "cert.expiry":    _TLS,
    "cert.notbefore": _TLS,
    "cert.key":       ["CWE-326", *_TLS, "NIST IR 8547"],
    "cert.cab_lifetime": _TLS,
    "cert.chain":     _TLS,
    "cert.distrust":  ["CWE-295", *_TLS],
    "cert.sighash":   ["CWE-328", *_TLS],
    "pq.hybrid_kex":  ["NIST IR 8547"],
    "dns.dnssec":     ["RFC 4033", "RFC 9904"],
    "dns.dnssec.nsec3": ["RFC 9276"],
    "dns.dnssec.nsec3_optout": ["RFC 9276"],
    "dns.dnssec.ds_digest": ["RFC 9905"],
    "dns.caa":        ["RFC 8659"],
    "email.spf":      ["RFC 7208"],
    "email.dmarc":    ["RFC 7489"],
    "email.tlsrpt":   ["RFC 8460"],
    "email.mta_sts":  ["RFC 8461"],
    "email.dkim":     ["RFC 6376", "RFC 8301"],
    "email.smtp":     ["CWE-319", "RFC 3207"],
    "email.dane":     ["RFC 7672"],
    "http.security_txt": ["RFC 9116"],
    "exposure":       ["CWE-538"],
    "token":          ["CWE-330"],
    "token.ecb":      ["CWE-327"],
    "reset":          ["CWE-640"],
    "reset.password_in_email": ["CWE-257"],
    "reset.password_sent": ["CWE-319"],
    "reset.http_link": ["CWE-319"],
    "reset.token":    ["CWE-640"],
    "http.mixed_content": ["CWE-319"],
    "http.sri":       ["CWE-829"],
    "http.cache_control": ["CWE-525"],
    "http.hash_disclosure": ["CWE-200"],
    "http.viewstate": ["CWE-200"],
    "http.password_field": ["NIST SP 800-63B"],
    "http.js_secret": ["CWE-798"],
    "http.client_crypto": ["CWE-321"],
    "http.client_crypto.math_random_token": ["CWE-338"],
    "http.client_crypto.cryptojs_ecb": ["CWE-327"],
    "http.client_crypto.cryptojs_weak_cipher": ["CWE-327"],
    "http.sourcemap": ["CWE-540"],
    "http.hsts_preload_list": ["WSTG-CONF-07"],
    "dns.https_rr":   ["RFC 9460"],
    "dns.ech":        ["RFC 9848"],
    "http.hsts":      ["CWE-319", "WSTG-CONF-07"],
    "http.redirect":  ["CWE-319", "WSTG-CRYP-03"],
    "cookie":         ["WSTG-SESS-02"],
    "http.hsts_preload": ["WSTG-CONF-07"],
    "http.credentials": ["CWE-319", "WSTG-CRYP-03"],
    "http.credentials.get": ["CWE-598", "WSTG-CRYP-03"],
    "http.credentials.url": ["CWE-598", "WSTG-CRYP-03"],
    "jwt":            ["WSTG-SESS-10"],
    "jwt.alg_none":   ["CWE-347", "WSTG-SESS-10"],
    "jwt.exp":        ["CWE-613", "WSTG-SESS-10"],
    "jwt.pii":        ["CWE-359", "WSTG-SESS-10"],
    "jwt.in_url":     ["CWE-598", "WSTG-SESS-10"],
    "jwt.jwe":        ["CWE-327", "WSTG-SESS-10"],
    "oidc":           ["WSTG-SESS-10"],
    "oidc.alg_none":  ["CWE-347", "WSTG-SESS-10"],
    "oidc.rsa1_5":    ["CWE-327", "WSTG-SESS-10"],
    "oidc.jwks_private": ["CWE-321", "WSTG-SESS-10"],
    "oidc.jwks_rsa":  ["CWE-326", "WSTG-SESS-10"],
    "http.referrer_policy": ["CWE-200"],
    "http.breach":    ["CVE-2013-3587"],
    "tls.SSLv2":      ["CWE-327", "CVE-2016-0800", *_TLS],
    "tls.SSLv3":      ["CWE-327", "CVE-2014-3566", *_TLS],
    "tls.compression": ["CWE-200", "CVE-2012-4929", *_TLS],
    "tls.renegotiation": ["CVE-2009-3555", *_TLS],
    "tls.ems":        ["NIST SP 800-52r2", *_TLS],
    "tls.heartbeat":  ["CVE-2014-0160", *_TLS],
    "tls.dhe":        ["CWE-326", "CVE-2015-4000", *_TLS],
    "tls.curves.legacy": ["CWE-326", *_TLS],
    "pq.kyber_draft": ["NIST IR 8547"],
    "pq.preference":  ["NIST IR 8547"],
    "tls13":          _TLS,
    "tls.fallback_scsv": ["CWE-757", *_TLS],
    "tls.server_preference": _TLS,
    "tls.grease":     _TLS,
    "tls.resumption": _TLS,
    "tls.ticket_lifetime": ["CWE-613", *_TLS],
    "profile.compliance": _TLS,
    "cipher.raccoon": ["CWE-327", "CVE-2020-1968", *_TLS],
    "cipher.sweet32": ["CWE-327", "CVE-2016-2183", *_TLS],
    "apk.cleartext":  ["CWE-319", "MASVS-NETWORK-1", "MASTG-TEST-0235"],
    "apk.nsc":        ["MASVS-NETWORK-1"],
    "apk.cleartext.legacy": ["CWE-319", "MASVS-NETWORK-1"],
    "nsc":            ["MASVS-NETWORK-1"],
    "apk.signing.schemes": ["MASTG-TEST-0224"],
    "apk.signing.janus": ["CWE-347", "MASTG-TEST-0224"],
    "apk.signing.v1_digest": ["CWE-328", "MASTG-TEST-0224"],
    "apk.signing.key": ["CWE-326", "MASTG-TEST-0225"],
    "nsc.cleartext_domains": ["CWE-319", "MASVS-NETWORK-1", "MASTG-TEST-0235"],
    "nsc.user_ca":    ["CWE-295", "MASVS-NETWORK-1", "MASTG-TEST-0286"],
    "nsc.user_ca_default": ["CWE-295", "MASVS-NETWORK-1", "MASTG-TEST-0285"],
    "nsc.legacy_devices": ["MASVS-NETWORK-1", "MASTG-TEST-0285"],
    "nsc.override_pins": ["CWE-295", "MASVS-NETWORK-2"],
    "nsc.debug_overrides": ["CWE-489", "MASVS-NETWORK-1"],
    "nsc.pinning":    ["MASVS-NETWORK-2", "MASTG-TEST-0242"],
    "nsc.pin_expired": ["MASVS-NETWORK-2", "MASTG-TEST-0243"],
    "nsc.pin_backup": ["MASVS-NETWORK-2"],
    "nsc.anchor":     ["CWE-295", "MASVS-NETWORK-1"],
    "apk.debuggable": ["CWE-489"],
    "apk.allowBackup": ["MASVS-STORAGE-2"],
    "ios.ats":        ["CWE-319", "MASVS-NETWORK-1"],
    "ios.ats.tls":    ["CWE-327", "MASVS-NETWORK-1", "MASTG-TEST-0342"],
    "ios.ats.pinning": ["MASVS-NETWORK-2", "MASTG-TEST-0385"],
    "ios.ats.pin_backup": ["MASVS-NETWORK-2"],
    "code.http_url":  ["CWE-319", "MASVS-NETWORK-1"],
    "code.ecb":       ["CWE-327", "MASVS-CRYPTO-1"],
    "code.aes_default": ["CWE-327", "MASVS-CRYPTO-1"],
    "code.des":       ["CWE-327", "MASVS-CRYPTO-1"],
    "code.rc4":       ["CWE-327", "MASVS-CRYPTO-1"],
    "code.md5":       ["CWE-328", "MASVS-CRYPTO-1"],
    "code.sha1":      ["CWE-328", "MASVS-CRYPTO-1"],
    "code.trust_all": ["CWE-295", "MASVS-NETWORK-1"],
    "code.no_hostname": ["CWE-297", "MASVS-NETWORK-1"],
    "code.private_key": ["CWE-321", "MASVS-CRYPTO-2"],
    "code.aws_key":   ["CWE-798"],
    "code.cipher":    ["CWE-327", "MASVS-CRYPTO-1"],
    "code.cipher.rsa_pkcs1": ["CWE-780", "MASVS-CRYPTO-1"],
    "code.cipher.rsa_nopad": ["CWE-780", "MASVS-CRYPTO-1"],
    "code.cipher.unresolved": [],
}


def refs_for(check: str) -> list[str]:
    parts = check.split(".")
    for i in range(len(parts), 0, -1):
        hit = REFS.get(".".join(parts[:i]))
        if hit is not None:
            return list(hit)
    return []


@dataclass
class TargetResult:
    kind: str  # site | apk | ipa
    target: str
    findings: list[Finding] = field(default_factory=list)
    facts: dict = field(default_factory=dict)  # measured values (cipher lists, key sizes...) for summaries/CBOM

    def add(self, check, status, detail, fix="", refs=(), mode=PASSIVE):
        self.findings.append(Finding(check, status, detail, fix, list(refs), mode))

    @property
    def worst(self) -> str:
        return max((f.status for f in self.findings), key=SEVERITY_ORDER.get, default=PASS)


# --------------------------------------------------------------------------
# Profiles (X1): grading baselines and date-based rules, stored as data
# --------------------------------------------------------------------------
PROFILE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "profiles")
_OPS = {"lt": operator.lt, "le": operator.le, "gt": operator.gt, "ge": operator.ge, "eq": operator.eq}


@dataclass(frozen=True)
class Rule:
    """A date-bounded grading rule. Checks report facts; matching rules add a finding."""
    id: str
    check: str
    status: str
    detail: str
    match: dict = field(default_factory=dict)
    fix: str = ""
    effective_from: dt.date | None = None
    effective_until: dt.date | None = None  # exclusive
    refs: tuple[str, ...] = ()

    def active(self, day: dt.date) -> bool:
        return ((self.effective_from is None or self.effective_from <= day)
                and (self.effective_until is None or day < self.effective_until))

    def matches(self, facts: dict) -> bool:
        for key, want in self.match.items():
            if key not in facts:
                return False
            v = facts[key]
            if isinstance(want, dict):
                if not all(_OPS[op](v, x) for op, x in want.items()):
                    return False
            elif isinstance(want, list):
                if v not in want:
                    return False
            elif v != want:
                return False
        return True


@dataclass
class Profile:
    """Thresholds the checks grade against. Defaults are the 'baseline' profile."""
    name: str = "baseline"
    description: str = ""
    tls_versions: tuple[str, ...] = ("TLSv1.2", "TLSv1.3")
    tls12_ciphers: frozenset[str] | None = None  # OpenSSL names; None = no allowlist
    cert_types: tuple[str, ...] | None = None  # e.g. ("ecdsa", "rsa"); None = any
    rsa_min_bits: int = 2048
    hsts_min_age: int = 15552000
    max_cert_lifetime_days: int | None = None
    pq_missing: str = INFO
    rules: tuple[Rule, ...] = ()
    as_of: dt.datetime | None = None
    guideline: dict | None = None  # the Mozilla configuration a profile is built from (T21 summary)

    @property
    def now(self) -> dt.datetime:
        return self.as_of or dt.datetime.now(dt.timezone.utc)

    def apply_rules(self, res, check: str, **facts):
        day = self.now.date()
        for r in self.rules:
            if r.check == check and r.active(day) and r.matches(facts):
                res.add(f"{check}.{r.id}", r.status, r.detail, r.fix, refs=r.refs)


def _date(s):
    return dt.date.fromisoformat(s) if s else None


def _rule(d: dict) -> Rule:
    if d["status"] not in (PASS, INFO, WARN, FAIL):
        raise ValueError(f"rule {d['id']}: bad status {d['status']!r}")
    bad_ops = {op for v in d.get("match", {}).values() if isinstance(v, dict) for op in v} - set(_OPS)
    if bad_ops:
        raise ValueError(f"rule {d['id']}: unknown match operator(s) {sorted(bad_ops)}")
    return Rule(d["id"], d["check"], d["status"], d["detail"], d.get("match", {}), d.get("fix", ""),
                _date(d.get("effective_from")), _date(d.get("effective_until")), tuple(d.get("refs", ())))


def _read_json(name, profile_dir):
    with open(os.path.join(profile_dir, name), encoding="utf-8") as fh:
        return json.load(fh)


def available_profiles(profile_dir=PROFILE_DIR) -> list[str]:
    try:
        return sorted(k for k in _read_json("profiles.json", profile_dir) if not k.startswith("_"))
    except FileNotFoundError:  # script copied without its profiles/ folder
        return [BASELINE.name]


def load_profile(name="baseline", as_of: dt.date | None = None, profile_dir=PROFILE_DIR) -> Profile:
    try:
        specs = _read_json("profiles.json", profile_dir)
    except FileNotFoundError:
        if name != BASELINE.name:
            raise ValueError(f"profile {name!r} needs {os.path.join(profile_dir, 'profiles.json')}") from None
        specs = {BASELINE.name: {}}
    if name.startswith("_") or name not in specs:
        raise ValueError(f"unknown profile {name!r}; choose from {', '.join(available_profiles(profile_dir))}")
    chain, cur = [], name
    while cur:
        if cur in chain:
            raise ValueError(f"profile inheritance loop at {cur!r}")
        chain.append(cur)
        cur = specs[cur].get("extends")
    merged: dict = {}
    rules: list[Rule] = []
    for n in reversed(chain):  # parent first, child overrides
        spec = dict(specs[n])
        rules += [_rule(r) for r in spec.pop("rules", [])]
        spec.pop("extends", None)
        merged.update(spec)
    kw: dict = {"name": name, "description": merged.pop("description", ""), "rules": tuple(rules)}
    moz = merged.pop("mozilla", None)
    if moz:
        cfg = _read_json("mozilla_guidelines_v6.json", profile_dir)["configurations"][moz]
        kw.update(tls_versions=tuple(cfg["tls_versions"]),
                  tls12_ciphers=frozenset(cfg["ciphers"]["openssl"]),
                  cert_types=tuple(cfg["certificate_types"]),
                  hsts_min_age=cfg["hsts_min_age"],
                  max_cert_lifetime_days=cfg["maximum_certificate_lifespan"], guideline=cfg)
        if cfg.get("rsa_key_size"):  # null in "modern" (ECDSA only): keep the parent's floor
            kw["rsa_min_bits"] = cfg["rsa_key_size"]
    for k in ("tls_versions", "cert_types"):
        if isinstance(merged.get(k), list):
            merged[k] = tuple(merged[k])
    if isinstance(merged.get("tls12_ciphers"), list):
        merged["tls12_ciphers"] = frozenset(merged["tls12_ciphers"])
    kw.update(merged)
    if as_of is not None:
        kw["as_of"] = dt.datetime(as_of.year, as_of.month, as_of.day, tzinfo=dt.timezone.utc)
    return Profile(**kw)


BASELINE = Profile()


def redact(secret: str | bytes, keep: int = 4) -> str:
    """Safe-to-share form of a secret: masked prefix/suffix + SHA-256 fingerprint.

    Reports get shared, so no output may contain a full secret. At most a
    quarter of the value is shown at each end (none for very short values).
    The fingerprint lets readers match the same secret across reports and
    against a rotated key's hash without revealing it.
    """
    raw = secret.encode("utf-8", "surrogateescape") if isinstance(secret, str) else bytes(secret)
    text = raw.decode("latin-1")
    fp = hashlib.sha256(raw).hexdigest()[:12]
    k = min(keep, len(text) // 4)
    shown = f"{text[:k]}…{text[-k:]}" if k else "…"
    return f"{shown} (len {len(text)}, sha256:{fp})"


# --------------------------------------------------------------------------
# TLS / web checks
# --------------------------------------------------------------------------
TLS_VERSIONS = [
    ("TLSv1.0", ssl.TLSVersion.TLSv1, FAIL),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1, FAIL),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2, None),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3, None),
]
WEAK_CIPHER_RE = re.compile(r"RC4|DES|NULL|EXP|MD5|ADH|AECDH|anon|PSK|SRP|IDEA|SEED", re.I)


def _probe_ctx(cafile=None, verify=False) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if verify:
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        if cafile:
            ctx.load_verify_locations(cafile)
        else:
            ctx.load_default_certs()
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _legacy_ctx() -> ssl.SSLContext:
    """Context that lets the *client* offer old protocols/ciphers so we can see
    what the server accepts."""
    ctx = _probe_ctx()
    try:
        ctx.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    except ssl.SSLError:
        ctx.set_ciphers("ALL")
    try:
        ctx.options &= ~ssl.OP_NO_SSLv3  # harmless if unsupported
    except (AttributeError, ValueError):
        pass
    return ctx


def _handshake(host, port, ctx, sni=True):
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host if sni else None) as s:
            return s.version(), s.cipher(), s.getpeercert(binary_form=True)


def _client_ciphers_tls12() -> list[str]:
    ctx = _legacy_ctx()
    return sorted({c["name"] for c in ctx.get_ciphers() if c["protocol"] != "TLSv1.3"})


def check_certificate(res, host, port, cafile, insecure, profile=None):
    p = profile or BASELINE
    verified, verify_error = False, None
    try:
        _handshake(host, port, _probe_ctx(cafile, verify=True))
        res.add("cert.verify", PASS, "Certificate chain and hostname verified")
        verified = True
    except ssl.SSLCertVerificationError as e:
        verify_error = e.verify_message or str(e)
        status = INFO if insecure else FAIL
        res.add("cert.verify", status, f"Verification failed: {e.verify_message}",
                "Use a certificate from a trusted CA (or pass --cafile for an internal CA); "
                "ensure the SAN matches the hostname.")
    except (OSError, ssl.SSLError) as e:
        res.add("cert.verify", WARN, f"Could not complete verified handshake: {e}")

    try:
        _, _, der = _handshake(host, port, _legacy_ctx())
    except (OSError, ssl.SSLError) as e:
        res.add("cert.fetch", FAIL, f"Could not fetch certificate: {e}")
        return
    cert = x509.load_der_x509_certificate(der)
    analyze_cert(res, cert, profile=profile)
    # Publicly trusted = verified against the system store (an internal --cafile CA is exempt from CA/B rules).
    analyze_lifetime(res, cert, public=verified and not cafile, now=p.now)
    try:
        raw = _peer_chain(host, port)
    except (OSError, ssl.SSLError):
        raw = None
    if raw is None:
        res.add("cert.chain", SKIP, "Presented chain not available (needs Python 3.13+); chain checks skipped")
        chain = [cert]
    else:
        try:
            chain = [x509.load_der_x509_certificate(d) for d in raw] or [cert]
        except ValueError as e:
            res.add("cert.chain", INCONCLUSIVE, f"Presented chain could not be parsed: {e}")
            chain = [cert]
        else:
            analyze_chain(res, chain, p.now, verify_error)
    analyze_distrust(res, chain, p.now)


# --------------------------------------------------------------------------
# T1 certificate lifetime vs CA/B Forum limits
# --------------------------------------------------------------------------
# Maximum validity for publicly trusted TLS certificates, by notBefore date
# (Baseline Requirements; SC-081v3 from 2026). (start, max days), newest last.
CAB_LIFETIME_SCHEDULE = [
    (dt.datetime(2018, 3, 1, tzinfo=dt.timezone.utc), 825),
    (dt.datetime(2020, 9, 1, tzinfo=dt.timezone.utc), 398),
    (dt.datetime(2026, 3, 15, tzinfo=dt.timezone.utc), 200),
    (dt.datetime(2027, 3, 15, tzinfo=dt.timezone.utc), 100),
    (dt.datetime(2029, 3, 15, tzinfo=dt.timezone.utc), 47),
]


def cab_max_days(not_before: dt.datetime) -> int | None:
    limit = None
    for start, days in CAB_LIFETIME_SCHEDULE:
        if not_before >= start:
            limit = days
    return limit


def analyze_lifetime(res, cert: x509.Certificate, public: bool, now: dt.datetime):
    nb, na = cert.not_valid_before_utc, cert.not_valid_after_utc
    limit = cab_max_days(nb)
    if limit is None:
        return
    seconds = (na - nb).total_seconds() + 1  # validity is inclusive of both ends (RFC 5280)
    days = seconds / 86400
    if seconds > limit * 86400:
        if public:
            res.add("cert.cab_lifetime", FAIL, f"Validity {days:.0f} days exceeds the CA/B limit of {limit} days "
                    f"for certificates issued from {nb:%Y-%m-%d}; browsers may reject it",
                    "Reissue within the limit; report the CA's misissuance.")
        else:
            res.add("cert.cab_lifetime", INFO, f"Validity {days:.0f} days (CA/B limit {limit} days applies to public "
                    "CAs only; this chain is not publicly trusted)")
        return
    if public:
        for start, nxt in CAB_LIFETIME_SCHEDULE:
            if now < start <= na and nxt < limit:
                res.add("cert.cab_lifetime", INFO, f"Validity {days:.0f} days is within the {limit}-day limit; "
                        f"certificates issued from {start:%Y-%m-%d} are limited to {nxt} days",
                        "Automate renewal (ACME) before the shorter limit applies.")
                return
        res.add("cert.cab_lifetime", PASS, f"Validity {days:.0f} days, within the CA/B limit of {limit} days")


# --------------------------------------------------------------------------
# T2 chain completeness and order
# --------------------------------------------------------------------------
def _peer_chain(host, port) -> list[bytes] | None:
    """DER certificates exactly as the server sent them (Python 3.13+), else None."""
    if not hasattr(ssl.SSLSocket, "get_unverified_chain"):
        return None
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        with _legacy_ctx().wrap_socket(sock, server_hostname=host) as s:
            return list(s.get_unverified_chain() or [])


def _issued_by(cert, issuer) -> bool:
    try:
        cert.verify_directly_issued_by(issuer)
        return True
    except Exception:  # name mismatch, bad signature, unsupported key
        return False


def _self_signed(c) -> bool:
    return c.issuer == c.subject and _issued_by(c, c)


def _short(name: x509.Name) -> str:
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATIONAL_UNIT_NAME, NameOID.ORGANIZATION_NAME):
        attrs = name.get_attributes_for_oid(oid)
        if attrs:
            return str(attrs[0].value)
    return name.rfc4514_string() or "(empty)"


def analyze_chain(res, chain: list[x509.Certificate], now: dt.datetime, verify_error: str | None = None):
    if not chain:
        return
    path, used, out_of_order = [0], {0}, False
    while not _self_signed(chain[path[-1]]):
        nxt = next((j for j in range(len(chain)) if j not in used and _issued_by(chain[path[-1]], chain[j])), None)
        if nxt is None:
            break
        out_of_order |= nxt != path[-1] + 1
        path.append(nxt)
        used.add(nxt)
    top = chain[path[-1]]
    ok = True
    if len(chain) == 1 and not _self_signed(chain[0]):
        res.add("cert.chain.incomplete", WARN, f"Server sends only the leaf certificate (issuer "
                f"{_short(chain[0].issuer)} not sent); browsers may recover via AIA, but curl, Java, mobile and "
                "IoT clients fail", "Serve the leaf followed by its intermediate certificate(s) (fullchain.pem).")
        ok = False
    elif not _self_signed(top) and verify_error and "local issuer" in verify_error:
        res.add("cert.chain.incomplete", WARN, f"Chain ends at {_short(top.subject)}, whose issuer "
                f"{_short(top.issuer)} was not sent and is not a trusted root", "Serve the missing intermediate(s).")
        ok = False
    if out_of_order:
        res.add("cert.chain.order", WARN, "Chain certificates are not in issuing order (leaf, then its issuer, ...)",
                "Order the chain file leaf first, then each issuer.")
        ok = False
    for i in path[1:]:
        c = chain[i]
        if c.not_valid_after_utc < now:
            res.add("cert.chain.expired", WARN, f"Expired chain certificate sent: {_short(c.subject)} "
                    f"(expired {c.not_valid_after_utc:%Y-%m-%d})", "Remove or replace the expired intermediate.")
            ok = False
    if len(path) > 1 and _self_signed(top):
        res.add("cert.chain.root_sent", INFO, f"Server also sends the root {_short(top.subject)} (unneeded bytes)",
                "Omit the root from the served chain.")
    extra = [chain[j] for j in range(len(chain)) if j not in used]
    if extra:
        res.add("cert.chain.extra", INFO, f"{len(extra)} certificate(s) sent that are not in the leaf's chain: "
                f"{', '.join(_short(c.subject) for c in extra)}", "Serve only the leaf's own chain.")
    if ok:
        res.add("cert.chain", PASS, f"{len(chain)} certificate(s) sent, complete and in order")


# --------------------------------------------------------------------------
# T3 CA distrust (root-program actions, data in profiles/ca_distrust.json)
# --------------------------------------------------------------------------
_NAME_OIDS = {"CN": NameOID.COMMON_NAME, "OU": NameOID.ORGANIZATIONAL_UNIT_NAME, "O": NameOID.ORGANIZATION_NAME,
              "C": NameOID.COUNTRY_NAME}


def load_distrust(profile_dir=PROFILE_DIR) -> list[dict]:
    try:
        return _read_json("ca_distrust.json", profile_dir)["entries"]
    except FileNotFoundError:
        return []


def _name_matches(name: x509.Name, match: dict) -> bool:
    for k, want in match.items():
        if want not in [str(a.value) for a in name.get_attributes_for_oid(_NAME_OIDS[k])]:
            return False
    return True


def earliest_sct(cert: x509.Certificate) -> dt.datetime | None:
    try:
        scts = cert.extensions.get_extension_for_class(x509.PrecertificateSignedCertificateTimestamps).value
    except x509.ExtensionNotFound:
        return None
    times = [t.timestamp.replace(tzinfo=dt.timezone.utc) for t in scts]
    return min(times) if times else None


def analyze_distrust(res, chain: list[x509.Certificate], now: dt.datetime, entries: list[dict] | None = None):
    if not chain:
        return
    entries = load_distrust() if entries is None else entries
    leaf = chain[0]
    names = [c.issuer for c in chain] + [c.subject for c in chain[1:]]
    for e in entries:
        root = next((r for r in e["roots"] if any(_name_matches(n, r["match"]) for n in names)), None)
        if root is None:
            continue
        label = ", ".join(f"{k}={v}" for k, v in root["match"].items())
        cutoff = dt.datetime.fromisoformat(e["cutoff"].replace("Z", "+00:00"))
        sct = earliest_sct(leaf)
        when = sct or leaf.not_valid_before_utc  # notBefore <= issuance <= first SCT, so notBefore > cutoff is decisive
        src = f"{e['program']} ({e['since_version']}; {e['source']})"
        if when > cutoff:
            res.add("cert.distrust", FAIL if now >= cutoff else WARN,
                    f"Chains to {label}, distrusted by {src} for certificates whose earliest SCT is after "
                    f"{cutoff:%Y-%m-%d}; this certificate's is {when:%Y-%m-%d}"
                    + ("" if sct else " (from notBefore; no embedded SCTs)"),
                    "Replace the certificate with one from a CA trusted by all root programs.")
        elif sct is None:
            res.add("cert.distrust", INCONCLUSIVE, f"Chains to {label} ({src} cutoff {cutoff:%Y-%m-%d}); "
                    "no embedded SCTs, so the earliest SCT date cannot be checked",
                    "Check the SCTs with: openssl s_client -ct")
        else:
            res.add("cert.distrust", WARN, f"Chains to {label}: this certificate predates the {src} cutoff "
                    f"({cutoff:%Y-%m-%d}) and is still trusted, but renewals from this CA will not be",
                    "Move to another CA before renewal.")


def analyze_cert(res, cert: x509.Certificate, now: dt.datetime | None = None, profile: Profile | None = None):
    p = profile or BASELINE
    now = now or p.now
    not_after = cert.not_valid_after_utc
    days = (not_after - now).days
    if days < 0:
        res.add("cert.expiry", FAIL, f"Expired {-days} days ago ({not_after:%Y-%m-%d})",
                "Renew the certificate and automate renewal (e.g. ACME).")
    elif days < 30:
        res.add("cert.expiry", WARN, f"Expires in {days} days ({not_after:%Y-%m-%d})",
                "Renew soon and automate renewal.")
    else:
        res.add("cert.expiry", PASS, f"Valid for {days} more days")
    if cert.not_valid_before_utc > now:
        res.add("cert.notbefore", FAIL, "Certificate is not yet valid", "Check issuance date / clock.")
    if p.max_cert_lifetime_days is not None:
        life = (not_after - cert.not_valid_before_utc).days
        if life > p.max_cert_lifetime_days:
            res.add("cert.lifetime", WARN, f"Certificate lifetime {life} days exceeds {p.max_cert_lifetime_days} "
                    f"(profile {p.name})", "Issue shorter-lived certificates and automate renewal (ACME).")

    key = cert.public_key()
    alg, bits = "other", 0
    if isinstance(key, rsa.RSAPublicKey):
        alg, bits = "rsa", key.key_size
        st = FAIL if bits < p.rsa_min_bits else PASS
        res.add("cert.key", st, f"RSA {bits}-bit",
                f"Use RSA >= {max(p.rsa_min_bits, 2048)} (3072 preferred) or ECDSA P-256." if st != PASS else "")
    elif isinstance(key, ec.EllipticCurvePublicKey):
        alg, bits = "ecdsa", key.curve.key_size
        st = FAIL if bits < 256 else PASS
        res.add("cert.key", st, f"ECDSA {key.curve.name}", "Use P-256 or stronger." if st != PASS else "")
    elif isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        alg, bits = "eddsa", 256 if isinstance(key, ed25519.Ed25519PublicKey) else 456
        res.add("cert.key", PASS, type(key).__name__.replace("PublicKey", ""))
    elif isinstance(key, dsa.DSAPublicKey):
        alg, bits = "dsa", key.key_size
        res.add("cert.key", FAIL, f"DSA {key.key_size}-bit", "Replace DSA with ECDSA or RSA.")
    else:
        res.add("cert.key", INFO, f"Key type {type(key).__name__}")
    if p.cert_types is not None and alg not in p.cert_types:
        res.add("cert.type", WARN, f"{alg.upper()} certificate; profile {p.name} expects {'/'.join(p.cert_types)}",
                f"Issue a {' or '.join(t.upper() for t in p.cert_types)} certificate.")
    p.apply_rules(res, "cert.key", alg=alg, bits=bits)
    res.facts.update(cert_alg=alg, cert_bits=bits,
                     cert_lifetime_days=(not_after - cert.not_valid_before_utc).days,
                     cert_subject=cert.subject.rfc4514_string(), cert_issuer=cert.issuer.rfc4514_string(),
                     cert_not_before=cert.not_valid_before_utc.isoformat(), cert_not_after=not_after.isoformat(),
                     cert_sigalg=getattr(cert.signature_algorithm_oid, "_name", cert.signature_algorithm_oid.dotted_string),
                     cert_sha256=cert.fingerprint(hashes.SHA256()).hex())
    if alg == "ecdsa":
        res.facts["cert_curve"] = key.curve.name

    try:
        h = cert.signature_hash_algorithm
        name = h.name if h else "none (EdDSA/PQ)"
    except Exception:  # unsupported algorithm
        name = "unknown"
    if name in ("md5", "sha1"):
        res.add("cert.sighash", FAIL, f"Signed with {name.upper()}", "Reissue with SHA-256 or better.")
    else:
        res.add("cert.sighash", PASS, f"Signature hash: {name}")


# --------------------------------------------------------------------------
# E1 raw TLS engine: hand-built hellos and a ServerHello parser (struct only).
# Used for what OpenSSL 3 cannot offer (SSLv2/v3, compression, heartbeat) and
# for reading extension echoes. It only ever sends well-formed hellos.
# --------------------------------------------------------------------------
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
TLS_ALERTS = {10: "unexpected_message", 40: "handshake_failure", 47: "illegal_parameter", 50: "decode_error",
              70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
              86: "inappropriate_fallback", 112: "unrecognized_name"}
EXT_SNI, EXT_GROUPS, EXT_POINTS, EXT_SIGALGS, EXT_HEARTBEAT = 0x0000, 0x000A, 0x000B, 0x000D, 0x000F
EXT_EMS, EXT_TICKET, EXT_VERSIONS, EXT_PSK_MODES, EXT_KEY_SHARE, EXT_RENEG = 0x0017, 0x0023, 0x002B, 0x002D, 0x0033, 0xFF01
GROUP_NAMES = {0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "x25519", 0x001E: "x448",
               0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
               0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024", 0x11EB: "SecP256r1MLKEM768",
               0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024", 0x6399: "X25519Kyber768Draft00"}
# Broad TLS 1.2 offer (ECDHE, DHE, static RSA; AEAD and CBC; 3DES/RC4 last) so most servers answer.
TLS12_SUITES = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014, 0xC023, 0xC027,
                0xC024, 0xC028, 0x009E, 0x009F, 0xCCAA, 0x0033, 0x0039, 0x0067, 0x006B, 0x009C, 0x009D, 0x002F,
                0x0035, 0x003C, 0x003D, 0x000A, 0x0005, 0x0004]
TLS13_SUITES = [0x1301, 0x1302, 0x1303, 0x1304, 0x1305]
SSL3_SUITES = [0x0035, 0x002F, 0x000A, 0x0039, 0x0033, 0x0016, 0xC014, 0xC013, 0x0005, 0x0004, 0x0009]
SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201]
DEFAULT_GROUPS = [0x001D, 0x0017, 0x0018, 0x0019, 0x001E, 0x0100, 0x0101]


def _u8(b: bytes) -> bytes:
    return struct.pack("!B", len(b)) + b


def _u16(b: bytes) -> bytes:
    return struct.pack("!H", len(b)) + b


def _list16(xs) -> bytes:
    return b"".join(struct.pack("!H", x) for x in xs)


def ext(etype: int, data: bytes = b"") -> bytes:
    return struct.pack("!H", etype) + _u16(data)


def ext_sni(host: str) -> bytes:
    try:
        ipaddress.ip_address(host)
        return b""  # SNI must not carry IP literals (RFC 6066)
    except ValueError:
        name = host.encode("idna")
        return ext(EXT_SNI, _u16(b"\x00" + _u16(name)))


def ext_groups(groups) -> bytes:
    return ext(EXT_GROUPS, _u16(_list16(groups)))


def ext_versions(versions) -> bytes:
    return ext(EXT_VERSIONS, _u8(_list16(versions)))


def ext_key_share(shares: list[tuple[int, bytes]]) -> bytes:
    return ext(EXT_KEY_SHARE, _u16(b"".join(struct.pack("!H", g) + _u16(k) for g, k in shares)))


def client_hello(suites, extensions: list[bytes] = (), version=0x0303, record_version=0x0301,
                 compression=(0,), session_id: bytes | None = None) -> bytes:
    """One TLS record holding a ClientHello."""
    sid = os.urandom(32) if session_id is None else session_id
    exts = b"".join(e for e in extensions if e)
    body = (struct.pack("!H", version) + os.urandom(32) + _u8(sid) + _u16(_list16(suites))
            + _u8(bytes(compression)) + (_u16(exts) if exts else b""))
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, record_version, len(hs)) + hs


def tls12_hello(host, suites=None, groups=None, compression=(0,), extra: list[bytes] = ()) -> bytes:
    return client_hello(suites or TLS12_SUITES, [
        ext_sni(host), ext_groups(groups or DEFAULT_GROUPS), ext(EXT_POINTS, b"\x01\x00"),
        ext(EXT_SIGALGS, _u16(_list16(SIG_ALGS))), ext(EXT_RENEG, b"\x00"), ext(EXT_EMS), ext(EXT_TICKET), *extra,
    ], compression=compression)


def tls13_hello(host, groups, shares: list[tuple[int, bytes]], suites=None) -> bytes:
    return client_hello(suites or TLS13_SUITES, [
        ext_sni(host), ext_groups(groups), ext(EXT_SIGALGS, _u16(_list16(SIG_ALGS))),
        ext_versions([0x0304]), ext(EXT_PSK_MODES, b"\x01\x01"), ext_key_share(shares),
    ])


def sslv2_hello() -> bytes:
    """SSLv2 CLIENT-HELLO offering the SSLv2 cipher kinds (RFC 6176 era)."""
    specs = bytes.fromhex("010080" "020080" "030080" "040080" "050080" "060040" "0700c0")
    body = b"\x01\x00\x02" + struct.pack("!HHH", len(specs), 0, 16) + specs + os.urandom(16)
    return struct.pack("!H", 0x8000 | len(body)) + body


@dataclass
class RawHello:
    outcome: str = "closed"          # hello | alert | closed | timeout | error | not_tls
    alert: int | None = None
    legacy_version: int | None = None
    version: int | None = None       # negotiated (supported_versions wins)
    cipher: int | None = None
    compression: int | None = None
    extensions: dict = field(default_factory=dict)
    hrr: bool = False
    messages: list = field(default_factory=list)   # (handshake type, body)
    error: str = ""

    @property
    def alert_name(self) -> str:
        return TLS_ALERTS.get(self.alert, str(self.alert))

    def describe(self) -> str:
        if self.outcome == "alert":
            return f"alert {self.alert_name}"
        return {"closed": "connection closed", "timeout": "no answer (timeout)",
                "not_tls": "non-TLS reply"}.get(self.outcome, self.error or self.outcome)


def parse_extensions(data: bytes) -> dict[int, bytes]:
    out, i = {}, 0
    while i + 4 <= len(data):
        t, ln = struct.unpack_from("!HH", data, i)
        out.setdefault(t, data[i + 4:i + 4 + ln])
        i += 4 + ln
    return out


def parse_server_hello(r: RawHello, body: bytes):
    if len(body) < 38:
        raise ValueError("short ServerHello")
    r.legacy_version = r.version = struct.unpack_from("!H", body)[0]
    r.hrr = body[2:34] == HRR_RANDOM
    sid_len = body[34]
    i = 35 + sid_len
    r.cipher, r.compression = struct.unpack_from("!HB", body, i)
    i += 3
    if i + 2 <= len(body):
        r.extensions = parse_extensions(body[i + 2:i + 2 + struct.unpack_from("!H", body, i)[0]])
    sv = r.extensions.get(EXT_VERSIONS)
    if sv and len(sv) == 2:
        r.version = struct.unpack("!H", sv)[0]


def _recv_exact(sock, n: int) -> bytes | None:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def read_server_flight(sock) -> RawHello:
    """Read records until ServerHelloDone, a TLS 1.3 ServerHello/HRR, an alert or EOF."""
    r, hs, total = RawHello(), b"", 0
    while total < 262144:
        hdr = _recv_exact(sock, 5)
        if hdr is None:
            return r
        ctype, _ver, ln = struct.unpack("!BHH", hdr)
        if ctype not in (20, 21, 22, 23) or ln > 18432:
            r.outcome = "not_tls"
            return r
        frag = _recv_exact(sock, ln)
        if frag is None:
            return r
        total += ln
        if ctype == 21:
            r.outcome, r.alert = "alert", frag[1] if len(frag) > 1 else None
            return r
        if ctype != 22:
            return r  # ChangeCipherSpec / encrypted data: nothing more to read in clear
        hs += frag
        while len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], "big"):
            t, ln2 = hs[0], int.from_bytes(hs[1:4], "big")
            body, hs = hs[4:4 + ln2], hs[4 + ln2:]
            r.messages.append((t, body))
            if t == 2:
                parse_server_hello(r, body)
                r.outcome = "hello"
                if r.hrr or r.version == 0x0304:
                    return r
            elif t == 14:
                return r
    return r


def raw_tls(host, port, hello: bytes) -> RawHello:
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            s.sendall(hello)
            return read_server_flight(s)
    except socket.timeout:
        return RawHello(outcome="timeout")
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        return RawHello(outcome="closed")
    except (OSError, ValueError, struct.error) as e:
        return RawHello(outcome="error", error=str(e))


def raw_sslv2(host, port) -> tuple[str, int]:
    """('accepted', cipher count) if the server answers SERVER-HELLO; else (outcome, 0)."""
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            s.sendall(sslv2_hello())
            head = _recv_exact(s, 2)
            if head is None:
                return "closed", 0
            if not head[0] & 0x80:
                return "rejected", 0  # TLS record (alert) or anything else
            ln = ((head[0] & 0x7F) << 8) | head[1]
            body = _recv_exact(s, ln) or b""
            if len(body) >= 11 and body[0] == 4:
                return "accepted", struct.unpack_from("!H", body, 7)[0] // 3
            return "rejected", 0
    except socket.timeout:
        return "timeout", 0
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        return "closed", 0
    except OSError as e:
        return f"error: {e}", 0


# --------------------------------------------------------------------------
# T7 SSLv2/SSLv3, T11 compression, T12 renegotiation, T13 EMS, T16 heartbeat
# --------------------------------------------------------------------------
def check_legacy_ssl(res, host, port):
    outcome, n = raw_sslv2(host, port)
    if outcome == "accepted":
        res.add("tls.SSLv2", FAIL, f"SSLv2 accepted ({n} cipher kind(s) offered): DROWN precondition, "
                "also for other servers sharing this key", "Disable SSLv2 everywhere the certificate's key is used.")
    elif outcome == "timeout" or outcome.startswith("error"):
        res.add("tls.SSLv2", INCONCLUSIVE, f"SSLv2 probe got {outcome}")
    else:
        res.add("tls.SSLv2", PASS, "SSLv2 rejected")
    r = raw_tls(host, port, client_hello(SSL3_SUITES, [], version=0x0300, record_version=0x0300))
    if r.outcome == "hello" and r.version == 0x0300:
        res.add("tls.SSLv3", FAIL, "SSLv3 accepted: POODLE", "Disable SSLv3.")
    elif r.outcome in ("timeout", "error"):
        res.add("tls.SSLv3", INCONCLUSIVE, f"SSLv3 probe got {r.describe()}")
    else:
        res.add("tls.SSLv3", PASS, "SSLv3 rejected" + (f" ({r.describe()})" if r.outcome != "hello" else
                                                      f" (server answered with 0x{r.version:04x})"))


def check_tls12_extensions(res, host, port):
    r = raw_tls(host, port, tls12_hello(host, compression=(1, 0), extra=[ext(EXT_HEARTBEAT, b"\x01")]))
    if r.outcome != "hello" or r.hrr or (r.version or 0) >= 0x0304 or (r.version or 0) < 0x0301:
        why = r.describe() if r.outcome != "hello" else f"server chose 0x{r.version or 0:04x}"
        res.add("tls.ext", SKIP, f"No TLS 1.0-1.2 handshake to inspect ({why}); compression, renegotiation, "
                "EMS and heartbeat checks apply to TLS 1.2 and below only")
        return r
    if r.compression == 1:
        res.add("tls.compression", FAIL, "TLS compression (DEFLATE) accepted: CRIME",
                "Disable TLS-level compression.")
    else:
        res.add("tls.compression", PASS, "TLS compression not accepted")
    if EXT_RENEG in r.extensions:
        res.add("tls.renegotiation", PASS, "Secure renegotiation supported (RFC 5746)")
    else:
        res.add("tls.renegotiation", WARN, "No renegotiation_info in ServerHello: secure renegotiation (RFC 5746) "
                "not supported; insecure if the server allows renegotiation at all", "Upgrade the TLS stack.")
    if EXT_EMS in r.extensions:
        res.add("tls.ems", PASS, "Extended Master Secret supported (RFC 7627)")
    else:
        res.add("tls.ems", WARN, "Extended Master Secret not supported (RFC 7627; required by NIST SP 800-52r2 "
                "for TLS 1.2)", "Enable EMS (default in current OpenSSL, BoringSSL, SChannel).")
    if EXT_HEARTBEAT in r.extensions:
        res.add("tls.heartbeat", INFO, "Heartbeat extension enabled (Heartbleed precondition; old TLS stack). "
                "Not tested for the bug", "Disable heartbeat; patch OpenSSL if older than 1.0.1g.")
    return r


# --------------------------------------------------------------------------
# T17 TLS 1.3 suites, fallback SCSV, TLS 1.2 server preference, GREASE
# --------------------------------------------------------------------------
TLS13_SUITE_NAMES = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
                     0x1303: "TLS_CHACHA20_POLY1305_SHA256", 0x1304: "TLS_AES_128_CCM_SHA256",
                     0x1305: "TLS_AES_128_CCM_8_SHA256"}
CIPHER_NAMES = {  # OpenSSL names of TLS12_SUITES
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02F: "ECDHE-RSA-AES128-GCM-SHA256",
    0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384", 0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
    0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305", 0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305",
    0xC009: "ECDHE-ECDSA-AES128-SHA", 0xC013: "ECDHE-RSA-AES128-SHA", 0xC00A: "ECDHE-ECDSA-AES256-SHA",
    0xC014: "ECDHE-RSA-AES256-SHA", 0xC023: "ECDHE-ECDSA-AES128-SHA256", 0xC027: "ECDHE-RSA-AES128-SHA256",
    0xC024: "ECDHE-ECDSA-AES256-SHA384", 0xC028: "ECDHE-RSA-AES256-SHA384",
    0x009E: "DHE-RSA-AES128-GCM-SHA256", 0x009F: "DHE-RSA-AES256-GCM-SHA384", 0xCCAA: "DHE-RSA-CHACHA20-POLY1305",
    0x0033: "DHE-RSA-AES128-SHA", 0x0039: "DHE-RSA-AES256-SHA", 0x0067: "DHE-RSA-AES128-SHA256",
    0x006B: "DHE-RSA-AES256-SHA256", 0x009C: "AES128-GCM-SHA256", 0x009D: "AES256-GCM-SHA384",
    0x002F: "AES128-SHA", 0x0035: "AES256-SHA", 0x003C: "AES128-SHA256", 0x003D: "AES256-SHA256",
    0x000A: "DES-CBC3-SHA", 0x0005: "RC4-SHA", 0x0004: "RC4-MD5",
}
FALLBACK_SCSV = 0x5600
GREASE = 0x0A0A  # RFC 8701 reserved value pattern 0x?A?A


def cipher_name(code: int | None) -> str:
    return CIPHER_NAMES.get(code, TLS13_SUITE_NAMES.get(code, f"0x{code or 0:04x}"))


def check_tls13_suites(res, host, port):
    accepted = []
    for code in TLS13_SUITES:
        r = raw_tls(host, port, tls13_hello(host, [0x001D, 0x0017, 0x0018], [], suites=[code]))
        if r.outcome == "alert" and r.alert == 70:
            res.add("tls13.suites", SKIP, "TLS 1.3 not supported; TLS 1.3 cipher suites not enumerated")
            return
        if r.outcome == "hello" and r.cipher == code:  # HRR or ServerHello names the suite
            accepted.append(code)
    res.facts["tls13_suites"] = [TLS13_SUITE_NAMES[c] for c in accepted]
    res.add("tls13.suites", INFO, "TLS 1.3 suites accepted: "
            + (", ".join(TLS13_SUITE_NAMES[c] for c in accepted) or "none"))
    if 0x1305 in accepted:
        res.add("tls13.ccm8", WARN, "TLS_AES_128_CCM_8_SHA256 accepted (64-bit tag; IANA Recommended=N)",
                "Disable CCM_8 suites.")


def check_fallback_scsv(res, host, port, supported):
    if not ({"TLSv1.2", "TLSv1.3"} & set(supported)):
        return
    r = raw_tls(host, port, client_hello(TLS12_SUITES + [FALLBACK_SCSV], [ext_sni(host)], version=0x0302))
    if r.outcome == "alert" and r.alert == 86:
        res.add("tls.fallback_scsv", PASS, "TLS_FALLBACK_SCSV honoured (downgraded hello refused)")
    elif r.outcome == "hello" and (r.version or 0) <= 0x0302:
        res.add("tls.fallback_scsv", INFO, f"TLS_FALLBACK_SCSV ignored: a downgraded hello negotiated 0x{r.version:04x}"
                " (protocol downgrade possible; no longer graded by SSL Labs)",
                "Disable TLS 1.0/1.1, or upgrade the TLS stack.")
    elif r.outcome in ("timeout", "error"):
        res.add("tls.fallback_scsv", INCONCLUSIVE, f"Fallback SCSV probe got {r.describe()}")
    else:
        res.add("tls.fallback_scsv", PASS, f"Downgraded hello refused ({r.describe()})")


def check_server_preference(res, host, port):
    first = raw_tls(host, port, tls12_hello(host, suites=TLS12_SUITES))
    last = raw_tls(host, port, tls12_hello(host, suites=TLS12_SUITES[::-1]))
    if not all(r.outcome == "hello" and r.version == 0x0303 for r in (first, last)):
        return
    a, b = cipher_name(first.cipher), cipher_name(last.cipher)
    if first.cipher == last.cipher:
        res.facts["server_preference"] = True
        res.add("tls.server_preference", PASS, f"Server enforces its TLS 1.2 cipher order (chose {a} both times)")
        return
    res.facts["server_preference"] = False
    st, why = classify_cipher(b)
    if st == PASS:
        res.add("tls.server_preference", INFO, f"Server follows the client's TLS 1.2 cipher order ({a} / {b}); "
                "fine while every accepted suite is strong")
    else:
        res.add("tls.server_preference", WARN, f"Server follows the client's TLS 1.2 cipher order and chose {b} "
                f"({why}) for a client that prefers it", "Enforce server cipher order, or remove weak suites.")


def check_grease(res, host, port):
    base = raw_tls(host, port, tls12_hello(host))
    if base.outcome != "hello":
        return
    hello = client_hello([GREASE] + TLS12_SUITES, [
        ext(0x1A1A), ext_sni(host), ext_groups([0x2A2A] + DEFAULT_GROUPS), ext(EXT_POINTS, b"\x01\x00"),
        ext(EXT_SIGALGS, _u16(_list16(SIG_ALGS))), ext(EXT_RENEG, b"\x00"), ext(EXT_EMS), ext(0x3A3A, b"\x00")])
    r = raw_tls(host, port, hello)
    if r.outcome == "hello":
        res.add("tls.grease", PASS, "Tolerates GREASE values (RFC 8701)")
    elif r.outcome in ("timeout", "error"):
        res.add("tls.grease", INCONCLUSIVE, f"GREASE probe got {r.describe()}")
    else:
        res.add("tls.grease", WARN, f"Rejects a hello with GREASE values ({r.describe()}) but accepts one without: "
                "breaks Chrome and other GREASE-sending clients", "Upgrade the TLS stack or middlebox.")


# --------------------------------------------------------------------------
# T14 session resumption and ticket lifetime
# --------------------------------------------------------------------------
def _resume(host, port, version):
    """(session from a first handshake, whether a second handshake resumed it)."""
    ctx = _legacy_ctx()
    ctx.minimum_version = ctx.maximum_version = version
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as s:
            if version == ssl.TLSVersion.TLSv1_3:  # tickets arrive after the handshake
                s.settimeout(1.0)
                try:
                    s.recv(1)
                except (OSError, ssl.SSLError):
                    pass
            sess = s.session
    if sess is None:
        return None, False
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host, session=sess) as s:
            return sess, s.session_reused


def analyze_resumption(res, label: str, sess, reused: bool):
    ticket = bool(sess is not None and sess.has_ticket)
    if reused:
        res.add(f"tls.resumption.{label}", INFO, f"{label} session resumption works "
                f"({'session ticket' if ticket else 'session ID'})")
    else:
        res.add(f"tls.resumption.{label}", INFO, f"{label} session not resumed"
                + (" (ticket issued but not accepted)" if ticket else ""))
    if ticket:
        hint = sess.ticket_lifetime_hint
        if hint > 86400:
            res.add(f"tls.ticket_lifetime.{label}", WARN, f"{label} ticket lifetime hint {hint / 3600:.0f} h "
                    "(over 24 h: a stolen ticket key decrypts more past traffic)",
                    "Limit ticket lifetime to 24 h or less and rotate ticket keys daily.")
        else:
            res.add(f"tls.ticket_lifetime.{label}", PASS, f"{label} ticket lifetime hint {hint / 3600:.1f} h")


def check_resumption(res, host, port, supported):
    for label, ver in (("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)):
        if label not in supported:
            continue
        try:
            sess, reused = _resume(host, port, ver)
        except (OSError, ssl.SSLError, ValueError) as e:
            res.add(f"tls.resumption.{label}", INCONCLUSIVE, f"{label} resumption probe failed: {e}")
            continue
        analyze_resumption(res, label, sess, reused)


# --------------------------------------------------------------------------
# T21 profile compliance summary (Mozilla profiles)
# --------------------------------------------------------------------------
_MOZ_CURVE = {"x25519": "X25519", "secp256r1": "prime256v1", "x448": "X448"}


def compliance_requirements(f: dict, cfg: dict) -> list[tuple[str, bool | None, str]]:
    """(requirement, met? (None = not evaluated), deviation detail)."""
    def subset(key, allowed, label):
        if key not in f:
            return (label, None, "")
        extra = sorted(set(f[key]) - set(allowed))
        return (label, not extra, ", ".join(extra))

    out = [subset("tls_versions", cfg["tls_versions"], "protocols"),
           subset("tls12_ciphers", cfg["ciphers"]["openssl"], "TLS 1.2 ciphers"),
           subset("tls13_suites", cfg["ciphersuites"], "TLS 1.3 suites")]
    if "groups" in f:
        named = [_MOZ_CURVE.get(g, g) for g in f["groups"]]
        extra = sorted(set(named) - set(cfg["tls_curves"]))
        out.append(("key exchange groups", not extra, ", ".join(extra)))
    else:
        out.append(("key exchange groups", None, ""))
    alg = f.get("cert_alg")
    out.append(("certificate type", None if alg is None else alg in cfg["certificate_types"], alg or ""))
    if alg == "ecdsa":
        c = _MOZ_CURVE.get(f.get("cert_curve", ""), f.get("cert_curve", ""))
        out.append(("certificate curve", c in cfg["certificate_curves"], c))
    if alg == "rsa" and cfg.get("rsa_key_size"):
        out.append(("RSA key size", f["cert_bits"] >= cfg["rsa_key_size"], f"{f['cert_bits']} bits"))
    sig = f.get("cert_sigalg")
    out.append(("certificate signature", None if sig is None else sig in cfg["certificate_signatures"], sig or ""))
    life = f.get("cert_lifetime_days")
    out.append(("certificate lifetime", None if life is None else life <= cfg["maximum_certificate_lifespan"],
                f"{life} days > {cfg['maximum_certificate_lifespan']}"))
    if "dhe_bits" in f and f["dhe_bits"]:
        need = cfg.get("dh_param_size")
        out.append(("DHE parameters", bool(need) and f["dhe_bits"] >= need,
                    f"DHE {f['dhe_bits']} bits" + ("" if need else " (profile allows no DHE)")))
    age = f.get("hsts_age")
    out.append(("HSTS max-age", None if age is None else age >= cfg["hsts_min_age"], f"{age}s < {cfg['hsts_min_age']}s"))
    if cfg.get("ocsp_staple"):
        out.append(("OCSP stapling", None, ""))
    return out


def check_compliance(res, profile):
    cfg = profile.guideline
    if not cfg:
        return
    reqs = compliance_requirements(res.facts, cfg)
    met = [r for r in reqs if r[1] is True]
    bad = [r for r in reqs if r[1] is False]
    unknown = [r[0] for r in reqs if r[1] is None]
    tail = f" Not evaluated: {', '.join(unknown)}." if unknown else ""
    if bad:
        res.add("profile.compliance", WARN, f"Deviates from {profile.name} on {len(bad)} of {len(met) + len(bad)} "
                "evaluated requirements: " + "; ".join(f"{n} ({d})" for n, _, d in bad) + "." + tail,
                "See the individual findings; or grade against a profile that matches the intended clients.")
    else:
        res.add("profile.compliance", PASS, f"Meets all {len(met)} evaluated {profile.name} requirements." + tail)


def check_protocols(res, host, port, profile=None):
    p = profile or BASELINE
    supported = []
    for name, ver, bad in TLS_VERSIONS:
        ctx = _legacy_ctx()
        try:
            ctx.minimum_version = ver
            ctx.maximum_version = ver
        except ValueError:
            res.add(f"tls.{name}", SKIP, "Local OpenSSL cannot offer this version")
            continue
        try:
            _handshake(host, port, ctx)
            ok = True
        except (ssl.SSLError, OSError):
            ok = False
        if ok:
            supported.append(name)
            if bad:
                res.add(f"tls.{name}", bad, f"{name} accepted",
                        "Disable TLS 1.0/1.1; allow only TLS 1.2 and 1.3.")
            elif name not in p.tls_versions:
                res.add(f"tls.{name}", WARN, f"{name} accepted; profile {p.name} allows only {', '.join(p.tls_versions)}",
                        f"Disable {name}, or grade against a profile that allows it.")
            else:
                res.add(f"tls.{name}", PASS, f"{name} supported")
        elif name == "TLSv1.3":
            res.add("tls.TLSv1.3", WARN, "TLS 1.3 not supported", "Enable TLS 1.3.")
        elif name == "TLSv1.2":
            res.add("tls.TLSv1.2", INFO, "TLS 1.2 not supported (fine if 1.3-only)")
        else:
            res.add(f"tls.{name}", PASS, f"{name} rejected")
    res.facts["tls_versions"] = list(supported)
    return supported


def classify_cipher(name: str) -> tuple[str, str]:
    """Return (status, reason) for a TLS 1.2-and-below OpenSSL cipher name."""
    if WEAK_CIPHER_RE.search(name):
        return FAIL, "weak/broken algorithm"
    if not (name.startswith("ECDHE") or name.startswith("DHE")):
        return WARN, "no forward secrecy (static RSA/ECDH key exchange)"
    if not ("GCM" in name or "CHACHA20" in name or "CCM" in name):
        return WARN, "CBC / non-AEAD mode"
    return PASS, "strong"


_OTHER_KX = re.compile(r"^(?:ECDHE|DHE|EDH|ADH|AECDH|PSK|RSA-PSK|DHE-PSK|ECDHE-PSK|SRP|GOST\d*|DH|ECDH)-")


def cipher_kx(name: str) -> str:
    """Key exchange of an OpenSSL TLS<=1.2 cipher name: rsa (static), static-dh, or other."""
    if re.match(r"^(?:DH|ECDH)-", name):
        return "static-dh"
    return "other" if _OTHER_KX.match(name) else "rsa"


def tag_cipher_preconditions(res, accepted):
    """T10: name known attack preconditions. Presence is not proof of exploitability."""
    rsa_kx = sorted(c for c in accepted if cipher_kx(c) == "rsa")
    static_dh = sorted(c for c in accepted if cipher_kx(c) == "static-dh")
    block64 = sorted(c for c in accepted if re.search(r"DES|IDEA|RC2", c))
    if rsa_kx:
        res.add("cipher.robot", INFO, f"RSA key exchange enabled (ROBOT precondition; not a test for the oracle): "
                f"{', '.join(rsa_kx)}", "Disable TLS_RSA_* suites; use ECDHE.")
    if static_dh:
        res.add("cipher.raccoon", INFO, f"Static (EC)DH key exchange enabled (Raccoon precondition): "
                f"{', '.join(static_dh)}", "Disable DH-*/ECDH-* suites; use ephemeral ECDHE.")
    if block64:
        res.add("cipher.sweet32", INFO, f"64-bit block ciphers enabled (Sweet32): {', '.join(block64)}",
                "Disable 3DES/DES/IDEA suites.")


def check_ciphers(res, host, port, supported, profile=None):
    p = profile or BASELINE
    versions = [v for v in ("TLSv1.2", "TLSv1.1", "TLSv1.0") if v in supported]
    if not versions:
        res.facts["tls12_ciphers"] = []
        res.add("cipher.enum", SKIP, "No TLS <=1.2 protocol accepted; nothing to enumerate")
        return
    accepted = set()
    vmap = {n: v for n, v, _ in TLS_VERSIONS}
    for vname in versions:
        for cipher in _client_ciphers_tls12():
            ctx = _probe_ctx()
            try:
                ctx.set_ciphers(cipher + ":@SECLEVEL=0")
                ctx.minimum_version = ctx.maximum_version = vmap[vname]
                _handshake(host, port, ctx)
                accepted.add(cipher)
            except (ssl.SSLError, OSError, ValueError):
                continue
    res.facts["tls12_ciphers"] = sorted(accepted)
    if not accepted:
        res.add("cipher.enum", INFO, "No TLS 1.2 ciphers negotiated from local cipher list")
        return
    groups: dict[tuple[str, str], list[str]] = {}
    for c in sorted(accepted):
        groups.setdefault(classify_cipher(c), []).append(c)
    ids = {"weak/broken algorithm": "weak", "no forward secrecy (static RSA/ECDH key exchange)": "no_fs",
           "CBC / non-AEAD mode": "cbc", "strong": "strong"}
    for (st, why), names in sorted(groups.items(), key=lambda kv: -SEVERITY_ORDER[kv[0][0]]):
        fix = "" if st == PASS else "Restrict to ECDHE with AES-GCM or ChaCha20-Poly1305."
        res.add(f"cipher.{ids[why]}", st, f"{len(names)} accepted, {why}: {', '.join(names)}", fix)
    tag_cipher_preconditions(res, accepted)
    if p.tls12_ciphers is not None:
        extra = sorted(c for c in accepted if c not in p.tls12_ciphers and classify_cipher(c)[0] == PASS)
        if extra:
            res.add("cipher.profile", WARN, f"{len(extra)} strong cipher(s) outside profile {p.name}: {', '.join(extra)}",
                    "Restrict TLS 1.2 ciphers to: " + (", ".join(sorted(p.tls12_ciphers)) or "none (TLS 1.3 only)"))


# --------------------------------------------------------------------------
# T8 DHE parameters (Logjam) and T9 named groups / post-quantum enumeration
# --------------------------------------------------------------------------
DHE_SUITES = [0x009E, 0x009F, 0xCCAA, 0x0033, 0x0039, 0x0067, 0x006B, 0x0045, 0x0088, 0x0016]
ECDHE_SUITES = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014, 0xC023, 0xC027]
HYBRID_GROUPS = [0x11EC, 0x11EB, 0x11ED]
PURE_MLKEM = [0x0200, 0x0201, 0x0202]
KYBER_DRAFT = 0x6399
CLASSICAL_GROUPS = [0x001D, 0x0017, 0x0018, 0x0019, 0x001E, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104]
TLS13_PROBE_GROUPS = CLASSICAL_GROUPS + PURE_MLKEM + HYBRID_GROUPS + [KYBER_DRAFT]
# RFC 8422 5.1.1 deprecates named curves 1-22; probe the ones still seen in the wild.
LEGACY_CURVES = {0x0013: "secp192r1", 0x0015: "secp224r1", 0x0016: "secp256k1", 0x0001: "sect163k1",
                 0x0006: "sect233k1"}


def group_name(g: int) -> str:
    return GROUP_NAMES.get(g, LEGACY_CURVES.get(g, f"0x{g:04x}"))


def _is_probable_prime(n: int, rounds: int = 16) -> bool:
    if n < 4:
        return n in (2, 3)
    for sp in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % sp == 0:
            return n == sp
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(rounds):
        a = 2 + int.from_bytes(os.urandom((n.bit_length() + 7) // 8 + 8), "big") % (n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _well_known_shape(p: int) -> bool:
    """RFC 2409/3526/7919 primes have their top and bottom 64 bits all set."""
    b, ones = p.bit_length(), (1 << 64) - 1
    return b > 128 and p >> (b - 64) == ones and p & ones == ones


def parse_dhe_ske(body: bytes) -> tuple[int, int] | None:
    """(p, g) from a DHE ServerKeyExchange body, or None."""
    try:
        lp = struct.unpack_from("!H", body)[0]
        pv = int.from_bytes(body[2:2 + lp], "big")
        lg = struct.unpack_from("!H", body, 2 + lp)[0]
        gv = int.from_bytes(body[4 + lp:4 + lp + lg], "big")
    except struct.error:
        return None
    return (pv, gv) if pv and lp == len(body[2:2 + lp]) else None


def _ske(r: RawHello) -> bytes | None:
    return next((b for t, b in r.messages if t == 12), None)


def check_dhe(res, host, port):
    r = raw_tls(host, port, tls12_hello(host, suites=DHE_SUITES, groups=[0x001D, 0x0017, 0x0018]))
    if r.outcome != "hello" or (r.version or 0) >= 0x0304:
        if r.outcome in ("timeout", "error"):
            res.add("tls.dhe", INCONCLUSIVE, f"DHE probe got {r.describe()}")
        else:
            res.facts["dhe_bits"] = 0
            res.add("tls.dhe", PASS, "DHE key exchange not accepted (ECDHE only)")
        return
    ske = _ske(r)
    params = parse_dhe_ske(ske) if ske else None
    if params is None:
        res.add("tls.dhe", INCONCLUSIVE, f"Server chose 0x{r.cipher:04x} but no readable DHE ServerKeyExchange")
        return
    pv, gv = params
    bits = pv.bit_length()
    res.facts["dhe_bits"] = bits
    known = _well_known_shape(pv)
    what = f"DHE group {bits} bits ({'well-known RFC 2409/3526/7919-style prime' if known else 'custom prime'})"
    if bits < 1024:
        res.add("tls.dhe", FAIL, f"{what}: breakable (Logjam)", "Use ffdhe2048+ (RFC 7919) or disable DHE.")
    elif bits < 2048:
        res.add("tls.dhe", WARN, f"{what}: under 2048 bits" + (
            "; a shared 1024-bit group is the Logjam precomputation target" if known and bits <= 1024 else ""),
            "Use ffdhe2048+ (RFC 7919) or disable DHE.")
    else:
        res.add("tls.dhe", PASS, what)
    if bits <= 8192:
        q = (pv - 1) // 2
        if not (_is_probable_prime(pv) and _is_probable_prime(q)):
            res.add("tls.dhe.prime", WARN, f"DHE prime ({bits} bits) is not a safe prime; small-subgroup attacks "
                    "are possible if keys are reused", "Use an RFC 7919 ffdhe group.")
        if not 1 < gv < pv - 1:
            res.add("tls.dhe.prime", FAIL, f"DHE generator g={gv} is degenerate", "Use an RFC 7919 ffdhe group.")


def _hrr_group(host, port, groups) -> tuple[int | None, RawHello]:
    r = raw_tls(host, port, tls13_hello(host, groups, []))
    ks = r.extensions.get(EXT_KEY_SHARE, b"")
    return (struct.unpack("!H", ks[:2])[0] if r.hrr and len(ks) >= 2 else None), r


def enumerate_tls13_groups(host, port) -> tuple[list[int] | None, str]:
    """Groups the server accepts in TLS 1.3, proven by a HelloRetryRequest naming each one."""
    accepted, failures = [], 0
    for g in TLS13_PROBE_GROUPS:
        sel, r = _hrr_group(host, port, [g])
        if sel == g:
            accepted.append(g)
        elif r.outcome == "alert" and r.alert == 70 and g == TLS13_PROBE_GROUPS[0]:
            return None, "TLS 1.3 not supported"
        elif r.outcome in ("timeout", "error", "not_tls"):
            failures += 1
    if failures and not accepted:
        return None, "TLS 1.3 group probes failed"
    return accepted, ""


def check_groups(res, host, port) -> list[int] | None:
    groups, why = enumerate_tls13_groups(host, port)
    if groups is None:
        res.add("tls.groups", SKIP, f"TLS 1.3 named groups not enumerated ({why})")
    else:
        res.facts["groups"] = [group_name(g) for g in groups]
        res.add("tls.groups", INFO, "TLS 1.3 groups accepted: " + (", ".join(map(group_name, groups)) or "none"))
        hybrid = [g for g in HYBRID_GROUPS if g in groups]
        if KYBER_DRAFT in groups:
            if hybrid:
                res.add("pq.kyber_draft", INFO, "Obsolete X25519Kyber768Draft00 (0x6399) still accepted alongside "
                        "standard hybrids", "Remove the pre-standard draft group.")
            else:
                res.add("pq.kyber_draft", WARN, "Only the obsolete X25519Kyber768Draft00 (0x6399) is accepted; "
                        "current clients no longer offer it", "Enable X25519MLKEM768 (0x11EC).")
        classical = [g for g in CLASSICAL_GROUPS if g in groups]
        if hybrid and classical:
            h, c = hybrid[0], classical[0]
            first, _ = _hrr_group(host, port, [c, h])
            second, _ = _hrr_group(host, port, [h, c])
            if first == h:
                pref = f"server prefers {group_name(h)} even when the client lists it second"
            elif second == h:
                pref = f"server follows the client's order between {group_name(h)} and {group_name(c)}"
            else:
                pref = f"server prefers classical {group_name(c)} even when the client prefers {group_name(h)}"
            res.add("pq.preference", INFO, pref[0].upper() + pref[1:])
    legacy = []
    for g, name in LEGACY_CURVES.items():
        # Alone first; then with P-256/384/521 after it, because a TLS 1.2 server with an ECDSA certificate
        # refuses a client that does not list the certificate's curve (RFC 8422). Only an SKE naming g counts.
        for offer in ([g], [g, 0x0017, 0x0018, 0x0019]):
            r = raw_tls(host, port, tls12_hello(host, suites=ECDHE_SUITES, groups=offer))
            ske = _ske(r) if r.outcome == "hello" else None
            if ske and len(ske) >= 3 and ske[0] == 3:
                if struct.unpack_from("!H", ske, 1)[0] == g:
                    legacy.append(name)
                break
    if legacy:
        res.add("tls.curves.legacy", WARN, f"Deprecated ECDHE curves accepted in TLS 1.2: {', '.join(legacy)} "
                "(RFC 8422)", "Allow only X25519, P-256 and P-384 (plus hybrids).")
    return groups


def openssl_supports_mlkem(binary="openssl") -> bool:
    path = shutil.which(binary)
    if not path:
        return False
    try:
        out = subprocess.run([path, "list", "-kem-algorithms"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return "ML-KEM" in out.upper() or "MLKEM" in out.upper()


def check_pq(res, host, port, openssl_bin="openssl", profile=None, groups=None):
    """Hybrid PQ key exchange: from the raw group enumeration when it ran, else via openssl s_client."""
    prof = profile or BASELINE
    if groups is not None:
        pq = [g for g in HYBRID_GROUPS + PURE_MLKEM if g in groups]
        if pq:
            res.add("pq.hybrid_kex", PASS, f"ML-KEM key exchange supported: {', '.join(map(group_name, pq))}")
        else:
            res.add("pq.hybrid_kex", prof.pq_missing, "Hybrid ML-KEM not supported in TLS 1.3. Recommended, not a "
                    "current vulnerability.", "Enable X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, recent "
                    "nginx/Caddy/CDNs) as part of PQ migration.")
        prof.apply_rules(res, "pq.hybrid_kex", hybrid=bool(pq))
        return
    if not openssl_supports_mlkem(openssl_bin):
        res.add("pq.hybrid_kex", SKIP, "OpenSSL 3.5+ with ML-KEM not found; hybrid PQ check skipped",
                "Install OpenSSL 3.5+ or pass --openssl /path/to/openssl.")
        return
    hp = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    cmd = [shutil.which(openssl_bin), "s_client", "-connect", hp, "-servername", host,
           "-groups", "X25519MLKEM768", "-tls1_3", "-brief"]
    try:
        p = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=15)
        out = p.stdout + p.stderr
    except (OSError, subprocess.SubprocessError) as e:
        res.add("pq.hybrid_kex", SKIP, f"openssl s_client failed: {e}")
        return
    m = re.search(r"(?:Negotiated TLS1\.3 group|Server Temp Key|group):\s*([\w-]+)", out, re.I)
    if m and "MLKEM" in m.group(1).upper():
        res.add("pq.hybrid_kex", PASS, f"Hybrid {m.group(1)} key exchange negotiated")
        prof.apply_rules(res, "pq.hybrid_kex", hybrid=True)
    else:
        got = m.group(1) if m else "handshake failed"
        res.add("pq.hybrid_kex", prof.pq_missing,
                f"Hybrid ML-KEM not negotiated ({got}). Recommended, not a current vulnerability.",
                "Enable X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, recent nginx/Caddy/CDNs) as part of PQ migration.")
        prof.apply_rules(res, "pq.hybrid_kex", hybrid=False)


def _http(host, port, path="/", tls=True, cafile=None, insecure=True, max_bytes=None):
    if tls:
        ctx = _probe_ctx(cafile, verify=not insecure)
        conn = http.client.HTTPSConnection(host, port, timeout=TIMEOUT, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
    try:
        # Accept-Encoding: gzip lets the BREACH check see whether the server compresses.
        conn.request("GET", path, headers={"User-Agent": f"crypto-audit/{TOOL_VERSION}", "Accept-Encoding": "gzip"})
        r = conn.getresponse()
        cap = max_bytes or MAX_BODY
        body = r.read(cap)
        if (r.headers.get("Content-Encoding") or "").lower() == "gzip":
            try:
                body = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(body, cap)
            except zlib.error:
                body = b""
        return r.status, r.headers, body
    finally:
        conn.close()


def parse_set_cookie(raw: str) -> tuple[str, str, dict[str, str]]:
    """Parse one Set-Cookie header value into (name, value, attrs).

    Unlike http.cookies.SimpleCookie this keeps every attribute, including
    unknown ones, and never drops the whole header on a parse error.
    Attribute names are lowercased; flag attributes (Secure, HttpOnly,
    Partitioned) map to "". Values keep their case. The first occurrence
    of a repeated attribute wins (RFC 6265 says the last does, but
    browsers disagree and a duplicate is itself worth flagging later).
    """
    pair, *parts = raw.split(";")
    name, sep, value = pair.partition("=")
    if not sep:  # "Set-Cookie: foo" = empty name, value "foo" (RFC 6265 5.2)
        name, value = "", name
    attrs: dict[str, str] = {}
    for part in parts:
        k, _, v = part.partition("=")
        k = k.strip().lower()
        if k:
            attrs.setdefault(k, v.strip())
    return name.strip(), value.strip(), attrs


def _hsts_directives(value: str) -> dict[str, str]:
    out = {}
    for part in value.split(";"):
        k, _, v = part.strip().partition("=")
        if k:
            out.setdefault(k.strip().lower(), v.strip().strip('"'))
    return out


def check_hsts_preload(res, hsts: str):
    """H13: hstspreload.org requirements that one response can show."""
    d = _hsts_directives(hsts)
    try:
        age = int(d.get("max-age", "0"))
    except ValueError:
        age = 0
    missing = [x for x, ok in (("max-age >= 31536000", age >= 31536000),
                               ("includeSubDomains", "includesubdomains" in d)) if not ok]
    if "preload" in d:
        if missing:
            res.add("http.hsts_preload", WARN, f"HSTS has 'preload' but is not eligible: missing {', '.join(missing)}",
                    "hstspreload.org rejects (and may drop) the domain until fixed.")
        else:
            res.add("http.hsts_preload", PASS, "HSTS meets the header requirements for preloading")
    # Without 'preload' the site has not asked to be preloaded: a choice, not a finding.


SESSION_COOKIE_RE = re.compile(r"sess|^sid$|auth|token|jwt|login|remember|^id$", re.I)
DEFAULT_SESSION_NAMES = {"phpsessid", "jsessionid", "asp.net_sessionid", "aspsessionid", "connect.sid",
                         "laravel_session", "cfid", "cftoken", "ci_session", "rack.session", "_session_id"}


def check_cookie_scope(res, name: str, value: str, attrs: dict[str, str]):
    """H2: prefix rules, SameSite and Domain scoping from the raw Set-Cookie attributes."""
    secure = "secure" in attrs
    if name.startswith("__Host-"):
        bad = [x for x, ok in (("Secure", secure), ("Path=/", attrs.get("path") == "/"),
                               ("no Domain", "domain" not in attrs)) if not ok]
        if bad:
            res.add(f"cookie.{name}.prefix", WARN, f"__Host- cookie breaks the prefix rules (needs {', '.join(bad)}); "
                    "browsers reject it", "Set Secure and Path=/, and drop Domain.")
    elif name.startswith("__Secure-") and not secure:
        res.add(f"cookie.{name}.prefix", WARN, "__Secure- cookie without Secure; browsers reject it", "Set Secure.")
    samesite = attrs.get("samesite")
    if samesite is not None and samesite.lower() == "none" and not secure:
        res.add(f"cookie.{name}.samesite", WARN, "SameSite=None without Secure; browsers reject the cookie",
                "Add Secure, or use SameSite=Lax.")
    base = re.sub(r"^__(?:Host|Secure)-", "", name)
    session = bool(SESSION_COOKIE_RE.search(base)) or base.lower() in DEFAULT_SESSION_NAMES
    if session and samesite is None:
        res.add(f"cookie.{name}.samesite", INFO, "Session-like cookie without SameSite (browser defaults differ)",
                "Set SameSite=Lax (or Strict).")
    if session and "domain" in attrs:
        res.add(f"cookie.{name}.domain", INFO, f"Session-like cookie scoped to Domain={attrs['domain']} "
                "(sent to every subdomain)", "Omit Domain, or use the __Host- prefix.")
    if name.lower() in DEFAULT_SESSION_NAMES:
        res.add(f"cookie.{name}.default_name", INFO, f"Default session cookie name {name} reveals the framework",
                "Rename it to something generic, e.g. 'id'.")


_WEAK_REFERRER = {"unsafe-url": WARN, "no-referrer-when-downgrade": INFO, "origin": INFO,
                  "origin-when-cross-origin": INFO}
_CSRF_FIELD_RE = re.compile(rb"""<input[^>]+name=["']?[^"'>]*(?:csrf|xsrf|token|nonce)""", re.I)


def check_header_hygiene(res, headers, body: bytes = b""):
    """H15: obsolete pinning headers, Referrer-Policy, BREACH precondition."""
    for h, why in (("Expect-CT", "Expect-CT is obsolete (CT is enforced by browsers)"),
                   ("Public-Key-Pins", "HTTP Public Key Pinning is obsolete and risks locking users out"),
                   ("Public-Key-Pins-Report-Only", "HTTP Public Key Pinning is obsolete")):
        if headers.get(h):
            res.add(f"http.header.{h.lower()}", INFO, f"{why}: {h} header present", f"Remove the {h} header.")
    rp = headers.get("Referrer-Policy")
    if rp:
        last = [x.strip().lower() for x in rp.split(",") if x.strip()][-1:]  # browsers use the last value they know
        if last and last[0] in _WEAK_REFERRER:
            res.add("http.referrer_policy", _WEAK_REFERRER[last[0]], f"Referrer-Policy: {rp} can leak URLs "
                    "(paths and query strings) to other sites", "Use strict-origin-when-cross-origin or stricter.")
    if (headers.get("Content-Encoding") or "").lower() in ("gzip", "br", "deflate") and _CSRF_FIELD_RE.search(body):
        res.add("http.breach", INFO, "Compressed HTTPS response contains a token-like form field "
                "(BREACH precondition, not a finding by itself)",
                "Mask per-request tokens (XOR with a random pad) or disable compression on such pages.")


# --------------------------------------------------------------------------
# H1 credentials over insecure channels (landing page only)
# --------------------------------------------------------------------------
class _PageParser(html.parser.HTMLParser):
    """Forms, URLs, scripts, subresources, password inputs and hidden fields of one HTML page."""
    _SUBRESOURCE = {"script": "src", "img": "src", "iframe": "src", "audio": "src", "video": "src",
                    "source": "src", "embed": "src", "object": "data", "track": "src"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self.urls: list[str] = []
        self.base: str | None = None
        self.scripts: list[dict] = []          # external scripts: src, integrity
        self.inline_js: list[str] = []
        self.subresources: list[tuple[str, str]] = []   # (tag, url)
        self.password_inputs: list[dict] = []
        self.hidden: dict[str, str] = {}
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "base" and a.get("href") and self.base is None:
            self.base = a["href"]
        if tag == "form":
            self.forms.append({"action": a.get("action", ""), "method": a.get("method", "").lower(), "password": False})
            if a.get("action"):
                self.urls.append(a["action"])
        elif tag == "input":
            t = a.get("type", "").lower()
            if t == "password":
                self.password_inputs.append(a)
                if self.forms:
                    self.forms[-1]["password"] = True
            elif t == "hidden" and a.get("name"):
                self.hidden.setdefault(a["name"], a.get("value", ""))
        for k in ("href", "src", "action", "formaction"):
            if tag != "form" and a.get(k):
                self.urls.append(a[k])
        if tag == "script":
            if a.get("src"):
                self.scripts.append({"src": a["src"], "integrity": a.get("integrity", "")})
            else:
                self._in_script = True
                self.inline_js.append("")
        attr = self._SUBRESOURCE.get(tag)
        if attr and a.get(attr):
            self.subresources.append((tag, a[attr]))
        if tag == "link" and a.get("href") and "stylesheet" in a.get("rel", "").lower():
            self.subresources.append(("link", a["href"]))

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script and self.inline_js:
            self.inline_js[-1] += data


SENSITIVE_PARAMS = {"password", "passwd", "pwd", "pass", "token", "access_token", "id_token", "refresh_token",
                    "reset", "reset_token", "otp", "api_key", "apikey", "secret", "client_secret", "session",
                    "sessionid", "sid", "jsessionid", "phpsessid", "auth"}


def _is_html(headers) -> bool:
    ct = (headers.get("Content-Type") or "text/html").lower()
    return "html" in ct


def parse_page(body: bytes) -> _PageParser:
    p = _PageParser()
    try:
        p.feed(body.decode("utf-8", "replace"))
        p.close()
    except Exception:  # malformed markup: keep what was parsed
        pass
    return p


def sensitive_url_params(url: str) -> list[str]:
    parts = urllib.parse.urlsplit(url)
    keys = [k.lower() for k, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)]
    keys += [seg.split("=", 1)[0].lower() for seg in parts.path.split(";")[1:]]  # ;jsessionid=...
    return sorted({k for k in keys if k in SENSITIVE_PARAMS})


def check_credentials(res, page_url: str, headers, body: bytes, over_http: bool = False):
    loc = headers.get("Location")
    urls = [loc] if loc else []
    page = parse_page(body) if body and _is_html(headers) else None
    if page:
        base = urllib.parse.urljoin(page_url, page.base or "")
        for f in page.forms:
            if not f["password"]:
                continue
            target = urllib.parse.urljoin(base, f["action"])
            if over_http:
                res.add("http.credentials.form", FAIL, f"Password form served over plain HTTP ({page_url})",
                        "Serve login pages only over HTTPS (redirect HTTP to HTTPS).")
            elif urllib.parse.urlsplit(target).scheme == "http":
                res.add("http.credentials.form", FAIL, f"Password form submits to plain HTTP: {target}",
                        "Use an https:// form action.")
            if f["method"] != "post":
                res.add("http.credentials.get", WARN, f"Password form uses {f['method'].upper() or 'GET (default)'}: "
                        "credentials end up in the URL, logs and history", "Use method=\"post\".")
        urls += [urllib.parse.urljoin(base, u) for u in page.urls]
    leaks = {}
    for u in urls:
        keys = sensitive_url_params(u)
        if keys:
            parts = urllib.parse.urlsplit(u)
            leaks.setdefault(f"{parts.scheme}://{parts.netloc}{parts.path.split(';')[0]}", set()).update(keys)
    if leaks:
        res.add("http.credentials.url", WARN, "Secret-looking parameters in URLs: "
                + "; ".join(f"{u} ({', '.join(sorted(k))})" for u, k in sorted(leaks.items())[:5]),
                "Send secrets in POST bodies or headers, never in URLs.")
    if over_http:
        auth = headers.get("WWW-Authenticate") or ""
        if auth.lower().startswith("basic"):
            res.add("http.credentials.basic", FAIL, "HTTP Basic authentication requested over plain HTTP "
                    "(password sent base64-encoded, effectively cleartext)", "Require HTTPS for authenticated paths.")


# --------------------------------------------------------------------------
# H3a JWT decode-only analysis (never verified, never forged)
# --------------------------------------------------------------------------
JWS_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
JWE_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
PII_CLAIMS = {"email", "phone", "phone_number", "address", "birthdate", "dob", "ssn", "national_id",
              "given_name", "family_name", "name", "passport", "tin"}
_SUSPICIOUS_KID = re.compile(r"\.\.|/|\\|'|\"|;|--|\s|\$\(|`|\|")


def _b64json(seg: str):
    try:
        v = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
        return v if isinstance(v, dict) else None
    except (ValueError, TypeError):
        return None


def find_jwts(sources: list[tuple[str, str]]) -> list[tuple[str, str]]:
    seen, out = set(), []
    for where, text in sources:
        for rx in (JWE_RE, JWS_RE):
            for m in rx.finditer(text or ""):
                t = m.group(0)
                if t not in seen and not any(t in s for s in seen):
                    seen.add(t)
                    out.append((t, where))
    return out


def analyze_jwt(res, token: str, where: str, now: dt.datetime):
    parts = token.split(".")
    header = _b64json(parts[0])
    if header is None:
        return
    label = f"JWT {redact(token)} in {where}"
    alg = str(header.get("alg", ""))
    if len(parts) == 5 or "enc" in header:
        res.add("jwt.found", INFO, f"{label}: JWE alg={alg} enc={header.get('enc')}")
        if alg == "RSA1_5":
            res.add("jwt.jwe", WARN, f"{label}: RSA1_5 key encryption (padding-oracle prone, RFC 8725 3.2)",
                    "Use RSA-OAEP-256 or ECDH-ES.")
        if "zip" in header:
            res.add("jwt.jwe", WARN, f"{label}: compression before encryption (zip) can leak plaintext (RFC 8725 3.6)",
                    "Drop the zip header.")
        return
    payload = _b64json(parts[1]) or {}
    res.add("jwt.found", INFO, f"{label}: alg={alg or '?'}, claims {sorted(payload)[:12]}")
    if alg.lower() == "none":
        res.add("jwt.alg_none", FAIL, f"{label}: alg=none (unsigned token)",
                "Reject unsigned tokens; pin the expected algorithm in the verifier.")
    elif alg.upper().startswith("HS"):
        res.add("jwt.alg", INFO, f"{label}: symmetric {alg}; safe only if verifiers never accept an asymmetric "
                "key for it (algorithm confusion)", "Pin the algorithm per key in the verifier.")
    keyed = [h for h in ("jku", "x5u", "jwk") if h in header]
    if keyed:
        res.add("jwt.key_header", WARN, f"{label}: key-carrying header(s) {keyed}; verifiers must never fetch or "
                "trust keys named by the token", "Remove them; resolve keys server-side.")
    kid = header.get("kid")
    if isinstance(kid, str) and _SUSPICIOUS_KID.search(kid):
        res.add("jwt.kid", WARN, f"{label}: kid contains path or query characters ({kid[:40]!r}); "
                "kid injection risk if used in file or DB lookups", "Treat kid as an opaque, allowlisted id.")
    exp, iat = payload.get("exp"), payload.get("iat")
    if not isinstance(exp, (int, float)):
        res.add("jwt.exp", WARN, f"{label}: no exp claim (token never expires)", "Issue short-lived tokens with exp.")
    else:
        start = iat if isinstance(iat, (int, float)) else now.timestamp()
        life = exp - start
        if life > 86400:
            res.add("jwt.lifetime", INFO, f"{label}: lifetime {life / 3600:.0f} h", "Prefer access tokens of an hour "
                    "or less with refresh.")
    if "aud" not in payload:
        res.add("jwt.aud", INFO, f"{label}: no aud claim (token not bound to an audience)", "Set and check aud.")
    pii = sorted(k for k in payload if k.lower() in PII_CLAIMS)
    if pii:
        res.add("jwt.pii", INFO, f"{label}: personal data in a readable payload: {pii}",
                "JWT payloads are only base64; keep personal data out or use JWE.")
    if where.startswith(("URL", "Location")):
        res.add("jwt.in_url", WARN, f"{label}: token in a URL (logged by servers, proxies and browsers)",
                "Send tokens in headers or cookies.")


def check_jwts(res, headers, body: bytes, page_urls: list[str], now: dt.datetime):
    sources = [(f"cookie {parse_set_cookie(c)[0]}", parse_set_cookie(c)[1]) for c in headers.get_all("Set-Cookie") or []]
    if headers.get("Location"):
        sources.append(("Location header", headers["Location"]))
    sources += [("URL in page", u) for u in page_urls]
    sources.append(("response body", body.decode("utf-8", "replace") if body else ""))
    for token, where in find_jwts(sources):
        analyze_jwt(res, token, where, now)


# --------------------------------------------------------------------------
# H4 OIDC discovery and JWKS (two GETs, same origin only)
# --------------------------------------------------------------------------
OIDC_PATH = "/.well-known/openid-configuration"
JWK_PRIVATE = ("d", "p", "q", "dp", "dq", "qi", "k")


def _b64int_bits(v) -> int:
    try:
        return int.from_bytes(base64.urlsafe_b64decode(v + "=" * (-len(v) % 4)), "big").bit_length()
    except (ValueError, TypeError):
        return 0


def analyze_oidc(res, conf: dict):
    for field in ("id_token_signing_alg_values_supported", "userinfo_signing_alg_values_supported"):
        if "none" in [str(a).lower() for a in conf.get(field) or []]:
            res.add("oidc.alg_none", FAIL, f"Discovery advertises alg 'none' in {field}",
                    "Remove 'none'; sign ID tokens (RS256/ES256).")
    weak = sorted(f for f, v in conf.items() if f.endswith("encryption_alg_values_supported")
                  and isinstance(v, list) and "RSA1_5" in v)
    if weak:
        res.add("oidc.rsa1_5", WARN, f"Discovery advertises RSA1_5 key encryption in {', '.join(weak)}",
                "Use RSA-OAEP-256 or ECDH-ES.")
    if not weak and not any(f.check == "oidc.alg_none" for f in res.findings):
        res.add("oidc.discovery", PASS, f"OIDC discovery found (issuer {conf.get('issuer', '?')}); "
                "no 'none' or RSA1_5 algorithms advertised")


def analyze_jwks(res, jwks: dict, where: str):
    keys = [k for k in jwks.get("keys") or [] if isinstance(k, dict)]
    leaked = [(k.get("kid", f"#{i}"), sorted(m for m in JWK_PRIVATE if m in k)) for i, k in enumerate(keys)]
    leaked = [(kid, m) for kid, m in leaked if m]
    if leaked:
        res.add("oidc.jwks_private", FAIL, f"JWKS at {where} publishes private key material: "
                + "; ".join(f"kid {kid}: {', '.join(m)}" for kid, m in leaked),
                "Remove the private members now and rotate these keys: anyone can forge tokens with them.")
    small = [(k.get("kid", f"#{i}"), _b64int_bits(k.get("n", ""))) for i, k in enumerate(keys) if k.get("kty") == "RSA"]
    small = [(kid, b) for kid, b in small if 0 < b < 2048]
    if small:
        res.add("oidc.jwks_rsa", FAIL, "JWKS RSA keys under 2048 bits: "
                + ", ".join(f"kid {kid} ({b} bits)" for kid, b in small), "Rotate to RSA 2048+ or EC P-256.")
    kids = [k["kid"] for k in keys if "kid" in k]
    dups = sorted({k for k in kids if kids.count(k) > 1}, key=str)
    if dups:
        res.add("oidc.jwks_kid", WARN, f"Duplicate kid values in JWKS: {', '.join(map(str, dups))} "
                "(verifiers may pick the wrong key)", "Give every key a unique kid.")
    if keys and not (leaked or small or dups):
        res.add("oidc.jwks", PASS, f"JWKS: {len(keys)} public key(s), no private members, RSA >= 2048 bits")


def _json_get(host, port, path, cafile):
    st, h, body = _http(host, port, path, cafile=cafile, insecure=True)
    if st != 200:
        return None
    try:
        v = json.loads(body)
    except ValueError:
        return None
    return v if isinstance(v, dict) else None


def check_oidc(res, host, port, cafile):
    try:
        conf = _json_get(host, port, OIDC_PATH, cafile)
    except Exception:
        return
    if conf is None:
        return  # no OIDC provider here: not a finding
    analyze_oidc(res, conf)
    uri = conf.get("jwks_uri")
    if not isinstance(uri, str):
        return
    u = urllib.parse.urlsplit(uri)
    if u.scheme != "https" or (u.hostname or "").lower() != host.lower() or (u.port or 443) != port:
        res.add("oidc.jwks", INFO, f"jwks_uri {uri} is on another origin; not fetched (only the target is contacted)",
                "Audit that host separately if it is in scope.")
        return
    try:
        jwks = _json_get(host, port, (u.path or "/") + (f"?{u.query}" if u.query else ""), cafile)
    except Exception as e:
        res.add("oidc.jwks", INCONCLUSIVE, f"Could not fetch jwks_uri {uri}: {e}")
        return
    if jwks is None:
        res.add("oidc.jwks", INCONCLUSIVE, f"jwks_uri {uri} did not return a JSON object")
    else:
        analyze_jwks(res, jwks, uri)


# --------------------------------------------------------------------------
# D13 security.txt (RFC 9116) and D12 HSTS preload list status (opt-in, third-party API)
# --------------------------------------------------------------------------
def parse_security_txt(text: str) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        fields.setdefault(k.strip().lower(), []).append(v.strip())
    return fields


def check_security_txt(res, host, port, cafile, now: dt.datetime):
    try:
        status, headers, body = _http(host, port, "/.well-known/security.txt", cafile=cafile, insecure=True)
    except Exception:
        return
    text = body.decode("utf-8", "replace") if body else ""
    ctype = (headers.get("Content-Type") or "").lower()
    if status != 200 or "html" in ctype or "contact:" not in text.lower():
        res.add("http.security_txt", INFO, "No /.well-known/security.txt (RFC 9116): researchers have no published "
                "way to report vulnerabilities", "Publish one with Contact: and Expires: fields.")
        return
    f = parse_security_txt(text)
    expires = f.get("expires", [])
    if len(expires) != 1:
        res.add("http.security_txt", WARN, f"security.txt needs exactly one Expires field (found {len(expires)})",
                "Add a single Expires: field less than a year ahead.")
        return
    try:
        exp = dt.datetime.fromisoformat(expires[0].replace("Z", "+00:00"))
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        res.add("http.security_txt", WARN, f"security.txt Expires is not an RFC 3339 date: {expires[0]}",
                "Use e.g. Expires: 2027-06-30T23:00:00.000Z")
        return
    if exp < now:
        res.add("http.security_txt", WARN, f"security.txt expired on {exp:%Y-%m-%d}: treat its contacts as stale",
                "Review the contacts and set a new Expires date.")
    elif exp - now > dt.timedelta(days=366):
        res.add("http.security_txt", INFO, f"security.txt Expires {exp:%Y-%m-%d} is more than a year ahead "
                "(RFC 9116: SHOULD be less than a year)", "Use a shorter Expires and review it yearly.")
    else:
        res.add("http.security_txt", PASS, f"security.txt: Contact {', '.join(f['contact'][:3])}; "
                f"expires {exp:%Y-%m-%d}")


HSTS_PRELOAD_API = "https://hstspreload.org/api/v2/status?domain="


def hstspreload_status(domain: str) -> dict:
    """Query hstspreload.org (undocumented v2 API; fields seen: name, status, bulk, preloadedDomain)."""
    import urllib.request
    req = urllib.request.Request(HSTS_PRELOAD_API + urllib.parse.quote(domain),
                                 headers={"User-Agent": f"crypto-audit/{TOOL_VERSION}"})
    with urllib.request.urlopen(req, timeout=TIMEOUT, context=ssl.create_default_context()) as r:
        return json.loads(r.read(65536))


def check_hsts_preload_list(res, host: str, hsts: str | None):
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    try:
        st = hstspreload_status(host)
        status = str(st.get("status", "unknown"))
    except Exception as e:
        res.add("http.hsts_preload_list", INCONCLUSIVE, f"hstspreload.org status lookup failed: {e}")
        return
    via = st.get("preloadedDomain") or ""
    d = _hsts_directives(hsts or "")
    try:
        age = int(d.get("max-age", "0"))
    except ValueError:
        age = 0
    if status == "preloaded":
        where = f" (via {via})" if via and via != host else ""
        res.add("http.hsts_preload_list", PASS, f"{host} is on the HSTS preload list{where}")
        if not via or via == host:
            missing = [x for x, ok in (("preload", "preload" in d), ("includeSubDomains", "includesubdomains" in d),
                                       ("max-age >= 31536000", age >= 31536000)) if not ok]
            if missing:
                res.add("http.hsts_preload_list.header", WARN, f"Preloaded, but the header now lacks "
                        f"{', '.join(missing)}: the domain may be dropped from the list at the next scan",
                        "Keep 'max-age=63072000; includeSubDomains; preload'.")
    elif status == "pending":
        res.add("http.hsts_preload_list", INFO, f"{host} is submitted and pending inclusion in the preload list")
    else:
        res.add("http.hsts_preload_list", INFO, f"{host} is not on the HSTS preload list (status {status})"
                + (": the header asks for preload, submit it at hstspreload.org" if "preload" in d else ""))


# --------------------------------------------------------------------------
# Phase 4 page assets: H10 mixed content/SRI, H11 Cache-Control, H12 hashes/ViewState,
# H14 password fields, H6 secrets, H7 client-side crypto, H8 source maps, H3b JWTs in JS
# --------------------------------------------------------------------------
MAX_SCRIPTS = 15
MAX_SCRIPT_BYTES = 5 * 1024 * 1024
# (id, status, regex, label). Prefix rules: the provider format itself identifies the secret.
WEB_SECRET_RULES = [
    ("aws_key", FAIL, re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "AWS access key ID"),
    ("stripe_secret", FAIL, re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b"), "Stripe secret/restricted key"),
    ("github_token", FAIL, re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"), "GitHub token"),
    ("slack_token", FAIL, re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), "Slack token"),
    ("slack_webhook", FAIL, re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+"),
     "Slack incoming webhook"),
    ("openai_key", FAIL, re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}"),
     "OpenAI API key"),
    ("anthropic_key", FAIL, re.compile(r"\bsk-ant-[a-z]+\d*-[A-Za-z0-9_-]{20,}"), "Anthropic API key"),
    ("private_key", FAIL, re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"), "Private key"),
    ("google_api_key", INFO, re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "Google API key (meant for browsers; "
     "check its API and referrer restrictions)"),
    ("stripe_publishable", INFO, re.compile(r"\bpk_live_[0-9A-Za-z]{20,}\b"), "Stripe publishable key (public by design)"),
    ("sentry_dsn", INFO, re.compile(r"https://[0-9a-f]{32}@[a-z0-9.-]*sentry\.io/\d+"), "Sentry DSN (public by design)"),
]
_GENERIC_SECRET = re.compile(r"""(?i)(?:api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|"""
                             r"""private[_-]?key|password|passwd)["']?\s*[:=]\s*["']([^"'\s]{16,128})["']""")
_STOPWORDS = re.compile(r"(?i)example|placeholder|your[_-]|xxxx|changeme|undefined|null|true|false|\$\{|process\.env|"
                        r"password|secret|token|<|>|\*{3}")
CLIENT_CRYPTO_RULES = [
    ("cryptojs_literal_key", WARN, re.compile(r"CryptoJS\.(?:AES|DES|TripleDES|RC4|Rabbit)\.(?:en|de)crypt\(\s*[^,()]{1,200},"
                                               r"\s*['\"][^'\"]{4,}['\"]"),
     "CryptoJS call with a literal key: every visitor has the key (CWE-321)"),
    ("cryptojs_weak_cipher", WARN, re.compile(r"CryptoJS\.(?:DES|TripleDES|RC4|RC4Drop)\.(?:en|de)crypt\("),
     "CryptoJS DES/3DES/RC4 (broken or legacy cipher)"),
    ("cryptojs_ecb", WARN, re.compile(r"mode\s*:\s*CryptoJS\.mode\.ECB"), "CryptoJS ECB mode (CWE-327)"),
    ("cryptojs_literal_iv", WARN, re.compile(r"iv\s*:\s*CryptoJS\.enc\.(?:Utf8|Hex|Base64|Latin1)\.parse\(\s*['\"]"),
     "Literal (fixed) IV"),
    ("webcrypto_literal_key", WARN, re.compile(r"(?:crypto\.)?subtle\.importKey\(\s*['\"]raw['\"]\s*,\s*(?:new\s+TextEncoder\(\)"
                                                r"\.encode\(\s*['\"]|Uint8Array\.from\(\s*\[|new\s+Uint8Array\(\s*\[)"),
     "WebCrypto importKey with a literal raw key (CWE-321)"),
    ("weak_hash_password", INFO, re.compile(r"(?i)CryptoJS\.(?:MD5|SHA1)\([^)]{0,60}(?:pass|pwd)"),
     "MD5/SHA-1 over a password in the browser"),
    ("math_random_token", INFO, re.compile(r"(?i)(?:token|nonce|otp|secret|salt|csrf|session|key)\w*\s*[:=][^;\n]{0,80}"
                                           r"Math\.random\(\)|Math\.random\(\)[^;\n]{0,80}(?:token|nonce|otp|secret|salt|csrf)"),
     "Math.random() used near a token/nonce/secret (not cryptographically secure, CWE-338)"),
]


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    from collections import Counter
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def scan_secrets(text: str) -> list[tuple[str, str, str, str]]:
    """[(rule id, status, label, redacted value)] for one text blob; values never leave unredacted."""
    out, seen = [], set()
    for rid, st, rx, label in WEB_SECRET_RULES:
        for m in rx.finditer(text):
            v = m.group(0)
            if v not in seen:
                seen.add(v)
                out.append((rid, st, label, redact(v)))
    for m in _GENERIC_SECRET.finditer(text):
        v = m.group(1)
        if v in seen or _STOPWORDS.search(v) or _shannon(v) < 3.5 or re.fullmatch(r"[a-z]+|[A-Z_]+|[\d.]+", v):
            continue
        seen.add(v)
        out.append(("generic_secret", WARN, "Secret-like value assigned to a key/secret/password name", redact(v)))
    return out


def scan_client_crypto(text: str) -> list[tuple[str, str, str, str]]:
    out = []
    for rid, st, rx, label in CLIENT_CRYPTO_RULES:
        m = rx.search(text)
        if m:
            snippet = re.sub(r"(['\"])[^'\"]{4,}\1", r"\1…\1", m.group(0))[:120]  # literals masked
            out.append((rid, st, label, snippet))
    return out


def _first_party(site_host: str, url_host: str) -> bool:
    site, h = site_host.lower(), (url_host or "").lower()
    bases = {site} | ({site[4:]} if site.startswith("www.") else set())
    return any(h == b or h.endswith("." + b) for b in bases)


def fetch_url(url: str, cafile=None, max_bytes=MAX_BODY):
    u = urllib.parse.urlsplit(url)
    tls = u.scheme == "https"
    return _http(u.hostname, u.port or (443 if tls else 80), (u.path or "/") + (f"?{u.query}" if u.query else ""),
                 tls=tls, cafile=cafile, insecure=True, max_bytes=max_bytes)


def check_mixed_content_sri(res, page: _PageParser, base: str, site_host: str):
    active, passive, no_sri = set(), set(), set()
    for tag, raw in page.subresources:
        url = urllib.parse.urljoin(base, raw)
        if urllib.parse.urlsplit(url).scheme == "http":
            (active if tag in ("script", "iframe", "link", "object", "embed") else passive).add(url)
    for sc in page.scripts:
        url = urllib.parse.urljoin(base, sc["src"])
        u = urllib.parse.urlsplit(url)
        if u.scheme in ("http", "https") and not _first_party(site_host, u.hostname) and not sc["integrity"]:
            no_sri.add(u.hostname)
    if active:
        res.add("http.mixed_content", WARN, f"Active mixed content (blocked by browsers, so the page breaks; "
                f"exposed to tampering in old clients): {', '.join(sorted(active)[:5])}", "Load every script, frame "
                "and stylesheet over https.")
    if passive:
        res.add("http.mixed_content.passive", INFO, f"Passive mixed content (images/media over http): "
                f"{', '.join(sorted(passive)[:5])}", "Use https URLs.")
    if no_sri:
        res.add("http.sri", INFO, f"Third-party scripts without Subresource Integrity from: {', '.join(sorted(no_sri))}",
                "Add integrity= hashes to pinned third-party scripts (not possible for self-updating ones).")


def check_cache_control(res, headers):
    cookies = [parse_set_cookie(c)[0] for c in headers.get_all("Set-Cookie") or []]
    session = [c for c in cookies if SESSION_COOKIE_RE.search(re.sub(r"^__(?:Host|Secure)-", "", c))
               or c.lower() in DEFAULT_SESSION_NAMES]
    if not session:
        return
    cc = (headers.get("Cache-Control") or "").lower()
    if "no-store" in cc:
        return
    m = re.search(r"(?:s-maxage|max-age)\s*=\s*(\d+)", cc)
    cacheable = "public" in cc or "s-maxage" in cc or (m and int(m.group(1)) > 0 and "private" not in cc)
    if cacheable:
        res.add("http.cache_control", WARN, f"Response setting session cookie(s) {', '.join(session)} is marked "
                f"cacheable (Cache-Control: {cc}): shared caches may store it and hand the cookie to other users",
                "Send Cache-Control: no-store on responses that set or need session cookies.")
    else:
        res.add("http.cache_control", INFO, f"Response setting session cookie(s) {', '.join(session)} lacks "
                f"Cache-Control: no-store ({cc or 'header missing'})", "Add Cache-Control: no-store.")


_BCRYPT = re.compile(rb"\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}")
_ARGON2 = re.compile(rb"\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+")
_HEX_NEAR_PASSWORD = re.compile(rb"(?i)pass(?:word|wd)?[\"'\s:=_a-z]{0,30}[\"']?([0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})\b")


def check_hash_disclosure(res, body: bytes, page: _PageParser | None):
    for rx, name in ((_BCRYPT, "bcrypt"), (_ARGON2, "Argon2")):
        m = rx.search(body)
        if m:
            res.add("http.hash_disclosure", WARN, f"{name} password hash in the response: {redact(m.group(0))}",
                    "Never send password hashes to clients.")
    m = _HEX_NEAR_PASSWORD.search(body)
    if m:
        res.add("http.hash_disclosure.hex", INFO, f"Hex digest next to a password field name: {redact(m.group(1))} "
                "(may be a hash of a password)", "Check what this value is; never send password hashes to clients.")
    vs = (page.hidden.get("__VIEWSTATE") if page else None)
    if vs:
        try:
            raw = base64.b64decode(vs + "=" * (-len(vs) % 4))
        except ValueError:
            raw = b""
        if raw[:2] == b"\xff\x01":
            res.add("http.viewstate", INFO, f"ASP.NET __VIEWSTATE is not encrypted ({len(raw)} bytes readable by "
                    "anyone)", "Avoid sensitive data in ViewState, or set viewStateEncryptionMode=Always.")


def check_password_fields(res, page: _PageParser):
    for a in page.password_inputs:
        name = a.get("name") or a.get("id") or "password"
        ml = a.get("maxlength", "")
        if ml.isdigit() and int(ml) < 64:
            res.add(f"http.password_field.{name}", WARN, f"Password field '{name}' has maxlength={ml}: NIST SP "
                    "800-63B asks verifiers to accept at least 64 characters"
                    + ("; a limit this low hints at a fixed-width (possibly plaintext) column" if int(ml) <= 16 else ""),
                    "Allow at least 64 characters (hash server-side; length is irrelevant to storage).")
        blocked = [x for x in ("onpaste", "oncopy") if re.search(r"return\s+false|preventDefault", a.get(x, ""))]
        if a.get("autocomplete", "").lower() == "off" or blocked:
            res.add(f"http.password_field.{name}.managers", INFO, f"Password field '{name}' blocks "
                    + ("paste" if blocked else "autofill (autocomplete=off)")
                    + ": NIST SP 800-63B asks verifiers to allow password managers and paste",
                    "Remove the paste block / autocomplete=off.")


def check_page_assets(res, host, port, page_url, headers, body, cafile, now):
    """Fetch first-party scripts (capped) and their source maps; scan page, scripts and maps."""
    if not body or not _is_html(headers):
        return
    page = parse_page(body)
    base = urllib.parse.urljoin(page_url, page.base or "")
    check_mixed_content_sri(res, page, base, host)
    check_cache_control(res, headers)
    check_hash_disclosure(res, body, page)
    check_password_fields(res, page)
    blobs = [("page (inline scripts)", "\n".join(page.inline_js))]
    fetched = 0
    for sc in page.scripts:
        url = urllib.parse.urljoin(base, sc["src"])
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https") or not _first_party(host, u.hostname) or fetched >= MAX_SCRIPTS:
            continue
        fetched += 1
        try:
            st, h, js = fetch_url(url, cafile, MAX_SCRIPT_BYTES)
        except Exception:
            continue
        if st != 200 or not js:
            continue
        text = js.decode("utf-8", "replace")
        blobs.append((f"script {url}", text))
        m = re.search(r"//[#@]\s*sourceMappingURL=(\S+)\s*$", text[-4096:], re.M)
        map_ref = h.get("SourceMap") or h.get("X-SourceMap") or (m.group(1) if m else None)
        if map_ref and map_ref.startswith("data:"):
            continue
        map_url = urllib.parse.urljoin(url, map_ref) if map_ref else url.split("?")[0] + ".map"
        if not _first_party(host, urllib.parse.urlsplit(map_url).hostname):
            continue
        try:
            mst, _, mbody = fetch_url(map_url, cafile, MAX_SCRIPT_BYTES)
            smap = json.loads(mbody) if mst == 200 else None
        except Exception:
            smap = None
        if isinstance(smap, dict) and isinstance(smap.get("sources"), list):
            contents = [c for c in smap.get("sourcesContent") or [] if isinstance(c, str)]
            res.add("http.sourcemap", WARN if contents else INFO, f"Source map exposed: {map_url} "
                    f"({len(smap['sources'])} source files{', with full source code' if contents else ''})",
                    "Do not deploy .map files publicly (or restrict them to internal users).")
            blobs.append((f"source map {map_url}", "\n".join(contents)))
    for where, text in blobs:
        for rid, st, label, value in scan_secrets(text):
            res.add(f"http.js_secret.{rid}", st, f"{label} in {where}: {value}",
                    "Remove it from client code and rotate it; client-side code is public."
                    if st != INFO else "Confirm it is restricted to its intended use.")
        for rid, st, label, snippet in scan_client_crypto(text):
            res.add(f"http.client_crypto.{rid}", st, f"{label} in {where}: {snippet}",
                    "Do encryption with secrets on the server; use crypto.getRandomValues for tokens.")
        if not where.startswith("page"):
            for token, w in find_jwts([(where, text)]):
                analyze_jwt(res, token, w, now)
    if fetched:
        res.add("http.js_scan", INFO, f"Scanned the page, {fetched} first-party script(s) and their source maps")


def check_http(res, host, port, http_port, cafile, insecure, profile=None):
    p = profile or BASELINE
    try:
        status, headers, body = _http(host, port, cafile=cafile, insecure=True)
    except Exception as e:
        res.add("http.fetch", INCONCLUSIVE, f"HTTPS request failed, HTTP headers and cookies not checked: {e}",
                "Re-run when the site responds; check WAF/rate limits.")
        return
    hsts = headers.get("Strict-Transport-Security")
    m = re.search(r"max-age=\"?(\d+)", hsts or "")
    res.facts["hsts_age"] = int(m.group(1)) if m else 0
    res.facts["hsts"] = hsts or ""
    if not hsts:
        res.add("http.hsts", WARN, "No Strict-Transport-Security header",
                "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.")
    else:
        m = re.search(r"max-age=(\d+)", hsts)
        age = int(m.group(1)) if m else 0
        if age < p.hsts_min_age:
            res.add("http.hsts", WARN, f"HSTS max-age too short ({age}s)",
                    f"Use max-age >= {p.hsts_min_age} ({p.hsts_min_age // 86400} days).")
        else:
            res.add("http.hsts", PASS, f"HSTS: {hsts}")
        check_hsts_preload(res, hsts)

    for raw in headers.get_all("Set-Cookie") or []:
        check_cookie_scope(res, *parse_set_cookie(raw))
        name, _value, attrs = parse_set_cookie(raw)
        missing = [f for f in ("secure", "httponly") if f not in attrs]
        if "secure" in missing:
            res.add(f"cookie.{name}", FAIL, "Cookie missing Secure flag", "Set the Secure attribute.",
                    refs=["CWE-614"])
        elif missing:
            res.add(f"cookie.{name}", WARN, "Cookie missing HttpOnly flag",
                    "Set HttpOnly unless JavaScript must read it.", refs=["CWE-1004"])
        else:
            res.add(f"cookie.{name}", PASS, "Secure and HttpOnly set")
    check_header_hygiene(res, headers, body)
    page_url = f"https://{f'[{host}]' if ':' in host else host}:{port}/"
    check_credentials(res, page_url, headers, body)
    page_urls = parse_page(body).urls if body and _is_html(headers) else []
    check_jwts(res, headers, body, page_urls, p.now)
    check_page_assets(res, host, port, page_url, headers, body, cafile, p.now)
    check_oidc(res, host, port, cafile)
    check_security_txt(res, host, port, cafile, p.now)

    if http_port == 0:
        return
    try:
        st, h, plain_body = _http(host, http_port, tls=False)
    except Exception:
        res.add("http.redirect", PASS, f"Plain HTTP port {http_port} not reachable")
        return
    loc = h.get("Location", "")
    check_credentials(res, f"http://{f'[{host}]' if ':' in host else host}:{http_port}/", h, plain_body, over_http=True)
    if st in (301, 302, 307, 308) and loc.lower().startswith("https://"):
        res.add("http.redirect", PASS, f"HTTP redirects to HTTPS ({st})")
    else:
        res.add("http.redirect", FAIL, f"HTTP on port {http_port} served status {st} without HTTPS redirect",
                "Redirect all plain-HTTP requests to HTTPS (301/308).")


def parse_hostport(spec: str, default=443) -> tuple[str, int]:
    """'host', 'host:8443', '[::1]:8443', '::1' -> (host, port)."""
    spec = spec.strip()
    if spec.startswith("["):
        host, _, rest = spec[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default
    if spec.count(":") == 1:
        host, port = spec.split(":")
        return host, int(port)
    return spec, default


# --------------------------------------------------------------------------
# H9 well-known secret-bearing paths (light active: a fixed list of GETs, content-validated)
# --------------------------------------------------------------------------
def _env_file(b: bytes) -> bool:
    return len(re.findall(rb"(?m)^[A-Z][A-Z0-9_]*=", b)) >= 2 and not b.lstrip().startswith(b"<")


# (path, status, what it leaks, validator over the body). A 200 alone proves nothing: SPAs answer every path.
EXPOSURE_PATHS = [
    ("/.env", FAIL, "environment file (usually credentials)", _env_file),
    ("/.git/HEAD", FAIL, "Git repository (source and history can be rebuilt)",
     lambda b: re.match(rb"ref: refs/|[0-9a-f]{40}\s*$", b) is not None),
    ("/.git/config", FAIL, "Git repository config", lambda b: b"[core]" in b),
    ("/.svn/entries", WARN, "Subversion metadata", lambda b: re.match(rb"\d+\s*\n|<\?xml[^>]*>\s*<wc-entries", b) is not None),
    ("/.DS_Store", WARN, "macOS folder index (lists file names)", lambda b: b[4:8] == b"Bud1"),
    ("/.npmrc", FAIL, "npm config", lambda b: b"_authToken" in b or b"_auth=" in b),
    ("/.aws/credentials", FAIL, "AWS credentials", lambda b: b"aws_access_key_id" in b.lower()),
    ("/.htpasswd", FAIL, "password hash file",
     lambda b: re.search(rb"(?m)^[^:\s<]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|\$[156]\$)", b) is not None),
    ("/wp-config.php.bak", FAIL, "WordPress config backup (database password)", lambda b: b"DB_PASSWORD" in b),
    ("/config.php.bak", FAIL, "PHP config backup", lambda b: b"<?php" in b and re.search(rb"(?i)pass", b) is not None),
    ("/server-status", WARN, "Apache server-status (live requests and client IPs)", lambda b: b"Apache Server Status" in b),
    ("/phpinfo.php", WARN, "phpinfo() page (configuration and environment)",
     lambda b: b"phpinfo()" in b and b"PHP Version" in b),
]


def check_exposure(res, host, port, cafile):
    exposed = 0
    for path, st, what, valid in EXPOSURE_PATHS:
        try:
            status, _, body = _http(host, port, path, cafile=cafile, insecure=True, max_bytes=65536)
        except Exception:
            continue
        if status == 200 and body and valid(body):
            exposed += 1
            res.add(f"exposure{path}", st, f"{path} is publicly readable: {what} (content checked; not downloaded "
                    "further)", "Block dot-files and backups at the web server and rotate anything they contained.")
    if not exposed:
        res.add("exposure", PASS, f"None of {len(EXPOSURE_PATHS)} well-known secret-bearing paths is exposed")


# --------------------------------------------------------------------------
# H5 session-token heuristics and H16 reset-email analysis (auditor-supplied input)
# --------------------------------------------------------------------------
_CHARSETS = [(set("0123456789"), 10), (set("0123456789abcdef"), 16), (set("0123456789ABCDEF"), 16),
             (set(string.ascii_letters + string.digits), 62), (set(string.ascii_letters + string.digits + "-_="), 64),
             (set(string.ascii_letters + string.digits + "+/="), 64)]


def token_bytes(t: str) -> bytes:
    """Best-effort decode (hex, then base64/base64url) for block and timestamp checks; else the raw text."""
    if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", t):
        return bytes.fromhex(t)
    if re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", t) and len(t.rstrip("=")) % 4 != 1:
        try:
            return base64.urlsafe_b64decode(t.replace("+", "-").replace("/", "_") + "=" * (-len(t) % 4))
        except ValueError:
            pass
    return t.encode()


def token_bits(tokens: list[str]) -> tuple[float, int, int]:
    """(entropy upper bound in bits, alphabet size, fixed positions) from the character set and positions."""
    chars = set("".join(tokens))
    alpha = next((n for cs, n in _CHARSETS if chars <= cs), max(len(chars), 2))
    n = min(len(t) for t in tokens)
    fixed = sum(1 for i in range(n) if len({t[i] for t in tokens}) == 1) if len(tokens) > 1 else 0
    return (n - fixed) * math.log2(alpha), alpha, fixed


def _epochs(b: bytes, text: str, now: dt.datetime) -> set:
    """Offsets/forms where a Unix time within ~1 year of now appears."""
    lo, hi = (now - dt.timedelta(days=366)).timestamp(), (now + dt.timedelta(days=30)).timestamp()
    found = set()
    for m in re.finditer(r"\d{10,}", text):      # every 10-digit window: the epoch may touch other digits
        run = m.group(0)
        for i in range(len(run) - 9):
            if lo <= int(run[i:i + 10]) <= hi:
                found.add(("dec", m.start() + i))
    for i in range(0, max(len(b) - 3, 0)):
        if lo <= int.from_bytes(b[i:i + 4], "big") <= hi:
            found.add(("be32", i))
    return found


def analyze_tokens(res, tokens: list[str], users: list[str], now: dt.datetime, label="token"):
    tokens = [t.strip() for t in tokens if t.strip()]
    if not tokens:
        res.add(label, SKIP, "No tokens given")
        return
    jwts = [t for t in tokens if JWS_RE.fullmatch(t) or JWE_RE.fullmatch(t)]
    if jwts:
        res.add(f"{label}.jwt", INFO, f"{len(jwts)} token(s) are JWTs: analysed by the JWT checks")
        for t in jwts[:3]:
            analyze_jwt(res, t, label, now)
        tokens = [t for t in tokens if t not in jwts]
        if not tokens:
            return
    bad = False
    bits, alpha, fixed = token_bits(tokens)
    basis = f"{min(map(len, tokens))} chars, alphabet {alpha}" + (f", {fixed} fixed positions" if fixed else "")
    if bits < 64:
        res.add(f"{label}.length", FAIL, f"At most {bits:.0f} bits of entropy ({basis}): guessable",
                "Use at least 128 bits from a CSPRNG (e.g. secrets.token_urlsafe(32)).")
        bad = True
    elif bits < 128:
        res.add(f"{label}.length", WARN, f"At most {bits:.0f} bits of entropy ({basis}); 128 recommended",
                "Use at least 128 bits from a CSPRNG.")
        bad = True
    if len(set(tokens)) < len(tokens):
        res.add(f"{label}.duplicate", FAIL, "The same token was issued more than once", "Generate tokens from a CSPRNG.")
        bad = True
    ints = []
    for t in tokens:
        try:
            ints.append(int(t, 10) if t.isdigit() else int(t, 16))
        except ValueError:
            break
    if len(ints) == len(tokens) >= 3 and all(0 < abs(b - a) < 2 ** 20 for a, b in zip(ints, ints[1:])):
        res.add(f"{label}.sequential", FAIL, "Tokens are sequential numbers (consecutive samples differ by small "
                "amounts)", "Use random tokens from a CSPRNG.")
        bad = True
    raws = [token_bytes(t) for t in tokens]
    texts = [r.decode("latin-1") for r in raws]
    common = set.intersection(*[_epochs(r, tok, now) for r, tok in zip(raws, tokens)])
    # One sample: only a decimal epoch counts (a random 4-byte window hits the range ~1% of the time).
    if common and (len(tokens) >= 2 or any(kind == "dec" for kind, _ in common)):
        res.add(f"{label}.timestamp", WARN, "Tokens embed a current Unix timestamp (same position in every sample): "
                "part of the token is predictable", "Use tokens that are entirely random.")
        bad = True
    for r in raws:
        blocks = [r[i:i + 16] for i in range(0, len(r) - len(r) % 16, 16)]
        if len(blocks) != len(set(blocks)):
            res.add(f"{label}.ecb", FAIL, "Repeated 16-byte block inside a token: encrypted with ECB "
                    "(or built from repeated data)", "Use opaque random tokens, or an AEAD such as AES-GCM.")
            bad = True
            break
    for u in (u for u in users if len(u) >= 4):
        forms = {u, u.lower()}
        digests = {h(f.encode()).hexdigest() for f in forms for h in (hashlib.md5, hashlib.sha1, hashlib.sha256)}
        raw_digests = {bytes.fromhex(d) for d in digests}
        if any(d in t.lower() for d in digests for t in tokens) or any(d in r for d in raw_digests for r in raws):
            res.add(f"{label}.user_derived", FAIL, f"A token contains a hash of the user value {u!r}: anyone who "
                    "knows the user can compute it", "Use random tokens unrelated to user data.")
            bad = True
        elif any(f in t for f in forms for t in tokens + texts):
            res.add(f"{label}.user_derived", WARN, f"Tokens contain the user value {u!r} in readable form",
                    "Keep user data out of tokens.")
            bad = True
    def _readable(r: bytes) -> bool:
        printable = sum(32 <= c < 127 for c in r) >= 0.9 * len(r) if r else False
        t = r.decode("latin-1")
        return printable and (t.lstrip()[:1] in ("{", "[") or
                              re.search(r"[A-Za-z0-9._+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}", t) is not None)
    readable = [r.decode("latin-1") for r in raws if _readable(r)]
    if readable:
        res.add(f"{label}.readable", WARN, f"{len(readable)} token(s) decode to readable data "
                f"({readable[0][:40]!r}...)", "Do not put data in tokens without encryption and integrity.")
        bad = True
    if not bad:
        note = "" if len(tokens) >= 20 else f"; only {len(tokens)} sample(s), 20 recommended"
        res.add(label, PASS, f"No obvious weakness in {len(tokens)} token(s): up to {bits:.0f} bits ({basis}){note}. "
                "This does not prove they are random.")


def audit_tokens(path: str, users: list[str], profile=None) -> "TargetResult":
    p = profile or BASELINE
    res = TargetResult("tokens", path)
    try:
        with open(path, encoding="utf-8") as fh:
            tokens = [ln for ln in fh.read().splitlines() if ln.strip() and not ln.startswith("#")]
    except OSError as e:
        res.add("token", INCONCLUSIVE, f"Cannot read {path}: {e}")
        return res
    analyze_tokens(res, tokens, users, p.now)
    return res


_RESET_TOKEN_PARAMS = re.compile(r"(?i)^(?:token|code|key|reset[_-]?token|t|k|hash|signature|sig)$")


def analyze_reset_email(res, msg, password: str | None, now: dt.datetime):
    parts = []
    for part in msg.walk() if msg.is_multipart() else [msg]:
        if part.get_content_maintype() == "text":
            try:
                parts.append(part.get_content())
            except (LookupError, ValueError):
                parts.append(part.get_payload(decode=True).decode("utf-8", "replace"))
    text = "\n".join(parts)
    plain = html.unescape(re.sub(r"<[^>]+>", " ", text))
    if password:
        if password in text or password in plain:
            res.add("reset.password_in_email", FAIL, "The email contains your current password: the site stores "
                    "passwords reversibly (encrypted or plaintext), not hashed", "Store passwords with a slow hash "
                    "(Argon2id, scrypt, bcrypt) and never email them.")
        else:
            res.add("reset.password_in_email", PASS, "The email does not contain your current password")
    m = re.search(r"(?i)(?:your|new|temporary)\s+password\s*(?:is|:)\s*(\S+)", plain)
    if m:
        res.add("reset.password_sent", WARN, "The email sends a password in clear text "
                f"({redact(m.group(1))})", "Send a single-use reset link instead of a password.")
    links = sorted(set(re.findall(r"""https?://[^\s"'<>]+""", text)))
    users = [a for _, a in email.utils.getaddresses(msg.get_all("To", []))]
    candidates = [ln for ln in links if urllib.parse.parse_qs(urllib.parse.urlsplit(ln).query)
                  or re.search(r"(?i)reset|token|password|recover", ln)]
    for ln in candidates:
        if ln.startswith("http://"):
            res.add("reset.http_link", FAIL, f"Reset link uses plain http: {urllib.parse.urlsplit(ln).netloc}",
                    "Use https links; the token travels in the URL.")
            break
    tokens = []
    for ln in candidates:
        u = urllib.parse.urlsplit(ln)
        for k, vals in urllib.parse.parse_qs(u.query).items():
            if _RESET_TOKEN_PARAMS.match(k):
                tokens += [v for v in vals if len(v) >= 6]
        seg = [x for x in u.path.split("/") if len(x) >= 16]
        if not tokens and seg and re.search(r"(?i)reset|password|recover", u.path):
            tokens.append(seg[-1])
    if tokens:
        analyze_tokens(res, tokens[:1], users, now, label="reset.token")
    elif not candidates:
        res.add("reset.link", INFO, "No reset link found in the email")


def audit_reset_email(path: str, profile=None) -> "TargetResult":
    p = profile or BASELINE
    res = TargetResult("reset", path)
    try:
        with open(path, "rb") as fh:
            msg = email.message_from_binary_file(fh, policy=email.policy.default)
    except OSError as e:
        res.add("reset", INCONCLUSIVE, f"Cannot read {path}: {e}")
        return res
    analyze_reset_email(res, msg, os.environ.get("CRYPTO_AUDIT_PASSWORD") or None, p.now)
    return res


def audit_site(spec, cafile=None, insecure=False, openssl_bin="openssl", http_port=80, profile=None,
               exposure=True, hsts_api=False):
    p = profile or BASELINE
    host, port = parse_hostport(spec)
    res = TargetResult("site", f"[{host}]:{port}" if ":" in host else f"{host}:{port}")
    if p.name != BASELINE.name or p.as_of is not None:
        res.add("profile", INFO, f"Graded against profile {p.name}"
                + (f" as of {p.as_of:%Y-%m-%d} (cert dates and dated rules; handshakes are live)" if p.as_of else ""))
    try:
        socket.create_connection((host, port), timeout=TIMEOUT).close()
    except OSError as e:
        res.add("connect", FAIL, f"Cannot connect: {e}")
        return res
    check_certificate(res, host, port, cafile, insecure, profile=p)
    supported = check_protocols(res, host, port, profile=p)
    check_legacy_ssl(res, host, port)
    check_tls12_extensions(res, host, port)
    check_dhe(res, host, port)
    check_tls13_suites(res, host, port)
    check_fallback_scsv(res, host, port, supported)
    check_server_preference(res, host, port)
    check_grease(res, host, port)
    check_resumption(res, host, port, supported)
    check_ciphers(res, host, port, supported, profile=p)
    groups = check_groups(res, host, port)
    check_pq(res, host, port, openssl_bin, profile=p, groups=groups)
    check_http(res, host, port, http_port, cafile, insecure, profile=p)
    if exposure:
        check_exposure(res, host, port, cafile)
    if hsts_api:
        check_hsts_preload_list(res, host, res.facts.get("hsts"))
    check_compliance(res, p)
    return res


# --------------------------------------------------------------------------
# Mobile static string scan
# --------------------------------------------------------------------------
# Rules run against *extracted strings*, one per line (re.M), so `^MD5$` means
# "a string constant that is exactly MD5" - which is how Cipher/MessageDigest
# transformation names appear in compiled dex and Mach-O binaries (no quotes).
_T = r"(?:/[A-Za-z0-9]+)?(?:/[A-Za-z0-9]+)?"  # optional /MODE/PADDING suffix
STRING_RULES = [
    ("http_url", WARN, re.compile(rb"http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2|schemas\.android\.com|www\.w3\.org|ns\.adobe\.com|www\.apple\.com/DTDs|xml\.org|apache\.org|schemas\.xmlsoap\.org|purl\.org|xmlpull\.org)[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
     "Plain-HTTP URL", "Use https:// for all endpoints."),
    ("ecb", FAIL, re.compile(rb"^[A-Za-z0-9]+/ECB/[A-Za-z0-9]+$", re.M), "ECB mode cipher transformation", "Use AES-GCM."),
    ("aes_default", INFO, re.compile(rb"^AES$", re.M), "Bare \"AES\" string (Cipher.getInstance(\"AES\") defaults to AES/ECB; also used legitimately by SecretKeySpec/KeyGenerator)",
     "Verify every Cipher.getInstance call names an explicit mode, e.g. AES/GCM/NoPadding."),
    ("des", FAIL, re.compile(rb"^(?:DES|DESede|TripleDES|3DES)" + _T.encode() + rb"$|^PBEWith\w*DES\w*$", re.M), "DES/3DES usage", "Use AES-GCM."),
    ("rc4", FAIL, re.compile(rb"^(?:RC4|ARC4|ARCFOUR)" + _T.encode() + rb"$", re.M), "RC4 usage", "Use AES-GCM or ChaCha20-Poly1305."),
    ("md5", WARN, re.compile(rb"^(?:MD5|HmacMD5|MD5withRSA)$|^_?CC_MD5(?:_Init|_Update|_Final)?$", re.M), "MD5 usage", "Use SHA-256 (or a proper KDF/HMAC)."),
    ("sha1", WARN, re.compile(rb"^(?:SHA-?1|SHA1withRSA|SHA1withECDSA|HmacSHA1)$|^_?CC_SHA1(?:_Init|_Update|_Final)?$", re.M), "SHA-1 usage", "Use SHA-256 or stronger."),
    ("trust_all", FAIL, re.compile(rb"TrustAll|trustAllCerts|setAllowsAnyHTTPSCertificate"),
     "Trust-all / disabled certificate validation (by name; renamed classes are not detected)", "Never disable certificate validation in release builds."),
    ("no_hostname", FAIL, re.compile(rb"ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier|NoopHostnameVerifier"),
     "Hostname verification disabled", "Use the default HostnameVerifier / domain validation."),
    ("private_key", FAIL, re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
     "Embedded private key", "Remove keys from the app; rotate the exposed key."),
    ("aws_key", FAIL, re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "AWS access key ID", "Remove and rotate the key; use short-lived credentials."),
]
SCAN_EXT = (".dex", ".so", ".js", ".json", ".xml", ".properties", ".txt", ".html", ".plist", ".strings", ".cfg", ".conf")
MAX_SCAN = 64 * 1024 * 1024
_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{3,}")


def _uleb128(data: bytes, off: int) -> tuple[int, int]:
    val = shift = 0
    while True:
        b = data[off]
        off += 1
        val |= (b & 0x7F) << shift
        if b < 0x80:
            return val, off
        shift += 7


def dex_strings(data: bytes) -> list[bytes] | None:
    """Return the string table of a .dex file, or None if it isn't one."""
    if len(data) < 0x70 or not data.startswith(b"dex\n"):
        return None
    size, ids_off = int.from_bytes(data[0x38:0x3C], "little"), int.from_bytes(data[0x3C:0x40], "little")
    if ids_off + 4 * size > len(data):
        return None
    out = []
    for i in range(size):
        p = int.from_bytes(data[ids_off + 4 * i: ids_off + 4 * i + 4], "little")
        try:
            _, p = _uleb128(data, p)
            end = data.index(b"\x00", p)
        except (IndexError, ValueError):
            continue
        out.append(data[p:end])
    return out


def extract_strings(data: bytes) -> bytes:
    """Newline-joined strings: dex string table if possible, else printable runs (like `strings`)."""
    ds = dex_strings(data)
    parts = ds if ds is not None else _PRINTABLE_RUN.findall(data)
    return b"\n".join(s.replace(b"\n", b" ") for s in parts)


# --------------------------------------------------------------------------
# Mach-O encryption (M5): FairPlay-encrypted App Store binaries
# --------------------------------------------------------------------------
_MACHO_THIN = {b"\xce\xfa\xed\xfe": ("<", False), b"\xcf\xfa\xed\xfe": ("<", True),
               b"\xfe\xed\xfa\xce": (">", False), b"\xfe\xed\xfa\xcf": (">", True)}
_LC_ENCRYPTION_INFO, _LC_ENCRYPTION_INFO_64 = 0x21, 0x2C


def _macho_cryptid(data: bytes, off: int) -> int | None:
    kind = _MACHO_THIN.get(data[off:off + 4])
    if kind is None:
        return None
    end, is64 = kind
    try:
        ncmds, sizeofcmds = struct.unpack_from(end + "II", data, off + 16)
        p, stop = off + (32 if is64 else 28), off + (32 if is64 else 28) + sizeofcmds
        cryptid = 0
        for _ in range(ncmds):
            if p + 8 > stop:
                break
            cmd, size = struct.unpack_from(end + "II", data, p)
            if size < 8:
                break
            if cmd in (_LC_ENCRYPTION_INFO, _LC_ENCRYPTION_INFO_64):
                cryptid = max(cryptid, struct.unpack_from(end + "I", data, p + 16)[0])
            p += size
        return cryptid
    except struct.error:
        return None


def macho_encryption(data: bytes) -> list[int] | None:
    """cryptid of each Mach-O slice (0 = plain), or None if `data` is not Mach-O.

    App Store downloads are FairPlay-encrypted (cryptid 1): their code and
    strings are ciphertext, so a string scan finding nothing proves nothing.
    """
    if data[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):  # fat / fat64, big-endian
        is64 = data[3] == 0xBF
        try:
            n = struct.unpack_from(">I", data, 4)[0]
            if not 0 < n <= 32:  # also rejects Java .class files (same magic)
                return None
            out = []
            for i in range(n):
                if is64:
                    off, size = struct.unpack_from(">QQ", data, 8 + 32 * i + 8)
                else:
                    off, size = struct.unpack_from(">II", data, 8 + 20 * i + 8)
                cid = _macho_cryptid(data, off) if off + size <= len(data) else None
                if cid is None:
                    return None
                out.append(cid)
            return out
        except struct.error:
            return None
    cid = _macho_cryptid(data, 0)
    return None if cid is None else [cid]


# --------------------------------------------------------------------------
# Dex bytecode: resolve Cipher.getInstance("...") arguments (M3)
# --------------------------------------------------------------------------
# Size in 16-bit code units of each Dalvik opcode (payload pseudo-ops handled separately).
_DEX_SIZE = [1] * 256
for _ops, _n in (((0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1A, 0x1C, 0x1F, 0x20, 0x22, 0x23, 0x29,
                   0xFE, 0xFF), 2),
                 ((0x03, 0x06, 0x09, 0x14, 0x17, 0x1B, 0x24, 0x25, 0x26, 0x2A, 0x2B, 0x2C, 0xFC, 0xFD), 3),
                 ((0x18,), 5), ((0xFA, 0xFB), 4)):
    for _o in _ops:
        _DEX_SIZE[_o] = _n
for _lo, _hi, _n in ((0x2D, 0x3D, 2), (0x44, 0x6D, 2), (0x6E, 0x72, 3), (0x74, 0x78, 3), (0x90, 0xAF, 2),
                     (0xD0, 0xE2, 2)):
    for _o in range(_lo, _hi + 1):
        _DEX_SIZE[_o] = _n
# Opcodes that overwrite vAA (high byte of first unit) or vA (its low nibble).
_DEX_DEST_AA = {0x02, 0x05, 0x08, 0x0A, 0x0B, 0x0C, 0x0D, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B,
                0x1C, 0x1F, 0x22, *range(0x2D, 0x32), *range(0x44, 0x4B), *range(0x60, 0x67),
                *range(0x90, 0xB0), *range(0xD8, 0xE3), 0xFE, 0xFF}
_DEX_DEST_A = {0x01, 0x04, 0x07, 0x12, 0x20, 0x21, 0x23, *range(0x52, 0x59), *range(0x7B, 0x90),
               *range(0xB0, 0xD8)}


def _dex_payload_units(u, i) -> int:
    ident = u[i]
    if ident == 0x0100:  # packed-switch-payload
        return u[i + 1] * 2 + 4
    if ident == 0x0200:  # sparse-switch-payload
        return u[i + 1] * 4 + 2
    if ident == 0x0300:  # fill-array-data-payload
        width, size = u[i + 1], u[i + 2] | (u[i + 3] << 16)
        return (size * width + 1) // 2 + 4
    return 1


def dex_cipher_calls(data: bytes) -> list[tuple[str | None, str]] | None:
    """Every Cipher.getInstance call site in a .dex: (transformation or None, "Lclass;->method").

    The transformation is resolved when a const-string reaches the first
    argument register within the method by a straight-line walk; otherwise
    None (built at runtime, read from a field, passed in). Returns None if
    `data` is not a parseable dex.
    """
    strings = dex_strings(data)
    if strings is None:
        return None
    try:
        h = struct.unpack_from("<8I", data, 0x40)  # type_ids, proto_ids, field_ids, method_ids (size, off)
        n_types, types_off, n_methods, methods_off = h[0], h[1], h[6], h[7]
        n_classes, classes_off = struct.unpack_from("<II", data, 0x60)
        types = struct.unpack_from(f"<{n_types}I", data, types_off) if n_types else ()
        sd = lambda i: strings[i].decode("utf-8", "replace") if i < len(strings) else "?"
        td = lambda i: sd(types[i]) if i < len(types) else "?"
        mids = [struct.unpack_from("<HHI", data, methods_off + 8 * i) for i in range(n_methods)]
        targets = {i for i, (c, _, n) in enumerate(mids)
                   if td(c) == "Ljavax/crypto/Cipher;" and sd(n) == "getInstance"}
        if not targets:
            return []
        out = []
        for ci in range(n_classes):
            cls_idx, _, _, _, _, _, cdata_off, _ = struct.unpack_from("<8I", data, classes_off + 32 * ci)
            if not cdata_off:
                continue
            p = cdata_off
            sizes = []
            for _ in range(4):
                v, p = _uleb128(data, p)
                sizes.append(v)
            for _ in range(sizes[0] + sizes[1]):  # fields
                _, p = _uleb128(data, p)
                _, p = _uleb128(data, p)
            for count in (sizes[2], sizes[3]):  # direct, then virtual methods
                midx = 0
                for _ in range(count):
                    d, p = _uleb128(data, p)
                    _, p = _uleb128(data, p)
                    code_off, p = _uleb128(data, p)
                    midx += d
                    if code_off:
                        where = f"{td(cls_idx)}->{sd(mids[midx][2]) if midx < len(mids) else '?'}"
                        out += [(t, where) for t in _walk_code(data, code_off, targets, sd)]
        return out
    except (struct.error, IndexError, ValueError):
        return None


def _walk_code(data, code_off, targets, sd):
    n_units = struct.unpack_from("<I", data, code_off + 12)[0]
    u = struct.unpack_from(f"<{n_units}H", data, code_off + 16)
    regs: dict[int, str] = {}
    i = 0
    while i < n_units:
        op, hi = u[i] & 0xFF, u[i] >> 8
        if op == 0x00 and hi:  # payload pseudo-instruction
            i += _dex_payload_units(u, i)
            continue
        if op == 0x1A:
            regs[hi] = sd(u[i + 1])
        elif op == 0x1B:
            regs[hi] = sd(u[i + 1] | (u[i + 2] << 16))
        elif op == 0x07:  # move-object vA, vB
            a, b = hi & 0xF, hi >> 4
            if b in regs:
                regs[a] = regs[b]
            else:
                regs.pop(a, None)
        elif op in (0x71, 0x77) and u[i + 1] in targets:  # invoke-static[/range] Cipher.getInstance
            first = (u[i + 2] & 0xF) if op == 0x71 else u[i + 2]
            yield regs.get(first)
        elif op in _DEX_DEST_AA:
            regs.pop(hi, None)
        elif op in _DEX_DEST_A:
            regs.pop(hi & 0xF, None)
        i += _DEX_SIZE[op]


_SYM_LEGACY = {"DES", "DESEDE", "TRIPLEDES", "3DES", "RC2", "RC4", "ARC4", "ARCFOUR", "BLOWFISH"}


def classify_transformation(t: str | None) -> tuple[str, str]:
    """(check suffix, status) for one Cipher.getInstance argument."""
    if t is None:
        return "unresolved", INFO
    parts = [x.strip().upper() for x in t.split("/")]
    alg, mode = parts[0], parts[1] if len(parts) > 1 else ""
    pad = parts[2] if len(parts) > 2 else ""
    if (alg.startswith("PBEWITH") and "DES" in alg) or alg in _SYM_LEGACY:
        return "legacy", FAIL
    if alg == "RSA":
        if pad == "NOPADDING":
            return "rsa_nopad", FAIL
        if "OAEP" in pad:
            return "strong", PASS
        return "rsa_pkcs1", WARN  # "RSA" alone defaults to PKCS#1 v1.5 on Android
    if alg.startswith("AES") or alg in ("CAMELLIA", "ARIA", "SM4"):  # AES, AES_128, AES_256
        if not mode:
            return "aes_default", FAIL  # provider default is ECB
        if mode == "ECB":
            return "ecb", FAIL
        if mode in ("GCM", "CCM", "GCM-SIV", "SIV"):
            return "strong", PASS
        return "unauthenticated", INFO
    if alg in ("CHACHA20-POLY1305", "XCHACHA20-POLY1305") or (alg == "CHACHA20" and mode == "POLY1305"):
        return "strong", PASS
    return "other", INFO


_CIPHER_CALL_TEXT = {
    "aes_default": ("Cipher.getInstance with no mode (provider default is ECB)",
                    "Name the mode explicitly: AES/GCM/NoPadding."),
    "ecb": ("Cipher.getInstance with ECB mode", "Use AES/GCM/NoPadding with a unique IV per message."),
    "legacy": ("Cipher.getInstance with a legacy cipher (DES/3DES/RC4/Blowfish)", "Use AES-GCM."),
    "rsa_nopad": ("Cipher.getInstance with textbook RSA (NoPadding)", "Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding."),
    "rsa_pkcs1": ("Cipher.getInstance with RSA PKCS#1 v1.5 encryption padding (Bleichenbacher-prone)",
                  "Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding."),
    "unauthenticated": ("Cipher.getInstance with an unauthenticated mode (CBC/CTR/CFB/OFB)",
                        "Prefer AES/GCM/NoPadding, or verify an HMAC covers IV and ciphertext."),
    "other": ("Cipher.getInstance with an unclassified transformation", "Review manually."),
    "unresolved": ("Cipher.getInstance with a non-constant transformation (not resolved statically)",
                   "Review these call sites manually."),
    "strong": ("Cipher.getInstance with authenticated (GCM/CCM/ChaCha20-Poly1305) or RSA-OAEP transformations", ""),
}


def cipher_call_findings(calls: list[tuple[str | None, str]]) -> list[Finding]:
    groups: dict[str, list[tuple[str | None, str]]] = {}
    status_of: dict[str, str] = {}
    for t, where in calls:
        key, status_of_t = classify_transformation(t)
        groups.setdefault(key, []).append((t, where))
        status_of[key] = status_of_t
    out = []
    for key, items in sorted(groups.items(), key=lambda kv: (-SEVERITY_ORDER[status_of[kv[0]]], kv[0])):
        status = status_of[key]
        desc, fix = _CIPHER_CALL_TEXT[key]
        values = sorted({t for t, _ in items if t is not None})
        sites = sorted({w for _, w in items})
        detail = (f"{desc}: {len(items)} call site(s)"
                  + (f", {values[:5]}" if values else "")
                  + f" in {', '.join(sites[:3])}{'...' if len(sites) > 3 else ''}")
        out.append(Finding(f"code.cipher.{key}", status, detail, fix))
    return out


# Rules whose match is itself a credential: samples are passed through redact().
SECRET_RULES = {"aws_key"}


def scan_bytes(blobs: dict[str, bytes]) -> list[Finding]:
    hits: dict[str, tuple[set, set]] = {}
    for fname, data in blobs.items():
        text = extract_strings(data)
        for rid, _, rx, _, _ in STRING_RULES:
            for m in rx.finditer(text):
                files, samples = hits.setdefault(rid, (set(), set()))
                files.add(fname)
                if len(samples) < 5:
                    hit = m.group(0)
                    samples.add(redact(hit) if rid in SECRET_RULES else hit[:80].decode("latin-1"))
    out = []
    for rid, status, _, desc, fix in STRING_RULES:
        if rid in hits:
            files, samples = hits[rid]
            out.append(Finding(f"code.{rid}", status,
                               f"{desc} in {', '.join(sorted(files)[:3])}{'...' if len(files) > 3 else ''}; e.g. {sorted(samples)}",
                               fix))
    if not out:
        out.append(Finding("code.scan", PASS, f"No risky strings in {len(blobs)} file(s)"))
    return out


def _zip_blobs(z: zipfile.ZipFile, pred, res: TargetResult | None = None, priority=None) -> dict[str, bytes]:
    """Read matching members, code first (priority(name), then .dex, then small files), up to MAX_SCAN bytes."""
    infos = [i for i in z.infolist() if not i.is_dir() and pred(i.filename)]
    infos.sort(key=lambda i: (priority(i.filename) if priority else 0, not i.filename.endswith(".dex"), i.file_size))
    blobs, total, skipped = {}, 0, []
    for info in infos:
        if total + info.file_size > MAX_SCAN:
            skipped.append(info.filename)
            continue
        blobs[info.filename] = z.read(info)
        total += info.file_size
    if skipped and res is not None:
        res.add("code.scan_limit", INFO, f"{len(skipped)} file(s) not scanned (size limit {MAX_SCAN >> 20} MiB), "
                f"e.g. {skipped[:3]}", "Raise MAX_SCAN if these matter.")
    return blobs


ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


# --------------------------------------------------------------------------
# APK signing (M6): v1 JAR signatures and the v2/v3/v3.1 APK Signing Block
# --------------------------------------------------------------------------
_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
_BLOCK_IDS = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}
_PROOF_OF_ROTATION_ATTR = 0x3BA06F8C


def _central_directory_offset(f, size: int) -> int | None:
    tail_len = min(size, 65536 + 22)
    f.seek(size - tail_len)
    tail = f.read(tail_len)
    eocd = tail.rfind(b"PK\x05\x06")
    if eocd < 0 or eocd + 22 > len(tail):
        return None
    cd_off = struct.unpack_from("<I", tail, eocd + 16)[0]
    if cd_off == 0xFFFFFFFF and eocd >= 20 and tail[eocd - 20:eocd - 16] == b"PK\x06\x07":  # zip64
        z64 = struct.unpack_from("<Q", tail, eocd - 20 + 8)[0]
        f.seek(z64)
        rec = f.read(56)
        if rec[:4] != b"PK\x06\x06":
            return None
        cd_off = struct.unpack_from("<Q", rec, 48)[0]
    return cd_off


def apk_signing_blocks(path: str) -> dict[str, bytes]:
    """{"v2"|"v3"|"v3.1": raw value} from the APK Signing Block; {} if there is none."""
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        cd_off = _central_directory_offset(f, size)
        if cd_off is None or cd_off < 32 or cd_off > size:
            return {}
        f.seek(cd_off - 24)
        footer = f.read(24)
        if footer[8:] != _SIG_BLOCK_MAGIC:
            return {}
        block_size = struct.unpack_from("<Q", footer, 0)[0]
        start = cd_off - block_size - 8
        if start < 0 or block_size < 24 or block_size > 64 * 1024 * 1024:
            return {}
        f.seek(start)
        block = f.read(block_size + 8)
    if struct.unpack_from("<Q", block, 0)[0] != block_size:
        return {}
    out, p, end = {}, 8, len(block) - 24
    while p + 12 <= end:
        n, pid = struct.unpack_from("<QI", block, p)
        if n < 4 or p + 8 + n > end:
            break
        if pid in _BLOCK_IDS:
            out[_BLOCK_IDS[pid]] = block[p + 12:p + 8 + n]
        p += 8 + n
    return out


def _lp(buf: bytes, p: int) -> tuple[bytes, int]:
    n = struct.unpack_from("<I", buf, p)[0]
    if p + 4 + n > len(buf):
        raise ValueError("length prefix past end")
    return buf[p + 4:p + 4 + n], p + 4 + n


def _lp_items(buf: bytes):
    p = 0
    while p < len(buf):
        item, p = _lp(buf, p)
        yield item


def parse_v2v3_signers(value: bytes, v3: bool) -> list[dict]:
    """Signers of a v2 or v3/v3.1 block: certs (x509), sig_algs (ids), attrs (ids)."""
    signers = []
    seq, _ = _lp(value, 0)
    for signer in _lp_items(seq):
        signed, p = _lp(signer, 0)
        if v3:
            p += 8  # minSdk, maxSdk
        sigs, p = _lp(signer, p)
        digests, q = _lp(signed, 0)
        certs_raw, q = _lp(signed, q)
        if v3:
            q += 8
        attrs_raw, q = _lp(signed, q) if q < len(signed) else (b"", q)
        signers.append({
            "certs": [x509.load_der_x509_certificate(c) for c in _lp_items(certs_raw)],
            "sig_algs": [struct.unpack_from("<I", s, 0)[0] for s in _lp_items(sigs)],
            "attrs": [struct.unpack_from("<I", a, 0)[0] for a in _lp_items(attrs_raw)],
        })
    return signers


def v1_signers(z: zipfile.ZipFile) -> list[dict]:
    """JAR (v1) signers: certs from META-INF/*.RSA|DSA|EC, digest algorithms from the .SF."""
    from cryptography.hazmat.primitives.serialization import pkcs7
    names = z.namelist()
    out = []
    for n in names:
        up = n.upper()
        if not (up.startswith("META-INF/") and up.count("/") == 1 and up.endswith((".RSA", ".DSA", ".EC"))):
            continue
        sf = n.rsplit(".", 1)[0] + ".SF"
        sf_name = next((x for x in names if x.upper() == sf.upper()), None)
        if sf_name is None:
            continue
        head = z.read(sf_name).split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0]
        algs = sorted({m.decode().upper() for m in re.findall(rb"^([A-Za-z0-9-]+?)-Digest(?:-Manifest)?:", head, re.M)})
        out.append({"certs": pkcs7.load_der_pkcs7_certificates(z.read(n)), "digests": algs, "file": n})
    return out


def analyze_signing(res, schemes: dict[str, list[dict]], min_sdk: int | None):
    """schemes: {"v1"|"v2"|"v3"|"v3.1": signers}. min_sdk None = unknown (assume old devices)."""
    present = [k for k in ("v1", "v2", "v3", "v3.1") if schemes.get(k)]
    if not present:
        res.add("apk.signing.schemes", WARN, "APK is not signed (no v1 signature or APK Signing Block)",
                "Audit the signed release artifact.")
        return
    modern = any(k in present for k in ("v2", "v3", "v3.1"))
    res.add("apk.signing.schemes", PASS if modern else WARN, f"Signature schemes: {', '.join(present)}",
            "" if modern else "Sign with APK Signature Scheme v2 or later (apksigner).")
    sdk = f"minSdk {min_sdk}" if min_sdk else "minSdk unknown"
    if not modern:
        old = not min_sdk or min_sdk <= 25
        res.add("apk.signing.janus", FAIL if old else WARN,
                f"v1-only signature ({sdk}): Janus (CVE-2017-13156) lets a DEX be prepended without breaking it"
                + ("" if old else "; also rejected for targetSdk 30+"),
                "Sign with v2/v3 (apksigner, the default since Android Gradle Plugin 2.2).")
    elif "v1" in present and (not min_sdk or min_sdk <= 23):
        res.add("apk.signing.janus", INFO, f"{sdk}: Android 6.0 and lower verify only the v1 signature, "
                "so Janus still applies on unpatched devices of that age",
                "Raise minSdk to 24+ to drop v1 verification.")
    if "v1" in present and (not modern or not min_sdk or min_sdk <= 23):
        digests = {d for sg in schemes["v1"] for d in sg.get("digests", [])}
        if "MD5" in digests:
            res.add("apk.signing.v1_digest", FAIL, f"v1 signature uses MD5 digests ({', '.join(sorted(digests))})",
                    "Re-sign with SHA-256 digests (apksigner).")
        elif "SHA1" in digests and not digests & {"SHA-256", "SHA-384", "SHA-512"}:
            res.add("apk.signing.v1_digest", WARN, "v1 signature uses only SHA-1 digests",
                    "Re-sign with SHA-256 digests (apksigner).")

    seen = {}
    for scheme in present:
        for sg in schemes[scheme]:
            for c in sg["certs"][:1]:  # the signer's own certificate comes first
                seen.setdefault(c.fingerprint(hashes.SHA256()), (c, scheme))
    for c, scheme in seen.values():
        subj = c.subject.rfc4514_string()
        key = c.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            kd, weak = f"RSA {key.key_size}-bit", key.key_size < 2048
        elif isinstance(key, ec.EllipticCurvePublicKey):
            kd, weak = f"EC {key.curve.name}", key.curve.key_size < 256
        elif isinstance(key, dsa.DSAPublicKey):
            kd, weak = f"DSA {key.key_size}-bit", key.key_size < 2048
        else:
            kd, weak = type(key).__name__, False
        res.add("apk.signing.key", FAIL if weak else PASS, f"Signer ({scheme}) {subj}: {kd}",
                "Rotate to an RSA >= 2048 or EC P-256 signing key (APK Signature Scheme v3 rotation)." if weak else "")
        if "Android Debug" in subj:
            res.add("apk.signing.debug_cert", FAIL, f"Signed with the Android debug certificate ({subj})",
                    "Sign release builds with your release (or Play App Signing) key.")
        try:
            h = c.signature_hash_algorithm
        except Exception:
            h = None
        if h is not None and h.name in ("md5", "sha1"):
            res.add("apk.signing.cert_hash", INFO, f"Signer certificate is self-signed with {h.name.upper()} "
                    "(Android does not verify this; matters only if the certificate is reused elsewhere)")
    if "v3.1" in present or any(_PROOF_OF_ROTATION_ATTR in sg.get("attrs", []) for sg in schemes.get("v3", [])):
        res.add("apk.signing.rotation", INFO, "Signing key rotation lineage present (v3 proof-of-rotation / v3.1)")


def check_signing(res, path: str, z: zipfile.ZipFile, min_sdk: int | None):
    schemes: dict[str, list[dict]] = {}
    try:
        schemes["v1"] = v1_signers(z)
        for name, value in apk_signing_blocks(path).items():
            schemes[name] = parse_v2v3_signers(value, v3=name != "v2")
    except (ValueError, struct.error, OSError) as e:
        res.add("apk.signing", INCONCLUSIVE, f"Could not parse the APK signatures: {e}",
                "Check with: apksigner verify --print-certs -v app.apk")
        return
    analyze_signing(res, schemes, min_sdk)


def _kids(el, tag):
    return [c for c in el if c.tag == tag]  # skips lxml comments / processing instructions


def _domains(dc) -> list[str]:
    return [(d.text or "").strip() + ("/*" if d.get("includeSubdomains") == "true" else "")
            for d in _kids(dc, "domain")]


def _walk_domain_configs(el, parent_cleartext=None, parent_label=""):
    """Yield (element, label, effective domain-level cleartext) for nested domain-configs."""
    for dc in _kids(el, "domain-config"):
        ct = dc.get("cleartextTrafficPermitted", parent_cleartext)
        label = ", ".join(_domains(dc)) or parent_label or "?"
        yield dc, label, ct
        yield from _walk_domain_configs(dc, ct, label)


def _anchor_findings(res, data: bytes | None, src: str, where: str, today: dt.date):
    if data is None:
        res.add("nsc.anchor", INFO, f"Custom trust anchor {src} in {where} (resource not resolved)",
                "Review which CA this trusts.")
        return
    try:
        certs = (x509.load_pem_x509_certificates(data) if b"-----BEGIN" in data
                 else [x509.load_der_x509_certificate(data)])
    except ValueError as e:
        res.add("nsc.anchor", INCONCLUSIVE, f"Custom trust anchor {src} in {where} could not be parsed: {e}")
        return
    for c in certs:
        subj = c.subject.rfc4514_string() or "(empty subject)"
        key = c.public_key()
        weak = isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048
        expired = c.not_valid_after_utc.date() < today
        st = WARN if (weak or expired) else INFO
        res.add("nsc.anchor", st,
                f"Custom trust anchor in {where}: {subj}, expires {c.not_valid_after_utc:%Y-%m-%d}"
                + (" (EXPIRED)" if expired else "") + (f", RSA {key.key_size}-bit" if weak else ""),
                "Replace the anchor (expired anchors silently break or disable validation)." if expired
                else "Use a 2048-bit or stronger CA key." if weak else "Confirm this CA is intended in release builds.")


def analyze_nsc(res, root, *, target_sdk: int, min_sdk: int, debuggable: bool,
                today: dt.date | None = None, read_anchor=lambda src: None, where="NSC"):
    """Grade a parsed Network Security Config (M1). `root`: ElementTree/lxml element.

    read_anchor(src) returns the bytes of a raw-resource trust anchor ("@7F..."
    or "@raw/name") or None if it cannot be resolved.
    """
    today = today or dt.date.today()
    base = (_kids(root, "base-config") or [None])[0]
    debug = (_kids(root, "debug-overrides") or [None])[0]
    dcs = list(_walk_domain_configs(root))
    configs = ([(base, "base-config")] if base is not None else []) + [(dc, f"domain-config({lbl})")
                                                                      for dc, lbl, _ in dcs]

    # (a) cleartext: base-config (explicit or the targetSdk default), then per-domain overrides
    default_ct = "false" if target_sdk >= 28 else "true"
    base_ct = base.get("cleartextTrafficPermitted") if base is not None else None
    if (base_ct or default_ct) == "true":
        why = "base-config cleartextTrafficPermitted=true" if base_ct else f"default for targetSdk {target_sdk} < 28"
        res.add("apk.cleartext", FAIL, f"{where}: cleartext HTTP allowed for all domains ({why})",
                "Set <base-config cleartextTrafficPermitted=\"false\">.")
    else:
        res.add("apk.cleartext", PASS, f"{where}: cleartext disabled in base-config"
                + ("" if base_ct else f" (default for targetSdk {target_sdk})"))
    ct_domains = [lbl for _, lbl, ct in dcs if ct == "true"]
    if ct_domains:
        res.add("nsc.cleartext_domains", WARN, f"Cleartext HTTP permitted for: {', '.join(ct_domains)}",
                "Remove cleartextTrafficPermitted=\"true\" unless the host is local-only and has no sensitive data.")

    # (b) user CAs and (j) raw anchors; (d) overridePins - outside debug-overrides
    user_where, override_where = [], []
    for el, label in configs:
        for ta in _kids(el, "trust-anchors"):
            for cert in _kids(ta, "certificates"):
                src = cert.get("src", "")
                if src == "user":
                    user_where.append(label)
                elif src != "system":
                    _anchor_findings(res, read_anchor(src), src, label, today)
                if cert.get("overridePins") == "true":
                    override_where.append(f"{label} src={src}")
    if user_where:
        res.add("nsc.user_ca", FAIL, f"User-installed CAs trusted in {', '.join(user_where)}",
                "Remove <certificates src=\"user\"/> (keep it only inside <debug-overrides>).")
    if override_where:
        res.add("nsc.override_pins", FAIL, f"overridePins=\"true\" bypasses pinning: {', '.join(override_where)}",
                "Remove overridePins outside <debug-overrides>.")
    has_base_anchors = base is not None and bool(_kids(base, "trust-anchors"))
    if target_sdk <= 23 and not has_base_anchors:
        res.add("nsc.user_ca_default", WARN, f"targetSdk {target_sdk} <= 23 without base-config trust anchors: "
                "user-installed CAs are trusted by default",
                "Target SDK 24+ or declare <base-config><trust-anchors><certificates src=\"system\"/>.")

    # (e) debug-overrides
    if debug is not None:
        srcs = [c.get("src", "?") for ta in _kids(debug, "trust-anchors") for c in _kids(ta, "certificates")]
        if debuggable:
            res.add("nsc.debug_overrides", FAIL, f"debug-overrides active (app is debuggable): trusts {srcs or 'nothing extra'} "
                    "and bypasses pinning for them", "Ship release builds with debuggable=false.")
        else:
            res.add("nsc.debug_overrides", INFO, f"debug-overrides present (trusts {srcs or 'nothing extra'}); "
                    "ignored because the app is not debuggable")

    # (f)/(g) pinning
    pinned = []
    for dc, lbl, _ in dcs:
        for ps in _kids(dc, "pin-set"):
            pinned.append(lbl)
            exp = ps.get("expiration")
            try:
                exp_d = dt.date.fromisoformat(exp) if exp else None
            except ValueError:
                exp_d = None
                res.add("nsc.pin_expired", INCONCLUSIVE, f"Unreadable pin-set expiration {exp!r} for {lbl}")
            if exp_d and exp_d < today:
                res.add("nsc.pin_expired", WARN, f"pin-set for {lbl} expired {exp}: pinning is disabled",
                        "Update the pins and expiration date, or remove the expiration.")
            n = len(_kids(ps, "pin"))
            if n < 2:
                res.add("nsc.pin_backup", INFO, f"pin-set for {lbl} has {n} pin(s) and no backup pin",
                        "Add a backup pin (e.g. a second key or the issuing CA) to survive key rotation.")
    if pinned:
        res.add("nsc.pinning", PASS, f"Certificate pinning configured for: {', '.join(pinned)}")
    else:
        res.add("nsc.pinning", INFO, "No certificate pinning in the NSC (optional; MASVS-NETWORK-2)",
                "Consider pinning your own API domains, with a backup pin.")

    # (h) Certificate Transparency, (i) ECH
    if target_sdk >= 37:
        off = [label for el, label in configs for c in _kids(el, "certificateTransparency")
               if c.get("enabled") == "false"]
        if off:
            res.add("nsc.ct", WARN, f"Certificate Transparency disabled in {', '.join(off)} (on by default at API 37+)",
                    "Remove <certificateTransparency enabled=\"false\">.")
    ech_off = [label for el, label in configs for c in _kids(el, "domainEncryption") if c.get("mode") == "disabled"]
    if ech_off:
        res.add("nsc.ech", INFO, f"Encrypted Client Hello disabled in {', '.join(ech_off)}")


def _resolve_res(apk, ref: str | None) -> str | None:
    """Resolve "@7F120001" to a file path in the APK via resources.arsc (androguard)."""
    if not ref or not ref.startswith("@"):
        return None
    try:
        rid = int(ref[1:], 16)
        for _, value in apk.get_android_resources().get_resolved_res_configs(rid):
            if isinstance(value, str) and value.startswith("res/"):
                return value
    except Exception:  # androguard raises assorted errors on odd resource tables
        return None
    return None


def _parse_axml(data: bytes):
    """Compiled (binary) Android XML -> element tree (androguard)."""
    try:
        from androguard.core.axml import AXMLPrinter  # androguard >= 4
    except ImportError:
        from androguard.core.bytecodes.axml import AXMLPrinter  # androguard 3.x
    return AXMLPrinter(data).get_xml_obj()


def check_nsc(res, apk, z: zipfile.ZipFile, nsc_attr, *, target_sdk, min_sdk, debuggable, today):
    if min_sdk and min_sdk <= 23:
        res.add("nsc.legacy_devices", INFO, f"minSdk {min_sdk}: on Android 6.0 and lower the NSC is not supported, "
                "so user-installed CAs are trusted and cleartext follows the manifest",
                "Raise minSdk to 24+ if those devices handle sensitive data.")
    if not nsc_attr:
        res.add("apk.nsc", INFO, f"No Network Security Config referenced; platform defaults for targetSdk {target_sdk} apply",
                "Consider an NSC with cleartext disabled and pinning for your own API domains.")
        if target_sdk <= 23:
            res.add("nsc.user_ca_default", WARN, f"targetSdk {target_sdk} <= 23 without an NSC: "
                    "user-installed CAs are trusted by default", "Target SDK 24+ or add an NSC.")
        return
    path = _resolve_res(apk, nsc_attr)
    if path is None and nsc_attr.startswith("@xml/"):
        path = f"res/xml/{nsc_attr[5:]}.xml"
    try:
        root = _parse_axml(z.read(path))
        if root is None or root.tag != "network-security-config":
            raise ValueError(f"root element is {getattr(root, 'tag', None)!r}")
    except Exception as e:
        res.add("apk.nsc", INCONCLUSIVE, f"Network Security Config {nsc_attr} ({path or 'unresolved'}) "
                f"could not be read: {e}", "Inspect it manually (apktool d).")
        return
    res.add("apk.nsc", PASS, f"Network Security Config {path} parsed (referenced as {nsc_attr})")

    def read_anchor(src):
        p = _resolve_res(apk, src) or (f"res/raw/{src[5:]}" if src.startswith("@raw/") else None)
        try:
            return z.read(p) if p else None
        except KeyError:
            return None

    analyze_nsc(res, root, target_sdk=target_sdk, min_sdk=min_sdk, debuggable=debuggable,
                today=today, read_anchor=read_anchor, where=path)


def _android_container(names: set[str]) -> str:
    if "BundleConfig.pb" in names or "base/manifest/AndroidManifest.xml" in names:
        return "aab"
    if "AndroidManifest.xml" not in names and any(n.lower().endswith(".apk") for n in names):
        return "set"  # .apks (bundletool), .xapk, .apkm, zipped split APKs
    return "apk"


def _base_member(z: zipfile.ZipFile, members: list[str]) -> str:
    try:  # .xapk: manifest.json names the package; base is <package>.apk
        pkg = json.loads(z.read("manifest.json")).get("package_name")
        if pkg and f"{pkg}.apk" in members:
            return f"{pkg}.apk"
    except (KeyError, ValueError, AttributeError):
        pass
    for pref in ("base-master.apk", "base.apk"):
        hit = [m for m in members if m.rsplit("/", 1)[-1] == pref]
        if hit:
            return hit[0]
    hit = [m for m in members if m.rsplit("/", 1)[-1].startswith("base")]
    return hit[0] if hit else max(members, key=lambda m: z.getinfo(m).file_size)


def _audit_apk_set(path, z: zipfile.ZipFile, profile) -> TargetResult:
    """Split-APK sets: full audit of the base APK; code and signing checks for each split."""
    import tempfile
    res = TargetResult("apk", path)
    members = sorted(n for n in z.namelist() if n.lower().endswith(".apk"))
    base = _base_member(z, members)
    res.add("apk.container", INFO, f"{len(members)} APKs in container; base {base}"
            + (f", splits: {', '.join(m for m in members if m != base)}" if len(members) > 1 else ""))
    with tempfile.TemporaryDirectory(prefix="crypto_audit_") as tmp:
        for i, m in enumerate([base] + [m for m in members if m != base]):
            dest = os.path.join(tmp, f"{i}.apk")  # never the member's own name (zip-slip)
            try:
                with open(dest, "wb") as fh:
                    fh.write(z.read(m))
            except (RuntimeError, zipfile.BadZipFile, OSError) as e:  # e.g. encrypted .apkm members
                res.add("apk.container", INCONCLUSIVE, f"Could not extract {m}: {e}")
                continue
            sub = audit_apk(dest, profile, part="full" if m == base else "split")
            for f in sub.findings:
                if m != base and f.status == PASS and not f.check.startswith("code."):
                    continue  # don't repeat the base APK's clean signing results per split
                f.detail = f"[{m}] {f.detail}"
                res.findings.append(f)
    return res


def audit_apk(path, profile=None, part="full"):
    """part: "full" (manifest, NSC, signing, code) or "split" (signing and code only)."""
    p = profile or BASELINE
    res = TargetResult("apk", path)
    try:
        z = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as e:
        res.add("apk.open", FAIL, f"Cannot open APK: {e}")
        return res
    with z:
        names = set(z.namelist())
        container = _android_container(names)
        if container == "set" and part == "full":
            return _audit_apk_set(path, z, profile)
        if container == "aab":
            res.add("apk.container", INFO, "Android App Bundle: manifest and resources are protobuf and were not "
                    "parsed; dex code was scanned. Its signature is the upload key; Play re-signs installed APKs.",
                    "For manifest, NSC and signing checks, audit an APK built from it: "
                    "bundletool build-apks --mode=universal")
            part = "aab"
        try:
            from androguard.core.apk import APK  # androguard >= 4
        except ImportError:
            try:
                from androguard.core.bytecodes.apk import APK  # androguard 3.x
            except ImportError:
                APK = None
        apk, msdk = None, None
        if part != "full":
            pass  # splits carry stub manifests; AAB manifests are protobuf
        elif APK is None:
            res.add("apk.manifest", SKIP, "androguard not installed; manifest checks skipped",
                    "pip install androguard")
            if "res/xml/network_security_config.xml" in names:
                res.add("apk.nsc", SKIP, "Network Security Config present but not parsed (needs androguard)",
                        "pip install androguard")
        else:
            try:
                apk = APK(path)
                manifest = apk.get_android_manifest_xml()
                tsdk = int(apk.get_target_sdk_version() or 0)
                msdk = int(apk.get_min_sdk_version() or 0)
                nsc_attr = analyze_manifest(res, manifest, tsdk)
            except Exception as e:
                apk = None
                res.add("apk.manifest", INCONCLUSIVE, f"Manifest parse failed, manifest checks not run: {e}",
                        "Check the APK with a newer androguard, or inspect the manifest manually.")
                res.add("apk.nsc", INCONCLUSIVE, "Network Security Config not checked (manifest unreadable)")
        if apk is not None:
            manifest_ct = [f for f in res.findings if f.check == "apk.cleartext"]
            debuggable = any(f.check == "apk.debuggable" and f.status == FAIL for f in res.findings)
            check_nsc(res, apk, z, nsc_attr, target_sdk=tsdk, min_sdk=msdk, debuggable=debuggable,
                      today=p.now.date())
            if sum(f.check == "apk.cleartext" for f in res.findings) > 1:
                # The NSC overrides usesCleartextTraffic on API 24+; the manifest only matters below that.
                for f in manifest_ct:
                    res.findings.remove(f)
                    if msdk and msdk < 24:
                        res.findings.append(Finding("apk.cleartext.legacy", f.status,
                                                    f"Android < 7.0 devices (NSC ignored): {f.detail}", f.fix))
        if part != "aab":
            check_signing(res, path, z, msdk if apk is not None else None)
        blobs = _zip_blobs(z, lambda n: n.endswith(SCAN_EXT) and not n.startswith("META-INF/"), res)
    findings = scan_bytes(blobs)
    calls, parsed, failed = [], 0, []
    for name, data in blobs.items():
        if name.endswith(".dex"):
            got = dex_cipher_calls(data)
            if got is None:
                failed.append(name)
            else:
                parsed += 1
                calls += got
    if parsed:
        # The resolved call sites supersede the bare-"AES" string heuristic.
        findings = [f for f in findings if f.check != "code.aes_default"]
        findings += cipher_call_findings(calls) or [
            Finding("code.cipher", PASS, f"No Cipher.getInstance calls in {parsed} dex file(s)")]
    if failed:
        res.add("code.cipher", INCONCLUSIVE, f"Could not parse bytecode of {', '.join(failed[:3])}"
                f"{'...' if len(failed) > 3 else ''}; Cipher.getInstance calls there were not resolved")
    res.findings.extend(findings)
    return res


def analyze_manifest(res, manifest, target_sdk):
    """manifest: lxml/ElementTree element of AndroidManifest.xml."""
    app = manifest.find("application")
    attr = (lambda k: app.get(ANDROID_NS + k)) if app is not None else (lambda k: None)
    ct = attr("usesCleartextTraffic")
    tsdk = int(target_sdk or 0)
    if ct == "true":
        res.add("apk.cleartext", FAIL, "usesCleartextTraffic=true", "Set usesCleartextTraffic=false.")
    elif ct is None and tsdk < 28:
        res.add("apk.cleartext", FAIL, f"Cleartext allowed by default (targetSdk {tsdk} < 28)",
                "Target SDK 28+ or set usesCleartextTraffic=false.")
    else:
        res.add("apk.cleartext", PASS, "Cleartext traffic disabled")
    if attr("debuggable") == "true":
        res.add("apk.debuggable", FAIL, "android:debuggable=true", "Never ship debuggable builds.")
    else:
        res.add("apk.debuggable", PASS, "Not debuggable")
    ab = attr("allowBackup")
    if ab != "false":
        res.add("apk.allowBackup", WARN, f"allowBackup={'true (default)' if ab is None else ab}",
                "Set allowBackup=false or restrict with dataExtractionRules/fullBackupContent.")
    else:
        res.add("apk.allowBackup", PASS, "allowBackup=false")
    return attr("networkSecurityConfig")


def audit_ipa(path):
    res = TargetResult("ipa", path)
    try:
        z = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as e:
        res.add("ipa.open", FAIL, f"Cannot open IPA: {e}")
        return res
    with z:
        plists = [n for n in z.namelist() if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n)]
        if not plists:
            res.add("ipa.plist", FAIL, "No Payload/*.app/Info.plist found")
            return res
        app_dir = plists[0].rsplit("/", 1)[0]
        try:
            info = plistlib.loads(z.read(plists[0]))
        except Exception as e:  # plistlib raises several types on corrupt input
            res.add("ipa.plist", INCONCLUSIVE, f"Info.plist unreadable, ATS checks not run: {e}")
            info = {}
        else:
            analyze_ats(res, info)
        exe = info.get("CFBundleExecutable")
        exe_path = f"{app_dir}/{exe}" if exe else None
        exes = {exe_path} if exe_path else set()
        nested = sorted({m.group(1) for n in z.namelist()
                         if (m := re.fullmatch(re.escape(app_dir) + r"/(.+\.(?:app|appex|framework))/Info\.plist", n))})
        for bdir in nested:
            label = bdir.rsplit("/", 1)[-1]
            try:
                binfo = plistlib.loads(z.read(f"{app_dir}/{bdir}/Info.plist"))
            except Exception as e:
                res.add("ipa.plist", INCONCLUSIVE, f"{bdir}/Info.plist unreadable: {e}")
                continue
            if not isinstance(binfo, dict):
                continue
            if bdir.endswith(".framework"):
                analyze_framework_ats(res, binfo, label)
            else:  # app extensions and watch apps run as their own processes with their own ATS
                analyze_ats(res, binfo, where=bdir, main=False)
            if binfo.get("CFBundleExecutable"):
                exes.add(f"{app_dir}/{bdir}/{binfo['CFBundleExecutable']}")
        rank = lambda n: 0 if n == exe_path else 1 if n in exes else 2  # main binary, nested binaries, rest
        blobs = _zip_blobs(z, lambda n: n.startswith(app_dir + "/") and (n in exes or n.endswith(SCAN_EXT)), res,
                           priority=rank)
    encrypted = [n for n, d in blobs.items() if any(macho_encryption(d) or [])]
    for n in encrypted:  # ciphertext: scanning it only produces noise or a false clean
        del blobs[n]
    findings = scan_ipa_blobs(blobs)
    if encrypted:
        res.add("ipa.fairplay", INCONCLUSIVE,
                f"FairPlay-encrypted binary (cryptid != 0): {', '.join(encrypted)}; its code and strings are "
                "ciphertext and were not scanned, so the binary scan says nothing about them",
                "Audit the build before App Store encryption (Xcode archive / ad-hoc or enterprise export).")
        findings = [Finding(f.check, INCONCLUSIVE, f.detail + " (excluding the encrypted binary)", f.fix)
                    if f.check == "code.scan" else f for f in findings]
    elif exe_path in blobs and macho_encryption(blobs[exe_path]) is not None:
        res.add("ipa.fairplay", PASS, "Main binary is not FairPlay-encrypted; string scan is meaningful")
    res.findings.extend(findings)
    return res


def _ats_dict(info) -> dict:
    ats = info.get("NSAppTransportSecurity") if isinstance(info, dict) else None
    return ats if isinstance(ats, dict) else {}


def _ats_relaxations(ats: dict) -> list[str]:
    out = [k for k in ("NSAllowsArbitraryLoads", "NSAllowsArbitraryLoadsInWebContent",
                       "NSAllowsArbitraryLoadsForMedia", "NSAllowsLocalNetworking") if ats.get(k)]
    for dom, cfg in (ats.get("NSExceptionDomains") or {}).items():
        if isinstance(cfg, dict) and (cfg.get("NSExceptionAllowsInsecureHTTPLoads")
                                      or cfg.get("NSTemporaryExceptionAllowsInsecureHTTPLoads")):
            out.append(f"insecure HTTP for {dom}")
    return out


# Rules about algorithm names and URLs: a hit only inside a third-party framework is
# SDK code the app may never call, so it is reported as INFO. Secrets and disabled
# certificate checks keep their severity wherever they are.
SDK_DOWNGRADE_RULES = {"http_url", "ecb", "aes_default", "des", "rc4", "md5", "sha1"}


def _is_sdk_file(name: str) -> bool:
    """Inside a bundled .framework other than Flutter's App.framework (the app's own Dart code)."""
    m = re.search(r"/([^/]+)\.framework/", name)
    return bool(m) and m.group(1) != "App"


def scan_ipa_blobs(blobs: dict[str, bytes]) -> list[Finding]:
    app = {n: d for n, d in blobs.items() if not _is_sdk_file(n)}
    sdk = {n: d for n, d in blobs.items() if _is_sdk_file(n)}
    hits = [f for f in scan_bytes(app) if f.check != "code.scan"]
    seen = {f.check for f in hits}
    for f in scan_bytes(sdk) if sdk else []:
        if f.check == "code.scan" or f.check in seen:
            continue
        if f.check.removeprefix("code.") in SDK_DOWNGRADE_RULES and f.status in (WARN, FAIL):
            f = Finding(f.check, INFO, f"Only in bundled SDK frameworks: {f.detail}",
                        "Usually third-party code; confirm the app does not rely on it.")
        hits.append(f)
    return hits or [Finding("code.scan", PASS, f"No risky strings in {len(blobs)} file(s)")]


def analyze_ats(res, info: dict, where: str = "", main: bool = True):
    """ATS for the app or an extension / watch app (each process has its own ATS)."""
    ats = _ats_dict(info)
    pre = f"{where}: " if where else ""
    if ats.get("NSAllowsArbitraryLoads"):
        res.add("ios.ats.arbitrary", FAIL, f"{pre}NSAllowsArbitraryLoads=true (ATS disabled)",
                "Remove NSAllowsArbitraryLoads; use per-domain exceptions only if unavoidable.")
    elif main:
        res.add("ios.ats.arbitrary", PASS, "ATS enabled globally")
    for k in ("NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia"):
        if ats.get(k):
            res.add(f"ios.ats.{k}", WARN, f"{pre}{k}=true", "Remove unless strictly required.")
    for dom, cfg in (ats.get("NSExceptionDomains") or {}).items():
        if not isinstance(cfg, dict):
            continue
        if cfg.get("NSExceptionAllowsInsecureHTTPLoads") or cfg.get("NSTemporaryExceptionAllowsInsecureHTTPLoads"):
            res.add(f"ios.ats.domain.{dom}", FAIL, f"{pre}Insecure HTTP allowed for {dom}",
                    "Serve the domain over HTTPS.")
        mv = cfg.get("NSExceptionMinimumTLSVersion") or cfg.get("NSTemporaryExceptionMinimumTLSVersion")
        if mv in ("TLSv1.0", "TLSv1.1"):
            res.add(f"ios.ats.tls.{dom}", FAIL, f"{pre}Minimum TLS {mv} for {dom}", "Require TLS 1.2+.")
        if cfg.get("NSExceptionRequiresForwardSecrecy") is False:
            res.add(f"ios.ats.fs.{dom}", WARN, f"{pre}Forward secrecy not required for {dom}", "Remove the exception.")

    pinned = ats.get("NSPinnedDomains") or {}
    if isinstance(pinned, dict) and pinned:
        res.add("ios.ats.pinning", PASS, f"{pre}NSPinnedDomains pins: {', '.join(sorted(pinned))}")
        for dom, cfg in pinned.items():
            cfg = cfg if isinstance(cfg, dict) else {}
            n = len(cfg.get("NSPinnedLeafIdentities") or []) + len(cfg.get("NSPinnedCAIdentities") or [])
            if n < 2:
                res.add("ios.ats.pin_backup", INFO, f"{pre}NSPinnedDomains {dom} has {n} identity(ies) and no backup",
                        "Pin a second key or the issuing CA as a backup.")
    elif main:
        res.add("ios.ats.pinning", INFO, "No NSPinnedDomains (pinning may still be implemented in code)",
                "Consider NSPinnedDomains (iOS 14+) for your own API domains.")


def analyze_framework_ats(res, info: dict, label: str):
    """iOS applies ATS per process from the app's (or extension's) Info.plist; keys in a
    framework's Info.plist are ignored. Report them as a hint, not a finding against the app."""
    relax = _ats_relaxations(_ats_dict(info))
    if relax:
        res.add("ios.ats.framework", INFO, f"{label} declares ATS relaxations ({', '.join(relax)}); iOS ignores "
                "them in a framework, but the SDK may expect the app to add them",
                "Check the app's own Info.plist does not copy these exceptions.")


# --------------------------------------------------------------------------
# Reporting / CLI
# --------------------------------------------------------------------------
COLORS = {PASS: "\033[32m", INFO: "\033[36m", WARN: "\033[33m", FAIL: "\033[31m", SKIP: "\033[90m",
          INCONCLUSIVE: "\033[35m"}


def print_console(results, color=True, verbose=False):
    for r in results:
        print(f"\n== [{r.kind}] {r.target} ==")
        for f in r.findings:
            if f.status in (PASS, SKIP) and not verbose:
                continue
            c, e = (COLORS[f.status], "\033[0m") if color else ("", "")
            print(f"  {c}{f.status:4}{e}  {f.check}: {f.detail}")
            if f.fix and f.status in (WARN, FAIL, INFO, INCONCLUSIVE):
                print(f"        fix: {f.fix}")
            if f.refs and f.status in (WARN, FAIL, INFO, INCONCLUSIVE):
                print(f"        refs: {', '.join(f.refs)}")
        counts = {s: sum(f.status == s for f in r.findings) for s in (FAIL, WARN, INFO, PASS)}
        n_inc = sum(f.status == INCONCLUSIVE for f in r.findings)
        print("  summary: " + ", ".join(f"{k}={v}" for k, v in counts.items())
              + (f", INCONCLUSIVE={n_inc}" if n_inc else ""))


def refs_html(f: Finding) -> str:
    return f"<br><small>refs: {html.escape(', '.join(f.refs))}</small>" if f.refs else ""


# --------------------------------------------------------------------------
# DNS checks (--dns): D1 DNSSEC, D2 DNSSEC algorithms, D6 CAA, D10 HTTPS/SVCB + ECH
# --------------------------------------------------------------------------
@dataclass
class DnsAnswer:
    status: str = "ok"                # ok | nodata | nxdomain | error
    rrset: object = None
    sigs: object = None
    error: str = ""

    @property
    def records(self) -> list:
        return list(self.rrset) if self.rrset is not None else []


def dns_lookup(name: str, rtype: str, dnssec: bool = False) -> DnsAnswer:
    """One query through the system resolver. Tests replace this function."""
    r = dns.resolver.Resolver()
    r.lifetime = TIMEOUT
    if dnssec:
        r.use_edns(0, dns.flags.DO, 1232)
    try:
        ans = r.resolve(name, rtype, raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        return DnsAnswer("nxdomain")
    except dns.exception.DNSException as e:
        return DnsAnswer("error", error=str(e) or type(e).__name__)
    if ans.rrset is None:
        return DnsAnswer("nodata")
    sigs = None
    if dnssec:
        try:
            sigs = ans.response.find_rrset(ans.response.answer, ans.rrset.name, dns.rdataclass.IN,
                                           dns.rdatatype.RRSIG, ans.rrset.rdtype)
        except KeyError:
            pass
    return DnsAnswer("ok", ans.rrset, sigs)


# IANA DNSSEC registries ("Use for DNSSEC Signing" / "Use for DNSSEC Delegation"), canonical per RFC 9904.
DNSSEC_ALGS = {1: ("RSAMD5", FAIL), 3: ("DSA", FAIL), 5: ("RSASHA1", FAIL), 6: ("DSA-NSEC3-SHA1", FAIL),
               7: ("RSASHA1-NSEC3-SHA1", FAIL), 8: ("RSASHA256", PASS), 10: ("RSASHA512", WARN),
               12: ("ECC-GOST", FAIL), 13: ("ECDSAP256SHA256", PASS), 14: ("ECDSAP384SHA384", PASS),
               15: ("ED25519", PASS), 16: ("ED448", PASS)}
DS_DIGESTS = {1: "SHA-1", 2: "SHA-256", 3: "GOST R 34.11-94", 4: "SHA-384"}
_INSECURE_ALGS = {1, 3, 5, 6, 7, 12}  # validators treat these as insecure/unsupported (RFC 9905, IANA)


def dnskey_rsa_bits(key) -> int | None:
    """Modulus size of an RSA DNSKEY (RFC 3110 wire format), else None."""
    if key.algorithm not in (1, 5, 7, 8, 10):
        return None
    k = key.key
    if not k:
        return 0
    if k[0]:
        n = k[1 + k[0]:]
    else:
        n = k[3 + int.from_bytes(k[1:3], "big"):]
    return int.from_bytes(n, "big").bit_length()


def analyze_dnssec(res, domain: str, now: dt.datetime):
    ds = dns_lookup(domain, "DS")
    keys = dns_lookup(domain, "DNSKEY", dnssec=True)
    if "error" in (ds.status, keys.status):
        res.add("dns.dnssec", INCONCLUSIVE, f"DNSSEC lookups failed: {ds.error or keys.error}")
        return
    if not ds.records and not keys.records:
        res.add("dns.dnssec", WARN, "Zone is not DNSSEC-signed (no DS at the parent, no DNSKEY)",
                "Sign the zone (ECDSAP256SHA256 or ED25519) and publish the DS at the registrar.")
        return
    if keys.records and not ds.records:
        res.add("dns.dnssec", WARN, "DNSKEY published but no DS at the parent: signatures are not validated "
                "by anyone (island of security)", "Publish the DS record at the registrar.")
    elif ds.records and not keys.records:
        res.add("dns.dnssec", FAIL, "DS at the parent but no DNSKEY in the zone: validating resolvers fail "
                "to resolve the domain (bogus)", "Republish the DNSKEY or remove the DS at the registrar.")
        return
    analyze_dnssec_algorithms(res, domain, ds.records, keys.records)
    name = dns.name.from_text(domain)  # absolute: a plain str is taken as relative by make_ds
    if ds.records:
        if {d.algorithm for d in ds.records} <= _INSECURE_ALGS:
            res.add("dns.dnssec", WARN, "Every DS uses an algorithm validators treat as insecure "
                    "(RFC 9905 / IANA): the zone is effectively unsigned", "Roll to ECDSAP256SHA256 or ED25519.")
            return
        matched = False
        for d in ds.records:
            for k in keys.records:
                try:
                    if dns.dnssec.make_ds(name, k, dns.dnssec.DSDigest(d.digest_type)) == d:
                        matched = True
                except (ValueError, dns.exception.DNSException):
                    continue
        if not matched:
            res.add("dns.dnssec", FAIL, "No DNSKEY matches the DS at the parent: validating resolvers fail to "
                    "resolve the domain (bogus)", "Fix the key rollover: publish a DS for the active KSK.")
            return
    soa = dns_lookup(domain, "SOA", dnssec=True)
    keyring = {name: keys.rrset}
    expiries = []
    for label, ans in (("DNSKEY", keys), ("SOA", soa)):
        if ans.rrset is None or ans.sigs is None:
            res.add("dns.dnssec", FAIL, f"{label} RRset has no RRSIG", "Re-sign the zone.")
            return
        try:
            dns.dnssec.validate(ans.rrset, ans.sigs, keyring, now=now.timestamp())
        except dns.dnssec.ValidationFailure as e:
            res.add("dns.dnssec", FAIL, f"{label} signature does not validate ({e}): bogus for validating "
                    "resolvers", "Re-sign the zone; check the signer's clock and key rollover.")
            return
        expiries += [(dt.datetime.fromtimestamp(sig.inception, dt.timezone.utc),
                      dt.datetime.fromtimestamp(sig.expiration, dt.timezone.utc)) for sig in ans.sigs]
    if ds.records:
        res.add("dns.dnssec", PASS, "DNSSEC chain from the parent DS to the DNSKEY and SOA validates "
                "(the parent's DS is taken from the resolver)")
    # Online signers use validity windows of a day or two, so "under 3 days left" alone would always fire:
    # warn when less than min(3 days, a quarter of the signature's own window) remains.
    stale = [(inc, exp) for inc, exp in expiries if exp - now < min(dt.timedelta(days=3), (exp - inc) / 4)]
    if stale:
        inc, exp = min(stale, key=lambda x: x[1])
        res.add("dns.dnssec.expiry", WARN, f"An RRSIG expires {exp:%Y-%m-%d %H:%M} UTC, with under a quarter of "
                f"its {(exp - inc).days}-day validity left: the signer may have stopped re-signing",
                "Check that the signer is re-signing the zone.")


def analyze_dnssec_algorithms(res, domain, ds_records, key_records):
    for alg in sorted({k.algorithm for k in key_records}):
        name, st = DNSSEC_ALGS.get(alg, (f"algorithm {alg}", WARN))
        detail = {FAIL: "MUST NOT be used for signing (IANA registry, RFC 9904/9905)",
                  WARN: "NOT RECOMMENDED for signing (IANA registry)" if alg == 10 else "unknown algorithm",
                  PASS: "recommended or allowed for signing"}[st]
        res.add(f"dns.dnssec.alg.{alg}", st, f"DNSKEY algorithm {alg} {name}: {detail}",
                "" if st == PASS else "Roll to ECDSAP256SHA256 (13) or ED25519 (15).")
    for k in key_records:
        bits = dnskey_rsa_bits(k)
        if bits is not None and bits < 2048:
            role = "KSK" if k.flags & 1 else "ZSK"
            res.add("dns.dnssec.rsa_size", WARN, f"RSA {role} of {bits} bits (tool threshold 2048, not an RFC "
                    "requirement)", "Use RSA 2048+ or move to ECDSAP256SHA256.")
    digests = {d.digest_type for d in ds_records}
    if 3 in digests:
        res.add("dns.dnssec.ds_digest", FAIL, "DS uses GOST R 34.11-94 (MUST NOT, IANA)", "Publish a SHA-256 DS.")
    if 1 in digests:
        if digests & {2, 4}:
            res.add("dns.dnssec.ds_digest", INFO, "A SHA-1 DS is published next to SHA-256/384 "
                    "(SHA-1 MUST NOT be used for delegation, RFC 9905)", "Remove the SHA-1 DS.")
        else:
            res.add("dns.dnssec.ds_digest", WARN, "Only a SHA-1 DS is published (MUST NOT for delegation, "
                    "RFC 9905)", "Publish a SHA-256 DS and remove the SHA-1 one.")
    p = dns_lookup(domain, "NSEC3PARAM")
    if p.records:
        n3 = p.records[0]
        salt = n3.salt.hex() if n3.salt else "-"
        if n3.iterations > 100:
            res.add("dns.dnssec.nsec3", FAIL, f"NSEC3 with {n3.iterations} iterations: commonly treated as "
                    "insecure by validators (RFC 9276 Appendix A)", "Use NSEC3 iterations 0 and no salt.")
        elif n3.iterations > 0:
            res.add("dns.dnssec.nsec3", WARN, f"NSEC3 with {n3.iterations} iterations (RFC 9276: MUST be 0; "
                    "validators MAY treat it as insecure)", "Use NSEC3 iterations 0 and no salt.")
        else:
            res.add("dns.dnssec.nsec3", PASS if salt == "-" else INFO,
                    f"NSEC3 iterations 0, salt {salt}" + ("" if salt == "-" else " (RFC 9276: SHOULD NOT use a salt)"))
        if n3.flags & 1:
            res.add("dns.dnssec.nsec3_optout", INFO, "NSEC3 opt-out set (NOT RECOMMENDED for small zones, RFC 9276)")
    elif p.status in ("nodata", "nxdomain"):
        res.add("dns.dnssec.nsec3", INFO, "Zone uses NSEC: its names can be enumerated (zone walking)",
                "Acceptable for public zones; use NSEC3 (0 iterations) or online signing to prevent it.")


KNOWN_CAA_TAGS = {"issue", "issuewild", "iodef", "contactemail", "contactphone", "issuemail", "issuevmc"}


def analyze_caa(res, domain: str):
    labels = domain.rstrip(".").split(".")
    for i in range(len(labels)):  # climb up to, not including, the root (RFC 8659 3); CNAMEs not followed
        name = ".".join(labels[i:])
        a = dns_lookup(name, "CAA")
        if a.status == "error":
            res.add("dns.caa", INCONCLUSIVE, f"CAA lookup for {name} failed: {a.error}")
            return
        if a.records:
            break
    else:
        res.add("dns.caa", INFO, f"No CAA record for {domain} or its parents: any CA may issue certificates",
                f'Publish CAA, e.g. {domain}. CAA 0 issue "letsencrypt.org", plus an iodef contact.')
        return
    by: dict[str, list[str]] = {}
    for r in a.records:
        tag = r.tag.decode(errors="replace").lower()
        value = r.value.decode(errors="replace")
        by.setdefault(tag, []).append(value)
        if r.flags & 128 and tag not in KNOWN_CAA_TAGS:
            res.add("dns.caa.critical", WARN, f"Critical CAA property '{tag}' unknown to CAs: compliant CAs must "
                    "refuse to issue", "Remove the critical flag or the unknown tag.")
    where = "" if name == domain else f" (inherited from {name})"
    issuers = sorted({v.split(";")[0].strip() or "none (';')" for v in by.get("issue", [])})
    wild = sorted({v.split(";")[0].strip() or "none (';')" for v in by.get("issuewild", [])})
    detail = f"CAA{where}: issue {', '.join(issuers) or '(none: no issue tag)'}"
    if wild:
        detail += f"; issuewild {', '.join(wild)}"
    res.add("dns.caa", PASS if issuers or wild else INFO, detail)
    if "iodef" not in by:
        res.add("dns.caa.iodef", INFO, "No CAA iodef: CAs have no contact to report refused requests",
                f'Add {domain}. CAA 0 iodef "mailto:security@{domain}".')


HPKE_KEM = {0x0010: "DHKEM(P-256)", 0x0011: "DHKEM(P-384)", 0x0012: "DHKEM(P-521)", 0x0020: "DHKEM(X25519)",
            0x0021: "DHKEM(X448)"}
HPKE_KDF = {1: "HKDF-SHA256", 2: "HKDF-SHA384", 3: "HKDF-SHA512"}
HPKE_AEAD = {1: "AES-128-GCM", 2: "AES-256-GCM", 3: "ChaCha20Poly1305"}


def parse_ech_configs(data: bytes) -> list[dict]:
    """ECHConfigList -> [{version, public_name, kem, suites}] (unknown versions only get 'version')."""
    out, i = [], 2
    end = 2 + int.from_bytes(data[:2], "big")
    while i + 4 <= min(end, len(data)):
        ver, ln = struct.unpack_from("!HH", data, i)
        body, i = data[i + 4:i + 4 + ln], i + 4 + ln
        cfg = {"version": ver}
        if ver == 0xFE0D and len(body) >= 7:
            kem = struct.unpack_from("!H", body, 1)[0]
            pk_len = struct.unpack_from("!H", body, 3)[0]
            j = 5 + pk_len
            cs_len = struct.unpack_from("!H", body, j)[0]
            suites = [struct.unpack_from("!HH", body, j + 2 + k) for k in range(0, cs_len, 4)]
            j += 2 + cs_len + 1
            pn = body[j + 1:j + 1 + body[j]].decode(errors="replace")
            cfg.update(kem=HPKE_KEM.get(kem, f"0x{kem:04x}"), public_name=pn,
                       suites=[f"{HPKE_KDF.get(a, a)}/{HPKE_AEAD.get(b, b)}" for a, b in suites])
        out.append(cfg)
    return out


def analyze_https_rr(res, host: str):
    a = dns_lookup(host, "HTTPS")
    if a.status == "error":
        res.add("dns.https_rr", INCONCLUSIVE, f"HTTPS record lookup failed: {a.error}")
        return
    if not a.records:
        res.add("dns.https_rr", INFO, f"No HTTPS (SVCB) record for {host} (optional; needed to publish ECH)")
        return
    for r in a.records:
        params = {int(k): v for k, v in r.params.items()}
        alpn = [x.decode() if isinstance(x, bytes) else str(x) for x in getattr(params.get(1), "ids", ())]
        res.add("dns.https_rr", INFO, f"HTTPS record priority {r.priority} target {r.target}"
                + (f", ALPN {', '.join(alpn)}" if alpn else ""))
        ech = params.get(5)
        if ech is not None:
            cfgs = parse_ech_configs(ech.ech)
            desc = "; ".join(f"{c.get('public_name', '?')} {c.get('kem', hex(c['version']))} "
                             f"{', '.join(c.get('suites', []))}".strip() for c in cfgs)
            res.add("dns.ech", INFO, f"Encrypted Client Hello config published: {desc}")


def audit_dns(domain: str, profile=None) -> TargetResult:
    p = profile or BASELINE
    domain = domain.strip().rstrip(".").lower()
    res = TargetResult("dns", domain)
    if dns is None:
        res.add("dns.lookup", SKIP, "dnspython not installed; DNS checks skipped", "pip install dnspython")
        return res
    probe = dns_lookup(domain, "SOA")
    if probe.status == "error":
        res.add("dns.lookup", INCONCLUSIVE, f"DNS lookups failed: {probe.error}", "Check the resolver / network.")
        return res
    if probe.status == "nxdomain":
        res.add("dns.lookup", FAIL, f"{domain} does not exist (NXDOMAIN)")
        return res
    analyze_dnssec(res, domain, p.now)
    analyze_caa(res, domain)
    analyze_https_rr(res, domain)
    return res


# --------------------------------------------------------------------------
# Email checks (--email): D9 SPF/DMARC, D7 TLS-RPT, D3 MTA-STS, D5 DKIM, D4 MX STARTTLS, D8 DANE
# --------------------------------------------------------------------------
SMTP_PORT = 25
DKIM_DELAY = 0.1  # seconds between DKIM selector guesses (<= 10 queries/s)
# Common selectors, roughly by provider (Microsoft 365, Google, Mailchimp/Mandrill, SendGrid, Amazon SES custom,
# Fastmail, Zoho, Proton, Mailgun, Postmark, generic). Absence is never proof: random selectors can't be guessed.
DKIM_GUESSES = ["selector1", "selector2", "google", "default", "k1", "k2", "k3", "mandrill", "s1", "s2", "smtp",
                "dkim", "mail", "mx", "email", "fm1", "fm2", "fm3", "zmail", "zoho", "protonmail", "protonmail2",
                "protonmail3", "mailgun", "mg", "pm", "krs", "everlytickey1", "everlytickey2", "sig1", "key1",
                "key2", "s1024", "s2048", "20230601", "20221208", "20210112", "dk", "mta", "sendgrid"]
HOSTED_MX = {"google.com": "Google", "googlemail.com": "Google", "outlook.com": "Microsoft",
             "protection.outlook.com": "Microsoft", "pphosted.com": "Proofpoint", "mimecast.com": "Mimecast"}


def txt_records(name: str) -> tuple[list[str], str]:
    a = dns_lookup(name, "TXT")
    return [b"".join(r.strings).decode("utf-8", "replace") for r in a.records], a.status


def _tags(record: str) -> dict[str, str]:
    out = {}
    for part in record.split(";"):
        k, _, v = part.strip().partition("=")
        if k:
            out.setdefault(k.strip().lower(), v.strip())
    return out


def spf_record(domain: str) -> tuple[list[str], str]:
    recs, st = txt_records(domain)
    return [r for r in recs if re.match(r"v=spf1(\s|$)", r, re.I)], st


def spf_lookup_count(domain: str, depth: int = 0, seen: set | None = None) -> int:
    """DNS-querying terms (include, a, mx, ptr, exists, redirect), counted recursively (RFC 7208 4.6.4)."""
    seen = seen if seen is not None else set()
    if depth > 10 or domain in seen:
        return 0
    seen.add(domain)
    recs, _ = spf_record(domain)
    if len(recs) != 1:
        return 0
    n = 0
    for term in recs[0].split()[1:]:
        t = term.lstrip("+-~?").lower()
        if t.startswith("include:") or t.startswith("redirect="):
            n += 1 + spf_lookup_count(re.split(r"[:=]", term, maxsplit=1)[1], depth + 1, seen)
        elif t in ("a", "mx", "ptr") or re.match(r"(a|mx|ptr)[:/]|exists:", t):
            n += 1
    return n


def analyze_spf_dmarc(res, domain: str):
    recs, st = spf_record(domain)
    if st == "error":
        res.add("email.spf", INCONCLUSIVE, f"SPF lookup failed for {domain}")
    elif not recs:
        res.add("email.spf", WARN, "No SPF record: anyone can claim to send mail for this domain",
                f'Publish e.g. {domain}. TXT "v=spf1 mx -all".')
    elif len(recs) > 1:
        res.add("email.spf", FAIL, f"{len(recs)} SPF records (permerror: receivers ignore all of them)",
                "Merge into a single v=spf1 record.")
    else:
        rec = recs[0]
        terms = rec.lower().split()
        allq = next((t[0] if t[0] in "+-~?" else "+" for t in terms if t.lstrip("+-~?") == "all"), None)
        n = spf_lookup_count(domain)
        if allq == "+":
            res.add("email.spf", FAIL, f"SPF ends in +all (anyone may send): {rec}", "Use -all or ~all.")
        elif n > 10:
            res.add("email.spf", FAIL, f"SPF needs {n} DNS lookups (limit 10: permerror at receivers): {rec}",
                    "Flatten includes or remove unused ones.")
        elif allq == "?" or (allq is None and not any(t.startswith("redirect=") for t in terms)):
            res.add("email.spf", WARN, f"SPF is neutral for other senders ({'?all' if allq else 'no all'}): {rec}",
                    "End the record with -all (or ~all).")
        else:
            res.add("email.spf", PASS, f"SPF ({n} lookups): {rec}")
        if any(t.lstrip("+-~?").startswith("ptr") for t in terms):
            res.add("email.spf.ptr", INFO, "SPF uses ptr (RFC 7208: SHOULD NOT; slow and unreliable)",
                    "Replace ptr with ip4/ip6 or include.")
    recs, st = txt_records(f"_dmarc.{domain}")
    dmarc = [r for r in recs if re.match(r"v=DMARC1\s*(;|$)", r, re.I)]
    if st == "error":
        res.add("email.dmarc", INCONCLUSIVE, "DMARC lookup failed")
    elif not dmarc:
        res.add("email.dmarc", WARN, "No DMARC record (required by Gmail/Yahoo for bulk senders)",
                f'Publish _dmarc.{domain}. TXT "v=DMARC1; p=none; rua=mailto:dmarc@{domain}", then tighten p=.')
    elif len(dmarc) > 1:
        res.add("email.dmarc", FAIL, f"{len(dmarc)} DMARC records (receivers ignore all of them)",
                "Keep a single v=DMARC1 record.")
    else:
        t = _tags(dmarc[0])
        pol = t.get("p", "").lower()
        if pol not in ("none", "quarantine", "reject"):
            res.add("email.dmarc", FAIL, f"DMARC record has no valid p= tag: {dmarc[0]}", "Set p=quarantine or p=reject.")
        elif pol == "none":
            res.add("email.dmarc", WARN, "DMARC p=none: monitoring only, spoofed mail is still delivered",
                    "Move to p=quarantine, then p=reject, once reports are clean.")
        else:
            res.add("email.dmarc", PASS, f"DMARC p={pol}" + (f", rua {t['rua']}" if t.get("rua") else ""))
        if pol in ("quarantine", "reject") and t.get("pct", "100") != "100":
            res.add("email.dmarc.pct", INFO, f"DMARC applies to pct={t.get('pct')}% of failing mail")
        if pol in ("quarantine", "reject") and t.get("sp", "").lower() == "none":
            res.add("email.dmarc.sp", INFO, "DMARC sp=none: subdomains are not protected", "Set sp=quarantine or reject.")


def analyze_tlsrpt(res, domain: str):
    recs, st = txt_records(f"_smtp._tls.{domain}")
    recs = [r for r in recs if re.match(r"v=TLSRPTv1\s*(;|$)", r, re.I)]
    if st == "error":
        res.add("email.tlsrpt", INCONCLUSIVE, "TLS-RPT lookup failed")
    elif not recs:
        res.add("email.tlsrpt", INFO, "No TLS-RPT record: you get no reports of failed TLS delivery",
                f'Publish _smtp._tls.{domain}. TXT "v=TLSRPTv1; rua=mailto:tlsrpt@{domain}".')
    else:
        rua = [u.strip() for u in _tags(recs[0]).get("rua", "").split(",") if u.strip()]
        bad = [u for u in rua if not re.match(r"(mailto:[^@\s]+@[^@\s]+|https://\S+)$", u, re.I)]
        if not rua or bad or len(recs) > 1:
            res.add("email.tlsrpt", WARN, f"Invalid TLS-RPT record: {recs[0]}" + (" (multiple records)" if len(recs) > 1 else ""),
                    "rua must be a comma-separated list of mailto: or https: URIs (RFC 8460).")
        else:
            res.add("email.tlsrpt", PASS, f"TLS-RPT reports go to {', '.join(rua)}")


def mx_hosts(domain: str) -> tuple[list[str], str]:
    a = dns_lookup(domain, "MX")
    hosts = [str(r.exchange).rstrip(".").lower() for r in sorted(a.records, key=lambda r: r.preference)]
    return hosts, a.status


def mta_sts_matches(host: str, patterns: list[str]) -> bool:
    for p in patterns:
        p = p.lower().rstrip(".")
        if p.startswith("*."):
            if host.endswith(p[1:]) and "." not in host[:-len(p) + 1]:
                return True
        elif host == p:
            return True
    return False


def parse_mta_sts_policy(text: str) -> dict:
    pol: dict = {"mx": []}
    for line in text.splitlines():
        k, _, v = line.partition(":")
        k, v = k.strip().lower(), v.strip()
        if k == "mx":
            pol["mx"].append(v)
        elif k:
            pol.setdefault(k, v)
    return pol


def analyze_mta_sts(res, domain: str, mx: list[str]):
    recs, st = txt_records(f"_mta-sts.{domain}")
    recs = [r for r in recs if re.match(r"v=STSv1\s*(;|$)", r, re.I)]
    if st == "error":
        res.add("email.mta_sts", INCONCLUSIVE, "MTA-STS lookup failed")
        return None
    if not recs:
        res.add("email.mta_sts", INFO, "No MTA-STS: senders fall back to opportunistic (downgradable) TLS",
                "Publish an MTA-STS policy (RFC 8461), starting with mode: testing.")
        return None
    host = f"mta-sts.{domain}"
    try:
        status, headers, body = _http(host, 443, "/.well-known/mta-sts.txt", insecure=False)
    except ssl.SSLCertVerificationError as e:
        res.add("email.mta_sts", FAIL, f"MTA-STS policy host {host} has an invalid certificate "
                f"({e.verify_message}): senders treat the policy as absent", "Serve the policy with a valid certificate.")
        return None
    except (OSError, ssl.SSLError, http.client.HTTPException) as e:
        res.add("email.mta_sts", FAIL, f"MTA-STS record published but the policy at https://{host}/.well-known/"
                f"mta-sts.txt is unreachable ({e})", "Serve the policy file, or remove the _mta-sts record.")
        return None
    if status != 200:
        res.add("email.mta_sts", FAIL, f"MTA-STS policy fetch returned HTTP {status} (redirects are not followed)",
                "Serve the policy with status 200 at the exact URL.")
        return None
    pol = parse_mta_sts_policy(body.decode("utf-8", "replace"))
    mode = pol.get("mode", "").lower()
    try:
        age = int(pol.get("max_age", ""))
    except ValueError:
        age = -1
    if pol.get("version") != "STSv1" or mode not in ("enforce", "testing", "none") or age < 0:
        res.add("email.mta_sts", FAIL, "MTA-STS policy is malformed (needs version: STSv1, mode, max_age)",
                "Fix the policy file (RFC 8461 3.2).")
        return None
    unmatched = [h for h in mx if not mta_sts_matches(h, pol["mx"])]
    if unmatched and mode != "none":
        res.add("email.mta_sts.mx", FAIL if mode == "enforce" else WARN,
                f"MX host(s) not covered by the policy's mx patterns: {', '.join(unmatched)}"
                + (" (senders will refuse to deliver to them)" if mode == "enforce" else ""),
                "Add matching mx: lines to the policy.")
    if mode == "enforce":
        res.add("email.mta_sts", PASS, f"MTA-STS mode enforce, max_age {age}s, mx {', '.join(pol['mx'])}")
    else:
        res.add("email.mta_sts", WARN, f"MTA-STS mode {mode}: TLS failures are reported, not blocked",
                "Move to mode: enforce once TLS-RPT reports are clean.")
    if age < 86400:
        res.add("email.mta_sts.max_age", WARN, f"MTA-STS max_age {age}s (under a day): little protection between "
                "fetches", "Use max_age of at least 604800 (a week); RFC 8461 suggests weeks.")
    return pol


def dkim_key_strength(record: str) -> tuple[str, str, str]:
    """(status, detail, fix) for one DKIM key record."""
    t = _tags(record)
    k = t.get("k", "rsa").lower()
    p = re.sub(r"\s+", "", t.get("p", ""))
    if not p:
        return INFO, "revoked (empty p=)", ""
    try:
        raw = base64.b64decode(p + "=" * (-len(p) % 4))
    except ValueError:
        return FAIL, "p= is not valid base64", "Republish the key."
    if k == "ed25519":
        return (PASS, "Ed25519 (RFC 8463)", "") if len(raw) == 32 else (FAIL, "malformed Ed25519 key", "Republish it.")
    try:
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        key = load_der_public_key(raw)
    except ValueError:
        return FAIL, "p= is not a valid public key", "Republish the key."
    if not isinstance(key, rsa.RSAPublicKey):
        return INFO, f"key type {type(key).__name__}", ""
    bits = key.key_size
    if bits < 1024:
        return FAIL, f"RSA {bits} bits (receivers reject under 1024, RFC 8301)", "Rotate to RSA 2048 or Ed25519."
    if bits < 2048:
        return WARN, f"RSA {bits} bits (RFC 8301: SHOULD be 2048)", "Rotate to RSA 2048."
    return PASS, f"RSA {bits} bits", ""


def analyze_dkim(res, domain: str, selectors: list[str], guess: bool = True):
    tried, found = [], 0
    candidates = list(dict.fromkeys(selectors + (DKIM_GUESSES if guess else [])))
    if not candidates:
        res.add("email.dkim", SKIP, "No DKIM selectors to check (--no-dkim-guess without --dkim-selector)")
        return
    for i, sel in enumerate(candidates):
        if i and sel not in selectors:
            time.sleep(DKIM_DELAY)
        tried.append(sel)
        recs, _ = txt_records(f"{sel}._domainkey.{domain}")
        recs = [r for r in recs if "p=" in r]
        if not recs:
            if sel in selectors:
                res.add(f"email.dkim.{sel}", WARN, f"No DKIM key at {sel}._domainkey.{domain}",
                        "Check the selector name.")
            continue
        found += 1
        st, detail, fix = dkim_key_strength(recs[0])
        res.add(f"email.dkim.{sel}", st, f"DKIM selector {sel}: {detail}", fix)
        t = _tags(recs[0])
        h = [x.strip().lower() for x in t.get("h", "").split(":") if x.strip()]
        if h and "sha256" not in h:
            res.add(f"email.dkim.{sel}.hash", WARN, f"DKIM selector {sel} allows only {', '.join(h)} "
                    "(RFC 8301: sha1 MUST NOT be used for signing)", "Use h=sha256 or drop h=.")
        if "y" in [x.strip() for x in t.get("t", "").split(":")]:
            res.add(f"email.dkim.{sel}.testing", INFO, f"DKIM selector {sel} is in testing mode (t=y)")
    if not found:
        res.add("email.dkim", INCONCLUSIVE, f"No DKIM key found among {len(tried)} selector(s) "
                f"({'user-given and ' if selectors else ''}{'common names' if guess else 'no guessing'}); "
                "providers with random selectors (e.g. Amazon SES) cannot be found this way",
                "Pass --dkim-selector with the s= value from a received message's DKIM-Signature header.")


def _smtp_tls(host: str, ctx: ssl.SSLContext):
    """EHLO, STARTTLS, EHLO, QUIT. Never sends MAIL FROM. Returns (version, cipher, leaf DER, chain DERs)."""
    s = smtplib.SMTP(host, SMTP_PORT, timeout=TIMEOUT)
    try:
        s.ehlo()
        if not s.has_extn("starttls"):
            return None
        s.starttls(context=ctx)
        sock = s.sock
        chain = list(sock.get_unverified_chain() or []) if hasattr(sock, "get_unverified_chain") else []
        info = (sock.version(), sock.cipher(), sock.getpeercert(binary_form=True), chain)
        s.ehlo()
        return info
    finally:
        try:
            s.quit()
        except (smtplib.SMTPException, OSError):
            s.close()


def analyze_tlsa(res, mx: str, leaf: bytes | None, chain: list[bytes]):
    a = dns_lookup(f"_25._tcp.{mx}", "TLSA")
    if not a.records:
        return False
    if leaf is None:
        res.add(f"email.dane.{mx}", INFO, f"TLSA published for {mx} but no certificate to compare (STARTTLS not reached)")
        return True
    certs = [x509.load_der_x509_certificate(d) for d in (chain or [leaf])]
    matched, pkix = False, False
    for r in a.records:
        if r.usage in (0, 1):
            pkix = True
        pool = certs[:1] if r.usage in (1, 3) else certs[1:] if len(certs) > 1 else certs
        for c in pool:
            data = c.public_bytes(serialization.Encoding.DER) if r.selector == 0 else \
                c.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            digest = {0: data, 1: hashlib.sha256(data).digest(), 2: hashlib.sha512(data).digest()}.get(r.mtype)
            if digest == r.cert:
                matched = True
    if pkix:
        res.add(f"email.dane.{mx}.usage", WARN, f"TLSA for {mx} uses PKIX usage 0/1 (RFC 7672: SHOULD NOT for SMTP)",
                "Use DANE-EE(3) or DANE-TA(2) records.")
    if matched:
        res.add(f"email.dane.{mx}", PASS, f"TLSA for {mx} matches the presented certificate "
                "(the record's DNSSEC status is not verified here)")
    else:
        res.add(f"email.dane.{mx}", FAIL, f"TLSA for {mx} matches no presented certificate: DANE-enforcing senders "
                "defer mail", "Publish TLSA for the current key before rolling it (3 1 1 recommended).")
    return True


def check_mx_tls(res, domain: str, mx: list[str], verify_cafile=None):
    reached = timeouts = 0
    for host in mx[:5]:
        hosted = next((v for k, v in HOSTED_MX.items() if host == k or host.endswith("." + k)), None)
        note = f" (hosted by {hosted}: reflects the provider's configuration)" if hosted else ""
        cert_error = None
        try:
            info = _smtp_tls(host, ssl.create_default_context(cafile=verify_cafile))
        except ssl.SSLCertVerificationError as e:
            cert_error = e.verify_message or str(e)
            try:
                info = _smtp_tls(host, _legacy_ctx())
            except (OSError, ssl.SSLError, smtplib.SMTPException) as e2:
                res.add(f"email.smtp.{host}", INCONCLUSIVE, f"{host}: STARTTLS failed after a certificate error: {e2}")
                continue
        except (socket.timeout, TimeoutError, ConnectionRefusedError, OSError, smtplib.SMTPException) as e:
            if isinstance(e, (socket.timeout, TimeoutError)) or "timed out" in str(e):
                timeouts += 1
            res.add(f"email.smtp.{host}", INCONCLUSIVE, f"{host}:{SMTP_PORT} not reachable ({e})")
            continue
        reached += 1
        if info is None:
            res.add(f"email.smtp.{host}", FAIL, f"{host} does not offer STARTTLS: mail arrives in cleartext{note}",
                    "Enable STARTTLS on the mail server.")
            analyze_tlsa(res, host, None, [])
            continue
        version, cipher, leaf, chain = info
        if version in ("TLSv1", "TLSv1.1", "SSLv3"):
            res.add(f"email.smtp.{host}", FAIL, f"{host} negotiates {version} ({cipher[0]}){note}",
                    "Allow only TLS 1.2 and 1.3.")
        else:
            res.add(f"email.smtp.{host}", PASS, f"{host} STARTTLS {version} {cipher[0]}{note}")
        if cert_error:
            res.add(f"email.smtp.{host}.cert", WARN, f"{host} certificate does not verify ({cert_error}): fatal for "
                    "senders under MTA-STS enforce or DANE-TA", "Use a publicly trusted certificate matching the MX name.")
        analyze_tlsa(res, host, leaf, chain)
    if not reached and timeouts:
        res.add("email.smtp", INCONCLUSIVE, f"No MX answered on port {SMTP_PORT}: outbound port 25 is often blocked "
                "by ISPs and clouds", "Re-run from a host with outbound port 25, or use --no-smtp.")


def analyze_bimi(res, domain: str):
    recs, st = txt_records(f"default._bimi.{domain}")
    recs = [r for r in recs if re.match(r"v=BIMI1\s*(;|$)", r, re.I)]
    if not recs:
        return  # BIMI is optional branding; absence is not reported
    t = _tags(recs[0])
    logo, ev = t.get("l", ""), t.get("a", "")
    bad = [f"{k}={v}" for k, v in (("l", logo), ("a", ev)) if v and not v.lower().startswith("https://")]
    if bad:
        res.add("email.bimi", WARN, f"BIMI URIs must use https: {', '.join(bad)}", "Serve the logo and VMC over HTTPS.")
        return
    if not ev:
        res.add("email.bimi", INFO, f"BIMI logo {logo or '(none)'} without a Verified Mark Certificate (a=): most "
                "mailbox providers will not show it")
        return
    u = urllib.parse.urlsplit(ev)
    h = (u.hostname or "").lower()
    if not (h == domain or h.endswith("." + domain)):
        res.add("email.bimi", INFO, f"BIMI VMC at {ev} is on another host; not fetched (only the domain is contacted)")
        return
    try:
        status, _, body = _http(h, u.port or 443, u.path + (f"?{u.query}" if u.query else ""), insecure=False)
        certs = x509.load_pem_x509_certificates(body) if status == 200 else []
    except ssl.SSLCertVerificationError as e:
        res.add("email.bimi", WARN, f"BIMI VMC host {h} has an invalid certificate ({e.verify_message})")
        return
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as e:
        res.add("email.bimi", WARN, f"BIMI VMC at {ev} could not be read as PEM certificates ({e})",
                "Serve the VMC chain as PEM at the a= URL.")
        return
    if not certs:
        res.add("email.bimi", WARN, f"BIMI VMC at {ev} returned no certificate (HTTP {status})")
        return
    leaf, now = certs[0], dt.datetime.now(dt.timezone.utc)
    if leaf.not_valid_after_utc < now:
        res.add("email.bimi", FAIL, f"BIMI VMC expired {leaf.not_valid_after_utc:%Y-%m-%d}: the logo is not shown",
                "Renew the Verified Mark Certificate.")
    else:
        res.add("email.bimi", PASS, f"BIMI VMC for {leaf.subject.rfc4514_string()[:80]} valid until "
                f"{leaf.not_valid_after_utc:%Y-%m-%d} ({len(certs)} certificate(s) served)")


def audit_email(domain: str, profile=None, dkim_selectors=(), dkim_guess=True, smtp=True) -> TargetResult:
    domain = domain.strip().rstrip(".").lower()
    res = TargetResult("email", domain)
    if dns is None:
        res.add("email.lookup", SKIP, "dnspython not installed; email checks skipped", "pip install dnspython")
        return res
    mx, st = mx_hosts(domain)
    if st == "error":
        res.add("email.lookup", INCONCLUSIVE, f"MX lookup for {domain} failed", "Check the resolver / network.")
        return res
    if st == "nxdomain":
        res.add("email.lookup", FAIL, f"{domain} does not exist (NXDOMAIN)")
        return res
    if mx == [""] or mx == ["."]:
        res.add("email.mx", INFO, f"{domain} publishes a null MX (accepts no mail); only SPF/DMARC apply")
        mx = []
    elif not mx:
        res.add("email.mx", INFO, f"{domain} has no MX record (mail goes to its A/AAAA, if any)")
    else:
        res.add("email.mx", INFO, f"MX: {', '.join(mx)}")
    analyze_spf_dmarc(res, domain)
    spf, _ = spf_record(domain)
    if not mx and st == "ok" and [r.lower().split() for r in spf] == [["v=spf1", "-all"]]:
        res.add("email.dkim", INFO, "Null MX and SPF -all: the domain declares it sends and receives no mail; "
                "DKIM not checked")
    else:
        analyze_dkim(res, domain, list(dkim_selectors), dkim_guess)
    if mx:
        analyze_mta_sts(res, domain, mx)
        analyze_tlsrpt(res, domain)
        analyze_bimi(res, domain)
        if smtp:
            check_mx_tls(res, domain, mx)
        else:
            res.add("email.smtp", SKIP, "MX STARTTLS checks skipped (--no-smtp); DANE not compared")
    return res


# --------------------------------------------------------------------------
# X3 CBOM export (CycloneDX 1.6 cryptographic-asset components)
# --------------------------------------------------------------------------
# name: (primitive, mode, parameterSetIdentifier, classicalSecurityLevel, nistQuantumSecurityLevel, cryptoFunctions)
# Quantum levels: classical public-key = 0; AES-128 = 1, AES-256 = 5 (NIST PQ categories); SHA-256 = 2,
# SHA-384 = 4; ML-KEM-512/768/1024 = 1/3/5; hybrids take their ML-KEM level. Broken algorithms get 0.
_ALG = {
    "AES-128-GCM": ("ae", "gcm", "128", 128, 1, ["encrypt", "decrypt"]),
    "AES-256-GCM": ("ae", "gcm", "256", 256, 5, ["encrypt", "decrypt"]),
    "AES-128-CCM": ("ae", "ccm", "128", 128, 1, ["encrypt", "decrypt"]),
    "AES-128-CCM-8": ("ae", "ccm", "128", 128, 1, ["encrypt", "decrypt"]),
    "AES-128-CBC": ("block-cipher", "cbc", "128", 128, 1, ["encrypt", "decrypt"]),
    "AES-256-CBC": ("block-cipher", "cbc", "256", 256, 5, ["encrypt", "decrypt"]),
    "ChaCha20-Poly1305": ("ae", None, "256", 256, 5, ["encrypt", "decrypt"]),
    "3DES-CBC": ("block-cipher", "cbc", "168", 112, 0, ["encrypt", "decrypt"]),
    "RC4": ("stream-cipher", None, "128", 0, 0, ["encrypt", "decrypt"]),
    "HMAC-SHA1": ("mac", None, None, 128, 0, ["tag"]),
    "HMAC-MD5": ("mac", None, None, 0, 0, ["tag"]),
    "HMAC-SHA256": ("mac", None, None, 256, 2, ["tag"]),
    "HMAC-SHA384": ("mac", None, None, 384, 4, ["tag"]),
    "SHA-256": ("hash", None, "256", 128, 2, ["digest", "keyderive"]),
    "SHA-384": ("hash", None, "384", 192, 4, ["digest", "keyderive"]),
    "ECDHE": ("key-agree", None, None, None, 0, ["keygen"]),
    "DHE": ("key-agree", None, None, None, 0, ["keygen"]),
    "RSA key transport": ("pke", None, None, None, 0, ["encapsulate", "decapsulate"]),
    "ECDSA": ("signature", None, None, None, 0, ["sign", "verify"]),
    "RSA": ("signature", None, None, None, 0, ["sign", "verify"]),
    "x25519": ("key-agree", None, None, 128, 0, ["keygen"]),
    "x448": ("key-agree", None, None, 224, 0, ["keygen"]),
    "secp256r1": ("key-agree", None, None, 128, 0, ["keygen"]),
    "secp384r1": ("key-agree", None, None, 192, 0, ["keygen"]),
    "secp521r1": ("key-agree", None, None, 256, 0, ["keygen"]),
    "ffdhe2048": ("key-agree", None, "2048", 103, 0, ["keygen"]),
    "ffdhe3072": ("key-agree", None, "3072", 125, 0, ["keygen"]),
    "ffdhe4096": ("key-agree", None, "4096", 150, 0, ["keygen"]),
    "ffdhe6144": ("key-agree", None, "6144", 175, 0, ["keygen"]),
    "ffdhe8192": ("key-agree", None, "8192", 192, 0, ["keygen"]),
    "MLKEM512": ("kem", None, "512", 128, 1, ["encapsulate", "decapsulate"]),
    "MLKEM768": ("kem", None, "768", 192, 3, ["encapsulate", "decapsulate"]),
    "MLKEM1024": ("kem", None, "1024", 256, 5, ["encapsulate", "decapsulate"]),
    "X25519MLKEM768": ("kem", None, "768", 128, 3, ["encapsulate", "decapsulate"]),
    "SecP256r1MLKEM768": ("kem", None, "768", 128, 3, ["encapsulate", "decapsulate"]),
    "SecP384r1MLKEM1024": ("kem", None, "1024", 192, 5, ["encapsulate", "decapsulate"]),
    "X25519Kyber768Draft00": ("kem", None, "768", 128, 3, ["encapsulate", "decapsulate"]),
}
# Status of the algorithm itself (not of the suites using it); names not in _ALG take their suite's status.
_ALG_STATUS = {"3DES-CBC": FAIL, "RC4": FAIL, "HMAC-MD5": FAIL, "AES-128-CBC": WARN, "AES-256-CBC": WARN,
               "RSA key transport": WARN, "AES-128-CCM-8": WARN, "X25519Kyber768Draft00": WARN}
_CODE_BY_NAME = {v: k for k, v in {**CIPHER_NAMES, **TLS13_SUITE_NAMES}.items()}


def suite_algorithms(name: str) -> list[str]:
    """Algorithms making up a TLS suite (OpenSSL TLS 1.2 name or IANA TLS 1.3 name)."""
    if name.startswith("TLS_"):
        bulk = {"TLS_AES_128_GCM_SHA256": "AES-128-GCM", "TLS_AES_256_GCM_SHA384": "AES-256-GCM",
                "TLS_CHACHA20_POLY1305_SHA256": "ChaCha20-Poly1305", "TLS_AES_128_CCM_SHA256": "AES-128-CCM",
                "TLS_AES_128_CCM_8_SHA256": "AES-128-CCM-8"}.get(name, name)
        return [bulk, "SHA-384" if name.endswith("SHA384") else "SHA-256"]
    out = []
    if name.startswith("ECDHE-"):
        out.append("ECDHE")
    elif name.startswith(("DHE-", "EDH-")):
        out.append("DHE")
    elif not re.match(r"^(?:ADH|AECDH|PSK|SRP|DH|ECDH)-", name):
        out.append("RSA key transport")
    if "-ECDSA-" in name:
        out.append("ECDSA")
    elif re.match(r"^(?:ECDHE|DHE|EDH)-RSA-", name):
        out.append("RSA")
    m = re.search(r"AES(128|256)?-GCM", name)
    aead = bool(m) or "CHACHA20" in name
    if m:
        out.append(f"AES-{m.group(1) or '128'}-GCM")
    elif "CHACHA20" in name:
        out.append("ChaCha20-Poly1305")
    elif (m := re.search(r"AES(128|256)", name)):
        out.append(f"AES-{m.group(1)}-CBC")
    elif "DES-CBC3" in name:
        out.append("3DES-CBC")
    elif "RC4" in name:
        out.append("RC4")
    else:
        out.append(re.sub(r"-(?:SHA\d*|MD5)$", "", name.split("-", 1)[-1]) or name)
    tail = name.rsplit("-", 1)[-1]
    if aead:
        out.append("SHA-384" if tail == "SHA384" else "SHA-256")
    else:
        out.append({"SHA": "HMAC-SHA1", "MD5": "HMAC-MD5", "SHA256": "HMAC-SHA256",
                    "SHA384": "HMAC-SHA384"}.get(tail, "HMAC-SHA1"))
    return out


def _alg_component(ref, name, status, extra_props=None):
    prim, mode, param, classical, quantum, funcs = _ALG.get(name, ("unknown", None, None, None, None, ["unknown"]))
    ap = {"primitive": prim, "executionEnvironment": "unknown", "implementationPlatform": "unknown",
          "cryptoFunctions": funcs}
    if mode:
        ap["mode"] = mode
    if param:
        ap["parameterSetIdentifier"] = param
    if classical is not None:
        ap["classicalSecurityLevel"] = classical
    if quantum is not None:
        ap["nistQuantumSecurityLevel"] = quantum
    ap.update(extra_props or {})
    return {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap},
            "properties": [{"name": "crypto-audit:status", "value": status}]}


def _worst(*statuses) -> str:
    return max(statuses, key=SEVERITY_ORDER.get, default=PASS)


def build_cbom(results, now: dt.datetime | None = None) -> dict:
    now = now or dt.datetime.now(dt.timezone.utc)
    components, services, deps = [], [], []
    for r in results:
        if r.kind != "site" or not r.facts:
            continue
        f, t = r.facts, r.target
        by = {x.check: x.status for x in r.findings}
        algs: dict[str, dict] = {}

        def alg(name, status=PASS, extra=None):
            ref = f"{t}/algorithm/{name}"
            if ref in algs:
                p = algs[ref]["properties"][0]
                p["value"] = _worst(p["value"], status)
            else:
                algs[ref] = _alg_component(ref, name, status, extra)
            return ref

        svc = f"{t}/service"
        services.append({"bom-ref": svc, "name": t, "endpoints": [f"https://{t}"]})
        svc_deps = []
        group_refs = [alg(g, _ALG_STATUS.get(g, PASS)) for g in f.get("groups", [])]
        versions = list(f.get("tls_versions", []))
        versions += [v for v in ("SSLv2", "SSLv3") if by.get(f"tls.{v}") == FAIL]
        for v in versions:
            suites = (f.get("tls12_ciphers", []) if v == "TLSv1.2" else
                      f.get("tls13_suites", []) if v == "TLSv1.3" else [])
            cs, proto_algs = [], []
            for name in suites:
                st = PASS if name.startswith("TLS_") else classify_cipher(name)[0]
                refs = [alg(a, _ALG_STATUS.get(a, PASS if a in _ALG else st)) for a in suite_algorithms(name)]
                proto_algs += refs
                item = {"name": name, "algorithms": refs}
                code = _CODE_BY_NAME.get(name)
                if code is not None:
                    item["identifiers"] = [f"0x{code >> 8:02X}", f"0x{code & 0xFF:02X}"]
                cs.append(item)
            pref = f"{t}/protocol/{v}"
            pp = {"type": "tls", "version": v.replace("TLSv", "").replace("SSLv", "")}
            if cs:
                pp["cipherSuites"] = cs
            if v == "TLSv1.3" and group_refs:
                pp["cryptoRefArray"] = group_refs
                proto_algs += group_refs
            components.append({"type": "cryptographic-asset", "bom-ref": pref, "name": v,
                               "cryptoProperties": {"assetType": "protocol", "protocolProperties": pp},
                               "properties": [{"name": "crypto-audit:status", "value": by.get(f"tls.{v}", PASS)}]})
            deps.append({"ref": pref, "dependsOn": list(dict.fromkeys(proto_algs))})
            svc_deps.append(pref)
        if "cert_alg" in f:
            key_name = {"rsa": f"RSA-{f['cert_bits']}", "ecdsa": f"ECDSA-{f.get('cert_curve', '')}",
                        "eddsa": "EdDSA", "dsa": f"DSA-{f['cert_bits']}"}.get(f["cert_alg"], f["cert_alg"])
            key_ref = alg(key_name, by.get("cert.key", PASS),
                          {"primitive": "signature", "cryptoFunctions": ["verify"], "nistQuantumSecurityLevel": 0}
                          | ({"curve": f["cert_curve"]} if f.get("cert_curve") else {}))
            sig_ref = alg(f.get("cert_sigalg", "unknown"), by.get("cert.sighash", PASS),
                          {"primitive": "signature", "cryptoFunctions": ["verify"], "nistQuantumSecurityLevel": 0})
            cref = f"{t}/certificate/{f.get('cert_sha256', 'leaf')[:16]}"
            cert_status = _worst(*(s for c, s in by.items() if c.startswith("cert.")))
            components.append({"type": "cryptographic-asset", "bom-ref": cref, "name": f.get("cert_subject") or t,
                               "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                                   "subjectName": f.get("cert_subject", ""), "issuerName": f.get("cert_issuer", ""),
                                   "notValidBefore": f.get("cert_not_before"),
                                   "notValidAfter": f.get("cert_not_after"),
                                   "signatureAlgorithmRef": sig_ref, "subjectPublicKeyRef": key_ref,
                                   "certificateFormat": "X.509", "certificateExtension": "crt"}},
                               "properties": [{"name": "crypto-audit:status", "value": cert_status},
                                              {"name": "crypto-audit:sha256", "value": f.get("cert_sha256", "")}]})
            deps.append({"ref": cref, "dependsOn": [key_ref, sig_ref]})
            svc_deps.append(cref)
        components += algs.values()
        deps.append({"ref": svc, "dependsOn": svc_deps})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "tools": {"components": [{"type": "application", "name": "crypto_audit",
                                                   "version": TOOL_VERSION}]}},
            "components": components, "services": services, "dependencies": deps}


def write_html(results, path):
    rows = []
    for r in results:
        rows.append(f"<h2>[{r.kind}] {html.escape(r.target)}</h2><table><tr><th>Status</th><th>Check</th><th>Detail</th><th>Fix</th></tr>")
        for f in r.findings:
            rows.append(f"<tr class='{f.status}'><td>{f.status}</td><td>{html.escape(f.check)}</td>"
                        f"<td>{html.escape(f.detail)}</td><td>{html.escape(f.fix)}{refs_html(f)}</td></tr>")
        rows.append("</table>")
    css = ("body{font-family:system-ui,sans-serif;margin:2em}table{border-collapse:collapse;width:100%}"
           "td,th{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top}"
           ".FAIL td:first-child{background:#f8d0d0}.WARN td:first-child{background:#fbeec0}"
           ".PASS td:first-child{background:#d4f0d4}.INFO td:first-child{background:#d6ecf6}"
           ".INCONCLUSIVE td:first-child{background:#e6dcf2}")
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>Crypto audit</title><style>{css}</style>"
                 f"</head><body><h1>Encryption audit report</h1><p>Generated {ts}</p>{''.join(rows)}</body></html>")


def parse_targets(path):
    out = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) != 2 or parts[0] not in ("site", "apk", "ipa", "dns", "email"):
                raise ValueError(f"{path}:{n}: expected 'site host[:port]' | 'apk path' | 'ipa path' | 'dns domain'"
                                 " | 'email domain'")
            out.append((parts[0], parts[1]))
    return out


def exit_code(results, fail_on):
    worst = max((SEVERITY_ORDER[r.worst] for r in results), default=0)
    threshold = SEVERITY_ORDER[FAIL if fail_on == "fail" else WARN]
    return 1 if fail_on != "none" and worst >= threshold else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Outside-in encryption configuration audit (authorized targets only).")
    ap.add_argument("--site", action="append", default=[], help="host[:port] (default port 443)")
    ap.add_argument("--apk", action="append", default=[])
    ap.add_argument("--ipa", action="append", default=[])
    ap.add_argument("--dns", action="append", default=[], metavar="DOMAIN",
                    help="DNS checks: DNSSEC, CAA, HTTPS record/ECH (needs dnspython)")
    ap.add_argument("--email", action="append", default=[], metavar="DOMAIN",
                    help="email checks: SPF/DMARC, DKIM, MTA-STS, TLS-RPT, MX STARTTLS, DANE (needs dnspython)")
    ap.add_argument("--dkim-selector", action="append", default=[], metavar="SEL",
                    help="DKIM selector to check (the s= of a DKIM-Signature); tried before common names")
    ap.add_argument("--no-dkim-guess", action="store_true", help="do not try common DKIM selector names")
    ap.add_argument("--no-smtp", action="store_true", help="skip the MX STARTTLS connections (port 25)")
    ap.add_argument("--hsts-preload-api", action="store_true",
                    help="look up each site on hstspreload.org (sends the hostname to that third party)")
    ap.add_argument("--no-exposure-probe", action="store_true",
                    help="skip the requests for /.env, /.git/config and similar paths")
    ap.add_argument("--session-tokens", action="append", default=[], metavar="FILE",
                    help="analyse session tokens you collected (one per line, ~20 from separate logins)")
    ap.add_argument("--token-user", action="append", default=[], metavar="VALUE",
                    help="your username/email/ID, to detect tokens derived from it")
    ap.add_argument("--reset-email", action="append", default=[], metavar="FILE.eml",
                    help="analyse a password-reset email from your own account (set CRYPTO_AUDIT_PASSWORD "
                         "to your current password to detect reversible storage)")
    ap.add_argument("--targets", help="file with lines: site host[:port] | apk path | ipa path")
    ap.add_argument("--cafile", help="CA bundle for internal CA")
    ap.add_argument("--insecure", action="store_true", help="treat cert verification failure as INFO (dev self-signed)")
    ap.add_argument("--http-port", type=int, default=80, help="plain HTTP port for redirect check (0 = skip)")
    ap.add_argument("--openssl", default="openssl", help="OpenSSL 3.5+ binary for the ML-KEM check")
    ap.add_argument("--json", help="write JSON report")
    ap.add_argument("--html", help="write HTML report")
    ap.add_argument("--cbom", metavar="FILE", help="write a CycloneDX 1.6 CBOM (cryptographic inventory) of the sites")
    ap.add_argument("--profile", default="baseline", choices=available_profiles(),
                    help="grading baseline for site checks (default: baseline)")
    ap.add_argument("--as-of", metavar="YYYY-MM-DD",
                    help="evaluate certificate dates and dated rules (e.g. NIST IR 8547) at this date")
    ap.add_argument("--fail-on", choices=["fail", "warn", "none"], default="fail")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true", help="also show PASS/SKIP")
    a = ap.parse_args(argv)

    targets = [("site", s) for s in a.site] + [("apk", p) for p in a.apk] + [("ipa", p) for p in a.ipa]
    targets += [("dns", d) for d in a.dns] + [("email", d) for d in a.email]
    targets += [("tokens", f) for f in a.session_tokens] + [("reset", f) for f in a.reset_email]
    if a.targets:
        targets += parse_targets(a.targets)
    if not targets:
        ap.error("no targets given")
    try:
        as_of = dt.date.fromisoformat(a.as_of) if a.as_of else None
    except ValueError:
        ap.error(f"--as-of: expected YYYY-MM-DD, got {a.as_of!r}")
    profile = load_profile(a.profile, as_of)

    results = []
    for kind, t in targets:
        if kind == "site":
            results.append(audit_site(t, a.cafile, a.insecure, a.openssl, a.http_port, profile,
                                      not a.no_exposure_probe, a.hsts_preload_api))
        elif kind == "apk":
            results.append(audit_apk(t, profile))
        elif kind == "tokens":
            results.append(audit_tokens(t, a.token_user, profile))
        elif kind == "reset":
            results.append(audit_reset_email(t, profile))
        elif kind == "dns":
            results.append(audit_dns(t, profile))
        elif kind == "email":
            results.append(audit_email(t, profile, a.dkim_selector, not a.no_dkim_guess, not a.no_smtp))
        else:
            results.append(audit_ipa(t))

    print_console(results, color=not a.no_color and sys.stdout.isatty(), verbose=a.verbose)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump([{**asdict(r), "worst": r.worst} for r in results], fh, indent=2)
    if a.html:
        write_html(results, a.html)
    if a.cbom:
        with open(a.cbom, "w", encoding="utf-8") as fh:
            json.dump(build_cbom(results), fh, indent=2)
    return exit_code(results, a.fail_on)


if __name__ == "__main__":
    sys.exit(main())
