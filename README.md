# crypto_audit

An outside-in audit of encryption settings for your own web apps, APIs and mobile apps (Android APK and iOS IPA). It's one Python script. It checks TLS, certificates, HTTP security headers and mobile app settings, then reports each problem with a status and a suggested fix.

> **Authorized targets only.** The tool checks configuration and does static analysis only. It doesn't exploit anything, try passwords or access servers. Run it only against systems and apps you own or have permission to test.

## Requirements

- Python 3.10+
- [`cryptography`](https://pypi.org/project/cryptography/)
- Optional: [`androguard`](https://pypi.org/project/androguard/) for APK manifest checks (skipped if not installed)
- Optional: OpenSSL 3.5+ CLI on `PATH`, or passed with `--openssl`, for the post-quantum (ML-KEM) check (skipped if not available)

```sh
pip install cryptography            # required
pip install androguard              # optional, APK manifest checks
```

## Usage

```sh
# Web app / API (port defaults to 443)
python crypto_audit.py --site api.example.com
python crypto_audit.py --site staging.example.com:8443 --site "[::1]:8443"

# Mobile apps
python crypto_audit.py --apk app-release.apk
python crypto_audit.py --ipa MyApp.ipa

# Many targets from a file, with reports
python crypto_audit.py --targets targets.txt --json report.json --html report.html
```

Targets file format (one per line, `#` starts a comment):

```text
site api.example.com
site internal.example.com:8443
apk  builds/app-release.apk
ipa  builds/MyApp.ipa
```

### Options

| Option | Description |
|---|---|
| `--site HOST[:PORT]` | Audit a TLS endpoint (repeatable). IPv6 as `[addr]:port`. |
| `--apk PATH` / `--ipa PATH` | Audit an Android / iOS app package (repeatable). |
| `--targets FILE` | Read targets from a file (format above). |
| `--cafile FILE` | CA bundle for an internal CA. |
| `--insecure` | Report certificate verification failure as INFO instead of FAIL (dev / self-signed). |
| `--http-port N` | Plain-HTTP port for the HTTPS redirect check (default `80`, `0` skips). |
| `--openssl BIN` | OpenSSL 3.5+ binary for the hybrid ML-KEM check. |
| `--json FILE` / `--html FILE` | Also write a JSON / HTML report. |
| `--fail-on {fail,warn,none}` | Exit-code threshold (default `fail`). |
| `--no-color` | Disable colored output (colors are also off when not on a TTY). |
| `-v`, `--verbose` | Also show PASS and SKIP findings. |

### Statuses and exit code

Each finding is **FAIL**, **WARN**, **INFO**, **PASS** or **SKIP**. The console shows FAIL, WARN and INFO findings with a `fix:` hint. Add `-v` to also see PASS and SKIP.

The exit code is `1` if any finding is at or above the `--fail-on` level, and `0` otherwise. You can use this to fail a CI job. For example, `--fail-on warn` fails the job on warnings too.

## What it checks

### Sites (`--site`)

- **Certificate:** chain and hostname verification, expiry (WARN at under 30 days), not-yet-valid, key type and size (RSA under 2048 bits, EC under 256 bits and DSA fail), and MD5 or SHA-1 signatures
- **Protocols:** TLS 1.0 and 1.1 accepted (FAIL), and TLS 1.3 missing (WARN)
- **Ciphers:** lists every TLS ≤1.2 cipher the server accepts and labels each one as weak (RC4, DES, NULL, EXPORT, anon and so on), without forward secrecy, CBC (non-AEAD), or strong
- **Post-quantum:** whether hybrid `X25519MLKEM768` key exchange is negotiated (INFO only, because this is a recommendation rather than a vulnerability)
- **HTTP:** HSTS present with `max-age` ≥ 180 days, `Secure` and `HttpOnly` set on cookies, and plain HTTP redirecting to HTTPS

### Android (`--apk`)

- **Manifest** (needs androguard): `usesCleartextTraffic` (taking targetSdk < 28 defaults into account), `debuggable` and `allowBackup`
- **Network Security Config:** whether one is present, which suggests certificate pinning or cleartext rules to review
- **Code and resources:** a string scan of `.dex`, `.so` and config files (see below)

### iOS (`--ipa`)

- **App Transport Security** in `Info.plist`: `NSAllowsArbitraryLoads`, web content and media exceptions, and, for each exception domain, insecure HTTP loads, minimum TLS 1.0/1.1 and disabled forward secrecy
- **Code and resources:** a string scan of the main executable and bundled config files

### Mobile string scan rules

| Rule | Status | Detects |
|---|---|---|
| `http_url` | WARN | `http://` URLs (localhost, emulator and common XML namespace hosts are ignored) |
| `ecb` | FAIL | `*/ECB/*` cipher transformations |
| `aes_default` | INFO | A bare `"AES"` string (may mean the ECB default) |
| `des`, `rc4` | FAIL | DES, 3DES and RC4 usage |
| `md5`, `sha1` | WARN | MD5 and SHA-1 digests, HMACs and signatures |
| `trust_all` | FAIL | Trust-all certificate managers (detected by name) |
| `no_hostname` | FAIL | Hostname verification turned off |
| `private_key` | FAIL | Embedded PEM private keys |
| `aws_key` | FAIL | AWS access key IDs |

Up to 64 MiB of each package is scanned, with code files first. Any files over the limit are reported as INFO.

**Limitations:** the string scan is a heuristic. Obfuscated or renamed classes, such as a custom trust manager, won't be detected, and some matches may be harmless. Review each finding in context.

## Running the tests

```sh
pip install pytest cryptography
pytest
```

The tests start local TLS and HTTP servers on `127.0.0.1` and build test APKs and IPAs. They don't need network access. The ML-KEM test is skipped unless OpenSSL 3.5+ is available.

## Notes

- Generated `*.html` reports are git-ignored because they contain internal findings. Don't commit or share them carelessly.
- APK and IPA files are git-ignored too.
