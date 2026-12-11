# crypto_audit

An outside-in audit of encryption settings for your own web apps, APIs and mobile apps (Android APK and iOS IPA). It's one Python script. It checks TLS, certificates, HTTP security headers and mobile app settings, then reports each problem with a status and a suggested fix.

> **Authorized targets only.** The tool checks configuration and does static analysis only. It doesn't exploit anything, try passwords or access servers. Run it only against systems and apps you own or have permission to test.

## Requirements

- Python 3.10+
- [`cryptography`](https://pypi.org/project/cryptography/)
- Optional: [`androguard`](https://pypi.org/project/androguard/) for APK manifest checks (skipped if not installed)
- Optional: [`dnspython`](https://pypi.org/project/dnspython/) for `--dns` (skipped if not installed)
- Optional: OpenSSL 3.5+ CLI on `PATH`, or passed with `--openssl`, for the post-quantum (ML-KEM) check (skipped if not available)

```sh
pip install cryptography            # required
pip install androguard              # optional, APK manifest checks
pip install dnspython               # optional, DNS checks
```

## Usage

```sh
# Web app / API (port defaults to 443)
python crypto_audit.py --site api.example.com
python crypto_audit.py --site staging.example.com:8443 --site "[::1]:8443"

# Mobile apps
python crypto_audit.py --apk app-release.apk
python crypto_audit.py --ipa MyApp.ipa

# Session tokens you collected (one per line) and a reset email from your own account
python crypto_audit.py --session-tokens tokens.txt --token-user me@example.com
CRYPTO_AUDIT_PASSWORD='current password' python crypto_audit.py --reset-email reset.eml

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
| `--dns DOMAIN` | DNS checks for a domain (repeatable; needs dnspython): DNSSEC, CAA, HTTPS record and ECH. Read-only queries through the system resolver. Also `dns domain` lines in `--targets`. |
| `--email DOMAIN` | Email security checks for a domain (repeatable; needs dnspython). Connects to the domain's own MX hosts on port 25 for EHLO/STARTTLS/QUIT only (never MAIL FROM); `--no-smtp` skips that. `--dkim-selector SEL` adds selectors (tried first); `--no-dkim-guess` turns off the capped list of common selector names (≤ 10 queries/s). Also `email domain` lines in `--targets`. |
| `--hsts-preload-api` | Also look up each site on hstspreload.org's status API. Off by default because it sends the hostname to that third party; the API is undocumented. |
| `--no-exposure-probe` | Skip the requests for well-known secret-bearing paths (`/.env`, `/.git/config` and about 10 others). They are on by default for `--site`. |
| `--session-tokens FILE` | Analyse session tokens you collected from your own logins: one per line, about 20 from separate logins. `--token-user VALUE` (repeatable) gives your username, email or ID, so tokens derived from it are detected. |
| `--reset-email FILE.eml` | Analyse a password-reset email from your own account. Set the environment variable `CRYPTO_AUDIT_PASSWORD` to your current password to check whether the email contains it; the value is never printed. |
| `--apk PATH` / `--ipa PATH` | Audit an Android / iOS app package (repeatable). `--apk` also takes `.aab` bundles and split-APK sets (`.apks`, `.xapk`, zipped splits). |
| `--targets FILE` | Read targets from a file (format above). |
| `--cafile FILE` | CA bundle for an internal CA. |
| `--insecure` | Report certificate verification failure as INFO instead of FAIL (dev / self-signed). |
| `--http-port N` | Plain-HTTP port for the HTTPS redirect check (default `80`, `0` skips). |
| `--openssl BIN` | OpenSSL 3.5+ binary for the hybrid ML-KEM check. |
| `--profile NAME` | Grading baseline for site checks: `baseline` (default), `mozilla-intermediate`, `mozilla-modern`, `nist`. See [Profiles](#profiles). |
| `--as-of YYYY-MM-DD` | Evaluate certificate dates and dated rules at this date, e.g. to preview NIST IR 8547 deadlines. |
| `--json FILE` / `--html FILE` | Also write a JSON / HTML report. The JSON includes each site's measured `facts` (protocols, cipher and group lists, key sizes). |
| `--cbom FILE` | Also write a CycloneDX 1.6 CBOM (cryptographic bill of materials) of the sites: each protocol, cipher suite algorithm, key exchange group and certificate as a `cryptographic-asset`, with quantum security level (0 for classical, 3 for ML-KEM-768) and the audit status in `properties`; linked service → protocol → algorithms. Useful as a cryptographic inventory (PCI DSS 12.3.3). |
| `--fail-on {fail,warn,none}` | Exit-code threshold (default `fail`). |
| `--no-color` | Disable colored output (colors are also off when not on a TTY). |
| `-v`, `--verbose` | Also show PASS and SKIP findings. |

### Statuses and exit code

Each finding is **FAIL**, **WARN**, **INFO**, **INCONCLUSIVE**, **PASS** or **SKIP**. **INCONCLUSIVE** means the check ran but could not reach a verdict (for example the HTTPS request failed); it never fails a run. **SKIP** means the check was not attempted (for example no OpenSSL 3.5). The console shows FAIL, WARN, INFO and INCONCLUSIVE findings with a `fix:` hint and their standards references (`refs:` CWE, ASVS 5.0, WSTG, PCI DSS, NIST IR 8547, MASVS). Add `-v` to also see PASS and SKIP.

Secrets found by the mobile scan (for example AWS key IDs) are never written in full: reports show a masked prefix/suffix and a SHA-256 fingerprint.

The exit code is `1` if any finding is at or above the `--fail-on` level, and `0` otherwise. You can use this to fail a CI job. For example, `--fail-on warn` fails the job on warnings too.

### Profiles

Profiles live in `profiles/profiles.json` as data. Each sets thresholds and can add date-based rules.

| Profile | What changes |
|---|---|
| `baseline` | Built-in thresholds: TLS 1.2 and 1.3, RSA >= 2048, HSTS >= 180 days, missing hybrid PQ is INFO. |
| `mozilla-intermediate` | Mozilla Server Side TLS v6.0 (vendored `profiles/mozilla_guidelines_v6.json`): TLS 1.2 cipher allowlist, HSTS >= 2 years, certificate lifetime <= 366 days, missing hybrid PQ is WARN. |
| `mozilla-modern` | As above but TLS 1.3 only, ECDSA certificates, lifetime <= 90 days. |
| `nist` | NIST IR 8547: classical signatures and key exchange are WARN from 2031-01-01 and FAIL from 2036-01-01. Combine with `--as-of` to preview. |

With a non-default profile or `--as-of`, each site result starts with an INFO line naming the profile. Mozilla profiles also end each site with a `profile.compliance` summary: PASS when every requirement that was measured is met, otherwise WARN listing each deviation (protocols, TLS 1.2 ciphers, TLS 1.3 suites, key exchange groups, certificate type, curve, signature, lifetime and RSA size, DHE size, HSTS). Anything not measured, such as OCSP stapling, is named as not evaluated. `--as-of` moves certificate dates and rule dates only; handshakes are always live.

## What it checks

### Sites (`--site`)

- **Certificate:** chain and hostname verification, expiry (WARN at under 30 days), not-yet-valid, key type and size (RSA under 2048 bits, EC under 256 bits and DSA fail), and MD5 or SHA-1 signatures
- **Lifetime vs CA/B Forum limits:** validity over the limit in force on the certificate's issue date (825 days from 2018-03-01, 398 from 2020-09-01, 200 from 2026-03-15, 100 from 2027-03-15, 47 from 2029-03-15) is FAIL for a publicly trusted chain and INFO for a private CA (`--cafile` or unverified); INFO when renewals will fall under a shorter limit
- **Chain as served** (Python 3.13+, SKIP otherwise): leaf-only or missing intermediate (WARN; breaks curl, Java and mobile clients even when browsers recover), wrong order (WARN), expired intermediate (WARN), root included or unrelated extra certificates (INFO)
- **CA distrust:** chains to a root a browser has distrusted, from `profiles/ca_distrust.json` (Chrome: Entrust/AffirmTrust after 2024-11-11, Chunghwa Telecom/NetLock after 2025-07-31, by earliest SCT). FAIL when this certificate is affected, WARN when it predates the cutoff (renewals will not be trusted), INCONCLUSIVE when there are no embedded SCTs to check
- **Protocols:** TLS 1.0 and 1.1 accepted (FAIL), and TLS 1.3 missing (WARN)
- **Legacy SSL** (hand-built hellos, since OpenSSL 3 cannot offer these): SSLv2 accepted (FAIL, DROWN) and SSLv3 accepted (FAIL, POODLE)
- **TLS 1.2 handshake features** (one raw TLS 1.2 hello; SKIP on TLS 1.3-only servers): compression accepted (FAIL, CRIME), no secure renegotiation `renegotiation_info` (WARN), no Extended Master Secret (WARN), heartbeat extension enabled (INFO, Heartbleed precondition; the bug itself is never tested)
- **Ciphers:** lists every TLS ≤1.2 cipher the server accepts and labels each one as weak (RC4, DES, NULL, EXPORT, anon and so on), without forward secrecy, CBC (non-AEAD), or strong
- **Named groups and post-quantum:** every TLS 1.3 group the server accepts (classical, ffdhe, pure ML-KEM, the hybrids X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024 and the obsolete Kyber draft 0x6399), found with one HelloRetryRequest probe per group, so no local ML-KEM support is needed. Hybrid ML-KEM missing is INFO (WARN under Mozilla profiles), since it is a recommendation rather than a vulnerability; only the Kyber draft is WARN; whether the server prefers hybrid is INFO. Deprecated TLS 1.2 curves such as secp224r1 are WARN. Without TLS 1.3, the hybrid check falls back to `openssl s_client` (OpenSSL 3.5+)
- **TLS 1.3 suites:** each suite accepted (INFO); `TLS_AES_128_CCM_8_SHA256` is WARN
- **Downgrade and interoperability:** TLS_FALLBACK_SCSV ignored (INFO; SSL Labs no longer grades it), server following the client's TLS 1.2 cipher order (WARN when that lets a weak suite be chosen, INFO when every suite is strong), GREASE intolerance (WARN)
- **Session resumption:** whether TLS 1.2 and 1.3 sessions resume (INFO) and ticket lifetime hints over 24 h (WARN)
- **DHE parameters:** prime size under 1024 bits (FAIL, Logjam) or 2048 (WARN), whether it has the well-known RFC 2409/3526/7919 shape, and whether it is a safe prime (WARN if not)
- **HTTP:** HSTS present with `max-age` ≥ 180 days, `Secure` and `HttpOnly` set on cookies, and plain HTTP redirecting to HTTPS
- **HSTS preload:** when the `preload` directive is present, `max-age` ≥ 31536000 and `includeSubDomains` are required (WARN otherwise)
- **Cookie scoping:** broken `__Host-` / `__Secure-` prefix rules and `SameSite=None` without `Secure` (WARN, browsers reject the cookie); session-like cookies without `SameSite` or with `Domain` (INFO); default framework session names such as `JSESSIONID` (INFO)
- **Header hygiene:** obsolete `Expect-CT` / `Public-Key-Pins` (INFO), weak `Referrer-Policy` (`unsafe-url` WARN, others INFO), BREACH precondition: compressed response with a token-like form field (INFO)
- **Credentials in transit** (landing page and the plain-HTTP response): password forms served over or submitting to HTTP (FAIL), password forms using GET (WARN), secret-looking parameters such as `token`, `password`, `api_key` or `;jsessionid` in links, form actions or `Location` (WARN), `WWW-Authenticate: Basic` over HTTP (FAIL)
- **JWTs** (decode-only, never verified; tokens are redacted in the report): found in cookies, `Location`, page URLs and the body. `alg: none` (FAIL); `jku`/`x5u`/`jwk` headers, path or SQL characters in `kid`, no `exp`, tokens in URLs, JWE `RSA1_5` or `zip` (WARN); HS* algorithms, lifetime over 24 h, no `aud`, personal data in the payload (INFO)
- **OIDC:** if `/.well-known/openid-configuration` exists, `none` advertised for ID-token signing (FAIL) or `RSA1_5` for encryption (WARN). The `jwks_uri` is fetched only on the target's own origin: private key members such as `d` or `k` published (FAIL), RSA keys under 2048 bits (FAIL), duplicate `kid`s (WARN)
- **security.txt** (RFC 9116):
  - **INFO:** no file (HTML soft-404 pages are treated as missing), or `Expires` more than a year ahead.
  - **WARN:** `Expires` in the past, missing, duplicated or malformed.
- **HSTS preload list** (with `--hsts-preload-api` only):
  - The list status is INFO, or PASS when preloaded.
  - **WARN:** a preloaded domain whose header no longer meets the requirements, so it may be dropped.
- **Cipher preconditions:** suites enabling RSA key exchange (ROBOT), static (EC)DH (Raccoon) and 64-bit block ciphers (Sweet32) are named (INFO). These are preconditions, not tests for the attacks

- **Page content** (the fetched page, up to 15 first-party scripts and their source maps; third-party scripts are never fetched):
  - **Secrets in JavaScript:** provider-format keys (AWS, Stripe secret, GitHub, Slack, OpenAI, Anthropic, private keys) FAIL; keys public by design (Google `AIza`, Stripe `pk_live`, Sentry DSN) INFO; generic high-entropy values under key/secret/password names WARN. Values are shown only redacted.
  - **Client-side crypto:** literal CryptoJS/WebCrypto keys, literal IVs, ECB, DES/3DES/RC4 WARN; `Math.random()` near token-like names and MD5/SHA-1 over passwords INFO.
  - **Source maps:** public `.map` files with full source WARN (INFO without source); their contents are scanned for secrets.
  - **JWTs** in scripts and source maps are analysed like those in cookies and bodies.
  - **Mixed content:** http scripts, frames and stylesheets WARN; http images and media INFO. Third-party scripts without Subresource Integrity INFO.
  - **Cache-Control:** a response setting a session cookie that is marked cacheable WARN; one merely lacking `no-store` INFO.
  - **Hash disclosure:** bcrypt/Argon2 hashes WARN; hex digests next to a password name INFO; unencrypted ASP.NET ViewState INFO.
  - **Password fields** (NIST SP 800-63B): `maxlength` below 64 WARN; `autocomplete=off` or blocked paste INFO.

- **Exposed files** (on by default; `--no-exposure-probe` skips them): about 12 GETs for paths such as `/.env`, `/.git/HEAD`, `/.git/config`, `/.htpasswd`, `/.npmrc`, `/.aws/credentials`, config backups, `/server-status` and `/phpinfo.php`. A path is reported only when its content matches the file type (for example `.git/HEAD` starting with `ref: refs/`), so single-page apps that answer every URL are not flagged. Credentials and repositories are FAIL; listings and status pages WARN. Content is never printed or downloaded further.

### Session tokens (`--session-tokens`)

- Entropy upper bound from the alphabet and the positions that vary: below 64 bits FAIL, below 128 bits WARN.
- Duplicate tokens and sequential numbers FAIL; a current Unix timestamp at the same place in every token WARN.
- A repeated 16-byte block inside a token (ECB encryption) FAIL.
- A hash (MD5, SHA-1, SHA-256) of your `--token-user` value inside a token FAIL; the value itself readable WARN; tokens decoding to JSON or an email address WARN.
- JWTs go through the JWT checks.
- With no finding the result says "no obvious weakness", never "random": these heuristics cannot prove randomness. Session rotation at login is not checked.

### Reset email (`--reset-email`)

- Your current password (from `CRYPTO_AUDIT_PASSWORD`) in the email is FAIL: the site can recover your password, so it is not stored as a hash.
- A password sent in clear text ("your new password is ...") WARN; a reset link over plain http FAIL.
- The reset token from the link goes through the session-token heuristics, using the recipient address as the user value.

### DNS (`--dns`)

- **DNSSEC:**
  - **FAIL:** a "bogus" zone that validating resolvers won't resolve: a DS at the parent with no DNSKEY, a DS matching no DNSKEY, or DNSKEY/SOA signatures that don't validate (including expired ones).
  - **WARN:** the zone isn't signed; it's signed but the parent has no DS; or every DS uses an algorithm validators treat as insecure.
  - **WARN:** an RRSIG with less than the smaller of 3 days or a quarter of its own validity left (a signer that may have stopped). Online signers with short windows aren't flagged.
  - The parent's DS is taken from the resolver; the chain above it isn't validated.
- **DNSSEC algorithms** (IANA registry, canonical per RFC 9904):
  - **FAIL:** algorithms 1/3/5/6/7/12, including RSASHA1, which RFC 9905 says MUST NOT be used for signing.
  - **WARN:** algorithm 10.
  - **PASS:** algorithms 8/13/14/15/16.
  - **WARN:** RSA keys under 2048 bits (a tool threshold, not an RFC rule).
  - **DS digests:** SHA-1 alone is WARN, and INFO next to SHA-256; GOST is FAIL.
  - **NSEC3 (RFC 9276):** iterations > 0 is WARN and > 100 is FAIL; a salt is INFO. NSEC (zone walking) is INFO.
- **CAA:** searched from the name up to the TLD (RFC 8659). It lists the allowed issuers.
  - **INFO:** no CAA record, so any CA may issue; also a missing `iodef` contact.
  - **WARN:** an unknown critical tag, which makes compliant CAs refuse to issue.
- **HTTPS record and ECH:** whether an HTTPS (SVCB) record exists and its ALPN, plus any published Encrypted Client Hello config (KEM, cipher suites, public name). All INFO.

### Email (`--email`)

- **SPF:**
  - **FAIL:** `+all`, more than one SPF record, or more than 10 DNS lookups (counted through includes and redirects).
  - **WARN:** missing, or neutral (`?all`, or no `all` at all).
  - **INFO:** uses `ptr`.
- **DMARC:**
  - **FAIL:** an invalid `p=`, or more than one record.
  - **WARN:** missing, or `p=none`.
  - **INFO:** `pct` under 100, or `sp=none`.
- **DKIM:** selectors from `--dkim-selector`, then common names.
  - **FAIL:** RSA under 1024 bits, or a malformed key.
  - **WARN:** RSA from 1024 up to 2048 bits (RFC 8301 says SHOULD be 2048), or `h=sha1` only.
  - **PASS:** RSA 2048 or more, or Ed25519.
  - **INFO:** an empty `p=` (revoked) or `t=y` (testing).
  - **INCONCLUSIVE** if nothing is found, because random selectors (e.g. Amazon SES) can't be guessed. Domains with a null MX and `v=spf1 -all` aren't checked.
- **MTA-STS:**
  - **FAIL:** the policy is unreachable, served with an invalid certificate, redirected or malformed; or an MX isn't matched under `enforce`.
  - **WARN:** mode `testing`/`none`, `max_age` under a day, or an MX not matched under `testing`.
  - **INFO:** no MTA-STS at all.
- **TLS-RPT:** a valid `rua` (mailto/https) is PASS; an invalid record is WARN; a missing one is INFO.
- **MX STARTTLS** (port 25, each MX once; a second connection only after a certificate error):
  - **FAIL:** no STARTTLS, or TLS 1.0/1.1.
  - **WARN:** a certificate that doesn't verify.
  - Google, Microsoft, Proofpoint and Mimecast MX hosts are labelled as reflecting the provider.
  - **INCONCLUSIVE** when outbound port 25 is blocked.
- **BIMI** (only if a `default._bimi` record exists):
  - **WARN:** logo or certificate URIs that aren't https.
  - **INFO:** no Verified Mark Certificate.
  - The certificate is fetched only from the domain's own hosts. An expired certificate is FAIL; a valid one is PASS (the BIMI extended key usage isn't checked yet).
- **DANE (TLSA `_25._tcp.<mx>`):**
  - **FAIL:** no record matches the presented certificate or chain.
  - **WARN:** PKIX usages 0/1 (RFC 7672).
  - The TLSA record's own DNSSEC status isn't verified.

### Android (`--apk`)

- **Containers:** an `.aab` gets its dex code scanned; its protobuf manifest is not parsed and its upload signature is not graded (Play re-signs). Split-APK sets (`.apks`, `.xapk`) get a full audit of the base APK and code and signing checks for each split, with findings prefixed by the member name.

- **Manifest** (needs androguard): `usesCleartextTraffic` (taking targetSdk < 28 defaults into account), `debuggable` and `allowBackup`
- **Network Security Config** (needs androguard): the file referenced by `android:networkSecurityConfig` is resolved through `resources.arsc` (works with obfuscated resource names) and graded:
  - cleartext in `base-config` (explicit or the targetSdk < 28 default) is FAIL; per-domain cleartext is WARN with the domains listed. On API 24+ the NSC overrides the manifest's `usesCleartextTraffic`; with minSdk < 24 the manifest result is kept as `apk.cleartext.legacy`
  - `<certificates src="user">` or `overridePins="true"` outside `debug-overrides` is FAIL; `debug-overrides` is FAIL in a debuggable build, INFO otherwise
  - targetSdk <= 23 without base trust anchors (user CAs trusted by default) is WARN; minSdk <= 23 is INFO (old devices ignore the NSC)
  - expired `pin-set` is WARN, a single pin with no backup is INFO, no pinning at all is INFO
  - custom `@raw/` trust anchors are parsed: subject and expiry (INFO), expired or RSA < 2048 (WARN)
  - Certificate Transparency disabled at targetSdk >= 37 is WARN; ECH disabled is INFO
- **Signing:** v1 (JAR) signatures and the v2/v3/v3.1 APK Signing Block are parsed directly (no androguard needed). A v1-only signature is FAIL with minSdk <= 25 (Janus, CVE-2017-13156), WARN otherwise; v1 alongside v2+ with minSdk <= 23 is INFO. v1 digests: MD5 is FAIL, SHA-1-only is WARN, when v1 is what devices verify. Signer key RSA/DSA < 2048 or EC < 256 is FAIL; the Android debug certificate is FAIL; a SHA-1/MD5 self-signed signer certificate is INFO (Android does not check it); key rotation (v3 proof-of-rotation or v3.1) is INFO; an unsigned APK is WARN.
- **Cipher calls:** every `Cipher.getInstance(...)` call site in the dex bytecode, with its transformation string resolved when it is a constant. `"AES"` with no mode (ECB by default) and `*/ECB/*` are FAIL, DES/3DES/RC4/Blowfish and textbook RSA (`NoPadding`) are FAIL, RSA PKCS#1 v1.5 is WARN, CBC/CTR is INFO, GCM/CCM/ChaCha20-Poly1305/RSA-OAEP is PASS. Arguments built at runtime are listed as unresolved (INFO) with their call sites. Stdlib only; no androguard needed.
- **Code and resources:** a string scan of `.dex`, `.so` and config files (see below)

### iOS (`--ipa`)

- **App Transport Security** in `Info.plist`: `NSAllowsArbitraryLoads`, web content and media exceptions, and, for each exception domain, insecure HTTP loads, minimum TLS 1.0/1.1 and disabled forward secrecy. App extensions (`PlugIns/*.appex`) and watch apps are graded the same way, since each runs with its own ATS. ATS keys in a framework's `Info.plist` are ignored by iOS and reported as INFO.
- **Pinning:** `NSPinnedDomains` is PASS (a single identity without backup is INFO); no `NSPinnedDomains` in the app is INFO.
- **Nested binaries:** app extension, watch app and framework executables are string-scanned too, main executable first. Algorithm-name and HTTP-URL hits found only in third-party frameworks are INFO ("Only in bundled SDK frameworks"); secrets and trust-all hits keep their severity. Flutter's `App.framework` counts as app code.
- **FairPlay encryption:** App Store downloads have an encrypted main binary (`cryptid` 1 in `LC_ENCRYPTION_INFO`). The binary is then left out of the string scan and the result is INCONCLUSIVE instead of a false clean. Audit a pre-store build (Xcode archive, ad-hoc or enterprise export) for a meaningful result.
- **Code and resources:** a string scan of the main executable and bundled config files

### Mobile string scan rules

| Rule | Status | Detects |
|---|---|---|
| `http_url` | WARN | `http://` URLs (localhost, emulator and common XML namespace hosts are ignored) |
| `ecb` | FAIL | `*/ECB/*` cipher transformations |
| `aes_default` | INFO | A bare `"AES"` string (may mean the ECB default). Dropped for APKs whose dex parsed, where the resolved cipher calls above replace it |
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
