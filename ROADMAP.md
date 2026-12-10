# crypto_audit roadmap

Tracker for the improvements recommended in the black-box encryption research
(`reports/Black box encryption audit checks.md`). Tick a box when the check is
implemented **and** has tests, then update the progress table.

**Legend**
- ⭐ recommended next: fixes results that can be wrong today
- **Mode:** `passive` (normal traffic / file reading) · `light active` (a few extra requests) · `INTRUSIVE` (opt-in only, behind `--intrusive`)
- **Pri:** High / Med / Low · **FP:** false-positive risk
- IDs (T = TLS/PKI, D = DNS/email, H = HTTP/app layer, M = mobile, X = cross-cutting, O = opt-in) match the research report

## Progress

| Phase | Theme | New deps | Done |
|---|---|---|---|
| 0 | Foundation | none | 5 / 5 |
| 1 | Free passive wins | none | 16 / 16 |
| 2 | Raw TLS engine | none | 12 / 12 |
| 3 | DNS and email | `dnspython` | 12 / 12 |
| 4 | Application layer deep | (`tomli` on 3.10) | 11 / 16 |
| 5 | Mobile deep | androguard, optional LIEF | 0 / 11 |
| 6 | Opt-in and active | optional `sslyze` (AGPL, Py ≥3.11) | 0 / 7 |
| **Total** | | | **56 / 79** |

---

## Phase 0: Foundation

Makes every later check cheaper and safer to add.

- [x] **X1** Rules-as-data profile engine: `--profile {mozilla-intermediate, mozilla-modern, nist, pci, cnsa2, ssllabs}` + `--as-of DATE` (date-based rules: cert lifetimes, NIST IR 8547). Vendor Mozilla guidelines JSON v6.0. · Pri High
  - Shipped: `baseline` (default), `mozilla-intermediate`, `mozilla-modern`, `nist` (IR 8547 2031/2036). Deferred until sources are confirmed: `pci`, `cnsa2` (secondary-source timeline), `ssllabs` (fits T21 grading), `legacy` (Mozilla 5.x old). Later: `--rules PATH` / `--mozilla-json PATH` overrides.
- [x] **X2** Standards refs on every finding (ASVS, MASTG/MASWE, CWE, WSTG, PCI DSS, NIST IR 8547) · Pri High
- [x] **X4** Secret redaction helper: masked prefix/suffix + SHA-256 fingerprint in all outputs (required before H6/H9/M7) · Pri High
- [x] **X5** Explicit "inconclusive" results (blocked port 25, crt.sh down, FairPlay binary, obfuscated args) · Pri High
- [x] **F1** Add `refs` and `mode` fields to `Finding`; shared raw `Set-Cookie` parser (stdlib `SimpleCookie` drops attributes) · Pri High

## Phase 1: Free passive wins (stdlib + `cryptography`, existing optional androguard)

### Mobile correctness fixes
- [x] ⭐ **M5** FairPlay detection: `cryptid != 0` in `LC_ENCRYPTION_INFO(_64)` → report "binary encrypted, scan unreliable" instead of a false clean · passive · FP Low · Pri High
- [x] ⭐ **M3** Resolve `Cipher.getInstance` arguments (androguard xrefs): bare `AES`/`/ECB/` FAIL, `RSA/ECB/PKCS1Padding` WARN, `/GCM/NoPadding` PASS; replaces the bare "AES" string rule · passive · FP Low · Pri High
  - Done with a stdlib dex bytecode walker (const-string → invoke-static, straight-line per method) instead of androguard; call sites match androguard's xrefs on the dev APK (14/14). Inter-procedural args stay "unresolved".
- [x] ⭐ **M1** Full Network Security Config parse: cleartext (base/per-domain), user CAs outside debug-overrides, minSdk ≤23 default trust, `overridePins`, expired/single pins, CT and ECH settings · passive · FP Low · Pri High
  - The user-CA default depends on **targetSdk** ≤23 (Android docs), not minSdk as the report says; minSdk ≤23 is reported separately (old devices ignore the NSC). The compiled-AXML decode path is not yet exercised on a real APK with an NSC: run one through before relying on it.
- [x] **M6** APK signing: v1-only with minSdk ≤25 (Janus), signer RSA <2048, SHA1/MD5 signature, Android debug cert · passive · FP Low · Pri High
  - Stdlib parse of the signing block + `cryptography` PKCS#7; matches androguard on the dev APK. The signer certificate's own SHA-1/MD5 self-signature is INFO, not FAIL (Android ignores it); the graded hash is the v1 `.SF` digest.
- [x] **M11** Run ATS check on every `Frameworks/*` and `PlugIns/*.appex` Info.plist; `NSPinnedDomains` · passive · FP Low · Pri Med
  - Frameworks run in the host process, so their ATS keys are ignored by iOS: reported as INFO, not graded like `.appex` / watch apps (deviation from the report's "run on every Frameworks/*").
- [x] **M15** Container handling: AAB, split APKs, `.apks`/`.xapk`, nested iOS bundles · passive · Pri Med
  - Follow-up: the printable-run fallback for non-dex binaries matches 3-byte runs such as `RC4` inside machine code (seen in Flutter.framework). Consider requiring NUL-bounded C strings for exact-match rules in Mach-O/ELF before X6.

### Certificates and TLS
- [x] **T1** Certificate lifetime vs CA/B Forum limit (398 d → 200 d from 2026-03-15 → 100 d 2027-03-15 → 47 d 2029-03-15) · passive · FP Low · Pri High
  - "Exceeds the next limit" is INFO (renewal note), not WARN as in the report: the current certificate is compliant.
- [x] **T2** Chain completeness and order (missing intermediates, extra roots, expired intermediates) · passive · FP Low · Pri High
  - Structural check of `get_unverified_chain()` (Python 3.13+) plus the OpenSSL verify error; no AIA `caIssuers` fetch (would contact the CA).
- [x] **T3** CA distrust table (Entrust, Chunghwa, Netlock, legacy Sectigo roots), versioned JSON with sources · passive · FP Low · Pri High
  - `profiles/ca_distrust.json`: Entrust/AffirmTrust (9 roots) and Chunghwa/NetLock (3 roots), root names and cutoffs checked against Google's posts on 2026-12-10. Not yet encoded: legacy Sectigo/COMODO schedule and eMudhra (need primary sources), Apple/Mozilla Entrust cutoffs.
- [x] **T10** Tag static RSA / static DH suites as ROBOT / Raccoon preconditions · passive · FP Low · Pri Med

### Web and API
- [x] **H1** Credentials over insecure channels: password forms posting to HTTP or via GET, credentials in URLs, Basic auth over HTTP · passive · FP Low · Pri High
  - Landing page (`/`) and the plain-HTTP response only; no crawling. Secret-looking URL parameters are matched by key name, never by value.
- [x] **H2** Cookie scoping: SameSite, `__Host-`/`__Secure-` prefixes, session cookies with `Domain` · passive · FP Low · Pri High
- [x] **H3a** JWT decode-only analysis: `alg`, `jku`/`x5u`/`jwk`, `kid`, missing `exp`/`aud`, long lifetime, PII in payload · passive · FP Low · Pri High
  - Tokens from cookies, `Location`, page URLs and the landing-page body; JS bundles not fetched. Tokens are redacted in output; never verified or forged. HS* is INFO (algorithm confusion needs the verifier's config, which is not visible).
- [x] **H4** OIDC discovery + JWKS: RSA <2048, `none`/`RSA1_5` advertised, private key members exposed · passive · FP Low · Pri High
  - `jwks_uri` is fetched only when it is on the target's own https origin (INFO otherwise). RSA <2048 in JWKS is FAIL, matching `cert.key`.
- [x] **H13** HSTS preload eligibility (`includeSubDomains`, `preload`, max-age ≥ 31536000, HSTS on redirect) · passive · FP Low · Pri Med
  - Graded only when the `preload` directive is present (a site that has not asked to be preloaded is not a finding). www-over-HTTPS not checked.
- [x] **H15** Deprecated/hygiene headers: `Expect-CT` / `Public-Key-Pins` → "remove", Referrer-Policy, BREACH hint · passive · FP Low · Pri Low
  - `Clear-Site-Data` on logout not checked (needs a logout URL). BREACH = compressed response + token-like form field, INFO only.

## Phase 2: Raw TLS engine (hand-built ClientHello + ServerHello parser, ~200–300 lines)

- [x] **E1** ClientHello builder / ServerHello + extension parser (`struct`), with tests against local servers · enabler · Pri High
  - Sends only well-formed hellos. HRR is requested with an empty `key_share` list (RFC 8446 4.2.8); a share for a group not offered is rejected with `illegal_parameter`.
- [x] **T7** SSLv3 / SSLv2 accepted (POODLE, DROWN) · passive · FP Low · Pri High
- [x] **T8** DHE parameter size and well-known primes (Logjam, <2048) · passive · FP Low · Pri High
  - Prime identity is not matched against embedded RFC 7919 constants (not transcribed from memory). Instead: well-known shape (top and bottom 64 bits set, as in RFC 2409/3526/7919) plus a Miller-Rabin safe-prime test; a non-safe prime is WARN (e.g. RFC 5114 groups).
- [x] **T9** Named-group + post-quantum enumeration and preference (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, obsolete Kyber draft 0x6399) · passive · FP Low · Pri High
  - One TLS 1.3 hello per group with an empty `key_share`; an HRR naming the group proves support (no ML-KEM code needed). `pq.hybrid_kex` now uses this result and falls back to `openssl s_client` only when TLS 1.3 enumeration is unavailable. Pure ML-KEM also counts as PQ.
  - Legacy TLS 1.2 curves (RFC 8422 deprecated: secp192r1, secp224r1, secp256k1, sect163k1, sect233k1): if alone is refused, retried with P-256/384/521 after it (ECDSA-cert servers need their curve listed). A server that prefers P-256 over an enabled legacy curve is not detected.
- [x] **T11** TLS compression (CRIME) · passive · Pri Med
- [x] **T12** Secure renegotiation (`renegotiation_info`) · passive · Pri Med
- [x] **T13** Extended Master Secret · passive · Pri Med
- [x] **T14** Session resumption, ticket lifetime and key rotation · passive · FP Med · Pri Med
  - Resumption (TLS 1.2 and 1.3, stdlib `session=`) and lifetime hint > 24 h (WARN). Ticket-key rotation is **not** checked: it needs tickets collected on different days (a stored state between runs).
- [x] **T16** Heartbeat extension advertised (Heartbleed precondition) · passive · Pri Low–Med
  - T11–T13 and T16 come from one TLS 1.2 hello (compression `[1,0]`, heartbeat offered); SKIP on TLS 1.3-only servers. Missing `renegotiation_info` is WARN, not SSL Labs' F: insecure renegotiation is only exploitable if the server renegotiates, which a passive probe cannot see.
- [x] **T17** TLS 1.3 suites, fallback SCSV, server preference, GREASE tolerance · passive · Pri Low
  - All raw probes, no `openssl s_client`. TLS 1.3 suites via HRR (one suite per hello, empty key_share). SCSV: a TLS 1.1-max hello with 0x5600; a server with TLS 1.1 disabled refuses it anyway (PASS, reported as protocol_version). Preference: the full suite list in both orders.
- [x] **T21** Mozilla / TLSRef profile compliance summary (uses X1) · passive · Pri Med–High
  - Mozilla profiles only (TLSRef not vendored). Checks record measured values in `TargetResult.facts` (also in the JSON report); the summary compares them with the vendored v6.0 configuration. Exceeding the allowlist (e.g. extra groups) is a deviation; OCSP stapling is listed as not evaluated.
- [x] **X3** CBOM export (CycloneDX 1.6 `cryptographic-asset`), `--cbom FILE`; PCI DSS 12.3.3 evidence · Pri Med–High
  - Sites only (mobile findings are not inventories). Built from `TargetResult.facts`. Field names and enums checked against `bom-1.6.schema.json` (tag 1.6) on 2026-12-10; the test validates keys, enums and ref integrity against those constraints (no `jsonschema` dependency). Algorithm status is the algorithm's own (e.g. 3DES FAIL, CBC WARN), not the worst suite using it.

## Phase 3: DNS and email (`--dns` / `--email`, adds `dnspython`)

- [x] **D1** DNSSEC presence and validity · passive · Pri High
  - Validates DS→DNSKEY→SOA with `dns.dnssec` (parent DS from the resolver; chain above not validated). RRSIG expiry WARN is relative: under min(3 days, ¼ of the signature's window). The research's flat 3 days fired on every online-signed zone (e.g. example.com's 2-day SOA signatures).
- [x] **D2** DNSSEC algorithms, DS digest, NSEC3 (RFC 9905: RSASHA1 5/7 MUST NOT) · passive · FP Very low · Pri High
  - Severities from the IANA "Use for DNSSEC Signing/Delegation" columns (RFC 9904, 9905 checked 2026-12-10). NSEC3 > 100 iterations FAIL is from RFC 9276 Appendix A (informational). RSA < 2048 WARN is labelled a tool threshold.
- [x] **D3** MTA-STS: TXT record + policy file (mode, MX match, max_age) · passive · Pri High
- [x] **D4** MX STARTTLS grading on port 25 (EHLO/STARTTLS/QUIT, no mail sent; egress pre-check → inconclusive) · light active · Pri High
  - No egress pre-check against a third-party MX (that would contact a host outside the target): if every MX times out, the result is INCONCLUSIVE with a port-25 note. First 5 MX hosts, sequential; a second connection only to grade TLS after a certificate error. `--no-smtp` skips it.
- [x] **D5** DKIM key strength (<1024 FAIL, 1024 WARN, Ed25519 PASS); user selectors first, small capped guess list, `--no-dkim-guess` · passive (light enumeration) · Pri High
  - 40 common selector names, 0.1 s apart. RSA 1025–2047 is WARN too (below RFC 8301's SHOULD 2048). Not read from `.eml` files yet.
- [x] **D6** CAA records (issuers, iodef; cross-check with T3/D11) · passive · Pri Med
- [x] **D7** TLS-RPT · passive · Pri Med
- [x] **D8** DANE/TLSA for SMTP (and HTTPS) · passive · Pri Med/Low
  - SMTP only, compared against the chain from D4 (usage 3/1 → leaf, 2/0 → issuers). The TLSA record's DNSSEC status is not validated (the MX zone may differ from the audited domain). HTTPS TLSA not done.
- [x] **D9** SPF / DMARC policy · passive · Pri Med
  - Minimal dnspython parser (no `checkdmarc`). No organizational-domain fallback for DMARC on subdomains.
- [x] **D10** HTTPS/SVCB record: ALPN, ECH config · passive · Pri Low
- [x] **D12** HSTS preload list status (hstspreload.org API; confirm endpoint) · passive (third-party) · Pri Med
  - Opt-in `--hsts-preload-api` (sends the hostname to hstspreload.org). `/api/v2/status` checked 2026-12-10: returns `name`, `status` (`preloaded`, `unknown`, ...), `bulk`, `preloadedDomain`. It is undocumented; `/preloadable` exists but its error-item shape is unconfirmed, so it is not used. The "apex includeSubDomains with HTTP-only subdomains" check is not done (needs subdomain enumeration).
- [x] **D13** security.txt, BIMI VMC · passive · Pri Low
  - security.txt runs with `--site`; BIMI with `--email`. The BIMI `a=` URI must be https (draft-brand-indicators-for-message-identification-15 4.3). The VMC is fetched only from the domain or its subdomains. Only expiry is graded: the BIMI EKU OID could not be confirmed from a primary source.

## Phase 4: Application layer deep

- [x] **H3b** JWT discovery across bodies, JS and storage (completes H3) · passive · Pri High
  - JWTs in first-party scripts and their source maps go through the H3 analyzer (cookies, body and URLs were already covered). Browser storage is out of reach without a browser.
- [x] **H5** Session-token heuristics on a small sample: charset/bit length, fixed positions, sequential/timestamp/user-derived, repeated 16-byte blocks (ECB), rotation on login · passive · FP varies · Pri High
  - `--session-tokens FILE` with `--token-user`. Entropy upper bound from alphabet and varying positions (<64 FAIL, <128 WARN), duplicates, sequential numbers, epoch timestamps at a common position, repeated 16-byte blocks, hashes of the user value, readable JSON or email. Output says "no obvious weakness", never "random". Rotation at login is not checked (needs authenticated before/after captures).
- [x] **H6** JS bundle secret scan (provider-prefix rules, then keyword + entropy; gitleaks/secretlint rules are MIT) · passive · FP Low–Med · Pri High
  - Up to 15 first-party scripts per page (5 MiB each), plus inline scripts and source maps. Provider-prefix rules: FAIL, or INFO for keys that are public by design. Generic rule: key-like name, value of 16+ characters, entropy of 3.5 or more, stopwords removed: WARN. Values are always redacted to prefix, suffix and fingerprint.
- [x] **H7** Client-side crypto misuse: hardcoded CryptoJS/WebCrypto keys and IVs, ECB, `Math.random` for tokens · passive · FP Med–High · Pri Med
  - CryptoJS literal key, DES/3DES/RC4 or ECB, literal IV, WebCrypto raw literal key: WARN. MD5/SHA-1 over a password, and Math.random() next to token-like names: INFO. Literals are masked in the snippet.
- [x] **H8** Source map exposure (one `.map` per bundle, scan `sourcesContent`) · passive · Pri Med
  - sourceMappingURL comment, SourceMap/X-SourceMap header, or `<bundle>.map`, first-party only. A map with sourcesContent is WARN; sources only is INFO; secrets found in it are reported by H6.
- [x] **H9** Short fixed list of secret-bearing paths (`/.env`, `/.git/config`, `/.git/HEAD`); validate content, not status code · light active · Pri High
  - 12 paths, each with a content validator; default on, `--no-exposure-probe` to skip. Body capped at 64 KiB; nothing beyond the listed path is fetched.
- [x] **H10** Mixed content and SRI on third-party scripts · passive · Pri Med
  - Active mixed content (script, iframe, stylesheet, object): WARN. Passive (images, media): INFO. Third-party scripts without `integrity`: INFO.
- [x] **H11** Cache-Control `no-store` on sensitive responses · passive · FP Med · Pri Med
  - Only for responses that set a session cookie. Cacheable (`public`, `s-maxage`, or `max-age` > 0 without `private`): WARN. Otherwise missing no-store: INFO.
- [x] **H12** Hash and ViewState disclosure · passive · FP Med · Pri Med
  - bcrypt/Argon2 strings: WARN, redacted. 32/40/64-hex values next to a password name: INFO. ASP.NET __VIEWSTATE that decodes as unencrypted: INFO (MAC presence can't be seen from outside).
- [x] **H14** Password-field NIST 800-63B-4 conformance (maxlength <64, paste/autofill blocked) · passive · Pri Low–Med
  - maxlength below 64: WARN (16 or less mentions a possible fixed-width column). autocomplete=off or a paste block: INFO. A missing autocomplete attribute is not flagged.
- [x] **H16** Reset-email analysis (manual input; current password in email = reversible storage) · passive · Pri Med
  - `--reset-email FILE.eml`; the current password comes from `CRYPTO_AUDIT_PASSWORD` (never printed). Password present FAIL, clear-text password sent WARN, http reset link FAIL, reset token through the H5 heuristics.
- [ ] **D11** Certificate Transparency discovery via crt.sh (issuers vs CAA, wildcard sprawl, weak keys; rate-limited, cached) · passive (third-party) · Pri High
- [ ] **T4** CT/SCT compliance (Chrome: 2 or 3 SCTs, ≥2 operators; live log list) · passive · Pri Med
- [ ] **T5** Revocation info and Must-Staple (missing OCSP alone = INFO) · passive · Pri Med
- [ ] **T6** SAN/wildcard scope, EKU/KU sanity, validation level, cross-host key reuse · passive · FP Med · Pri Low
- [ ] **T18** ALPN, HTTP/3/QUIC (Alt-Svc), ECH · passive · Pri Low

## Phase 5: Mobile deep (bytecode and Mach-O analysis)

- [ ] **X6** Library/SDK suppression: `--suppress-package`, built-in allowlist (95% of hits are in bundled SDKs) · Pri Med
- [ ] **M2** Broken TrustManager / HostnameVerifier / WebView `onReceivedSslError → proceed()` · passive · FP Med · Pri High
- [ ] **M4** Constant keys, IVs, salts, low PBKDF2 iterations, hardcoded SQLCipher passphrase · passive · FP Med · Pri High
- [ ] **M7** Secrets catalog + Firebase/GCP config (GCP service-account JSON, Azure keys, Stripe, etc.; verification is opt-in) · passive · Pri High
- [ ] **M8** RNG misuse, small key sizes, explicit providers · passive · FP Med · Pri Med
- [ ] **M9** iOS imported symbols (`CCCrypt`, `rand`, `CC_MD5`, `kSecAttrAccessibleAlways*`, `NSFileProtectionNone`); works on FairPlay binaries · passive · Pri Med
- [ ] **M10** iOS entitlements and provisioning (`get-task-allow`, data protection) · passive · Pri Med
- [ ] **M12** Embedded TLS/crypto library versions → OSV.dev CVE lookup (`--offline` to skip) · passive (public lookup) · FP Med · Pri Med
- [ ] **M13** Cross-platform extraction: Flutter `libapp.so`, React Native bundle/Hermes, Xamarin DLLs, Cordova/Capacitor · passive · Pri Med
- [ ] **M14** WebView settings combination (JS + `addJavascriptInterface` + file access, mixed content) · passive · Pri Med
- [ ] **M16** Pinning presence (OkHttp, TrustKit, Alamofire) and Keystore posture; absence = INFO · passive · Pri Low

## Phase 6: Opt-in and active (never in default runs)

Name and reference only; no exploit code in this repo. Require `--intrusive` (and an explicit authorization flag).

- [ ] **T15** TLS 1.3 0-RTT / early data acceptance · opt-in · Pri Med
- [ ] **T19** SSH post-quantum key exchange, STARTTLS services (IMAP, POP3, LDAP, DB ports) · opt-in · Pri Low–Med
- [ ] **T20** Client-initiated renegotiation (one attempt only) · mildly INTRUSIVE · Pri Med
- [ ] **O1** Delegate Heartbleed / CCS injection / ROBOT confirmation to sslyze (optional extra) · INTRUSIVE
- [ ] **O2** Live OCSP/CRL revocation queries (`--phone-out`) · light active
- [ ] **O3** TLS sweep of CT-discovered subdomains (`--active-subdomains` + scope regex) · light active
- [ ] **O4** Live verification of found keys / open Firebase DBs · INTRUSIVE

---

## Before encoding: unverified claims

From the research report; confirm against primary sources before turning into rules.

- [ ] Chrome distrust of P-256 CA keys in 2027 (single secondary source: do not encode yet)
- [ ] eMudhra compromise details (Oct 2026)
- [ ] DNSSEC RSA key-size thresholds, PBKDF2 iteration guidance (NSEC3/RFC 9276, RFC 9904/9905 and the IANA DNSSEC registries were checked on 2026-12-10)
- [ ] API names: `SSLSocket.get_unverified_chain`, androguard 4.x, LIEF; hstspreload `preloadable` error items (`/status` checked 2026-12-10)
- [ ] BIMI VMC extended key usage OID (not found in the BIMI draft; in the separate evidence-document spec)
- [ ] CVE IDs (Ticketbleed, Opossum) and WSTG/CWE mappings
- [ ] MASTG-TEST IDs used for NSC (0235, 0242, 0243, 0285, 0286)
- [ ] MASVS v2 control IDs used in `REFS` (NETWORK-1/2, CRYPTO-1/2, STORAGE-2); add MASWE IDs once checked
- [ ] Licenses marked "confirm" in the report's dependency table; license of the vendored `profiles/mozilla_guidelines_v6.json`
- [ ] TLS 1.3 absence → FAIL from 2030-01-02 under `nist` (date in the report, source not confirmed; not encoded yet)
