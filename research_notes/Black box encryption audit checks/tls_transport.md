# Black-box TLS and transport-layer encryption checks (new checks for crypto_audit.py)

Scope note: the tool already covers chain/hostname verification, expiry, not-yet-valid, key type/size, MD5/SHA1 signatures, TLS 1.0/1.1 accepted, TLS 1.3 missing, TLS<=1.2 cipher classification, X25519MLKEM768 hybrid support, HSTS, cookie flags and the HTTP->HTTPS redirect. Everything below is a candidate addition. Research done 2026-12-07. Sourcing caveat: items marked "[background knowledge]" in the Inferences sections come from general domain knowledge (well-known CVEs and RFC numbers). I did not re-verify them in this session, so the report writer should treat them as unverified or check them.

## 1. Certificate / PKI checks

### Takeaway
The most useful PKI additions now are certificate-lifetime checks against the new CA/B Forum schedule (200 days since 2026-03-15), CT/SCT compliance, revocation info (CRL distribution points, with OCSP now optional), chain completeness and order, and SAN/wildcard scope. OCSP stapling and Must-Staple have been downgraded: Let's Encrypt shut down OCSP in 2025 and dropped Must-Staple, so a missing staple should be INFO, not WARN.

### Cited Findings
- **Lifetime limits (CA/B Forum Ballot SC-081v3, passed April 2025):** maximum public TLS validity falls from 398 to 200 days from 2026-03-15, to 100 days from 2027-03-15, and to 47 days from 2029-03-15. Domain validation reuse falls to 10 days in 2029. — [CA/Browser Forum SC-081v3](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/); [DigiCert KB](https://knowledge.digicert.com/alerts/public-tls-certificates-199-day-validity)
- Certificates issued before 2026-03-15 keep their up-to-1-year validity until they expire. DigiCert issues at one day under the limit, and the Baseline Requirements (§6.3.2) recommend aiming for 199 days. — [Sectigo](https://www.sectigo.com/blog/200-day-ssl-certificate-expiration-risk); [DigiCert KB](https://knowledge.digicert.com/alerts/public-tls-certificates-199-day-validity)
- The ballot was proposed by Apple and backed by Google/Chrome, Mozilla and Sectigo. — [SSL.com](https://www.ssl.com/article/preparing-for-47-day-ssl-tls-certificates/amp/)
- **OCSP decline:** Let's Encrypt stopped accepting Must-Staple requests on 2025-01-30 (except for accounts that had used it before). It removed OCSP URLs from new certificates on 2025-05-07, leaving only CRL URLs, and ended its OCSP service on 2025-08-06. Its reasons: Must-Staple "failed to get wide browser support", and web servers' OCSP stapling implementations "create serious risks of downtime". — [Let's Encrypt, Ending OCSP](https://letsencrypt.org/2024/12/05/ending-ocsp/); [Let's Encrypt, OCSP EOL](https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life.html); [LE community, Must-Staple disabled](https://community.letsencrypt.org/t/support-for-ocsp-must-staple-now-disabled/232900)
- **Chrome CT policy, embedded SCTs:** certificates valid for 180 days or less need SCTs from at least 2 distinct logs; longer-lived certificates need at least 3. At least one SCT must come from a log that was Qualified, Usable or ReadOnly at check time, and the counted SCTs must cover at least two log operators. SCTs delivered in the TLS extension need at least 2, from distinct operators. OCSP-stapled SCTs are accepted only by Chrome versions before 148. — [Chromium ct_policy.md](https://raw.githubusercontent.com/chromium/ct-policy/main/ct_policy.md)
- Chrome 134 began accepting static-ct-api (tiled) logs, provided at least one SCT comes from an RFC 6962 log. A November 2025 ct-policy thread discussed dropping that requirement, and the outcome is not confirmed here. The current ct_policy.md text does not mention any log-format requirement. — [ct-policy group](https://groups.google.com/a/chromium.org/g/ct-policy/c/HBFZHG0TCsY); [removal discussion](https://groups.google.com/a/chromium.org/g/ct-policy/c/amrnTiDFdwM)
- The DigiCert Yeti 2025 log was retired, so its SCTs stopped counting after 2025-07-24. A checker therefore needs the current log list, not a hard-coded one. — [ct-policy group](https://groups.google.com/a/chromium.org/g/ct-policy/c/XTaJ7BwWm0w)
- sslyze `CERTIFICATE_INFO` exposes `leaf_certificate_signed_certificate_timestamps_count` (embedded SCTs; `None` if OpenSSL is too old to parse them), `leaf_certificate_has_must_staple_extension`, `ocsp_response` and `ocsp_response_is_trusted` (checked against the Mozilla store). — [sslyze scan commands docs](https://blog.adqt.fr/sslyze/documentation/available-scan-commands.html)
- testssl.sh `-S` (server defaults) reports signature algorithm, key usage/EKU, SAN, chain of trust against five root stores, EV detection, a warning for lifetimes of 5 years or more, CRL/OCSP URIs, OCSP stapling, must-staple, DNS CAA records and CT info. Live OCSP/CRL revocation queries are off unless `--phone-out` is given, because they query external URIs, can download multi-MB CRLs and have privacy implications. — [testssl.sh man page](https://raw.githubusercontent.com/testssl/testssl.sh/3.3dev/doc/testssl.1.md)

### Inferences
Suggested checks:

| Check | Detects | How (Python) | Safety | FP risk | Priority |
|---|---|---|---|---|---|
| **Lifetime vs CA/B limit** | `notAfter - notBefore` above the limit in force at `notBefore` (398 days before 2026-03-15, 200 after, 100 after 2027-03-15, 47 after 2029-03-15). FAIL for a publicly trusted cert over the limit; INFO for long private-CA certs. | `cryptography` `not_valid_before_utc`/`not_valid_after_utc` on the cert you already fetch | Passive | Low. Private/enterprise CAs are exempt, so downgrade to INFO when the chain does not reach a public root. | High |
| **Chain completeness and order** | Server sends only the leaf (missing intermediates; works in browsers through AIA fetching or caching, breaks curl, Java, mobile and IoT clients), extra or self-signed root in chain, wrong order, mismatched or expired intermediates | Get the full presented chain: `ssl.SSLSocket.get_unverified_chain()` (Python 3.13+) or `openssl s_client -showcerts`. Check each cert's issuer equals the next cert's subject and verify signatures with `cryptography` (`cert.verify_directly_issued_by()` in cryptography ≥40). Then attempt validation with no AIA fetching: stdlib does not chase AIA, so a stdlib failure next to a browser-like success that follows the AIA `caIssuers` URL means "incomplete chain". | Passive (the AIA fetch is an outbound HTTP GET to the CA) | Low | High |
| **SAN/wildcard scope** | Wildcards (`*.example.com`) that widen blast radius, very large SAN lists (shared/CDN certs), unrelated domains in SAN, CN-only certs with no SAN | `cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)` | Passive | Medium (CDN certs are normal). Report as INFO. | Medium |
| **CT/SCT compliance** | Embedded SCT count vs Chrome policy (≥2 if ≤180 days, ≥3 otherwise); SCTs in the TLS extension | `cryptography` `x509.PrecertificateSignedCertificateTimestamps` gives each SCT's log_id and timestamp. Map log_id to operator and state with Google's log list JSON (`https://www.gstatic.com/ct/log_list/v3/log_list.json`, background knowledge). The TLS-extension SCTs need a raw ClientHello with `signed_certificate_timestamp` (ext 18), because stdlib ssl cannot read them. Alternatively `openssl s_client -ct` (background knowledge). | Passive | Low for publicly trusted certs; private CAs have no SCTs, so report INFO there | Medium |
| **Revocation info presence and status** | Leaf has no CRL DP and no OCSP AIA (unrevocable); optional live status query | `cryptography` `CRLDistributionPoints`, `AuthorityInformationAccess`. For status, use `cryptography.x509.ocsp.OCSPRequestBuilder` and POST to the responder, or download the CRL and check the serial. Make live queries opt-in like testssl `--phone-out`. | Passive to the target, but contacts the CA | Low. Missing OCSP is now normal (LE), so only flag when neither CRL nor OCSP is present. | Medium |
| **OCSP stapling / Must-Staple** | Server staples an OCSP response; if the cert has Must-Staple (TLS Feature ext, OID 1.3.6.1.5.5.7.1.24) and the server does not staple, that is a hard failure in Firefox | stdlib ssl cannot request status_request; use `openssl s_client -status`, pyOpenSSL `set_ocsp_client_callback`, or sslyze. Must-Staple: `cryptography` `x509.TLSFeature`. | Passive | Low | Low (stapling is INFO only). Must-Staple without a staple: High when it occurs, but it is rare now. |
| **CAA DNS record** | No CAA record means any CA may issue for the domain | `dnspython` CAA query, walking up the domain tree | Passive (DNS) | Low | Low–Medium |
| **Validation level (EV/OV/DV)** | Policy OIDs 2.23.140.1.1 (EV), .2.2 (OV), .2.1 (DV) [background knowledge] | `x509.CertificatePolicies` | Passive | Low | Low (INFO only; browsers no longer show EV specially [background knowledge]) |
| **Multiple certs (RSA + ECDSA)** | Server holds both an RSA and an ECDSA cert | Two handshakes, one restricting `signature_algorithms` to ECDSA and one to RSA (`openssl s_client -sigalgs ECDSA+SHA256` / `RSA-PSS+SHA256`, or raw ClientHello). With stdlib, restrict TLS 1.2 ciphers to `ECDHE-ECDSA-*` vs `ECDHE-RSA-*` and compare the certs returned. | Passive | Low | Low |
| **Key reuse across hosts** | Same SubjectPublicKeyInfo hash on multiple hosts or certs (one key compromise affects all of them) | SHA-256 of the SPKI DER, compared across the targets in a scan run. Optionally search crt.sh by SPKI (external). | Passive | Medium (intentional on CDN/LB fleets) | Low |
| **Key usage / EKU sanity** | Leaf missing serverAuth EKU, or carrying CA:TRUE or keyCertSign | `cryptography` extensions | Passive | Low | Low |

- The 2026 lifetime limit is the newest and most clearly enforceable policy item, and the existing expiry check does not cover it. A cert issued after 2026-03-15 with more than 200 days of validity from a public CA would be a compliance anomaly.
- Because stdlib `ssl` validates against the OS store and fails on missing intermediates without saying why, the tool should report "incomplete chain" separately from "untrusted", so users get an actionable fix.

### Gaps
- I did not fetch the Google CT log-list JSON URL or confirm its current v3 path in this session.
- I did not confirm whether Chrome has dropped the "one RFC 6962 log" requirement, or what Apple's current CT policy counts are.
- I did not verify the exact Python version that added `SSLSocket.get_unverified_chain()` (I believe it is public from 3.13) or the cryptography version that added `verify_directly_issued_by`.

## 2. Protocol-feature checks

### Takeaway
sslyze and testssl.sh both test SSLv2/SSLv3, compression (CRIME), insecure and client-initiated renegotiation, TLS_FALLBACK_SCSV, session resumption (IDs and tickets), 0-RTT, extended master secret, ALPN/HTTP/2, QUIC/HTTP/3 and ECH. Stdlib ssl can do almost none of these, so each needs raw ClientHello crafting, `openssl s_client`, or an sslyze dependency. SSL Labs no longer grades on TLS_FALLBACK_SCSV, and ECH is now RFC 9849 (March 2026).

### Cited Findings
- sslyze scan commands include `SSL_2_0_CIPHER_SUITES`, `SSL_3_0_CIPHER_SUITES`, `TLS_COMPRESSION` (CRIME), `TLS_1_3_EARLY_DATA` (0-RTT), `TLS_FALLBACK_SCSV`, `SESSION_RENEGOTIATION` (insecure renegotiation plus client-initiated renegotiation DoS: `is_vulnerable_to_client_renegotiation_dos`), `SESSION_RESUMPTION`, `TLS_EXTENDED_MASTER_SECRET` and `ENCRYPTED_CLIENT_HELLO` (reads the ECHConfigList from the DNS HTTPS record). — [sslyze docs](https://blog.adqt.fr/sslyze/documentation/available-scan-commands.html)
- sslyze session resumption covers only TLS 1.2 (session IDs and tickets, 5 attempts by default via `number_of_resumptions_to_attempt`). TLS 1.3-only servers return `SERVER_IS_TLS_1_3_ONLY`. — [sslyze docs](https://blog.adqt.fr/sslyze/documentation/available-scan-commands.html)
- testssl.sh `-S` reports TLS extensions, session ticket and session ID capabilities, resumption, TLS 1.3 0-RTT and time skew. `-R` tests secure renegotiation and client-initiated renegotiation, with a note that vulnerable servers "can likely be DoSed easily". `-C` tests CRIME, `-B` BREACH (HTTP compression) and `-Z` TLS_FALLBACK_SCSV. `-p` covers ALPN, NPN/SPDY and QUIC (QUIC needs OpenSSL 3.2+). The DNS HTTPS record is queried and checked against the QUIC findings. `-g/--grease` probes for server GREASE bugs and is off by default. — [testssl.sh man page](https://raw.githubusercontent.com/testssl/testssl.sh/3.3dev/doc/testssl.1.md)
- Since the March 2025 SSL Labs release, missing TLS_FALLBACK_SCSV no longer affects the grade. Missing TLS 1.3 now caps the grade at A-, and missing or invalid HSTS drops A to A-. — [Qualys notice, Feb 2025](https://notifications.qualys.com/product/2025/02/26/key-changes-in-ssl-labs-grading-and-qualys-certview)
- ECH is published as RFC 9849, "TLS Encrypted Client Hello" (Proposed Standard, March 2026). ECH bootstrapping through SVCB/HTTPS DNS records is in RFC 9848. — [IETF datatracker RFC 9849](https://datatracker.ietf.org/doc/rfc9849/); [draft-ietf-tls-svcb-ech](https://datatracker.ietf.org/doc/draft-ietf-tls-svcb-ech/07/)

### Inferences
| Check | Detects / why | How (Python) | Safety | FP risk | Priority |
|---|---|---|---|---|---|
| **SSLv3 accepted** | POODLE (CVE-2014-3566) [background knowledge]; obsolete since RFC 7568 [background knowledge] | Stdlib ssl and OpenSSL 3.x cannot offer SSLv3. Send a hand-built SSLv3 ClientHello (record version 0x0300, client_version 0x0300, list of SSLv3 ciphers) over a plain `socket`; a ServerHello with version 0x0300 means accepted, an alert or TLS-version reply means not. tlslite-ng can also set `minVersion=(3,0)`. sslyze does this through its bundled legacy OpenSSL (nassl). | Passive (a well-formed hello) | Low; only middleboxes that answer strangely | High (cheap, decisive) |
| **SSLv2 accepted** | DROWN (CVE-2016-0800) [background knowledge] | Craft an SSLv2 CLIENT-HELLO: 2-byte header with the high bit set, msg type 1, version 0x0002, cipher-spec list of 3-byte specs. A SERVER-HELLO (msg type 4) means SSLv2 is supported, and it also lists the server's SSLv2 ciphers. About 40 lines with `struct`. | Passive | Low | High |
| **TLS compression (CRIME)** | Server accepts the DEFLATE compression method | Raw TLS 1.2 ClientHello with `compression_methods=[1,0]`; check the ServerHello's compression_method byte. Stdlib cannot offer compression in OpenSSL 3. Alternatively sslyze `TLS_COMPRESSION`. | Passive | Low | Medium (rare now, so cheap to confirm absent) |
| **HTTP compression on secret-bearing responses (BREACH)** | `Content-Encoding: gzip/br` on HTTPS responses that reflect input and contain secrets | `Accept-Encoding: gzip` request, check the header | Passive | High (nearly every site compresses; BREACH needs reflection plus a secret). Report as INFO. | Low |
| **Secure renegotiation (RFC 5746)** | Server lacks `renegotiation_info` or SCSV support, the 2009 renegotiation MITM (CVE-2009-3555) [background knowledge] | Look for extension 0xff01 in a TLS 1.2 ServerHello (raw parse), or `openssl s_client` output "Secure Renegotiation IS supported" | Passive | Low | Medium |
| **Client-initiated renegotiation** | Server honours renegotiation started by the client, a CPU DoS amplifier | `openssl s_client -tls1_2` then send `R`, or sslyze `SESSION_RENEGOTIATION`. Stdlib has no renegotiate API. | Mildly intrusive (extra handshakes; repeat counts look like DoS). Use 1 attempt by default. | Low–medium (some servers accept once, then rate-limit) | Medium |
| **TLS_FALLBACK_SCSV** | Server rejects a downgraded handshake that carries the SCSV (inappropriate_fallback alert) | Connect with max version below the server's highest and include cipher 0x5600 (raw hello, or `openssl s_client -fallback_scsv -tls1_1`). Only meaningful if the server supports two or more versions. | Passive | Low | Low (no longer graded; irrelevant when only TLS 1.2+1.3 are offered, since TLS 1.3 has its own downgrade sentinel [background knowledge]) |
| **Session resumption and tickets** | Whether IDs and tickets work; ticket lifetime hint; whether the ticket key rotates (a long-lived STEK undermines forward secrecy) | Stdlib: `ctx` + `sock.session`, reconnect with `session=`, check `sock.session_reused`; `SSLSession.ticket_lifetime_hint` and `has_ticket` are exposed. For rotation, collect tickets over time: the first 16 bytes of an RFC 5077-style ticket are usually the key name [background knowledge], and if they never change across days, report it. | Passive | Medium for rotation (needs multiple samples; load balancers differ) | Medium (resumption INFO; long ticket lifetime hint > 24h WARN) |
| **TLS 1.3 0-RTT / early data** | Server accepts early data, which can be replayed (RFC 8446 §8) [background knowledge] | Stdlib ssl does not support sending early data. Use sslyze `TLS_1_3_EARLY_DATA`, or `openssl s_client -sess_out` then `-sess_in … -early_data file` and look for "Early data was accepted". Also check `max_early_data_size` in the NewSessionTicket. | Passive (sends one idempotent request such as `HEAD /` as early data) | Low | Medium |
| **Extended Master Secret (RFC 7627)** | Missing EMS in TLS 1.2 enables triple-handshake-style attacks [background knowledge]; FIPS 140-3 TLS 1.2 also expects EMS [background knowledge] | Raw TLS 1.2 ClientHello with ext 0x0017; check the ServerHello echoes it. Or sslyze `TLS_EXTENDED_MASTER_SECRET`. | Passive | Low | Medium (only for TLS 1.2-enabled servers) |
| **Encrypt-then-MAC (RFC 7366)** | Server echoes ext 0x0016 when CBC is negotiated | Raw ClientHello offering only CBC suites plus ext 22 | Passive | Low | Low (better advice is to drop CBC, which the tool already flags) |
| **Heartbeat extension advertised** | Server echoes ext 0x000f (exposure precondition for Heartbleed) | Raw ClientHello with heartbeat ext; check the ServerHello. Detection only, no malformed heartbeat. | Passive | Low | Low–Medium (cheap, and a strong signal of an old OpenSSL) |
| **ALPN / HTTP/2** | Protocols offered (h2, http/1.1); h2 with TLS 1.2 must use RFC 7540 §9.2 ciphers [background knowledge] | Stdlib `ctx.set_alpn_protocols(['h2','http/1.1'])`, `sock.selected_alpn_protocol()` | Passive | Low | Low (INFO) |
| **HTTP/3 / QUIC (Alt-Svc + HTTPS RR)** | `Alt-Svc: h3=":443"` header or ALPN in the HTTPS DNS record; QUIC handshake succeeds; versions offered | Read the `Alt-Svc` header; `dnspython` HTTPS (type 65) query; `aioquic` to perform a QUIC handshake and record version, cipher and cert (QUIC is always TLS 1.3 [background knowledge]). Compare the QUIC cert with the TCP cert (testssl flags HTTPS-RR/QUIC mismatches). | Passive | Low | Low–Medium (gives coverage of a second transport that is often configured separately) |
| **ECH support** | HTTPS RR carries an `ech` SvcParam (ECHConfigList); privacy of SNI | `dnspython` HTTPS query, parse the `ech` param (dnspython parses SVCB params, background knowledge). Actual ECH handshake: sslyze `ENCRYPTED_CLIENT_HELLO`, or OpenSSL builds with ECH (not in mainline 3.5 as far as I know [unverified]). | Passive | Low | Low (INFO; mostly CDN-provided) |
| **Server cipher preference** | Whether the server enforces its own order in TLS 1.2 (otherwise clients may pick weak suites) | Two stdlib connections with the same cipher set in reversed order (`ctx.set_ciphers` with an explicit order); if the negotiated cipher follows the client's order, there is no server preference. TLS 1.3 suites need a raw hello or `openssl -ciphersuites`. | Passive | Low | Medium (only matters if weak suites exist; tlsref "Modern" is TLS 1.3-only [background knowledge]) |
| **GREASE tolerance (RFC 8701)** | Server or middlebox breaks on unknown extensions, cipher or group values | Raw ClientHello with GREASE values 0x?A?A | Passive (spec-legal) | Low | Low |
| **Time skew** | Server clock far off (TLS 1.2 `gmt_unix_time` in ServerHello.random, often randomised now) | Raw parse | Passive | High (most stacks randomise these bytes) | Low |

- A small, reusable **raw ClientHello builder plus ServerHello/extension parser** (about 200–300 lines of `struct`, or `scapy.layers.tls` / tlslite-ng message classes) unlocks SSLv2, SSLv3, compression, EMS, EtM, heartbeat, renegotiation_info, fallback SCSV, GREASE, named-group enumeration and TLS 1.3 suite enumeration. That is the single highest-leverage engineering investment if the tool should stay free of sslyze.

### Gaps
- I did not verify which OpenSSL release (if any) ships ECH in mainline as of late 2026, or whether OpenSSL 3.5 `s_client` supports `-ech`.
- I did not verify `aioquic`'s current maintenance status.

## 3. Key exchange checks

### Takeaway
Add finite-field DH parameter inspection (size below 2048 bits, common or non-RFC 7919 primes, which is Logjam territory), full named-group enumeration including PQ/hybrid groups, a static-DH/RSA key-exchange listing (Raccoon/ROBOT precondition), and TLS 1.3 cipher-suite enumeration. sslyze `SUPPORTED_GROUPS` already covers EC, FFDHE and PQ/hybrid groups.

### Cited Findings
- sslyze `SUPPORTED_GROUPS` enumerates "Elliptic Curve, Finite Field DH, and post-quantum/hybrid key exchange groups". PQ group fields are `None` when TLS 1.3 is unsupported. — [sslyze docs](https://blog.adqt.fr/sslyze/documentation/available-scan-commands.html)
- testssl.sh `-J` tests LOGJAM and `-F` tests FREAK (export RSA). — [testssl.sh man page](https://raw.githubusercontent.com/testssl/testssl.sh/3.3dev/doc/testssl.1.md)
- **Raccoon (CVE-2020-1968):** a timing weakness in the TLS spec that lets an attacker compute the pre-master secret of DH connections when a server reuses DH secrets across connections. Only DH suites are affected, not ECDH. It was fixed in OpenSSL 1.0.2w. Red Hat's mitigation is to not enable static DH suites (`TLS_DH_*`, not `DH_anon`). — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-1968); [Red Hat](https://access.redhat.com/security/cve/CVE-2020-1968)
- SSL Labs (2018) caps servers without forward secrecy at B, but does not penalise non-FS suites that clients never negotiate when better suites are available. — [Qualys 2018 grading update](https://blog.qualys.com/ssllabs/2018/02/02/forward-secrecy-authenticated-encryption-and-robot-grading-update)

### Inferences
| Check | Detects | How | Safety | FP risk | Priority |
|---|---|---|---|---|---|
| **DHE parameter size and identity** | DHE prime < 2048 bits (WARN; < 1024 FAIL, Logjam); prime not one of the RFC 7919 ffdhe groups or a widely shared prime such as the Apache/OpenSSL defaults | Stdlib ssl does not expose the server's DH params. Options: `openssl s_client -cipher 'DHE' -tls1_2 -msg` (or `-brief`, which shows "Server Temp Key: DH, 2048 bits" [background knowledge]); or a raw hello offering only DHE suites, then parse ServerKeyExchange (p, g, Ys) and compare p with the RFC 7919 constants embedded in the tool. | Passive | Low | High (only when DHE suites are enabled) |
| **FFDHE negotiation (RFC 7919)** | Whether the server honours ffdhe2048+ groups offered in supported_groups | Raw hello with only ffdhe groups | Passive | Low | Low |
| **Named-group enumeration** | All accepted groups: x25519, secp256r1/384r1/521r1, x448, ffdhe*, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM-only groups [names per OpenSSL 3.5, background knowledge]; flag weak or legacy curves (e.g. secp192r1, brainpool in TLS 1.3 contexts, any binary curve) | Loop `openssl s_client -groups <g> -tls1_3` (the tool already uses this for ML-KEM) and `-tls1_2 -curves`, or raw hello with one group per attempt and a HelloRetryRequest/handshake_failure check. Also record the server's preferred group (offer all and see which is chosen). | Passive | Low | Medium |
| **TLS 1.3 cipher suites** | Which of AES-128-GCM, AES-256-GCM, CHACHA20-POLY1305, AES-128-CCM, AES-128-CCM8 are accepted (CCM_8 has a short tag; generally discouraged [background knowledge]) | `openssl s_client -tls1_3 -ciphersuites X`, or raw hello. Stdlib cannot restrict TLS 1.3 suites. | Passive | Low | Low |
| **Static RSA / static DH key exchange listing** | Non-FS key exchange (already partly covered by "no forward secrecy") plus the specific static-DH suites behind Raccoon | Existing cipher enumeration: additionally tag `TLS_DH_*` and `TLS_ECDH_*` (non-ephemeral) as FAIL | Passive | Low | Medium (small delta to the existing check) |
| **Signature algorithms accepted** | Server certificate signature in the handshake: RSA-PKCS1 vs RSA-PSS vs ECDSA; whether it signs with SHA-1 in TLS 1.2 ServerKeyExchange | Raw hello with restricted `signature_algorithms` lists | Passive | Low | Low |
| **Export-grade / FREAK** | Export RSA and DES suites | Cipher enumeration with export suite IDs in a raw hello (OpenSSL 3 cannot offer them) | Passive | Low | Low (folds into existing weak-cipher check; very rare) |

### Gaps
- I did not fetch the tlsref.org (successor to Mozilla Server Side TLS) current Modern and Intermediate profile details: the server-side-tls URL returned 404. Mozilla's wiki now redirects readers to docs.tlsref.org. — [Mozilla wiki](https://wiki.mozilla.org/Security/Server_Side_TLS); [TLSRef](https://docs.tlsref.org/)
- Detecting Raccoon itself (DH secret reuse across connections) black-box would mean collecting Ys over several handshakes and checking for repeats. That method is my inference and is not sourced.

## 4. Known vulnerability classes: safe vs INTRUSIVE

### Takeaway
Most named TLS vulnerabilities can be inferred passively from configuration (protocol and cipher support). Heartbleed, CCS injection, Ticketbleed, ROBOT and CBC padding oracles (Zombie POODLE/GOLDENDOODLE) need attack-like or malformed traffic. testssl.sh groups the first four as "offensive" and skips them with `--ids-friendly`. These should be opt-in in crypto_audit.py behind an `--intrusive` flag.

### Cited Findings
- testssl.sh `--ids-friendly` (equivalent to `OFFENSIVE=false`) skips Heartbleed, CCS, Ticketbleed and ROBOT "to avoid triggering server-side IDS blocking". testssl.sh vulnerability options: `-H` Heartbleed, `-I` CCS injection, `-T` Ticketbleed (BigIP), `--BB` ROBOT, `-O` POODLE (SSLv3 CBC), `-W` SWEET32, `-A` BEAST, `-L` Lucky13, `-D` DROWN (checks only for SSLv2 on the target), `-F` FREAK, `-J` LOGJAM, `--rc4`, `-WS` Winshock, `--OP` Opossum, `--SI` STARTTLS injection (SMTP, IMAP, POP3). — [testssl.sh man page](https://raw.githubusercontent.com/testssl/testssl.sh/3.3dev/doc/testssl.1.md)
- sslyze has `HEARTBLEED`, `OPENSSL_CCS_INJECTION` (CVE-2014-0224) and `ROBOT`. The ROBOT result enum describes reaching its result by "attempting exploit". — [sslyze docs](https://blog.adqt.fr/sslyze/documentation/available-scan-commands.html)
- Zombie POODLE (MAC-validity oracle) and GOLDENDOODLE (pad-validity oracle) were disclosed by Craig Young (Tripwire) in 2019. About 2,000 and about 1,000 of the Alexa top million sites were vulnerable respectively. The detector is Tripwire's `padcheck` (Go), also integrated in RUB-NDS TLS-Scanner. The primary remediation is disabling CBC suites. — [Tripwire](https://www.tripwire.com/state-of-security/zombie-poodle-goldendoodle); [Qualys blog](https://blog.qualys.com/technology/2019/04/03/zombie-poodle-and-goldendoodle-vulnerabilities); [padcheck](https://github.com/Tripwire/padcheck); [RUB-NDS TLS-Padding-Oracles](https://github.com/RUB-NDS/TLS-Padding-Oracles)
- SSL Labs grading folded in ROBOT in 2018. — [Qualys 2018 grading update](https://blog.qualys.com/ssllabs/2018/02/02/forward-secrecy-authenticated-encryption-and-robot-grading-update)
- Raccoon: see section 3. — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-1968)

### Inferences
Classification for crypto_audit.py (CVE IDs and mechanisms marked [background knowledge] were not re-verified in this session):

| Vulnerability | Passive/config-inference detection | Active probe | Classification | Priority |
|---|---|---|---|---|
| **POODLE (SSLv3)** CVE-2014-3566 | SSLv3 accepted + CBC suite | none needed | SAFE | High (via SSLv3 check) |
| **DROWN** CVE-2016-0800 | SSLv2 accepted on this host. Also the same cert or key on any SSLv2 host, e.g. SMTP on the same IP (cross-host key reuse) [background knowledge] | none | SAFE | High (via SSLv2 check) |
| **BEAST** CVE-2011-3389 | TLS 1.0 + CBC (already FAIL via TLS 1.0) | none | SAFE; obsolete (client-side mitigated) | Low, report only as a note |
| **Lucky13** CVE-2013-0169 | CBC suites accepted (already flagged) | timing; do not do it | SAFE inference only; mostly theoretical now | Low |
| **Sweet32** CVE-2016-2183 | 64-bit block ciphers (3DES, IDEA) accepted | none | SAFE | Medium: make sure the existing weak list includes 3DES explicitly |
| **RC4 (Bar-Mitzvah, NOMORE)** | RC4 accepted (RFC 7465 prohibits it [background knowledge]) | none | SAFE | Medium (fold into existing) |
| **FREAK / Logjam** | export suites accepted; DHE < 1024 or common prime | none | SAFE | Medium |
| **CRIME** | TLS compression accepted | none | SAFE | Medium |
| **Insecure renegotiation** CVE-2009-3555 | no renegotiation_info | none | SAFE | Medium |
| **Heartbleed** CVE-2014-0160 | heartbeat ext echoed = precondition only | send a heartbeat with an over-long payload length and see if extra memory comes back | **INTRUSIVE** (malformed record; may leak real memory into scanner logs) | Opt-in only; Low today |
| **CCS injection** CVE-2014-0224 | none | send a premature ChangeCipherSpec | **INTRUSIVE** (out-of-order message) | Opt-in; Low |
| **Ticketbleed** CVE-2016-9244 (F5 BIG-IP) | none | send a 1-byte session ID with a ticket and see if 31 bytes of memory are echoed | **INTRUSIVE** | Opt-in; Low |
| **ROBOT** (2017, Bleichenbacher oracle; several vendor CVEs) | RSA key-exchange suites accepted (`TLS_RSA_*`) = precondition | several handshakes with malformed PKCS#1 v1.5 ClientKeyExchange, comparing server responses | **INTRUSIVE** (malformed crypto; tens of handshakes; may trip IDS). Not exploitation, but attack-like. | Passive precondition check: High. Active: opt-in, Medium. |
| **CBC padding oracles (Zombie POODLE, GOLDENDOODLE, OpenSSL 0-length, Sleeping POODLE)** | CBC suites accepted | send records with deliberately bad padding or MAC and compare responses | **INTRUSIVE** | Precondition only by default; Low |
| **Raccoon** CVE-2020-1968 | static `TLS_DH_*` suites accepted; or DHE with a repeated server Ys across handshakes | none needed beyond normal handshakes | SAFE (precondition) | Low |
| **Winshock** MS14-066 | none meaningful | malformed | INTRUSIVE (testssl) | Skip |
| **Opossum** (2025; HTTP-to-TLS upgrade desync) | Server answers `Upgrade: TLS/1.0` on plaintext HTTP | send a plain HTTP request with the Upgrade header | Mostly safe (a valid HTTP request) | Low; I did not research details |
| **STARTTLS command injection** CVE-2011-0411 class | none | pipeline a command after STARTTLS | INTRUSIVE-ish (protocol abuse) | Only if STARTTLS support is added; Low |

- Recommended design: default mode should be passive, with "precondition present" findings. Name them honestly, e.g. "RSA key exchange enabled (ROBOT precondition)" rather than "vulnerable to ROBOT". Put the true oracle probes behind `--intrusive`, preferably delegated to sslyze (`HEARTBLEED`, `OPENSSL_CCS_INJECTION`, `ROBOT`) rather than reimplemented.

### Gaps
- I did not verify Opossum's CVE number or mechanism details (it appears only as testssl `--OP` "HTTP to HTTPS upgrade").
- I did not confirm Ticketbleed's CVE ID in this session (CVE-2016-9244 is from memory).

## 5. Benchmark tools and sslyze as a Python dependency

### Takeaway
sslyze 7.0.1 (released 2026-12-06, Python ≥3.11, AGPL-3.0, pip-installable on Windows, Linux and macOS) covers nearly every check above through a documented Python API. It also checks compliance against TLSRef (the successor to Mozilla Server Side TLS) profiles. Two concerns: its AGPL license, and its Python ≥3.11 floor while crypto_audit.py targets 3.10+. Make it an optional extra. testssl.sh is the broadest coverage benchmark (Bash; also covers STARTTLS, CAA, QUIC and client simulation).

### Cited Findings
- sslyze: latest 7.0.1, released Dec 6, 2026; `Python >=3.11` (classifiers 3.11–3.15); AGPL; "On Windows, Linux (x86 or x64) and macOS, SSLyze can be installed directly via pip"; a Windows executable is on GitHub Releases. — [PyPI sslyze](https://pypi.org/project/sslyze/)
- The sslyze README says the Python API is fully documented and points to `api_sample.py`. It checks results against TLSRef configurations with `--tls_config` (`intermediate` by default, or `modern`) and accepts a custom JSON config through `--custom_tls_config`. — [sslyze GitHub](https://github.com/nabla-c0d3/sslyze)
- Full list of sslyze ScanCommands: CERTIFICATE_INFO, SESSION_RESUMPTION, SSL_2_0/SSL_3_0/TLS_1_0/1_1/1_2/1_3_CIPHER_SUITES, TLS_COMPRESSION, TLS_1_3_EARLY_DATA, OPENSSL_CCS_INJECTION, TLS_FALLBACK_SCSV, HEARTBLEED, ROBOT, SESSION_RENEGOTIATION, HTTP_HEADERS, TLS_EXTENDED_MASTER_SECRET, SUPPORTED_GROUPS, ENCRYPTED_CLIENT_HELLO. — [sslyze docs](https://blog.adqt.fr/sslyze/documentation/available-scan-commands.html)
- testssl.sh: 3.3dev is the development branch and 3.2 is old-stable. Topics include client-simulation, CT, KEM/PQC and QUIC. Output formats are CSV, JSON and HTML. Its default run tests 370 ciphers ("much traffic"). — [testssl.sh GitHub](https://github.com/testssl/testssl.sh); [man page](https://raw.githubusercontent.com/testssl/testssl.sh/3.3dev/doc/testssl.1.md)
- SSL Labs grading (2025): no TLS 1.3 caps the grade at A-; missing or invalid HSTS drops A to A-; fallback SCSV is no longer graded. Earlier caps: no forward secrecy caps at B (2018), and TLS 1.0/1.1 caps at B (2018 announcement). — [Qualys 2025 notice](https://notifications.qualys.com/product/2025/02/26/key-changes-in-ssl-labs-grading-and-qualys-certview); [Qualys 2018 FS/ROBOT](https://blog.qualys.com/ssllabs/2018/02/02/forward-secrecy-authenticated-encryption-and-robot-grading-update); [Qualys TLS 1.0/1.1](https://blog.qualys.com/product-tech/2018/11/19/grade-change-for-tls-1-0-and-tls-1-1-protocols); [SSL Server Rating Guide](https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide)
- Mozilla's Server Side TLS guidelines moved off the Mozilla wiki (last edited 2026-06-11) to a community working group, TLSRef (docs.tlsref.org, github.com/tlsref/docs). It publishes Modern and Intermediate profiles covering suites, protocol versions and HSTS, plus a cipher-suite correspondence table. — [Mozilla wiki](https://wiki.mozilla.org/Security/Server_Side_TLS); [TLSRef](https://docs.tlsref.org/)

### Inferences
- **Coverage gap vs benchmarks:** compared with sslyze, testssl.sh and SSL Labs, crypto_audit.py lacks SSLv2/v3, compression, renegotiation, fallback, resumption, 0-RTT, EMS, named groups, DH params, OCSP/CT, chain completeness, ECH, QUIC, CAA, the vulnerability probes and a TLSRef profile comparison.
- **Integration options:**
  1. Optional extra `pip install crypto_audit[sslyze]`, using sslyze when present. Pros: mature and maintained (release a day before this research). Cons: AGPL (if crypto_audit.py is distributed under a permissive license, importing an AGPL library likely makes the combined work subject to AGPL; get a legal check); needs Python 3.11+; it bundles its own OpenSSL through nassl, which is how it reaches SSLv2/v3 (nassl detail from background knowledge, not verified here).
  2. Self-implement passive checks with a raw ClientHello builder plus `openssl s_client` (OpenSSL 3.5 is already optional). Keeps the license and Python 3.10 compatibility.
  3. A hybrid is probably best: self-implement the cheap passive checks (SSLv2/v3, compression, EMS, heartbeat-extension presence, DH params, groups, lifetime, SCT count, chain completeness), and delegate the intrusive ones (ROBOT, Heartbleed, CCS) to optional sslyze behind `--intrusive`.
- **TLSRef profile compliance** ("is this server Intermediate- or Modern-compliant?") is a cheap, high-value summary finding, because users can map it to a known external baseline. Suggested priority: Medium–High.
- Hardenize and Mozilla Observatory were not researched in depth. Observatory focuses on HTTP headers, and its TLS part historically used the Mozilla profiles (background knowledge).

### Gaps
- I did not retrieve the current tlsref.org Modern and Intermediate profile contents (the URL 404'd).
- I did not verify sslyze's dependency list (nassl, cryptography, pydantic) on PyPI; that page did not list them.
- I did not open the current SSL Labs Server Rating Guide text; the 2025 caps come from one Qualys notice.

## 6. STARTTLS and non-HTTPS TLS services

### Takeaway
If the tool targets "web app or API endpoints" only, STARTTLS is out of scope. If it is broadened to related infrastructure on the same domain (mail, LDAP, databases), testssl.sh is the reference for which protocols are worth supporting, and the same TLS checks apply after the protocol-specific upgrade.

### Cited Findings
- testssl.sh `-t` supports STARTTLS for ftp, smtp, pop3, imap, xmpp, sieve, xmpp-server, telnet, ldap, irc, lmtp, nntp, postgres and mysql. Postgres and MySQL need the bundled OpenSSL or OpenSSL 1.1.1. MongoDB has no STARTTLS and is tested directly. — [testssl.sh man page](https://raw.githubusercontent.com/testssl/testssl.sh/3.3dev/doc/testssl.1.md)
- testssl.sh `--SI` tests STARTTLS command injection for SMTP, IMAP and POP3. — [testssl.sh man page](https://raw.githubusercontent.com/testssl/testssl.sh/3.3dev/doc/testssl.1.md)

### Inferences
- Implementation: stdlib `smtplib.SMTP.starttls()`, `imaplib.IMAP4.starttls()`, `ftplib.FTP_TLS` and `ldap3` StartTLS give a TLS socket after the upgrade. For raw-hello checks, send the plaintext upgrade command first (e.g. `EHLO`/`STARTTLS`), then the crafted ClientHello. `openssl s_client -starttls smtp|imap|pop3|ftp|ldap|postgres|mysql|xmpp` covers most cases (background knowledge on the exact list). PostgreSQL uses an SSLRequest packet; MySQL uses a capability flag in its handshake.
- Additional mail-specific checks (MTA-STS, DANE/TLSA via dnspython, opportunistic STARTTLS stripping) are adjacent but probably belong to a separate "email transport" researcher.
- Priority: Low for a web/API-focused tool, except an implicit-TLS port scan (443, 8443) and the DROWN cross-service angle (the same key on an SSLv2-enabled mail server), which justifies Medium if the user owns those hosts.

### Gaps
- I did not verify the current `openssl s_client -starttls` protocol list for OpenSSL 3.5.
