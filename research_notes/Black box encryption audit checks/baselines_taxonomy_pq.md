# Encryption Taxonomy, Compliance Baselines, and Post-Quantum Readiness for an Outside-In Crypto Audit Tool (as of 2026-12-07)

Note on method: about 22 tool calls. Primary sources were read for the Mozilla guidelines JSON, the IANA TLS Supported Groups registry, the full text of final NIST IR 8547 (Oct 2026), the SSL Labs rating guide, the CycloneDX 1.6 JSON schema, and the Cloudflare PQ roadmap. Other items rest on secondary sources and are marked that way. Statements in "Inferences" that come from general cryptographic knowledge and were not re-checked this session are labeled **[background knowledge, not re-verified]**.

## Q1. Taxonomy of crypto primitives: recommended, legacy, and broken, and what an outside scan can see

### Takeaway
The outside-in tool can see only a few classes of crypto directly. Those are TLS protocol, cipher, group, and signature algorithm; certificate key and signature; SSH KEX and host key; JWT/JWKS `alg`; DNSSEC and DKIM algorithms; and algorithm names or constants in APK/IPA binaries. Symmetric-at-rest encryption, password hashing, KDFs, and RNG quality mostly stay invisible, apart from static-analysis hints in app binaries. NIST's final IR 8547 (Oct 2026) puts a date on all classical public-key crypto: deprecated after 2030 and disallowed after 2035.

### Cited Findings
- NIST IR 8547 final was published in October 2026 (document history dated 10/27/26). It replaces the Nov 2024 initial public draft. — [NIST CSRC IR 8547 final](https://csrc.nist.gov/pubs/ir/8547/final)
- IR 8547 Table 2 (signatures): ECDSA (≥112-bit), EdDSA (≥128-bit), and RSA (≥112-bit) are each "Deprecated after 2030, Disallowed after 2035." This replaces SP 800-57's earlier plan to disallow 112-bit public-key schemes on Jan 1, 2031. — [NIST IR 8547 PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- IR 8547 Table 4 (key establishment): finite-field DH/MQV, EC DH/MQV, and RSA (SP 800-56B), all at ≥112-bit, are "Deprecated after 2030, Disallowed after 2035." — [NIST IR 8547 PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- IR 8547 Table 3 (PQ signatures): ML-DSA-44, ML-DSA-65, and ML-DSA-87 (FIPS 204) are categories 2, 3, and 5. ML-DSA-44 drops to category 1 if the RBG is below 192-bit. SLH-DSA SHA2/SHAKE 128/192/256 in s/f variants (FIPS 205) are categories 1, 3, and 5. LMS/HSS and XMSS/XMSS^MT (SP 800-208) use SHA-256/192 or SHAKE256/192 for category 3 and SHA-256 or SHAKE256 for category 5. — [NIST IR 8547 PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- IR 8547 Table 5 (PQ KEM): ML-KEM-512, ML-KEM-768, and ML-KEM-1024 (FIPS 203) are categories 1, 3, and 5. NIST "recommends using ML-KEM-768 as the default parameter set." ML-KEM is currently the only approved PQ KEM. HQC was selected as an alternative and becomes approved once its FIPS is published; that FIPS is "under development." — [NIST IR 8547 PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- Hybrid KEMs can be FIPS 140-validated "as long as at least one of the inputs ... comes from an approved key-establishment scheme ... even if other inputs are disallowed." Combiner guidance is in SP 800-227. — [NIST IR 8547 PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- Symmetric crypto: all approved symmetric primitives with ≥128-bit classical security meet at least PQ Category 1. AES-128, AES-192, and AES-256 map to categories 1, 3, and 5. NIST's few 112-bit symmetric standards "will be disallowed in 2030." The same section also covers Ascon AEAD (SP 800-232). — [NIST IR 8547 PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- SHA-1 "is currently deprecated for all remaining technical applications and will be disallowed for use in FIPS-validated cryptographic modules after 2030." SHA-1 has under 80-bit collision strength. — [NIST IR 8547 PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- SP 800-131A Rev. 3 still appears to be an initial public draft; the comment period closed Dec 2024, and Rev. 2 (2019) is the final version. The draft deprecates SHA-1 and 224-bit hashes through Dec 31, 2030 and disallows them after that. A secondary source says three-key 3DES encryption and RSA PKCS#1 v1.5 key transport were disallowed after Dec 31, 2023 under Rev. 2. — [SP 800-131A r3 ipd](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar3.ipd.pdf); [EncryptionConsulting summary](https://www.encryptionconsulting.com/education-center/nist-ir-8547-sp-800-131a-algorithm-transitions/) (secondary)
- The CycloneDX CBOM `algorithmProperties.primitive` enum gives a usable taxonomy: `drbg, mac, block-cipher, stream-cipher, signature, hash, pke, xof, kdf, key-agree, kem, ae, combiner, other, unknown`. — [CycloneDX 1.6 schema](https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.6.schema.json)

### Inferences
Taxonomy table for the tool. Classifications follow the NIST and Mozilla findings above where those apply. Other rows are **[background knowledge, not re-verified]**.

| Class | Recommended (PASS) | Legacy-acceptable (WARN/INFO) | Broken/disallowed (FAIL) | Observable outside? Where |
|---|---|---|---|---|
| Block cipher + mode | AES-128/256-GCM, AES-CCM (non-8) | AES-CBC with HMAC (TLS 1.2 CBC suites), Camellia/ARIA (regional) | DES, 3DES/64-bit blocks (Sweet32), RC2, IDEA, any ECB, export | TLS cipher suites; APK/IPA strings (`AES/ECB`, `DESede`, `kCCAlgorithm3DES`, `kCCOptionECBMode`) |
| Stream cipher / AEAD | ChaCha20-Poly1305, AES-GCM, Ascon (constrained) | — | RC4, NULL ciphers | TLS suites; binaries |
| Asymmetric encryption / key transport | (avoid for TLS), RSA-OAEP ≥3072 internally | RSA-OAEP 2048 | RSA PKCS#1 v1.5 key transport (static RSA TLS suites, ROBOT), RSA <2048 | TLS `TLS_RSA_WITH_*` suites; binaries (`RSA/ECB/PKCS1Padding`) |
| Key exchange | X25519MLKEM768 (hybrid), X25519/P-256/P-384 ECDHE | ffDHE ≥2048 (RFC 7919 groups) | static RSA KX, DHE <2048 (Logjam <1024 = FAIL), anon DH, export | TLS supported groups and ServerKeyExchange; SSH KEX list |
| Signatures | ECDSA P-256/P-384, Ed25519, RSA-PSS ≥2048, ML-DSA (PQ) | RSA PKCS#1 v1.5 ≥2048 with SHA-256 | RSA <2048, DSA-1024, MD5/SHA-1 cert signatures | Cert chain; TLS signature_algorithms; JWT `alg` (RS256/ES256/EdDSA/PS256; `none` and `HS256` with public key = FAIL); DNSSEC algs (8/13/15 good; 1/3/5/6/7 weak); DKIM (rsa-sha256 ≥1024, ideally 2048; ed25519-sha256) |
| Hashes | SHA-256/384/512, SHA-3 | SHA-224 (deprecated through 2030) | MD5, SHA-1 (for signatures and certs) | Cert signatures, DNSSEC DS digest, binaries |
| MACs | HMAC-SHA-256+, Poly1305, GMAC/KMAC | HMAC-SHA-1 (still OK in HMAC, being phased out) | HMAC-MD5 in new designs, CBC-MAC misuse | TLS suite (`_SHA` vs `_SHA256`); SSH MAC list |
| KDF / password hashing | HKDF, Argon2id, scrypt, PBKDF2-HMAC-SHA256 with high iterations | bcrypt | unsalted/fast hashes (MD5/SHA-x of passwords) | Mostly internal; binaries may show PBKDF2 iteration constants or MD5 use |
| RNG | OS CSPRNG (`SecureRandom`, `SecRandomCopyBytes`), CTR_DRBG/Hash_DRBG | — | `java.util.Random`/`Math.random`/`arc4random` misuse for keys, hardcoded seeds/IVs | Binaries only (static heuristic) |
| PQ KEM | ML-KEM-768 (hybrid), ML-KEM-1024 (CNSA 2.0) | ML-KEM-512 | Pre-standard Kyber draft codepoints (0x6399/0x639A, obsolete) | TLS groups, SSH KEX |
| PQ signature | ML-DSA-44/65/87, SLH-DSA, LMS/XMSS (firmware) | — | — | Certs (rare on public WebPKI in 2026), firmware |

- Observability split: **directly observable** are TLS, certs, SSH banner and KEX, JWT/JWKS, DNSSEC, DKIM/MTA-STS/STARTTLS, and HTTP security headers (HSTS). **Inferable from binaries** are API usage, hardcoded keys, cipher mode strings, and pinned certs. **Not observable** are at-rest encryption, KMS/HSM use, key rotation, password storage, and RNG quality. The report should state this limit so a PASS is not read as proof of compliance with internal crypto controls.

### Gaps
- I did not fetch FIPS 140-3 SP 800-140C (approved algorithm list) or the SP 800-57 Pt1 key-size tables directly. RSA-2048/112-bit, RSA-3072/128-bit and similar equivalences are background knowledge.
- I could not confirm whether SP 800-131A Rev. 3 became final in 2026 or whether SP 800-52 Rev. 3 has a draft. IR 8547 says only that hybrid TLS guidance "will be reflected in the next revision of SP 800-52."
- I did not verify current DNSSEC algorithm guidance (RFC 8624 or its successor) or DKIM key-size guidance this session.

## Q2. Mozilla Server Side TLS and its machine-readable JSON

### Takeaway
The tool can use Mozilla's guidelines JSON, v6.0 at `https://ssl-config.mozilla.org/guidelines/latest.json`, directly. It has only **modern** and **intermediate** profiles, because v6.0 removed "old". X25519MLKEM768 is now the first entry in `tls_curves` for both profiles. The generator repository was archived in May 2026, and the guidelines moved to a community group (tlsref.org), so the tool should pin and bundle a copy.

### Cited Findings
- `latest.json` is version 6.0 with top-level keys `version`, `href`, and `configurations`, and contains only `modern` and `intermediate`. — [Mozilla guidelines JSON](https://ssl-config.mozilla.org/guidelines/latest.json)
- **modern** profile: `tls_versions` [TLSv1.3]. `ciphersuites`: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256. No TLS 1.2 ciphers. `tls_curves`: X25519MLKEM768, X25519, prime256v1, secp384r1. `certificate_types` [ecdsa]. Curves P-256/P-384. Signatures ecdsa-with-SHA256/384/512. `ecdh_param_size` 256. `hsts_min_age` 63072000 (2 years). `ocsp_staple` true. `maximum_certificate_lifespan` 90 days. `server_preferred_order` false. — [Mozilla guidelines JSON](https://ssl-config.mozilla.org/guidelines/latest.json)
- **intermediate** profile: TLSv1.2 and TLSv1.3, the same 1.3 suites, plus TLS 1.2 ciphers ECDHE-ECDSA/RSA-AES128-GCM-SHA256, ECDHE-ECDSA/RSA-AES256-GCM-SHA384, and ECDHE-ECDSA/RSA-CHACHA20-POLY1305. Same curves, with X25519MLKEM768 first. Certificate types ecdsa and rsa. Signatures add sha256WithRSAEncryption. `rsa_key_size` 2048. `dh_param_size` 2048. HSTS 63072000. OCSP staple true. `maximum_certificate_lifespan` 366 days. `server_preferred_order` false. — [Mozilla guidelines JSON](https://ssl-config.mozilla.org/guidelines/latest.json)
- The generator's v6.0 release removed the "Old" configuration "because it is not recommended." v5.8 had already removed kDHE from intermediate and old, made all intermediate ciphers PFS+AEAD, and raised old DH to 2048. The ssl-config-generator repository was archived (read-only) on May 28, 2026. Public guidelines are now kept by a community working group at docs.tlsref.org (github.com/tlsref/docs). — [ssl-config-generator releases](https://github.com/mozilla/ssl-config-generator/releases); [Mozilla wiki Server Side TLS](https://wiki.mozilla.org/Security/Server_Side_TLS)

### Inferences
- Implementation: ship a vendored `mozilla_guidelines_v6.json` and optionally refresh it from `latest.json`. Keep the 5.7/5.8 "old" profile as a built-in `legacy` profile for compatibility with older audits.
- Mozilla `ocsp_staple: true` conflicts with the industry move away from OCSP. Let's Encrypt ended OCSP in 2025 **[background knowledge, not re-verified]**. Grade a missing staple as INFO, not WARN.
- sslyze's `--mozilla_config=modern|intermediate|old` check compares against these same JSON fields. The tool can reproduce the comparison field by field. **[background knowledge; sslyze's post-v6 behaviour not verified]**

### Gaps
- I did not verify whether docs.tlsref.org publishes its own JSON with a different schema, or whether it adds PQ-only groups such as SecP256r1MLKEM768.

## Q3. NIST baselines: SP 800-52r2, 800-131A, 800-57, FIPS 140-3, IR 8547, FIPS 203/204/205, HQC

### Takeaway
For a `nist` profile: require TLS 1.2+ and plan for 1.3 (federal agencies must support TLS 1.3 by Jan 2, 2030). Require ≥112-bit security now. Flag all classical-only key exchange as "quantum-vulnerable, deprecated after 2030 / disallowed after 2035." Flag SHA-1 and 112-bit symmetric as disallowed after 2030.

### Cited Findings
- EO 14412 and OMB M-26-15 require federal high-value and high-impact systems to adopt PQC for key establishment by Dec 31, 2030 and for signatures by Dec 31, 2031. The overall migration target stays at 2035 (NSM-10). — [NIST IR 8547 PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- Agencies must support TLS 1.3 no later than January 2, 2030 (EO 14306 / OMB M-26-15). NIST names TLS "an early priority" because of harvest-now-decrypt-later. Hybrid ML-KEM guidance will appear in the next SP 800-52 revision. — [NIST IR 8547 PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- Definitions: "Deprecated" means the algorithm may be used but carries risk. "Disallowed" means it may not be used to apply protection. — [NIST IR 8547 PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- Application-specific guidance "may require or recommend migration to quantum-resistant key-establishment schemes before the classical schemes are generally disallowed." — [NIST IR 8547 PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)

### Inferences
- Rules for `--profile nist`, with the reference year taken from the scan date:
  - FAIL: SSL 2/3, TLS 1.0/1.1 (SP 800-52r2 **[background knowledge]**), RSA/DH <2048, ECC <224, SHA-1 certificate signatures, 3DES and RC4 suites.
  - WARN: no TLS 1.3 support (escalate to FAIL once the scan date is on or after 2030-01-02), no hybrid PQ group (FAIL after 2035-12-31; WARN in 2031–2035), any 112-bit-only algorithm such as RSA-2048 after 2030.
  - INFO: classical-only signatures in certificates up to 2030, because WebPKI has no PQ certificates yet.
- HQC: report "not yet standardized" (no IANA TLS codepoint seen) and do not grade it.

### Gaps
- I did not read SP 800-52r2's text this session, so its exact cipher-suite list and 2024 TLS 1.3 support mandate are not cited.

## Q4. PCI DSS v4.0.1 and ASV scanning

### Takeaway
PCI DSS does not name protocol versions. It requires "strong cryptography" for PAN over open networks (4.2.1), a trusted-key and certificate inventory (4.2.1.1), and a cryptographic cipher/protocol inventory with annual review (12.3.3). The last two have been mandatory since March 31, 2025. An outside scan can supply evidence for 4.2.1 (protocol, cipher, certificate validity) and can seed the 12.3.3 inventory, for example as a CBOM. It cannot prove 3.x (stored PAN).

### Cited Findings
- 4.2.1.1 and 12.3.3 became fully assessed on March 31, 2025. 4.2.1.1 covers the inventory of trusted keys and certificates, and 12.3.3 covers cipher suites and protocols. — [Keyfactor PCI DSS hub](https://www.keyfactor.com/compliance-hub/pci-dss/) (vendor)
- Vendor guidance reads 4.2.1 as requiring certificates that are valid, unexpired, and unrevoked, with TLS 1.2 minimum and TLS 1.3 preferred. The standard itself does not name a protocol version. — [Keyfactor blog](https://www.keyfactor.com/blog/how-pci-dss-v4-0-and-v4-0-1-reset-the-rules-for-cardholder-data-encryption-and-key-management/) (vendor); official text: [PCI DSS v4.0.1 PDF mirror](https://www.middlebury.edu/sites/default/files/2025-01/PCI-DSS-v4_0_1.pdf)
- PCI SSC guidance says SSL and early TLS (1.0/1.1) do not meet "strong cryptography." — [EncryptionConsulting PCI spec](https://www.encryptionconsulting.com/pci-compliance-specification/) (secondary)

### Inferences
- `--profile pci` should FAIL on SSL and TLS 1.0/1.1, on invalid, expired, self-signed, or hostname-mismatched certificates, and on NULL, anon, export, RC4, and 3DES suites. It should WARN on CBC-only TLS 1.2, and output a CBOM as 12.3.3 evidence.
- ASV practice treats SSL/early TLS as a failing finding unless a documented exception applies **[background knowledge; the ASV Program Guide was not verified]**.

### Gaps
- I did not obtain the PCI ASV Program Guide's exact rule (CVSS ≥4.0 fails, and how SSL/TLS findings are scored). The tool should not claim "ASV pass/fail."

## Q5. Other frameworks: HIPAA, GDPR, ISO 27001, BSI, ANSSI, CA/B Forum

### Takeaway
HIPAA, GDPR, and ISO 27001 are risk-based and name no algorithms, so map them only by reference to NIST, BSI, or Mozilla. The CA/Browser Forum validity schedule is concrete and checkable: certificate validity of at most 200 days for certificates issued from 2026-03-15, 100 days from 2027-03-15, and 47 days from 2029-03-15.

### Cited Findings
- CA/B Forum Ballot SC-081v3: maximum TLS certificate validity and DCV reuse of 200 days from Mar 15, 2026, 100 days from Mar 15, 2027, and 47 days (DCV reuse 10 days) from Mar 15, 2029. — [CA/B Forum SC-081v3](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/); [Sectigo](https://www.sectigo.com/blog/200-day-certificate-expiration-begins)
- DigiCert issues certificates one day shorter than the maximum (199 days). — [DigiCert KB](https://knowledge.digicert.com/alerts/public-tls-certificates-199-day-validity)

### Inferences
- Rule: compute `notAfter - notBefore` and compare it with the limit in force at `notBefore`. FAIL means the browser would reject the certificate: >398 days before 2026-03-15, or >200 days when issued on or after 2026-03-15. WARN means the certificate exceeds the next upcoming limit.
- BSI TR-02102-2 and ANSSI were not researched this session. Background knowledge suggests BSI requires TLS 1.2+, PFS, and ≥3000-bit RSA/DH for long-term use (beyond 2023), and recommends hybrid PQ **[not re-verified]**. If included, a `bsi` profile would mainly raise RSA/DH to 3072.

### Gaps
- BSI TR-02102-2 2026 edition and ANSSI PQC position papers: no sources gathered.

## Q6. OWASP ASVS v5 (V11/V12) and MASVS-CRYPTO

### Takeaway
ASVS 5.0 V12 (Secure Communication) maps cleanly onto TLS checks. 12.1.1 requires only current recommended TLS versions (1.2/1.3), 12.1.2 requires only recommended cipher suites, and Level 3 also requires forward secrecy. V11 (Cryptography) is mostly internal. Its subsections are V11.2 implementation, V11.3 encryption algorithms, and V11.4 hashing.

### Cited Findings
- ASVS 5.0 V12: 12.1.1 enables only current recommended protocols (TLS 1.2/1.3) and prefers the newest. 12.1.2 allows only recommended suites with the strongest first, with forward secrecy required at L3. 12.1.3 requires TLS for all client-facing HTTP with no insecure fallback. 12.3.1 requires TLS for other inbound and outbound connections. — [ASVS 5.0 V12 (JA mirror)](https://coky-t.gitbook.io/owasp-asvs-ja/owasp-apurikshonsekyuriti-50/0x21-v12-communications)
- ASVS 5.0 V11 subsections are V11.2, V11.3, and V11.4. — [OWASP Cheat Sheet ASVS index](https://cheatsheetseries.owasp.org/IndexASVS.html)

### Inferences
- Map tool findings to ASVS IDs (12.1.1, 12.1.2, 12.1.3) in the output. Map MASVS-CRYPTO-1 (strong primitives) and MASVS-CRYPTO-2 (key management) to APK/IPA static findings such as ECB, hardcoded keys, and insecure RNG **[MASVS IDs from background knowledge, not re-verified]**.

### Gaps
- No English primary text was fetched for ASVS 5.0 V11 (for example, whether it mentions PQ or crypto inventory). MASVS v2 text was not fetched.

## Q7. Post-quantum readiness checks from outside

### Takeaway
X25519MLKEM768 (0x11EC) is the only IANA "Recommended=Y" hybrid group. The tool should also probe SecP256r1MLKEM768 (0x11EB), SecP384r1MLKEM1024 (0x11ED), pure MLKEM512/768/1024 (0x0200–0x0202), and the obsolete X25519Kyber768Draft00 (0x6399). Offering only the obsolete codepoint should be a WARN. PQ key exchange is now mainstream: Cloudflare reported over 65% of human traffic PQ-encrypted in April 2026. OpenSSH 10.0+ uses mlkem768x25519-sha256 by default. Grade a missing hybrid group as WARN by default in 2026, and raise to FAIL under `cnsa2` or `nist` after the relevant dates.

### Cited Findings
- IANA TLS Supported Groups: 0x0200 MLKEM512, 0x0201 MLKEM768, 0x0202 MLKEM1024 (all Recommended N). 0x11E9 SecP256r1MLKEM512, 0x11EA MLKEM512X25519, 0x11EB SecP256r1MLKEM768 (N). 0x11EC X25519MLKEM768 (**Y**). 0x11ED SecP384r1MLKEM1024 (N). 0x11EE curveSM2MLKEM768. 0x11EF MLKEM1024X448. 0x6399 X25519Kyber768Draft00 and 0x639A SecP256r1Kyber768Draft00 are marked OBSOLETE (D), "obsoleted by RFC 10024." — [IANA TLS parameters](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml)
- The ECDHE-MLKEM hybrid draft appears to have been published as RFC 10024. — [RFC 10024 PDF](https://www.rfc-editor.org/rfc/rfc10024.pdf) (seen in search results; not read in full)
- OpenSSL 3.5 changed default keyshares to X25519MLKEM768 + X25519, and the default supported-groups list now "include[s] and prefer[s] hybrid PQC KEM groups." — [OpenSSL 3.5 alpha announcement](https://openssl-library.org/post/2025-03-11-openssl-3.5-alpha/); [OpenSSL 3.5 beta](https://openssl-library.org/post/2025-03-25-openssl-3.5-beta/)
- The default provider lists X25519MLKEM768, X448MLKEM1024, SecP256r1MLKEM768, and SecP384r1MLKEM1024. — [openssl-users thread](https://groups.google.com/a/openssl.org/g/openssl-users/c/Q2PHNcNZXMg)
- OpenSSL advisory: a server that uses "DEFAULT" inside its group list can lose the tuple structure and fail to negotiate a mutually supported PQ group. This affects 3.5 and 3.6; fixed in 3.5.6. — [OpenSSL security advisory](https://groups.google.com/a/openssl.org/g/openssl-project/c/OmEmiKMyKlc)
- OpenSSH: mlkem768x25519-sha256 was added in 9.9 and became the default in 10.0 (April 2025). OpenSSH 10.1 warns when a server offers no PQ KEX. — [OpenSSH PQ page](https://www.openssh.com/pq.html); [OpenSSH 10.0 release notes](https://www.openssh.com/txt/release-10.0)
- Cloudflare (Apr 7, 2026): "over 65% of human traffic" to Cloudflare is PQ-encrypted. Roadmap: ML-DSA for Cloudflare→origin mid-2026, Merkle Tree Certificates for visitor auth mid-2027, fully PQ by 2029. — [Cloudflare PQ roadmap](https://blog.cloudflare.com/post-quantum-roadmap/)
- Cloudflare origins accept ML-DSA-44/65/87 certificates (July 2026), ahead of WebPKI support. — [Cloudflare PQ auth to origins](https://blog.cloudflare.com/post-quantum-authentication-to-origins)
- Secondary coverage cites 73% of human traffic as of a Dec 1, 2026 Cloudflare post. This is unverified at the primary source. — [FourWeekMBA](https://fourweekmba.com/ai-cloudflare-73-of-human-traffic-is-post-quantum-still-safe/) (low reliability)
- Cloudflare Radar added a PQ page (Feb 2026) showing the share of origins supporting X25519MLKEM768 and a host test tool. — [Cloudflare changelog](https://developers.cloudflare.com/changelog/post/2026-02-27-radar-pq-key-transparency/)
- CNSA 2.0 (NSS only): web browsers, servers, and cloud services must "support and prefer" CNSA 2.0 by 2025 and use it exclusively by 2033. The algorithms are ML-KEM-1024 and ML-DSA-87, plus AES-256 and SHA-384/512 **[symmetric part is background knowledge]**. Per secondary sources, the broader FAQ phases out non-CNSA 2.0 equipment by Dec 31, 2030, mandates CNSA 2.0 by Dec 31, 2031, and requires all NSS to be quantum-resistant by 2035. — [Entrust](https://www.entrust.com/blog/2022/10/nsa-announces-new-post-quantum-resistant-algorithm-suite-2-0-and-transition-timetable); [PostQuantum.com FAQ v2.1](https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/) (secondary)
- NIST frames harvest-now-decrypt-later as "one of the main reasons why the transition to post-quantum cryptography is urgent." — [NIST IR 8547 PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)

### Inferences
- **Enumeration method (Python):** For TLS 1.3, send a ClientHello per candidate group. Use `supported_groups=[G]` with an empty key_share, or a key_share for X25519 only. If the server sends HelloRetryRequest selecting G, then G is supported. This avoids generating ML-KEM keys, because HRR reveals the selected group before any KEM computation. A raw-socket builder of about 200 lines can do this without a PQ library. Also send a full key_share for X25519MLKEM768 (1216-byte share: 1184 ML-KEM pk + 32 X25519) to confirm the server negotiates directly without HRR, which is the preferred behavior. **[background knowledge of RFC 8446 HRR mechanics]**
- OpenSSL alternative: `openssl s_client -connect h:443 -groups SecP384r1MLKEM1024 -tls1_3` (OpenSSL ≥3.5), then parse "Negotiated TLS1.3 group:". This is slower and depends on the local OpenSSL version.
- Also probe whether the server *prefers* hybrid. Offer `[X25519, X25519MLKEM768]` with key_shares for both and record which one it picks. Selecting classical when hybrid is available is a WARN.
- SSH check: read the server KEXINIT list and look for `mlkem768x25519-sha256` and `sntrup761x25519-sha512` (or `@openssh.com`). Without either, WARN, matching the OpenSSH 10.1 client warning.
- Suggested PQ grading by scan date:
  - 2026–2029, `default`/`mozilla`: no hybrid group = WARN (Mozilla lists X25519MLKEM768 first). Hybrid present = PASS. Only 0x6399 = WARN (obsolete).
  - From 2031 under `nist`: classical-only KEX = WARN (deprecated). From 2036 = FAIL (disallowed).
  - `cnsa2`: lacking SecP384r1MLKEM1024 or pure MLKEM1024 = FAIL now (the 2025 "prefer" date has passed).
  - PQ certificates (ML-DSA) = INFO only through 2027, because WebPKI does not yet support them.

### Gaps
- I did not verify a primary Cloudflare figure for Dec 2026 or the Radar origin-support percentage (the Radar page returned 403).
- Browser default status for SecP256r1MLKEM768 (Firefox/Chrome/Safari) was not checked.
- I did not read the RFC 10024 text, so I cannot confirm its exact title.

## Q8. Crypto agility and CBOM (CycloneDX)

### Takeaway
CycloneDX 1.6 introduced the CBOM model, and 1.7 is also published. Each observed algorithm, certificate, and protocol becomes a `components[]` entry with `type: "cryptographic-asset"` and a `cryptoProperties` object. This fits an outside-in tool well and supplies PCI 12.3.3 inventory evidence.

### Cited Findings
- CycloneDX 1.6 schema: `cryptoProperties` has `assetType` (enum `algorithm`, `certificate`, `protocol`, `related-crypto-material`), `algorithmProperties`, `certificateProperties`, `relatedCryptoMaterialProperties`, `protocolProperties`, and `oid`. — [CycloneDX bom-1.6 schema](https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.6.schema.json)
- `algorithmProperties` has `primitive` (the enum listed in Q1), `parameterSetIdentifier`, `curve`, `executionEnvironment`, `implementationPlatform`, `certificationLevel[]`, `mode` (cbc/ecb/ccm/gcm/cfb/ofb/ctr/other/unknown), `padding` (pkcs5/pkcs7/pkcs1v15/oaep/raw/other/unknown), `cryptoFunctions[]`, `classicalSecurityLevel` (int), and `nistQuantumSecurityLevel` (int 0–6). — same schema
- `protocolProperties` has `type` (tls/ssh/ipsec/ike/sstp/wpa/other/unknown), `version`, `cipherSuites[]`, `ikev2TransformTypes`, and `cryptoRefArray`. `certificateProperties` has `subjectName`, `issuerName`, `notValidBefore`, `notValidAfter`, `signatureAlgorithmRef`, `subjectPublicKeyRef`, `certificateFormat`, and `certificateExtension`. — same schema
- The `bom-1.7.schema.json` file exists in the CycloneDX specification repository (HTTP 200); 1.8 does not. — [CycloneDX spec repo](https://github.com/CycloneDX/specification/tree/master/schema)
- CycloneDX positions CBOM for quantum-safe migration and agility. CBOM is also standardized as ECMA-424. — [CycloneDX CBOM capability](https://cyclonedx.org/capabilities/cbom/)

### Inferences
- Implementation: `--cbom out.json` emits a 1.6-compatible BOM with:
  - one `protocol` component per endpoint (TLS versions and negotiated suites, each with `algorithms` bom-refs);
  - `algorithm` components (for example `X25519MLKEM768`: primitive `kem`, nistQuantumSecurityLevel 3; `ECDSA-P256`: signature, classical 128, quantum 0; `AES-128-GCM`: ae, mode gcm);
  - `certificate` components with validity dates.
- Add `properties` with the tool's FAIL/WARN status. Use bom-refs so that dependencies link endpoint, protocol, and algorithms. Validate with the `cyclonedx-python-lib` schema.

### Gaps
- I did not check what changed in `cryptoProperties` between 1.6 and 1.7, or whether ECMA-424 tracks 1.6 or 1.7.

## Q9. Existing grading benchmarks: SSL Labs, testssl.sh, sslyze

### Takeaway
SSL Labs (guide v2009r, May 2025) uses a 30/30/40 score with grade caps. These caps are well suited to the tool's FAIL/WARN mapping: F = FAIL, cap B/C = WARN, T = trust FAIL. In 2009r, missing TLS 1.3 or missing HSTS caps the grade at A-.

### Cited Findings
- Weights: protocol 30%, key exchange 30%, cipher 40%. Grades: A ≥80, B ≥65, C ≥50, D ≥35, E ≥20, F <20. — [SSL Labs Rating Guide](https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide)
- F conditions: SSL 2.0, insecure renegotiation, SSL 3 as best protocol, Heartbleed, CVE-2014-0224, ROBOT, DROWN, Ticketbleed, Zombie/GOLDENDOODLE/Sleeping POODLE, POODLE-TLS, DH <1024, RSA e=1, MD5 signatures, export suites, RC4-only. — same
- Cap B: SSL 3 supported, RC4 supported, keys or DH <2048, incomplete chain, no forward secrecy, no AEAD, TLS 1.0/1.1 supported. Cap C: POODLE, RC4 with TLS 1.1+, no TLS 1.2, 3DES/64-bit block ciphers with TLS 1.1+. T: SHA-1 certificates, WoSign/StartCom, legacy Symantec. — same
- A+ requires no warnings, HSTS max-age ≥6 months, and no SHA-1 certificates. 2009r: no TLS 1.3 or invalid/disabled HSTS gives A-. Certificate mismatch, expiry, self-signed, untrusted, or revoked scores zero. — same

### Inferences
- Map SSL Labs F to FAIL, caps B/C to WARN, A- triggers to WARN/INFO, and T to FAIL (trust).
- testssl.sh's rating follows the SSL Labs guide **[background knowledge]**.

### Gaps
- I did not fetch the testssl.sh rating source or current sslyze `--mozilla_config` behaviour.

## Appendix (part of Q9/Q2 inferences): Suggested `--profile` design for crypto_audit.py
- `--profile {mozilla-modern, mozilla-intermediate (default), nist, pci, cnsa2, ssllabs, legacy}` plus `--as-of YYYY-MM-DD` to evaluate date-based rules (CA/B lifetimes, NIST 2030/2035, CNSA 2033).
- Rules stored as data, for example YAML/JSON:
  `{id, check: "tls.protocol"|"tls.cipher"|"tls.group"|"cert.key"|"cert.sig"|"cert.lifetime"|"hsts.max_age"|"ssh.kex"|"jwt.alg"|"dnssec.alg"|"dkim.key", match, severity, effective_from, effective_until, refs:["NIST IR 8547 T4","ASVS 12.1.1","PCI 4.2.1"]}`.
- Mozilla profiles load directly from the vendored v6.0 JSON. Map fields: tls_versions → allowed protocols, ciphers/ciphersuites → allowlist, tls_curves → groups (missing X25519MLKEM768 = WARN), rsa_key_size, hsts_min_age, maximum_certificate_lifespan.
