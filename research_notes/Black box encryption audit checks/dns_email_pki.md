# Black-box DNS, Email and Domain/PKI-Ecosystem Encryption Checks for crypto_audit.py

Scope: checks that need only a domain name and no internal access, as new modules for crypto_audit.py (Python 3.10+, stdlib + `cryptography`). The suggested new dependency is `dnspython`; `checkdmarc` is optional. Current state as of Dec 2026. Each check covers what it detects, why it matters, how to implement it, how intrusive it is, false-positive (FP) risk, and priority.

Citation note: where a claim rests on an RFC's normative text, the RFC URL is cited. Exact RFC clause wording was not re-fetched for every RFC in this session (RFCs 8659, 6698, 7671, 7672, 8461, 8460, 9460, 6376, 8301, 8463, 7489). Those facts come from the cited specs, but the report writer should spot-check any quoted thresholds against the RFC text.

---

## 1. CAA, DNSSEC and DANE/TLSA (HTTPS and SMTP)

### Takeaway
DNSSEC algorithm checks now have a precise, citable rule set. RFC 9904 (Nov 2025) moved algorithm guidance into the IANA registry, and RFC 9905 (Nov 2025) made SHA-1 algorithms 5 and 7 "MUST NOT" for signing. CAA and TLSA are cheap, passive DNS lookups with dnspython. All three should be High or Medium priority, passive checks.

### Cited Findings
**DNSSEC algorithms**
- The IANA "DNS Security Algorithm Numbers" registry now gives a "Use for DNSSEC Signing" value for each algorithm — [IANA registry](https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml):
  - MUST NOT: 1 RSAMD5, 3 DSA, 5 RSASHA1, 6 DSA-NSEC3-SHA1, 7 RSASHA1-NSEC3-SHA1, 12 ECC-GOST.
  - NOT RECOMMENDED: 10 RSASHA512.
  - RECOMMENDED: 8 RSASHA256, 13 ECDSAP256SHA256, 15 ED25519.
  - MAY: 14 ECDSAP384SHA384, 16 ED448, 17 SM2SM3, 18 MLDSA44, 19 MTLMLDSA44, 23 ECC-GOST12.
  - For validation, RSASHA1 (5 and 7) is still listed as RECOMMENDED, so validators keep supporting old zones.
- RFC 9904 (Proposed Standard, Nov 2025) obsoletes RFC 8624. It makes the IANA registries the canonical source of DNSSEC algorithm guidance and adds the "Use for DNSSEC Signing" and validation columns — [RFC 9904](https://www.rfc-editor.org/rfc/rfc9904.html); [datatracker](https://datatracker.ietf.org/doc/rfc9904/).
- RFC 9905 (Nov 2025, Hardaker and Kumari) deprecates RSASHA1 and RSASHA1-NSEC3-SHA1 for DNSSEC signing and delegation. It says zones still using them "should immediately switch" — [RFC 9905](https://www.rfc-editor.org/rfc/rfc9905.html).
- RFC 9905 also says the SHA-1 DS digest type is "MUST NOT" for delegation — [RFC 9905](https://www.rfc-editor.org/rfc/rfc9905.html). I did not fetch the IANA DS digest-type registry itself (see Gaps).

**CAA**
- RFC 8659 defines the CAA properties `issue`, `issuewild` and `iodef`. CAs must look for CAA by "climbing the tree" from the FQDN up to its parents — [RFC 8659](https://www.rfc-editor.org/rfc/rfc8659.html).

**DANE**
- RFC 6698 and RFC 7671 define TLSA records at `_port._proto.host` — [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698.html); [RFC 7671](https://www.rfc-editor.org/rfc/rfc7671.html).
- For SMTP, RFC 7672 recommends usage DANE-EE(3) or DANE-TA(2). It says PKIX-TA(0) and PKIX-EE(1) should not be used for SMTP, and that TLSA records only count if they are DNSSEC-validated — [RFC 7672](https://www.rfc-editor.org/rfc/rfc7672.html).
- checkdmarc already implements "DANE/TLSA certificate pinning via DNSSEC" for MX hosts, plus DNSSEC validation — [checkdmarc GitHub](https://github.com/domainaware/checkdmarc).
- internet.nl lists DNSSEC ("Domain signature") and "STARTTLS and DANE" as standard test areas. Only REQUIRED subtests count toward the score — [internet.nl FAQ/report](https://internet.nl/faqs/report/).

### Inferences
Suggested implementation, priority and safety for each check:

**C1 – CAA (Medium; passive; low FP)**
- Query `dns.resolver.resolve(name, 'CAA')`, climbing from the apex up to the public suffix.
- Report:
  - absent (Info/Low: any CA can issue);
  - the `issue` and `issuewild` CA list;
  - missing `issuewild` when wildcards are not used;
  - `iodef` present, and whether it is mailto or https.
- Cross-check against the issuers seen in CT (check C8). A cert in CT from a CA not allowed by current CAA is either historical, from before the CAA change, or a mis-issuance. That should be a Medium finding, not proof of a problem.
- FP risk: CAA may be set intentionally at a parent, or via a CNAME target. Follow CNAMEs as RFC 8659 describes.

**C2 – DNSSEC presence and validity (High; passive)**
- Fetch DS from the parent, then DNSKEY and RRSIG with the DO bit, using `dns.message.make_query(name, 'DNSKEY', want_dnssec=True)`.
- Validate with `dns.dnssec.validate()`. Alternatively, query a validating resolver (1.1.1.1 / 8.8.8.8) and check the AD flag. The AD flag is simpler but trusts the resolver.
- Report states:
  - unsigned;
  - signed and valid;
  - bogus, for example a DS with no matching DNSKEY or expired RRSIGs (High severity, because the domain will fail to resolve for validating resolvers).
- Also report RRSIG expiry within fewer than 3 days.

**C3 – DNSSEC algorithm and key strength (High; passive; very low FP)**
- Map each DNSKEY algorithm number to the IANA signing column above:
  - algorithms 1, 3, 5, 6, 7 or 12 → Fail;
  - algorithm 10 → Warn;
  - algorithms 8, 13 or 15 → Pass.
- For RSA (alg 8), compute the modulus length from the DNSKEY RDATA. Flag a ZSK under 2048 bits as Warn and under 1024 bits as Fail. These are suggested thresholds; see Gaps.
- Flag a DS digest type of 1 (SHA-1) used alone as Warn/Fail, per RFC 9905.
- Report NSEC vs NSEC3. NSEC allows zone walking, which exposes all names (Info). For NSEC3, read NSEC3PARAM: non-zero iterations or a salt goes against current best practice (RFC 9276, not fetched; see Gaps).

**C4 – DANE/TLSA for HTTPS (Low) and SMTP (Medium, or High in EU/NL contexts) (passive)**
- Query TLSA at `_443._tcp.<host>` and at `_25._tcp.<each MX>`. Only trust TLSA records when the zone validates (check C2).
- Then do a STARTTLS handshake (check E1) and compare the presented cert or SPKI with the TLSA data, matching type 0, 1 (SHA-256) or 2 (SHA-512). Use `cryptography` to extract the SubjectPublicKeyInfo DER.
- Flag a mismatch as High, because DANE-enforcing senders such as Postfix will defer mail. Flag usages 0 or 1 on SMTP as Warn, per RFC 7672.
- DANE for HTTPS has no browser support (see Gaps), so it is Info only.

### Gaps
- I did not fetch the IANA DS digest-type registry. Its exact "MUST NOT"/"RECOMMENDED" wording for SHA-1, SHA-256, SHA-384 and GOST was not checked.
- I found no fetched authoritative source for RSA DNSKEY minimum sizes. The 2048/1024 thresholds above are a suggestion; NIST SP 800-81r3 or SP 800-57 would be the citation.
- I did not fetch RFC 9276 (NSEC3 parameter guidance: zero extra iterations, no salt). It is cited from general knowledge and needs verification.
- I did not verify a current source for browser DANE support. It is widely understood that no major browser supports DANE.

---

## 2. HTTPS/SVCB DNS records (ECH, ALPN) and encrypted DNS hints

### Takeaway
ECH is now standardized: RFC 9849 defines TLS ECH and RFC 9848 defines the `ech` SvcParam, both published in March 2026. An HTTPS-RR check is a single passive DNS query. It reports ALPN (h2/h3), ipv4/ipv6 hints and whether ECH config is published. Priority: Medium/Low, mostly informational.

### Cited Findings
- RFC 9849 (Standards Track, Mar 2026) defines TLS Encrypted Client Hello. It uses an HPKE-based "ECHConfig" holding a public key and metadata — [RFC 9849](https://rfc-editor.org/rfc/rfc9849.html).
- RFC 9848 (Mar 2026) defines the "ech" SvcParam for SVCB and HTTPS records and calls it "the primary bootstrap mechanism for ECH". Publishers must make sure the servers behind TargetName hold the matching private key — [RFC 9848](https://www.rfc-editor.org/rfc/rfc9848.html).
- RFC 9460 defines SVCB and HTTPS RR types, with the `alpn`, `no-default-alpn`, `port`, `ipv4hint` and `ipv6hint` SvcParams — [RFC 9460](https://www.rfc-editor.org/rfc/rfc9460.html).

### Inferences
**C5 – HTTPS RR (Low-Medium; passive; low FP)**
- Query `dns.resolver.resolve(host, 'HTTPS')`. dnspython 2.x has the `dns.rdtypes.IN.HTTPS` class and exposes params by key.
- Report:
  - presence;
  - alpn, where h3 means HTTP/3 is advertised (cross-check against an Alt-Svc header);
  - ech present or absent.
- If `ech` is present, decode the ECHConfigList: version 0xfe0d, KEM/KDF/AEAD ids and public_name.
- Flag an `ech` param on an unsigned zone as Info. Without DNSSEC the config is still protected by the DoH/DoT channel, if the client uses one.
- Absence of ECH is not a vulnerability. Report it as Info. ECH is largely deployed by CDNs (e.g. Cloudflare), so the result mostly reflects the hosting provider.
- Validating that the ECH key actually works requires an ECH-capable TLS client. Python's `ssl` module has no ECH support as far as I know (see Gaps), so the tool can only parse the config.

**C6 – Encrypted DNS hints (Low; passive)**
- The domain's own nameservers are authoritative, and there is no widely deployed standard for authoritative DoT/DoQ discovery. This check therefore has little value for a company audit. Limit it to HTTPS RR and DNSSEC.

### Gaps
- I did not verify whether CPython 3.13/3.14 `ssl` supports ECH. Assume it does not, so only config parsing is possible.
- I found no 2026 adoption statistics for HTTPS RR or ECH.

---

## 3. Certificate Transparency discovery (crt.sh) and subdomain TLS/HSTS coverage

### Takeaway
crt.sh gives free, passive CT search (`?q=%.domain&output=json`), but it is fragile. The JSON endpoint is undocumented, it has no paging, it is heavily rate-limited (Sectigo staff said 5 req/min/IP on HTTPS in 2023) and it often times out. Design the check around one or two queries per domain, with caching and backoff. Probing discovered hosts actively (a TLS handshake per host) is a step up in intrusiveness and should be opt-in and scope-limited.

### Cited Findings
- Sectigo staff reported a per-IP limit of 5 requests per minute on port 443 and 5 concurrent connections on the public Postgres port 5432 (2023). A 2020 post had cited 60/min, so the limit has tightened — [crt.sh group: Rate limits](https://groups.google.com/g/crtsh/c/NZJntKrBdmg); [crt.sh group: Rate limits 2](https://groups.google.com/g/crtsh/c/QXQFoy331pE).
- The JSON output (`&output=json`) has no pagination solution, per the crt.sh group in 2025 — [crt.sh group: Paging for json endpoint](https://groups.google.com/g/crtsh/c/Ty9eAXlfxao).
- Third-party write-ups claiming "no rate limits" contradict the staff posts — [cert.imfht.com rate limit notes](https://cert.imfht.com/crt-sh-rate-limit); [dev.to crt.sh article](https://dev.to/0012303/crtsh-has-a-free-api-find-every-ssl-certificate-for-any-domain-with-python-2nlk).
- Certificate lifetimes are shrinking under CA/B Forum ballot SC-081v3: 200 days max from Mar 15, 2026, 100 days from Mar 15, 2027 and 47 days from Mar 15, 2029. DCV reuse falls to 10 days by 2029 — [Sectigo 200-day blog](https://www.sectigo.com/blog/200-day-ssl-certificate-expiration-risk); [DigiCert KB](https://knowledge.digicert.com/alerts/public-tls-certificates-199-day-validity). These are vendor sources; the ballot text itself was not fetched.
- Let's Encrypt removed OCSP URLs from new certs on May 7, 2025 and shut down its OCSP responders on Aug 6, 2025. Revocation is now CRL-only — [Let's Encrypt: OCSP end of life](https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life.html); [Let's Encrypt: Ending OCSP](https://letsencrypt.org/2024/12/05/ending-ocsp.html).
- The hstspreload.org API returns JSON for `GET https://hstspreload.org/api/v2/status?domain=<d>`, for example `{"name":"github.com","status":"preloaded","bulk":true,"preloadedDomain":"github.com"}` — [hstspreload API (live fetch)](https://hstspreload.org/api/v2/status?domain=github.com).

### Inferences
**C7 – CT discovery (High; passive towards the target)**
- Request `GET https://crt.sh/?q=%25.<domain>&output=json&exclude=expired`, then a second query without `exclude` for history.
- Use a 60–120 s timeout, retry with exponential backoff on 429/502/503, and allow at most 1 request per 15 s. Cache results to disk keyed by domain and date.
- Parse `name_value` (newline-separated SANs), `issuer_name`, `not_before`, `not_after` and `serial_number`. Deduplicate precert and final-cert pairs.
- Optional fallback or second source: crt.sh's public Postgres at `crt.sh:5432` (user `guest`, db `certwatch`), which needs `psycopg`. Another option is the Cert Spotter API from SSLMate (free tier, documented); not researched this session.

**C8 – CT analytics (High/Medium)**
Each finding below comes from the CT data alone, with no target contact:
- Issuer inventory and unexpected issuers. Compare against CAA (check C1) and against an allowlist the user configures.
- Wildcard sprawl: count of `*.` names, and wildcard certs that share SAN lists across many hosts.
- Key types and sizes. Download the cert with `crt.sh/?d=<id>`, which is one request per cert, so sample sparingly. Parse it with `cryptography` and flag RSA under 2048 bits, or SHA-1 signatures in recent certs.
- Validity periods over 200 days for certs issued after Mar 15, 2026. CT shows these, but browsers should reject them, so they indicate a CA compliance issue.
- Certs from distrusted CAs (see check P2).
- An "Expired cert still deployed" finding needs the active step below (check C9). CT alone cannot tell.

**C9 – Subdomain TLS sweep (Medium; ACTIVE, opt-in)**
- Resolve each discovered name. Skip wildcards and names that don't resolve.
- Run the existing crypto_audit TLS endpoint audit with a concurrency cap (e.g. 5) and a per-host delay.
- Report:
  - expired or mismatched certs actually served;
  - hosts serving HTTPS without HSTS;
  - whether the apex sends `includeSubDomains` while some subdomains are HTTP-only, since enabling preload would then break them.
- Gate this behind an `--active-subdomains` flag plus a scope allowlist (a regex of in-scope suffixes). CT names can include third-party SaaS CNAMEs (vendor hosts) that the authorization may not cover.

**C10 – HSTS preload status (Medium; passive, third-party API)**
- Use the hstspreload.org v2 status endpoint, plus `/api/v2/preloadable?domain=` to list requirement errors. That second endpoint was not fetched this session; verify it.
- Combine with the apex `Strict-Transport-Security` header from the existing web-header module: max-age ≥ 31536000, includeSubDomains, preload.

FP risks:
- CT shows names that were issued, not names that are live.
- Internal or dev names may be deliberately unrouted.
- Precert duplicates inflate counts.
- crt.sh outages should produce an "inconclusive" result, not "no certs".

### Gaps
- crt.sh has no official API documentation, so the 2026 rate-limit numbers are unconfirmed. The latest staff figure found is from 2023.
- Cert Spotter / SSLMate API terms were not researched.
- The `/api/v2/preloadable` endpoint shape was not verified.

---

## 4. Email transport encryption: MX STARTTLS, MTA-STS, TLS-RPT, DANE-SMTP, port 25 reachability

### Takeaway
MTA-STS and TLS-RPT are pure DNS plus HTTPS checks: safe, cheap and High priority. A STARTTLS probe on port 25 is the only way to grade the MX's TLS version, cipher and cert. It is a normal, polite connection (EHLO, STARTTLS, QUIT, sending no mail), but port 25 egress is blocked from Azure, from AWS by default, from GCP and from many residential ISPs. The tool must detect a blocked port and report "inconclusive" rather than "no TLS".

### Cited Findings
- Google's sender guidelines require all senders to "Use a TLS connection for transmitting email" (from Dec 2023). A TLS failure carries temp-fail code 4.7.27 — [Google Email sender guidelines](https://support.google.com/mail/answer/81126?hl=en).
- Azure blocks outbound TCP 25 from VMs, except on EA/MCA-E subscriptions — [Microsoft Learn: outbound SMTP](https://learn.microsoft.com/azure/virtual-network/troubleshoot-outbound-smtp-connectivity).
- AWS throttles or blocks port 25 on EC2 and Lightsail until the customer requests removal — [AWS EC2 port 25](https://aws.amazon.com/premiumsupport/knowledge-center/ec2-port-25-throttle); [AWS Lightsail port 25](https://aws.amazon.com/premiumsupport/knowledge-center/lightsail-port-25-throttle/).
- GCP restricts port 25 and documents 587/465 as unrestricted — [Google Cloud: sending mail](https://docs.cloud.google.com/compute/docs/sending-mail?authuser=0).
- Comcast does not support port 25 for residential customers — [Xfinity](https://www.xfinity.com/support/internet/email-port-25-no-longer-supported/).
- checkdmarc covers MX records with "Optional STARTTLS and TLS testing (pass `--check-mx-tls`)", plus MTA-STS and SMTP TLS Reporting record and policy validation — [checkdmarc GitHub](https://github.com/domainaware/checkdmarc).
- RFC 8461 (MTA-STS) is defined as follows — [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461.html):
  - TXT record at `_mta-sts.<domain>` (`v=STSv1; id=...`);
  - policy at `https://mta-sts.<domain>/.well-known/mta-sts.txt`, which must be served over HTTPS with a valid cert;
  - policy fields `version`, `mode` (enforce/testing/none), `mx` patterns and `max_age`.
- RFC 8460 (TLS-RPT) uses a TXT record at `_smtp._tls.<domain>` (`v=TLSRPTv1; rua=mailto:|https:`) — [RFC 8460](https://www.rfc-editor.org/rfc/rfc8460.html).
- internet.nl tests "STARTTLS and DANE" for mail — [internet.nl](https://internet.nl/faqs/report/).

### Inferences
**E1 – MX STARTTLS probe (High; light active, one connection per MX IP)**
- Run `smtplib.SMTP(host, 25, timeout=15)`, then `ehlo('audit.<yourdomain>')`, check for `starttls` in esmtp_features, then `starttls(context=ctx)`. Use a context with `check_hostname=False` and `CERT_NONE` so a bad cert can still be graded, then validate separately.
- Collect:
  - `sock.version()` and `cipher()`;
  - the peer cert DER (`getpeercert(binary_form=True)`), parsed with `cryptography` for key size, signature algorithm, expiry and whether the names match the MX hostname;
  - chain validity against certifi or the system store.
- Then `quit()`. Never send MAIL FROM.
- Reuse the existing TLS grading logic. TLS 1.0/1.1 or no STARTTLS → High. An invalid cert → Medium. Opportunistic SMTP tolerates bad certs, but MTA-STS enforce or DANE make it fatal.
- Detect blocked port 25 with a pre-check: a TCP connect to a known-good MX such as gmail-smtp-in.l.google.com that times out → mark all port-25 results "inconclusive: egress blocked". Offer a `--smtp-via` SOCKS option or a note to run from an allowed host.
- Rate-limit: one connection per MX IP, at most 2 concurrent. Greylisting or tarpitting MXs may delay the banner, so use a generous timeout.

**E2 – MTA-STS (High; passive)**
- Fetch the TXT record, then the policy with `urllib.request` (stdlib), applying strict cert validation.
- Flag:
  - TXT present but policy unreachable, or a bad cert on `mta-sts.` (High, because the policy is broken);
  - `mode: testing` or `none` (Medium);
  - MX hosts not matched by the `mx:` patterns (High: delivery failures under enforce);
  - `max_age` under 86400 (Low; RFC 8461 suggests weeks);
  - a missing `id`.

**E3 – TLS-RPT (Medium; passive)**
- Report presence and a valid `rua` scheme.

**E4 – DANE for SMTP**
- See check C4. internet.nl weights DANE for mail heavily.

FP risks:
- Hosted mail (M365, Google) handles TLS for the customer, so findings are about the provider's posture. Label them as such.
- Mismatched MX cert names are common and tolerated when there is no MTA-STS or DANE.

### Gaps
- I did not find current 2026 statistics on MTA-STS adoption.
- Microsoft's bulk-sender requirements (2025) were not fetched this session.
- Specific RFC 8461 numeric recommendations (max_age max 31557600) should be checked against the RFC text.

---

## 5. Email authentication crypto: DKIM key sizes and selector discovery, SPF, DMARC, BIMI

### Takeaway
DKIM key strength is a real crypto finding. Gmail still accepts 1024-bit keys but recommends 2048, and RFC 8301 sets the same floor and recommendation. Selectors cannot be enumerated through DNS, so discovery is a bounded guess list of about 50–150 names: one TXT query each, no brute force. A negative result is always "not found", never "absent". SPF and DMARC are not encryption, but checkdmarc (Apache-2.0) already does them well and can be an optional dependency.

### Cited Findings
- Gmail requires DKIM keys of 1024 bits or longer and recommends 2048 bits. Bulk senders (over 5,000/day, from Feb 1, 2024) must also have SPF, DKIM and DMARC. DKIM failures carry code 4.7.30. The requirements apply only to mail sent to personal Gmail accounts — [Google sender guidelines](https://support.google.com/mail/answer/81126?hl=en).
- RFC 8301 makes rsa-sha1 a MUST NOT for signing. Signers MUST use RSA keys of at least 1024 bits and SHOULD use at least 2048 — [RFC 8301](https://www.rfc-editor.org/rfc/rfc8301.html).
- RFC 8463 adds Ed25519-SHA256 (`k=ed25519`) — [RFC 8463](https://www.rfc-editor.org/rfc/rfc8463.html).
- DKIM keys live at `<selector>._domainkey.<domain>` TXT (`v=DKIM1; k=rsa; p=<base64 SPKI>`) — [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376.html).
- DNS cannot list `_domainkey` names, so every checker probes a catalog. Sources on the catalog:
  - common entries include google, selector1/selector2 (M365), k1–k3 (Mailchimp), s1/s2, mte1/mte2, ctct1/ctct2, default, dkim, mail and mandrill;
  - Amazon SES uses random tokens that cannot be guessed;
  - tools probe roughly 50–185 names;
  - an empty result does not prove DKIM is absent.
  - [Suped selector list](https://www.suped.com/guides/dkim/a-list-of-the-most-common-dkim-selectors-and-how-to-use-them); [dev.to: Every DKIM checker is guessing](https://dev.to/jose_pollman_fa7c6ec43cdd/every-dkim-checker-is-guessing-including-mine-1klb); [CaptainDNS selector discovery](https://www.captaindns.com/en/tools/email-authentication/dkim-selector-discovery)
- checkdmarc (Apache-2.0; Python module, CLI and web) covers — [checkdmarc GitHub](https://github.com/domainaware/checkdmarc):
  - SPF: lookup and void-lookup counting;
  - DMARC: parsing, warnings on ineffective `sp`, and flagging the `pct`/`rf`/`ri` tags that it says were "removed in RFC 9989" (DMARCbis). That RFC number is unverified; see Gaps;
  - authorization checks on external reporting addresses;
  - BIMI, including VMC validation;
  - MX, DANE, MTA-STS, TLS-RPT, DNSSEC and SOA.

### Inferences
**D1 – DKIM key strength (High; passive; light enumeration)**
- For each selector, resolve the TXT record, join the strings and parse the tags.
- Base64-decode `p=` and load it with `cryptography.hazmat.primitives.serialization.load_der_public_key`:
  - RSA under 1024 bits → High;
  - RSA 1024 → Medium ("meets Gmail minimum, below the RFC 8301 SHOULD and Google recommendation");
  - RSA 2048 or more → Pass;
  - `k=ed25519` → Pass, but note that most senders also need an RSA signature for compatibility.
- An empty `p=` means the key is revoked (Info).
- Flag `h=sha1` as Medium.
- `t=y` (testing mode) → Low.

Selector discovery policy:
1. Accept `--dkim-selector` on the CLI, and parse selectors from a user-supplied .eml header (`DKIM-Signature: s=`). These are the best sources.
2. Otherwise probe a fixed built-in list of about 40–60 common selectors. Use sequential queries through the system's recursive resolver, at most around 10 qps.
3. Infer the provider from MX/SPF to prioritize: M365 → selector1/selector2; Google → google; SendGrid → s1/s2; Mailchimp → k1–k3.

Why this is acceptable: each probe is a normal public DNS TXT query of the kind any receiving MTA makes, mostly answered by recursive resolvers. It is a fixed-size guess list, not a dictionary attack, and creates no load on the target. Document it as "light enumeration" and allow `--no-dkim-guess`. Report "No DKIM key found among N common selectors (inconclusive)" and never "DKIM missing".

**D2 – SPF / DMARC (Medium; passive; bundle)**
- Either use checkdmarc as an optional dependency (`try: import checkdmarc`) or write a minimal parser in dnspython.
- Key findings:
  - DMARC missing, or `p=none` (Medium, and required for bulk senders);
  - `p=quarantine`/`reject` → Pass;
  - SPF missing, more than 10 DNS lookups (PermError), or `+all`/`?all`.
- checkdmarc is Apache-2.0, so it is license-compatible with most projects. It pulls in several dependencies; its pyproject was not fetched (see Gaps). Making it optional keeps the core "stdlib + cryptography + dnspython".

**D3 – BIMI (Low; passive)**
- Look up `default._bimi.<domain>` TXT. If `a=` (VMC/CMC) is present, fetch the PEM and parse it with `cryptography`: chain, expiry, and the logotype extension.
- This is cosmetic, but a VMC is a certificate whose expiry can be checked. checkdmarc already does this validation.

### Gaps
- The DMARCbis RFC number ("RFC 9989") is reported only by the checkdmarc README and was not verified on rfc-editor.org.
- I did not fetch checkdmarc's Python version floor, dependency list or latest release date. The README page captured did not show them; check pyproject.toml.
- I did not fetch Microsoft Outlook.com's bulk sender requirements (May 2025).
- I did not fetch the full Yahoo requirements.

---

## 6. Other domain-level / PKI-ecosystem checks: security.txt, HSTS preload, CA distrust events, coverage benchmarks

### Takeaway
A CA-distrust check maps the issuer of the served cert (and of the CT-discovered certs) against a maintained table of root-program actions. It is high-value and cheap: Entrust (Chrome, SCT after Nov 11, 2024), Chunghwa/Netlock (2025), legacy Sectigo/COMODO roots (2026–27) and the eMudhra key compromise (Oct 2026, reported). security.txt and HSTS preload are simple HTTP checks. For benchmarks, internet.nl is the best open spec to align with. Mozilla Observatory became the MDN HTTP Observatory (v2 API) in 2024.

### Cited Findings
- **Entrust:** Chrome distrusts TLS certs chaining to the listed Entrust roots whose earliest SCT is after Nov 11, 2024 23:59:59 UTC. Enforcement started with Chrome 131, around Nov 12, 2024 — [Google Security Blog](https://security.googleblog.com/2024/06/sustaining-digital-certificate-security.html); [CCADB announcement](https://groups.google.com/a/ccadb.org/g/public/c/29CRLOPM6OM).
- DigiCert's FAQ (a vendor source) reports Apple's cutoff as Nov 15, 2024 and Mozilla's as Nov 30, 2024 — [DigiCert Entrust FAQ](https://www.digicert.com/campaigns/entrust-certificate-distrust/faq).
- **Chunghwa Telecom and Netlock:** Chrome removed default trust in 2025 — [Google blog: Chrome Root Store changes](https://security.googleblog.com/2025/05/sustaining-digital-certificate-security-chrome-root-store-changes.html); [SecurityWeek](https://www.securityweek.com/chrome-to-distrust-chunghwa-telecom-and-netlock-certificates/amp/).
- **Legacy Sectigo roots:** Sectigo publishes a schedule of Chrome distrust dates. The COMODO Certification Authority root is listed for Apr 15, 2026, with others in 2027, and some roots have SCTNotAfter dates in June 2026 — [Sectigo: root hierarchy changes](https://www.sectigo.com/resource-library/changes-to-root-ca-hierarchies-and-trust-status).
- **eMudhra (Oct 2026):** Google reported that the private keys of eight eMudhra subordinate CAs were compromised (report received Oct 17, 2026). It removed the emSign ECC Root CA - G3, and other eMudhra CAs remain under review — [Google blog: compromised eMudhra intermediates](https://blog.google/security/protecting-chrome-and-android-users-from-compromised-emudhra-intermediate-ca-certificates/). Details came from search-result summaries, and I did not read the full post; verify them.
- **P-256 CA keys:** One secondary outlet claims Chrome will distrust chains containing ECDSA P-256 CA keys from Mar 15, 2027 (announced Dec 3, 2026) — [SQ Magazine](https://sqmagazine.co.uk/chrome-distrust-p-256-ca-keys-march-2027/). This is UNVERIFIED against Google primary sources; treat it with suspicion and do not encode it without confirmation.
- **SECOM:** A Mozilla Bugzilla report (2026) describes SECOM cross-signing JPRS subordinate CAs without Chrome's approval — [Bugzilla 2066068](https://bugzilla.mozilla.org/show_bug.cgi?id=2066068).
- **HSTS preload:** The hstspreload.org v2 status API returns a status JSON (see section 3) — [hstspreload API](https://hstspreload.org/api/v2/status?domain=github.com).
- **Mozilla Observatory:** The HTTP Observatory moved to MDN on Jul 2, 2024. The old Mozilla Observatory, including its TLS and SSH observatories, was sunset in October 2024. The API moved to a v2 endpoint with a more concise response — [MDN launch blog](https://developer.mozilla.org/en-US/blog/mdn-http-observatory-launch); [MDN Observatory FAQ](https://developer.mozilla.org/en-US/observatory/docs/faq); [old repo README](https://raw.githubusercontent.com/mozilla/http-observatory/main/README.md).
- **internet.nl:**
  - It tests IPv6, DNSSEC, HTTPS (including HSTS), HTTP security headers and security.txt, DMARC/DKIM/SPF, STARTTLS and DANE, and RPKI. Subtests are REQUIRED, RECOMMENDED or OPTIONAL, and only REQUIRED ones affect the score — [internet.nl FAQ/report](https://internet.nl/faqs/report/).
  - Subtest definitions live in `categories.py` in the open-source repo. Example subtest names: "web appsec securitytxt", "web tls cert pubkey", "mail rpki valid" — [internet.nl scoring.md](https://github.com/internetstandards/Internet.nl/blob/main/documentation/scoring.md).

### Inferences
**P1 – security.txt (Low; passive, one HTTPS GET)**
- Fetch `https://<domain>/.well-known/security.txt` (RFC 9116; the RFC itself was not fetched).
- Check that:
  - `Contact` and `Expires` are present;
  - `Expires` is not in the past and is under one year ahead;
  - it is served over HTTPS with text/plain;
  - it is optionally PGP-signed.
- internet.nl includes this check.

**P2 – CA distrust / root-program status (High; passive; low FP)**
- Ship a small, versioned JSON table in the repo with these fields:
  - root/intermediate SPKI SHA-256 or subject DN;
  - root program (Chrome/Mozilla/Apple/Microsoft);
  - action (distrust-after-SCT-date, full removal);
  - date and source URL.
- Evaluate the served chain from the existing TLS module, plus the CT certs. For Entrust-style rules, read the embedded SCT timestamps from the cert (the `cryptography` `PrecertificateSignedCertificateTimestamps` extension) and compare them with the cutoff.
- Severity:
  - High if the cert is already untrusted;
  - Medium if a distrust takes effect within the remaining validity or within 90 days.
- Optional: refresh from the CCADB "AllCertificateRecords" CSV, or the Chrome Root Store list in the Chromium source. This adds network dependence; formats were not researched.
- Also flag certs with no CRL distribution point, or relying only on OCSP. Since Let's Encrypt ended OCSP, Must-Staple is obsolete there.

**P3 – HSTS preload** (see check C10): Medium.

**Coverage benchmark: suggested modules mapped to tools**

| Area | internet.nl | checkdmarc | MXToolbox | MDN Observatory | Hardenize |
|---|---|---|---|---|---|
| DNSSEC | yes | yes | n/a | n/a | not researched |
| CAA | not shown in FAQ | n/a | n/a | n/a | not researched |
| DANE | yes | yes (MX) | n/a | n/a | not researched |
| STARTTLS | yes | optional (`--check-mx-tls`) | n/a | n/a | not researched |
| MTA-STS / TLS-RPT | not shown in FAQ | yes | n/a | n/a | not researched |
| SPF / DKIM / DMARC | yes | SPF, DMARC | n/a | n/a | not researched |
| security.txt | yes | n/a | n/a | n/a | not researched |
| HSTS | yes | n/a | n/a | headers only, since TLS was dropped in 2024 | not researched |
| RPKI | yes | n/a | n/a | n/a | not researched |

MXToolbox and Hardenize were not researched this session. Hardenize is commonly reported as part of Red Sift, but that is unverified here.

- RPKI (route-origin validation of the domain's web, NS and MX IPs) is an internet.nl check missing from this list. It needs RIPEstat or Routinator data. It is a Low priority candidate and is not encryption.

**Suggested priority roll-up**
- High: C2/C3 DNSSEC algorithms and validity; C7/C8 CT discovery and analytics; E1 MX STARTTLS (with egress detection); E2 MTA-STS; D1 DKIM key size; P2 CA distrust.
- Medium: C1 CAA; C4 DANE-SMTP; E3 TLS-RPT; D2 SPF/DMARC; C9 active subdomain sweep (opt-in); C10 HSTS preload.
- Low: C5 HTTPS RR / ECH; P1 security.txt; D3 BIMI/VMC; RPKI; DANE-HTTPS.

**Dependencies:** dnspython is required for nearly all of these checks. Without it, the stdlib has no generic DNS client. checkdmarc is optional.

### Gaps
- The P-256 CA-key distrust claim (Dec 2026) is unverified; I found no primary Google source.
- The full eMudhra post was not read; details come from a search summary.
- MXToolbox and Hardenize feature sets, and current Hardenize ownership and availability, were not researched.
- The CCADB / Chrome Root Store machine-readable data formats were not researched.
- I did not fetch RFC 9116 (security.txt) for exact field rules.
- Whether internet.nl's mail test includes MTA-STS, or its web test includes CAA, was not confirmed. The FAQ page did not list them; check `categories.py`.
