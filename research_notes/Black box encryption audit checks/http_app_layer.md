# Passive HTTP/Application-Layer Checks for Weak Cryptography and Exposed Secrets (black box, no code access)

Scope note: crypto_audit.py already covers HSTS, cookie Secure/HttpOnly, and the HTTP->HTTPS redirect. A previous pass covered SameSite, cookie prefixes, Cache-Control, Referrer-Policy, Expect-CT/HPKP, Clear-Site-Data, mixed content, SRI, and JWT/JWKS. This pass confirms only what it found that is new for those areas, for example the NIST SP 800-63B-4 cookie guidance. Everything here is passive: the tool reads what the auditor's own normal session and public pages already return. Section 5 lists the active checks by name only.

Sourcing note: several OWASP WSTG pages redirected (308) to wstg.owasp.org/latest/, and the GitHub raw paths returned 404 during this pass. The WSTG test IDs and titles and the CWE numbers below therefore come from well-known catalog conventions. The CWE links point to the canonical pages, but those pages were not re-fetched here. The writer should treat these as "standard references, verify before publishing." Every other claim was fetched.

## 1. Session/token randomness assessment from passively collected tokens

### Takeaway
OWASP sets a hard floor of 64 bits of entropy for session IDs and recommends 128 bits or more from a CSPRNG for custom tokens. A lightweight Python heuristic over a modest sample can reliably flag gross failures: short or low-charset tokens, sequential or timestamp-derived tokens, embedded user IDs, constant segments, and repeated 16-byte blocks (an ECB sign). It cannot certify randomness. Burp Sequencer needs about 20,000 tokens for FIPS-grade tests, so the tool should report "obviously weak / no obvious weakness", never "random".

### Cited Findings
- OWASP: "Session identifiers must have at least 64 bits of entropy to prevent brute-force session guessing attacks." With 64 bits, an attacker would need about 585 years to guess a valid ID under the cheat sheet's assumptions. — [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- OWASP: custom session IDs should come from "a cryptographically secure pseudorandom number generator (CSPRNG) with a size of at least 128 bits". For server-side tokens it says "using a CSPRNG with at least 128 bits of entropy; prefer 160 bits or more." — [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- OWASP on length: a hex session ID "must be at least 16 hexadecimal characters long" (16 x 4 = 64 bits). A fixed or predictable portion lowers effective entropy. Its example is a 16-char hex ID that is half fixed and so has only about 32 bits. — [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- OWASP: "attackers may be able to use statistical analysis techniques to identify patterns" in how IDs are created. It recommends using the framework's built-in session ID. — [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- OWASP on session ID name fingerprinting: default names such as PHPSESSID and JSESSIONID "can be easily fingerprinted". It recommends changing them to a generic name such as `id`. This is a cheap passive Low-severity informational check. — [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- OWASP: applications should detect attempts to gather many session IDs from one source, because that is what an attacker doing statistical analysis looks like. It recommends that apps alert on or block such sources. Bulk token harvesting can therefore trip the auditor's own org's defenses, which is another reason to keep the default sample modest. — [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- NIST SP 800-63B-4, session cookies: they "SHOULD contain only an opaque string" and "SHALL NOT contain cleartext personal information". Cookies "SHALL be tagged to be accessible only on secure (i.e., HTTPS) sessions", "SHALL be accessible to the minimum practical hostnames and paths", "SHOULD" be HttpOnly, "SHOULD have the '__Host-' prefix and set 'Path=/'", and "SHOULD set 'SameSite=Lax' or 'SameSite=Strict'". Expiry "SHALL NOT be relied upon to enforce session timeouts." This backs a passive check that cookie values decode to opaque bytes and not to readable JSON, emails, or user IDs. — [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)
- Burp Sequencer runs these tests. Character-level: count analysis and transition analysis per position. Bit-level: FIPS monobit, poker, runs, and long runs, plus spectral, correlation, and compression (ZLIB) tests. It assigns entropy per character position from the size of the observed character set and reports "bits of effective entropy" at each significance level. — [PortSwigger Burp Sequencer tests](https://portswigger.net/burp/documentation/desktop/tools/sequencer/tests)
- Burp adjusts FIPS pass criteria for smaller samples, but "you must use a sample of 20,000 tokens" for results that comply with the formal FIPS standard. — [PortSwigger Burp Sequencer tests](https://portswigger.net/burp/documentation/desktop/tools/sequencer/tests)
- ZAP has passive rules in this area: 3-1/3-2 "Session ID in URL Rewrite", 3-3 "Referer Exposes Session ID", 10096 "Timestamp Disclosure - Unix", and 10057 "Username Hash Found". The last one detects tokens or values that are hashes of a known username, the same idea as "user-ID-derived token" detection. — [ZAP Alert list](https://www.zaproxy.org/docs/alerts/)

### Inferences
- **Proposed passive heuristics (Python stdlib, plus `math`/`collections`/`statistics`), applied to N tokens the auditor's own session receives naturally (e.g. 10-50 logins/logouts or Set-Cookie rotations, default N=20):**
  1. *Encoding and charset detection.* Classify the token as hex `[0-9a-f]`, base64/base64url, decimal, or other. Decode with `binascii.unhexlify` or `base64.urlsafe_b64decode` after padding. Estimate the upper bound on entropy as `len(token) * log2(|observed charset|)`, or as the decoded byte length x 8. Flag High if under 64 bits (the OWASP floor) and Medium if under 128 bits for custom tokens. This upper bound is the only number a small sample can support honestly.
  2. *Per-position variability (a simplified Burp "character count").* For each character position across N tokens, count distinct values. Positions that are constant across all samples count as fixed, and their bits are subtracted from the estimate. That reproduces the OWASP "half fixed = 32 bits" example. This is reliable with even 10-20 samples.
  3. *Shannon entropy per character* over the pooled characters (`-sum p log2 p`). Compare with log2(charset): about 4.0 bits/char for hex and about 6.0 for base64. Values well below the maximum suggest structure. This is weak evidence at small N, so report it as informational.
  4. *Sequential or counter detection.* Interpret the decoded bytes or the numeric substrings as integers. Flag when consecutive tokens differ by small constant or monotonically increasing deltas.
  5. *Timestamp detection.* Search the decoded bytes and decimal/hex substrings for 32- or 64-bit integers within plus or minus a few minutes of the local capture time (seconds or ms epoch). This mirrors ZAP's 10096 rule but correlates with the capture time, so it has far fewer false positives.
  6. *User-ID/PII-derived detection.* Compute MD5, SHA-1, and SHA-256 hex digests and base64 forms of the auditor's own username, email, and numeric user ID, and look for them inside the tokens (the ZAP 10057 idea). Also look for readable JSON, `|`/`:`-delimited fields, or emails after base64 decoding, which would breach NIST's "opaque string" SHOULD.
  7. *ECB indicator.* After decoding, if the length is a multiple of 16, split into 16-byte blocks and flag any repeated block within a token. Across tokens, also flag identical leading blocks that change only when a known field changes (for example tokens issued to the same user in a different role). Repeated 16-byte blocks in a supposedly random token are a strong signal that a structured plaintext was encrypted with a block cipher in ECB mode (CWE-327). A true CSPRNG token essentially never repeats a 16-byte block, so false positives are very low when this fires. Absence proves nothing.
  8. *Rotation check.* Confirm that the session cookie value changes across login (session fixation hygiene). This is passive if the auditor logs in normally.
  9. *Location check.* Flag session tokens in URLs or query strings (ZAP 3-1/3-2/3-3 and OWASP "Session ID in URL"). This is reliable.
- **Limits.** With 20-50 samples you cannot run meaningful FIPS or spectral tests. Burp's own docs say 20,000 tokens are needed for FIPS compliance. A CSPRNG token and an AES-CTR-encrypted counter look identical to every passive test. Heuristics catch implementation laziness, not subtle PRNG weakness, such as a seeded Mersenne Twister. Recommend: "If the heuristics pass but the token is custom (not the framework default), run Burp Sequencer or the ZAP token analysis add-on with explicit authorization."
- **Priority.** Length/charset under 64 bits: High. Timestamp/sequential/user-derived/ECB: High when detected, with low FP risk. Shannon-entropy-only signals: Low/informational, with high FP risk at small N. Default session cookie name: Low.

### Gaps
- No fetched source for the specific claim that a modest sample (10-50) is the industry norm for lightweight checks. That figure is a design choice, not a standard.
- The ZAP "Token Generation and Analysis" add-on was not researched in this pass.
- NIST SP 800-63B-4 Section 5 states a minimum entropy for session secrets, but that part of the document was not in the fetched excerpts, so the bit count is not cited here. The writer should verify it before quoting.
- No public incident directly attributing a breach to ECB-encrypted session cookies was fetched in this pass.

## 2. Exposed secrets and key material in public client-side assets and well-known files

### Takeaway
Fetch only the JS that the app's own pages reference, plus a `.map` probe for each of those bundles and a short fixed list of well-known paths. Scan them with regex rules borrowed from MIT-licensed catalogs (gitleaks, secretlint), gated by keywords and an entropy check. Avoid AGPL TruffleHog code, and never "verify" keys against third-party APIs. Exposed `.git` and source maps are real and common problems with documented credential leaks.

### Cited Findings
- **gitleaks** is MIT-licensed. Each rule is a TOML `[[rules]]` table with `id`, `regex`, `secretGroup`, `entropy`, `keywords`, `path`, `tags`, and `allowlists`. `entropy` is the "minimum shannon entropy a regex group must have to be considered a secret", and the example config uses `entropy = 3.5`. `keywords` act as a pre-regex substring filter, which is both a performance feature and an FP reducer. Allowlists support `regexes`, `paths`, and `stopwords`, with `regexTarget` set to secret, match, or line. Gitleaks is now described as "feature complete" with security-patch-only releases, and the maintainer is shifting focus to "Betterleaks". — [gitleaks GitHub](https://github.com/gitleaks/gitleaks)
- **TruffleHog** is AGPL-3.0 ("Since v3.0, TruffleHog is released under a AGPL 3 license"). It classifies 800+ secret types and can "log in to confirm if that secret is live or not." — [trufflehog GitHub](https://github.com/trufflesecurity/trufflehog)
- **secretlint** is MIT-licensed. Its recommended preset includes rules for npm, aws, gcp, github, gitlab, privatekey, basicauth, slack, sendgrid, shopify, stripe, openai, anthropic, grafana, groq, linear, 1password, database-connection-string, databricks, hashicorp-vault, vercel, docker, figma, cloudflare, tailscale, huggingface, notion, and filter-comments. A canary preset adds digitalocean, doppler, postman, pypi, sentry, supabase, telegram, and others. — [secretlint GitHub](https://github.com/secretlint/secretlint)
- ZAP passive rules in this area: 10027 "Information Disclosure - Suspicious Comments", 10110 "Dangerous JS Functions" (beta), 100034 "Google API Key disclosure" (alpha), 100036 "Amazon S3 Bucket URL disclosure" (alpha), 10097 "Hash Disclosure" variants, 10099 "Source Code Disclosure - PHP", and 120001/120002 "Sensitive Information / JWT in Browser Storage" (alpha, client passive). "Hidden File Found" (40035) and "Exposure of Version-Control Repository" (200004) are active or tool rules in ZAP. — [ZAP Alert list](https://www.zaproxy.org/docs/alerts/)
- **Source maps.** Invicti classifies "JavaScript Source Map Detected" as a finding — [Invicti](https://www.invicti.com/web-vulnerability-scanner/vulnerabilities/javascript-source-map-detected). Escape documents an "exposed sourcemap" vulnerability type — [Escape docs](https://docs.escape.tech/documentation/platform/vulnerabilities/exposed_sourcemap). Escape claims to find exposed source maps in "70% of organizations" (a vendor statistic) and describes an Apple App Store source map leak — [Escape blog](https://escape.tech/blog/apple-app-store-source-map-leak/). In 2026, InfoQ reported that a source map was accidentally bundled into the published Claude Code npm package. That is an npm package, not a website, but it illustrates the same misconfiguration class — [InfoQ](https://infoq.com/news/2026/04/claude-code-source-leak). One write-up says source maps for transpiled SPAs "can logically be treated as a source code leak" — [Medium, rarecoil](https://medium.com/@rarecoil/spa-source-code-recovery-by-un-webpacking-source-maps-ef830fc2351d). A blog anecdote describes Stripe keys recovered from a production source map. That is a single, unverified anecdote — [Cyber Sierra](https://cybersierra.co/blog/secure-react-source-maps/).
- **Exposed .git.** Vladimír Smitka scanned more than 230M domains and found about 390,000 sites with exposed `.git` directories. That figure comes from press coverage, not a primary paper — [SC Media](https://www.scworld.com/news/400000-websites-vulnerable-through-exposed-git-directories); [The Register](https://www.theregister.com/2018/09/04/web_site_source_code_disclosure/). Intruder scanned 3.5M live hosts and reported 28,000 exposed repos, including 400 AWS access keys, 107 Stripe keys, and 123 OpenAI keys, many still active — [Intruder research](https://intruder.io/research/api-keys-bank-details-disciplinary-files-what-28-000-exposed-git-repos-gave-up). A 2026 study, as reported by Security Affairs, found 4.96M IPs exposing `.git`, with 252,733 `.git/config` files containing deployment credentials. This is secondary reporting of vendor (VPN company) research — [Security Affairs](https://securityaffairs.com/187674/security/nearly-5-million-web-servers-found-exposing-git-metadata-study-reveals-widespread-risk-of-code-and-credential-leaks.html). Other write-ups: [GitGuardian](https://blog.gitguardian.com/exposed-git-folders-exposed/); [.env exposure write-up, InfoSec Write-ups](https://infosecwriteups.com/frontend-security-bug-hunting-the-env-file-crisis-and-real-world-exploitation-60c4fd28ab4b).
- OWASP recommends tokens come from a CSPRNG, as cited in section 1. `Math.random()` is not a CSPRNG, which makes it a relevant static pattern to flag in client JS. — [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

### Inferences
- **Licensing.** gitleaks and secretlint are MIT, so their regexes can be vendored or translated into Python with attribution, keeping the MIT notice. TruffleHog is AGPL-3.0, so do not copy its detector code into a tool that may be distributed under another license. Its live verification is also an active action against third-party APIs and out of scope for a passive tool. Since gitleaks is in maintenance mode, pin to a specific `config/gitleaks.toml` commit and load it with `tomllib`, which is stdlib in 3.11+. On 3.10 use `tomli` or pre-convert to JSON.
- **Proposed checks:**
  - *A. JS bundle secret scan (Passive, High).* Fetch the HTML of a few auditor-specified pages. Extract `<script src>` URLs, same-origin and first-party only, and fetch them. Apply provider-specific rules first: AWS `AKIA…`, Google `AIza…`, Stripe `sk_live_`, GitHub `ghp_`/`github_pat_`, Slack `xox[bp]-`, OpenAI/Anthropic key prefixes, and `-----BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY-----`. These have a very low FP rate. Use a generic "api_key/secret/token = '…'" rule only together with the keyword prefilter and entropy of at least 3.5 bits/char on the captured group (the gitleaks example value). Severity tiers:
    - Private keys and secret-tier keys (`sk_live`, AWS secret): High.
    - Publishable-by-design keys (`pk_live`, Firebase/Google browser keys, Sentry DSN): Informational with a note. Many of these are intended to be public, which is a major FP source.
  - *B. Client-side crypto misuse (Passive, Medium).* Regex for `CryptoJS.(AES|DES|TripleDES|RC4|Rabbit).encrypt(` with a string-literal key, `CryptoJS.enc.(Utf8|Hex).parse("…")` assigned to `key`/`iv`, `mode: CryptoJS.mode.ECB`, `CryptoJS.MD5`/`SHA1` used for passwords, `crypto.subtle.importKey("raw", <literal>`, and a constant `iv`. Any key that ships to the browser is by definition known to every visitor (CWE-321, hard-coded cryptographic key). The finding matters most when the server trusts that "encryption" for confidentiality or integrity. FP risk is medium because minified code obscures data flow, so report the evidence snippet.
  - *C. Math.random for security values (Passive, Low-Medium).* Flag `Math.random()` within about 200 characters of identifiers such as token, nonce, csrf, otp, password, uuid, key, or secret. FP risk is high, since Math.random is mostly used for UI. Report as informational unless it is close to a security identifier. CWE-338.
  - *D. Source map exposure (Passive, Medium; High if the map contains secrets).* For each fetched bundle, read a trailing `//# sourceMappingURL=` comment and the `SourceMap`/`X-SourceMap` response header, and try `<bundle>.map` once. If a map returns 200 with JSON containing `sources`/`sourcesContent`, report it. Run scan A over `sourcesContent`, since secrets survive in comments and env-injected constants there. This uses `json` from the stdlib. A crawler is not needed, because it is one request per bundle already in scope.
  - *E. Well-known secret-bearing paths (Passive-ish, a single GET each, High).* Keep a short fixed list:
    - `/.env`, `/.git/config`, `/.git/HEAD`, `/.svn/entries`, `/.DS_Store`, `/config.json`, `/.aws/credentials`, `/.npmrc`, `/wp-config.php.bak`, `/web.config.bak`, `/.htpasswd`, `/server-status`, `/phpinfo.php`.
    - Validate the content, not just the status code. Many apps return 200 with an SPA shell for any path. Examples: `.git/HEAD` must start with `ref: refs/`, `.git/config` must contain `[core]`, and `.env` must match `^[A-Z_]+=` on several lines. This content validation is the single biggest FP reducer.
    - Do not download git objects or reconstruct repos. Report the exposure and stop.
    - Map to CWE-527 (Exposure of Version-Control Repository to an Unauthorized Control Sphere), CWE-538 (Insertion of Sensitive Information into Externally-Accessible File or Directory), and CWE-540 (Inclusion of Sensitive Information in Source Code).
  - *F. Redaction.* The tool should print only a masked prefix and suffix plus a fingerprint of any matched secret, never the full value, because reports get shared.
- **FP reduction summary:**
  - Use provider-prefix rules before generic ones.
  - Use the keyword prefilter and an entropy floor of about 3.5 to 4.0 (base64 secrets usually measure above 4.5, hex at most 4.0, so hex secrets need a lower floor or prefix rules).
  - Use stopwords such as "example", "test", "xxxx", and "your_api_key".
  - Validate file content for well-known paths.
  - Downgrade publishable-by-design key types.
  - Dedupe across bundles.

### Gaps
- The full `config/gitleaks.toml` rule count and specific regexes were not fetched. Betterleaks' license and status were not researched.
- No primary-source per-incident confirmation of the Stripe-keys-from-source-map anecdote.
- The CWE numbers above were not re-fetched from cwe.mitre.org in this pass.

## 3. Externally visible hints of weak password and credential handling

### Takeaway
The reliable passive signals are: credentials or reset tokens in URLs, login or reset forms whose action is HTTP or uses GET, and password-recovery emails containing the user's existing password. The last one is near-proof of reversible storage, but the auditor sees it only on their own account. A short maximum length or silent truncation is a moderately reliable hint that conflicts with NIST. `autocomplete=off` is not a vulnerability. NIST 800-63B-4 now says verifiers SHALL allow password managers and autofill, so the tool should flag autofill blocking and paste blocking as anti-patterns, not their absence.

### Cited Findings
- NIST SP 800-63B-4 sets these password rules. The minimum is 15 characters for single-factor passwords and 8 when used within MFA. Verifiers should "permit a maximum password length of at least 64 characters" and "verify the entire submitted password (e.g., not truncate it)". They "SHALL be salted and hashed using a suitable password hashing scheme" with a salt of at least 32 bits. Verifiers "SHALL allow the use of password managers and autofill functionality" and should "permit claimants to use the 'paste' function". No composition rules are allowed. Hints accessible to an unauthenticated claimant are not allowed. Passwords must be requested over "approved encryption and an authenticated protected channel". — [NIST SP 800-63B-4 §3.1.1.2](https://pages.nist.gov/800-63-4/sp800-63b.html)
- ZAP passive rules cover the same ground:
  - 10024 "Information Disclosure - Sensitive Information in URL"
  - 10025 "Sensitive Information in HTTP Referrer Header"
  - 10105-1 "Authentication Credentials Captured"
  - 10105-2 "Weak Authentication Method" (e.g. Basic/Digest over HTTP)
  - 10044-1 "Big Redirect Detected (Potential Sensitive Information Leak)"
  - 10202 "Absence of Anti-CSRF Tokens"
  - 10062 "PII Disclosure"

  — [ZAP Alert list](https://www.zaproxy.org/docs/alerts/)
- OWASP warns that IDs in URLs leak through links, logs, history, the Referer header, and search engines. The same mechanism applies to reset tokens and credentials in query strings. — [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

### Inferences
- **Reliable, High priority, low FP:**
  - *(a)* A `<form>` containing `input[type=password]` whose resolved `action` is `http://`, or that loads on an HTTP page. Use `html.parser.HTMLParser` and resolve with `urllib.parse.urljoin`. Maps to CWE-319 and WSTG-CRYP-03.
  - *(b)* A password form with `method="get"` or no method (the default is GET). Credentials end up in the URL. CWE-598.
  - *(c)* Query-string parameters in any observed URL, redirect `Location`, or link with names such as `password`, `passwd`, `pwd`, `token`, `reset`, `otp`, `api_key`, `secret`, `session`, `sid`, or `jsessionid`. CWE-598.
  - *(d)* `WWW-Authenticate: Basic` served over HTTP (ZAP 10105-2).
- **Reliable only with auditor action, High:**
  - *(e)* The auditor triggers a password reset on their own test account and pastes the received email or link into the tool. Check whether the email contains the current password. That indicates plaintext or reversible storage (CWE-257, CWE-256, CWE-640).
  - Check whether the reset link uses HTTP, whether the token is short, low-entropy, or sequential (reuse the section 1 heuristics), and whether the token sits in a URL that later page loads send to third parties via Referer.
  - This is passive with respect to the app, since it is a normal user flow, but it needs a manual step.
- **Moderate (hint, not proof), Medium:**
  - *(f)* `input[type=password]` with `maxlength` under 64 conflicts with NIST's "at least 64". A very low `maxlength`, such as 8-16, is a classic hint of a fixed-width plaintext DB column, but it is not proof. A client-side `maxlength` can also be cosmetic.
  - *(g)* Silent truncation. Bcrypt uses only the first 72 bytes of input, so a server that silently accepts longer passwords but verifies only a prefix violates NIST's "not truncate" rule. Detecting truncation requires creating or changing passwords on the auditor's own account (log in with a prefix of a 73+ byte password). That is a functional test on one's own account, so make it opt-in and not part of the default run. The 72-byte figure is a well-known bcrypt property but was not fetched in this pass.
  - *(h)* Composition rules or password-hint fields visible in HTML text: Low/informational NIST-conformance notes.
- **Speculative or not a finding, Low/Info:**
  - *(i)* `autocomplete="on"` or a missing autocomplete on password fields. Legacy scanners flagged this, but NIST now requires allowing autofill and password managers. Instead, flag `autocomplete="off"` on password fields and `onpaste="return false"` as NIST-nonconforming usability and security anti-patterns, informational only.
  - *(j)* Password-reset pages that reveal whether an account exists: user enumeration, out of crypto scope.

### Gaps
- No fetched primary source for the bcrypt 72-byte limit or for incidents attributed to "email me my password". The well-known Plain Text Offenders-style examples were not researched in this pass.
- WSTG authentication-test IDs (WSTG-ATHN-*) were not fetched.

## 4. Coverage benchmark against WSTG, ZAP, MDN HTTP Observatory, and securityheaders.com

### Takeaway
After adding sections 1-3, crypto_audit.py would cover the passive parts of WSTG-CRYP-03/04 and the session-schema and cookie tests in WSTG-SESS. Most of ZAP's crypto and secret passive rules would be covered too. Header grading (MDN Observatory, securityheaders.com) mostly measures CSP, framing, and other non-crypto headers that this tool does not need to replicate, beyond the overlap already covered. MDN's scoring rules are public (MPL-2.0 code). securityheaders.com's exact rubric is not published.

### Cited Findings
- **MDN HTTP Observatory scoring.** Every site starts at a base of 100. Penalties are subtracted. Bonuses ("extra credit") apply only if the post-penalty score is at least 90. The minimum score is 0 and the current maximum is 145. Grades:

  | Score | Grade |
  |---|---|
  | 100+ | A+ |
  | 90-99 | A |
  | 85-89 | A- |
  | 80-84 | B+ |
  | 70-79 | B |
  | 65-69 | B- |
  | 60-64 | C+ |
  | 50-59 | C |
  | 45-49 | C- |
  | 40-44 | D+ |
  | 30-39 | D |
  | 25-29 | D- |
  | 0-24 | F |

  MDN calls the ranges and modifiers "essentially arbitrary" and says modifiers may change. — [MDN Observatory Tests and Scoring](https://developer.mozilla.org/en-US/observatory/docs/tests_and_scoring)
- **MDN Observatory changes.** The redirection test requires an HTTP->HTTPS redirect on the same host before any cross-host redirect. X-Frame-Options passes if CSP `frame-ancestors` is set. CORP was added. The `referrer-policy-unsafe` modifier was updated. X-XSS-Protection and Flash/Silverlight crossdomain tests were removed. The TLS and certificate tabs are not part of the new Observatory. Rescans are limited to once every 60 seconds. — [MDN Observatory FAQ](https://developer.mozilla.org/en-US/observatory/docs/faq)
- The MDN HTTP Observatory code is MPL-2.0, and its sample response shows 10 tests with per-test `scoreModifier`. — [mdn-http-observatory README](https://raw.githubusercontent.com/mdn/mdn-http-observatory/main/README.md)
- **securityheaders.com.** An A+ requires issuing "all the HTTP response headers that we check for". `'unsafe-inline'` in CSP script-src caps the grade at A. A 2022 change relaxed the cap for style-src `unsafe-inline`. Results depend on the exact URL; for example, a 404 may lack headers. — [securityheaders.com FAQ](https://securityheaders.com/faq/); [Scott Helme, balanced approach](https://scotthelme.co.uk/a-balanced-approach-new-security-headers-grading-criteria/); [Scott Helme, scoring transparency](https://scotthelme.co.uk/scoring-transparency-on-securityheaders-io/)
- ZAP passive rules relevant to crypto, secrets, and sessions: 10010/10011 cookie HttpOnly/Secure, 10054 SameSite, 90033 loosely scoped cookie, 10035 (-1 to -8) HSTS issues, 10034 Heartbleed (indicative), 3-1/3-2/3-3 session ID in URL and Referer, 10024/10025 sensitive info in URL and Referer, 10105 credentials captured and weak auth method, 10097 hash disclosure, 10096 Unix timestamp disclosure, 10057 username hash, 90001 insecure JSF ViewState, 10032 ViewState variants (including "no MAC signature"), 90002 Java serialization object, 10094 Base64 disclosure (alpha), 100034 Google API key (alpha), 100036 S3 bucket URL (alpha), 120001/120002 sensitive info and JWT in browser storage (alpha). — [ZAP Alert list](https://www.zaproxy.org/docs/alerts/)

### Inferences
- **Proposed coverage matrix** (WSTG IDs and titles from the standard WSTG v4.2+ catalog; pages not fetched, verify):
  - **WSTG-CRYP-01** Testing for Weak Transport Layer Security. Mostly TLS. HSTS and redirect are already done. The TLS-layer checks are presumably handled by the TLS-focused part of crypto_audit.py or a sibling research note.
  - **WSTG-CRYP-02** Testing for Padding Oracle. Active only; see section 5.
  - **WSTG-CRYP-03** Testing for Sensitive Information Sent via Unencrypted Channels. Covered by section 3 (a)(b)(d), the existing cookie Secure flag, and mixed content from the prior pass.
  - **WSTG-CRYP-04** Testing for Weak Encryption. The passive parts are covered by section 2 B/C (client-side keys, ECB mode, MD5/SHA1, Math.random) and section 1 item 7 (ECB block repetition). Server-side algorithm choice cannot be observed passively.
  - **WSTG-SESS-01** Session Management Schema. Covered by section 1.
  - **WSTG-SESS-02** Cookie Attributes. Already done plus the prior pass.
  - **WSTG-SESS-03** Session Fixation. Partly covered by section 1 item 8 (rotation on login).
  - **WSTG-SESS-04** Exposed Session Variables. Covered by section 1 item 9 and section 3 (c).
  - **WSTG-SESS-05** CSRF. Out of scope except as an informational echo of ZAP 10202.
  - **WSTG-SESS-06/07** Logout and session timeout. Passive-observable only with auditor-driven flows. Low priority.
  - **WSTG-SESS-10** JWT. Covered by the prior pass.
- **ZAP rules worth replicating cheaply:**
  - 10096 timestamp, improved with capture-time correlation.
  - 10057 username hash.
  - 10097 hash disclosure: regex for bcrypt `$2[aby]$`, `$argon2`, and 32/40/64-hex near "password". Password hashes appearing in responses is a strong finding.
  - 10032/90001 ViewState without MAC: check `__VIEWSTATE` and whether `__VIEWSTATEGENERATOR`/MAC is present. ZAP's own rule shows this is passively detectable.
  - 100034/100036 Google key and S3 URLs.
  - 120001/120002 browser storage: needs a headless browser, so skip it in a stdlib tool.
- **Header-score emulation.** Re-implementing MDN or securityheaders grading would duplicate public tools. A simpler approach is to print a link or recommendation to run MDN Observatory, whose API and code are public under MPL-2.0. If grading is wanted, port the MDN modifiers under MPL-2.0 terms, which are file-level copyleft. The full modifier table was not fetched (see Gaps).

### Gaps
- The per-test MDN Observatory penalty and bonus table did not render through the fetcher, and `src/scorer.js` returned 404 at the guessed path. The table must be taken directly from the MDN page or the repo.
- The current securityheaders.com header list and point weights are not published. Only the A+ rule and the CSP cap behavior are documented.
- WSTG pages could not be fetched (they redirect to the wstg.owasp.org landing page). The IDs above should be verified there.

## 5. Active/tampering checks: names only, keep out of default runs

### Takeaway
These checks require modifying requests or tokens. A defensive passive tool should not implement them by default. At most, list them in the report as "not tested (requires active testing)" with a pointer to Burp Suite or ZAP active scanning under written authorization, behind an explicit opt-in flag if ever added.

### Cited Findings
- OWASP lists padding oracle as its own Weak Cryptography test (WSTG-CRYP-02), separate from the passive ones, per the WSTG catalog structure. The page could not be fetched; see Gaps.
- ZAP separates passive rules from "Active" and "Tool" rules. For example, "Hidden File Found" (40035) and "Exposure of Version-Control Repository" (200004) are not passive in ZAP's catalog. — [ZAP Alert list](https://www.zaproxy.org/docs/alerts/)
- OWASP says apps should detect and block sources that collect or try many session IDs. Active token tampering against production can trigger the org's own defenses. — [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

### Inferences
These are names and references only. No methodology is given. Recommended handling for all of them: exclude from default runs, list as "not covered", and defer to Burp or ZAP active scans with written authorization. Any opt-in flag such as `--active` should require explicit confirmation.

- **Padding oracle.** WSTG-CRYP-02. [CWE-209](https://cwe.mitre.org/data/definitions/209.html) (error message information exposure) and [CWE-649](https://cwe.mitre.org/data/definitions/649.html) (encrypted security-relevant inputs without integrity check).
- **JWT algorithm confusion, `alg: none`, and key injection (jwk/jku/kid).** WSTG-SESS-10, RFC 8725. [CWE-347](https://cwe.mitre.org/data/definitions/347.html) (improper verification of cryptographic signature) and [CWE-327](https://cwe.mitre.org/data/definitions/327.html).
- **CBC bit-flipping and ciphertext malleability.** WSTG-CRYP-04. [CWE-649](https://cwe.mitre.org/data/definitions/649.html) and [CWE-353](https://cwe.mitre.org/data/definitions/353.html) (missing integrity check).
- **ECB block cut-and-paste or reordering.** Only the passive detection in section 1 item 7 belongs in the tool. [CWE-327](https://cwe.mitre.org/data/definitions/327.html).
- **Session fixation by planting an ID.** WSTG-SESS-03. [CWE-384](https://cwe.mitre.org/data/definitions/384.html).
- **ViewState MAC tampering and deserialization.** [CWE-502](https://cwe.mitre.org/data/definitions/502.html) and [CWE-642](https://cwe.mitre.org/data/definitions/642.html). Passive detection of a missing MAC is covered in section 4.
- **Large-sample token harvesting** (thousands of tokens, Burp Sequencer style). Not tampering, but high-volume. Keep it out of the default run.
- **Downloading or reconstructing an exposed `.git` repo, and live-verifying discovered keys against provider APIs** (TruffleHog-style). Report the exposure only.
- **Password truncation probing** (section 3 (g)). Opt-in, on the auditor's own account only.

### Gaps
- The WSTG-CRYP-02 and WSTG-SESS-10 pages and the CWE pages were not fetched in this pass. The CWE mappings follow common usage and should be verified on cwe.mitre.org before publication.
