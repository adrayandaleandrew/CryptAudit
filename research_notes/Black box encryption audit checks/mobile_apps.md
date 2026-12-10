# Black-box encryption audit checks for compiled mobile apps (Android APK/AAB, iOS IPA)

Scope note: these are candidate NEW checks for crypto_audit.py. The tool already checks manifest cleartext, debuggable, allowBackup, NSC presence, iOS ATS keys, and runs a string scan for weak algorithms, http:// URLs, trust-all names, PEM keys and AWS key IDs. "PASSIVE" means it works from the app file alone. "DYNAMIC" means it needs a device or instrumentation. "ACTIVE" means it contacts a backend found in the app. I list Inferences separately from cited facts. Where I relied on prior knowledge without a source, I say so.

## 1. Android Network Security Config (NSC) parsing

### Takeaway
Parsing NSC fully is the highest-value passive Android network check. It maps one-to-one to MASTG-TEST-0235, 0242, 0243, 0285 and 0286. The current tool only checks that the file exists. Android 16/17 added `<certificateTransparency>`, `<domainEncryption>` (ECH) and an implicit localhost config, and a scanner should report these too.

### Cited Findings
- NSC is referenced from `<application android:networkSecurityConfig="@xml/...">`. It contains 0-1 `<base-config>`, any number of `<domain-config>` (which can be nested), and 0-1 `<debug-overrides>` — [Android NSC docs](https://developer.android.com/privacy-and-security/security-config)
- Default config: API 28+ uses `cleartextTrafficPermitted="false"` with system anchors. API 24-27 uses cleartext=true with system anchors. API ≤23 uses cleartext=true and trusts both `system` and `user` anchors — [Android NSC docs](https://developer.android.com/privacy-and-security/security-config)
- `<certificates src>` can be `system`, `user`, or a raw resource. `overridePins="true"` skips pinning for chains signed by that source. It defaults to false, except inside `debug-overrides` where it defaults to true — [Android NSC docs](https://developer.android.com/privacy-and-security/security-config)
- `debug-overrides` is "completely ignored" when android:debuggable is false. Its anchors are added to all configs and bypass pinning when debuggable — [Android NSC docs](https://developer.android.com/privacy-and-security/security-config)
- `<pin-set expiration="yyyy-MM-dd">`: after that date pinning is disabled. Only `digest="SHA-256"` of SPKI is supported. Google advises always including a backup pin and warns that "setting an expiration time on pins may enable attackers to bypass your pinned certificates" — [Android NSC docs](https://developer.android.com/privacy-and-security/security-config)
- When several domain-configs match, the most specific (longest) match is used. Unset values inherit from the parent domain-config, then base-config, then platform defaults — [Android NSC docs](https://developer.android.com/privacy-and-security/security-config)
- Certificate Transparency: available from Android 16 (API 36), where it is off by default and enabled with `<certificateTransparency enabled="true"/>`. It is on by default from Android 17 (API 37). CT is not verified on connections that use `user` or inline raw trust anchors unless it is forced — [Android NSC docs](https://developer.android.com/privacy-and-security/security-config)
- ECH (`<domainEncryption mode="enabled|disabled">`) is available from Android 17 (API 37), where it defaults to enabled. It only works if the networking library supports ECH — [Android NSC docs](https://developer.android.com/privacy-and-security/security-config)
- From API 37, an implicit localhost config allows cleartext and skips CT and pinning for localhost, ip6-localhost and loopback IPs — [Android NSC docs](https://developer.android.com/privacy-and-security/security-config)
- Relevant MASTG tests: 0235 "Android App Configurations Allowing Cleartext Traffic", 0242 "Missing Certificate Pinning in NSC", 0243 "Expired Certificate Pins in the NSC", 0285 "Outdated Android Version Allowing Trust in User-Provided CAs", 0286 "NSC Allowing Trust in User-Provided CAs" (all MASVS-NETWORK-1/2) — [MASTG tests index](https://mas.owasp.org/MASTG/tests/)

### Inferences
Implementation and priority are my own design, not taken from a source.
- **Parsing (PASSIVE).** In an APK, `res/xml/*.xml` is compiled binary AXML, so `xml.etree` cannot read it directly. Use `androguard.core.axml.AXMLPrinter(data).get_xml_obj()`, or `apk.get_android_resource()`/ARSC to resolve `@xml/...` from the manifest attribute rather than assuming the filename `network_security_config.xml`. In an AAB, `base/res/xml/*.xml` and `base/manifest/AndroidManifest.xml` are protobuf (aapt2 proto format), not AXML. You need `bundletool` or the `aapt2` Resources.proto schema to read them. Flag "AAB proto resources not parsed" if neither is available.
- **Check findings:**
  - (a) `cleartextTrafficPermitted="true"` on base-config: High. On domain-config, list the domains: Medium.
  - (b) `<certificates src="user">` outside debug-overrides: High, MASTG-0286.
  - (c) minSdk ≤23 with no NSC, or an NSC with no explicit base trust anchors: report "user CAs trusted on API ≤23 devices", MASTG-0285.
  - (d) `overridePins="true"` outside debug-overrides: High.
  - (e) `debug-overrides` present together with debuggable=true: High. Present in a release build: Info.
  - (f) pin-set expiration < today: Medium, MASTG-0243. Pin-set with a single pin and no backup: Low.
  - (g) no pin-set anywhere: Info only (pinning is optional under MASVS-NETWORK-2), MASTG-0242.
  - (h) `<certificateTransparency enabled="false">` when targetSdk ≥37: Medium.
  - (i) `domainEncryption mode="disabled"`: Info.
  - (j) raw-resource anchors: parse the cert with `cryptography.x509`, report subject, expiry and key size, and flag self-signed or expired certificates.
- **Precedence.** When `android:networkSecurityConfig` is set, the NSC governs cleartext on API 24+. My recollection of Android behaviour is that the manifest `usesCleartextTraffic` is ignored in that case. I did not re-verify this against the docs this session (see Gaps). Report both values and the effective result.
- **False positives.** Low for parsing. Some cleartext domains are local or IoT endpoints that are legitimately plain HTTP, so report the domain list.

### Gaps
- The fetched NSC docs page did not explicitly say that the NSC overrides manifest `usesCleartextTraffic`. Verify on the `<application>` manifest reference page.
- AAB proto-XML parsing without bundletool: no source was checked for a pure-Python Resources.proto approach.

## 2. Certificate pinning and custom trust or hostname validation (bytecode)

### Takeaway
Pinning presence is informational. Broken validation is High: empty `checkServerTrusted`, `HostnameVerifier.verify` returning true, and WebView `onReceivedSslError → proceed()`. You can detect these passively with androguard by finding classes that implement the interfaces and inspecting their bytecode. MASTG has dedicated tests: 0282 (unsafe custom trust), 0283 (hostname verification), 0284 (WebView SSL errors), 0234 (SSLSocket without hostname verification).

### Cited Findings
- MASTG tests: 0282 "Unsafe Custom Trust Evaluation", 0283 "Incorrect Implementation of Server Hostname Verification", 0284 "Incorrect SSL Error Handling in WebViews", 0234 "Missing Implementation of Server Hostname Verification with SSLSockets", 0022 "Testing Custom Certificate Stores and Certificate Pinning", 0244 "Missing Certificate Pinning in Network Traffic" (dynamic). iOS: 0385 "Missing Certificate Pinning in ATS", 0396 "References to URLSessionDelegate Bypassing Certificate Validation", 0397 "References to WKNavigationDelegate Bypassing Certificate Validation" — [MASTG tests index](https://mas.owasp.org/MASTG/tests/)
- The MASTG test pages list related weaknesses MASWE-0027 "Insecure Certificate Validation" and MASWE-0028 "Insecure Identity Pinning" — [MASTG-TEST-0282](https://mas.owasp.org/MASTG/tests/android/MASVS-NETWORK/MASTG-TEST-0282/)
- MobSF rules (regex over decompiled Java): `android_insecure_ssl` (trust-all factories, `ALLOW_ALL_HOSTNAME_VERIFIER`, `setDefaultHostnameVerifier(`, `NullHostnameVerifier(`), `android_ssl_pinning` (RegexAndOr, marked "good"), `android_certificate_transparency` ("good"), `android_webview_ignore_ssl` (`onReceivedSslError` plus `proceed()`) — [MobSF android_rules.yaml](https://github.com/MobSF/Mobile-Security-Framework-MobSF/blob/master/mobsf/StaticAnalyzer/views/android/rules/android_rules.yaml)
- CryptoGuard rules 4-6 (all High): HostnameVerifier accepting all hosts, TrustManager trusting all certificates, SSLSocketFactory without manual hostname verification — [CryptoGuard paper](https://ar5iv.labs.arxiv.org/html/1806.06881)
- Androguard xref API: `dx.classes[...]` returns ClassAnalysis. `.get_methods()` gives MethodAnalysis objects with `get_xref_to()` and `get_xref_from()`, which return (ClassAnalysis, MethodAnalysis, offset) tuples. `dx.strings['x'].get_xref_from()` gives the methods that use a string. External (framework) methods have no outgoing xrefs. `find_methods(classname, methodname, descriptor, accessflags, no_external)` exists — [androguard XREF docs](https://androguard.readthedocs.io/en/latest/intro/xrefs.html), [androguard analysis API](https://androguard.readthedocs.io/en/latest/api/androguard.core.analysis.html)
- Flutter: Dart `HttpClient` does not use the OS proxy. A bypass pattern is `badCertificateCallback` returning true, sometimes installed through `HttpOverrides.global` — [Telerik Fiddler Flutter guide](https://www.telerik.com/fiddler/fiddler-everywhere/documentation/capture-traffic/advanced-capturing-options/capturing-flutter-traffic), [dart-lang/sdk #45939](https://github.com/dart-lang/sdk/issues/45939)

### Inferences
The androguard sketch below is my own design. It has not been tested against androguard 4.x.
- **Empty or always-true trust check (PASSIVE).** Find classes whose interfaces include `Ljavax/net/ssl/X509TrustManager;` or that extend `X509ExtendedTrustManager`. In androguard: `ClassAnalysis.implements`, or `cls.get_vm_class().get_interfaces()`. For `checkServerTrusted`, get `m.get_method().get_instructions()`. If the opcodes are only `return-void`, the body is empty: High. Also flag bodies that wrap everything in a catch and return. For `getAcceptedIssuers` returning `const/4 v0, 0x0; return-object v0` or an empty array: supporting signal.
- **Always-true hostname check (PASSIVE).** For `Ljavax/net/ssl/HostnameVerifier;` implementations, check whether `verify(Ljava/lang/String;Ljavax/net/ssl/SSLSession;)Z` is `const/4 vX, 0x1; return vX`. Also look for xrefs to `HttpsURLConnection.setDefaultHostnameVerifier` and `OkHttpClient$Builder.hostnameVerifier`.
- **WebView SSL errors (PASSIVE).** For subclasses of `Landroid/webkit/WebViewClient;` that override `onReceivedSslError`, flag if the body calls `Landroid/webkit/SslErrorHandler;->proceed()V`: High, MASTG-0284.
- **False-positive control.** Report the class name and package. Most hits come from bundled third-party SDKs, so let users suppress by package prefix. CryptoGuard found that 95% of Android vulnerabilities came from libraries, per its paper. Also check whether the class is reachable: flag only if there is an xref to `<init>` of the class, using `get_xref_from` on the constructor.
- **Pinning detection (PASSIVE, Info).**
  - OkHttp: the `okhttp3/CertificatePinner` class is referenced, and strings match `^sha256/[A-Za-z0-9+/]{43}=$` (also `sha1/`).
  - TrustKit Android: `com.datatheorem.android.trustkit`.
  - NSC `<pin-set>`.
  - iOS: TrustKit (`TSKPinningValidator`, `kTSKPublicKeyHashes` in Info.plist or the binary), Alamofire (`ServerTrustManager`, `PinnedCertificatesTrustEvaluator`, `PublicKeysTrustEvaluator`), AFNetworking (`AFSSLPinningModeCertificate`/`PublicKey`), `NSPinnedDomains` in ATS (iOS 14+).
  - Embedded `.cer`/`.der` files in the bundle or `res/raw`.
  - Treat absence of pinning as Info/Low.
- **Flutter (PASSIVE).** The Dart code is AOT-compiled into `lib/<abi>/libapp.so` (Android) or `Frameworks/App.framework/App` (iOS). The tool's existing printable-string scan on `.so` should be extended to libapp.so: look for `badCertificateCallback` and pinning package names such as `http_certificate_pinning` and `ssl_pinning_plugin`. Also report that Flutter does not honour the system proxy or user CA store. MASTG-0244 and proxy testing then need special handling (DYNAMIC).
- **Runtime pinning verification is DYNAMIC** (needs a device and a MITM proxy, MASTG-0244). Mark it out of scope.

### Gaps
- MASTG-0282's body did not load, so its exact Semgrep or smali patterns were not retrieved.
- The exact androguard 4.x names (`ClassAnalysis.implements`, `MethodAnalysis.get_method().get_instructions()`) are from memory and need verification against the installed version.

## 3. Java/Kotlin crypto API misuse via bytecode (CryptoLint/CryptoGuard-style)

### Takeaway
Upgrade the current string scan to argument-aware checks using androguard xrefs plus simple intra-method constant tracking. The checks cover constant keys and IVs, salts, PBE iteration counts, seeded SecureRandom, `Cipher.getInstance` transformation strings, RSA padding, and key sizes. Each maps to MASVS-CRYPTO-1/2 and the newer MASTG tests 0204/0205/0208/0212/0221/0232/0309/0312.

### Cited Findings
- CryptoGuard's 16 rules with severity:
  1. Constant keys (H)
  2. Constant PBE passwords (H)
  3. Constant KeyStore passwords (H)
  4. Accept-all HostnameVerifier (H)
  5. Trust-all TrustManager (H)
  6. SSLSocketFactory without hostname verification (H)
  7. HTTP (H)
  8. Constant PRNG seeds (M)
  9. java.util.Random (M)
  10. Static salts (M)
  11. ECB (M)
  12. Static IVs in CBC (M)
  13. PBE iterations < 1000 (L)
  14. 64-bit block ciphers (L)
  15. Insecure asymmetric (RSA/ECC with small keys) (L)
  16. Broken hashes (H)

  It reports 98.61% precision on Apache projects. For Android, about 80% of alerts were removed by refinements and 95% of vulnerabilities were in packaged libraries — [CryptoGuard (Rahaman et al.)](https://ar5iv.labs.arxiv.org/html/1806.06881)
- MASTG Android crypto tests: 0204 "Insecure Random API Usage", 0205 "Non-random Sources Usage", 0208 "Insufficient Key Sizes", 0212 "Use of Hardcoded Cryptographic Keys in Code", 0221 "Broken Symmetric Encryption Algorithms", 0232 "Broken Symmetric Encryption Modes", 0307 "References to Asymmetric Key Pairs Used For Multiple Purposes", 0309 "References to Reused IVs in Symmetric Encryption", 0312 "References to Explicit Security Provider in Cryptographic APIs", 0350 "Runtime Use of Broken Symmetric Encryption Modes" (dynamic), 0015 "Testing the Purposes of Keys" — [MASTG tests index](https://mas.owasp.org/MASTG/tests/)
- MobSF Android crypto rules:
  - `android_aes_ecb`, `android_aws_ecb_default` (`Cipher.getInstance("AES")` defaults to ECB)
  - `android_rsa_no_oaep`
  - `cbc_padding_oracle` (CBC with PKCS5/7)
  - `android_weak_iv` (all-zero or sequential IV byte literals)
  - `android_weak_ciphers` (RC2/RC4/Blowfish/DES)
  - `android_insecure_random` (java.util.Random)
  - `android_hardcoded` (password/secret/key literal assignment)
  - `android_sql_cipher`, `android_db_encryption` (Realm with key)

  — [MobSF android_rules.yaml](https://github.com/MobSF/Mobile-Security-Framework-MobSF/blob/master/mobsf/StaticAnalyzer/views/android/rules/android_rules.yaml)
- Jetpack `androidx.security:security-crypto`: 1.1.0-alpha07 (Apr 9 2025) and 1.1.0 stable (Jul 30 2025) "Deprecated all APIs in favour of existing platform APIs and direct use of Android Keystore" (EncryptedSharedPreferences, EncryptedFile, MasterKey) — [AndroidX Security release notes](https://developer.android.com/jetpack/androidx/releases/security)
- Community guidance after the deprecation points to DataStore plus Tink, or direct Keystore use — [Include Security blog, Aug 2026](https://blog.includesecurity.com/2026/08/encryptedsharedpreferences-is-dead-heres-what-you-should-use-instead/), [ProAndroidDev migration guide](https://proandroiddev.com/goodbye-encryptedsharedpreferences-a-2026-migration-guide-4b819b4a537a)
- MASTG storage tests relevant to crypto-at-rest: 0287 "Runtime Storage of Unencrypted Data via the SharedPreferences API" (dynamic), 0304/0306 "Sensitive Data Unencrypted via Room", 0305 "via DataStore" — [MASTG tests index](https://mas.owasp.org/MASTG/tests/)

### Inferences
Implementation notes (my design):
- **Transformation strings.** For each xref to `Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;...)`, walk backwards in the calling method's instruction list to the `const-string` loaded into the argument register. Androguard's `get_instructions()` with `get_output()` is enough for a basic register-def lookup within the same method. Then classify the string:
  - `"AES"` or `"DES"` with no mode: default ECB (High)
  - `/ECB/`: High
  - `"RSA"` or `"RSA/ECB/PKCS1Padding"`: Medium (PKCS#1 v1.5 is Bleichenbacher-prone)
  - `RSA/.../NoPadding`: High
  - `/CBC/PKCS5Padding`: Info, padding-oracle risk only without a MAC
  - `/GCM/NoPadding`: good

  This is far more precise than the current bare "AES" string match, which flags any occurrence of the word.
- **Hardcoded keys (MASTG-0212).** Xrefs to `SecretKeySpec.<init>([BLjava/lang/String;)V` where the byte[] comes from `fill-array-data`, from `String.getBytes()` on a `const-string`, or from `Base64.decode(const-string)`: High. The same tracking applies to `IvParameterSpec.<init>([B)V` and `GCMParameterSpec` for static IVs (MASTG-0309, High for GCM nonce reuse), and to `PBEKeySpec.<init>([C[BII)V` for constant salts and iteration counts. Flag the iteration count if it comes from a `const` below a threshold. CryptoGuard uses 1000. OWASP Password Storage guidance today is much higher (600k for PBKDF2-HMAC-SHA256), but I did not fetch it this session.
- **RNG.** Flag xrefs to `Ljava/util/Random;-><init>` that are used near crypto (Medium, MASTG-0204). Flag `Ljava/security/SecureRandom;->setSeed`, or `SecureRandom.<init>([B)`, with constant input: High, MASTG-0205. `SecureRandom.getInstance("SHA1PRNG")` is Low/Info.
- **Key sizes (MASTG-0208).** `KeyPairGenerator.initialize(I)` or `KeyGenerator.init(I)` with a const < 2048 for RSA or < 128 for AES. `KeyGenParameterSpec$Builder.setKeySize`.
- **Explicit provider (MASTG-0312).** `getInstance(alg, "BC")` or "SC" (deprecated BC provider on Android): Low.
- **Keystore posture (Info/positive).** Xrefs to `KeyGenParameterSpec$Builder` methods: `setUserAuthenticationRequired`, `setIsStrongBoxBacked`, `setUnlockedDeviceRequired`, `setInvalidatedByBiometricEnrollment`, and `KeyStore.getInstance("AndroidKeyStore")`. Classes under `androidx/security/crypto/EncryptedSharedPreferences` mean the deprecated API is in use: Low, "migrate". Code that calls `SharedPreferences$Editor.putString` with names matching token|password|secret, and does not use Keystore, needs dynamic confirmation (MASTG-0287): mark it DYNAMIC.
- **SQLCipher/Realm.** `net/sqlcipher` or `net/zetetic` classes plus a `const-string` passphrase reaching `getWritableDatabase(String)`: hardcoded DB key, High.
- **Kotlin and R8.** Obfuscation renames app classes but not framework API references (`javax/crypto/*` stays). Xref-based checks therefore survive obfuscation. String-encrypted apps (DexGuard) defeat constant tracking. Report this as "unresolved argument" rather than clean.
- **False positives.** Medium overall. Library code dominates, so group findings by package and add an allowlist for known-safe SDKs.

### Gaps
- The OWASP Password Storage Cheat Sheet iteration figures were not fetched this session. Verify before hard-coding a threshold.
- No source was fetched on CogniCrypt/CrySL rule sets or the 2013 CryptoLint paper. The CryptoGuard rules cover the same ground.

## 4. iOS-specific checks (Mach-O, entitlements, Keychain, CommonCrypto)

### Takeaway
On iOS, first detect FairPlay encryption (`LC_ENCRYPTION_INFO(_64).cryptid != 0`). App Store binaries are encrypted, and the existing string scan on the main Mach-O is then meaningless and would give false "clean" results. After that, check imported symbols (CCCrypt, arc4random/rand, deprecated keychain constants) and entitlements from the code signature.

### Cited Findings
- `LC_ENCRYPTION_INFO` and `LC_ENCRYPTION_INFO_64` (0x2C) carry `cryptid`. 0 means not encrypted. Both LIEF and class-dump expose it — [LIEF EncryptionInfo](https://lief.re/doc/stable/doxygen/classLIEF_1_1MachO_1_1EncryptionInfo.html), [class-dump CDLCEncryptionInfo](https://chromium.googlesource.com/external/github.com/nygard/class-dump/+/910eabf9cebc468f0486701b0f53d843ab01b8d4/Source/CDLCEncryptionInfo.m). The manual check is `otool -l` and looking for `cryptid 1` — [FairPlay pentest article](https://cfpages-7x2.pages.dev/article/fairplay-drm). This last source is a low-authority blog.
- Enterprise or ad-hoc IPAs may not be FairPlay-encrypted, so cryptid is a heuristic for App Store origin — [Stack Overflow archive](https://kiwix.lema.org/stackoverflow.com_en_all_2023-11/questions/38318284/fairplay-encryption-on-enterprise-ios-applications)
- `kSecAttrAccessibleAlways` and `...AlwaysThisDeviceOnly` were deprecated (availability iOS 4.0-12.0) — [Apple docs](https://developer.apple.com/documentation/security/ksecattraccessiblealwaysthisdeviceonly.md). Apple maps keychain `Always` to `NSFileProtectionNone` and `AfterFirstUnlock` to `CompleteUntilFirstUserAuthentication` — [Apple Platform Security](https://support.apple.com/en-nz/guide/security/secb0694df1a/web). Sources disagree on whether modern iOS remaps `Always` to `AfterFirstUnlock` at runtime — [tessl swift-security reference](https://tessl.io/registry/dpearson2699/swift-ios-skills/files/skills/swift-security/references/keychain-access-control.md)
- The default file protection class since iOS 7 is `NSFileProtectionCompleteUntilFirstUserAuthentication` — [UK NCSC iOS guidance](https://www.ncsc.gov.uk/collection/application-development/apple-ios-application-development)
- MASTG iOS tests:
  - Crypto: 0061 (crypto algorithm configuration), 0062 (key management), 0209 (key sizes), 0210 (broken symmetric algorithms), 0211 (broken hashing), 0213 (hardcoded keys in code), 0214 (hardcoded keys in files), 0311 (insecure random API usage), 0317 (broken symmetric modes), 0349 (runtime insecure random, dynamic)
  - Network: 0322 (ATS cleartext), 0342 "References to Weak ATS TLS Policy Exceptions in Info.plist", 0343 (URLSession TLS protocol configuration), 0344 (Network.framework TLS configuration), 0345 "Embedded or Third-party TLS Stack Configuration"
  - Storage: 0299 "Data Protection Classes for Files in Private Storage", 0300 "References to APIs for Storing Unencrypted Data in Private Storage", 0388 (shared App Group containers)
  - Signing: 0220 "Usage of Outdated Code Signature Format"

  — [MASTG tests index](https://mas.owasp.org/MASTG/tests/)

### Inferences
Implementation notes (my design; LIEF API names from memory, so verify them):
- **FairPlay (PASSIVE, High priority as a meta-check).** With `lief.parse(path)` take the binary's `encryption_info.crypt_id`, or parse load commands yourself with `struct`: walk `ncmds` after the mach_header_64 and look for cmd 0x21 or 0x2C. Use `cryptoff`/`cryptsize` to know which byte range holds ciphertext. If cryptid=1, emit "Binary FairPlay-encrypted: string, symbol and crypto checks on __TEXT are unreliable; supply a decrypted IPA". Getting that decryption needs a jailbroken device and is DYNAMIC. Info.plist, embedded frameworks (usually not encrypted) and resources can still be scanned. Handle fat/universal binaries by iterating the slices.
- **Imported symbols (PASSIVE, works even on encrypted binaries).** The symbol table and bind info sit outside the encrypted region. Check `binary.imported_symbols` for:
  - `_CCCrypt`, `_CCCryptorCreate`, `_CCCryptorCreateWithMode`: CommonCrypto in use. Options cannot be resolved statically without disassembly. `kCCOptionECBMode`=2 needs a disassembler such as capstone, so report "CommonCrypto used; verify mode/IV" as Info. ECB and null IV need disassembly or DYNAMIC hooking.
  - `_rand`, `_random`, `_srand`, `_arc4random`: arc4random is fine. rand/random are MASTG-0311, Low/Medium.
  - `_SecRandomCopyBytes`: good.
  - `_CC_MD5`, `_CC_SHA1`: MASTG-0211.
  - Deprecated `_SecTrustEvaluate`.
- **Swift CryptoKit and Keychain constants (PASSIVE).** CryptoKit usage shows up as linkage to `/System/Library/Frameworks/CryptoKit.framework` (`binary.libraries`) and as `$s9CryptoKit` mangled symbols. Keychain constants appear as imported symbols: `_kSecAttrAccessibleAlways`, `_kSecAttrAccessibleAlwaysThisDeviceOnly` (Medium), `_kSecAttrAccessibleAfterFirstUnlock` (Info), `_kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` (good). File protection appears as `_NSFileProtectionNone` (Medium) and `NSDataWritingFileProtectionNone`.
- **Entitlements (PASSIVE).** Find `LC_CODE_SIGNATURE`, read the SuperBlob (magic 0xfade0cc0), and locate the blob with magic 0xfade7171 (XML entitlements). Parse it with `plistlib`. LIEF exposes `binary.code_signature.content`. Check:
  - `com.apple.developer.default-data-protection` (absent: default CUFUA; `NSFileProtectionComplete` is good)
  - `get-task-allow`=true (a debug build, analogous to debuggable)
  - `keychain-access-groups`
  - `com.apple.security.application-groups` (MASTG-0388)

  Also parse `embedded.mobileprovision` (CMS-wrapped plist: find the `<?xml ... </plist>` slice) for the provisioning type (development/ad-hoc/enterprise/App Store) and expiry.
- **ATS per framework.** Each embedded `Frameworks/*.framework/Info.plist` and `PlugIns/*.appex/Info.plist` (app extensions have their own ATS) should get the existing ATS check too. Also check `NSPinnedDomains` (pinning in ATS, MASTG-0385) and `NSExceptionMinimumTLSVersion` below TLSv1.2 (MASTG-0342).
- **Low-level networking (MASTG-0323/0345).** Look for imports of `_CFStreamCreatePairWithSocketToHost`, `nw_connection_create`, `_SSLSetProtocolVersionMin` (deprecated Secure Transport), and `tls_protocol_version_TLSv10`/`kTLSProtocol1` constants.

### Gaps
- No Apple primary source was fetched for the `com.apple.developer.default-data-protection` entitlement values. Values are from memory.
- Exact LIEF Python property names (`encryption_info.crypt_id`, `code_signature`) were not verified against current LIEF docs this session.

## 5. Secrets and API keys

### Takeaway
Add a regex catalog modeled on apkleaks, MobSF and gitleaks, and parse Firebase/GCP config. Verifying whether a key or a Firebase DB is live or open is ACTIVE (it contacts the backend) and must be opt-in.

### Cited Findings
- apkleaks regexes include:
  - Google API key `AIza[0-9A-Za-z\-_]{35}`
  - Firebase `[a-z0-9.-]+\.firebaseio\.com`
  - AWS `(AKIA|A3T|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{12,}`
  - Stripe `sk_live_[0-9a-zA-Z]{24}` and `rk_live_…`
  - Twilio `SK[0-9a-fA-F]{32}`
  - Slack token `xox[pboa]-…`
  - Slack webhook `https://hooks.slack.com/services/T…/B…/…`
  - Square `sq0atp-`/`sq0csp-`
  - Braintree `access_token$production$…`
  - Mailgun `key-[0-9a-zA-Z]{32}`
  - Heroku UUID
  - GitHub
  - JWT
  - PGP/RSA/DSA/EC private key headers
  - Facebook tokens
  - Amazon MWS `amzn.mws.<uuid>`

  — [apkleaks regexes.json](https://github.com/dwisiswant0/apkleaks/blob/master/config/regexes.json)
- MobSF also has a generic `android_hardcoded` rule (password/secret/key literal assignment) — [MobSF rules](https://github.com/MobSF/Mobile-Security-Framework-MobSF/blob/master/mobsf/StaticAnalyzer/views/android/rules/android_rules.yaml)
- MASTG-0214 "Hardcoded Cryptographic Keys in Files" (iOS) and MASTG-0212 (Android code) — [MASTG tests index](https://mas.owasp.org/MASTG/tests/)

### Inferences
My suggestions, not from a source:
- **Patterns to add.** Firebase `google-services.json` is usually compiled into `res/values/strings.xml` as `google_api_key`, `firebase_database_url`, `google_storage_bucket` and `project_id`, so read it via the ARSC resource table. On iOS it is `GoogleService-Info.plist` (API_KEY, DATABASE_URL, STORAGE_BUCKET). Also add:
  - GCP service-account JSON: `"type": "service_account"` together with `"private_key"`. Critical.
  - Azure storage connection strings `DefaultEndpointsProtocol=…;AccountKey=`
  - Azure SAS `sig=`
  - newer GitHub `ghp_`/`github_pat_` tokens
  - OpenAI/Anthropic-style `sk-` keys
  - Stripe `pk_live_` (publishable, so Info)
  - Google OAuth client secret `GOCSPX-`
- **Severity.** Google `AIza` keys in mobile apps are often intended to be public and restricted by app signature, so rate them Info/Low unless paired with an unrestricted API. Secret keys (`sk_live`, service-account private keys, AWS secret keys `[A-Za-z0-9/+=]{40}` near an AKIA) are High.
- **ACTIVE checks (opt-in only).** Firebase RTDB `GET https://<db>.firebaseio.com/.json`, Firestore REST, GCS bucket listing, and key validity probes. Mark them ACTIVE and run them only with explicit authorization.
- **Where to scan.** Extend the string sources to `assets/` (React Native bundle, Cordova www, Flutter `flutter_assets`), `res/raw`, `.dll` user strings (Xamarin), and `libapp.so`.

### Gaps
- No incident or CVE sources were fetched for Firebase misconfiguration exposure statistics. Cite them separately if needed.
- The gitleaks rule catalog was not fetched. Its rule IDs and formats are not verified here.

## 6. Native libraries and third-party TLS stacks (version → CVE)

### Takeaway
Extract version banners for OpenSSL, BoringSSL, LibreSSL, wolfSSL, mbedTLS and curl from `.so` files and frameworks, then match them to CVEs through OSV.dev. Detection is PASSIVE. The OSV query is an outbound lookup to a public vulnerability database, not to the app's backend, so it is fine to run but should be optional for offline use. This maps to MASTG-0042/0085, 0272-0275 (MASVS-CODE-3) and iOS MASTG-0345.

### Cited Findings
- OSV `POST https://api.osv.dev/v1/query` accepts `{"package":{"name","ecosystem"} | {"purl"}, "version"}` or `{"commit"}`. For git tags, use `ecosystem: "GIT"` with the repo URL as name and the tag as version. C/C++ projects in OSS-Fuzz use the `OSS-Fuzz` ecosystem with the integration name. `/v1/querybatch` handles multiple queries — [OSV API docs](https://google.github.io/osv.dev/post-v1-query/)
- MASTG tests 0272 "Identify Dependencies with Known Vulnerabilities in the Android Project", 0274/0275 "Dependencies with Known Vulnerabilities in the App's SBOM", 0042/0085 "Checking for Weaknesses in Third Party Libraries", 0345 "Embedded or Third-party TLS Stack Configuration" (iOS) — [MASTG tests index](https://mas.owasp.org/MASTG/tests/)

### Inferences
Banner regexes are from my knowledge and need validating on samples:
- **Version banners.**
  - OpenSSL: `OpenSSL \d+\.\d+\.\d+[a-z]?\s+\d+ \w+ \d{4}`
  - LibreSSL: `LibreSSL \d+\.\d+\.\d+`
  - wolfSSL: `wolfSSL.*?\d+\.\d+\.\d+`
  - mbedTLS: `mbed TLS \d+\.\d+\.\d+` or `Mbed TLS`
  - curl: `libcurl/\d+\.\d+\.\d+`
  - SQLCipher, zlib, libpng, libwebp: `libwebp` for the 2023 CVE-2023-4863, which is not verified here.

  BoringSSL has no version banner. Detect it by symbols and strings such as `BORINGSSL_` and report "unversioned".
- **Querying OSV.** Use `{"package":{"name":"https://github.com/openssl/openssl","ecosystem":"GIT"},"version":"openssl-3.0.7"}`, or use the OSS-Fuzz ecosystem names. The exact name each library is indexed under should be tested. Cache results for offline use.
- **Java/Kotlin SDK versions.** Extract them from `META-INF/*.version` files (AndroidX/Google libs ship `META-INF/androidx.*.version` and `com.google.*.version`) and query the OSV `Maven` ecosystem. On iOS, read `Frameworks/*.framework/Info.plist` `CFBundleShortVersionString`. False positives are moderate because of backported fixes, so present results as "potentially affected".

### Gaps
- I did not confirm that OSV indexes OpenSSL CVEs under GIT ranges or OSS-Fuzz. The fetched docs did not mention OpenSSL. Test it live.

## 7. Cross-platform frameworks

### Takeaway
A large share of crypto and network logic in Flutter, React Native, Xamarin/.NET MAUI and Cordova/Capacitor apps lives outside classes.dex and the main Mach-O. Without framework-aware extraction the existing scan misses it. MASTG-0237 covers cross-platform cleartext configuration.

### Cited Findings
- MASTG-TEST-0237 "Cross-Platform Framework Configurations Allowing Cleartext Traffic" exists (Android, MASVS-NETWORK). Its body was a draft or did not load — [MASTG-TEST-0237](https://mas.owasp.org/MASTG/tests/android/MASVS-NETWORK/MASTG-TEST-0237/)
- Flutter/Dart networking does not use the system proxy. Certificate checks can be bypassed with `badCertificateCallback` — [Telerik Fiddler docs](https://www.telerik.com/fiddler/fiddler-everywhere/documentation/capture-traffic/advanced-capturing-options/capturing-flutter-traffic)

### Inferences
From prior knowledge, unverified this session:
- **Flutter.** Detect it via `lib/*/libflutter.so` and `libapp.so`, or `Frameworks/Flutter.framework` and `App.framework`. Dart code compiles to an AOT snapshot in libapp.so. The printable-string scan finds URLs and algorithm names, but no class or xref structure is available. Tools such as blutter can recover more, but they are heavy dependencies. Dart's TLS uses its bundled BoringSSL with its own root handling. Report that pinning, proxy and user-CA behaviour differ from the NSC: Info.
- **React Native.** Look for `assets/index.android.bundle` or `main.jsbundle`. If the file starts with the Hermes magic `0x1F1903C103BC1FC6` (from memory), it is Hermes bytecode: its string table can be extracted, and hermes-dec is an optional tool. Otherwise it is plain JS and can be scanned fully: `react-native-ssl-pinning`, `CryptoJS.mode.ECB`, `crypto-js` with a static key, `Math.random` for keys.
- **Xamarin/.NET.** Look for `assemblies/*.dll`, `assemblies.blob`, or (in .NET 8+) `libassemblies.*.blob.so`. They may be LZ4-compressed with an `XALZ` header. Scan the managed DLL `#US`/`#Strings` heaps; `dnfile` can parse them. Check `ServicePointManager.ServerCertificateValidationCallback` returning true, `HttpClientHandler.ServerCertificateCustomValidationCallback`, and `DangerousAcceptAnyServerCertificateValidator`.
- **Cordova/Capacitor.** Look for `assets/www/` or `assets/public/`, plus `config.xml` (`<access origin="*">`, `<allow-navigation>`) and `capacitor.config.json` (`server.cleartext: true`, `android.allowMixedContent`). Scan the JS for crypto misuse and http URLs. These are relevant to MASTG-0237.
- **Unity.** Look for `libil2cpp.so` with `global-metadata.dat` (the string literals are in the metadata), and `UnityWebRequest` `certificateHandler` returning true.

### Gaps
- The MASTG-0237 content and the framework-specific config keys were not retrieved from a primary source. Hermes magic, the Xamarin blob format and Capacitor keys need verifying against the framework docs.

## 8. Other platform checks: WebView, signing, packaging

### Takeaway
Three groups of cheap passive checks remain: WebView hardening flags, APK signing scheme and certificate strength, and container handling for AAB, split APKs and XAPK.

### Cited Findings
- MobSF WebView rules:
  - `android_webview`: JavaScript plus `addJavascriptInterface`
  - `android_webview_allow_file_from_url`: universal or file access from file URLs
  - `android_webview_debug`: `setWebContentsDebuggingEnabled`
  - `android_webview_mixed_content`: `MIXED_CONTENT_ALWAYS_ALLOW`
  - `android_webview_external`: loadUrl from external storage

  — [MobSF rules](https://github.com/MobSF/Mobile-Security-Framework-MobSF/blob/master/mobsf/StaticAnalyzer/views/android/rules/android_rules.yaml)
- MASTG WebView tests: 0031 (JavaScript execution), 0033 (Java objects exposed through WebViews), 0250/0252 (content provider and local file access in WebViews), 0334 (native code exposed through WebViews). iOS: 0333/0335 (relaxed file access and origin policies) — [MASTG tests index](https://mas.owasp.org/MASTG/tests/)
- MASTG signing tests: 0224 "Usage of Insecure APK Signature Version", 0225 "Usage of Insecure APK Signature Key Size", iOS 0220 "Usage of Outdated Code Signature Format" — [MASTG tests index](https://mas.owasp.org/MASTG/tests/)
- Janus CVE-2017-13156: v1-only-signed APKs let a DEX be prepended without invalidating the signature. Sources disagree on affected versions: 5.0-8.0 per [Medium/mobis3c](https://medium.com/mobis3c/exploiting-apps-vulnerable-to-janus-cve-2017-13156-8d52c983b4e0), 5.1.1-8.0 per [Trend Micro](https://www.trendmicro.com/en_us/research/17/l/janus-android-app-signature-bypass-allows-attackers-modify-legitimate-apps.html). It was fixed in the December 2017 patch, and v2+ signatures mitigate it on supporting devices — [Rapid7](https://www.rapid7.com/db/modules/exploit/android/local/janus/)

### Inferences
My design:
- **Signing (PASSIVE).** androguard's `APK.is_signed_v1()`, `is_signed_v2()`, `is_signed_v3()`, and `get_certificates_v2/v3()`. Alternatively, find the APK Signing Block magic `APK Sig Block 42` before the central directory. Flag v1-only together with minSdk ≤ 25: High (Janus). Using `cryptography.x509`, flag RSA keys < 2048 (MASTG-0225), SHA1withRSA or MD5 signatures, and the debug certificate (`CN=Android Debug`): High. Certificate expiry does not matter for Android installs. Then:
  - Check that `META-INF/*.SF` digests use SHA-256. This is only relevant if v1 is the only scheme.
  - Report the v3.1 rotation lineage as Info.
- **WebView (PASSIVE via xrefs).** Look for xrefs to `WebSettings.setJavaScriptEnabled(Z)` with const 1, `addJavascriptInterface`, `setAllowFileAccess(true)` (the default changed to false at API 30), `setAllowUniversalAccessFromFileURLs`/`FileAccessFromFileURLs(true)`, `setMixedContentMode(0)` (ALWAYS_ALLOW), and `WebView.setWebContentsDebuggingEnabled(true)`. Rate a combination of JavaScript enabled, a JS interface and file access as High.
- **Containers.**
  - AAB: a zip with `base/`, `<feature>/`, and `BundleConfig.pb`. Dex is under `base/dex/`. Manifest and resources are protobuf.
  - Split APKs, `.apks`, `.xapk` (contains `manifest.json` plus several APKs and OBB) and `.apkm` (APKMirror, may be encrypted): unzip, then analyze each APK and merge the findings.
  - iOS: `Payload/*.app` plus nested frameworks, `.appex` extensions and watch apps.
- **Exported components with data exposure.** Exported providers without permission, and `grantUriPermissions`. This is MASVS-PLATFORM rather than crypto, so give it lower priority for this tool.

### Gaps
- The androguard v2/v3 signature method names come from memory.
- No primary Google source was fetched for the Janus affected-version range. The sources conflict, as noted above.

## 9. Coverage benchmark and suggested priority list

### Takeaway
Compared with MobSF, apkleaks, CryptoGuard and the MASTG test catalog, the largest gaps in crypto_audit.py are argument-aware crypto checks, full NSC parsing, broken-TLS bytecode checks, FairPlay detection, entitlements and imports on iOS, signing checks, and framework-aware extraction.

### Cited Findings
- MobSF covers crypto, SSL, WebView, logging and DB encryption with regex rules over decompiled source (Regex, RegexAnd, RegexOr, RegexAndOr types) — [MobSF rules](https://github.com/MobSF/Mobile-Security-Framework-MobSF/blob/master/mobsf/StaticAnalyzer/views/android/rules/android_rules.yaml)
- CryptoGuard's 16-rule catalog is the academic baseline for Java crypto misuse — [CryptoGuard](https://ar5iv.labs.arxiv.org/html/1806.06881)
- The MASTG v2 test catalog has static "References to…" tests and dynamic "Runtime use of…" tests for most weaknesses — [MASTG tests index](https://mas.owasp.org/MASTG/tests/)

### Inferences
Suggested priority (my judgement):

| Priority | Check | Mode | MASVS / MASTG |
|---|---|---|---|
| High | Full NSC parse (cleartext per domain, user CAs, overridePins, debug-overrides, pin expiry, CT/ECH) | PASSIVE | NETWORK-1/2; 0235, 0242, 0243, 0285, 0286 |
| High | Empty TrustManager, true HostnameVerifier, WebView `proceed()` via androguard | PASSIVE | NETWORK-1; 0282, 0283, 0284, 0234 |
| High | Cipher.getInstance argument resolution (default ECB, RSA padding) replacing the bare "AES" match | PASSIVE | CRYPTO-1; 0221, 0232 |
| High | Constant keys, IVs and salts into SecretKeySpec, IvParameterSpec and PBEKeySpec | PASSIVE | CRYPTO-2/1; 0212, 0309 |
| High | iOS FairPlay cryptid detection and coverage warning | PASSIVE | meta |
| High | APK signing: v1-only, weak or debug certificate | PASSIVE | RESILIENCE-?; 0224, 0225 |
| High | Secret regex catalog plus Firebase/GCP config extraction (verification ACTIVE, opt-in) | PASSIVE / ACTIVE | STORAGE/CRYPTO-2; 0212, 0214 |
| Medium | Insecure RNG and fixed seeds; key sizes; PBE iterations | PASSIVE | CRYPTO-1; 0204, 0205, 0208 |
| Medium | iOS imported symbols (CCCrypt, rand, CC_MD5, deprecated keychain and file-protection constants) | PASSIVE | CRYPTO-1, STORAGE-1; 0210, 0211, 0311, 0299, 0300 |
| Medium | iOS entitlements and mobileprovision (data protection, get-task-allow) | PASSIVE | STORAGE-1; 0299 |
| Medium | Per-framework and appex ATS, NSPinnedDomains, min TLS | PASSIVE | NETWORK-1/2; 0322, 0342, 0385 |
| Medium | Native TLS library version to OSV CVEs; Maven/AndroidX versions | PASSIVE plus public OSV lookup | CODE-3; 0042, 0272-0275, 0345 |
| Medium | Framework-aware extraction (RN bundle/Hermes, Xamarin DLLs, Cordova/Capacitor config, Flutter libapp.so) | PASSIVE | NETWORK-1, CRYPTO-1; 0237 |
| Medium | WebView settings combination | PASSIVE | PLATFORM-2; 0031, 0033, 0252 |
| Low | Pinning presence (OkHttp sha256/ pins, TrustKit, Alamofire, AFNetworking) as Info | PASSIVE | NETWORK-2 |
| Low | Deprecated Jetpack security-crypto use; Keystore posture (StrongBox, user-auth) as Info | PASSIVE | STORAGE-1, CRYPTO-2 |
| Low | Explicit BC provider, SHA1PRNG | PASSIVE | CRYPTO-1; 0312 |
| Out of scope | Runtime pinning/MITM test, runtime ECB/IV reuse, SharedPreferences contents, FairPlay decryption | DYNAMIC | 0244, 0350, 0310, 0287 |

### Gaps
- QARK, Oversecured and AppSweep rule lists were not fetched. QARK is largely unmaintained (from memory, not verified). Oversecured and AppSweep rule catalogs are proprietary or partly public, so they are not included in this benchmark.
- The MASVS-RESILIENCE control number for signing was not verified.
