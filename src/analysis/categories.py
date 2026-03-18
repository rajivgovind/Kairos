"""Module 19: Analysis category definitions for Phase 3 per-component analysis."""

from __future__ import annotations

from src.models import AnalysisCategory

CATEGORIES: dict[str, AnalysisCategory] = {
    "deeplink_injection": AnalysisCategory(
        id="deeplink_injection",
        name="Deep Link Injection",
        description="Analysis of deep link URI handling for injection vulnerabilities",
        applies_to=["activity", "receiver", "service"],
        analysis_steps="""1. For each deep link entry in the bundle's deeplink_entries:
   a. Read the handler's source code from source_code.
   b. Identify where the URI data is extracted (look for taint hints with source_type=intent_uri).
   c. Trace where the URI data flows. Check taint_hints for high-confidence flows first.
   d. Specifically check if URI data reaches:
      - WebView.loadUrl() or evaluateJavascript() -> XSS / arbitrary URL load
      - startActivity() with the URI in the new Intent -> intent redirection
      - ContentResolver operations -> content provider abuse
      - Runtime.exec() or ProcessBuilder -> command injection
      - SQL queries -> SQL injection
      - File operations -> path traversal
      - SharedPreferences writes -> preference manipulation
   e. Check for validation: scheme checks, host allowlists, try/catch around URI parsing.
   f. For http/https deep links: check if autoVerify is true in the bundle's deeplink data.
2. If the bundle includes dependency sources that handle the URI, trace the flow through them.""",
        red_flags=[
            "URI data passed directly to loadUrl() without scheme validation",
            "URI query parameters used in SQL queries",
            "URI path segments used in file operations without canonicalization",
            "Intent created from URI data and used in startActivity",
            "No scheme/host validation before processing URI",
        ],
        false_positive_notes="""If the code validates the scheme against an explicit allowlist before use, this is mitigated.
If the WebView has no JavaScript enabled and no JS interfaces, loadUrl with a data URI is lower risk.
Market/store URIs (market://, play://) opened via startActivity are typically intentional.""",
    ),
    "intent_extras": AnalysisCategory(
        id="intent_extras",
        name="Intent Injection via Extras",
        description="Analysis of exported components that read intent extras from untrusted callers",
        applies_to=["activity", "receiver", "service"],
        analysis_steps="""1. Read the component's source code.
2. Look at pattern matches with sink_type=intent_extra_read.
3. For each extra read:
   a. What is the key name?
   b. Where does the value go? (Check taint hints for flows.)
   c. Is it used in startActivity (intent redirection), loadUrl (WebView injection),
      SQL, file paths, or displayed in UI (potential phishing)?
4. Check for type confusion: does it read an extra as one type but use it as another?
5. Check for missing null checks on extras used in sensitive operations.""",
        red_flags=[
            "Extra value passed to startActivity/startService without validation",
            "Extra value used in loadUrl or evaluateJavascript",
            "Extra value concatenated into SQL query",
            "Extra value used as file path",
            "getParcelableExtra or getSerializableExtra with attacker-controlled class",
        ],
        false_positive_notes="""Extras used only for UI display (e.g., setting a title) are low risk unless the UI
renders HTML/WebView content.
Extras validated against an enum or constant set before use are mitigated.""",
    ),
    "content_providers": AnalysisCategory(
        id="content_providers",
        name="Content Provider Vulnerabilities",
        description="Analysis of exported content providers for SQL injection, path traversal, and data leakage",
        applies_to=["provider"],
        analysis_steps="""1. Read the provider's source code.
2. Check the query() method:
   a. Does it concatenate user input into SQL? (Look for rawQuery pattern matches.)
   b. Does it use parameterized queries (selectionArgs)?
   c. Is the selection itself user-controlled even with selectionArgs?
3. Check the openFile() method:
   a. Does it map URI paths to filesystem paths?
   b. Does it sanitize ".." sequences? (Look for canonicalPath/normalize pattern matches.)
   c. Does it restrict accessible files?
4. Check grantUriPermissions: can an attacker get URI permissions to unauthorized data?
5. Check for sensitive data storage (credentials, tokens, personal info).""",
        red_flags=[
            "rawQuery with concatenated selection string",
            "openFile without path canonicalization",
            "grantUriPermissions=true with broad URI patterns",
            "No readPermission/writePermission on exported provider",
            "Sensitive data (passwords, tokens) stored in provider",
        ],
        false_positive_notes="""Providers that only serve static/public content (e.g., app icons) are low risk.
Providers protected by signature-level permissions are not attacker-accessible.""",
    ),
    "webview_security": AnalysisCategory(
        id="webview_security",
        name="WebView Security",
        description="Analysis of WebView configurations and URL handling",
        applies_to=["activity", "receiver", "service"],
        analysis_steps="""1. Check pattern matches for webview_config category in this component's files.
2. For each WebView usage:
   a. Is JavaScript enabled? (setJavaScriptEnabled(true))
   b. Is addJavascriptInterface used? If so, read the interface class from dependency sources.
      List all @JavascriptInterface methods.
   c. What URL is loaded? Hardcoded, from intent, from server response?
   d. Is shouldOverrideUrlLoading implemented? Does it restrict navigation?
   e. Check file access settings (setAllowFileAccess, setAllowFileAccessFromFileURLs,
      setAllowUniversalAccessFromFileURLs).
3. Critical combination: WebView with JS enabled + URL from intent + JS interface = critical finding.
4. Critical combination: WebView reachable via deep link + addJavascriptInterface = critical finding.""",
        red_flags=[
            "JavaScript enabled + URL loaded from intent/extras",
            "addJavascriptInterface on WebView reachable via deep link",
            "setAllowUniversalAccessFromFileURLs(true)",
            "No shouldOverrideUrlLoading restricting navigation",
            "loadUrl called with user-controlled string",
        ],
        false_positive_notes="""WebViews loading only hardcoded https URLs with shouldOverrideUrlLoading are lower risk.
JS interfaces with no sensitive methods (e.g., only logging) are informational.""",
    ),
    "credential_exposure": AnalysisCategory(
        id="credential_exposure",
        name="Credential and Secret Exposure",
        description="Detection of hardcoded secrets, API keys, and credentials",
        applies_to=["globals"],
        analysis_steps="""1. Review all pattern matches from the 'secrets' category in the bundle.
2. For each match, read the surrounding code context:
   a. Is it a hardcoded string literal? -> finding
   b. Is it populated from Keystore/EncryptedSharedPreferences? -> not a finding
   c. Is it from regular SharedPreferences or config file? -> possible finding
3. Check BuildConfig source for leaked build-time secrets.
4. Check for URLs containing authentication (http.*:.*@) or internal hostnames.
5. Check dex strings for patterns that survived obfuscation.""",
        red_flags=[
            "Hardcoded API key string literal",
            "AWS access key (AKIA prefix)",
            "Google API key (AIza prefix)",
            "Private key material in source",
            "Basic/Bearer auth headers hardcoded",
            "Internal/staging hostnames in code",
        ],
        false_positive_notes="""Variables named 'API_KEY' that read from environment/config at runtime are not hardcoded.
Test/example keys in comments are informational, not exploitable.
Public API keys (e.g., Google Maps) that are designed to be in client code are low risk
if properly restricted by referrer/package.""",
    ),
    "crypto_weaknesses": AnalysisCategory(
        id="crypto_weaknesses",
        name="Cryptographic Weaknesses",
        description="Detection of insecure cryptographic implementations",
        applies_to=["globals"],
        analysis_steps="""1. Review pattern matches from the 'crypto' category.
2. For Cipher.getInstance matches:
   a. Check the transformation string: ECB mode, NoPadding, DES, DESede, RC4.
3. For SecretKeySpec matches:
   a. Is the key material hardcoded or derived from a static value?
4. For IvParameterSpec matches:
   a. Is the IV static/hardcoded?
5. For TrustManager implementations:
   a. Read the class. If checkServerTrusted is empty or returns without throwing -> finding.
6. For HostnameVerifier implementations:
   a. If verify always returns true -> finding.
7. For MessageDigest matches:
   a. Is MD5 or SHA-1 used for security-sensitive operations (not just checksums)?""",
        red_flags=[
            "ECB mode cipher",
            "Hardcoded encryption key",
            "Static IV for CBC/CTR",
            "Empty TrustManager (accepts all certificates)",
            "HostnameVerifier that always returns true",
            "DES or RC4 usage",
            "MD5 for password hashing or signature verification",
        ],
        false_positive_notes="""ECB mode for single-block encryption (e.g., encrypting a 16-byte key) is acceptable.
MD5 used only for non-security checksums (file integrity, caching) is low risk.
SHA-1 used in HMAC context is still acceptable (HMAC-SHA1 is not broken).""",
    ),
    "broadcast_service_abuse": AnalysisCategory(
        id="broadcast_service_abuse",
        name="Broadcast and Service Abuse",
        description="Analysis of exported receivers and services for abuse vectors",
        applies_to=["receiver", "service"],
        analysis_steps="""For receivers:
1. Read the source code.
2. What does onReceive do with the received Intent?
3. Does it start other components, modify state, write files, or send broadcasts?
4. Does it verify the caller (getCallingUid, getCallingPackage)?

For services:
1. Read the source code.
2. What does onStartCommand/onBind/onHandleIntent do?
3. Does it perform privileged operations based on intent data?
4. Is it a bound service? What methods does the Binder expose?""",
        red_flags=[
            "Receiver that starts activities based on received intent data",
            "Receiver that writes files or modifies preferences from broadcast",
            "Service performing privileged operations without caller verification",
            "Bound service exposing sensitive methods via AIDL/Messenger",
            "No sender verification in onReceive",
        ],
        false_positive_notes="""Receivers for system broadcasts (BOOT_COMPLETED, CONNECTIVITY_CHANGE) that don't
process untrusted extras are low risk.
Services protected by signature permissions are not attacker-accessible.""",
    ),
    "miscellaneous": AnalysisCategory(
        id="miscellaneous",
        name="Miscellaneous Security Issues",
        description="App-wide configuration and implementation issues",
        applies_to=["globals", "activity"],
        analysis_steps="""1. Check android:debuggable="true" from manifest -> finding.
2. Check android:allowBackup="true" without fullBackupContent restrictions -> finding.
3. Check for pending intent vulnerabilities:
   a. Review pending_intent pattern matches.
   b. Is the base intent empty or implicit?
   c. Is FLAG_MUTABLE used?
4. Check for task hijacking:
   a. Activities with launchMode="singleTask" and non-default taskAffinity.
5. Check for tapjacking:
   a. If filterTouchesWhenObscured is absent on sensitive UI activities.
6. Check for clipboard exposure:
   a. Review clipboard_access pattern matches.
7. Check for sensitive data logging:
   a. Review sensitive_log pattern matches.
8. Check for JNI boundary risks:
   a. Review jni_methods in the bundle.
   b. Native methods callable from exported components -> flag for manual review.""",
        red_flags=[
            "android:debuggable=true in release build",
            "allowBackup=true without backup rules",
            "Mutable PendingIntent with empty base intent",
            "Task affinity attack surface (singleTask + custom affinity)",
            "Native methods accessible from exported components",
        ],
        false_positive_notes="""allowBackup=true with restrictive fullBackupContent rules is mitigated.
PendingIntent.FLAG_IMMUTABLE makes pending intent hijacking not exploitable.
Debuggable=true in debug builds is expected (check if this is a release APK).""",
    ),
}
