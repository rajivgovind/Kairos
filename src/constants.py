"""Shared constants, patterns, and directory layout for the Android Pentest Agent."""

WORKSPACE_DIRS: list[str] = [
    "apk",
    "decompiled",
    "manifest",
    "surfaces",
    "fingerprints",
    "evidence",
    "findings",
    "logs",
    "report",
]

REQUIRED_TOOLS: dict[str, dict] = {
    "jadx": {
        "cmd": ["jadx", "--version"],
        "required": True,
    },
    "aapt2": {
        "cmd": ["aapt2", "version"],
        "required": True,
    },
    "adb": {
        "cmd": ["adb", "version"],
        "required": False,
    },
}

DANGEROUS_PERMISSIONS: list[str] = [
    "android.permission.CAMERA",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_PHONE_STATE",
    "android.permission.SEND_SMS",
    "android.permission.READ_SMS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_CALENDAR",
    "android.permission.WRITE_CALENDAR",
    "android.permission.READ_CALL_LOG",
    "android.permission.INTERNET",
]

IMPLICIT_EXPORT_SDK_BOUNDARY: int = 31

KNOWN_LIBRARY_PACKAGES: dict[str, dict] = {
    "com/squareup/okhttp3": {"name": "OkHttp", "category": "networking"},
    "retrofit2": {"name": "Retrofit", "category": "networking"},
    "com/google/gson": {"name": "Gson", "category": "serialization"},
    "com/google/firebase": {"name": "Firebase", "category": "platform"},
    "org/apache/http": {"name": "Apache HTTP Client", "category": "networking"},
    "com/squareup/picasso": {"name": "Picasso", "category": "image_loading"},
    "com/bumptech/glide": {"name": "Glide", "category": "image_loading"},
    "io/realm": {"name": "Realm", "category": "database"},
    "com/facebook": {"name": "Facebook SDK", "category": "social"},
    "org/bouncycastle": {"name": "Bouncy Castle", "category": "crypto"},
    "okio": {"name": "Okio", "category": "io"},
    "org/conscrypt": {"name": "Conscrypt", "category": "tls"},
    "com/jakewharton": {"name": "Jake Wharton libraries", "category": "utility"},
    "dagger": {"name": "Dagger", "category": "di"},
    "javax/inject": {"name": "JSR-330 Inject", "category": "di"},
    "io/reactivex": {"name": "RxJava", "category": "reactive"},
    "kotlinx/coroutines": {"name": "Kotlin Coroutines", "category": "async"},
}

SINK_PATTERNS: dict[str, list[dict]] = {
    "webview_load": [
        {"pattern": r"\.loadUrl\s*\(", "sink_type": "webview_url_load", "severity_hint": "high"},
        {"pattern": r"\.loadDataWithBaseURL\s*\(", "sink_type": "webview_data_load", "severity_hint": "high"},
        {"pattern": r"\.evaluateJavascript\s*\(", "sink_type": "webview_js_eval", "severity_hint": "high"},
    ],
    "webview_config": [
        {"pattern": r"setJavaScriptEnabled\s*\(\s*true", "sink_type": "js_enabled", "severity_hint": "medium"},
        {"pattern": r"addJavascriptInterface\s*\(", "sink_type": "js_interface", "severity_hint": "critical"},
        {"pattern": r"setAllowFileAccess\s*\(\s*true", "sink_type": "file_access", "severity_hint": "medium"},
        {"pattern": r"setAllowFileAccessFromFileURLs\s*\(\s*true", "sink_type": "file_url_access", "severity_hint": "high"},
        {"pattern": r"setAllowUniversalAccessFromFileURLs\s*\(\s*true", "sink_type": "universal_file_access", "severity_hint": "critical"},
    ],
    "intent_sources": [
        {"pattern": r"getIntent\s*\(\s*\)\s*\.\s*getData", "sink_type": "intent_uri_read", "severity_hint": "medium"},
        {"pattern": r"getIntent\s*\(\s*\)\s*\.\s*getDataString", "sink_type": "intent_uri_string", "severity_hint": "medium"},
        {"pattern": r"get(String|Int|Boolean|Parcelable|Bundle|Serializable)Extra\s*\(", "sink_type": "intent_extra_read", "severity_hint": "medium"},
        {"pattern": r"getQueryParameter\s*\(", "sink_type": "uri_query_param", "severity_hint": "medium"},
    ],
    "navigation": [
        {"pattern": r"startActivity\s*\(", "sink_type": "activity_launch", "severity_hint": "medium"},
        {"pattern": r"startActivityForResult\s*\(", "sink_type": "activity_launch_result", "severity_hint": "medium"},
        {"pattern": r"sendBroadcast\s*\(", "sink_type": "broadcast_send", "severity_hint": "medium"},
        {"pattern": r"startService\s*\(", "sink_type": "service_start", "severity_hint": "medium"},
    ],
    "data_storage": [
        {"pattern": r"rawQuery\s*\(", "sink_type": "raw_sql", "severity_hint": "high"},
        {"pattern": r"execSQL\s*\(", "sink_type": "exec_sql", "severity_hint": "high"},
        {"pattern": r"openFileOutput\s*\(", "sink_type": "file_write", "severity_hint": "medium"},
        {"pattern": r"FileOutputStream\s*\(", "sink_type": "file_write", "severity_hint": "medium"},
        {"pattern": r"FileInputStream\s*\(", "sink_type": "file_read", "severity_hint": "medium"},
        {"pattern": r"getSharedPreferences\s*\(", "sink_type": "shared_prefs", "severity_hint": "low"},
    ],
    "command_exec": [
        {"pattern": r"Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(", "sink_type": "runtime_exec", "severity_hint": "critical"},
        {"pattern": r"ProcessBuilder\s*\(", "sink_type": "process_builder", "severity_hint": "critical"},
    ],
    "crypto": [
        {"pattern": r"Cipher\.getInstance\s*\(", "sink_type": "cipher_init", "severity_hint": "medium"},
        {"pattern": r"SecretKeySpec\s*\(", "sink_type": "secret_key", "severity_hint": "medium"},
        {"pattern": r"IvParameterSpec\s*\(", "sink_type": "iv_spec", "severity_hint": "medium"},
        {"pattern": r"MessageDigest\.getInstance\s*\(", "sink_type": "hash_init", "severity_hint": "low"},
        {"pattern": r"TrustManager", "sink_type": "trust_manager", "severity_hint": "high"},
        {"pattern": r"HostnameVerifier", "sink_type": "hostname_verifier", "severity_hint": "high"},
        {"pattern": r"SSLSocketFactory", "sink_type": "ssl_factory", "severity_hint": "high"},
    ],
    "secrets": [
        {"pattern": r"""(?:API_KEY|api_key|apiKey|ApiKey)\s*[=:]\s*["']""", "sink_type": "api_key", "severity_hint": "high"},
        {"pattern": r"""(?:SECRET|secret|SECRET_KEY|secret_key)\s*[=:]\s*["']""", "sink_type": "secret", "severity_hint": "high"},
        {"pattern": r"""(?:PASSWORD|password|passwd)\s*[=:]\s*["']""", "sink_type": "password", "severity_hint": "high"},
        {"pattern": r"AKIA[0-9A-Z]{16}", "sink_type": "aws_key", "severity_hint": "critical"},
        {"pattern": r"AIza[0-9A-Za-z_-]{35}", "sink_type": "google_api_key", "severity_hint": "high"},
        {"pattern": r"BEGIN.*PRIVATE KEY", "sink_type": "private_key", "severity_hint": "critical"},
        {"pattern": r"""(?:Basic|Bearer)\s+[A-Za-z0-9+/=]{10,}""", "sink_type": "auth_header", "severity_hint": "high"},
    ],
    "pending_intent": [
        {"pattern": r"PendingIntent\.getActivity\s*\(", "sink_type": "pending_activity", "severity_hint": "medium"},
        {"pattern": r"PendingIntent\.getBroadcast\s*\(", "sink_type": "pending_broadcast", "severity_hint": "medium"},
        {"pattern": r"PendingIntent\.getService\s*\(", "sink_type": "pending_service", "severity_hint": "medium"},
        {"pattern": r"FLAG_MUTABLE", "sink_type": "flag_mutable", "severity_hint": "high"},
    ],
    "logging": [
        {"pattern": r"Log\.[dvie]\s*\(.*(?:token|password|key|secret|credential)", "sink_type": "sensitive_log", "severity_hint": "medium"},
    ],
    "clipboard": [
        {"pattern": r"ClipboardManager", "sink_type": "clipboard_access", "severity_hint": "low"},
    ],
    "content_provider_ops": [
        {"pattern": r"ContentResolver.*query\s*\(", "sink_type": "content_query", "severity_hint": "medium"},
        {"pattern": r"ContentResolver.*openInputStream\s*\(", "sink_type": "content_open", "severity_hint": "medium"},
        {"pattern": r"openFile\s*\(", "sink_type": "provider_open_file", "severity_hint": "high"},
        {"pattern": r"canonicalPath|normalize", "sink_type": "path_sanitization", "severity_hint": "info"},
    ],
}

SOURCE_PATTERNS: dict[str, list[dict]] = {
    "intent_data": [
        {"pattern": r"getIntent\s*\(\s*\)\s*\.\s*getData\s*\(", "source_type": "intent_uri"},
        {"pattern": r"getIntent\s*\(\s*\)\s*\.\s*getDataString\s*\(", "source_type": "intent_uri_string"},
        {"pattern": r"getIntent\s*\(\s*\)\s*\.\s*getExtras\s*\(", "source_type": "intent_extras_bundle"},
    ],
    "intent_extras": [
        {"pattern": r"get(String|Int|Boolean|Long|Float|Double|Parcelable|Serializable|Bundle)Extra\s*\(", "source_type": "intent_extra"},
    ],
    "uri_parts": [
        {"pattern": r"\.getQueryParameter\s*\(", "source_type": "uri_query"},
        {"pattern": r"\.getPath\s*\(", "source_type": "uri_path"},
        {"pattern": r"\.getHost\s*\(", "source_type": "uri_host"},
        {"pattern": r"\.getFragment\s*\(", "source_type": "uri_fragment"},
        {"pattern": r"\.getScheme\s*\(", "source_type": "uri_scheme"},
        {"pattern": r"\.getLastPathSegment\s*\(", "source_type": "uri_path_segment"},
    ],
    "provider_input": [
        {"pattern": r"(?:selection|uri|projection)\s*[=,]", "source_type": "provider_query_input"},
    ],
}

KNOWN_CVES: dict[str, list[dict]] = {
    "OkHttp": [
        {
            "cve_id": "CVE-2023-3635",
            "severity": "high",
            "affected_versions": "<4.11.0",
            "description": "GzipSource buffer overflow via crafted HTTP response",
        },
    ],
    "Apache HTTP Client": [
        {
            "cve_id": "CVE-2020-13956",
            "severity": "medium",
            "affected_versions": "<4.5.13,<5.0.3",
            "description": "Incorrect handling of malformed authority component in request URIs",
        },
    ],
    "Bouncy Castle": [
        {
            "cve_id": "CVE-2020-26939",
            "severity": "medium",
            "affected_versions": "<1.66",
            "description": "Observable timing discrepancy in PKCS#1 decryption",
        },
    ],
    "Gson": [
        {
            "cve_id": "CVE-2022-25647",
            "severity": "high",
            "affected_versions": "<2.8.9",
            "description": "Deserialization of untrusted data via TypeAdapters",
        },
    ],
    "Glide": [
        {
            "cve_id": "CVE-2023-6239",
            "severity": "medium",
            "affected_versions": "<4.16.0",
            "description": "Arbitrary file read via crafted URI",
        },
    ],
    "Firebase": [
        {
            "cve_id": "CVE-2021-39185",
            "severity": "medium",
            "affected_versions": "<8.6.0",
            "description": "Authentication bypass via malformed JWT token",
        },
    ],
    "Retrofit": [],
    "Picasso": [],
    "Realm": [],
    "Facebook SDK": [],
    "Okio": [],
    "Conscrypt": [],
    "Jake Wharton libraries": [],
    "Dagger": [],
    "JSR-330 Inject": [],
    "RxJava": [],
    "Kotlin Coroutines": [],
}
