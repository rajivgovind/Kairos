# Autonomous Android Pentest Agent — Implementation Guide v2

You are building an autonomous Android APK penetration testing system. This document is your complete specification. 

The system has four phases, each with strict separation of concerns:

1. **Phase 1 — Deterministic Static Extraction.** Plain Python. No LLM. Takes an APK, produces a structured attack surface map, fingerprints third-party libraries, and extracts JNI boundaries. Runs identically every time for the same APK. You will build this first, review it, critique it, fix every issue, then move on.

2. **Phase 2 — Deterministic Evidence Assembly.** Plain Python. No LLM. Reads the Phase 1 outputs and pre-extracts every code slice, grep result, and data flow hint the analyst will need. Produces self-contained "evidence bundles" per component so the analyst never wastes reasoning on filesystem navigation. You will build this second.

3. **Phase 3 — Per-Component Agentic Analysis.** An LLM agent receives one evidence bundle at a time and produces vulnerability findings for that component. Each component analysis is independent, parallelizable, and retryable. The agent has a small, focused context window and a narrow set of tools for requesting additional evidence when the bundle is insufficient.

4. **Phase 4 — Cross-Component Correlation & Reporting.** A final LLM agent pass reads all per-component findings, identifies cross-component attack chains, deduplicates, assigns final severity ratings with a global view of the app, and produces the consolidated report.

---

## Design Principles

These principles drove the architectural refactoring. Every design decision should be evaluated against them.

### 1. Separate Mechanical Retrieval from Security Reasoning
LLM tool-call budgets are precious. Every `find_class_file` or `grep_source` call the agent makes is one fewer reasoning step it can take. If a retrieval is predictable from the Phase 1 output (and most are), it belongs in a deterministic phase, not the agent loop.

### 2. Isolate Failure Domains
A monolithic agent loop means one bad analysis poisons the context for everything that follows. Per-component isolation means a hallucination about `DeepLinkActivity` cannot corrupt the analysis of `PaymentProvider`. Failed components can be retried independently.

### 3. Minimize Agent Context Window Load
An agent analyzing one component does not need the manifest of every other component in its context window. Evidence bundles are scoped: the agent sees only what it needs for the current task. This dramatically improves analysis quality on large apps.

### 4. Enable Parallelism at Every Tier
Phase 1 parallelizes tool execution. Phase 2 parallelizes evidence assembly across components. Phase 3 parallelizes component analysis across concurrent agent instances. Phase 4 is inherently sequential but operates on structured data, not raw source code.

### 5. Structured Data Over Raw Text
Agents should receive structured evidence (`{sink: "loadUrl", line: 92, tainted_from: "getIntent().getData()"}`) not raw grep output (`DeepLinkActivity.java:92: webView.loadUrl(url);`). The deterministic phases do the parsing; the agent does the reasoning.

---

## Project Structure

```
android-pentest/
├── pyproject.toml
├── src/
│   ├── __init__.py
│   ├── constants.py                    # Shared constants, patterns, directory layout
│   ├── models.py                       # All dataclasses/Pydantic models in one place
│   ├── utils/
│   │   ├── __init__.py
│   │   └── helpers.py                  # Hashing, subprocess, file I/O utilities
│   ├── extraction/                     # Phase 1: Deterministic static extraction
│   │   ├── __init__.py
│   │   ├── runner.py                   # Phase 1 orchestrator (run_extraction_pipeline)
│   │   ├── workspace.py               # init_workspace, cleanup_workspace
│   │   ├── decompile.py               # jadx wrapper, dex string extraction
│   │   ├── apk_meta.py                # aapt2 wrapper for APK metadata
│   │   ├── manifest.py                # AndroidManifest.xml parser
│   │   ├── network_config.py          # Network security config parser
│   │   ├── surfaces.py                # Exported component inventory
│   │   ├── deeplinks.py               # Deep link scheme enumeration
│   │   ├── library_fingerprint.py     # Third-party library identification
│   │   └── jni_boundary.py            # JNI native method extraction
│   ├── indexing/                       # Phase 2: Deterministic evidence assembly
│   │   ├── __init__.py
│   │   ├── runner.py                   # Phase 2 orchestrator (run_indexing_pipeline)
│   │   ├── code_slicer.py             # Extract source for a component + 1-hop deps
│   │   ├── pattern_scanner.py         # Run all grep patterns from all categories
│   │   ├── taint_hints.py             # Lightweight intraprocedural taint tracking
│   │   ├── bundle_builder.py          # Assemble evidence bundles per component
│   │   └── triage.py                  # Rank components by attack surface richness
│   ├── analysis/                       # Phase 3: Per-component agentic analysis
│   │   ├── __init__.py
│   │   ├── runner.py                   # Phase 3 orchestrator (run_analysis)
│   │   ├── analyst.py                  # Single-component analysis agent loop
│   │   └── categories.py              # Category definitions and prompts
│   ├── correlation/                    # Phase 4: Cross-component correlation
│   │   ├── __init__.py
│   │   ├── runner.py                   # Phase 4 orchestrator (run_correlation)
│   │   ├── deduplicator.py            # Merge duplicate findings
│   │   ├── chain_detector.py          # Inter-component attack chain detection
│   │   └── report_builder.py          # Final report assembly
│   └── servers/
│       ├── __init__.py
│       ├── orchestrator_server.py     # MCP server: full pipeline orchestration
│       └── analysis_server.py         # MCP server: supplemental tools for Phase 3 agent
├── tests/
│   ├── test_workspace.py
│   ├── test_decompile.py
│   ├── test_manifest.py
│   ├── test_surfaces.py
│   ├── test_deeplinks.py
│   ├── test_library_fingerprint.py
│   ├── test_jni_boundary.py
│   ├── test_extraction_pipeline.py
│   ├── test_code_slicer.py
│   ├── test_pattern_scanner.py
│   ├── test_taint_hints.py
│   ├── test_bundle_builder.py
│   ├── test_triage.py
│   ├── test_indexing_pipeline.py
│   ├── test_deduplicator.py
│   └── test_chain_detector.py
└── prompts/
    ├── component_analysis_system.md   # System prompt for Phase 3 per-component agent
    └── correlation_system.md          # System prompt for Phase 4 correlation agent
```

---

## Workspace Layout

Every engagement creates this directory tree. All modules read from and write to these known paths. Do not deviate from this layout.

```
workspace/<apk_name>/
├── apk/
│   └── <original>.apk                  # Copied APK (integrity anchor)
├── decompiled/
│   ├── sources/                         # jadx Java output
│   ├── resources/                       # jadx resource output
│   └── raw_strings.txt                 # DEX strings extraction
├── manifest/
│   ├── manifest.json                   # Full structured manifest
│   └── network_security_config.json    # Parsed NSC (if exists)
├── surfaces/
│   ├── exported_components.json        # All exported component details
│   └── deeplinks.json                  # Deep link schemes + URI templates
├── fingerprints/
│   ├── libraries.json                  # Identified third-party libraries + known CVEs
│   └── jni_methods.json               # JNI boundary methods per native library
├── evidence/
│   ├── triage.json                     # Component ranking by attack surface richness
│   ├── pattern_index.json              # All grep results, structured by category+class
│   ├── taint_hints.json               # Intraprocedural taint flow summaries
│   └── bundles/
│       ├── <ComponentName>.bundle.json # Self-contained evidence per component
│       └── globals.bundle.json         # App-wide evidence (secrets, crypto, misc)
├── findings/
│   ├── component/
│   │   ├── <ComponentName>.findings.json  # Per-component Phase 3 output
│   │   └── globals.findings.json          # App-wide findings
│   └── final/
│       ├── vulnerability_report.json      # Phase 4 consolidated output
│       └── attack_chains.json             # Cross-component chains
├── logs/
│   ├── run.json                        # Master metadata
│   ├── jadx.log                        # Decompiler output
│   ├── aapt2.log                       # Metadata extraction output
│   ├── phase1_timing.json             # Phase 1 per-module timing
│   ├── phase2_timing.json             # Phase 2 per-module timing
│   ├── phase3_log.json                # Phase 3 per-component agent stats
│   └── phase4_log.json                # Phase 4 correlation stats
└── report/
    └── static_analysis.json            # Phase 1 summary
```

---

## Shared Models (`src/models.py`)

All dataclasses and Pydantic models live in a single file. This avoids circular imports and makes the data contracts between phases explicit. Every model is defined here; modules import from `models.py`, never define their own response types.

This file will be large. That is intentional. It is the single source of truth for data shape across all four phases.

The models are grouped by phase and listed below within their respective module documentation. Implement them all in `models.py`.

---

# PHASE 1: DETERMINISTIC STATIC EXTRACTION

This phase is pure Python. No LLM calls. No MCP during execution. It runs as a single function call: `run_extraction_pipeline(apk_path) -> ExtractionResult`.

Phase 1 is identical to the original architecture with two additions: library fingerprinting (Module 10) and JNI boundary extraction (Module 11). The existing Modules 1–9 remain unchanged in specification. They are reproduced here for completeness with one structural change: all models are in `models.py`.

---

## Module 1: Constants (`src/constants.py`)

Define these shared constants:

```python
WORKSPACE_DIRS: list[str]
```
The subdirectory names listed in the workspace layout above: `["apk", "decompiled", "manifest", "surfaces", "fingerprints", "evidence", "findings", "logs", "report"]`. Note the additions of `fingerprints`, `evidence`, and `findings` compared to v1.

```python
REQUIRED_TOOLS: dict[str, dict]
```
Map of external tool names to their version-check commands and whether they are required or optional:
- `jadx` — required — check with `jadx --version`
- `aapt2` — required — check with `aapt2 version`
- `adb` — optional (future dynamic phase) — check with `adb version`

```python
DANGEROUS_PERMISSIONS: list[str]
```
Android permissions that indicate sensitive capability. Include at minimum:
- `android.permission.CAMERA`
- `android.permission.READ_CONTACTS`
- `android.permission.WRITE_CONTACTS`
- `android.permission.ACCESS_FINE_LOCATION`
- `android.permission.ACCESS_COARSE_LOCATION`
- `android.permission.RECORD_AUDIO`
- `android.permission.READ_PHONE_STATE`
- `android.permission.SEND_SMS`
- `android.permission.READ_SMS`
- `android.permission.READ_EXTERNAL_STORAGE`
- `android.permission.WRITE_EXTERNAL_STORAGE`
- `android.permission.READ_CALENDAR`
- `android.permission.WRITE_CALENDAR`
- `android.permission.READ_CALL_LOG`
- `android.permission.INTERNET`

```python
IMPLICIT_EXPORT_SDK_BOUNDARY: int = 31
```
Before target SDK 31 (Android 12), any component with an `<intent-filter>` is implicitly exported. At SDK 31+, `android:exported` must be explicit. The manifest parser uses this constant.

```python
KNOWN_LIBRARY_PACKAGES: dict[str, dict]
```
Map of package prefix → library identity for fingerprinting. Structure:
```python
{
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
```

```python
SINK_PATTERNS: dict[str, list[dict]]
```
Categorized regex patterns for dangerous sinks. Used by the Phase 2 pattern scanner. Structure: `category_name -> list of {pattern, sink_type, severity_hint}`.
```python
{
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
```

```python
SOURCE_PATTERNS: dict[str, list[dict]]
```
Patterns that identify where user-controlled data enters. Used by taint hinting.
```python
{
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
```

---

## Module 2: Utilities (`src/utils/helpers.py`)

Implement these utility functions. Every function must be `async` where it does I/O.

### `async sha256_file(path: Path) -> str`
Compute SHA-256 of a file. Read in 64KB chunks. Do not load the entire file into memory. Run the blocking I/O in an executor.

### `async file_size_bytes(path: Path) -> int`
Return file size in bytes.

### `human_size(nbytes: int) -> str`
Convert bytes to human-readable string. Example: `1048576` → `"1.0 MB"`.

### `async run_cmd(cmd: list[str], timeout: int = 120) -> tuple[int, str, str]`
Run a subprocess using `asyncio.create_subprocess_exec`. Return `(returncode, stdout, stderr)`. Handle `FileNotFoundError` (command not found) and `TimeoutError` gracefully — return `(-1, "", "error description")` instead of raising.

### `async detect_tool_version(name: str, cmd: list[str]) -> str | None`
Run a version command and return the first non-empty line of output, or `None` if the tool is missing.

### `safe_copy(src: Path, dst: Path) -> Path`
Copy a file, creating parent directories as needed. Return the destination path.

### `apk_stem(apk_path: Path) -> str`
Extract a filesystem-safe name from the APK filename. Strip the `.apk` extension and replace spaces, slashes, backslashes with underscores.

### `write_json(path: Path, data: dict | list) -> None`
Write a dict/list to a JSON file with `indent=2`. Create parent directories if needed.

### `read_json(path: Path) -> dict | list`
Read and parse a JSON file.

### `read_file_text(path: Path, max_bytes: int = 102400) -> tuple[str, bool]`
Read a text file up to `max_bytes`. Return `(content, was_truncated)`. Used by evidence assembly to read source files safely.

### `resolve_class_path(fqcn: str, sources_dir: Path) -> Path | None`
Given a fully qualified class name (dotted or slashed), resolve to a `.java` file path under `sources_dir`. Return `None` if not found. Handles both `com.example.Foo` and `com/example/Foo` formats.

---

## Module 3: Workspace Management (`src/extraction/workspace.py`)

### `async init_workspace(apk_path: str, base_dir: str = "workspace", force: bool = False) -> WorkspaceInfo`

**WorkspaceInfo** (defined in `models.py`):
- `run_id: str` — 12-character hex UUID
- `workspace_dir: Path`
- `apk_copy_path: Path`
- `apk_original_path: Path`
- `apk_sha256: str`
- `apk_size_bytes: int`
- `apk_size_human: str`
- `tools: dict[str, ToolVersionInfo]` — name → {available, version, required}
- `warnings: list[str]`
- `created_at: str` — ISO 8601 UTC

**Steps:**
1. Validate `apk_path` exists, is a file, has `.apk` extension. Raise `ValueError` if not.
2. Derive workspace name using `apk_stem()`.
3. Resolve `base_dir / workspace_name` as the workspace root.
4. If workspace exists and `force=False`, raise `FileExistsError` with a clear message.
5. If workspace exists and `force=True`, delete it entirely with `shutil.rmtree`.
6. Create every subdirectory in `WORKSPACE_DIRS`, including nested ones (`evidence/bundles/`, `findings/component/`, `findings/final/`).
7. Copy APK to `workspace/apk/<filename>.apk`.
8. Compute SHA-256 of the copied APK.
9. Get file size.
10. Detect versions of all tools in `REQUIRED_TOOLS`.
11. Collect warnings: list missing required tools, note if force-overwrite happened.
12. Generate `run_id` as `uuid4().hex[:12]`.
13. Write `run.json` to `workspace/logs/run.json` containing all metadata.
14. Return `WorkspaceInfo`.

### `async cleanup_workspace(workspace_dir: str, keep_reports: bool = True) -> dict`

Delete workspace contents except optionally preserving the `report/` and `findings/final/` directories. Return `{"deleted": [...], "kept": [...]}`.

---

## Module 4: Decompilation (`src/extraction/decompile.py`)

### `async decompile_jadx(apk_path: Path, out_dir: Path, extra_args: list[str] | None = None) -> DecompileResult`

**DecompileResult** (in `models.py`):
- `decompiled_dir: Path`
- `sources_dir: Path`
- `resources_dir: Path`
- `source_file_count: int`
- `error_count: int` — number of jadx errors/warnings in log
- `log_path: Path`
- `success: bool`

**Steps:**
1. Build command: `jadx -d <out_dir> --show-bad-code --no-imports <apk_path>` plus any `extra_args`.
   - `--show-bad-code`: Include partially decompiled methods. Critical — without this, jadx silently drops security-relevant obfuscated methods.
   - `--no-imports`: Produce fully qualified class names. This makes grep-based analysis far more reliable because you see `android.webkit.WebView.loadUrl` instead of just `loadUrl`.
2. Run with `run_cmd()`. Use a 600-second timeout — large APKs can take 5-10 minutes.
3. Write stdout+stderr to `logs/jadx.log`.
4. Count `.java` files in the output `sources/` directory.
5. Count lines containing `// jadx error` or `JADX WARNING` in the log.
6. Set `success = True` if return code is 0 AND at least one `.java` file exists.
7. Return `DecompileResult`.

### `async extract_dex_strings(apk_path: Path, out_path: Path) -> DexStringsResult`

**DexStringsResult** (in `models.py`):
- `strings_path: Path`
- `string_count: int`
- `success: bool`

**Steps:**
1. Create a temp directory.
2. Unzip the APK into the temp directory (use Python's `zipfile`).
3. Find all `*.dex` files in the temp directory.
4. For each dex file, run `strings <dex_file>` (the Unix `strings` command).
5. Concatenate all output, deduplicate lines, sort.
6. Write to `out_path` (typically `workspace/decompiled/raw_strings.txt`).
7. Count lines.
8. Clean up temp directory.

This is a fallback for when jadx fails on heavily obfuscated APKs. The raw strings still contain URLs, API keys, and class references.

---

## Module 5: APK Metadata (`src/extraction/apk_meta.py`)

### `async extract_apk_meta(apk_path: Path, log_dir: Path) -> ApkMeta`

**ApkMeta** (in `models.py`):
- `package_name: str`
- `version_code: int`
- `version_name: str`
- `min_sdk: int`
- `target_sdk: int`
- `compile_sdk: int | None`
- `is_debuggable: bool`
- `allow_backup: bool`
- `uses_cleartext: bool | None` — `None` if not specified (defaults depend on target SDK)
- `permissions_used: list[str]`
- `permissions_declared: list[str]`
- `native_code: list[str]` — ABIs found (e.g., `["armeabi-v7a", "arm64-v8a"]`)
- `signing_versions: list[str]` — `["v1", "v2"]` etc.

**Steps:**
1. Run `aapt2 dump badging <apk_path>`.
2. Write stdout+stderr to `log_dir/aapt2.log`.
3. Parse the output line by line. Key patterns:
   - `package: name='...' versionCode='...' versionName='...'`
   - `sdkVersion:'...'` → min_sdk
   - `targetSdkVersion:'...'` → target_sdk
   - `uses-permission: name='...'`
   - `application-debuggable` → is_debuggable = True
   - `native-code:` → native ABIs
4. For `allow_backup` and `uses_cleartext`: defer to Module 6 (manifest parser) which extracts these from the XML directly. Set placeholder values here and let the pipeline runner merge them after manifest parsing.
5. Return `ApkMeta`.

**Important:** `target_sdk` is critical for the rest of the pipeline. It determines implicit export behavior. If you cannot parse it, the pipeline must fail with a clear error — do not default to any value.

---

## Module 6: Manifest Parser (`src/extraction/manifest.py`)

This is the most important module in Phase 1. The manifest is the agent's primary map of the application.

### `async parse_manifest(decompiled_dir: Path, apk_meta: ApkMeta) -> ManifestData`

**Models** (all in `models.py`):

```python
@dataclass
class IntentFilterData:
    actions: list[str]
    categories: list[str]
    data_schemes: list[str]
    data_hosts: list[str]
    data_paths: list[str]            # pathPrefix, pathPattern, path values
    data_path_types: list[dict]      # [{value: "/foo", type: "prefix|pattern|exact"}]
    data_mime_types: list[str]
    auto_verify: bool                # android:autoVerify on the intent-filter

@dataclass
class ComponentData:
    name: str                         # fully qualified: "com.example.app.MainActivity"
    short_name: str                   # as declared: ".MainActivity"
    type: str                         # "activity" | "receiver" | "service" | "provider"
    exported: bool
    exported_reason: str              # "explicit_true" | "explicit_false" | "implicit_has_filter" | "implicit_no_filter" | "default"
    permission: str | None
    intent_filters: list[IntentFilterData]
    launch_mode: str | None
    task_affinity: str | None
    # Provider-specific
    authority: str | None
    authorities: list[str]           # Parsed from semicolon-separated authority string
    read_permission: str | None
    write_permission: str | None
    grant_uri_permissions: bool
    path_permissions: list[dict]

@dataclass
class ManifestData:
    package: str
    min_sdk: int
    target_sdk: int
    app_flags: dict                   # debuggable, allowBackup, usesCleartextTraffic, networkSecurityConfig ref
    permissions_used: list[str]
    permissions_declared: list[str]
    dangerous_permissions: list[str]
    components: list[ComponentData]
    raw_xml_path: Path
```

**Steps:**
1. Locate `AndroidManifest.xml` in the decompiled directory. jadx puts it at the root of the output directory typically. Check both `<decompiled_dir>/AndroidManifest.xml` and `<decompiled_dir>/resources/AndroidManifest.xml`.
2. Parse the XML using Python's `xml.etree.ElementTree`.
3. **Namespace handling:** Android manifest uses the namespace `http://schemas.android.com/apk/res/android`. All attribute lookups must use this namespace. Define it as a constant:
   ```python
   ANDROID_NS = "http://schemas.android.com/apk/res/android"
   # Usage: element.get(f"{{{ANDROID_NS}}}name")
   ```
4. Extract the `<manifest>` root: package name.
5. Extract `<uses-permission>` elements: permission names.
6. Extract `<application>` attributes: `debuggable`, `allowBackup`, `usesCleartextTraffic`, `networkSecurityConfig`.
7. For each component type (`<activity>`, `<receiver>`, `<service>`, `<provider>`), iterate through elements and extract:
   - `android:name` — resolve to fully qualified name. If it starts with `.`, prepend the package name. If it has no `.` at all, prepend the package name with a dot.
   - `android:exported` — may be absent. Resolve:
     - If explicitly `"true"` → exported = True, reason = "explicit_true"
     - If explicitly `"false"` → exported = False, reason = "explicit_false"
     - If absent AND component has `<intent-filter>` children AND `target_sdk < IMPLICIT_EXPORT_SDK_BOUNDARY` → exported = True, reason = "implicit_has_filter"
     - If absent AND component has `<intent-filter>` children AND `target_sdk >= IMPLICIT_EXPORT_SDK_BOUNDARY` → exported = True, reason = "implicit_has_filter" (SDK 31+ requires explicit, but having a filter still means exported in practice for most apps)
     - If absent AND no intent filters → exported = False, reason = "implicit_no_filter"
   - `android:permission`
   - All `<intent-filter>` children → parse each into `IntentFilterData`:
     - `<action android:name="..."/>`
     - `<category android:name="..."/>`
     - `<data android:scheme="..." android:host="..." android:path="..." android:pathPrefix="..." android:pathPattern="..." android:mimeType="..."/>`
     - `android:autoVerify` on the `<intent-filter>` element itself
   - For activities: `launchMode`, `taskAffinity`
   - For providers: `authorities` (split on semicolon into list), `readPermission`, `writePermission`, `grantUriPermissions`, `<path-permission>` children
8. Compute `dangerous_permissions` as the intersection of `permissions_used` and `DANGEROUS_PERMISSIONS`.
9. Write the full structure as JSON to `workspace/manifest/manifest.json`.
10. Return `ManifestData`.

**Critical edge cases to handle:**
- Some manifests use literal booleans (`true`/`false`), others use resource references (`@bool/is_debug`). Treat resource references as unknown and log a warning.
- Provider `authorities` can be semicolon-separated for multiple authorities.
- `pathPattern` uses glob-like syntax (`.*` means "any sequence"). Store the raw pattern string.
- Some APKs have multiple `<data>` elements in one intent filter. Each attribute is additive — the set of matching URIs is the Cartesian product of all schemes × all hosts × all paths.

---

## Module 7: Network Security Config (`src/extraction/network_config.py`)

### `async parse_network_security_config(decompiled_dir: Path, config_ref: str | None) -> NetworkSecurityConfig | None`

If `config_ref` is `None` (manifest didn't reference one), return `None`.

**NetworkSecurityConfig** (in `models.py`):
- `allows_cleartext_global: bool`
- `cleartext_domains: list[str]`
- `trust_anchors: list[str]` — "system", "user", or specific certificate refs
- `pin_sets: list[dict]` — `[{domain, pins: [hash], expiration}]`
- `debug_overrides_enabled: bool`

**Steps:**
1. Resolve the config reference. `config_ref` from the manifest is typically like `@xml/network_security_config`. Map this to the file path: `<decompiled_dir>/resources/res/xml/network_security_config.xml`.
2. If the file does not exist, log a warning and return a default (cleartext allowed for target SDK < 28, disallowed for >= 28).
3. Parse the XML:
   - `<base-config cleartextTrafficPermitted="true/false">` → global cleartext policy
   - `<domain-config cleartextTrafficPermitted="true">` → per-domain cleartext
   - `<domain includeSubdomains="true">example.com</domain>`
   - `<trust-anchors><certificates src="system"/>` → trust anchors
   - `<pin-set expiration="..."><pin digest="SHA-256">base64hash</pin>` → cert pins
   - `<debug-overrides>` → debug_overrides_enabled
4. Write to `workspace/manifest/network_security_config.json`.
5. Return the result.

---

## Module 8: Exported Surfaces (`src/extraction/surfaces.py`)

### `async scan_exported_surfaces(manifest: ManifestData) -> ExportedSurfaces`

This is a manifest-only scan. No code analysis. It answers: "what can an external attacker reach?"

**ExportedSurfaces** (in `models.py`):
- `total_components: int`
- `exported_count: int`
- `unprotected_count: int`
- `components: list[ExportedComponent]`

**ExportedComponent**:
- `name: str`
- `type: str`
- `permission_required: str | None`
- `is_browsable: bool`
- `accepts_all_actions: bool`
- `accepted_actions: list[str]`
- `accepted_schemes: list[str]`
- `accepted_mime_types: list[str]`
- `risk_flags: list[str]`

**Steps:**
1. Filter `manifest.components` to those where `exported == True`.
2. For each exported component, compute:
   - `permission_required`: the component's `permission` attribute
   - `is_browsable`: any intent filter has `android.intent.category.BROWSABLE`
   - `accepted_actions`: union of all actions across all intent filters
   - `accepted_schemes`: union of all `data_schemes`
   - `accepted_mime_types`: union of all `data_mime_types`
3. Compute `risk_flags` — append each applicable flag:
   - `"exported_no_permission"` — exported with no permission attribute
   - `"browsable"` — reachable from a web browser
   - `"accepts_arbitrary_data"` — has a `data` element with scheme but no host restriction
   - `"provider_world_readable"` — provider with no readPermission and exported
   - `"provider_grants_uri"` — provider with `grantUriPermissions=true`
   - `"implicit_export"` — exported only because of implicit rules
   - `"debuggable_component"` — app itself is debuggable
4. Count `unprotected_count`.
5. Write to `workspace/surfaces/exported_components.json`.
6. Return `ExportedSurfaces`.

---

## Module 9: Deep Link Enumeration (`src/extraction/deeplinks.py`)

### `async scan_deeplinks(manifest: ManifestData) -> DeepLinkMap`

**DeepLinkMap** (in `models.py`):
- `total_deeplinks: int`
- `browsable_count: int`
- `custom_scheme_count: int`
- `deeplinks: list[DeepLinkEntry]`

**DeepLinkEntry**:
- `component: str`
- `component_type: str`
- `scheme: str`
- `host: str | None`
- `path_patterns: list[str]`
- `uri_templates: list[str]`
- `is_browsable: bool`
- `is_default: bool`
- `is_http: bool`
- `is_verified: bool | None`
- `mime_types: list[str]`
- `risk_notes: list[str]`

**URI Template Construction:**

For each intent filter on each exported component, construct the set of reachable URIs. This is the Cartesian product.

Given an intent filter with:
- schemes: `["myapp", "myapp-debug"]`
- hosts: `["open", "deeplink"]`
- pathPrefixes: `["/product/", "/user/"]`

Produce these templates:
```
myapp://open/product/{param}
myapp://open/user/{param}
myapp://deeplink/product/{param}
myapp://deeplink/user/{param}
myapp-debug://open/product/{param}
myapp-debug://open/user/{param}
myapp-debug://deeplink/product/{param}
myapp-debug://deeplink/user/{param}
```

Rules:
- If scheme exists but no host → template is `scheme:///{path}` (three slashes, empty authority)
- If scheme exists and host exists but no path → template is `scheme://host/` (can be accessed with any path)
- If scheme exists and host exists and path exists → template is `scheme://host/path{param}`
- Append `{param}` placeholder to pathPrefix values since they match anything after the prefix
- For exact `path` values, use the path as-is with no param placeholder
- For `pathPattern` values, keep the pattern literal
- If no scheme at all but has host → malformed, log a warning and skip
- If nothing (no scheme, no host, no path) → action-only filter. Note as `risk_notes: ["action_only_filter"]` and produce no URI template.

**Risk Notes:**
- `"custom_scheme_no_verification"` — non-http scheme
- `"http_no_autoverify"` — http/https without `autoVerify`
- `"wildcard_host"` — host is `*` or absent with scheme present
- `"wildcard_path"` — pathPattern `.*` matches everything
- `"debug_scheme"` — scheme contains "debug", "dev", "test", "staging"
- `"multiple_schemes"` — filter handles both http and custom scheme

**Steps:**
1. Iterate over all components in `manifest.components`.
2. For each component, iterate over its `intent_filters`.
3. Skip filters with no `data_schemes` (unless action-only — note separately).
4. Compute Cartesian product of schemes × hosts × paths.
5. Construct URI templates.
6. Determine browsable/default/http/verified status.
7. Compute risk notes.
8. Deduplicate identical URI templates from different filters.
9. Write to `workspace/surfaces/deeplinks.json`.
10. Return `DeepLinkMap`.

---

## Module 10: Library Fingerprinting (`src/extraction/library_fingerprint.py`) — NEW

### `async fingerprint_libraries(sources_dir: Path, dex_strings_path: Path | None) -> LibraryFingerprint`

Identifies third-party libraries in the decompiled source by package name matching and, optionally, version detection from dex strings.

**LibraryFingerprint** (in `models.py`):
- `libraries: list[IdentifiedLibrary]`
- `total_identified: int`
- `categories: dict[str, int]` — count per category (networking: 2, crypto: 1, etc.)

**IdentifiedLibrary**:
- `name: str` — human-readable library name
- `package_prefix: str` — matched package prefix
- `category: str` — from `KNOWN_LIBRARY_PACKAGES`
- `detected_version: str | None` — extracted from version strings if found
- `file_count: int` — number of `.java` files under this package
- `known_cves: list[dict] | None` — populated by a static lookup table of severe CVEs for popular libraries, not a live CVE database. Structure: `[{cve_id, severity, affected_versions, description}]`. This is a best-effort static list maintained in the codebase.

**Steps:**
1. Walk all `.java` files under `sources_dir`. For each file, extract its package path relative to `sources_dir`.
2. For each file, check if the package path starts with any key in `KNOWN_LIBRARY_PACKAGES`. If so, record the match.
3. Deduplicate: group by library name, count files per library.
4. If `dex_strings_path` is available, search for version strings. Common patterns:
   - `OkHttp/4.9.3` or `okhttp/4.9.3`
   - `Retrofit/2.9.0`
   - Strings containing both the library name and a semver pattern `\d+\.\d+\.\d+`
5. Cross-reference detected libraries against a hardcoded `KNOWN_CVES` dict in constants (maintain a curated list of ~50 severe CVEs for the most common Android libraries — OkHttp, Retrofit, Gson, Glide, Apache HTTP, Bouncy Castle, etc.).
6. Write to `workspace/fingerprints/libraries.json`.
7. Return `LibraryFingerprint`.

**Important:** This is best-effort fingerprinting, not exhaustive SCA. It catches the obvious cases and flags them for the analyst. It should never be marketed as a complete dependency audit.

---

## Module 11: JNI Boundary Extraction (`src/extraction/jni_boundary.py`) — NEW

### `async extract_jni_boundaries(sources_dir: Path, apk_meta: ApkMeta) -> JniBoundaryMap`

Identifies Java methods declared `native` and maps them to the native libraries they link to.

**JniBoundaryMap** (in `models.py`):
- `native_methods: list[JniMethod]`
- `total_native_methods: int`
- `native_libraries: list[str]` — from `apk_meta.native_code` ABIs + any `System.loadLibrary` calls
- `has_native_code: bool`

**JniMethod**:
- `declaring_class: str` — fully qualified
- `method_name: str`
- `signature_line: str` — the raw line from source (e.g., `public native String decryptToken(String input);`)
- `loaded_library: str | None` — if the same class calls `System.loadLibrary("foo")`, this is `"foo"`
- `is_in_exported_component: bool` — will be set to `False` here and updated by Phase 2 after cross-referencing with surfaces
- `source_file: str` — relative path to the `.java` file

**Steps:**
1. Walk all `.java` files under `sources_dir`.
2. For each file, regex search for `native` method declarations: pattern `\bnative\s+\S+\s+(\w+)\s*\(`.
3. For each match, extract the declaring class (from file path), method name, and full signature line.
4. In the same file, search for `System\.loadLibrary\s*\("(\w+)"\)` to identify which `.so` library is loaded.
5. Collect all unique library names from `System.loadLibrary` calls across the entire source.
6. Write to `workspace/fingerprints/jni_methods.json`.
7. Return `JniBoundaryMap`.

**Why this matters:** Native methods called from exported components are high-risk because they may contain memory safety vulnerabilities (buffer overflows, format strings, use-after-free) that the Java type system cannot prevent. Phase 3 flags these for manual native code review.

---

## Module 12: Extraction Pipeline Runner (`src/extraction/runner.py`)

### `async run_extraction_pipeline(apk_path: str, base_dir: str = "workspace", force: bool = False) -> ExtractionResult`

**ExtractionResult** (in `models.py`):
- `workspace: WorkspaceInfo`
- `apk_meta: ApkMeta`
- `decompile: DecompileResult`
- `dex_strings: DexStringsResult`
- `manifest: ManifestData`
- `network_config: NetworkSecurityConfig | None`
- `surfaces: ExportedSurfaces`
- `deeplinks: DeepLinkMap`
- `libraries: LibraryFingerprint`
- `jni_boundaries: JniBoundaryMap`
- `static_analysis_path: Path`
- `duration_seconds: float`
- `errors: list[str]`

**Execution order with parallelism:**

```python
async def run_extraction_pipeline(apk_path, base_dir="workspace", force=False):
    start = time.monotonic()
    errors = []

    # Tier 0: Bootstrap
    workspace = await init_workspace(apk_path, base_dir, force)

    # Tier 1: Extract (parallel — these are independent)
    decompile_result, apk_meta, dex_strings = await asyncio.gather(
        decompile_jadx(workspace.apk_copy_path, workspace.workspace_dir / "decompiled"),
        extract_apk_meta(workspace.apk_copy_path, workspace.workspace_dir / "logs"),
        extract_dex_strings(workspace.apk_copy_path, workspace.workspace_dir / "decompiled" / "raw_strings.txt"),
    )

    if not decompile_result.success:
        errors.append(f"jadx decompilation failed: see {decompile_result.log_path}")

    # Tier 2: Parse (sequential — manifest depends on apk_meta)
    manifest = await parse_manifest(workspace.workspace_dir / "decompiled", apk_meta)
    network_config = await parse_network_security_config(
        workspace.workspace_dir / "decompiled",
        manifest.app_flags.get("networkSecurityConfig"),
    )

    # Tier 3: Analysis (parallel — these depend on manifest and decompile)
    surfaces, deeplinks, libraries, jni_boundaries = await asyncio.gather(
        scan_exported_surfaces(manifest),
        scan_deeplinks(manifest),
        fingerprint_libraries(
            decompile_result.sources_dir,
            dex_strings.strings_path if dex_strings.success else None,
        ),
        extract_jni_boundaries(decompile_result.sources_dir, apk_meta),
    )

    # Write summary
    summary = {
        "run_id": workspace.run_id,
        "package": manifest.package,
        "apk_sha256": workspace.apk_sha256,
        "target_sdk": manifest.target_sdk,
        "exported_components": surfaces.exported_count,
        "unprotected_components": surfaces.unprotected_count,
        "deeplinks": deeplinks.total_deeplinks,
        "browsable_deeplinks": deeplinks.browsable_count,
        "dangerous_permissions": manifest.dangerous_permissions,
        "is_debuggable": manifest.app_flags.get("debuggable", False),
        "allows_cleartext": manifest.app_flags.get("usesCleartextTraffic"),
        "identified_libraries": libraries.total_identified,
        "native_methods": jni_boundaries.total_native_methods,
        "has_native_code": jni_boundaries.has_native_code,
        "errors": errors,
    }
    summary_path = workspace.workspace_dir / "report" / "static_analysis.json"
    write_json(summary_path, summary)

    duration = time.monotonic() - start

    # Update run.json
    run_json_path = workspace.workspace_dir / "logs" / "run.json"
    run_data = read_json(run_json_path)
    run_data["status"] = "extraction_complete"
    run_data["phases_completed"] = ["extraction"]
    run_data["extraction_duration_seconds"] = round(duration, 2)
    write_json(run_json_path, run_data)

    return ExtractionResult(
        workspace=workspace,
        apk_meta=apk_meta,
        decompile=decompile_result,
        dex_strings=dex_strings,
        manifest=manifest,
        network_config=network_config,
        surfaces=surfaces,
        deeplinks=deeplinks,
        libraries=libraries,
        jni_boundaries=jni_boundaries,
        static_analysis_path=summary_path,
        duration_seconds=round(duration, 2),
        errors=errors,
    )
```

**Error handling strategy:**
- `init_workspace` fails → abort entirely.
- `decompile_jadx` fails → log error, continue. Manifest parsing can still work. Append to `errors`.
- `extract_apk_meta` fails → abort. Cannot determine `target_sdk`.
- `extract_dex_strings` fails → log error, continue.
- `parse_manifest` fails → abort. Everything downstream depends on the manifest.
- `parse_network_security_config` fails → log error, continue.
- `scan_exported_surfaces` or `scan_deeplinks` fails → log error, continue.
- `fingerprint_libraries` fails → log error, continue.
- `extract_jni_boundaries` fails → log error, continue.

---

# PHASE 2: DETERMINISTIC EVIDENCE ASSEMBLY

Phase 2 is pure Python. No LLM calls. It reads Phase 1 outputs and the decompiled source code to produce self-contained evidence bundles that Phase 3 agents will consume. The goal: the Phase 3 agent should almost never need to make a filesystem call. Everything it needs should already be in its bundle.

This phase runs as: `run_indexing_pipeline(workspace_dir) -> IndexingResult`.

---

## Module 13: Code Slicer (`src/indexing/code_slicer.py`)

### `async slice_component(component_name: str, sources_dir: Path, manifest: ManifestData) -> ComponentCodeSlice`

Extracts the source code for a component and its immediate dependencies (one hop).

**ComponentCodeSlice** (in `models.py`):
- `component_name: str`
- `primary_source: SourceFile | None` — the component's own source code
- `dependency_sources: list[SourceFile]` — superclasses, referenced helpers (one hop)
- `total_lines: int`
- `resolution_errors: list[str]` — classes referenced but not found

**SourceFile**:
- `relative_path: str`
- `content: str` — full file text (up to 200KB; truncated with marker if larger)
- `line_count: int`
- `was_truncated: bool`
- `relationship: str` — "primary" | "superclass" | "referenced" | "inner_class"

**Steps:**
1. Resolve the component's fully qualified class name to a source file using `resolve_class_path`.
2. Read the full file content using `read_file_text`.
3. Parse the file for dependency hints:
   a. Look for `extends <ClassName>` — resolve the superclass to a source file and include it.
   b. Look for inner class files: if the component is `Foo`, look for `Foo$*.java` in the same directory.
   c. Look for field types and method parameter types that belong to the same package — these are likely helper classes. Include up to 10 of the most-referenced ones.
4. For each dependency found, read its source file.
5. Return the `ComponentCodeSlice`.

**Why one hop is enough:** Going deeper creates context window bloat. The Phase 3 agent can request additional files if its initial analysis suggests a deeper chain.

### `async slice_globals(sources_dir: Path) -> GlobalCodeSlice`

Extracts source files that are relevant to app-wide analysis categories (secrets, crypto, miscellaneous) but are not tied to any specific exported component.

**GlobalCodeSlice** (in `models.py`):
- `application_class: SourceFile | None` — the Application subclass, if any
- `build_config: SourceFile | None` — BuildConfig.java
- `security_related_files: list[SourceFile]` — files whose names suggest security relevance (e.g., `*Security*.java`, `*Crypto*.java`, `*Auth*.java`, `*Token*.java`, `*Ssl*.java`)
- `total_files: int`

**Steps:**
1. Look for the Application subclass by checking the manifest for `<application android:name="...">` and resolving that class.
2. Look for `BuildConfig.java` in the package root.
3. Walk all `.java` files and collect those whose filename (case-insensitive) contains: `security`, `crypto`, `cipher`, `encrypt`, `decrypt`, `auth`, `token`, `cert`, `ssl`, `tls`, `keystore`, `credential`, `secret`, `password`, `oauth`, `saml`, `jwt`, `session`, `cookie`.
4. Cap at 30 files to prevent bloat on large apps.
5. Return `GlobalCodeSlice`.

---

## Module 14: Pattern Scanner (`src/indexing/pattern_scanner.py`)

### `async scan_all_patterns(sources_dir: Path) -> PatternIndex`

Runs every regex pattern from `SINK_PATTERNS` and `SOURCE_PATTERNS` across the entire decompiled source. Returns structured, indexed results.

**PatternIndex** (in `models.py`):
- `matches: list[PatternMatch]`
- `by_class: dict[str, list[PatternMatch]]` — grouped by declaring class (FQCN)
- `by_category: dict[str, list[PatternMatch]]` — grouped by pattern category
- `total_matches: int`
- `total_files_scanned: int`

**PatternMatch**:
- `file_path: str` — relative to `sources/`
- `class_name: str` — FQCN derived from file path
- `line_number: int`
- `line_content: str` — the matched line, stripped
- `pattern_category: str` — from `SINK_PATTERNS` / `SOURCE_PATTERNS` key
- `sink_or_source_type: str` — from the pattern dict's `sink_type` or `source_type`
- `severity_hint: str` — from the pattern dict
- `context_before: list[str]` — 3 lines before the match
- `context_after: list[str]` — 3 lines after the match

**Steps:**
1. Compile all patterns from `SINK_PATTERNS` and `SOURCE_PATTERNS` into a list of `(compiled_regex, category, type, severity_hint)` tuples. Compile once, reuse across files.
2. Walk all `.java` files under `sources_dir`.
3. For each file, read all lines. For each line, test against every compiled pattern.
4. For each match, record the `PatternMatch` with 3 lines of surrounding context.
5. Build the `by_class` and `by_category` groupings.
6. Write to `workspace/evidence/pattern_index.json`.
7. Return `PatternIndex`.

**Performance note:** This is O(files × lines × patterns). For a large app (5000 files, 500K lines, 60 patterns), this is ~30M comparisons. In practice, this runs in under 30 seconds on modern hardware because each regex test is microseconds. If needed, batch files and use `concurrent.futures.ProcessPoolExecutor` for CPU parallelism. But profile first — asyncio file I/O may be the bottleneck, not regex.

---

## Module 15: Taint Hints (`src/indexing/taint_hints.py`)

### `async compute_taint_hints(sources_dir: Path, pattern_index: PatternIndex) -> TaintHintIndex`

A lightweight intraprocedural taint tracker. It does NOT do full data flow analysis (that would require a proper SSA-based IR like FlowDroid). Instead, it provides **hints** — "variable X at line 87 appears to be derived from user input at line 82, and is passed to a dangerous sink at line 92." The Phase 3 agent uses these hints to focus its reasoning.

**TaintHintIndex** (in `models.py`):
- `hints: list[TaintHint]`
- `by_class: dict[str, list[TaintHint]]`
- `total_hints: int`

**TaintHint**:
- `class_name: str` — FQCN
- `source_line: int` — line where user input enters
- `source_type: str` — e.g., "intent_uri", "intent_extra"
- `source_expression: str` — the matched expression
- `sink_line: int` — line where data reaches a dangerous sink
- `sink_type: str` — e.g., "webview_url_load", "raw_sql"
- `sink_expression: str` — the matched expression
- `variable_chain: list[str]` — best-effort list of variable names connecting source to sink
- `confidence: str` — "high" | "medium" | "low"
- `method_name: str | None` — the enclosing method, if determinable

**Algorithm:**

This is intentionally simple. It catches the common case (90% of real Android vulns) and marks the rest as low-confidence for the agent to investigate.

```
For each .java file that has BOTH a source pattern match AND a sink pattern match:
  1. Parse the file into method-level blocks (heuristic: look for lines matching
     `(public|private|protected|static|\s)*\s+\w+\s+\w+\s*\(` as method boundaries).
  2. Within each method block:
     a. Identify all source matches (from pattern_index, filtered to this file+method).
     b. Identify all sink matches (from pattern_index, filtered to this file+method).
     c. For each source match, extract the variable being assigned
        (heuristic: the LHS of the assignment on that line).
     d. For each sink match, extract the variables being passed as arguments
        (heuristic: content inside the parentheses of the method call).
     e. If a variable name from step (c) appears in the argument list of step (d):
        → Emit a TaintHint with confidence="high".
     f. If the source and sink are within 20 lines of each other in the same method,
        and no direct variable match is found:
        → Emit a TaintHint with confidence="medium" (proximity heuristic).
     g. If there are source matches and sink matches in the same method but no
        proximity or variable match:
        → Emit a TaintHint with confidence="low".
  3. Do NOT attempt cross-method or cross-class taint tracking. That is the agent's job.
```

**Steps:**
1. Group `pattern_index.matches` by file path.
2. For files with both source and sink matches, run the algorithm above.
3. Build the `by_class` grouping.
4. Write to `workspace/evidence/taint_hints.json`.
5. Return `TaintHintIndex`.

**Important:** This module's output is advisory. It will have false positives (proximity matches that aren't real flows) and false negatives (cross-method flows). The Phase 3 agent is told this explicitly and uses the hints as starting points, not conclusions.

---

## Module 16: Triage (`src/indexing/triage.py`)

### `async triage_components(surfaces: ExportedSurfaces, deeplinks: DeepLinkMap, pattern_index: PatternIndex, taint_hints: TaintHintIndex, jni_boundaries: JniBoundaryMap) -> TriageResult`

Ranks exported components by "attack surface richness" — a composite score indicating how much security-relevant material was found during indexing. Phase 3 uses this to allocate effort proportionally.

**TriageResult** (in `models.py`):
- `ranked_components: list[TriagedComponent]` — sorted by score descending
- `globals_score: float` — attack surface score for app-wide analysis
- `total_components: int`
- `estimated_analysis_budget: dict` — suggested tool-call budget per component

**TriagedComponent**:
- `component_name: str`
- `component_type: str`
- `score: float` — composite attack surface richness score
- `score_breakdown: dict` — individual factor scores
- `applicable_categories: list[str]` — which of the 8 analysis categories apply
- `estimated_tool_calls: int` — predicted Phase 3 tool calls for this component

**Scoring formula:**

```
score = (
    2.0 * (1 if has_deeplinks else 0)                     # Deep links are high-value
  + 3.0 * (1 if is_unprotected else 0)                    # No permission = attacker-reachable
  + 1.5 * min(sink_match_count / 10, 3.0)                 # More sinks = more to investigate
  + 2.0 * min(taint_hint_count / 5, 3.0)                  # Taint hints = likely real issues
  + 2.5 * (1 if has_js_interface else 0)                   # JS interface = critical surface
  + 1.0 * (1 if has_native_methods else 0)                 # JNI = potential memory safety
  + 1.0 * (1 if is_provider_with_openfile else 0)          # Provider file access = traversal risk
  + 0.5 * (1 if has_browsable_deeplink else 0)             # Browsable = browser-reachable
)
```

**Category applicability:**
- Deep Link Injection: component has entries in deeplinks.json
- Intent Extras: exported, not a deep link handler, has intent_extra_read pattern matches
- Content Provider: type is "provider"
- WebView Security: has webview-related pattern matches
- Credential Exposure: has secret-related pattern matches (applied to globals, not per-component)
- Crypto Weaknesses: has crypto-related pattern matches (applied to globals, not per-component)
- Broadcast/Service Abuse: type is "receiver" or "service"
- Miscellaneous: always applicable

**Budget estimation:**
```
estimated_tool_calls = 5 + (3 * len(applicable_categories)) + min(taint_hint_count, 10)
```
This is used by Phase 3 to set per-component timeouts and detect runaway analysis.

**Steps:**
1. For each exported component, compute the score using the formula above.
2. Determine applicable categories.
3. Estimate tool-call budget.
4. Sort by score descending.
5. Compute `globals_score` based on total secret/crypto pattern matches.
6. Write to `workspace/evidence/triage.json`.
7. Return `TriageResult`.

---

## Module 17: Bundle Builder (`src/indexing/bundle_builder.py`)

### `async build_bundles(workspace_dir: Path, extraction_result: ExtractionResult, code_slices: dict[str, ComponentCodeSlice], global_slice: GlobalCodeSlice, pattern_index: PatternIndex, taint_hints: TaintHintIndex, triage: TriageResult) -> list[EvidenceBundle]`

Assembles self-contained evidence bundles — one per exported component, plus one global bundle. Each bundle contains everything the Phase 3 agent needs to analyze that component without making filesystem calls.

**EvidenceBundle** (in `models.py`):
- `bundle_id: str` — `component_name` or `"globals"`
- `bundle_type: str` — "component" | "globals"
- `component_name: str | None`
- `component_type: str | None`
- `triage_score: float`
- `applicable_categories: list[str]`
- `estimated_tool_calls: int`
- `manifest_excerpt: dict` — only the ComponentData for this component (or full app_flags for globals)
- `deeplink_entries: list[dict]` — only deep links for this component
- `risk_flags: list[str]` — from ExportedComponent
- `source_code: list[SourceFile]` — primary + dependencies
- `pattern_matches: list[PatternMatch]` — only matches in this component's files
- `taint_hints: list[TaintHint]` — only hints for this component
- `jni_methods: list[JniMethod]` — only JNI methods declared in this component's class
- `library_context: list[dict]` — libraries used by this component (detected from imports in its source)
- `network_config_summary: dict | None` — relevant NSC info
- `app_context: dict` — package name, target SDK, debuggable, permissions (always included for context)

**Steps:**
1. For each triaged component:
   a. Extract the `ComponentData` from the manifest for this component.
   b. Filter `deeplinks.deeplinks` to entries for this component.
   c. Get the `ComponentCodeSlice` from `code_slices`.
   d. Filter `pattern_index.by_class` to matches in this component's class and its dependency classes.
   e. Filter `taint_hints.by_class` similarly.
   f. Filter `jni_boundaries.native_methods` to this component's class.
   g. Detect which libraries are used by scanning the source code for package prefixes from `KNOWN_LIBRARY_PACKAGES`.
   h. Build the `app_context` dict with always-needed info.
   i. Serialize and write to `workspace/evidence/bundles/<ComponentName>.bundle.json`.
2. Build the globals bundle:
   a. Include `global_slice` source files.
   b. Include all pattern matches from `secrets` and `crypto` categories.
   c. Include all taint hints for non-exported-component files.
   d. Include `libraries` fingerprint data.
   e. Include network config summary.
   f. Include manifest `app_flags` (debuggable, allowBackup, etc.).
   g. Write to `workspace/evidence/bundles/globals.bundle.json`.
3. Return the list of all bundles.

**Size guard:** If any single bundle exceeds 150KB of JSON, log a warning. If it exceeds 500KB, truncate the lowest-priority source files (dependency sources, lowest severity_hint pattern matches) until it fits. This prevents context window overflow in Phase 3.

---

## Module 18: Indexing Pipeline Runner (`src/indexing/runner.py`)

### `async run_indexing_pipeline(workspace_dir: str) -> IndexingResult`

**IndexingResult** (in `models.py`):
- `pattern_index: PatternIndex`
- `taint_hints: TaintHintIndex`
- `triage: TriageResult`
- `bundles: list[EvidenceBundle]`
- `total_bundles: int`
- `duration_seconds: float`
- `errors: list[str]`

**Execution order:**

```python
async def run_indexing_pipeline(workspace_dir: str) -> IndexingResult:
    start = time.monotonic()
    errors = []
    ws = Path(workspace_dir)

    # Load Phase 1 outputs
    manifest = load_manifest(ws)          # read manifest.json
    surfaces = load_surfaces(ws)          # read exported_components.json
    deeplinks = load_deeplinks(ws)        # read deeplinks.json
    libraries = load_libraries(ws)        # read libraries.json
    jni_boundaries = load_jni(ws)         # read jni_methods.json
    extraction_result = load_extraction_summary(ws)  # read static_analysis.json

    sources_dir = ws / "decompiled" / "sources"

    # Tier 1: Pattern scanning (independent, can be parallelized internally)
    pattern_index = await scan_all_patterns(sources_dir)

    # Tier 2: Taint hints (depends on pattern_index)
    taint_hints = await compute_taint_hints(sources_dir, pattern_index)

    # Tier 3: Code slicing (parallel across components)
    exported_names = [c.name for c in surfaces.components]
    slice_tasks = [
        slice_component(name, sources_dir, manifest)
        for name in exported_names
    ]
    code_slices_list = await asyncio.gather(*slice_tasks, return_exceptions=True)
    code_slices = {}
    for name, result in zip(exported_names, code_slices_list):
        if isinstance(result, Exception):
            errors.append(f"Code slicing failed for {name}: {result}")
        else:
            code_slices[name] = result

    global_slice = await slice_globals(sources_dir)

    # Tier 4: Triage (depends on pattern_index, taint_hints, surfaces, deeplinks, jni)
    triage = await triage_components(surfaces, deeplinks, pattern_index, taint_hints, jni_boundaries)

    # Tier 5: Bundle assembly (depends on everything above)
    bundles = await build_bundles(
        ws, extraction_result, code_slices, global_slice,
        pattern_index, taint_hints, triage,
    )

    duration = time.monotonic() - start

    # Update run.json
    run_json_path = ws / "logs" / "run.json"
    run_data = read_json(run_json_path)
    run_data["status"] = "indexing_complete"
    run_data["phases_completed"].append("indexing")
    run_data["indexing_duration_seconds"] = round(duration, 2)
    write_json(run_json_path, run_data)

    # Write timing details
    write_json(ws / "logs" / "phase2_timing.json", {
        "pattern_scan_files": pattern_index.total_files_scanned,
        "pattern_matches": pattern_index.total_matches,
        "taint_hints": taint_hints.total_hints,
        "bundles_created": len(bundles),
        "duration_seconds": round(duration, 2),
    })

    return IndexingResult(
        pattern_index=pattern_index,
        taint_hints=taint_hints,
        triage=triage,
        bundles=bundles,
        total_bundles=len(bundles),
        duration_seconds=round(duration, 2),
        errors=errors,
    )
```

**Error handling:**
- Pattern scanning failure → abort. Evidence assembly cannot proceed.
- Taint hints failure → log error, continue with empty hints. Bundles will lack taint data but are still usable.
- Individual code slice failure → log error, skip that component's bundle. The component will not be analyzed in Phase 3.
- Triage failure → log error, use a default flat ranking (all components get equal score).
- Bundle assembly failure → abort. Phase 3 has no input without bundles.

---

# PHASE 3: PER-COMPONENT AGENTIC ANALYSIS

Phase 3 uses an LLM agent. The key architectural difference from v1: instead of one monolithic agent loop analyzing the entire app, Phase 3 spawns **one analysis task per evidence bundle**. Each task is independent, parallelizable, and retryable.

---

## Module 19: Category Definitions (`src/analysis/categories.py`)

Define the 8 analysis categories as structured data, not embedded in prompts. Each category includes its name, description, the specific analysis steps, and what to look for.

```python
@dataclass
class AnalysisCategory:
    id: str                           # "deeplink_injection", "intent_extras", etc.
    name: str                         # Human-readable
    description: str                  # What this category covers
    applies_to: list[str]             # Component types: ["activity"], ["provider"], etc.
    analysis_steps: str               # Markdown-formatted instructions for the agent
    red_flags: list[str]              # Specific patterns/behaviors to flag
    false_positive_notes: str         # Common false positives to ignore

CATEGORIES: dict[str, AnalysisCategory] = {
    "deeplink_injection": AnalysisCategory(
        id="deeplink_injection",
        name="Deep Link Injection",
        description="Analysis of deep link URI handling for injection vulnerabilities",
        applies_to=["activity", "receiver", "service"],
        analysis_steps="""
1. For each deep link entry in the bundle's `deeplink_entries`:
   a. Read the handler's source code from `source_code`.
   b. Identify where the URI data is extracted (look for taint hints with source_type=intent_uri).
   c. Trace where the URI data flows. Check the `taint_hints` for high-confidence flows first.
   d. Specifically check if URI data reaches:
      - WebView.loadUrl() or evaluateJavascript() → XSS / arbitrary URL load
      - startActivity() with the URI in the new Intent → intent redirection
      - ContentResolver operations → content provider abuse
      - Runtime.exec() or ProcessBuilder → command injection
      - SQL queries → SQL injection
      - File operations → path traversal
      - SharedPreferences writes → preference manipulation
   e. Check for validation: scheme checks, host allowlists, try/catch around URI parsing.
   f. For http/https deep links: check if autoVerify is true in the bundle's deeplink data.
2. If the bundle includes dependency sources that handle the URI (e.g., a helper class that processes
   the deep link), read those files and trace the flow through them.
""",
        red_flags=[
            "URI data passed directly to loadUrl() without scheme validation",
            "URI query parameters used in SQL queries",
            "URI path segments used in file operations without canonicalization",
            "Intent created from URI data and used in startActivity",
            "No scheme/host validation before processing URI",
        ],
        false_positive_notes="""
- If the code validates the scheme against an explicit allowlist before use, this is mitigated.
- If the WebView has no JavaScript enabled and no JS interfaces, loadUrl with a data URI is lower risk.
- Market/store URIs (market://, play://) opened via startActivity are typically intentional.
""",
    ),
    "intent_extras": AnalysisCategory(
        id="intent_extras",
        name="Intent Injection via Extras",
        description="Analysis of exported components that read intent extras from untrusted callers",
        applies_to=["activity", "receiver", "service"],
        analysis_steps="""
1. Read the component's source code.
2. Look at pattern matches with sink_type=intent_extra_read.
3. For each extra read:
   a. What is the key name?
   b. Where does the value go? (Check taint hints for flows.)
   c. Is it used in startActivity (intent redirection), loadUrl (WebView injection),
      SQL, file paths, or displayed in UI (potential phishing)?
4. Check for type confusion: does it read an extra as one type but use it as another?
5. Check for missing null checks on extras used in sensitive operations.
""",
        red_flags=[
            "Extra value passed to startActivity/startService without validation",
            "Extra value used in loadUrl or evaluateJavascript",
            "Extra value concatenated into SQL query",
            "Extra value used as file path",
            "getParcelableExtra or getSerializableExtra with attacker-controlled class",
        ],
        false_positive_notes="""
- Extras used only for UI display (e.g., setting a title) are low risk unless the UI
  renders HTML/WebView content.
- Extras validated against an enum or constant set before use are mitigated.
""",
    ),
    "content_providers": AnalysisCategory(
        id="content_providers",
        name="Content Provider Vulnerabilities",
        description="Analysis of exported content providers for SQL injection, path traversal, and data leakage",
        applies_to=["provider"],
        analysis_steps="""
1. Read the provider's source code.
2. Check the query() method:
   a. Does it concatenate user input into SQL? (Look for rawQuery pattern matches.)
   b. Does it use parameterized queries (selectionArgs)?
   c. Is the selection itself user-controlled even with selectionArgs?
3. Check the openFile() method:
   a. Does it map URI paths to filesystem paths?
   b. Does it sanitize ".." sequences? (Look for canonicalPath/normalize pattern matches.)
   c. Does it restrict accessible files?
4. Check grantUriPermissions: can an attacker get URI permissions to unauthorized data?
5. Check for sensitive data storage (credentials, tokens, personal info).
""",
        red_flags=[
            "rawQuery with concatenated selection string",
            "openFile without path canonicalization",
            "grantUriPermissions=true with broad URI patterns",
            "No readPermission/writePermission on exported provider",
            "Sensitive data (passwords, tokens) stored in provider",
        ],
        false_positive_notes="""
- Providers that only serve static/public content (e.g., app icons) are low risk.
- Providers protected by signature-level permissions are not attacker-accessible.
""",
    ),
    "webview_security": AnalysisCategory(
        id="webview_security",
        name="WebView Security",
        description="Analysis of WebView configurations and URL handling",
        applies_to=["activity", "receiver", "service"],
        analysis_steps="""
1. Check pattern matches for webview_config category in this component's files.
2. For each WebView usage:
   a. Is JavaScript enabled? (setJavaScriptEnabled(true))
   b. Is addJavascriptInterface used? If so, read the interface class from dependency sources.
      List all @JavascriptInterface methods.
   c. What URL is loaded? Hardcoded, from intent, from server response?
   d. Is shouldOverrideUrlLoading implemented? Does it restrict navigation?
   e. Check file access settings (setAllowFileAccess, setAllowFileAccessFromFileURLs,
      setAllowUniversalAccessFromFileURLs).
3. Critical combination: WebView with JS enabled + URL from intent + JS interface = critical finding.
4. Critical combination: WebView reachable via deep link + addJavascriptInterface = critical finding.
""",
        red_flags=[
            "JavaScript enabled + URL loaded from intent/extras",
            "addJavascriptInterface on WebView reachable via deep link",
            "setAllowUniversalAccessFromFileURLs(true)",
            "No shouldOverrideUrlLoading restricting navigation",
            "loadUrl called with user-controlled string",
        ],
        false_positive_notes="""
- WebViews loading only hardcoded https URLs with shouldOverrideUrlLoading are lower risk.
- JS interfaces with no sensitive methods (e.g., only logging) are informational.
""",
    ),
    "credential_exposure": AnalysisCategory(
        id="credential_exposure",
        name="Credential and Secret Exposure",
        description="Detection of hardcoded secrets, API keys, and credentials",
        applies_to=["globals"],
        analysis_steps="""
1. Review all pattern matches from the 'secrets' category in the bundle.
2. For each match, read the surrounding code context:
   a. Is it a hardcoded string literal? → finding
   b. Is it populated from Keystore/EncryptedSharedPreferences? → not a finding
   c. Is it from regular SharedPreferences or config file? → possible finding
3. Check BuildConfig source for leaked build-time secrets.
4. Check for URLs containing authentication (http.*:.*@) or internal hostnames.
5. Check dex strings for patterns that survived obfuscation.
""",
        red_flags=[
            "Hardcoded API key string literal",
            "AWS access key (AKIA prefix)",
            "Google API key (AIza prefix)",
            "Private key material in source",
            "Basic/Bearer auth headers hardcoded",
            "Internal/staging hostnames in code",
        ],
        false_positive_notes="""
- Variables named 'API_KEY' that read from environment/config at runtime are not hardcoded.
- Test/example keys in comments are informational, not exploitable.
- Public API keys (e.g., Google Maps) that are designed to be in client code are low risk
  if properly restricted by referrer/package.
""",
    ),
    "crypto_weaknesses": AnalysisCategory(
        id="crypto_weaknesses",
        name="Cryptographic Weaknesses",
        description="Detection of insecure cryptographic implementations",
        applies_to=["globals"],
        analysis_steps="""
1. Review pattern matches from the 'crypto' category.
2. For Cipher.getInstance matches:
   a. Check the transformation string: ECB mode, NoPadding, DES, DESede, RC4.
3. For SecretKeySpec matches:
   a. Is the key material hardcoded or derived from a static value?
4. For IvParameterSpec matches:
   a. Is the IV static/hardcoded?
5. For TrustManager implementations:
   a. Read the class. If checkServerTrusted is empty or returns without throwing → finding.
6. For HostnameVerifier implementations:
   a. If verify always returns true → finding.
7. For MessageDigest matches:
   a. Is MD5 or SHA-1 used for security-sensitive operations (not just checksums)?
""",
        red_flags=[
            "ECB mode cipher",
            "Hardcoded encryption key",
            "Static IV for CBC/CTR",
            "Empty TrustManager (accepts all certificates)",
            "HostnameVerifier that always returns true",
            "DES or RC4 usage",
            "MD5 for password hashing or signature verification",
        ],
        false_positive_notes="""
- ECB mode for single-block encryption (e.g., encrypting a 16-byte key) is acceptable.
- MD5 used only for non-security checksums (file integrity, caching) is low risk.
- SHA-1 used in HMAC context is still acceptable (HMAC-SHA1 is not broken).
""",
    ),
    "broadcast_service_abuse": AnalysisCategory(
        id="broadcast_service_abuse",
        name="Broadcast and Service Abuse",
        description="Analysis of exported receivers and services for abuse vectors",
        applies_to=["receiver", "service"],
        analysis_steps="""
For receivers:
1. Read the source code.
2. What does onReceive do with the received Intent?
3. Does it start other components, modify state, write files, or send broadcasts?
4. Does it verify the caller (getCallingUid, getCallingPackage)?

For services:
1. Read the source code.
2. What does onStartCommand/onBind/onHandleIntent do?
3. Does it perform privileged operations based on intent data?
4. Is it a bound service? What methods does the Binder expose?
""",
        red_flags=[
            "Receiver that starts activities based on received intent data",
            "Receiver that writes files or modifies preferences from broadcast",
            "Service performing privileged operations without caller verification",
            "Bound service exposing sensitive methods via AIDL/Messenger",
            "No sender verification in onReceive",
        ],
        false_positive_notes="""
- Receivers for system broadcasts (BOOT_COMPLETED, CONNECTIVITY_CHANGE) that don't
  process untrusted extras are low risk.
- Services protected by signature permissions are not attacker-accessible.
""",
    ),
    "miscellaneous": AnalysisCategory(
        id="miscellaneous",
        name="Miscellaneous Security Issues",
        description="App-wide configuration and implementation issues",
        applies_to=["globals", "activity"],
        analysis_steps="""
1. Check android:debuggable="true" from manifest → finding.
2. Check android:allowBackup="true" without fullBackupContent restrictions → finding.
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
   b. Native methods callable from exported components → flag for manual review.
""",
        red_flags=[
            "android:debuggable=true in release build",
            "allowBackup=true without backup rules",
            "Mutable PendingIntent with empty base intent",
            "Task affinity attack surface (singleTask + custom affinity)",
            "Native methods accessible from exported components",
        ],
        false_positive_notes="""
- allowBackup=true with restrictive fullBackupContent rules is mitigated.
- PendingIntent.FLAG_IMMUTABLE makes pending intent hijacking not exploitable.
- Debuggable=true in debug builds is expected (check if this is a release APK).
""",
    ),
}
```

---

## Module 20: Component Analyst (`src/analysis/analyst.py`)

### `async analyze_component(bundle: EvidenceBundle, categories: dict[str, AnalysisCategory]) -> ComponentFindings`

Runs one LLM agent session analyzing a single evidence bundle against its applicable categories.

**ComponentFindings** (in `models.py`):
- `component_name: str`
- `bundle_type: str`
- `findings: list[Finding]`
- `categories_analyzed: list[str]`
- `categories_skipped: list[str]` — with reason
- `source_files_read: int`
- `supplemental_tool_calls: int`
- `duration_seconds: float`
- `agent_notes: str` — free-form notes from the agent about limitations or areas needing deeper review

**Finding** (in `models.py`):
- `id: str` — e.g., "FINDING-001" (local to this component, renumbered globally in Phase 4)
- `category: str`
- `title: str`
- `severity: str` — "critical" | "high" | "medium" | "low" | "informational"
- `confidence: str` — "high" | "medium" | "low"
- `component: str`
- `description: str`
- `evidence: FindingEvidence`
- `attack_vector: AttackVector`
- `exploitability: ExploitabilityScore` — NEW vs v1
- `remediation: str`
- `cwe: str`
- `related_components: list[str]` — components that may be part of a chain (Phase 4 resolves these)

**FindingEvidence**:
- `files_read: list[str]`
- `key_code_locations: list[str]`
- `taint_hint_used: bool` — whether this finding was informed by a taint hint
- `pattern_matches_used: list[str]` — which pattern types contributed

**AttackVector**:
- `entry_point: str`
- `payload_example: str`
- `delivery: str`
- `preconditions: list[str]`
- `impact: str`

**ExploitabilityScore** — NEW:
- `attack_complexity: str` — "low" | "medium" | "high" (how hard is the exploit to construct?)
- `privileges_required: str` — "none" | "low" | "high" (what access does the attacker need?)
- `user_interaction: str` — "none" | "required" (does the victim need to do something?)
- `scope_change: bool` — does the exploit affect resources beyond the vulnerable component?
- `requires_physical_access: bool`
- `requires_rooted_device: bool`
- `requires_debug_build: bool`

**Agent Setup:**

The agent is initialized with:
1. A system prompt (from `prompts/component_analysis_system.md`, documented below).
2. The serialized evidence bundle as the initial user message.
3. Access to exactly 3 supplemental MCP tools (see below).

**Supplemental MCP Tools for Phase 3:**

These tools exist for the rare case where the evidence bundle is insufficient. They should be used sparingly — fewer than 10% of component analyses should need them.

1. `read_additional_file(workspace_dir: str, relative_path: str) -> str`
   Read a source file not in the bundle. Path must be within `decompiled/sources/`. Truncated at 100KB.

2. `grep_additional(workspace_dir: str, pattern: str, file_glob: str = "*.java", max_results: int = 20) -> str`
   Search for a pattern not covered by the pre-indexed patterns. Returns structured matches.

3. `read_resource_file(workspace_dir: str, resource_path: str) -> str`
   Read an XML or other resource file from `decompiled/resources/`. Used for checking layout XMLs, string resources, etc.

**Agent Budget per Component:**
- Maximum supplemental tool calls: `bundle.estimated_tool_calls` (from triage, typically 5-20)
- Hard cap: 30 tool calls per component
- If the agent hits the budget, it must produce findings for what it has analyzed and note limitations.

**Steps:**
1. Deserialize the evidence bundle.
2. Build the system prompt with the applicable category definitions.
3. Serialize the bundle content as the initial user message.
4. Call the LLM with the MCP tools available.
5. Parse the agent's structured output into `ComponentFindings`.
6. Write to `workspace/findings/component/<ComponentName>.findings.json`.
7. Return `ComponentFindings`.

---

## Module 21: Analysis Runner (`src/analysis/runner.py`)

### `async run_analysis(workspace_dir: str, max_parallel: int = 5) -> AnalysisResult`

Orchestrates Phase 3 by running per-component agent sessions, optionally in parallel.

**AnalysisResult** (in `models.py`):
- `component_findings: list[ComponentFindings]`
- `total_findings: int`
- `components_analyzed: int`
- `components_failed: int`
- `failed_components: list[str]`
- `duration_seconds: float`

**Steps:**
1. Load `triage.json` to get the ranked component list and globals.
2. Load all evidence bundles from `workspace/evidence/bundles/`.
3. Create analysis tasks for each bundle.
4. Run tasks with `asyncio.Semaphore(max_parallel)` to limit concurrency:
   ```python
   semaphore = asyncio.Semaphore(max_parallel)

   async def analyze_with_limit(bundle):
       async with semaphore:
           try:
               return await analyze_component(bundle, CATEGORIES)
           except Exception as e:
               return ComponentFindingsError(bundle.bundle_id, str(e))

   results = await asyncio.gather(
       *[analyze_with_limit(b) for b in bundles],
       return_exceptions=True,
   )
   ```
5. Separate successful results from failures.
6. Log per-component stats to `workspace/logs/phase3_log.json`.
7. Update `run.json`.
8. Return `AnalysisResult`.

**Retry logic:**
- If a component analysis fails (exception, timeout, malformed output), retry once.
- If it fails again, mark it as failed and continue.
- Failed components are listed in the final report with a note that they were not analyzed.

---

## System Prompt for Phase 3 Agent (`prompts/component_analysis_system.md`)

```markdown
You are a senior Android security researcher analyzing a single component of an Android application.

You have been given a self-contained evidence bundle containing:
- The component's source code and its immediate dependencies
- Pre-computed pattern matches (dangerous sinks, user-input sources)
- Taint flow hints (source → sink connections with confidence levels)
- Manifest data for this component (exported status, permissions, intent filters)
- Deep link entries (if applicable)
- JNI method declarations (if applicable)
- App-wide context (package name, target SDK, permissions, debuggable status)

## Your Task

Analyze this component for security vulnerabilities using the applicable categories listed
in the bundle. For each finding, produce a structured JSON object (schema provided below).

## Rules

1. Start by reviewing the taint hints. High-confidence hints are your highest-priority leads.
   Medium-confidence hints are worth investigating. Low-confidence hints are background context.
2. For every category marked as applicable, perform the analysis steps described in the
   category definition below.
3. Only produce findings where you can point to specific code locations in the provided source.
4. NEVER fabricate file paths, method names, or code snippets not present in the bundle.
5. If the bundle's source code is insufficient to confirm or deny a vulnerability, use the
   supplemental tools (read_additional_file, grep_additional, read_resource_file) to get more
   context. But use these sparingly — most analyses should complete with the bundle alone.
6. Rate confidence honestly:
   - "high" = you can see the full source→sink flow with no validation in between
   - "medium" = you can see the source and sink but the flow is indirect or partially obscured
   - "low" = the pattern suggests a vulnerability but you cannot fully confirm the flow
7. Fill in the exploitability score honestly. A vulnerability requiring root + debug build + physical
   access is very different from one triggerable via a browser link.
8. If a category has no findings, note it in agent_notes — do NOT produce placeholder findings.
9. In the related_components field, list any component names you suspect may be part of a
   multi-step attack chain. Phase 4 will resolve these.

## Output Format

Produce your response as a JSON object matching the ComponentFindings schema:

{
  "component_name": "...",
  "findings": [ ... ],
  "categories_analyzed": ["deeplink_injection", ...],
  "categories_skipped": [],
  "source_files_read": 5,
  "supplemental_tool_calls": 0,
  "agent_notes": "..."
}

Each finding must match the Finding schema documented in the evidence bundle header.
```

---

# PHASE 4: CROSS-COMPONENT CORRELATION & REPORTING

Phase 4 takes all per-component findings and produces the final consolidated report. It has two parts: deterministic deduplication/chain detection, and an LLM pass for final severity calibration and narrative.

---

## Module 22: Deduplicator (`src/correlation/deduplicator.py`)

### `deduplicate_findings(all_findings: list[ComponentFindings]) -> DeduplicationResult`

Pure Python. No LLM. Merges findings that describe the same vulnerability accessed through different entry points.

**DeduplicationResult** (in `models.py`):
- `unique_findings: list[Finding]` — deduplicated, with merged evidence
- `duplicates_removed: int`
- `merge_log: list[dict]` — `[{kept: "FINDING-001", merged: ["FINDING-003"], reason: "same sink, same class"}]`

**Deduplication rules:**
1. Two findings are duplicates if they have the same `cwe`, the same `component`, and their `key_code_locations` overlap by more than 50%.
2. Two findings are near-duplicates if they have the same `cwe`, different components, but point to the same sink (same file, same line). This happens when the same vulnerable method is reachable from multiple entry points. Merge them into one finding with multiple entry points in the attack vector.
3. When merging, keep the finding with the higher severity/confidence. Merge the evidence lists.

---

## Module 23: Chain Detector (`src/correlation/chain_detector.py`)

### `detect_attack_chains(findings: list[Finding], manifest: ManifestData, surfaces: ExportedSurfaces) -> list[AttackChain]`

Pure Python, heuristic-based. Identifies multi-component attack chains.

**AttackChain** (in `models.py`):
- `chain_id: str`
- `title: str` — human-readable description
- `steps: list[ChainStep]`
- `overall_severity: str`
- `overall_confidence: str`
- `finding_ids: list[str]` — findings that make up this chain

**ChainStep**:
- `order: int`
- `component: str`
- `action: str` — what happens at this step
- `finding_id: str | None` — associated finding, if any

**Detection heuristics:**
1. **Intent Redirection Chains:** If Finding A reports that Component X's exported activity reads an extra and passes it to `startActivity`, AND Component Y is an internal activity with a WebView that loads URLs from intent extras → Chain: "External intent to X → X launches Y with attacker-controlled URL → XSS in Y's WebView."
2. **Deep Link → Sensitive Action Chains:** If a deep link handler (Finding A) constructs an Intent that targets another component (Finding B) that performs a privileged operation → Chain.
3. **Provider → File Access Chains:** If an exported provider (Finding A) has path traversal, and a separate finding (Finding B) identifies sensitive files stored by another component → Chain: "Provider traversal to read sensitive files."
4. **Broadcast → State Mutation Chains:** If an exported receiver (Finding A) modifies SharedPreferences based on broadcast data, and another component (Finding B) trusts those preferences for security decisions → Chain.

**Steps:**
1. Build a graph of component interactions from findings' `related_components` fields.
2. For each pair of related findings, check if they form a chain using the heuristics above.
3. Compute chain severity as the maximum severity of its constituent findings.
4. Write to `workspace/findings/final/attack_chains.json`.
5. Return the list of chains.

---

## Module 24: Report Builder and Correlation Agent (`src/correlation/runner.py`)

### `async run_correlation(workspace_dir: str) -> CorrelationResult`

**CorrelationResult** (in `models.py`):
- `final_findings: list[Finding]` — globally renumbered
- `attack_chains: list[AttackChain]`
- `summary: ReportSummary`
- `duration_seconds: float`

**ReportSummary**:
- `total_findings: int`
- `critical: int`
- `high: int`
- `medium: int`
- `low: int`
- `informational: int`
- `attack_chains: int`
- `categories_analyzed: list[str]`
- `components_analyzed: int`
- `components_failed: int`
- `source_files_read: int` — total across all Phase 3 agents
- `libraries_identified: int`
- `native_methods_found: int`
- `analysis_duration_total: float`

**Steps:**

```python
async def run_correlation(workspace_dir: str) -> CorrelationResult:
    start = time.monotonic()
    ws = Path(workspace_dir)

    # Load all Phase 3 outputs
    all_component_findings = load_all_component_findings(ws)

    # Step 1: Deterministic deduplication
    dedup_result = deduplicate_findings(all_component_findings)

    # Step 2: Deterministic chain detection
    manifest = load_manifest(ws)
    surfaces = load_surfaces(ws)
    chains = detect_attack_chains(dedup_result.unique_findings, manifest, surfaces)

    # Step 3: LLM severity calibration pass
    # A focused agent that reviews all findings + chains and adjusts severity
    # ratings with a global view. This is a single, bounded LLM call.
    calibrated_findings = await calibrate_severities(
        findings=dedup_result.unique_findings,
        chains=chains,
        manifest=manifest,
        surfaces=surfaces,
    )

    # Step 4: Global renumbering
    for i, finding in enumerate(calibrated_findings, 1):
        finding.id = f"FINDING-{i:03d}"

    # Step 5: Build summary
    summary = build_summary(calibrated_findings, chains, ws)

    # Step 6: Write final report
    report = {
        "summary": summary.to_dict(),
        "findings": [f.to_dict() for f in calibrated_findings],
        "attack_chains": [c.to_dict() for c in chains],
    }
    write_json(ws / "findings" / "final" / "vulnerability_report.json", report)

    duration = time.monotonic() - start

    # Update run.json
    run_json_path = ws / "logs" / "run.json"
    run_data = read_json(run_json_path)
    run_data["status"] = "complete"
    run_data["phases_completed"].append("correlation")
    run_data["correlation_duration_seconds"] = round(duration, 2)
    run_data["total_duration_seconds"] = round(
        run_data.get("extraction_duration_seconds", 0)
        + run_data.get("indexing_duration_seconds", 0)
        + run_data.get("analysis_duration_seconds", 0)
        + duration, 2
    )
    write_json(run_json_path, run_data)

    return CorrelationResult(
        final_findings=calibrated_findings,
        attack_chains=chains,
        summary=summary,
        duration_seconds=round(duration, 2),
    )
```

### `async calibrate_severities(findings, chains, manifest, surfaces) -> list[Finding]`

A focused LLM call (not a full agent loop) that reviews all findings with global context and may adjust severity ratings. This is NOT a free-form analysis — it receives structured data and returns structured adjustments.

**Prompt structure:**
```
You are reviewing the combined vulnerability findings for an Android application.
Your task: review severity and confidence ratings with global context.

Adjustments to make:
1. If a finding is part of an attack chain, its severity should reflect the chain's full impact.
2. If two findings together create a critical path (e.g., intent redirection + WebView XSS),
   the combined severity may be higher than either individual finding.
3. If the app is debuggable, all findings related to data access are elevated.
4. If a finding has low exploitability (requires root, physical access), its effective severity
   should be lowered even if the technical impact is high.

Respond ONLY with a JSON array of adjustments:
[{"finding_id": "...", "new_severity": "...", "new_confidence": "...", "reason": "..."}]
If no adjustments are needed, return an empty array.
```

---

## System Prompt for Phase 4 Calibration (`prompts/correlation_system.md`)

```markdown
You are a senior penetration tester performing final review of an automated vulnerability
assessment for an Android application.

You receive:
1. A list of deduplicated findings from individual component analyses.
2. Detected cross-component attack chains.
3. App-wide context (manifest flags, permissions, libraries, native code presence).

Your task is calibration, not discovery. You are NOT looking for new vulnerabilities.
You are reviewing severity and confidence with full app context.

## Calibration Rules

1. Chain amplification: If findings A and B form a chain where A enables B, and B's impact
   is high, the chain's overall severity should be critical if the entry point (A) is
   easily reachable (browsable deep link, no permissions required).

2. Exploitability dampening: A technically high-severity finding that requires root access,
   a debug build, or physical device access should be downgraded to medium or low in
   effective severity. Note the technical severity vs. effective severity distinction.

3. Debuggable amplification: If the app is debuggable, findings related to data storage,
   backup, and logging are elevated because a debuggable app allows attachment of debuggers
   and easier data extraction.

4. Permission context: If a finding targets a component protected by a signature-level
   permission, it is not exploitable by third-party apps. Downgrade unless the report
   explicitly notes a permission bypass.

5. Library context: If findings reference vulnerabilities in identified third-party libraries
   with known CVEs, cross-reference the detected version against affected versions.

Output ONLY a JSON array of severity adjustments. Do not produce prose.
```

---

# MCP SERVER DESIGN

The MCP servers are redesigned to match the separation of concerns.

---

## Orchestrator Server (`src/servers/orchestrator_server.py`)

Exposes the full pipeline as a set of high-level tools. This is what an external agent or UI would call.

```python
mcp = FastMCP("android_pentest_orchestrator")

@mcp.tool(name="run_full_analysis")
async def tool_full(apk_path: str, base_dir: str = "workspace", force: bool = False, max_parallel: int = 5) -> str:
    """Run the complete 4-phase analysis pipeline on an Android APK.
    Returns the final vulnerability report JSON."""
    # Phase 1
    extraction = await run_extraction_pipeline(apk_path, base_dir, force)
    # Phase 2
    indexing = await run_indexing_pipeline(str(extraction.workspace.workspace_dir))
    # Phase 3
    analysis = await run_analysis(str(extraction.workspace.workspace_dir), max_parallel)
    # Phase 4
    correlation = await run_correlation(str(extraction.workspace.workspace_dir))
    return json.dumps(correlation.summary.to_dict(), indent=2)

@mcp.tool(name="run_extraction")
async def tool_extract(apk_path: str, base_dir: str = "workspace", force: bool = False) -> str:
    """Run Phase 1 only: static extraction."""
    result = await run_extraction_pipeline(apk_path, base_dir, force)
    return json.dumps(result.to_summary_dict(), indent=2)

@mcp.tool(name="run_indexing")
async def tool_index(workspace_dir: str) -> str:
    """Run Phase 2 only: evidence assembly. Requires Phase 1 complete."""
    result = await run_indexing_pipeline(workspace_dir)
    return json.dumps({"bundles": result.total_bundles, "taint_hints": result.taint_hints.total_hints}, indent=2)

@mcp.tool(name="run_component_analysis")
async def tool_analyze(workspace_dir: str, max_parallel: int = 5) -> str:
    """Run Phase 3 only: per-component analysis. Requires Phase 2 complete."""
    result = await run_analysis(workspace_dir, max_parallel)
    return json.dumps({"findings": result.total_findings, "analyzed": result.components_analyzed}, indent=2)

@mcp.tool(name="run_correlation")
async def tool_correlate(workspace_dir: str) -> str:
    """Run Phase 4 only: correlation and reporting. Requires Phase 3 complete."""
    result = await run_correlation(workspace_dir)
    return json.dumps(result.summary.to_dict(), indent=2)

@mcp.tool(name="get_report")
async def tool_report(workspace_dir: str) -> str:
    """Read the final vulnerability report."""
    return read_json(Path(workspace_dir) / "findings" / "final" / "vulnerability_report.json")
```

## Analysis Server (`src/servers/analysis_server.py`)

Exposes supplemental tools for Phase 3 agents. These are the fallback tools when evidence bundles are insufficient.

```python
mcp = FastMCP("android_pentest_analysis")

@mcp.tool(name="read_additional_file")
async def tool_read_file(workspace_dir: str, relative_path: str) -> str:
    """Read a source file not included in the evidence bundle.
    Path must be relative to decompiled/sources/. Max 100KB."""
    ...

@mcp.tool(name="grep_additional")
async def tool_grep(workspace_dir: str, pattern: str, file_glob: str = "*.java", max_results: int = 20) -> str:
    """Search decompiled source for a pattern not covered by pre-indexed patterns.
    Returns structured matches with file, line, content, and 3 lines of context."""
    ...

@mcp.tool(name="read_resource_file")
async def tool_resource(workspace_dir: str, resource_path: str) -> str:
    """Read a resource file (XML layout, strings, etc.) from decompiled/resources/.
    Useful for checking UI layouts, string values, preference definitions."""
    ...
```

**Note:** The Phase 3 agent does NOT have access to `find_class_file`, `list_source_files`, `read_manifest_json`, `read_surfaces_json`, or `read_deeplinks_json`. All of that information is pre-assembled in the evidence bundle. This is intentional — it forces the deterministic Phase 2 to do the mechanical retrieval and prevents the agent from wasting budget on navigation.

---

# TESTING

Write tests for each module. The test structure mirrors the expanded module list.

## Extraction Tests (Phase 1)

### test_workspace.py
- Test workspace creation with a dummy APK
- Test duplicate detection (`force=False` should error)
- Test force overwrite (`force=True` should recreate)
- Test invalid APK path, non-.apk extension
- Verify all subdirectories including new ones (`fingerprints/`, `evidence/bundles/`, `findings/component/`, `findings/final/`)

### test_manifest.py
- Create a sample AndroidManifest.xml with:
  - 2 exported activities (one explicit, one implicit via intent filter)
  - 1 non-exported activity
  - 1 exported receiver
  - 1 exported provider with grantUriPermissions
  - Multiple intent filters with data elements and autoVerify
- Test implicit export resolution for target SDK < 31 and >= 31
- Test fully qualified name resolution
- Test provider authority parsing (single and semicolon-separated)
- Test namespace handling

### test_surfaces.py
- Correct count of exported vs non-exported
- Risk flags correctly computed
- Browsable detection
- Provider-specific flags

### test_deeplinks.py
- Cartesian product URI construction
- Edge cases: scheme only, scheme+host, scheme+host+path
- pathPrefix vs path vs pathPattern
- Risk note generation
- Deduplication

### test_library_fingerprint.py
- Create a mock source tree with known library package structures
- Verify correct library identification
- Test version detection from dex strings
- Test CVE cross-reference

### test_jni_boundary.py
- Create mock Java files with `native` method declarations
- Verify extraction of method signatures
- Test `System.loadLibrary` detection
- Test files with no native methods

## Indexing Tests (Phase 2)

### test_code_slicer.py
- Test single class resolution
- Test superclass extraction
- Test inner class detection
- Test 1-hop dependency resolution
- Test missing class handling

### test_pattern_scanner.py
- Create mock Java files with known patterns
- Verify all SINK_PATTERNS categories produce matches
- Verify context lines are included
- Test with file containing no matches

### test_taint_hints.py
- Create a mock Java file with clear source→sink flow
- Verify high-confidence hint when variable name matches
- Verify medium-confidence hint for proximity
- Verify no hints for files with only sources or only sinks

### test_triage.py
- Verify scoring formula produces expected ranking
- Test component with deep links + WebView + no permission scores highest
- Test component with no risk flags scores lowest
- Verify category applicability assignment

### test_bundle_builder.py
- Verify bundle contains correct manifest excerpt
- Verify deep link filtering to correct component
- Verify pattern match filtering
- Verify size guard truncation on oversized bundles

## Correlation Tests (Phase 4)

### test_deduplicator.py
- Test merging findings with same CWE and overlapping code locations
- Test near-duplicate merging (same sink, different components)
- Test that non-duplicates are preserved

### test_chain_detector.py
- Test intent redirection chain detection
- Test deep link → sensitive action chain
- Test that unrelated findings produce no chains

---

# SELF-REVIEW PROTOCOL

After implementing each phase, execute this review process before moving to the next phase.

## Phase 1 Review
Same as v1: run all tests, critique against correctness/robustness/completeness/performance criteria, fix all issues, re-run tests.

## Phase 2 Review

**Correctness:**
- Does the pattern scanner match all patterns in SINK_PATTERNS and SOURCE_PATTERNS?
- Does the code slicer correctly resolve superclasses and inner classes?
- Does the taint hint algorithm correctly identify variable name matches?
- Does the triage scoring formula produce sensible rankings?
- Does the bundle builder correctly filter data to each component?

**Robustness:**
- What happens if an exported component's source file is missing? (Should log error, skip, continue.)
- What happens if no patterns match in any file? (Should produce empty indices, not crash.)
- What happens if the source tree is very large (10,000+ files)? (Pattern scanning should complete in < 60 seconds.)
- What happens if a bundle exceeds the size guard? (Should truncate gracefully.)

**Completeness:**
- Are all 8 analysis categories represented in SINK_PATTERNS and SOURCE_PATTERNS?
- Does the code slicer handle Kotlin decompiled output (which jadx may produce)?
- Does the bundle builder include JNI methods?
- Does triage consider all risk dimensions?

## Phase 3 Review

**Correctness:**
- Does the agent prompt include all applicable category definitions?
- Does the agent correctly parse the evidence bundle?
- Does the output match the Finding schema?
- Are supplemental tool calls correctly bounded?

**Robustness:**
- What happens if the LLM produces malformed JSON? (Should retry once, then log error.)
- What happens if the LLM exceeds the tool-call budget? (Should stop and produce partial results.)
- What happens if all components fail? (Should produce an empty report with error notes.)

## Phase 4 Review

**Correctness:**
- Does deduplication correctly identify overlapping code locations?
- Do chain detection heuristics correctly identify the 4 chain types?
- Does severity calibration respect the rules (chain amplification, exploitability dampening)?

---

# INTEGRATION: FULL PIPELINE FLOW

```
1. User provides APK path
2. Phase 1: run_extraction_pipeline(apk_path)
   → Produces workspace with manifest, surfaces, deeplinks, library fingerprints, JNI boundaries
3. Phase 2: run_indexing_pipeline(workspace_dir)
   → Produces pattern index, taint hints, triage ranking, evidence bundles
4. Phase 3: run_analysis(workspace_dir, max_parallel=5)
   → Spawns per-component agent sessions, produces per-component findings
5. Phase 4: run_correlation(workspace_dir)
   → Deduplicates, detects chains, calibrates severity, produces final report
6. Final output: workspace/findings/final/vulnerability_report.json
```

Total expected runtime for a medium-complexity app (50 components, 2000 source files):
- Phase 1: 30-120 seconds (dominated by jadx decompilation)
- Phase 2: 10-60 seconds (pattern scanning + code slicing)
- Phase 3: 60-300 seconds (parallel agent sessions, bounded by LLM latency)
- Phase 4: 10-30 seconds (deduplication + one LLM call)
- **Total: 2-8 minutes**

---

# SUMMARY OF ALL TOOLS

## Phase 1 Pipeline (internal Python functions)
| Function | Module | Purpose |
|----------|--------|---------|
| `init_workspace` | workspace.py | Create workspace tree |
| `cleanup_workspace` | workspace.py | Reset workspace |
| `decompile_jadx` | decompile.py | Decompile APK to Java |
| `extract_dex_strings` | decompile.py | Raw string extraction |
| `extract_apk_meta` | apk_meta.py | APK metadata via aapt2 |
| `parse_manifest` | manifest.py | Full manifest parsing |
| `parse_network_security_config` | network_config.py | TLS config parsing |
| `scan_exported_surfaces` | surfaces.py | Exported component inventory |
| `scan_deeplinks` | deeplinks.py | Deep link enumeration |
| `fingerprint_libraries` | library_fingerprint.py | Third-party library ID |
| `extract_jni_boundaries` | jni_boundary.py | JNI native method extraction |
| `run_extraction_pipeline` | runner.py | Orchestrate all above |

## Phase 2 Pipeline (internal Python functions)
| Function | Module | Purpose |
|----------|--------|---------|
| `slice_component` | code_slicer.py | Extract source + 1-hop deps |
| `slice_globals` | code_slicer.py | Extract app-wide security files |
| `scan_all_patterns` | pattern_scanner.py | Run all grep patterns |
| `compute_taint_hints` | taint_hints.py | Lightweight taint tracking |
| `triage_components` | triage.py | Rank components by richness |
| `build_bundles` | bundle_builder.py | Assemble evidence bundles |
| `run_indexing_pipeline` | runner.py | Orchestrate all above |

## Phase 3 (LLM agent per component)
| Function | Module | Purpose |
|----------|--------|---------|
| `analyze_component` | analyst.py | Single-component analysis |
| `run_analysis` | runner.py | Orchestrate parallel agents |

## Phase 4 (deterministic + LLM calibration)
| Function | Module | Purpose |
|----------|--------|---------|
| `deduplicate_findings` | deduplicator.py | Merge duplicate findings |
| `detect_attack_chains` | chain_detector.py | Find multi-component chains |
| `calibrate_severities` | runner.py | LLM severity adjustment |
| `run_correlation` | runner.py | Orchestrate Phase 4 |

## MCP Servers
### Orchestrator Server (5 tools)
| Tool | Purpose |
|------|---------|
| `run_full_analysis` | Complete 4-phase pipeline |
| `run_extraction` | Phase 1 only |
| `run_indexing` | Phase 2 only |
| `run_component_analysis` | Phase 3 only |
| `run_correlation` | Phase 4 only |

### Analysis Server (3 supplemental tools for Phase 3)
| Tool | Purpose |
|------|---------|
| `read_additional_file` | Read source file not in bundle |
| `grep_additional` | Search for non-indexed pattern |
| `read_resource_file` | Read resource XML |
