# Kairos

**Autonomous Android Security Analysis Agent**

Kairos is a 4-phase autonomous Android APK penetration testing system that combines deterministic static analysis with LLM-driven vulnerability reasoning. It extracts, indexes, analyzes, and correlates security findings across an entire Android application — producing structured vulnerability reports with attack chains, exploitability scoring, and actionable remediation guidance.

## Architecture

Kairos separates **mechanical retrieval** from **security reasoning** across four isolated phases:

```
APK
 |
 v
Phase 1: Deterministic Static Extraction
 |  Decompile, parse manifest, enumerate surfaces, fingerprint libraries, extract JNI boundaries
 v
Phase 2: Deterministic Evidence Assembly
 |  Pattern scan (60+ sink/source patterns), taint hints, triage ranking, evidence bundles
 v
Phase 3: Per-Component Agentic Analysis
 |  Independent, parallelizable LLM analysis per component with scoped evidence bundles
 v
Phase 4: Cross-Component Correlation & Reporting
    Deduplication, attack chain detection, severity calibration, final report
```

### Design Principles

- **Separation of concerns** — Phases 1-2 are pure Python (no LLM). Phases 3-4 use LLM reasoning on pre-assembled evidence.
- **Failure isolation** — Each component is analyzed independently. A hallucination about `DeepLinkActivity` cannot corrupt the analysis of `PaymentProvider`.
- **Context minimization** — Evidence bundles are scoped per-component. The LLM sees only what it needs, dramatically improving analysis quality.
- **Parallelism at every tier** — Tool execution, pattern scanning, code slicing, and component analysis all run concurrently.

## What It Finds

| Category | Examples |
|----------|---------|
| **Deep Link Injection** | URI data passed to `loadUrl()`, `startActivity()`, SQL queries without validation |
| **Intent Extras Abuse** | Exported components reading extras into sensitive sinks |
| **Content Provider Vulns** | SQL injection via `rawQuery()`, path traversal in `openFile()` |
| **WebView Security** | `addJavascriptInterface` on exported components, `setAllowUniversalAccessFromFileURLs(true)` |
| **Credential Exposure** | Hardcoded API keys (AWS `AKIA*`, Google `AIza*`), private keys, auth headers |
| **Crypto Weaknesses** | ECB mode, hardcoded keys/IVs, empty `TrustManager`, permissive `HostnameVerifier` |
| **Broadcast/Service Abuse** | Exported receivers/services performing privileged ops without caller verification |
| **Attack Chains** | Multi-component chains: deep link → intent redirect → WebView XSS |

## Installation

```bash
# Requires Python 3.11+
pip install -e ".[dev]"
```

### External Tools Required

| Tool | Required | Purpose |
|------|----------|---------|
| [jadx](https://github.com/skylot/jadx) | Yes | APK decompilation |
| [aapt2](https://developer.android.com/tools/aapt2) | Yes | APK metadata extraction |
| adb | No | Future dynamic analysis |

## Usage

### Full Pipeline (Python)

```python
import asyncio
from src.extraction.runner import run_extraction_pipeline
from src.indexing.runner import run_indexing_pipeline
from src.analysis.runner import run_analysis
from src.correlation.runner import run_correlation

async def analyze(apk_path: str):
    # Phase 1: Static extraction
    extraction = await run_extraction_pipeline(apk_path)
    ws = str(extraction.workspace.workspace_dir)

    # Phase 2: Evidence assembly
    indexing = await run_indexing_pipeline(ws)

    # Phase 3: Per-component analysis (rule-based by default, LLM-ready)
    analysis = await run_analysis(ws)

    # Phase 4: Correlation & reporting
    result = await run_correlation(ws)

    print(f"Findings: {result.summary.total_findings}")
    print(f"Critical: {result.summary.critical}")
    print(f"Attack chains: {result.summary.attack_chains}")

asyncio.run(analyze("path/to/app.apk"))
```

### MCP Server

```bash
# Start the orchestrator server
python -m src.servers.orchestrator_server
```

Exposes tools: `run_full_analysis`, `run_extraction`, `run_indexing`, `run_component_analysis`, `run_correlation`, `get_report`.

### LLM-Powered Analysis

Phase 3 accepts an optional `llm_call` callback for LLM-driven analysis. Without it, Kairos uses deterministic rule-based analysis from taint hints and pattern matches.

```python
import anthropic

client = anthropic.Anthropic()

async def call_claude(system_prompt: str, user_message: str) -> str:
    response = client.messages.create(
        model="claude-sonnet-4-20250514",
        max_tokens=8192,
        system=system_prompt,
        messages=[{"role": "user", "content": user_message}],
    )
    return response.content[0].text

# Pass to analysis
analysis = await run_analysis(ws, llm_call=call_claude)
```

## Output

Final report at `workspace/<apk>/findings/final/vulnerability_report.json`:

```json
{
  "summary": {
    "total_findings": 12,
    "critical": 2,
    "high": 4,
    "medium": 3,
    "low": 2,
    "informational": 1,
    "attack_chains": 2
  },
  "findings": [...],
  "attack_chains": [...]
}
```

Each finding includes: severity, confidence, CWE, evidence with code locations, attack vector with payload examples, exploitability score (complexity, privileges required, user interaction, physical access), and remediation.

## Project Structure

```
src/
├── constants.py              # Patterns, permissions, known CVEs
├── models.py                 # 40+ dataclasses (single source of truth)
├── extraction/               # Phase 1: deterministic static extraction (12 modules)
├── indexing/                  # Phase 2: evidence assembly (6 modules)
├── analysis/                  # Phase 3: per-component analysis (3 modules)
├── correlation/               # Phase 4: correlation & reporting (4 modules)
├── servers/                   # MCP servers
└── utils/                     # Async I/O, subprocess, JSON helpers
tests/                         # 447 tests
prompts/                       # System prompts for Phase 3-4 LLM agents
```

## Testing

```bash
pytest tests/ -v
```

## License

MIT
