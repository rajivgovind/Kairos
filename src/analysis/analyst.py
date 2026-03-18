"""Module 20: Component analyst — runs LLM analysis on a single evidence bundle."""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import asdict
from pathlib import Path

from src.analysis.categories import CATEGORIES
from src.models import (
    AttackVector,
    ComponentFindings,
    EvidenceBundle,
    ExploitabilityScore,
    Finding,
    FindingEvidence,
)
from src.utils.helpers import read_file_text

logger = logging.getLogger(__name__)

_HARD_CAP_TOOL_CALLS = 30


def _build_system_prompt(applicable_categories: list[str]) -> str:
    """Build the system prompt with applicable category definitions."""
    cats_text = []
    for cat_id in applicable_categories:
        cat = CATEGORIES.get(cat_id)
        if not cat:
            continue
        cats_text.append(f"""### {cat.name} ({cat.id})
{cat.description}

**Analysis Steps:**
{cat.analysis_steps}

**Red Flags:**
{chr(10).join('- ' + rf for rf in cat.red_flags)}

**False Positive Notes:**
{cat.false_positive_notes}
""")

    return f"""You are a senior Android security researcher analyzing a single component of an Android application.

You have been given a self-contained evidence bundle containing:
- The component's source code and its immediate dependencies
- Pre-computed pattern matches (dangerous sinks, user-input sources)
- Taint flow hints (source -> sink connections with confidence levels)
- Manifest data for this component (exported status, permissions, intent filters)
- Deep link entries (if applicable)
- JNI method declarations (if applicable)
- App-wide context (package name, target SDK, permissions, debuggable status)

## Your Task

Analyze this component for security vulnerabilities using the applicable categories listed below.
For each finding, produce a structured JSON object matching the Finding schema.

## Rules

1. Start by reviewing the taint hints. High-confidence hints are your highest-priority leads.
2. For every category marked as applicable, perform the analysis steps described below.
3. Only produce findings where you can point to specific code locations in the provided source.
4. NEVER fabricate file paths, method names, or code snippets not present in the bundle.
5. Rate confidence honestly:
   - "high" = you can see the full source->sink flow with no validation in between
   - "medium" = you can see the source and sink but the flow is indirect or partially obscured
   - "low" = the pattern suggests a vulnerability but you cannot fully confirm the flow
6. Fill in the exploitability score honestly.
7. If a category has no findings, note it in agent_notes. Do NOT produce placeholder findings.
8. In the related_components field, list any component names you suspect may be part of a
   multi-step attack chain.

## Applicable Categories

{chr(10).join(cats_text)}

## Output Format

Produce your response as a JSON object:
{{
  "component_name": "...",
  "findings": [
    {{
      "id": "FINDING-001",
      "category": "...",
      "title": "...",
      "severity": "critical|high|medium|low|informational",
      "confidence": "high|medium|low",
      "component": "...",
      "description": "...",
      "evidence": {{
        "files_read": [...],
        "key_code_locations": [...],
        "taint_hint_used": false,
        "pattern_matches_used": [...]
      }},
      "attack_vector": {{
        "entry_point": "...",
        "payload_example": "...",
        "delivery": "...",
        "preconditions": [...],
        "impact": "..."
      }},
      "exploitability": {{
        "attack_complexity": "low|medium|high",
        "privileges_required": "none|low|high",
        "user_interaction": "none|required",
        "scope_change": false,
        "requires_physical_access": false,
        "requires_rooted_device": false,
        "requires_debug_build": false
      }},
      "remediation": "...",
      "cwe": "CWE-XXX",
      "related_components": [...]
    }}
  ],
  "categories_analyzed": [...],
  "categories_skipped": [],
  "source_files_read": 0,
  "supplemental_tool_calls": 0,
  "agent_notes": "..."
}}

Respond ONLY with valid JSON. No markdown fences, no prose before or after."""


def _build_user_message(bundle: EvidenceBundle) -> str:
    """Serialize bundle into a structured user message for the LLM."""
    bundle_dict = asdict(bundle)
    # Truncate source code content for context window management
    for sf in bundle_dict.get("source_code", []):
        if len(sf.get("content", "")) > 50000:
            sf["content"] = sf["content"][:50000] + "\n... [TRUNCATED]"
    return json.dumps(bundle_dict, indent=2, default=str)


def _parse_findings_response(response_text: str, bundle: EvidenceBundle) -> ComponentFindings:
    """Parse the LLM's JSON response into ComponentFindings."""
    # Strip markdown fences if present
    text = response_text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```\w*\n?", "", text)
        text = re.sub(r"\n?```$", "", text)

    data = json.loads(text)

    findings: list[Finding] = []
    for f in data.get("findings", []):
        evidence_data = f.get("evidence", {})
        evidence = FindingEvidence(
            files_read=evidence_data.get("files_read", []),
            key_code_locations=evidence_data.get("key_code_locations", []),
            taint_hint_used=evidence_data.get("taint_hint_used", False),
            pattern_matches_used=evidence_data.get("pattern_matches_used", []),
        )

        av_data = f.get("attack_vector", {})
        attack_vector = AttackVector(
            entry_point=av_data.get("entry_point", ""),
            payload_example=av_data.get("payload_example", ""),
            delivery=av_data.get("delivery", ""),
            preconditions=av_data.get("preconditions", []),
            impact=av_data.get("impact", ""),
        )

        exp_data = f.get("exploitability", {})
        exploitability = ExploitabilityScore(
            attack_complexity=exp_data.get("attack_complexity", "medium"),
            privileges_required=exp_data.get("privileges_required", "none"),
            user_interaction=exp_data.get("user_interaction", "none"),
            scope_change=exp_data.get("scope_change", False),
            requires_physical_access=exp_data.get("requires_physical_access", False),
            requires_rooted_device=exp_data.get("requires_rooted_device", False),
            requires_debug_build=exp_data.get("requires_debug_build", False),
        )

        findings.append(Finding(
            id=f.get("id", "FINDING-000"),
            category=f.get("category", ""),
            title=f.get("title", ""),
            severity=f.get("severity", "informational"),
            confidence=f.get("confidence", "low"),
            component=f.get("component", bundle.component_name or "globals"),
            description=f.get("description", ""),
            evidence=evidence,
            attack_vector=attack_vector,
            exploitability=exploitability,
            remediation=f.get("remediation", ""),
            cwe=f.get("cwe", ""),
            related_components=f.get("related_components", []),
        ))

    return ComponentFindings(
        component_name=data.get("component_name", bundle.component_name or "globals"),
        bundle_id=bundle.bundle_id,
        findings=findings,
        categories_analyzed=data.get("categories_analyzed", bundle.applicable_categories),
        categories_skipped=data.get("categories_skipped", []),
        source_files_read=data.get("source_files_read", 0),
        supplemental_tool_calls=data.get("supplemental_tool_calls", 0),
        duration_seconds=0.0,
        agent_notes=data.get("agent_notes", ""),
    )


async def analyze_component(
    bundle: EvidenceBundle,
    workspace_dir: Path | None = None,
    llm_call: callable | None = None,
) -> ComponentFindings:
    """Analyze a single evidence bundle using an LLM.

    Args:
        bundle: The evidence bundle to analyze.
        workspace_dir: Path to workspace (for supplemental tools).
        llm_call: Async callable(system_prompt, user_message) -> str.
                  If None, performs rule-based analysis as fallback.
    """
    start = time.monotonic()

    system_prompt = _build_system_prompt(bundle.applicable_categories)
    user_message = _build_user_message(bundle)

    if llm_call is not None:
        try:
            response = await llm_call(system_prompt, user_message)
            result = _parse_findings_response(response, bundle)
            result.duration_seconds = round(time.monotonic() - start, 2)
            return result
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            logger.warning("LLM response parse failed for %s, retrying: %s", bundle.bundle_id, exc)
            # Retry once
            try:
                response = await llm_call(system_prompt, user_message)
                result = _parse_findings_response(response, bundle)
                result.duration_seconds = round(time.monotonic() - start, 2)
                return result
            except Exception as exc2:
                logger.error("LLM retry failed for %s: %s", bundle.bundle_id, exc2)
                return ComponentFindings(
                    component_name=bundle.component_name or "globals",
                    bundle_id=bundle.bundle_id,
                    findings=[],
                    categories_analyzed=[],
                    categories_skipped=bundle.applicable_categories,
                    source_files_read=0,
                    supplemental_tool_calls=0,
                    duration_seconds=round(time.monotonic() - start, 2),
                    agent_notes=f"Analysis failed: {exc2}",
                    errors=[str(exc2)],
                )
    else:
        # Rule-based fallback: generate findings from pattern matches and taint hints
        result = _rule_based_analysis(bundle)
        result.duration_seconds = round(time.monotonic() - start, 2)
        return result


def _rule_based_analysis(bundle: EvidenceBundle) -> ComponentFindings:
    """Generate findings from pattern matches and taint hints without LLM."""
    findings: list[Finding] = []
    finding_counter = 0

    component = bundle.component_name or "globals"

    # Generate findings from high-confidence taint hints
    for hint in bundle.taint_hints:
        if hint.confidence == "high":
            finding_counter += 1
            severity = "high"
            # Map sink type to severity
            if hint.sink_type in ("runtime_exec", "process_builder", "js_interface", "universal_file_access"):
                severity = "critical"
            elif hint.sink_type in ("webview_url_load", "raw_sql", "exec_sql"):
                severity = "high"
            elif hint.sink_type in ("activity_launch", "file_write", "file_read"):
                severity = "medium"

            findings.append(Finding(
                id=f"FINDING-{finding_counter:03d}",
                category=_infer_category(hint.sink_type),
                title=f"Tainted data flow: {hint.source_type} -> {hint.sink_type}",
                severity=severity,
                confidence="high",
                component=component,
                description=(
                    f"User-controlled data from {hint.source_type} (line {hint.source_line}) "
                    f"flows to dangerous sink {hint.sink_type} (line {hint.sink_line}) "
                    f"in method {hint.method_name or 'unknown'}. "
                    f"Variable chain: {' -> '.join(hint.variable_chain) if hint.variable_chain else 'direct'}."
                ),
                evidence=FindingEvidence(
                    files_read=[],
                    key_code_locations=[f"line {hint.source_line}", f"line {hint.sink_line}"],
                    taint_hint_used=True,
                    pattern_matches_used=[hint.source_type, hint.sink_type],
                ),
                attack_vector=AttackVector(
                    entry_point=component,
                    payload_example="",
                    delivery="intent" if "intent" in hint.source_type else "uri",
                    preconditions=["Component must be exported/reachable"],
                    impact=f"Potential {hint.sink_type} exploitation",
                ),
                exploitability=ExploitabilityScore(
                    attack_complexity="low",
                    privileges_required="none",
                    user_interaction="none",
                    scope_change=False,
                    requires_physical_access=False,
                    requires_rooted_device=False,
                    requires_debug_build=False,
                ),
                remediation=f"Validate and sanitize data before passing to {hint.sink_type}.",
                cwe=_infer_cwe(hint.sink_type),
                related_components=[],
            ))

    # Generate findings from critical/high severity pattern matches (no taint hint)
    seen_sinks: set[tuple[str, int]] = set()
    for pm in bundle.pattern_matches:
        if pm.severity_hint in ("critical", "high"):
            key = (pm.file_path, pm.line_number)
            if key in seen_sinks:
                continue
            seen_sinks.add(key)

            # Skip if already covered by a taint hint finding
            already_covered = any(
                h.sink_line == pm.line_number and h.confidence == "high"
                for h in bundle.taint_hints
            )
            if already_covered:
                continue

            finding_counter += 1
            findings.append(Finding(
                id=f"FINDING-{finding_counter:03d}",
                category=_infer_category(pm.sink_or_source_type),
                title=f"Dangerous pattern: {pm.sink_or_source_type}",
                severity=pm.severity_hint,
                confidence="low",
                component=component,
                description=(
                    f"Pattern match for {pm.sink_or_source_type} at "
                    f"{pm.file_path}:{pm.line_number}: {pm.line_content}"
                ),
                evidence=FindingEvidence(
                    files_read=[pm.file_path],
                    key_code_locations=[f"{pm.file_path}:{pm.line_number}"],
                    taint_hint_used=False,
                    pattern_matches_used=[pm.sink_or_source_type],
                ),
                attack_vector=AttackVector(
                    entry_point=component,
                    payload_example="",
                    delivery="varies",
                    preconditions=["Requires further analysis to confirm exploitability"],
                    impact=f"Potential {pm.sink_or_source_type} vulnerability",
                ),
                exploitability=ExploitabilityScore(
                    attack_complexity="medium",
                    privileges_required="none",
                    user_interaction="none",
                    scope_change=False,
                    requires_physical_access=False,
                    requires_rooted_device=False,
                    requires_debug_build=False,
                ),
                remediation=f"Review {pm.sink_or_source_type} usage for security implications.",
                cwe=_infer_cwe(pm.sink_or_source_type),
                related_components=[],
            ))

    # App-wide findings for globals bundle
    if bundle.bundle_type == "globals":
        ctx = bundle.app_context
        if ctx.get("debuggable"):
            finding_counter += 1
            findings.append(Finding(
                id=f"FINDING-{finding_counter:03d}",
                category="miscellaneous",
                title="Application is debuggable",
                severity="high",
                confidence="high",
                component="globals",
                description="android:debuggable is set to true, allowing debugger attachment and data extraction.",
                evidence=FindingEvidence(
                    files_read=[], key_code_locations=["AndroidManifest.xml"],
                    taint_hint_used=False, pattern_matches_used=[],
                ),
                attack_vector=AttackVector(
                    entry_point="ADB", payload_example="adb shell run-as <package>",
                    delivery="physical/adb", preconditions=["USB debugging enabled"],
                    impact="Full application data access",
                ),
                exploitability=ExploitabilityScore(
                    attack_complexity="low", privileges_required="none",
                    user_interaction="none", scope_change=False,
                    requires_physical_access=True, requires_rooted_device=False,
                    requires_debug_build=True,
                ),
                remediation="Remove android:debuggable=true from release builds.",
                cwe="CWE-489",
                related_components=[],
            ))

        if ctx.get("allow_backup"):
            finding_counter += 1
            findings.append(Finding(
                id=f"FINDING-{finding_counter:03d}",
                category="miscellaneous",
                title="Application allows backup",
                severity="medium",
                confidence="high",
                component="globals",
                description="android:allowBackup is true, allowing data extraction via adb backup.",
                evidence=FindingEvidence(
                    files_read=[], key_code_locations=["AndroidManifest.xml"],
                    taint_hint_used=False, pattern_matches_used=[],
                ),
                attack_vector=AttackVector(
                    entry_point="ADB", payload_example="adb backup <package>",
                    delivery="physical/adb", preconditions=["Physical access to device"],
                    impact="Application data extraction",
                ),
                exploitability=ExploitabilityScore(
                    attack_complexity="low", privileges_required="none",
                    user_interaction="required", scope_change=False,
                    requires_physical_access=True, requires_rooted_device=False,
                    requires_debug_build=False,
                ),
                remediation="Set android:allowBackup=false or configure fullBackupContent rules.",
                cwe="CWE-530",
                related_components=[],
            ))

    return ComponentFindings(
        component_name=component,
        bundle_id=bundle.bundle_id,
        findings=findings,
        categories_analyzed=bundle.applicable_categories,
        categories_skipped=[],
        source_files_read=len(bundle.source_code),
        supplemental_tool_calls=0,
        duration_seconds=0.0,
        agent_notes="Rule-based analysis (no LLM). High-confidence taint hints and critical patterns reported.",
    )


def _infer_category(sink_type: str) -> str:
    """Infer analysis category from a sink/source type."""
    mapping = {
        "webview_url_load": "webview_security",
        "webview_data_load": "webview_security",
        "webview_js_eval": "webview_security",
        "js_enabled": "webview_security",
        "js_interface": "webview_security",
        "file_access": "webview_security",
        "file_url_access": "webview_security",
        "universal_file_access": "webview_security",
        "intent_uri_read": "deeplink_injection",
        "intent_uri_string": "deeplink_injection",
        "intent_extra_read": "intent_extras",
        "uri_query_param": "deeplink_injection",
        "activity_launch": "intent_extras",
        "broadcast_send": "broadcast_service_abuse",
        "service_start": "broadcast_service_abuse",
        "raw_sql": "content_providers",
        "exec_sql": "content_providers",
        "runtime_exec": "miscellaneous",
        "process_builder": "miscellaneous",
        "cipher_init": "crypto_weaknesses",
        "secret_key": "crypto_weaknesses",
        "trust_manager": "crypto_weaknesses",
        "hostname_verifier": "crypto_weaknesses",
        "api_key": "credential_exposure",
        "secret": "credential_exposure",
        "password": "credential_exposure",
        "aws_key": "credential_exposure",
        "google_api_key": "credential_exposure",
        "private_key": "credential_exposure",
        "provider_open_file": "content_providers",
        "content_query": "content_providers",
    }
    return mapping.get(sink_type, "miscellaneous")


def _infer_cwe(sink_type: str) -> str:
    """Infer CWE from a sink type."""
    mapping = {
        "webview_url_load": "CWE-79",
        "webview_js_eval": "CWE-79",
        "js_interface": "CWE-749",
        "universal_file_access": "CWE-200",
        "raw_sql": "CWE-89",
        "exec_sql": "CWE-89",
        "runtime_exec": "CWE-78",
        "process_builder": "CWE-78",
        "provider_open_file": "CWE-22",
        "api_key": "CWE-798",
        "secret": "CWE-798",
        "password": "CWE-798",
        "aws_key": "CWE-798",
        "private_key": "CWE-798",
        "cipher_init": "CWE-327",
        "trust_manager": "CWE-295",
        "hostname_verifier": "CWE-295",
        "activity_launch": "CWE-926",
        "intent_extra_read": "CWE-926",
        "sensitive_log": "CWE-532",
    }
    return mapping.get(sink_type, "CWE-200")
