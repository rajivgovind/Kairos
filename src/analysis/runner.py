"""Module 21: Phase 3 analysis runner — orchestrates per-component agent sessions."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import asdict
from pathlib import Path

from src.analysis.analyst import analyze_component
from src.analysis.categories import CATEGORIES
from src.models import (
    AnalysisResult,
    ComponentFindings,
    EvidenceBundle,
    PatternMatch,
    SourceFile,
    TaintHint,
    JniMethod,
)
from src.utils.helpers import read_json, write_json

logger = logging.getLogger(__name__)


def _load_bundle(bundle_path: Path) -> EvidenceBundle:
    """Load an evidence bundle from JSON."""
    data = read_json(bundle_path)

    source_code = [
        SourceFile(
            relative_path=sf["relative_path"],
            content=sf["content"],
            line_count=sf["line_count"],
            was_truncated=sf["was_truncated"],
            relationship=sf["relationship"],
        )
        for sf in data.get("source_code", [])
    ]

    pattern_matches = [
        PatternMatch(
            file_path=pm["file_path"],
            class_name=pm["class_name"],
            line_number=pm["line_number"],
            line_content=pm["line_content"],
            pattern_category=pm["pattern_category"],
            sink_or_source_type=pm["sink_or_source_type"],
            severity_hint=pm["severity_hint"],
            context_before=pm.get("context_before", []),
            context_after=pm.get("context_after", []),
        )
        for pm in data.get("pattern_matches", [])
    ]

    taint_hints = [
        TaintHint(
            class_name=th["class_name"],
            source_line=th["source_line"],
            source_type=th["source_type"],
            source_expression=th["source_expression"],
            sink_line=th["sink_line"],
            sink_type=th["sink_type"],
            sink_expression=th["sink_expression"],
            variable_chain=th.get("variable_chain", []),
            confidence=th["confidence"],
            method_name=th.get("method_name"),
        )
        for th in data.get("taint_hints", [])
    ]

    jni_methods = [
        JniMethod(
            declaring_class=jm["declaring_class"],
            method_name=jm["method_name"],
            signature_line=jm["signature_line"],
            loaded_library=jm.get("loaded_library"),
            is_in_exported_component=jm.get("is_in_exported_component", False),
            source_file=jm.get("source_file", ""),
        )
        for jm in data.get("jni_methods", [])
    ]

    return EvidenceBundle(
        bundle_id=data["bundle_id"],
        bundle_type=data["bundle_type"],
        component_name=data.get("component_name"),
        component_type=data.get("component_type"),
        triage_score=data.get("triage_score", 0.0),
        applicable_categories=data.get("applicable_categories", []),
        estimated_tool_calls=data.get("estimated_tool_calls", 10),
        manifest_excerpt=data.get("manifest_excerpt", {}),
        deeplink_entries=data.get("deeplink_entries", []),
        risk_flags=data.get("risk_flags", []),
        source_code=source_code,
        pattern_matches=pattern_matches,
        taint_hints=taint_hints,
        jni_methods=jni_methods,
        library_context=data.get("library_context", []),
        network_config_summary=data.get("network_config_summary"),
        app_context=data.get("app_context", {}),
    )


async def run_analysis(
    workspace_dir: str,
    max_parallel: int = 5,
    llm_call: callable | None = None,
) -> AnalysisResult:
    """Run Phase 3 per-component analysis.

    Args:
        workspace_dir: Path to the workspace directory.
        max_parallel: Maximum concurrent analysis sessions.
        llm_call: Optional async callable(system_prompt, user_message) -> str.
                  If None, uses rule-based fallback analysis.
    """
    start = time.monotonic()
    ws = Path(workspace_dir)
    bundles_dir = ws / "evidence" / "bundles"
    findings_dir = ws / "findings" / "component"
    findings_dir.mkdir(parents=True, exist_ok=True)

    # Load all bundles
    bundles: list[EvidenceBundle] = []
    if bundles_dir.exists():
        for bundle_file in sorted(bundles_dir.glob("*.bundle.json")):
            try:
                bundles.append(_load_bundle(bundle_file))
            except Exception as exc:
                logger.error("Failed to load bundle %s: %s", bundle_file, exc)

    # Run analysis
    semaphore = asyncio.Semaphore(max_parallel)
    all_results: list[ComponentFindings] = []
    failed: list[str] = []

    async def analyze_with_limit(bundle: EvidenceBundle) -> ComponentFindings | None:
        async with semaphore:
            try:
                result = await analyze_component(bundle, ws, llm_call)
                return result
            except Exception as exc:
                logger.error("Analysis failed for %s: %s", bundle.bundle_id, exc)
                # Retry once
                try:
                    result = await analyze_component(bundle, ws, llm_call)
                    return result
                except Exception as exc2:
                    logger.error("Retry failed for %s: %s", bundle.bundle_id, exc2)
                    return None

    tasks = [analyze_with_limit(b) for b in bundles]
    results = await asyncio.gather(*tasks)

    for bundle, result in zip(bundles, results):
        if result is None:
            failed.append(bundle.bundle_id)
        else:
            all_results.append(result)
            # Write findings
            safe_name = (result.component_name or "globals").replace(".", "_")
            write_json(
                findings_dir / f"{safe_name}.findings.json",
                asdict(result),
            )

    total_findings = sum(len(r.findings) for r in all_results)
    duration = round(time.monotonic() - start, 2)

    # Log stats
    write_json(ws / "logs" / "phase3_log.json", {
        "components_analyzed": len(all_results),
        "components_failed": len(failed),
        "failed_components": failed,
        "total_findings": total_findings,
        "duration_seconds": duration,
        "per_component": [
            {
                "name": r.component_name,
                "findings": len(r.findings),
                "duration": r.duration_seconds,
                "tool_calls": r.supplemental_tool_calls,
            }
            for r in all_results
        ],
    })

    # Update run.json
    run_json_path = ws / "logs" / "run.json"
    if run_json_path.exists():
        run_data = read_json(run_json_path)
        run_data["status"] = "analysis_complete"
        run_data.setdefault("phases_completed", []).append("analysis")
        run_data["analysis_duration_seconds"] = duration
        write_json(run_json_path, run_data)

    return AnalysisResult(
        component_findings=all_results,
        total_findings=total_findings,
        components_analyzed=len(all_results),
        components_failed=len(failed),
        failed_components=failed,
        duration_seconds=duration,
    )
