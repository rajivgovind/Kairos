"""Module 24: Phase 4 correlation runner — deduplication, chain detection, severity calibration."""

from __future__ import annotations

import json
import logging
import time
from dataclasses import asdict
from pathlib import Path

from src.correlation.chain_detector import detect_attack_chains
from src.correlation.deduplicator import deduplicate_findings
from src.correlation.report_builder import build_summary
from src.models import (
    AttackChain,
    ChainStep,
    ComponentFindings,
    CorrelationResult,
    ExportedComponent,
    ExportedSurfaces,
    Finding,
    FindingEvidence,
    AttackVector,
    ExploitabilityScore,
    IntentFilterData,
    ComponentData,
    ManifestData,
)
from src.utils.helpers import read_json, write_json

logger = logging.getLogger(__name__)


def _load_component_findings(ws: Path) -> list[ComponentFindings]:
    """Load all Phase 3 component findings from workspace."""
    findings_dir = ws / "findings" / "component"
    all_findings: list[ComponentFindings] = []

    if not findings_dir.exists():
        return all_findings

    for f_path in sorted(findings_dir.glob("*.findings.json")):
        try:
            data = read_json(f_path)
            findings = []
            for fd in data.get("findings", []):
                ev_data = fd.get("evidence", {})
                evidence = FindingEvidence(
                    files_read=ev_data.get("files_read", []),
                    key_code_locations=ev_data.get("key_code_locations", []),
                    taint_hint_used=ev_data.get("taint_hint_used", False),
                    pattern_matches_used=ev_data.get("pattern_matches_used", []),
                )
                av_data = fd.get("attack_vector", {})
                attack_vector = AttackVector(
                    entry_point=av_data.get("entry_point", ""),
                    payload_example=av_data.get("payload_example", ""),
                    delivery=av_data.get("delivery", ""),
                    preconditions=av_data.get("preconditions", []),
                    impact=av_data.get("impact", ""),
                )
                exp_data = fd.get("exploitability", {})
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
                    id=fd.get("id", ""),
                    category=fd.get("category", ""),
                    title=fd.get("title", ""),
                    severity=fd.get("severity", "informational"),
                    confidence=fd.get("confidence", "low"),
                    component=fd.get("component", ""),
                    description=fd.get("description", ""),
                    evidence=evidence,
                    attack_vector=attack_vector,
                    exploitability=exploitability,
                    remediation=fd.get("remediation", ""),
                    cwe=fd.get("cwe", ""),
                    related_components=fd.get("related_components", []),
                ))

            all_findings.append(ComponentFindings(
                component_name=data.get("component_name", ""),
                bundle_id=data.get("bundle_id", ""),
                findings=findings,
                categories_analyzed=data.get("categories_analyzed", []),
                categories_skipped=data.get("categories_skipped", []),
                source_files_read=data.get("source_files_read", 0),
                supplemental_tool_calls=data.get("supplemental_tool_calls", 0),
                duration_seconds=data.get("duration_seconds", 0.0),
                agent_notes=data.get("agent_notes", ""),
                errors=data.get("errors", []),
            ))
        except Exception as exc:
            logger.error("Failed to load findings from %s: %s", f_path, exc)

    return all_findings


def _load_manifest(ws: Path) -> ManifestData:
    """Load manifest for chain detection."""
    data = read_json(ws / "manifest" / "manifest.json")
    components = []
    for c in data.get("components", []):
        filters = []
        for f in c.get("intent_filters", []):
            filters.append(IntentFilterData(
                actions=f.get("actions", []),
                categories=f.get("categories", []),
                data_schemes=f.get("data_schemes", []),
                data_hosts=f.get("data_hosts", []),
                data_paths=f.get("data_paths", []),
                data_path_types=f.get("data_path_types", []),
                data_mime_types=f.get("data_mime_types", []),
                auto_verify=f.get("auto_verify", False),
            ))
        components.append(ComponentData(
            name=c["name"],
            short_name=c.get("short_name", c["name"]),
            type=c["type"],
            exported=c["exported"],
            exported_reason=c.get("exported_reason", "default"),
            permission=c.get("permission"),
            intent_filters=filters,
            launch_mode=c.get("launch_mode"),
            task_affinity=c.get("task_affinity"),
            authority=c.get("authority"),
            authorities=c.get("authorities", []),
            read_permission=c.get("read_permission"),
            write_permission=c.get("write_permission"),
            grant_uri_permissions=c.get("grant_uri_permissions", False),
            path_permissions=c.get("path_permissions", []),
        ))
    return ManifestData(
        package=data["package"],
        min_sdk=data["min_sdk"],
        target_sdk=data["target_sdk"],
        app_flags=data.get("app_flags", {}),
        permissions_used=data.get("permissions_used", []),
        permissions_declared=data.get("permissions_declared", []),
        dangerous_permissions=data.get("dangerous_permissions", []),
        components=components,
        raw_xml_path=Path(data.get("raw_xml_path", "")),
    )


def _load_surfaces(ws: Path) -> ExportedSurfaces:
    """Load surfaces for chain detection."""
    data = read_json(ws / "surfaces" / "exported_components.json")
    comps = []
    for c in data.get("components", []):
        comps.append(ExportedComponent(
            name=c["name"],
            type=c["type"],
            permission_required=c.get("permission_required"),
            is_browsable=c.get("is_browsable", False),
            accepts_all_actions=c.get("accepts_all_actions", False),
            accepted_actions=c.get("accepted_actions", []),
            accepted_schemes=c.get("accepted_schemes", []),
            accepted_mime_types=c.get("accepted_mime_types", []),
            risk_flags=c.get("risk_flags", []),
        ))
    return ExportedSurfaces(
        total_components=data.get("total_components", 0),
        exported_count=data.get("exported_count", 0),
        unprotected_count=data.get("unprotected_count", 0),
        components=comps,
    )


async def calibrate_severities(
    findings: list[Finding],
    chains: list[AttackChain],
    manifest: ManifestData,
    surfaces: ExportedSurfaces,
    llm_call: callable | None = None,
) -> list[Finding]:
    """Calibrate finding severities with global context.

    If llm_call is provided, uses LLM for calibration.
    Otherwise, applies deterministic rules.
    """
    is_debuggable = manifest.app_flags.get("debuggable", False)

    # Build chain finding IDs for chain amplification
    chain_finding_ids: set[str] = set()
    for chain in chains:
        chain_finding_ids.update(chain.finding_ids)

    for finding in findings:
        # Rule 1: Chain amplification
        if finding.id in chain_finding_ids and finding.severity not in ("critical",):
            if _severity_rank(finding.severity) < _severity_rank("high"):
                finding.severity = "high"

        # Rule 2: Exploitability dampening
        exp = finding.exploitability
        if exp.requires_rooted_device or (exp.requires_physical_access and exp.requires_debug_build):
            if _severity_rank(finding.severity) > _severity_rank("low"):
                finding.severity = _lower_severity(finding.severity)

        # Rule 3: Debuggable amplification
        if is_debuggable and finding.category in ("credential_exposure", "miscellaneous"):
            if _severity_rank(finding.severity) < _severity_rank("high"):
                finding.severity = _raise_severity(finding.severity)

    return findings


def _severity_rank(severity: str) -> int:
    return {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}.get(severity, 0)


def _lower_severity(severity: str) -> str:
    mapping = {"critical": "high", "high": "medium", "medium": "low", "low": "informational"}
    return mapping.get(severity, severity)


def _raise_severity(severity: str) -> str:
    mapping = {"informational": "low", "low": "medium", "medium": "high", "high": "critical"}
    return mapping.get(severity, severity)


async def run_correlation(
    workspace_dir: str,
    llm_call: callable | None = None,
) -> CorrelationResult:
    """Run Phase 4: deduplication, chain detection, severity calibration, reporting."""
    start = time.monotonic()
    ws = Path(workspace_dir)

    # Load Phase 3 outputs
    all_component_findings = _load_component_findings(ws)

    # Step 1: Deterministic deduplication
    dedup_result = deduplicate_findings(all_component_findings)

    # Step 2: Deterministic chain detection
    manifest = _load_manifest(ws)
    surfaces = _load_surfaces(ws)
    chains = detect_attack_chains(dedup_result.unique_findings, manifest, surfaces)

    # Step 3: Severity calibration
    calibrated = await calibrate_severities(
        dedup_result.unique_findings, chains, manifest, surfaces, llm_call,
    )

    # Step 4: Global renumbering
    for i, finding in enumerate(calibrated, 1):
        finding.id = f"FINDING-{i:03d}"

    # Step 5: Build summary
    summary = build_summary(calibrated, chains, ws)

    # Step 6: Write final report
    final_dir = ws / "findings" / "final"
    final_dir.mkdir(parents=True, exist_ok=True)

    report = {
        "summary": asdict(summary),
        "findings": [asdict(f) for f in calibrated],
        "attack_chains": [asdict(c) for c in chains],
        "deduplication": {
            "duplicates_removed": dedup_result.duplicates_removed,
            "merge_log": dedup_result.merge_log,
        },
    }
    write_json(final_dir / "vulnerability_report.json", report)
    write_json(final_dir / "attack_chains.json", [asdict(c) for c in chains])

    duration = round(time.monotonic() - start, 2)

    # Update run.json
    run_json_path = ws / "logs" / "run.json"
    if run_json_path.exists():
        run_data = read_json(run_json_path)
        run_data["status"] = "complete"
        run_data.setdefault("phases_completed", []).append("correlation")
        run_data["correlation_duration_seconds"] = duration
        run_data["total_duration_seconds"] = round(
            run_data.get("extraction_duration_seconds", 0)
            + run_data.get("indexing_duration_seconds", 0)
            + run_data.get("analysis_duration_seconds", 0)
            + duration,
            2,
        )
        write_json(run_json_path, run_data)

    # Write phase4 log
    write_json(ws / "logs" / "phase4_log.json", {
        "findings_before_dedup": len(dedup_result.unique_findings) + dedup_result.duplicates_removed,
        "findings_after_dedup": len(dedup_result.unique_findings),
        "attack_chains": len(chains),
        "duration_seconds": duration,
    })

    return CorrelationResult(
        final_findings=calibrated,
        attack_chains=chains,
        summary=summary,
        duration_seconds=duration,
    )
