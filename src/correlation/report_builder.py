"""Report builder — assembles final report summary."""

from __future__ import annotations

from pathlib import Path

from src.models import AttackChain, Finding, ReportSummary
from src.utils.helpers import read_json


def build_summary(
    findings: list[Finding],
    chains: list[AttackChain],
    workspace_dir: Path,
) -> ReportSummary:
    """Build the final report summary from findings and chains."""
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for f in findings:
        key = f.severity if f.severity in severity_counts else "informational"
        severity_counts[key] += 1

    # Gather stats from workspace
    categories_analyzed: set[str] = set()
    source_files_read = 0
    components_analyzed = 0
    components_failed = 0

    phase3_log = workspace_dir / "logs" / "phase3_log.json"
    if phase3_log.exists():
        log_data = read_json(phase3_log)
        components_analyzed = log_data.get("components_analyzed", 0)
        components_failed = log_data.get("components_failed", 0)
        for pc in log_data.get("per_component", []):
            source_files_read += pc.get("source_files_read", 0)

    for f in findings:
        categories_analyzed.add(f.category)

    libraries_identified = 0
    native_methods = 0
    static_analysis = workspace_dir / "report" / "static_analysis.json"
    if static_analysis.exists():
        sa_data = read_json(static_analysis)
        libraries_identified = sa_data.get("identified_libraries", 0)
        native_methods = sa_data.get("native_methods", 0)

    # Total duration
    total_duration = 0.0
    run_json = workspace_dir / "logs" / "run.json"
    if run_json.exists():
        run_data = read_json(run_json)
        total_duration = (
            run_data.get("extraction_duration_seconds", 0)
            + run_data.get("indexing_duration_seconds", 0)
            + run_data.get("analysis_duration_seconds", 0)
        )

    return ReportSummary(
        total_findings=len(findings),
        critical=severity_counts["critical"],
        high=severity_counts["high"],
        medium=severity_counts["medium"],
        low=severity_counts["low"],
        informational=severity_counts["informational"],
        attack_chains=len(chains),
        categories_analyzed=sorted(categories_analyzed),
        components_analyzed=components_analyzed,
        components_failed=components_failed,
        source_files_read=source_files_read,
        libraries_identified=libraries_identified,
        native_methods_found=native_methods,
        analysis_duration_total=round(total_duration, 2),
    )
