"""MCP server: full pipeline orchestration."""

from __future__ import annotations

import json
from dataclasses import asdict

from mcp.server.fastmcp import FastMCP

from src.analysis.runner import run_analysis
from src.correlation.runner import run_correlation
from src.extraction.runner import run_extraction_pipeline
from src.indexing.runner import run_indexing_pipeline
from src.utils.helpers import read_json

mcp = FastMCP("android_pentest_orchestrator")


@mcp.tool(name="run_full_analysis")
async def tool_full(
    apk_path: str,
    base_dir: str = "workspace",
    force: bool = False,
    max_parallel: int = 5,
) -> str:
    """Run the complete 4-phase analysis pipeline on an Android APK.
    Returns the final vulnerability report summary JSON."""
    # Phase 1
    extraction = await run_extraction_pipeline(apk_path, base_dir, force)
    ws = str(extraction.workspace.workspace_dir)
    # Phase 2
    await run_indexing_pipeline(ws)
    # Phase 3
    await run_analysis(ws, max_parallel)
    # Phase 4
    correlation = await run_correlation(ws)
    return json.dumps(asdict(correlation.summary), indent=2)


@mcp.tool(name="run_extraction")
async def tool_extract(
    apk_path: str,
    base_dir: str = "workspace",
    force: bool = False,
) -> str:
    """Run Phase 1 only: static extraction."""
    result = await run_extraction_pipeline(apk_path, base_dir, force)
    return json.dumps({
        "workspace_dir": str(result.workspace.workspace_dir),
        "package": result.manifest.package,
        "exported_components": result.surfaces.exported_count,
        "deeplinks": result.deeplinks.total_deeplinks,
        "libraries": result.libraries.total_identified,
        "errors": result.errors,
    }, indent=2)


@mcp.tool(name="run_indexing")
async def tool_index(workspace_dir: str) -> str:
    """Run Phase 2 only: evidence assembly. Requires Phase 1 complete."""
    result = await run_indexing_pipeline(workspace_dir)
    return json.dumps({
        "bundles": result.total_bundles,
        "pattern_matches": result.pattern_index.total_matches,
        "taint_hints": result.taint_hints.total_hints,
        "errors": result.errors,
    }, indent=2)


@mcp.tool(name="run_component_analysis")
async def tool_analyze(workspace_dir: str, max_parallel: int = 5) -> str:
    """Run Phase 3 only: per-component analysis. Requires Phase 2 complete."""
    result = await run_analysis(workspace_dir, max_parallel)
    return json.dumps({
        "findings": result.total_findings,
        "analyzed": result.components_analyzed,
        "failed": result.components_failed,
    }, indent=2)


@mcp.tool(name="run_correlation")
async def tool_correlate(workspace_dir: str) -> str:
    """Run Phase 4 only: correlation and reporting. Requires Phase 3 complete."""
    result = await run_correlation(workspace_dir)
    return json.dumps(asdict(result.summary), indent=2)


@mcp.tool(name="get_report")
async def tool_report(workspace_dir: str) -> str:
    """Read the final vulnerability report."""
    from pathlib import Path
    report_path = Path(workspace_dir) / "findings" / "final" / "vulnerability_report.json"
    if not report_path.exists():
        return json.dumps({"error": "No report found. Run the full analysis first."})
    return json.dumps(read_json(report_path), indent=2)


if __name__ == "__main__":
    mcp.run()
