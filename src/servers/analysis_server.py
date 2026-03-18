"""MCP server: supplemental tools for Phase 3 agents."""

from __future__ import annotations

import json
import re
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from src.utils.helpers import read_file_text

mcp = FastMCP("android_pentest_analysis")


@mcp.tool(name="read_additional_file")
async def tool_read_file(workspace_dir: str, relative_path: str) -> str:
    """Read a source file not included in the evidence bundle.
    Path must be relative to decompiled/sources/. Max 100KB."""
    ws = Path(workspace_dir)
    sources = ws / "decompiled" / "sources"
    target = (sources / relative_path).resolve()

    # Security check: must be within sources dir
    if not str(target).startswith(str(sources.resolve())):
        return json.dumps({"error": "Path must be within decompiled/sources/"})

    if not target.exists():
        return json.dumps({"error": f"File not found: {relative_path}"})

    content, truncated = read_file_text(target, max_bytes=102400)
    return json.dumps({
        "path": relative_path,
        "content": content,
        "truncated": truncated,
    })


@mcp.tool(name="grep_additional")
async def tool_grep(
    workspace_dir: str,
    pattern: str,
    file_glob: str = "*.java",
    max_results: int = 20,
) -> str:
    """Search decompiled source for a pattern not covered by pre-indexed patterns.
    Returns structured matches with file, line, content, and 3 lines of context."""
    ws = Path(workspace_dir)
    sources = ws / "decompiled" / "sources"

    try:
        regex = re.compile(pattern)
    except re.error as e:
        return json.dumps({"error": f"Invalid regex: {e}"})

    results: list[dict] = []

    for java_file in sources.rglob(file_glob):
        if len(results) >= max_results:
            break
        try:
            content = java_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        lines = content.splitlines()
        rel = str(java_file.relative_to(sources)).replace("\\", "/")

        for i, line in enumerate(lines):
            if regex.search(line):
                results.append({
                    "file": rel,
                    "line_number": i + 1,
                    "content": line.strip(),
                    "context_before": [lines[j] for j in range(max(0, i - 3), i)],
                    "context_after": [lines[j] for j in range(i + 1, min(len(lines), i + 4))],
                })
                if len(results) >= max_results:
                    break

    return json.dumps({
        "pattern": pattern,
        "total_matches": len(results),
        "matches": results,
    })


@mcp.tool(name="read_resource_file")
async def tool_resource(workspace_dir: str, resource_path: str) -> str:
    """Read a resource file (XML layout, strings, etc.) from decompiled/resources/.
    Useful for checking UI layouts, string values, preference definitions."""
    ws = Path(workspace_dir)
    resources = ws / "decompiled" / "resources"
    target = (resources / resource_path).resolve()

    # Security check
    if not str(target).startswith(str(resources.resolve())):
        return json.dumps({"error": "Path must be within decompiled/resources/"})

    if not target.exists():
        return json.dumps({"error": f"File not found: {resource_path}"})

    content, truncated = read_file_text(target, max_bytes=102400)
    return json.dumps({
        "path": resource_path,
        "content": content,
        "truncated": truncated,
    })


if __name__ == "__main__":
    mcp.run()
