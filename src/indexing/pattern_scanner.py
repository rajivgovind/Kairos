"""Module 14: Pattern scanner — runs all sink/source patterns across decompiled source."""

from __future__ import annotations

import re
from pathlib import Path

from src.constants import SINK_PATTERNS, SOURCE_PATTERNS
from src.models import PatternIndex, PatternMatch


def _compile_patterns() -> list[tuple[re.Pattern, str, str, str]]:
    """Compile all sink and source patterns into (regex, category, type, severity) tuples."""
    compiled: list[tuple[re.Pattern, str, str, str]] = []
    for category, patterns in SINK_PATTERNS.items():
        for p in patterns:
            try:
                compiled.append((
                    re.compile(p["pattern"]),
                    category,
                    p["sink_type"],
                    p.get("severity_hint", "medium"),
                ))
            except re.error:
                continue
    for category, patterns in SOURCE_PATTERNS.items():
        for p in patterns:
            try:
                compiled.append((
                    re.compile(p["pattern"]),
                    category,
                    p["source_type"],
                    "medium",  # sources don't have severity_hint
                ))
            except re.error:
                continue
    return compiled


def _class_name_from_path(rel_path: str) -> str:
    """Convert relative file path to FQCN."""
    name = rel_path.replace("/", ".").replace("\\", ".")
    if name.endswith(".java"):
        name = name[:-5]
    return name


async def scan_all_patterns(sources_dir: Path) -> PatternIndex:
    """Scan all .java files for sink and source patterns. Returns structured index."""
    compiled = _compile_patterns()
    matches: list[PatternMatch] = []
    by_class: dict[str, list[PatternMatch]] = {}
    by_category: dict[str, list[PatternMatch]] = {}
    total_files = 0

    if not sources_dir.exists():
        return PatternIndex(
            matches=[], by_class={}, by_category={},
            total_matches=0, total_files_scanned=0,
        )

    for java_file in sources_dir.rglob("*.java"):
        total_files += 1
        try:
            content = java_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        rel_path = str(java_file.relative_to(sources_dir)).replace("\\", "/")
        class_name = _class_name_from_path(rel_path)
        lines = content.splitlines()

        for line_idx, line in enumerate(lines):
            for regex, category, sink_or_source, severity in compiled:
                if regex.search(line):
                    ctx_before = [lines[i] for i in range(max(0, line_idx - 3), line_idx)]
                    ctx_after = [lines[i] for i in range(line_idx + 1, min(len(lines), line_idx + 4))]

                    pm = PatternMatch(
                        file_path=rel_path,
                        class_name=class_name,
                        line_number=line_idx + 1,
                        line_content=line.strip(),
                        pattern_category=category,
                        sink_or_source_type=sink_or_source,
                        severity_hint=severity,
                        context_before=ctx_before,
                        context_after=ctx_after,
                    )
                    matches.append(pm)
                    by_class.setdefault(class_name, []).append(pm)
                    by_category.setdefault(category, []).append(pm)

    return PatternIndex(
        matches=matches,
        by_class=by_class,
        by_category=by_category,
        total_matches=len(matches),
        total_files_scanned=total_files,
    )
