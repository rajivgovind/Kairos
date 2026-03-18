"""Module 15: Lightweight intraprocedural taint hint tracker."""

from __future__ import annotations

import re
from pathlib import Path

from src.models import PatternIndex, PatternMatch, TaintHint, TaintHintIndex

# Heuristic method boundary pattern
_METHOD_RE = re.compile(
    r"^\s*(?:public|private|protected|static|final|synchronized|abstract|native|\s)*"
    r"\s+\w[\w<>\[\],\s]*\s+(\w+)\s*\(",
)

# Variable assignment: LHS = ...source...
_ASSIGN_RE = re.compile(r"(?:^|[\s;])(\w+)\s*=\s*(.+)")

# Extract arguments from a method call: method(arg1, arg2)
_ARGS_RE = re.compile(r"\(([^)]*)\)")

_SOURCE_CATEGORIES = frozenset({"intent_data", "intent_extras", "uri_parts", "provider_input"})
_PROXIMITY_THRESHOLD = 20


def _is_source_match(pm: PatternMatch) -> bool:
    return pm.pattern_category in _SOURCE_CATEGORIES


def _is_sink_match(pm: PatternMatch) -> bool:
    return not _is_source_match(pm)


def _extract_assigned_var(line: str) -> str | None:
    """Extract the variable being assigned on a line."""
    m = _ASSIGN_RE.search(line)
    if m:
        var = m.group(1).strip()
        if var and var not in ("return", "if", "else", "for", "while", "new", "throw"):
            return var
    return None


def _extract_call_args(line: str) -> list[str]:
    """Extract variable names from method call arguments."""
    args: list[str] = []
    for m in _ARGS_RE.finditer(line):
        for arg in m.group(1).split(","):
            token = arg.strip().split(".")[-1].split("(")[0].strip()
            if token and re.match(r"^[a-zA-Z_]\w*$", token):
                args.append(token)
    return args


def _find_method_at_line(lines: list[str], target_line: int) -> str | None:
    """Find the enclosing method name for a given line number (1-indexed)."""
    for i in range(target_line - 1, -1, -1):
        m = _METHOD_RE.match(lines[i])
        if m:
            return m.group(1)
    return None


def _split_into_methods(lines: list[str]) -> list[tuple[str | None, int, int]]:
    """Split file into method blocks: (method_name, start_line_0idx, end_line_0idx)."""
    boundaries: list[tuple[str | None, int]] = []
    for i, line in enumerate(lines):
        m = _METHOD_RE.match(line)
        if m:
            boundaries.append((m.group(1), i))

    if not boundaries:
        return [(None, 0, len(lines))]

    methods: list[tuple[str | None, int, int]] = []
    for idx, (name, start) in enumerate(boundaries):
        end = boundaries[idx + 1][1] if idx + 1 < len(boundaries) else len(lines)
        methods.append((name, start, end))
    return methods


async def compute_taint_hints(
    sources_dir: Path,
    pattern_index: PatternIndex,
) -> TaintHintIndex:
    """Compute lightweight taint hints by matching sources to sinks within methods."""
    hints: list[TaintHint] = []
    by_class: dict[str, list[TaintHint]] = {}

    # Group matches by file
    matches_by_file: dict[str, list[PatternMatch]] = {}
    for pm in pattern_index.matches:
        matches_by_file.setdefault(pm.file_path, []).append(pm)

    for file_path, file_matches in matches_by_file.items():
        sources = [m for m in file_matches if _is_source_match(m)]
        sinks = [m for m in file_matches if _is_sink_match(m)]

        if not sources or not sinks:
            continue

        # Read the file
        full_path = sources_dir / file_path
        if not full_path.exists():
            continue

        try:
            content = full_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        lines = content.splitlines()
        methods = _split_into_methods(lines)
        class_name = file_matches[0].class_name

        for method_name, m_start, m_end in methods:
            method_sources = [
                s for s in sources if m_start < s.line_number <= m_end
            ]
            method_sinks = [
                s for s in sinks if m_start < s.line_number <= m_end
            ]

            if not method_sources or not method_sinks:
                continue

            for src in method_sources:
                src_var = _extract_assigned_var(src.line_content)
                for sink in method_sinks:
                    sink_args = _extract_call_args(sink.line_content)
                    distance = abs(sink.line_number - src.line_number)

                    # Determine confidence
                    if src_var and src_var in sink_args:
                        confidence = "high"
                        var_chain = [src_var]
                    elif distance <= _PROXIMITY_THRESHOLD:
                        confidence = "medium"
                        var_chain = [src_var] if src_var else []
                    else:
                        confidence = "low"
                        var_chain = []

                    hint = TaintHint(
                        class_name=class_name,
                        source_line=src.line_number,
                        source_type=src.sink_or_source_type,
                        source_expression=src.line_content,
                        sink_line=sink.line_number,
                        sink_type=sink.sink_or_source_type,
                        sink_expression=sink.line_content,
                        variable_chain=var_chain,
                        confidence=confidence,
                        method_name=method_name,
                    )
                    hints.append(hint)
                    by_class.setdefault(class_name, []).append(hint)

    return TaintHintIndex(
        hints=hints,
        by_class=by_class,
        total_hints=len(hints),
    )
