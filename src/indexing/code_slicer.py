"""Module 13: Code slicer — extracts source code for components and their 1-hop dependencies."""

from __future__ import annotations

import re
from pathlib import Path

from src.models import (
    ComponentCodeSlice,
    GlobalCodeSlice,
    ManifestData,
    SourceFile,
)
from src.utils.helpers import read_file_text, resolve_class_path

# Patterns for extracting dependencies from Java source
_EXTENDS_RE = re.compile(r"\bextends\s+([\w.]+)")
_FIELD_TYPE_RE = re.compile(r"(?:private|protected|public|static|final|\s)+\s+([\w.]+)\s+\w+\s*[;=]")
_PARAM_TYPE_RE = re.compile(r"\(([\w.\s,<>\[\]]*)\)")

# Security-relevant filename keywords for global slice
_SECURITY_KEYWORDS = frozenset({
    "security", "crypto", "cipher", "encrypt", "decrypt", "auth", "token",
    "cert", "ssl", "tls", "keystore", "credential", "secret", "password",
    "oauth", "saml", "jwt", "session", "cookie",
})

_MAX_GLOBAL_SECURITY_FILES = 30


def _read_source(path: Path, sources_dir: Path, relationship: str) -> SourceFile:
    """Read a source file and wrap it in a SourceFile model."""
    content, was_truncated = read_file_text(path, max_bytes=204800)
    rel = str(path.relative_to(sources_dir)).replace("\\", "/")
    return SourceFile(
        relative_path=rel,
        content=content,
        line_count=content.count("\n") + 1,
        was_truncated=was_truncated,
        relationship=relationship,
    )


def _extract_referenced_classes(content: str, package_dir: str, sources_dir: Path) -> list[Path]:
    """Extract referenced class paths from Java source (1-hop: superclass + same-package types)."""
    refs: list[Path] = []

    # Superclass
    for m in _EXTENDS_RE.finditer(content):
        cls_name = m.group(1)
        resolved = resolve_class_path(cls_name, sources_dir)
        if resolved:
            refs.append(resolved)
        elif "." not in cls_name:
            # Try same package
            candidate = sources_dir / package_dir / (cls_name + ".java")
            if candidate.exists():
                refs.append(candidate)

    # Same-package field types
    pkg_path = sources_dir / package_dir if package_dir else sources_dir
    if pkg_path.is_dir():
        type_names: dict[str, int] = {}
        for m in _FIELD_TYPE_RE.finditer(content):
            t = m.group(1).split(".")[-1]
            if t[0].isupper() and len(t) > 1:
                type_names[t] = type_names.get(t, 0) + 1
        for name, _ in sorted(type_names.items(), key=lambda x: -x[1])[:10]:
            candidate = pkg_path / (name + ".java")
            if candidate.exists() and candidate not in refs:
                refs.append(candidate)

    return refs


async def slice_component(
    component_name: str,
    sources_dir: Path,
    manifest: ManifestData,
) -> ComponentCodeSlice:
    """Extract source code for a component and its 1-hop dependencies."""
    errors: list[str] = []

    # Resolve primary source
    primary_path = resolve_class_path(component_name, sources_dir)
    primary_source: SourceFile | None = None
    dependency_sources: list[SourceFile] = []
    total_lines = 0

    if primary_path is None:
        errors.append(f"Source file not found for {component_name}")
        return ComponentCodeSlice(
            component_name=component_name,
            primary_source=None,
            dependency_sources=[],
            total_lines=0,
            resolution_errors=errors,
        )

    primary_source = _read_source(primary_path, sources_dir, "primary")
    total_lines = primary_source.line_count

    # Package directory for same-package lookups
    package_dir = str(primary_path.relative_to(sources_dir).parent).replace("\\", "/")

    # Inner classes: look for ClassName$*.java
    primary_stem = primary_path.stem
    for sibling in primary_path.parent.iterdir():
        if sibling.name.startswith(primary_stem + "$") and sibling.suffix == ".java":
            sf = _read_source(sibling, sources_dir, "inner_class")
            dependency_sources.append(sf)
            total_lines += sf.line_count

    # Referenced classes (superclass + same-package types)
    seen_paths = {primary_path} | {
        sources_dir / sf.relative_path for sf in dependency_sources
    }
    refs = _extract_referenced_classes(primary_source.content, package_dir, sources_dir)
    for ref_path in refs:
        if ref_path in seen_paths:
            continue
        seen_paths.add(ref_path)
        # Determine relationship
        extends_match = _EXTENDS_RE.search(primary_source.content)
        rel = "superclass" if extends_match and ref_path.stem in extends_match.group(1) else "referenced"
        sf = _read_source(ref_path, sources_dir, rel)
        dependency_sources.append(sf)
        total_lines += sf.line_count

    return ComponentCodeSlice(
        component_name=component_name,
        primary_source=primary_source,
        dependency_sources=dependency_sources,
        total_lines=total_lines,
        resolution_errors=errors,
    )


async def slice_globals(
    sources_dir: Path,
    manifest: ManifestData | None = None,
) -> GlobalCodeSlice:
    """Extract app-wide security-relevant source files."""
    application_class: SourceFile | None = None
    build_config: SourceFile | None = None
    security_files: list[SourceFile] = []

    # Application class from manifest
    if manifest and manifest.app_flags.get("applicationName"):
        app_name = manifest.app_flags["applicationName"]
        app_path = resolve_class_path(app_name, sources_dir)
        if app_path:
            application_class = _read_source(app_path, sources_dir, "primary")

    # BuildConfig.java — search in package root
    for bc in sources_dir.rglob("BuildConfig.java"):
        build_config = _read_source(bc, sources_dir, "primary")
        break

    # Security-relevant files by name
    seen: set[Path] = set()
    for java_file in sources_dir.rglob("*.java"):
        name_lower = java_file.stem.lower()
        if any(kw in name_lower for kw in _SECURITY_KEYWORDS):
            if java_file not in seen:
                seen.add(java_file)
                security_files.append(_read_source(java_file, sources_dir, "referenced"))
                if len(security_files) >= _MAX_GLOBAL_SECURITY_FILES:
                    break

    total = (1 if application_class else 0) + (1 if build_config else 0) + len(security_files)
    return GlobalCodeSlice(
        application_class=application_class,
        build_config=build_config,
        security_related_files=security_files,
        total_files=total,
    )
