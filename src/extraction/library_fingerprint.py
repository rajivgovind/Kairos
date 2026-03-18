"""Module 10: Third-party library fingerprinting."""

from __future__ import annotations

import re
from pathlib import Path

from src.constants import KNOWN_CVES, KNOWN_LIBRARY_PACKAGES
from src.models import IdentifiedLibrary, LibraryFingerprint
from src.utils.helpers import write_json

_SEMVER_RE = re.compile(r"\d+\.\d+\.\d+")


def _match_package(rel_path: str) -> tuple[str, dict] | None:
    """Return (prefix, info) if the relative path matches a known library."""
    # Use forward slashes for matching
    norm = rel_path.replace("\\", "/")
    for prefix, info in KNOWN_LIBRARY_PACKAGES.items():
        if norm.startswith(prefix + "/") or norm == prefix:
            return prefix, info
    return None


def _extract_version(lib_name: str, strings_text: str) -> str | None:
    """Try to find a version string for a library in raw dex strings."""
    lower_name = lib_name.lower().replace(" ", "")
    for line in strings_text.splitlines():
        lower_line = line.lower()
        if lower_name in lower_line or lib_name.lower().split()[0] in lower_line:
            m = _SEMVER_RE.search(line)
            if m:
                return m.group(0)
    return None


async def fingerprint_libraries(
    sources_dir: Path,
    dex_strings_path: Path | None,
) -> LibraryFingerprint:
    """Identify third-party libraries by package prefix matching."""

    # Load dex strings once if available
    strings_text = ""
    if dex_strings_path and dex_strings_path.exists():
        strings_text = dex_strings_path.read_text(encoding="utf-8", errors="replace")

    # Walk all .java files
    lib_files: dict[str, dict] = {}  # prefix -> {info, file_count}
    if sources_dir.exists():
        for java_file in sources_dir.rglob("*.java"):
            rel = java_file.relative_to(sources_dir)
            # Convert to forward-slash string, strip filename to get package path
            parts = list(rel.parts)
            if len(parts) > 1:
                package_path = "/".join(parts[:-1])  # dir portion
            else:
                package_path = ""

            match = _match_package(package_path)
            if match:
                prefix, info = match
                if prefix not in lib_files:
                    lib_files[prefix] = {"info": info, "file_count": 0}
                lib_files[prefix]["file_count"] += 1

    # Build identified libraries
    libraries: list[IdentifiedLibrary] = []
    categories: dict[str, int] = {}

    for prefix, data in lib_files.items():
        info = data["info"]
        name = info["name"]
        category = info["category"]

        detected_version = _extract_version(name, strings_text) if strings_text else None
        known_cves = KNOWN_CVES.get(name) or None
        if known_cves == []:
            known_cves = None

        libraries.append(IdentifiedLibrary(
            name=name,
            package_prefix=prefix,
            category=category,
            detected_version=detected_version,
            file_count=data["file_count"],
            known_cves=known_cves,
        ))

        categories[category] = categories.get(category, 0) + 1

    fingerprint = LibraryFingerprint(
        libraries=libraries,
        total_identified=len(libraries),
        categories=categories,
    )

    # Write output — workspace structure: sources_dir is decompiled/sources
    # fingerprints dir is workspace/fingerprints
    fingerprints_dir = sources_dir.parent.parent / "fingerprints"
    fingerprints_dir.mkdir(parents=True, exist_ok=True)

    def _lib_to_dict(lib: IdentifiedLibrary) -> dict:
        return {
            "name": lib.name,
            "package_prefix": lib.package_prefix,
            "category": lib.category,
            "detected_version": lib.detected_version,
            "file_count": lib.file_count,
            "known_cves": lib.known_cves,
        }

    write_json(fingerprints_dir / "libraries.json", {
        "total_identified": fingerprint.total_identified,
        "categories": fingerprint.categories,
        "libraries": [_lib_to_dict(lib) for lib in libraries],
    })

    return fingerprint
