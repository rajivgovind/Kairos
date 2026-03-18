"""Module 11: JNI native method extraction."""

from __future__ import annotations

import re
from pathlib import Path

from src.models import ApkMeta, JniBoundaryMap, JniMethod
from src.utils.helpers import write_json

# Matches: [modifiers] native <return_type> <method_name>(...)
_NATIVE_METHOD_RE = re.compile(r"\bnative\s+\S+\s+(\w+)\s*\(")
_LOAD_LIBRARY_RE = re.compile(r'System\.loadLibrary\s*\(\s*"(\w+)"\s*\)')


def _class_name_from_path(rel_path: Path) -> str:
    """Convert a relative .java path to a FQCN."""
    parts = list(rel_path.parts)
    # Strip .java extension from last part
    parts[-1] = parts[-1].replace(".java", "")
    return ".".join(parts)


async def extract_jni_boundaries(
    sources_dir: Path,
    apk_meta: ApkMeta,
) -> JniBoundaryMap:
    """Extract JNI native method declarations from decompiled Java source."""
    native_methods: list[JniMethod] = []
    all_loaded_libraries: set[str] = set()

    if not sources_dir.exists():
        result = JniBoundaryMap(
            native_methods=[],
            total_native_methods=0,
            native_libraries=list(apk_meta.native_code),
            has_native_code=len(apk_meta.native_code) > 0,
        )
        _write_output(sources_dir, result)
        return result

    # First pass: collect all System.loadLibrary calls across all files
    file_libraries: dict[str, str] = {}  # file_path_str -> first library loaded
    for java_file in sources_dir.rglob("*.java"):
        text = java_file.read_text(encoding="utf-8", errors="replace")
        libs = _LOAD_LIBRARY_RE.findall(text)
        if libs:
            all_loaded_libraries.update(libs)
            file_libraries[str(java_file)] = libs[0]

    # Second pass: find native method declarations
    for java_file in sources_dir.rglob("*.java"):
        text = java_file.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        rel = java_file.relative_to(sources_dir)
        declaring_class = _class_name_from_path(rel)
        loaded_library = file_libraries.get(str(java_file))

        for i, line in enumerate(lines):
            m = _NATIVE_METHOD_RE.search(line)
            if m:
                method_name = m.group(1)
                native_methods.append(JniMethod(
                    declaring_class=declaring_class,
                    method_name=method_name,
                    signature_line=line.strip(),
                    loaded_library=loaded_library,
                    is_in_exported_component=False,
                    source_file=str(rel).replace("\\", "/"),
                ))

    # Combine: ABIs from apk_meta + library names from loadLibrary calls
    native_libraries = list(apk_meta.native_code)
    for lib in sorted(all_loaded_libraries):
        if lib not in native_libraries:
            native_libraries.append(lib)

    has_native_code = len(native_methods) > 0 or len(apk_meta.native_code) > 0

    result = JniBoundaryMap(
        native_methods=native_methods,
        total_native_methods=len(native_methods),
        native_libraries=native_libraries,
        has_native_code=has_native_code,
    )

    _write_output(sources_dir, result)
    return result


def _write_output(sources_dir: Path, result: JniBoundaryMap) -> None:
    fingerprints_dir = sources_dir.parent.parent / "fingerprints"
    fingerprints_dir.mkdir(parents=True, exist_ok=True)

    def _method_to_dict(m: JniMethod) -> dict:
        return {
            "declaring_class": m.declaring_class,
            "method_name": m.method_name,
            "signature_line": m.signature_line,
            "loaded_library": m.loaded_library,
            "is_in_exported_component": m.is_in_exported_component,
            "source_file": m.source_file,
        }

    write_json(fingerprints_dir / "jni_methods.json", {
        "total_native_methods": result.total_native_methods,
        "native_libraries": result.native_libraries,
        "has_native_code": result.has_native_code,
        "native_methods": [_method_to_dict(m) for m in result.native_methods],
    })
