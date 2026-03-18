"""Module 18: Phase 2 indexing pipeline orchestrator."""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import asdict
from pathlib import Path

from src.indexing.bundle_builder import build_bundles
from src.indexing.code_slicer import slice_component, slice_globals
from src.indexing.pattern_scanner import scan_all_patterns
from src.indexing.taint_hints import compute_taint_hints
from src.indexing.triage import triage_components
from src.models import (
    ComponentData,
    DeepLinkEntry,
    DeepLinkMap,
    ExportedComponent,
    ExportedSurfaces,
    IdentifiedLibrary,
    IndexingResult,
    JniBoundaryMap,
    JniMethod,
    LibraryFingerprint,
    ManifestData,
    NetworkSecurityConfig,
    IntentFilterData,
)
from src.utils.helpers import read_json, write_json


def _load_manifest(ws: Path) -> ManifestData:
    """Load manifest.json from workspace."""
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
    """Load exported_components.json."""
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


def _load_deeplinks(ws: Path) -> DeepLinkMap:
    """Load deeplinks.json."""
    data = read_json(ws / "surfaces" / "deeplinks.json")
    entries = []
    for d in data.get("deeplinks", []):
        entries.append(DeepLinkEntry(
            component=d["component"],
            component_type=d.get("component_type", "activity"),
            scheme=d["scheme"],
            host=d.get("host"),
            path_patterns=d.get("path_patterns", []),
            uri_templates=d.get("uri_templates", []),
            is_browsable=d.get("is_browsable", False),
            is_default=d.get("is_default", False),
            is_http=d.get("is_http", False),
            is_verified=d.get("is_verified"),
            mime_types=d.get("mime_types", []),
            risk_notes=d.get("risk_notes", []),
        ))
    return DeepLinkMap(
        total_deeplinks=data.get("total_deeplinks", 0),
        browsable_count=data.get("browsable_count", 0),
        custom_scheme_count=data.get("custom_scheme_count", 0),
        deeplinks=entries,
    )


def _load_libraries(ws: Path) -> LibraryFingerprint:
    """Load libraries.json."""
    data = read_json(ws / "fingerprints" / "libraries.json")
    libs = []
    for lib in data.get("libraries", []):
        libs.append(IdentifiedLibrary(
            name=lib["name"],
            package_prefix=lib["package_prefix"],
            category=lib["category"],
            detected_version=lib.get("detected_version"),
            file_count=lib.get("file_count", 0),
            known_cves=lib.get("known_cves"),
        ))
    return LibraryFingerprint(
        libraries=libs,
        total_identified=data.get("total_identified", 0),
        categories=data.get("categories", {}),
    )


def _load_jni(ws: Path) -> JniBoundaryMap:
    """Load jni_methods.json."""
    data = read_json(ws / "fingerprints" / "jni_methods.json")
    methods = []
    for m in data.get("native_methods", []):
        methods.append(JniMethod(
            declaring_class=m["declaring_class"],
            method_name=m["method_name"],
            signature_line=m["signature_line"],
            loaded_library=m.get("loaded_library"),
            is_in_exported_component=m.get("is_in_exported_component", False),
            source_file=m.get("source_file", ""),
        ))
    return JniBoundaryMap(
        native_methods=methods,
        total_native_methods=data.get("total_native_methods", 0),
        native_libraries=data.get("native_libraries", []),
        has_native_code=data.get("has_native_code", False),
    )


def _load_network_config(ws: Path) -> NetworkSecurityConfig | None:
    """Load network_security_config.json if it exists."""
    path = ws / "manifest" / "network_security_config.json"
    if not path.exists():
        return None
    data = read_json(path)
    return NetworkSecurityConfig(
        allows_cleartext_global=data.get("allows_cleartext_global", False),
        cleartext_domains=data.get("cleartext_domains", []),
        trust_anchors=data.get("trust_anchors", []),
        pin_sets=data.get("pin_sets", []),
        debug_overrides_enabled=data.get("debug_overrides_enabled", False),
    )


async def run_indexing_pipeline(workspace_dir: str) -> IndexingResult:
    """Run the full Phase 2 indexing pipeline."""
    start = time.monotonic()
    errors: list[str] = []
    ws = Path(workspace_dir)

    # Load Phase 1 outputs
    manifest = _load_manifest(ws)
    surfaces = _load_surfaces(ws)
    deeplinks = _load_deeplinks(ws)
    libraries = _load_libraries(ws)
    jni_boundaries = _load_jni(ws)
    network_config = _load_network_config(ws)

    sources_dir = ws / "decompiled" / "sources"

    # Tier 1: Pattern scanning
    pattern_index = await scan_all_patterns(sources_dir)

    # Tier 2: Taint hints (depends on pattern_index)
    try:
        taint_hints_result = await compute_taint_hints(sources_dir, pattern_index)
    except Exception as exc:
        errors.append(f"Taint hint computation failed: {exc}")
        from src.models import TaintHintIndex
        taint_hints_result = TaintHintIndex(hints=[], by_class={}, total_hints=0)

    # Tier 3: Code slicing (parallel across components)
    exported_names = [c.name for c in surfaces.components]
    slice_tasks = [
        slice_component(name, sources_dir, manifest)
        for name in exported_names
    ]
    code_slices_list = await asyncio.gather(*slice_tasks, return_exceptions=True)
    code_slices: dict = {}
    for name, result in zip(exported_names, code_slices_list):
        if isinstance(result, Exception):
            errors.append(f"Code slicing failed for {name}: {result}")
        else:
            code_slices[name] = result

    global_slice = await slice_globals(sources_dir, manifest)

    # Tier 4: Triage
    try:
        triage = await triage_components(
            surfaces, deeplinks, pattern_index, taint_hints_result, jni_boundaries,
        )
    except Exception as exc:
        errors.append(f"Triage failed: {exc}")
        from src.models import TriageResult
        triage = TriageResult(
            ranked_components=[],
            globals_score=0.0,
            total_components=0,
            estimated_analysis_budget={},
        )

    # Tier 5: Bundle assembly
    bundles = await build_bundles(
        ws, manifest, deeplinks, surfaces, libraries, jni_boundaries,
        network_config, code_slices, global_slice,
        pattern_index, taint_hints_result, triage,
    )

    duration = time.monotonic() - start

    # Write pattern_index and taint_hints
    write_json(
        ws / "evidence" / "pattern_index.json",
        {
            "total_matches": pattern_index.total_matches,
            "total_files_scanned": pattern_index.total_files_scanned,
            "by_category": {
                cat: len(matches) for cat, matches in pattern_index.by_category.items()
            },
        },
    )
    write_json(
        ws / "evidence" / "taint_hints.json",
        {"total_hints": taint_hints_result.total_hints},
    )
    write_json(
        ws / "evidence" / "triage.json",
        {
            "globals_score": triage.globals_score,
            "total_components": triage.total_components,
            "ranked_components": [asdict(c) for c in triage.ranked_components],
        },
    )

    # Update run.json
    run_json_path = ws / "logs" / "run.json"
    if run_json_path.exists():
        run_data = read_json(run_json_path)
        run_data["status"] = "indexing_complete"
        run_data.setdefault("phases_completed", []).append("indexing")
        run_data["indexing_duration_seconds"] = round(duration, 2)
        write_json(run_json_path, run_data)

    # Write timing
    write_json(ws / "logs" / "phase2_timing.json", {
        "pattern_scan_files": pattern_index.total_files_scanned,
        "pattern_matches": pattern_index.total_matches,
        "taint_hints": taint_hints_result.total_hints,
        "bundles_created": len(bundles),
        "duration_seconds": round(duration, 2),
    })

    return IndexingResult(
        pattern_index=pattern_index,
        taint_hints=taint_hints_result,
        triage=triage,
        bundles=bundles,
        total_bundles=len(bundles),
        duration_seconds=round(duration, 2),
        errors=errors,
    )
