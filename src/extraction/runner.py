"""Module 12: Phase 1 extraction pipeline orchestrator."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

from src.extraction.apk_meta import extract_apk_meta
from src.extraction.decompile import decompile_jadx, extract_dex_strings
from src.extraction.deeplinks import scan_deeplinks
from src.extraction.jni_boundary import extract_jni_boundaries
from src.extraction.library_fingerprint import fingerprint_libraries
from src.extraction.manifest import parse_manifest
from src.extraction.network_config import parse_network_security_config
from src.extraction.surfaces import scan_exported_surfaces
from src.extraction.workspace import init_workspace
from src.models import ExtractionResult
from src.utils.helpers import read_json, write_json


async def run_extraction_pipeline(
    apk_path: str,
    base_dir: str = "workspace",
    force: bool = False,
) -> ExtractionResult:
    """Run the full Phase 1 extraction pipeline."""
    start = time.monotonic()
    errors: list[str] = []

    # Tier 0: Bootstrap
    workspace = await init_workspace(apk_path, base_dir, force)

    # Tier 1: Extract (parallel)
    decompile_result, apk_meta, dex_strings = await asyncio.gather(
        decompile_jadx(
            workspace.apk_copy_path,
            workspace.workspace_dir / "decompiled",
        ),
        extract_apk_meta(
            workspace.apk_copy_path,
            workspace.workspace_dir / "logs",
        ),
        extract_dex_strings(
            workspace.apk_copy_path,
            workspace.workspace_dir / "decompiled" / "raw_strings.txt",
        ),
        return_exceptions=True,
    )

    # Handle Tier 1 errors
    if isinstance(decompile_result, Exception):
        errors.append(f"jadx decompilation failed: {decompile_result}")
        from src.models import DecompileResult
        decompile_result = DecompileResult(
            decompiled_dir=workspace.workspace_dir / "decompiled",
            sources_dir=workspace.workspace_dir / "decompiled" / "sources",
            resources_dir=workspace.workspace_dir / "decompiled" / "resources",
            source_file_count=0,
            error_count=0,
            log_path=workspace.workspace_dir / "logs" / "jadx.log",
            success=False,
        )
    elif not decompile_result.success:
        errors.append(f"jadx decompilation failed: see {decompile_result.log_path}")

    if isinstance(apk_meta, Exception):
        raise RuntimeError(f"extract_apk_meta failed (required): {apk_meta}") from apk_meta

    if isinstance(dex_strings, Exception):
        errors.append(f"dex string extraction failed: {dex_strings}")
        from src.models import DexStringsResult
        dex_strings = DexStringsResult(
            strings_path=workspace.workspace_dir / "decompiled" / "raw_strings.txt",
            string_count=0,
            success=False,
        )

    # Tier 2: Parse (sequential — manifest depends on apk_meta)
    try:
        manifest = await parse_manifest(
            workspace.workspace_dir / "decompiled",
            apk_meta,
        )
    except Exception as exc:
        raise RuntimeError(f"parse_manifest failed (required): {exc}") from exc

    try:
        network_config = await parse_network_security_config(
            workspace.workspace_dir / "decompiled",
            manifest.app_flags.get("networkSecurityConfig"),
        )
    except Exception as exc:
        errors.append(f"parse_network_security_config failed: {exc}")
        network_config = None

    # Tier 3: Analysis (parallel)
    tier3_results = await asyncio.gather(
        scan_exported_surfaces(manifest),
        scan_deeplinks(manifest),
        fingerprint_libraries(
            decompile_result.sources_dir,
            dex_strings.strings_path if dex_strings.success else None,
        ),
        extract_jni_boundaries(decompile_result.sources_dir, apk_meta),
        return_exceptions=True,
    )

    surfaces, deeplinks, libraries, jni_boundaries = tier3_results

    from src.models import (
        DeepLinkMap,
        ExportedSurfaces,
        JniBoundaryMap,
        LibraryFingerprint,
    )

    if isinstance(surfaces, Exception):
        errors.append(f"scan_exported_surfaces failed: {surfaces}")
        surfaces = ExportedSurfaces(total_components=0, exported_count=0, unprotected_count=0, components=[])

    if isinstance(deeplinks, Exception):
        errors.append(f"scan_deeplinks failed: {deeplinks}")
        deeplinks = DeepLinkMap(total_deeplinks=0, browsable_count=0, custom_scheme_count=0, deeplinks=[])

    if isinstance(libraries, Exception):
        errors.append(f"fingerprint_libraries failed: {libraries}")
        libraries = LibraryFingerprint(libraries=[], total_identified=0, categories={})

    if isinstance(jni_boundaries, Exception):
        errors.append(f"extract_jni_boundaries failed: {jni_boundaries}")
        jni_boundaries = JniBoundaryMap(native_methods=[], total_native_methods=0, native_libraries=[], has_native_code=False)

    # Write summary
    summary = {
        "run_id": workspace.run_id,
        "package": manifest.package,
        "apk_sha256": workspace.apk_sha256,
        "target_sdk": manifest.target_sdk,
        "exported_components": surfaces.exported_count,
        "unprotected_components": surfaces.unprotected_count,
        "deeplinks": deeplinks.total_deeplinks,
        "browsable_deeplinks": deeplinks.browsable_count,
        "dangerous_permissions": manifest.dangerous_permissions,
        "is_debuggable": manifest.app_flags.get("debuggable", False),
        "allows_cleartext": manifest.app_flags.get("usesCleartextTraffic"),
        "identified_libraries": libraries.total_identified,
        "native_methods": jni_boundaries.total_native_methods,
        "has_native_code": jni_boundaries.has_native_code,
        "errors": errors,
    }
    summary_path = workspace.workspace_dir / "report" / "static_analysis.json"
    write_json(summary_path, summary)

    duration = time.monotonic() - start

    # Update run.json
    run_json_path = workspace.workspace_dir / "logs" / "run.json"
    run_data = read_json(run_json_path)
    run_data["status"] = "extraction_complete"
    run_data["phases_completed"] = ["extraction"]
    run_data["extraction_duration_seconds"] = round(duration, 2)
    write_json(run_json_path, run_data)

    return ExtractionResult(
        workspace=workspace,
        apk_meta=apk_meta,
        decompile=decompile_result,
        dex_strings=dex_strings,
        manifest=manifest,
        network_config=network_config,
        surfaces=surfaces,
        deeplinks=deeplinks,
        libraries=libraries,
        jni_boundaries=jni_boundaries,
        static_analysis_path=summary_path,
        duration_seconds=round(duration, 2),
        errors=errors,
    )
