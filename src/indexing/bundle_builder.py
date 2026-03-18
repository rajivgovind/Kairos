"""Module 17: Bundle builder — assembles self-contained evidence bundles per component."""

from __future__ import annotations

import json
import logging
from dataclasses import asdict
from pathlib import Path

from src.constants import KNOWN_LIBRARY_PACKAGES
from src.models import (
    ComponentCodeSlice,
    DeepLinkMap,
    EvidenceBundle,
    ExportedSurfaces,
    GlobalCodeSlice,
    JniBoundaryMap,
    LibraryFingerprint,
    ManifestData,
    NetworkSecurityConfig,
    PatternIndex,
    TaintHintIndex,
    TriageResult,
)
from src.utils.helpers import write_json

logger = logging.getLogger(__name__)

_BUNDLE_WARN_SIZE = 150 * 1024  # 150KB
_BUNDLE_MAX_SIZE = 500 * 1024   # 500KB


def _manifest_excerpt_for_component(manifest: ManifestData, component_name: str) -> dict:
    """Extract manifest data for a specific component."""
    for comp in manifest.components:
        if comp.name == component_name:
            return asdict(comp)
    return {}


def _deeplinks_for_component(deeplinks: DeepLinkMap, component_name: str) -> list[dict]:
    """Filter deep links to those for a specific component."""
    return [asdict(dl) for dl in deeplinks.deeplinks if dl.component == component_name]


def _risk_flags_for_component(surfaces: ExportedSurfaces, component_name: str) -> list[str]:
    """Get risk flags for a component from surfaces."""
    for comp in surfaces.components:
        if comp.name == component_name:
            return comp.risk_flags
    return []


def _detect_libraries_in_source(source_content: str) -> list[dict]:
    """Detect which known libraries are referenced in source code."""
    libs = []
    for prefix, info in KNOWN_LIBRARY_PACKAGES.items():
        # Convert slash prefix to dot notation for Java imports
        dotted = prefix.replace("/", ".")
        if dotted in source_content:
            libs.append({"name": info["name"], "category": info["category"]})
    return libs


def _app_context(manifest: ManifestData) -> dict:
    """Build always-included app context dict."""
    return {
        "package": manifest.package,
        "target_sdk": manifest.target_sdk,
        "min_sdk": manifest.min_sdk,
        "debuggable": manifest.app_flags.get("debuggable", False),
        "allow_backup": manifest.app_flags.get("allowBackup", True),
        "dangerous_permissions": manifest.dangerous_permissions,
    }


def _bundle_size(bundle: EvidenceBundle) -> int:
    """Estimate serialized JSON size of a bundle."""
    try:
        return len(json.dumps(asdict(bundle)))
    except (TypeError, ValueError):
        return 0


def _truncate_bundle(bundle: EvidenceBundle) -> EvidenceBundle:
    """Truncate a bundle to fit within size limits by removing low-priority data."""
    # Remove dependency sources first (keep primary)
    while _bundle_size(bundle) > _BUNDLE_MAX_SIZE and bundle.source_code:
        # Remove last dependency (lowest priority)
        deps = [s for s in bundle.source_code if s.relationship != "primary"]
        if deps:
            bundle.source_code.remove(deps[-1])
        else:
            break

    # Then remove low-severity pattern matches
    while _bundle_size(bundle) > _BUNDLE_MAX_SIZE and bundle.pattern_matches:
        low = [m for m in bundle.pattern_matches if m.severity_hint in ("low", "info")]
        if low:
            bundle.pattern_matches.remove(low[-1])
        else:
            break

    return bundle


async def build_bundles(
    workspace_dir: Path,
    manifest: ManifestData,
    deeplinks: DeepLinkMap,
    surfaces: ExportedSurfaces,
    libraries: LibraryFingerprint,
    jni_boundaries: JniBoundaryMap,
    network_config: NetworkSecurityConfig | None,
    code_slices: dict[str, ComponentCodeSlice],
    global_slice: GlobalCodeSlice,
    pattern_index: PatternIndex,
    taint_hints: TaintHintIndex,
    triage: TriageResult,
) -> list[EvidenceBundle]:
    """Build evidence bundles for all triaged components + globals."""
    bundles: list[EvidenceBundle] = []
    bundles_dir = workspace_dir / "evidence" / "bundles"
    bundles_dir.mkdir(parents=True, exist_ok=True)
    ctx = _app_context(manifest)

    nsc_summary = asdict(network_config) if network_config else None

    # Per-component bundles
    for tc in triage.ranked_components:
        comp_name = tc.component_name

        # Source code
        source_files = []
        slice_data = code_slices.get(comp_name)
        if slice_data:
            if slice_data.primary_source:
                source_files.append(slice_data.primary_source)
            source_files.extend(slice_data.dependency_sources)

        # All source content for library detection
        all_src = "\n".join(sf.content for sf in source_files)

        # Filter pattern matches and taint hints for this component
        comp_patterns = list(pattern_index.by_class.get(comp_name, []))
        # Also include matches from dependency files
        if slice_data:
            for dep in slice_data.dependency_sources:
                dep_class = dep.relative_path.replace("/", ".").replace("\\", ".")
                if dep_class.endswith(".java"):
                    dep_class = dep_class[:-5]
                comp_patterns.extend(pattern_index.by_class.get(dep_class, []))

        comp_hints = list(taint_hints.by_class.get(comp_name, []))

        # JNI methods for this component
        comp_jni = [m for m in jni_boundaries.native_methods if m.declaring_class == comp_name]

        bundle = EvidenceBundle(
            bundle_id=comp_name,
            bundle_type="component",
            component_name=comp_name,
            component_type=tc.component_type,
            triage_score=tc.score,
            applicable_categories=tc.applicable_categories,
            estimated_tool_calls=tc.estimated_tool_calls,
            manifest_excerpt=_manifest_excerpt_for_component(manifest, comp_name),
            deeplink_entries=_deeplinks_for_component(deeplinks, comp_name),
            risk_flags=_risk_flags_for_component(surfaces, comp_name),
            source_code=source_files,
            pattern_matches=comp_patterns,
            taint_hints=comp_hints,
            jni_methods=comp_jni,
            library_context=_detect_libraries_in_source(all_src),
            network_config_summary=nsc_summary,
            app_context=ctx,
        )

        size = _bundle_size(bundle)
        if size > _BUNDLE_MAX_SIZE:
            logger.warning("Bundle %s exceeds 500KB (%d bytes), truncating", comp_name, size)
            bundle = _truncate_bundle(bundle)
        elif size > _BUNDLE_WARN_SIZE:
            logger.warning("Bundle %s is large: %d bytes", comp_name, size)

        # Write bundle
        safe_name = comp_name.replace(".", "_")
        write_json(bundles_dir / f"{safe_name}.bundle.json", asdict(bundle))
        bundles.append(bundle)

    # Globals bundle
    global_sources = []
    if global_slice.application_class:
        global_sources.append(global_slice.application_class)
    if global_slice.build_config:
        global_sources.append(global_slice.build_config)
    global_sources.extend(global_slice.security_related_files)

    # Secrets + crypto pattern matches (not tied to specific exported components)
    exported_classes = {tc.component_name for tc in triage.ranked_components}
    global_patterns = [
        m for m in pattern_index.matches
        if m.pattern_category in ("secrets", "crypto")
        and m.class_name not in exported_classes
    ]

    # Taint hints not in exported components
    global_hints = [
        h for h in taint_hints.hints
        if h.class_name not in exported_classes
    ]

    globals_categories = ["credential_exposure", "crypto_weaknesses", "miscellaneous"]
    globals_calls = 5 + 3 * len(globals_categories)

    globals_bundle = EvidenceBundle(
        bundle_id="globals",
        bundle_type="globals",
        component_name=None,
        component_type=None,
        triage_score=triage.globals_score,
        applicable_categories=globals_categories,
        estimated_tool_calls=globals_calls,
        manifest_excerpt=manifest.app_flags,
        deeplink_entries=[],
        risk_flags=[],
        source_code=global_sources,
        pattern_matches=global_patterns,
        taint_hints=global_hints,
        jni_methods=[],
        library_context=[asdict(lib) for lib in libraries.libraries],
        network_config_summary=nsc_summary,
        app_context=ctx,
    )

    gsize = _bundle_size(globals_bundle)
    if gsize > _BUNDLE_MAX_SIZE:
        logger.warning("Globals bundle exceeds 500KB (%d bytes), truncating", gsize)
        globals_bundle = _truncate_bundle(globals_bundle)

    write_json(bundles_dir / "globals.bundle.json", asdict(globals_bundle))
    bundles.append(globals_bundle)

    return bundles
