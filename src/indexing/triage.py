"""Module 16: Triage — ranks exported components by attack surface richness."""

from __future__ import annotations

from src.models import (
    DeepLinkMap,
    ExportedSurfaces,
    JniBoundaryMap,
    PatternIndex,
    TaintHintIndex,
    TriagedComponent,
    TriageResult,
)


def _has_pattern_category(class_name: str, category: str, by_class: dict) -> bool:
    """Check if a class has matches in a given pattern category."""
    matches = by_class.get(class_name, [])
    return any(m.pattern_category == category for m in matches)


def _count_category_matches(class_name: str, pattern_index: PatternIndex) -> int:
    """Count total sink pattern matches for a class."""
    return len(pattern_index.by_class.get(class_name, []))


def _count_taint_hints(class_name: str, taint_hints: TaintHintIndex) -> int:
    """Count taint hints for a class."""
    return len(taint_hints.by_class.get(class_name, []))


async def triage_components(
    surfaces: ExportedSurfaces,
    deeplinks: DeepLinkMap,
    pattern_index: PatternIndex,
    taint_hints: TaintHintIndex,
    jni_boundaries: JniBoundaryMap,
) -> TriageResult:
    """Score and rank exported components by attack surface richness."""
    # Build lookup sets
    deeplink_components = {dl.component for dl in deeplinks.deeplinks}
    browsable_components = {dl.component for dl in deeplinks.deeplinks if dl.is_browsable}
    jni_classes = {m.declaring_class for m in jni_boundaries.native_methods}

    ranked: list[TriagedComponent] = []

    for comp in surfaces.components:
        class_name = comp.name
        has_deeplinks = class_name in deeplink_components
        is_unprotected = comp.permission_required is None
        sink_count = _count_category_matches(class_name, pattern_index)
        hint_count = _count_taint_hints(class_name, taint_hints)
        has_js_interface = _has_pattern_category(class_name, "webview_config", pattern_index.by_class)
        has_native = class_name in jni_classes
        is_provider_openfile = (
            comp.type == "provider"
            and _has_pattern_category(class_name, "content_provider_ops", pattern_index.by_class)
        )
        has_browsable = class_name in browsable_components

        score = (
            2.0 * (1 if has_deeplinks else 0)
            + 3.0 * (1 if is_unprotected else 0)
            + 1.5 * min(sink_count / 10, 3.0)
            + 2.0 * min(hint_count / 5, 3.0)
            + 2.5 * (1 if has_js_interface else 0)
            + 1.0 * (1 if has_native else 0)
            + 1.0 * (1 if is_provider_openfile else 0)
            + 0.5 * (1 if has_browsable else 0)
        )

        # Determine applicable categories
        categories: list[str] = []
        if has_deeplinks:
            categories.append("deeplink_injection")
        if (
            comp.type in ("activity", "receiver", "service")
            and not has_deeplinks
            and _has_pattern_category(class_name, "intent_sources", pattern_index.by_class)
        ):
            categories.append("intent_extras")
        if comp.type == "provider":
            categories.append("content_providers")
        if _has_pattern_category(class_name, "webview_load", pattern_index.by_class) or \
           _has_pattern_category(class_name, "webview_config", pattern_index.by_class):
            categories.append("webview_security")
        if comp.type in ("receiver", "service"):
            categories.append("broadcast_service_abuse")
        categories.append("miscellaneous")

        estimated_calls = 5 + (3 * len(categories)) + min(hint_count, 10)

        ranked.append(TriagedComponent(
            component_name=class_name,
            component_type=comp.type,
            score=round(score, 2),
            score_breakdown={
                "deeplinks": 2.0 if has_deeplinks else 0,
                "unprotected": 3.0 if is_unprotected else 0,
                "sinks": round(1.5 * min(sink_count / 10, 3.0), 2),
                "taint_hints": round(2.0 * min(hint_count / 5, 3.0), 2),
                "js_interface": 2.5 if has_js_interface else 0,
                "native": 1.0 if has_native else 0,
                "provider_openfile": 1.0 if is_provider_openfile else 0,
                "browsable": 0.5 if has_browsable else 0,
            },
            applicable_categories=categories,
            estimated_tool_calls=estimated_calls,
        ))

    ranked.sort(key=lambda c: -c.score)

    # Globals score: based on total secrets + crypto matches
    secrets_count = len(pattern_index.by_category.get("secrets", []))
    crypto_count = len(pattern_index.by_category.get("crypto", []))
    globals_score = round(1.5 * min(secrets_count / 10, 3.0) + 1.5 * min(crypto_count / 10, 3.0), 2)

    return TriageResult(
        ranked_components=ranked,
        globals_score=globals_score,
        total_components=len(ranked),
        estimated_analysis_budget={
            "total_estimated_calls": sum(c.estimated_tool_calls for c in ranked),
            "per_component": {c.component_name: c.estimated_tool_calls for c in ranked},
        },
    )
