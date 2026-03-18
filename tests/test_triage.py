"""Tests for src/indexing/triage.py"""

from __future__ import annotations

import pytest

from src.indexing.triage import triage_components
from src.models import (
    DeepLinkEntry,
    DeepLinkMap,
    ExportedComponent,
    ExportedSurfaces,
    JniBoundaryMap,
    JniMethod,
    PatternIndex,
    PatternMatch,
    TaintHint,
    TaintHintIndex,
)


def _make_exported_component(name, ctype="activity", permission=None, risk_flags=None):
    return ExportedComponent(
        name=name, type=ctype, permission_required=permission,
        is_browsable=False, accepts_all_actions=False,
        accepted_actions=[], accepted_schemes=[], accepted_mime_types=[],
        risk_flags=risk_flags or [],
    )


def _make_pattern_match(class_name, category, sink_type, severity="medium"):
    return PatternMatch(
        file_path=f"{class_name.replace('.', '/')}.java",
        class_name=class_name,
        line_number=10,
        line_content="test line",
        pattern_category=category,
        sink_or_source_type=sink_type,
        severity_hint=severity,
        context_before=[], context_after=[],
    )


class TestTriageComponents:
    @pytest.mark.asyncio
    async def test_unprotected_scores_higher(self):
        surfaces = ExportedSurfaces(
            total_components=2, exported_count=2, unprotected_count=1,
            components=[
                _make_exported_component("com.example.Protected", permission="sig.perm"),
                _make_exported_component("com.example.Unprotected"),
            ],
        )
        deeplinks = DeepLinkMap(total_deeplinks=0, browsable_count=0, custom_scheme_count=0, deeplinks=[])
        pi = PatternIndex(matches=[], by_class={}, by_category={}, total_matches=0, total_files_scanned=0)
        th = TaintHintIndex(hints=[], by_class={}, total_hints=0)
        jni = JniBoundaryMap(native_methods=[], total_native_methods=0, native_libraries=[], has_native_code=False)

        result = await triage_components(surfaces, deeplinks, pi, th, jni)
        assert len(result.ranked_components) == 2
        # Unprotected should rank higher
        assert result.ranked_components[0].component_name == "com.example.Unprotected"
        assert result.ranked_components[0].score > result.ranked_components[1].score

    @pytest.mark.asyncio
    async def test_deeplink_component_scores_higher(self):
        surfaces = ExportedSurfaces(
            total_components=2, exported_count=2, unprotected_count=2,
            components=[
                _make_exported_component("com.example.NoDeepLink"),
                _make_exported_component("com.example.WithDeepLink"),
            ],
        )
        deeplinks = DeepLinkMap(
            total_deeplinks=1, browsable_count=1, custom_scheme_count=0,
            deeplinks=[DeepLinkEntry(
                component="com.example.WithDeepLink", component_type="activity",
                scheme="https", host="example.com", path_patterns=["/"],
                uri_templates=["https://example.com/"], is_browsable=True,
                is_default=True, is_http=True, is_verified=True,
                mime_types=[], risk_notes=[],
            )],
        )
        pi = PatternIndex(matches=[], by_class={}, by_category={}, total_matches=0, total_files_scanned=0)
        th = TaintHintIndex(hints=[], by_class={}, total_hints=0)
        jni = JniBoundaryMap(native_methods=[], total_native_methods=0, native_libraries=[], has_native_code=False)

        result = await triage_components(surfaces, deeplinks, pi, th, jni)
        scores = {c.component_name: c.score for c in result.ranked_components}
        assert scores["com.example.WithDeepLink"] > scores["com.example.NoDeepLink"]

    @pytest.mark.asyncio
    async def test_js_interface_high_score(self):
        comp_name = "com.example.WebViewComp"
        surfaces = ExportedSurfaces(
            total_components=1, exported_count=1, unprotected_count=1,
            components=[_make_exported_component(comp_name)],
        )
        pm = _make_pattern_match(comp_name, "webview_config", "js_interface", "critical")
        pi = PatternIndex(
            matches=[pm], by_class={comp_name: [pm]},
            by_category={"webview_config": [pm]},
            total_matches=1, total_files_scanned=1,
        )
        deeplinks = DeepLinkMap(total_deeplinks=0, browsable_count=0, custom_scheme_count=0, deeplinks=[])
        th = TaintHintIndex(hints=[], by_class={}, total_hints=0)
        jni = JniBoundaryMap(native_methods=[], total_native_methods=0, native_libraries=[], has_native_code=False)

        result = await triage_components(surfaces, deeplinks, pi, th, jni)
        comp = result.ranked_components[0]
        assert comp.score_breakdown["js_interface"] == 2.5
        assert "webview_security" in comp.applicable_categories

    @pytest.mark.asyncio
    async def test_category_applicability(self):
        surfaces = ExportedSurfaces(
            total_components=1, exported_count=1, unprotected_count=1,
            components=[_make_exported_component("com.example.Prov", ctype="provider")],
        )
        deeplinks = DeepLinkMap(total_deeplinks=0, browsable_count=0, custom_scheme_count=0, deeplinks=[])
        pi = PatternIndex(matches=[], by_class={}, by_category={}, total_matches=0, total_files_scanned=0)
        th = TaintHintIndex(hints=[], by_class={}, total_hints=0)
        jni = JniBoundaryMap(native_methods=[], total_native_methods=0, native_libraries=[], has_native_code=False)

        result = await triage_components(surfaces, deeplinks, pi, th, jni)
        comp = result.ranked_components[0]
        assert "content_providers" in comp.applicable_categories
        assert "miscellaneous" in comp.applicable_categories

    @pytest.mark.asyncio
    async def test_globals_score(self):
        surfaces = ExportedSurfaces(total_components=0, exported_count=0, unprotected_count=0, components=[])
        pm = _make_pattern_match("com.example.Config", "secrets", "api_key", "high")
        pi = PatternIndex(
            matches=[pm], by_class={"com.example.Config": [pm]},
            by_category={"secrets": [pm]},
            total_matches=1, total_files_scanned=1,
        )
        deeplinks = DeepLinkMap(total_deeplinks=0, browsable_count=0, custom_scheme_count=0, deeplinks=[])
        th = TaintHintIndex(hints=[], by_class={}, total_hints=0)
        jni = JniBoundaryMap(native_methods=[], total_native_methods=0, native_libraries=[], has_native_code=False)

        result = await triage_components(surfaces, deeplinks, pi, th, jni)
        assert result.globals_score > 0

    @pytest.mark.asyncio
    async def test_estimated_tool_calls(self):
        surfaces = ExportedSurfaces(
            total_components=1, exported_count=1, unprotected_count=1,
            components=[_make_exported_component("com.example.Act")],
        )
        deeplinks = DeepLinkMap(total_deeplinks=0, browsable_count=0, custom_scheme_count=0, deeplinks=[])
        pi = PatternIndex(matches=[], by_class={}, by_category={}, total_matches=0, total_files_scanned=0)
        th = TaintHintIndex(hints=[], by_class={}, total_hints=0)
        jni = JniBoundaryMap(native_methods=[], total_native_methods=0, native_libraries=[], has_native_code=False)

        result = await triage_components(surfaces, deeplinks, pi, th, jni)
        for comp in result.ranked_components:
            assert comp.estimated_tool_calls >= 5
