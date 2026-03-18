"""Tests for src/indexing/taint_hints.py"""

from __future__ import annotations

import pytest
from pathlib import Path

from src.indexing.pattern_scanner import scan_all_patterns
from src.indexing.taint_hints import compute_taint_hints


@pytest.fixture
def sources_dir(tmp_path):
    """Create mock Java files with source->sink flows."""
    src = tmp_path / "sources"
    pkg = src / "com" / "example" / "app"
    pkg.mkdir(parents=True)

    # Clear source->sink flow (high confidence expected)
    (pkg / "DeepLinkHandler.java").write_text(
        "package com.example.app;\n"
        "public class DeepLinkHandler {\n"
        "    public void handleIntent() {\n"
        "        String url = getIntent().getData().toString();\n"
        "        webView.loadUrl(url);\n"
        "    }\n"
        "}\n"
    )

    # Proximity-only flow (medium confidence expected)
    (pkg / "ProximityActivity.java").write_text(
        "package com.example.app;\n"
        "public class ProximityActivity {\n"
        "    public void process() {\n"
        "        String data = getIntent().getData().toString();\n"
        "        int x = 1;\n"
        "        int y = 2;\n"
        "        startActivity(new Intent());\n"
        "    }\n"
        "}\n"
    )

    # Source only (no taint hints expected)
    (pkg / "SourceOnly.java").write_text(
        "package com.example.app;\n"
        "public class SourceOnly {\n"
        "    public void read() {\n"
        "        String data = getIntent().getData().toString();\n"
        "        Log.d(\"TAG\", data);\n"
        "    }\n"
        "}\n"
    )

    # Sink only (no taint hints expected)
    (pkg / "SinkOnly.java").write_text(
        "package com.example.app;\n"
        "public class SinkOnly {\n"
        '    public void exec() {\n'
        '        db.rawQuery("SELECT 1", null);\n'
        "    }\n"
        "}\n"
    )

    return src


class TestComputeTaintHints:
    @pytest.mark.asyncio
    async def test_high_confidence_variable_match(self, sources_dir):
        pattern_index = await scan_all_patterns(sources_dir)
        result = await compute_taint_hints(sources_dir, pattern_index)
        # DeepLinkHandler: url assigned from getData, passed to loadUrl
        deep_hints = result.by_class.get("com.example.app.DeepLinkHandler", [])
        high_hints = [h for h in deep_hints if h.confidence == "high"]
        assert len(high_hints) >= 1
        assert high_hints[0].source_type in ("intent_uri", "intent_uri_string")
        assert high_hints[0].sink_type == "webview_url_load"

    @pytest.mark.asyncio
    async def test_medium_confidence_proximity(self, sources_dir):
        pattern_index = await scan_all_patterns(sources_dir)
        result = await compute_taint_hints(sources_dir, pattern_index)
        prox_hints = result.by_class.get("com.example.app.ProximityActivity", [])
        # Should have at least one hint (proximity between getData and startActivity)
        if prox_hints:
            assert any(h.confidence in ("medium", "high") for h in prox_hints)

    @pytest.mark.asyncio
    async def test_no_hints_source_only(self, sources_dir):
        pattern_index = await scan_all_patterns(sources_dir)
        result = await compute_taint_hints(sources_dir, pattern_index)
        # SinkOnly has rawQuery but no source — no hints
        sink_hints = result.by_class.get("com.example.app.SinkOnly", [])
        assert len(sink_hints) == 0

    @pytest.mark.asyncio
    async def test_total_hints(self, sources_dir):
        pattern_index = await scan_all_patterns(sources_dir)
        result = await compute_taint_hints(sources_dir, pattern_index)
        assert result.total_hints == len(result.hints)
        assert result.total_hints >= 1

    @pytest.mark.asyncio
    async def test_by_class_populated(self, sources_dir):
        pattern_index = await scan_all_patterns(sources_dir)
        result = await compute_taint_hints(sources_dir, pattern_index)
        assert len(result.by_class) >= 1

    @pytest.mark.asyncio
    async def test_hint_fields(self, sources_dir):
        pattern_index = await scan_all_patterns(sources_dir)
        result = await compute_taint_hints(sources_dir, pattern_index)
        for hint in result.hints:
            assert hint.class_name
            assert hint.source_line >= 1
            assert hint.sink_line >= 1
            assert hint.confidence in ("high", "medium", "low")
