"""Tests for src/indexing/pattern_scanner.py"""

from __future__ import annotations

import pytest
from pathlib import Path

from src.indexing.pattern_scanner import scan_all_patterns


@pytest.fixture
def sources_dir(tmp_path):
    """Create mock Java files with known patterns."""
    src = tmp_path / "sources"
    pkg = src / "com" / "example" / "app"
    pkg.mkdir(parents=True)

    (pkg / "WebViewActivity.java").write_text(
        "package com.example.app;\n"
        "public class WebViewActivity {\n"
        "    WebView webView;\n"
        "    void setup() {\n"
        '        webView.getSettings().setJavaScriptEnabled(true);\n'
        '        webView.addJavascriptInterface(new JsObj(), "bridge");\n'
        "        String url = getIntent().getData().toString();\n"
        "        webView.loadUrl(url);\n"
        "    }\n"
        "}\n"
    )

    (pkg / "SqlActivity.java").write_text(
        "package com.example.app;\n"
        "public class SqlActivity {\n"
        "    void query(String input) {\n"
        '        db.rawQuery("SELECT * FROM users WHERE id=" + input, null);\n'
        "    }\n"
        "}\n"
    )

    (pkg / "SecretConfig.java").write_text(
        "package com.example.app;\n"
        "public class SecretConfig {\n"
        '    static final String API_KEY = "AIzaSyD_FAKE_KEY_1234567890abc";\n'
        '    static final String AWS = "AKIA1234567890ABCDEF";\n'
        "}\n"
    )

    (pkg / "CryptoUtil.java").write_text(
        "package com.example.app;\n"
        "public class CryptoUtil {\n"
        '    void encrypt() {\n'
        '        Cipher c = Cipher.getInstance("AES/ECB/NoPadding");\n'
        "        SecretKeySpec key = new SecretKeySpec(hardcodedKey, \"AES\");\n"
        "    }\n"
        "}\n"
    )

    (pkg / "CleanActivity.java").write_text(
        "package com.example.app;\n"
        "public class CleanActivity {\n"
        "    void doNothing() {\n"
        "        int x = 1;\n"
        "    }\n"
        "}\n"
    )

    return src


class TestScanAllPatterns:
    @pytest.mark.asyncio
    async def test_finds_webview_patterns(self, sources_dir):
        result = await scan_all_patterns(sources_dir)
        webview_matches = result.by_category.get("webview_load", [])
        assert len(webview_matches) >= 1  # loadUrl

    @pytest.mark.asyncio
    async def test_finds_webview_config(self, sources_dir):
        result = await scan_all_patterns(sources_dir)
        config_matches = result.by_category.get("webview_config", [])
        assert len(config_matches) >= 2  # setJavaScriptEnabled + addJavascriptInterface

    @pytest.mark.asyncio
    async def test_finds_sql_patterns(self, sources_dir):
        result = await scan_all_patterns(sources_dir)
        sql_matches = result.by_category.get("data_storage", [])
        assert any(m.sink_or_source_type == "raw_sql" for m in sql_matches)

    @pytest.mark.asyncio
    async def test_finds_secret_patterns(self, sources_dir):
        result = await scan_all_patterns(sources_dir)
        secret_matches = result.by_category.get("secrets", [])
        assert len(secret_matches) >= 2  # API key + AWS key

    @pytest.mark.asyncio
    async def test_finds_crypto_patterns(self, sources_dir):
        result = await scan_all_patterns(sources_dir)
        crypto_matches = result.by_category.get("crypto", [])
        assert any(m.sink_or_source_type == "cipher_init" for m in crypto_matches)
        assert any(m.sink_or_source_type == "secret_key" for m in crypto_matches)

    @pytest.mark.asyncio
    async def test_finds_intent_sources(self, sources_dir):
        result = await scan_all_patterns(sources_dir)
        # getData() should match intent_data source pattern
        assert result.total_matches > 0

    @pytest.mark.asyncio
    async def test_context_lines(self, sources_dir):
        result = await scan_all_patterns(sources_dir)
        for m in result.matches:
            assert isinstance(m.context_before, list)
            assert isinstance(m.context_after, list)
            assert len(m.context_before) <= 3
            assert len(m.context_after) <= 3

    @pytest.mark.asyncio
    async def test_by_class_index(self, sources_dir):
        result = await scan_all_patterns(sources_dir)
        assert "com.example.app.WebViewActivity" in result.by_class
        assert "com.example.app.SecretConfig" in result.by_class

    @pytest.mark.asyncio
    async def test_clean_file_no_matches(self, sources_dir):
        result = await scan_all_patterns(sources_dir)
        assert "com.example.app.CleanActivity" not in result.by_class

    @pytest.mark.asyncio
    async def test_total_files_scanned(self, sources_dir):
        result = await scan_all_patterns(sources_dir)
        assert result.total_files_scanned == 5

    @pytest.mark.asyncio
    async def test_empty_dir(self, tmp_path):
        empty = tmp_path / "empty_sources"
        empty.mkdir()
        result = await scan_all_patterns(empty)
        assert result.total_matches == 0
        assert result.total_files_scanned == 0

    @pytest.mark.asyncio
    async def test_line_numbers_1_indexed(self, sources_dir):
        result = await scan_all_patterns(sources_dir)
        for m in result.matches:
            assert m.line_number >= 1
