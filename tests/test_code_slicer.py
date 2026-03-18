"""Tests for src/indexing/code_slicer.py"""

from __future__ import annotations

import pytest
from pathlib import Path

from src.indexing.code_slicer import slice_component, slice_globals
from src.models import ManifestData, ComponentData, IntentFilterData


def _make_manifest(package="com.example.app", components=None):
    return ManifestData(
        package=package,
        min_sdk=21,
        target_sdk=33,
        app_flags={"applicationName": f"{package}.MyApp"},
        permissions_used=[],
        permissions_declared=[],
        dangerous_permissions=[],
        components=components or [],
        raw_xml_path=Path("manifest.xml"),
    )


def _make_component(name, ctype="activity"):
    return ComponentData(
        name=name, short_name=name.split(".")[-1], type=ctype,
        exported=True, exported_reason="explicit_true", permission=None,
        intent_filters=[], launch_mode=None, task_affinity=None,
        authority=None, authorities=[], read_permission=None,
        write_permission=None, grant_uri_permissions=False, path_permissions=[],
    )


@pytest.fixture
def sources_dir(tmp_path):
    """Create a mock sources directory with Java files."""
    src = tmp_path / "sources"
    pkg = src / "com" / "example" / "app"
    pkg.mkdir(parents=True)

    (pkg / "MainActivity.java").write_text(
        "package com.example.app;\n"
        "public class MainActivity extends BaseActivity {\n"
        "    private Helper helper;\n"
        "    public void onCreate() { helper.doStuff(); }\n"
        "}\n"
    )
    (pkg / "BaseActivity.java").write_text(
        "package com.example.app;\n"
        "public class BaseActivity {\n"
        "    public void init() {}\n"
        "}\n"
    )
    (pkg / "Helper.java").write_text(
        "package com.example.app;\n"
        "public class Helper {\n"
        "    public void doStuff() {}\n"
        "}\n"
    )
    (pkg / "MainActivity$InnerFragment.java").write_text(
        "package com.example.app;\n"
        "public class MainActivity$InnerFragment {\n"
        "}\n"
    )
    (pkg / "BuildConfig.java").write_text(
        "package com.example.app;\n"
        "public final class BuildConfig {\n"
        "    public static final String API_KEY = \"test\";\n"
        "}\n"
    )
    (pkg / "SecurityHelper.java").write_text(
        "package com.example.app;\n"
        "public class SecurityHelper {\n"
        "    public void encrypt() {}\n"
        "}\n"
    )
    (pkg / "MyApp.java").write_text(
        "package com.example.app;\n"
        "public class MyApp extends android.app.Application {}\n"
    )
    return src


class TestSliceComponent:
    @pytest.mark.asyncio
    async def test_resolves_primary(self, sources_dir):
        manifest = _make_manifest()
        result = await slice_component("com.example.app.MainActivity", sources_dir, manifest)
        assert result.primary_source is not None
        assert "MainActivity" in result.primary_source.content
        assert result.primary_source.relationship == "primary"

    @pytest.mark.asyncio
    async def test_finds_superclass(self, sources_dir):
        manifest = _make_manifest()
        result = await slice_component("com.example.app.MainActivity", sources_dir, manifest)
        dep_names = [d.relative_path for d in result.dependency_sources]
        assert any("BaseActivity" in n for n in dep_names)

    @pytest.mark.asyncio
    async def test_finds_inner_classes(self, sources_dir):
        manifest = _make_manifest()
        result = await slice_component("com.example.app.MainActivity", sources_dir, manifest)
        dep_names = [d.relative_path for d in result.dependency_sources]
        assert any("InnerFragment" in n for n in dep_names)
        inner = [d for d in result.dependency_sources if "InnerFragment" in d.relative_path]
        assert inner[0].relationship == "inner_class"

    @pytest.mark.asyncio
    async def test_finds_referenced_types(self, sources_dir):
        manifest = _make_manifest()
        result = await slice_component("com.example.app.MainActivity", sources_dir, manifest)
        dep_names = [d.relative_path for d in result.dependency_sources]
        assert any("Helper" in n for n in dep_names)

    @pytest.mark.asyncio
    async def test_missing_class(self, sources_dir):
        manifest = _make_manifest()
        result = await slice_component("com.example.app.NonExistent", sources_dir, manifest)
        assert result.primary_source is None
        assert len(result.resolution_errors) > 0
        assert result.total_lines == 0

    @pytest.mark.asyncio
    async def test_total_lines(self, sources_dir):
        manifest = _make_manifest()
        result = await slice_component("com.example.app.MainActivity", sources_dir, manifest)
        assert result.total_lines > 0
        total = result.primary_source.line_count + sum(d.line_count for d in result.dependency_sources)
        assert result.total_lines == total


class TestSliceGlobals:
    @pytest.mark.asyncio
    async def test_finds_build_config(self, sources_dir):
        manifest = _make_manifest()
        result = await slice_globals(sources_dir, manifest)
        assert result.build_config is not None
        assert "BuildConfig" in result.build_config.content

    @pytest.mark.asyncio
    async def test_finds_security_files(self, sources_dir):
        manifest = _make_manifest()
        result = await slice_globals(sources_dir, manifest)
        sec_names = [s.relative_path for s in result.security_related_files]
        assert any("Security" in n for n in sec_names)

    @pytest.mark.asyncio
    async def test_finds_application_class(self, sources_dir):
        manifest = _make_manifest()
        result = await slice_globals(sources_dir, manifest)
        assert result.application_class is not None
        assert "MyApp" in result.application_class.content

    @pytest.mark.asyncio
    async def test_total_files(self, sources_dir):
        manifest = _make_manifest()
        result = await slice_globals(sources_dir, manifest)
        expected = (1 if result.application_class else 0) + (1 if result.build_config else 0) + len(result.security_related_files)
        assert result.total_files == expected

    @pytest.mark.asyncio
    async def test_empty_sources_dir(self, tmp_path):
        empty = tmp_path / "empty"
        empty.mkdir()
        result = await slice_globals(empty)
        assert result.build_config is None
        assert result.security_related_files == []
