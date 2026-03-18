"""Tests for src/extraction/deeplinks.py"""

import json
from pathlib import Path

import pytest

from src.extraction.deeplinks import scan_deeplinks
from src.models import (
    ComponentData,
    DeepLinkMap,
    IntentFilterData,
    ManifestData,
)


def make_ifd(**kw) -> IntentFilterData:
    defaults = dict(
        actions=["android.intent.action.VIEW"],
        categories=["android.intent.category.DEFAULT"],
        data_schemes=[], data_hosts=[],
        data_paths=[], data_path_types=[], data_mime_types=[],
        auto_verify=False,
    )
    return IntentFilterData(**{**defaults, **kw})


def make_component(name="com.example.app.MainActivity", **kw) -> ComponentData:
    defaults = dict(
        name=name, short_name=".MainActivity", type="activity",
        exported=True, exported_reason="explicit_true", permission=None,
        intent_filters=[], launch_mode=None, task_affinity=None,
        authority=None, authorities=[], read_permission=None,
        write_permission=None, grant_uri_permissions=False, path_permissions=[],
    )
    return ComponentData(**{**defaults, **kw})


def make_manifest(components: list[ComponentData], tmp_path: Path) -> ManifestData:
    xml_path = tmp_path / "decompiled" / "AndroidManifest.xml"
    xml_path.parent.mkdir(parents=True, exist_ok=True)
    xml_path.write_text("")
    return ManifestData(
        package="com.example.app", min_sdk=21, target_sdk=33,
        app_flags={}, permissions_used=[], permissions_declared=[],
        dangerous_permissions=[], components=components, raw_xml_path=xml_path,
    )


class TestScanDeeplinks:
    async def test_returns_deeplink_map(self, tmp_path):
        manifest = make_manifest([], tmp_path)
        result = await scan_deeplinks(manifest)
        assert isinstance(result, DeepLinkMap)

    async def test_empty_manifest(self, tmp_path):
        manifest = make_manifest([], tmp_path)
        result = await scan_deeplinks(manifest)
        assert result.total_deeplinks == 0
        assert result.deeplinks == []

    async def test_no_scheme_filter_ignored(self, tmp_path):
        # Filter without scheme produces no deep link entries
        ifd = make_ifd(data_schemes=[])
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        assert result.total_deeplinks == 0

    async def test_custom_scheme_counted(self, tmp_path):
        ifd = make_ifd(data_schemes=["myapp"], data_hosts=["open"])
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        assert result.total_deeplinks == 1
        assert result.custom_scheme_count == 1

    async def test_http_scheme_is_http(self, tmp_path):
        ifd = make_ifd(data_schemes=["https"], data_hosts=["example.com"])
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        entry = result.deeplinks[0]
        assert entry.is_http is True
        assert result.custom_scheme_count == 0

    async def test_browsable_flag_set(self, tmp_path):
        ifd = make_ifd(
            data_schemes=["https"], data_hosts=["example.com"],
            categories=["android.intent.category.BROWSABLE", "android.intent.category.DEFAULT"],
        )
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        assert result.browsable_count == 1
        assert result.deeplinks[0].is_browsable is True

    async def test_cartesian_product_schemes_hosts(self, tmp_path):
        ifd = make_ifd(
            data_schemes=["myapp", "myapp-debug"],
            data_hosts=["open", "deeplink"],
        )
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        # 2 schemes x 2 hosts = 4 templates
        templates = result.deeplinks[0].uri_templates
        assert len(templates) == 4
        assert "myapp://open/" in templates
        assert "myapp://deeplink/" in templates
        assert "myapp-debug://open/" in templates
        assert "myapp-debug://deeplink/" in templates

    async def test_cartesian_product_with_paths(self, tmp_path):
        ifd = make_ifd(
            data_schemes=["myapp"],
            data_hosts=["open"],
            data_path_types=[
                {"value": "/product/", "type": "prefix"},
                {"value": "/user/", "type": "prefix"},
            ],
        )
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        templates = result.deeplinks[0].uri_templates
        assert len(templates) == 2
        assert any("/product/" in t for t in templates)
        assert any("/user/" in t for t in templates)

    async def test_prefix_path_gets_param_placeholder(self, tmp_path):
        ifd = make_ifd(
            data_schemes=["myapp"],
            data_hosts=["open"],
            data_path_types=[{"value": "/product/", "type": "prefix"}],
        )
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        template = result.deeplinks[0].uri_templates[0]
        assert "{param}" in template

    async def test_exact_path_no_param_placeholder(self, tmp_path):
        ifd = make_ifd(
            data_schemes=["myapp"],
            data_hosts=["open"],
            data_path_types=[{"value": "/exact/path", "type": "exact"}],
        )
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        template = result.deeplinks[0].uri_templates[0]
        assert "{param}" not in template

    async def test_scheme_no_host_triple_slash(self, tmp_path):
        ifd = make_ifd(data_schemes=["myapp"], data_hosts=[])
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        template = result.deeplinks[0].uri_templates[0]
        assert template.startswith("myapp:///")

    async def test_risk_note_custom_scheme(self, tmp_path):
        ifd = make_ifd(data_schemes=["myapp"], data_hosts=["open"])
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        assert "custom_scheme_no_verification" in result.deeplinks[0].risk_notes

    async def test_risk_note_http_no_autoverify(self, tmp_path):
        ifd = make_ifd(
            data_schemes=["https"], data_hosts=["example.com"],
            auto_verify=False,
        )
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        assert "http_no_autoverify" in result.deeplinks[0].risk_notes

    async def test_no_http_no_autoverify_when_autoverified(self, tmp_path):
        ifd = make_ifd(
            data_schemes=["https"], data_hosts=["example.com"],
            auto_verify=True,
        )
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        assert "http_no_autoverify" not in result.deeplinks[0].risk_notes

    async def test_risk_note_debug_scheme(self, tmp_path):
        ifd = make_ifd(data_schemes=["myapp-debug"], data_hosts=["open"])
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        assert "debug_scheme" in result.deeplinks[0].risk_notes

    async def test_deduplication_across_filters(self, tmp_path):
        ifd1 = make_ifd(data_schemes=["myapp"], data_hosts=["open"])
        ifd2 = make_ifd(data_schemes=["myapp"], data_hosts=["open"])
        comp = make_component(intent_filters=[ifd1, ifd2])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        # Duplicate templates should not appear
        all_templates = [t for e in result.deeplinks for t in e.uri_templates]
        assert len(all_templates) == len(set(all_templates))

    async def test_verified_true_for_autoverified_http(self, tmp_path):
        ifd = make_ifd(
            data_schemes=["https"], data_hosts=["example.com"],
            auto_verify=True,
        )
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        assert result.deeplinks[0].is_verified is True

    async def test_verified_none_for_custom_scheme(self, tmp_path):
        ifd = make_ifd(data_schemes=["myapp"], data_hosts=["open"])
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        assert result.deeplinks[0].is_verified is None

    async def test_deeplinks_json_written(self, tmp_path):
        ifd = make_ifd(data_schemes=["myapp"], data_hosts=["open"])
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        await scan_deeplinks(manifest)
        out = tmp_path / "surfaces" / "deeplinks.json"
        assert out.exists()
        data = json.loads(out.read_text())
        assert "total_deeplinks" in data
        assert "deeplinks" in data

    async def test_component_and_type_recorded(self, tmp_path):
        ifd = make_ifd(data_schemes=["myapp"], data_hosts=["open"])
        comp = make_component(name="com.example.MainActivity", type="activity", intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_deeplinks(manifest)
        entry = result.deeplinks[0]
        assert entry.component == "com.example.MainActivity"
        assert entry.component_type == "activity"
