"""Tests for src/extraction/surfaces.py"""

import json
from pathlib import Path

import pytest

from src.extraction.surfaces import scan_exported_surfaces
from src.models import (
    ComponentData,
    ExportedSurfaces,
    IntentFilterData,
    ManifestData,
)


def make_ifd(**kw) -> IntentFilterData:
    defaults = dict(
        actions=[], categories=[], data_schemes=[], data_hosts=[],
        data_paths=[], data_path_types=[], data_mime_types=[], auto_verify=False,
    )
    return IntentFilterData(**{**defaults, **kw})


def make_component(**kw) -> ComponentData:
    defaults = dict(
        name="com.example.app.MainActivity", short_name=".MainActivity",
        type="activity", exported=True, exported_reason="explicit_true",
        permission=None, intent_filters=[], launch_mode=None, task_affinity=None,
        authority=None, authorities=[], read_permission=None, write_permission=None,
        grant_uri_permissions=False, path_permissions=[],
    )
    return ComponentData(**{**defaults, **kw})


def make_manifest(components: list[ComponentData], tmp_path: Path, **kw) -> ManifestData:
    # Create a fake manifest xml path
    xml_path = tmp_path / "decompiled" / "AndroidManifest.xml"
    xml_path.parent.mkdir(parents=True, exist_ok=True)
    xml_path.write_text("")
    defaults = dict(
        package="com.example.app", min_sdk=21, target_sdk=33,
        app_flags={"debuggable": False},
        permissions_used=[], permissions_declared=[], dangerous_permissions=[],
        components=components, raw_xml_path=xml_path,
    )
    return ManifestData(**{**defaults, **kw})


class TestScanExportedSurfaces:
    async def test_returns_exported_surfaces(self, tmp_path):
        comp = make_component()
        manifest = make_manifest([comp], tmp_path)
        result = await scan_exported_surfaces(manifest)
        assert isinstance(result, ExportedSurfaces)

    async def test_total_components_count(self, tmp_path):
        comps = [
            make_component(name="com.example.A"),
            make_component(name="com.example.B", exported=False),
        ]
        manifest = make_manifest(comps, tmp_path)
        result = await scan_exported_surfaces(manifest)
        assert result.total_components == 2

    async def test_exported_count(self, tmp_path):
        comps = [
            make_component(name="com.example.A", exported=True),
            make_component(name="com.example.B", exported=False),
            make_component(name="com.example.C", exported=True),
        ]
        manifest = make_manifest(comps, tmp_path)
        result = await scan_exported_surfaces(manifest)
        assert result.exported_count == 2

    async def test_unexported_not_included(self, tmp_path):
        comps = [
            make_component(name="com.example.A", exported=True),
            make_component(name="com.example.B", exported=False),
        ]
        manifest = make_manifest(comps, tmp_path)
        result = await scan_exported_surfaces(manifest)
        names = [c.name for c in result.components]
        assert "com.example.A" in names
        assert "com.example.B" not in names

    async def test_unprotected_count(self, tmp_path):
        comps = [
            make_component(name="com.example.A", exported=True, permission=None),
            make_component(name="com.example.B", exported=True, permission="com.example.PERM"),
            make_component(name="com.example.C", exported=True, permission=None),
        ]
        manifest = make_manifest(comps, tmp_path)
        result = await scan_exported_surfaces(manifest)
        assert result.unprotected_count == 2

    async def test_risk_flag_exported_no_permission(self, tmp_path):
        comp = make_component(exported=True, permission=None)
        manifest = make_manifest([comp], tmp_path)
        result = await scan_exported_surfaces(manifest)
        assert "exported_no_permission" in result.components[0].risk_flags

    async def test_no_exported_no_permission_when_protected(self, tmp_path):
        comp = make_component(exported=True, permission="com.example.PERM")
        manifest = make_manifest([comp], tmp_path)
        result = await scan_exported_surfaces(manifest)
        assert "exported_no_permission" not in result.components[0].risk_flags

    async def test_risk_flag_browsable(self, tmp_path):
        ifd = make_ifd(
            categories=["android.intent.category.BROWSABLE"],
            data_schemes=["https"],
        )
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_exported_surfaces(manifest)
        ec = result.components[0]
        assert ec.is_browsable is True
        assert "browsable" in ec.risk_flags

    async def test_risk_flag_accepts_arbitrary_data(self, tmp_path):
        # Scheme but no host -> arbitrary data
        ifd = make_ifd(data_schemes=["myapp"], data_hosts=[])
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_exported_surfaces(manifest)
        assert "accepts_arbitrary_data" in result.components[0].risk_flags

    async def test_no_arbitrary_data_when_host_present(self, tmp_path):
        ifd = make_ifd(data_schemes=["https"], data_hosts=["example.com"])
        comp = make_component(intent_filters=[ifd])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_exported_surfaces(manifest)
        assert "accepts_arbitrary_data" not in result.components[0].risk_flags

    async def test_risk_flag_provider_world_readable(self, tmp_path):
        comp = make_component(
            type="provider", exported=True, permission=None,
            read_permission=None,
        )
        manifest = make_manifest([comp], tmp_path)
        result = await scan_exported_surfaces(manifest)
        assert "provider_world_readable" in result.components[0].risk_flags

    async def test_risk_flag_provider_grants_uri(self, tmp_path):
        comp = make_component(
            type="provider", exported=True,
            grant_uri_permissions=True,
        )
        manifest = make_manifest([comp], tmp_path)
        result = await scan_exported_surfaces(manifest)
        assert "provider_grants_uri" in result.components[0].risk_flags

    async def test_risk_flag_implicit_export(self, tmp_path):
        comp = make_component(exported_reason="implicit_has_filter")
        manifest = make_manifest([comp], tmp_path)
        result = await scan_exported_surfaces(manifest)
        assert "implicit_export" in result.components[0].risk_flags

    async def test_risk_flag_debuggable(self, tmp_path):
        comp = make_component()
        manifest = make_manifest(
            [comp], tmp_path,
            app_flags={"debuggable": True},
        )
        result = await scan_exported_surfaces(manifest)
        assert "debuggable_component" in result.components[0].risk_flags

    async def test_accepted_actions_union(self, tmp_path):
        ifd1 = make_ifd(actions=["android.intent.action.VIEW"])
        ifd2 = make_ifd(actions=["android.intent.action.SEND"])
        comp = make_component(intent_filters=[ifd1, ifd2])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_exported_surfaces(manifest)
        ec = result.components[0]
        assert "android.intent.action.VIEW" in ec.accepted_actions
        assert "android.intent.action.SEND" in ec.accepted_actions

    async def test_accepted_schemes_union(self, tmp_path):
        ifd1 = make_ifd(data_schemes=["https"])
        ifd2 = make_ifd(data_schemes=["myapp"])
        comp = make_component(intent_filters=[ifd1, ifd2])
        manifest = make_manifest([comp], tmp_path)
        result = await scan_exported_surfaces(manifest)
        ec = result.components[0]
        assert "https" in ec.accepted_schemes
        assert "myapp" in ec.accepted_schemes

    async def test_exported_components_json_written(self, tmp_path):
        comp = make_component()
        manifest = make_manifest([comp], tmp_path)
        await scan_exported_surfaces(manifest)
        out = tmp_path / "surfaces" / "exported_components.json"
        assert out.exists()
        data = json.loads(out.read_text())
        assert "exported_count" in data
        assert "components" in data

    async def test_empty_manifest(self, tmp_path):
        manifest = make_manifest([], tmp_path)
        result = await scan_exported_surfaces(manifest)
        assert result.exported_count == 0
        assert result.unprotected_count == 0
        assert result.components == []
