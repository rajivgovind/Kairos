"""Tests for src/extraction/manifest.py"""

import json
from pathlib import Path

import pytest

from src.extraction.manifest import parse_manifest
from src.models import ApkMeta, ComponentData, ManifestData


def make_apk_meta(**kw) -> ApkMeta:
    defaults = dict(
        package_name="com.example.app",
        version_code=1, version_name="1.0",
        min_sdk=21, target_sdk=33, compile_sdk=None,
        is_debuggable=False, allow_backup=True, uses_cleartext=None,
        permissions_used=[], permissions_declared=[],
        native_code=[], signing_versions=[],
    )
    return ApkMeta(**{**defaults, **kw})


def write_manifest(decompiled_dir: Path, xml_content: str) -> Path:
    """Write AndroidManifest.xml to the expected location."""
    p = decompiled_dir / "AndroidManifest.xml"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(xml_content, encoding="utf-8")
    return p


MINIMAL_MANIFEST = """\
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33" />
    <application android:debuggable="false" android:allowBackup="true">
        <activity android:name=".MainActivity" android:exported="true" />
    </application>
</manifest>
"""

FULL_MANIFEST = """\
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33" />
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.CAMERA" />
    <permission android:name="com.example.app.MY_PERM" />
    <application
        android:debuggable="true"
        android:allowBackup="false"
        android:usesCleartextTraffic="true"
        android:networkSecurityConfig="@xml/network_security_config">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter android:autoVerify="true">
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="https" android:host="example.com" android:pathPrefix="/app/" />
            </intent-filter>
        </activity>
        <activity android:name=".SecretActivity" android:exported="false" />
        <receiver android:name=".MyReceiver" android:exported="true"
            android:permission="com.example.PERM">
            <intent-filter>
                <action android:name="com.example.ACTION" />
            </intent-filter>
        </receiver>
        <service android:name=".MyService" android:exported="false" />
        <provider
            android:name=".MyProvider"
            android:authorities="com.example.app.provider;com.example.app.provider2"
            android:exported="true"
            android:grantUriPermissions="true"
            android:readPermission="com.example.READ" />
    </application>
</manifest>
"""

IMPLICIT_EXPORT_MANIFEST = """\
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="30" />
    <application>
        <activity android:name=".ImplicitActivity">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
            </intent-filter>
        </activity>
        <activity android:name=".NoFilterActivity" />
    </application>
</manifest>
"""

DOTTED_NAME_MANIFEST = """\
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33" />
    <application>
        <activity android:name="NoDotActivity" android:exported="true" />
        <activity android:name="com.other.Fully" android:exported="false" />
    </application>
</manifest>
"""


class TestParseManifest:
    async def test_returns_manifest_data(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, MINIMAL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        assert isinstance(result, ManifestData)

    async def test_package_name(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, MINIMAL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        assert result.package == "com.example.app"

    async def test_sdk_versions(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, MINIMAL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        assert result.min_sdk == 21
        assert result.target_sdk == 33

    async def test_permissions_used(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        assert "android.permission.INTERNET" in result.permissions_used
        assert "android.permission.CAMERA" in result.permissions_used

    async def test_permissions_declared(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        assert "com.example.app.MY_PERM" in result.permissions_declared

    async def test_dangerous_permissions(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        assert "android.permission.CAMERA" in result.dangerous_permissions
        assert "android.permission.INTERNET" in result.dangerous_permissions

    async def test_app_flags_debuggable(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        assert result.app_flags["debuggable"] is True

    async def test_app_flags_allow_backup(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        assert result.app_flags["allowBackup"] is False

    async def test_app_flags_cleartext(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        assert result.app_flags["usesCleartextTraffic"] is True

    async def test_app_flags_nsc_ref(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        assert result.app_flags.get("networkSecurityConfig") == "@xml/network_security_config"

    async def test_components_parsed(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        assert len(result.components) >= 4

    async def test_exported_explicit_true(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        main = next(c for c in result.components if "MainActivity" in c.name)
        assert main.exported is True
        assert main.exported_reason == "explicit_true"

    async def test_exported_explicit_false(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        secret = next(c for c in result.components if "SecretActivity" in c.name)
        assert secret.exported is False
        assert secret.exported_reason == "explicit_false"

    async def test_implicit_export_with_filter(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, IMPLICIT_EXPORT_MANIFEST)
        result = await parse_manifest(d, make_apk_meta(target_sdk=30))
        implicit = next(c for c in result.components if "ImplicitActivity" in c.name)
        assert implicit.exported is True
        assert implicit.exported_reason == "implicit_has_filter"

    async def test_implicit_no_filter_not_exported(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, IMPLICIT_EXPORT_MANIFEST)
        result = await parse_manifest(d, make_apk_meta(target_sdk=30))
        no_filter = next(c for c in result.components if "NoFilterActivity" in c.name)
        assert no_filter.exported is False
        assert no_filter.exported_reason == "implicit_no_filter"

    async def test_intent_filter_actions(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        main = next(c for c in result.components if "MainActivity" in c.name)
        assert len(main.intent_filters) == 1
        assert "android.intent.action.VIEW" in main.intent_filters[0].actions

    async def test_intent_filter_categories(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        main = next(c for c in result.components if "MainActivity" in c.name)
        ifd = main.intent_filters[0]
        assert "android.intent.category.BROWSABLE" in ifd.categories

    async def test_intent_filter_data_schemes(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        main = next(c for c in result.components if "MainActivity" in c.name)
        ifd = main.intent_filters[0]
        assert "https" in ifd.data_schemes

    async def test_intent_filter_auto_verify(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        main = next(c for c in result.components if "MainActivity" in c.name)
        assert main.intent_filters[0].auto_verify is True

    async def test_provider_authorities(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        provider = next(c for c in result.components if c.type == "provider")
        assert "com.example.app.provider" in provider.authorities
        assert "com.example.app.provider2" in provider.authorities

    async def test_provider_grant_uri_permissions(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        provider = next(c for c in result.components if c.type == "provider")
        assert provider.grant_uri_permissions is True

    async def test_provider_read_permission(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        provider = next(c for c in result.components if c.type == "provider")
        assert provider.read_permission == "com.example.READ"

    async def test_component_permission_attribute(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        receiver = next(c for c in result.components if c.type == "receiver")
        assert receiver.permission == "com.example.PERM"

    async def test_name_resolution_leading_dot(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, MINIMAL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        main = result.components[0]
        assert main.name == "com.example.app.MainActivity"

    async def test_name_resolution_no_dot(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, DOTTED_NAME_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        nodot = next(c for c in result.components if "NoDotActivity" in c.name)
        assert nodot.name == "com.example.app.NoDotActivity"

    async def test_name_resolution_fully_qualified(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, DOTTED_NAME_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        fully = next(c for c in result.components if "com.other.Fully" in c.name)
        assert fully.name == "com.other.Fully"

    async def test_manifest_json_written(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, MINIMAL_MANIFEST)
        await parse_manifest(d, make_apk_meta())
        manifest_json = tmp_path / "manifest" / "manifest.json"
        assert manifest_json.exists()
        data = json.loads(manifest_json.read_text())
        assert data["package"] == "com.example.app"

    async def test_raw_xml_path_set(self, tmp_path):
        d = tmp_path / "decompiled"
        p = write_manifest(d, MINIMAL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        assert result.raw_xml_path == p

    async def test_raises_if_no_manifest(self, tmp_path):
        d = tmp_path / "decompiled"
        d.mkdir(parents=True)
        with pytest.raises(FileNotFoundError):
            await parse_manifest(d, make_apk_meta())

    async def test_manifest_in_resources_subdir(self, tmp_path):
        d = tmp_path / "decompiled"
        p = d / "resources" / "AndroidManifest.xml"
        p.parent.mkdir(parents=True)
        p.write_text(MINIMAL_MANIFEST, encoding="utf-8")
        result = await parse_manifest(d, make_apk_meta())
        assert result.raw_xml_path == p

    async def test_component_types_classified(self, tmp_path):
        d = tmp_path / "decompiled"
        write_manifest(d, FULL_MANIFEST)
        result = await parse_manifest(d, make_apk_meta())
        types = {c.type for c in result.components}
        assert "activity" in types
        assert "receiver" in types
        assert "service" in types
        assert "provider" in types
