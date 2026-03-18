"""Integration tests for src/extraction/runner.py (Phase 1 pipeline)."""

import json
import zipfile
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from src.extraction.runner import run_extraction_pipeline
from src.models import ExtractionResult


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

MINIMAL_MANIFEST = """\
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33" />
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:debuggable="false" android:allowBackup="true">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="https" android:host="example.com" />
            </intent-filter>
        </activity>
    </application>
</manifest>
"""

AAPT2_OUTPUT = """\
package: name='com.example.app' versionCode='1' versionName='1.0'
sdkVersion:'21'
targetSdkVersion:'33'
uses-permission: name='android.permission.INTERNET'
"""


def make_fake_apk(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("classes.dex", "dex_content\n")
        zf.writestr("AndroidManifest.xml", MINIMAL_MANIFEST)
    return path


def setup_decompiled_dir(workspace_dir: Path) -> None:
    """Pre-create the decompiled structure with manifest so parse_manifest works."""
    decompiled = workspace_dir / "decompiled"
    manifest_path = decompiled / "AndroidManifest.xml"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(MINIMAL_MANIFEST, encoding="utf-8")
    (decompiled / "sources").mkdir(parents=True, exist_ok=True)
    (decompiled / "resources").mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestRunExtractionPipeline:
    async def test_returns_extraction_result(self, tmp_path):
        apk = make_fake_apk(tmp_path / "app.apk")

        with patch("src.extraction.runner.decompile_jadx", new=AsyncMock()) as mock_decompile, \
             patch("src.extraction.runner.extract_apk_meta", new=AsyncMock()) as mock_meta, \
             patch("src.extraction.runner.extract_dex_strings", new=AsyncMock()) as mock_dex:

            from src.models import DecompileResult, DexStringsResult, ApkMeta
            ws_dir = None

            async def fake_decompile(apk_path, out_dir, extra_args=None):
                nonlocal ws_dir
                ws_dir = out_dir.parent
                setup_decompiled_dir(out_dir.parent)
                return DecompileResult(
                    decompiled_dir=out_dir,
                    sources_dir=out_dir / "sources",
                    resources_dir=out_dir / "resources",
                    source_file_count=1,
                    error_count=0,
                    log_path=out_dir.parent / "logs" / "jadx.log",
                    success=True,
                )

            mock_decompile.side_effect = fake_decompile
            mock_meta.return_value = ApkMeta(
                package_name="com.example.app", version_code=1, version_name="1.0",
                min_sdk=21, target_sdk=33, compile_sdk=None, is_debuggable=False,
                allow_backup=True, uses_cleartext=None,
                permissions_used=["android.permission.INTERNET"],
                permissions_declared=[], native_code=[], signing_versions=[],
            )
            mock_dex.return_value = DexStringsResult(
                strings_path=Path("/tmp/strings.txt"), string_count=0, success=False,
            )

            result = await run_extraction_pipeline(
                str(apk), base_dir=str(tmp_path / "ws")
            )

        assert isinstance(result, ExtractionResult)

    async def test_static_analysis_json_written(self, tmp_path):
        apk = make_fake_apk(tmp_path / "app.apk")

        with patch("src.extraction.runner.decompile_jadx", new=AsyncMock()) as mock_decompile, \
             patch("src.extraction.runner.extract_apk_meta", new=AsyncMock()) as mock_meta, \
             patch("src.extraction.runner.extract_dex_strings", new=AsyncMock()) as mock_dex:

            from src.models import DecompileResult, DexStringsResult, ApkMeta

            async def fake_decompile(apk_path, out_dir, extra_args=None):
                setup_decompiled_dir(out_dir.parent)
                return DecompileResult(
                    decompiled_dir=out_dir,
                    sources_dir=out_dir / "sources",
                    resources_dir=out_dir / "resources",
                    source_file_count=0,
                    error_count=0,
                    log_path=out_dir.parent / "logs" / "jadx.log",
                    success=False,
                )

            mock_decompile.side_effect = fake_decompile
            mock_meta.return_value = ApkMeta(
                package_name="com.example.app", version_code=1, version_name="1.0",
                min_sdk=21, target_sdk=33, compile_sdk=None, is_debuggable=False,
                allow_backup=True, uses_cleartext=None,
                permissions_used=[], permissions_declared=[],
                native_code=[], signing_versions=[],
            )
            mock_dex.return_value = DexStringsResult(
                strings_path=Path("/tmp/strings.txt"), string_count=0, success=False,
            )

            result = await run_extraction_pipeline(
                str(apk), base_dir=str(tmp_path / "ws")
            )

        assert result.static_analysis_path.exists()
        data = json.loads(result.static_analysis_path.read_text())
        assert "package" in data
        assert "run_id" in data

    async def test_run_json_updated_after_pipeline(self, tmp_path):
        apk = make_fake_apk(tmp_path / "app.apk")

        with patch("src.extraction.runner.decompile_jadx", new=AsyncMock()) as mock_decompile, \
             patch("src.extraction.runner.extract_apk_meta", new=AsyncMock()) as mock_meta, \
             patch("src.extraction.runner.extract_dex_strings", new=AsyncMock()) as mock_dex:

            from src.models import DecompileResult, DexStringsResult, ApkMeta

            async def fake_decompile(apk_path, out_dir, extra_args=None):
                setup_decompiled_dir(out_dir.parent)
                return DecompileResult(
                    decompiled_dir=out_dir,
                    sources_dir=out_dir / "sources",
                    resources_dir=out_dir / "resources",
                    source_file_count=0,
                    error_count=0,
                    log_path=out_dir.parent / "logs" / "jadx.log",
                    success=False,
                )

            mock_decompile.side_effect = fake_decompile
            mock_meta.return_value = ApkMeta(
                package_name="com.example.app", version_code=1, version_name="1.0",
                min_sdk=21, target_sdk=33, compile_sdk=None, is_debuggable=False,
                allow_backup=True, uses_cleartext=None,
                permissions_used=[], permissions_declared=[],
                native_code=[], signing_versions=[],
            )
            mock_dex.return_value = DexStringsResult(
                strings_path=Path("/tmp/strings.txt"), string_count=0, success=False,
            )

            result = await run_extraction_pipeline(
                str(apk), base_dir=str(tmp_path / "ws")
            )

        run_json = result.workspace.workspace_dir / "logs" / "run.json"
        data = json.loads(run_json.read_text())
        assert data["status"] == "extraction_complete"
        assert "extraction" in data["phases_completed"]
        assert "extraction_duration_seconds" in data

    async def test_duration_seconds_positive(self, tmp_path):
        apk = make_fake_apk(tmp_path / "app.apk")

        with patch("src.extraction.runner.decompile_jadx", new=AsyncMock()) as mock_decompile, \
             patch("src.extraction.runner.extract_apk_meta", new=AsyncMock()) as mock_meta, \
             patch("src.extraction.runner.extract_dex_strings", new=AsyncMock()) as mock_dex:

            from src.models import DecompileResult, DexStringsResult, ApkMeta

            async def fake_decompile(apk_path, out_dir, extra_args=None):
                setup_decompiled_dir(out_dir.parent)
                return DecompileResult(
                    decompiled_dir=out_dir, sources_dir=out_dir / "sources",
                    resources_dir=out_dir / "resources", source_file_count=0,
                    error_count=0, log_path=out_dir.parent / "logs" / "jadx.log",
                    success=False,
                )

            mock_decompile.side_effect = fake_decompile
            mock_meta.return_value = ApkMeta(
                package_name="com.example.app", version_code=1, version_name="1.0",
                min_sdk=21, target_sdk=33, compile_sdk=None, is_debuggable=False,
                allow_backup=True, uses_cleartext=None, permissions_used=[],
                permissions_declared=[], native_code=[], signing_versions=[],
            )
            mock_dex.return_value = DexStringsResult(
                strings_path=Path("/tmp/strings.txt"), string_count=0, success=False,
            )

            result = await run_extraction_pipeline(
                str(apk), base_dir=str(tmp_path / "ws")
            )

        assert result.duration_seconds >= 0

    async def test_errors_list_on_decompile_failure(self, tmp_path):
        apk = make_fake_apk(tmp_path / "app.apk")

        with patch("src.extraction.runner.decompile_jadx", new=AsyncMock()) as mock_decompile, \
             patch("src.extraction.runner.extract_apk_meta", new=AsyncMock()) as mock_meta, \
             patch("src.extraction.runner.extract_dex_strings", new=AsyncMock()) as mock_dex:

            from src.models import DecompileResult, DexStringsResult, ApkMeta

            async def fake_decompile(apk_path, out_dir, extra_args=None):
                setup_decompiled_dir(out_dir.parent)
                return DecompileResult(
                    decompiled_dir=out_dir, sources_dir=out_dir / "sources",
                    resources_dir=out_dir / "resources", source_file_count=0,
                    error_count=5, log_path=out_dir.parent / "logs" / "jadx.log",
                    success=False,
                )

            mock_decompile.side_effect = fake_decompile
            mock_meta.return_value = ApkMeta(
                package_name="com.example.app", version_code=1, version_name="1.0",
                min_sdk=21, target_sdk=33, compile_sdk=None, is_debuggable=False,
                allow_backup=True, uses_cleartext=None, permissions_used=[],
                permissions_declared=[], native_code=[], signing_versions=[],
            )
            mock_dex.return_value = DexStringsResult(
                strings_path=Path("/tmp/strings.txt"), string_count=0, success=False,
            )

            result = await run_extraction_pipeline(
                str(apk), base_dir=str(tmp_path / "ws")
            )

        assert len(result.errors) > 0
        assert any("jadx" in e.lower() or "decompil" in e.lower() for e in result.errors)

    async def test_raises_if_apk_meta_fails(self, tmp_path):
        apk = make_fake_apk(tmp_path / "app.apk")

        with patch("src.extraction.runner.decompile_jadx", new=AsyncMock()) as mock_decompile, \
             patch("src.extraction.runner.extract_apk_meta", side_effect=RuntimeError("aapt2 failed")), \
             patch("src.extraction.runner.extract_dex_strings", new=AsyncMock()) as mock_dex:

            from src.models import DecompileResult, DexStringsResult

            async def fake_decompile(apk_path, out_dir, extra_args=None):
                setup_decompiled_dir(out_dir.parent)
                return DecompileResult(
                    decompiled_dir=out_dir, sources_dir=out_dir / "sources",
                    resources_dir=out_dir / "resources", source_file_count=0,
                    error_count=0, log_path=out_dir.parent / "logs" / "jadx.log",
                    success=False,
                )

            mock_decompile.side_effect = fake_decompile
            mock_dex.return_value = DexStringsResult(
                strings_path=Path("/tmp/strings.txt"), string_count=0, success=False,
            )

            with pytest.raises(RuntimeError, match="extract_apk_meta failed"):
                await run_extraction_pipeline(str(apk), base_dir=str(tmp_path / "ws"))

    async def test_all_result_fields_populated(self, tmp_path):
        apk = make_fake_apk(tmp_path / "app.apk")

        with patch("src.extraction.runner.decompile_jadx", new=AsyncMock()) as mock_decompile, \
             patch("src.extraction.runner.extract_apk_meta", new=AsyncMock()) as mock_meta, \
             patch("src.extraction.runner.extract_dex_strings", new=AsyncMock()) as mock_dex:

            from src.models import DecompileResult, DexStringsResult, ApkMeta

            async def fake_decompile(apk_path, out_dir, extra_args=None):
                setup_decompiled_dir(out_dir.parent)
                return DecompileResult(
                    decompiled_dir=out_dir, sources_dir=out_dir / "sources",
                    resources_dir=out_dir / "resources", source_file_count=0,
                    error_count=0, log_path=out_dir.parent / "logs" / "jadx.log",
                    success=False,
                )

            mock_decompile.side_effect = fake_decompile
            mock_meta.return_value = ApkMeta(
                package_name="com.example.app", version_code=1, version_name="1.0",
                min_sdk=21, target_sdk=33, compile_sdk=None, is_debuggable=False,
                allow_backup=True, uses_cleartext=None, permissions_used=[],
                permissions_declared=[], native_code=[], signing_versions=[],
            )
            mock_dex.return_value = DexStringsResult(
                strings_path=Path("/tmp/strings.txt"), string_count=0, success=False,
            )

            result = await run_extraction_pipeline(
                str(apk), base_dir=str(tmp_path / "ws")
            )

        assert result.workspace is not None
        assert result.apk_meta is not None
        assert result.decompile is not None
        assert result.dex_strings is not None
        assert result.manifest is not None
        assert result.surfaces is not None
        assert result.deeplinks is not None
        assert result.libraries is not None
        assert result.jni_boundaries is not None
        assert isinstance(result.errors, list)
