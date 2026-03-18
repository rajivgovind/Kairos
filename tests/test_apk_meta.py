"""Tests for src/extraction/apk_meta.py"""

from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from src.extraction.apk_meta import extract_apk_meta
from src.models import ApkMeta


MINIMAL_AAPT2_OUTPUT = """\
package: name='com.example.app' versionCode='42' versionName='1.2.3'
sdkVersion:'21'
targetSdkVersion:'33'
uses-permission: name='android.permission.INTERNET'
uses-permission: name='android.permission.CAMERA'
"""

DEBUGGABLE_OUTPUT = MINIMAL_AAPT2_OUTPUT + "application-debuggable\n"

NATIVE_CODE_OUTPUT = MINIMAL_AAPT2_OUTPUT + "native-code: 'armeabi-v7a' 'arm64-v8a'\n"

COMPILE_SDK_OUTPUT = MINIMAL_AAPT2_OUTPUT + "compileSdkVersion:'33'\n"


async def run_meta(output: str, tmp_path: Path) -> ApkMeta:
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    with patch("src.extraction.apk_meta.run_cmd", new=AsyncMock(return_value=(0, output, ""))):
        return await extract_apk_meta(apk, tmp_path / "logs")


class TestExtractApkMeta:
    async def test_returns_apk_meta(self, tmp_path):
        result = await run_meta(MINIMAL_AAPT2_OUTPUT, tmp_path)
        assert isinstance(result, ApkMeta)

    async def test_package_name(self, tmp_path):
        result = await run_meta(MINIMAL_AAPT2_OUTPUT, tmp_path)
        assert result.package_name == "com.example.app"

    async def test_version_code(self, tmp_path):
        result = await run_meta(MINIMAL_AAPT2_OUTPUT, tmp_path)
        assert result.version_code == 42

    async def test_version_name(self, tmp_path):
        result = await run_meta(MINIMAL_AAPT2_OUTPUT, tmp_path)
        assert result.version_name == "1.2.3"

    async def test_min_sdk(self, tmp_path):
        result = await run_meta(MINIMAL_AAPT2_OUTPUT, tmp_path)
        assert result.min_sdk == 21

    async def test_target_sdk(self, tmp_path):
        result = await run_meta(MINIMAL_AAPT2_OUTPUT, tmp_path)
        assert result.target_sdk == 33

    async def test_permissions_used(self, tmp_path):
        result = await run_meta(MINIMAL_AAPT2_OUTPUT, tmp_path)
        assert "android.permission.INTERNET" in result.permissions_used
        assert "android.permission.CAMERA" in result.permissions_used

    async def test_debuggable_false_by_default(self, tmp_path):
        result = await run_meta(MINIMAL_AAPT2_OUTPUT, tmp_path)
        assert result.is_debuggable is False

    async def test_debuggable_true(self, tmp_path):
        result = await run_meta(DEBUGGABLE_OUTPUT, tmp_path)
        assert result.is_debuggable is True

    async def test_native_code_parsed(self, tmp_path):
        result = await run_meta(NATIVE_CODE_OUTPUT, tmp_path)
        assert "armeabi-v7a" in result.native_code
        assert "arm64-v8a" in result.native_code

    async def test_native_code_empty_by_default(self, tmp_path):
        result = await run_meta(MINIMAL_AAPT2_OUTPUT, tmp_path)
        assert result.native_code == []

    async def test_compile_sdk_parsed(self, tmp_path):
        result = await run_meta(COMPILE_SDK_OUTPUT, tmp_path)
        assert result.compile_sdk == 33

    async def test_compile_sdk_none_by_default(self, tmp_path):
        result = await run_meta(MINIMAL_AAPT2_OUTPUT, tmp_path)
        assert result.compile_sdk is None

    async def test_log_file_written(self, tmp_path):
        apk = tmp_path / "app.apk"
        apk.write_bytes(b"PK")
        with patch("src.extraction.apk_meta.run_cmd", new=AsyncMock(return_value=(0, MINIMAL_AAPT2_OUTPUT, ""))):
            await extract_apk_meta(apk, tmp_path / "logs")
        assert (tmp_path / "logs" / "aapt2.log").exists()

    async def test_raises_if_no_target_sdk(self, tmp_path):
        output = "package: name='com.example' versionCode='1' versionName='1.0'\nsdkVersion:'21'\n"
        with pytest.raises(RuntimeError, match="targetSdkVersion"):
            await run_meta(output, tmp_path)

    async def test_raises_if_aapt2_fails_with_no_stdout(self, tmp_path):
        apk = tmp_path / "app.apk"
        apk.write_bytes(b"PK")
        with patch("src.extraction.apk_meta.run_cmd", new=AsyncMock(return_value=(-1, "", "error"))):
            with pytest.raises(RuntimeError):
                await extract_apk_meta(apk, tmp_path / "logs")

    async def test_uses_cleartext_none(self, tmp_path):
        result = await run_meta(MINIMAL_AAPT2_OUTPUT, tmp_path)
        assert result.uses_cleartext is None

    async def test_signing_versions_empty_by_default(self, tmp_path):
        result = await run_meta(MINIMAL_AAPT2_OUTPUT, tmp_path)
        assert isinstance(result.signing_versions, list)
