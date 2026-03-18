"""Tests for src/extraction/decompile.py"""

import zipfile
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from src.extraction.decompile import decompile_jadx, extract_dex_strings
from src.models import DecompileResult, DexStringsResult


def make_fake_apk(path: Path) -> Path:
    """Create a minimal valid ZIP (fake APK) with a classes.dex stub."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("classes.dex", b"\x64\x65\x78\x0a".decode(errors="replace") + "hello world\nfoo bar\n")
        zf.writestr("AndroidManifest.xml", b"<manifest/>".decode())
    return path


# ---------------------------------------------------------------------------
# decompile_jadx
# ---------------------------------------------------------------------------

class TestDecompileJadx:
    async def test_returns_decompile_result(self, tmp_path):
        apk = tmp_path / "app.apk"
        apk.write_bytes(b"PK")
        out_dir = tmp_path / "decompiled"

        with patch("src.extraction.decompile.run_cmd", new=AsyncMock(return_value=(0, "", ""))):
            # No java files, so success=False but result still returned
            result = await decompile_jadx(apk, out_dir)
        assert isinstance(result, DecompileResult)

    async def test_success_false_when_no_java_files(self, tmp_path):
        apk = tmp_path / "app.apk"
        apk.write_bytes(b"PK")
        out_dir = tmp_path / "decompiled"

        with patch("src.extraction.decompile.run_cmd", new=AsyncMock(return_value=(0, "", ""))):
            result = await decompile_jadx(apk, out_dir)
        assert result.success is False
        assert result.source_file_count == 0

    async def test_success_true_when_java_files_exist(self, tmp_path):
        apk = tmp_path / "app.apk"
        apk.write_bytes(b"PK")
        out_dir = tmp_path / "decompiled"
        # Pre-create a fake java file
        (out_dir / "sources" / "com" / "example").mkdir(parents=True)
        (out_dir / "sources" / "com" / "example" / "Foo.java").write_text("class Foo {}")

        with patch("src.extraction.decompile.run_cmd", new=AsyncMock(return_value=(0, "", ""))):
            result = await decompile_jadx(apk, out_dir)
        assert result.success is True
        assert result.source_file_count == 1

    async def test_success_false_when_nonzero_rc(self, tmp_path):
        apk = tmp_path / "app.apk"
        apk.write_bytes(b"PK")
        out_dir = tmp_path / "decompiled"
        (out_dir / "sources").mkdir(parents=True)
        (out_dir / "sources" / "Foo.java").write_text("class Foo {}")

        with patch("src.extraction.decompile.run_cmd", new=AsyncMock(return_value=(1, "", "error"))):
            result = await decompile_jadx(apk, out_dir)
        assert result.success is False

    async def test_log_file_written(self, tmp_path):
        apk = tmp_path / "app.apk"
        apk.write_bytes(b"PK")
        out_dir = tmp_path / "decompiled"

        with patch("src.extraction.decompile.run_cmd", new=AsyncMock(return_value=(0, "jadx output", "warning"))):
            result = await decompile_jadx(apk, out_dir)
        assert result.log_path.exists()
        log_text = result.log_path.read_text()
        assert "jadx output" in log_text or "warning" in log_text

    async def test_error_count_from_log(self, tmp_path):
        apk = tmp_path / "app.apk"
        apk.write_bytes(b"PK")
        out_dir = tmp_path / "decompiled"
        log_output = "line1\n// jadx error here\nJADX WARNING: something\n// jadx error again\n"

        with patch("src.extraction.decompile.run_cmd", new=AsyncMock(return_value=(0, log_output, ""))):
            result = await decompile_jadx(apk, out_dir)
        assert result.error_count == 3  # 2 jadx errors + 1 JADX WARNING

    async def test_sources_and_resources_paths(self, tmp_path):
        apk = tmp_path / "app.apk"
        apk.write_bytes(b"PK")
        out_dir = tmp_path / "decompiled"

        with patch("src.extraction.decompile.run_cmd", new=AsyncMock(return_value=(0, "", ""))):
            result = await decompile_jadx(apk, out_dir)
        assert result.sources_dir == out_dir / "sources"
        assert result.resources_dir == out_dir / "resources"
        assert result.decompiled_dir == out_dir

    async def test_extra_args_passed(self, tmp_path):
        apk = tmp_path / "app.apk"
        apk.write_bytes(b"PK")
        out_dir = tmp_path / "decompiled"
        captured = []

        async def fake_run(cmd, timeout=120):
            captured.extend(cmd)
            return (0, "", "")

        with patch("src.extraction.decompile.run_cmd", new=fake_run):
            await decompile_jadx(apk, out_dir, extra_args=["--deobf"])
        assert "--deobf" in captured

    async def test_cmd_includes_required_flags(self, tmp_path):
        apk = tmp_path / "app.apk"
        apk.write_bytes(b"PK")
        out_dir = tmp_path / "decompiled"
        captured = []

        async def fake_run(cmd, timeout=120):
            captured.extend(cmd)
            return (0, "", "")

        with patch("src.extraction.decompile.run_cmd", new=fake_run):
            await decompile_jadx(apk, out_dir)
        assert "--show-bad-code" in captured
        assert "--no-imports" in captured
        assert "jadx" in captured

    async def test_timeout_600s(self, tmp_path):
        apk = tmp_path / "app.apk"
        apk.write_bytes(b"PK")
        out_dir = tmp_path / "decompiled"
        timeouts = []

        async def fake_run(cmd, timeout=120):
            timeouts.append(timeout)
            return (0, "", "")

        with patch("src.extraction.decompile.run_cmd", new=fake_run):
            await decompile_jadx(apk, out_dir)
        assert timeouts[0] == 600


# ---------------------------------------------------------------------------
# extract_dex_strings
# ---------------------------------------------------------------------------

class TestExtractDexStrings:
    async def test_returns_dex_strings_result(self, tmp_path):
        apk = make_fake_apk(tmp_path / "app.apk")
        out = tmp_path / "strings.txt"

        with patch("src.extraction.decompile.run_cmd", new=AsyncMock(return_value=(0, "hello\nworld\n", ""))):
            result = await extract_dex_strings(apk, out)
        assert isinstance(result, DexStringsResult)

    async def test_output_file_written(self, tmp_path):
        apk = make_fake_apk(tmp_path / "app.apk")
        out = tmp_path / "strings.txt"

        with patch("src.extraction.decompile.run_cmd", new=AsyncMock(return_value=(0, "foo\nbar\n", ""))):
            result = await extract_dex_strings(apk, out)
        assert out.exists()

    async def test_strings_deduplicated(self, tmp_path):
        apk = make_fake_apk(tmp_path / "app.apk")
        out = tmp_path / "strings.txt"

        with patch("src.extraction.decompile.run_cmd", new=AsyncMock(return_value=(0, "dup\ndup\nunique\n", ""))):
            result = await extract_dex_strings(apk, out)
        lines = [l for l in out.read_text().splitlines() if l]
        assert lines.count("dup") == 1

    async def test_strings_sorted(self, tmp_path):
        apk = make_fake_apk(tmp_path / "app.apk")
        out = tmp_path / "strings.txt"

        with patch("src.extraction.decompile.run_cmd", new=AsyncMock(return_value=(0, "zebra\napple\nmango\n", ""))):
            result = await extract_dex_strings(apk, out)
        lines = [l for l in out.read_text().splitlines() if l]
        assert lines == sorted(lines)

    async def test_bad_zip_returns_failure(self, tmp_path):
        apk = tmp_path / "bad.apk"
        apk.write_bytes(b"not a zip")
        out = tmp_path / "strings.txt"
        result = await extract_dex_strings(apk, out)
        assert result.success is False
        assert result.string_count == 0

    async def test_no_dex_files_returns_failure(self, tmp_path):
        apk = tmp_path / "nodex.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("res/layout/main.xml", "<layout/>")
        out = tmp_path / "strings.txt"
        result = await extract_dex_strings(apk, out)
        assert result.success is False

    async def test_strings_path_matches_out_path(self, tmp_path):
        apk = make_fake_apk(tmp_path / "app.apk")
        out = tmp_path / "out" / "strings.txt"
        with patch("src.extraction.decompile.run_cmd", new=AsyncMock(return_value=(0, "abc\n", ""))):
            result = await extract_dex_strings(apk, out)
        assert result.strings_path == out

    async def test_string_count_matches_output(self, tmp_path):
        apk = make_fake_apk(tmp_path / "app.apk")
        out = tmp_path / "strings.txt"
        with patch("src.extraction.decompile.run_cmd", new=AsyncMock(return_value=(0, "a\nb\nc\n", ""))):
            result = await extract_dex_strings(apk, out)
        assert result.string_count == len([l for l in out.read_text().splitlines() if l])
