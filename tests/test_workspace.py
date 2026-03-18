"""Tests for src/extraction/workspace.py"""

import json
from pathlib import Path

import pytest

from src.constants import WORKSPACE_DIRS
from src.extraction.workspace import cleanup_workspace, init_workspace
from src.models import WorkspaceInfo


def make_apk(tmp_path: Path, name: str = "test.apk") -> Path:
    p = tmp_path / name
    p.write_bytes(b"PK\x03\x04" + b"\x00" * 100)   # fake APK bytes
    return p


# ---------------------------------------------------------------------------
# init_workspace
# ---------------------------------------------------------------------------

class TestInitWorkspace:
    async def test_returns_workspace_info(self, tmp_path):
        apk = make_apk(tmp_path)
        ws = await init_workspace(str(apk), base_dir=str(tmp_path / "ws"))
        assert isinstance(ws, WorkspaceInfo)

    async def test_workspace_dirs_created(self, tmp_path):
        apk = make_apk(tmp_path)
        ws = await init_workspace(str(apk), base_dir=str(tmp_path / "ws"))
        for d in WORKSPACE_DIRS:
            assert (ws.workspace_dir / d).is_dir(), f"Missing dir: {d}"

    async def test_nested_dirs_created(self, tmp_path):
        apk = make_apk(tmp_path)
        ws = await init_workspace(str(apk), base_dir=str(tmp_path / "ws"))
        assert (ws.workspace_dir / "evidence" / "bundles").is_dir()
        assert (ws.workspace_dir / "findings" / "component").is_dir()
        assert (ws.workspace_dir / "findings" / "final").is_dir()

    async def test_apk_copied(self, tmp_path):
        apk = make_apk(tmp_path)
        ws = await init_workspace(str(apk), base_dir=str(tmp_path / "ws"))
        assert ws.apk_copy_path.exists()
        assert ws.apk_copy_path.read_bytes() == apk.read_bytes()

    async def test_sha256_is_hex_64_chars(self, tmp_path):
        apk = make_apk(tmp_path)
        ws = await init_workspace(str(apk), base_dir=str(tmp_path / "ws"))
        assert len(ws.apk_sha256) == 64
        assert all(c in "0123456789abcdef" for c in ws.apk_sha256)

    async def test_size_bytes_correct(self, tmp_path):
        apk = make_apk(tmp_path)
        ws = await init_workspace(str(apk), base_dir=str(tmp_path / "ws"))
        assert ws.apk_size_bytes == apk.stat().st_size

    async def test_size_human_is_string(self, tmp_path):
        apk = make_apk(tmp_path)
        ws = await init_workspace(str(apk), base_dir=str(tmp_path / "ws"))
        assert isinstance(ws.apk_size_human, str)
        assert any(u in ws.apk_size_human for u in ["B", "KB", "MB"])

    async def test_run_id_12_hex_chars(self, tmp_path):
        apk = make_apk(tmp_path)
        ws = await init_workspace(str(apk), base_dir=str(tmp_path / "ws"))
        assert isinstance(ws.run_id, str)
        assert len(ws.run_id) == 12
        assert all(c in "0123456789abcdef" for c in ws.run_id)

    async def test_run_json_written(self, tmp_path):
        apk = make_apk(tmp_path)
        ws = await init_workspace(str(apk), base_dir=str(tmp_path / "ws"))
        run_json = ws.workspace_dir / "logs" / "run.json"
        assert run_json.exists()
        data = json.loads(run_json.read_text())
        assert data["run_id"] == ws.run_id
        assert data["apk_sha256"] == ws.apk_sha256

    async def test_tools_dict_populated(self, tmp_path):
        apk = make_apk(tmp_path)
        ws = await init_workspace(str(apk), base_dir=str(tmp_path / "ws"))
        assert isinstance(ws.tools, dict)
        assert "jadx" in ws.tools
        assert "aapt2" in ws.tools
        assert "adb" in ws.tools

    async def test_created_at_is_iso8601(self, tmp_path):
        apk = make_apk(tmp_path)
        ws = await init_workspace(str(apk), base_dir=str(tmp_path / "ws"))
        from datetime import datetime
        # Should parse without error
        datetime.fromisoformat(ws.created_at)

    async def test_raises_on_nonexistent_apk(self, tmp_path):
        with pytest.raises(ValueError, match="does not exist"):
            await init_workspace(str(tmp_path / "missing.apk"), base_dir=str(tmp_path / "ws"))

    async def test_raises_on_wrong_extension(self, tmp_path):
        f = tmp_path / "notanapk.zip"
        f.write_bytes(b"PK")
        with pytest.raises(ValueError, match=".apk"):
            await init_workspace(str(f), base_dir=str(tmp_path / "ws"))

    async def test_raises_if_workspace_exists_no_force(self, tmp_path):
        apk = make_apk(tmp_path)
        base = str(tmp_path / "ws")
        await init_workspace(str(apk), base_dir=base)
        with pytest.raises(FileExistsError):
            await init_workspace(str(apk), base_dir=base)

    async def test_force_overwrites_workspace(self, tmp_path):
        apk = make_apk(tmp_path)
        base = str(tmp_path / "ws")
        ws1 = await init_workspace(str(apk), base_dir=base)
        # Write a sentinel file
        sentinel = ws1.workspace_dir / "logs" / "old_sentinel.txt"
        sentinel.write_text("old")
        ws2 = await init_workspace(str(apk), base_dir=base, force=True)
        assert not sentinel.exists()
        assert ws2.workspace_dir == ws1.workspace_dir

    async def test_force_warning_recorded(self, tmp_path):
        apk = make_apk(tmp_path)
        base = str(tmp_path / "ws")
        await init_workspace(str(apk), base_dir=base)
        ws = await init_workspace(str(apk), base_dir=base, force=True)
        assert any("force" in w.lower() or "overwrite" in w.lower() for w in ws.warnings)

    async def test_warnings_list(self, tmp_path):
        apk = make_apk(tmp_path)
        ws = await init_workspace(str(apk), base_dir=str(tmp_path / "ws"))
        assert isinstance(ws.warnings, list)

    async def test_apk_original_path_set(self, tmp_path):
        apk = make_apk(tmp_path)
        ws = await init_workspace(str(apk), base_dir=str(tmp_path / "ws"))
        assert ws.apk_original_path == apk.resolve()

    async def test_different_apk_names_different_workspaces(self, tmp_path):
        apk1 = make_apk(tmp_path, "alpha.apk")
        apk2 = make_apk(tmp_path, "beta.apk")
        base = str(tmp_path / "ws")
        ws1 = await init_workspace(str(apk1), base_dir=base)
        ws2 = await init_workspace(str(apk2), base_dir=base)
        assert ws1.workspace_dir != ws2.workspace_dir


# ---------------------------------------------------------------------------
# cleanup_workspace
# ---------------------------------------------------------------------------

class TestCleanupWorkspace:
    async def _make_ws(self, tmp_path):
        apk = make_apk(tmp_path)
        return await init_workspace(str(apk), base_dir=str(tmp_path / "ws"))

    async def test_returns_dict_with_deleted_and_kept(self, tmp_path):
        ws = await self._make_ws(tmp_path)
        result = await cleanup_workspace(str(ws.workspace_dir))
        assert "deleted" in result
        assert "kept" in result

    async def test_keep_reports_true_preserves_report(self, tmp_path):
        ws = await self._make_ws(tmp_path)
        sentinel = ws.workspace_dir / "report" / "summary.json"
        sentinel.write_text("{}")
        await cleanup_workspace(str(ws.workspace_dir), keep_reports=True)
        assert sentinel.exists()

    async def test_keep_reports_false_deletes_report(self, tmp_path):
        ws = await self._make_ws(tmp_path)
        sentinel = ws.workspace_dir / "report" / "summary.json"
        sentinel.write_text("{}")
        await cleanup_workspace(str(ws.workspace_dir), keep_reports=False)
        assert not sentinel.exists()

    async def test_deleted_list_nonempty(self, tmp_path):
        ws = await self._make_ws(tmp_path)
        result = await cleanup_workspace(str(ws.workspace_dir), keep_reports=False)
        assert len(result["deleted"]) > 0
