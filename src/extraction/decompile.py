"""Module 4: Decompilation via jadx and DEX string extraction."""

from __future__ import annotations

import tempfile
import zipfile
from pathlib import Path

from src.models import DecompileResult, DexStringsResult
from src.utils.helpers import run_cmd


async def decompile_jadx(
    apk_path: Path,
    out_dir: Path,
    extra_args: list[str] | None = None,
) -> DecompileResult:
    """Decompile an APK with jadx."""
    log_path = out_dir.parent / "logs" / "jadx.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        "jadx",
        "-d", str(out_dir),
        "--show-bad-code",
        "--no-imports",
        str(apk_path),
    ]
    if extra_args:
        cmd.extend(extra_args)

    rc, stdout, stderr = await run_cmd(cmd, timeout=600)
    log_content = stdout + stderr
    log_path.write_text(log_content, encoding="utf-8")

    sources_dir = out_dir / "sources"
    resources_dir = out_dir / "resources"

    source_file_count = len(list(sources_dir.rglob("*.java"))) if sources_dir.exists() else 0

    error_count = sum(
        1 for line in log_content.splitlines()
        if "// jadx error" in line or "JADX WARNING" in line
    )

    success = rc == 0 and source_file_count > 0

    return DecompileResult(
        decompiled_dir=out_dir,
        sources_dir=sources_dir,
        resources_dir=resources_dir,
        source_file_count=source_file_count,
        error_count=error_count,
        log_path=log_path,
        success=success,
    )


async def extract_dex_strings(apk_path: Path, out_path: Path) -> DexStringsResult:
    """Extract raw strings from all DEX files in an APK."""
    out_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)

        # Unzip APK
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                zf.extractall(tmp)
        except (zipfile.BadZipFile, Exception):
            out_path.write_text("", encoding="utf-8")
            return DexStringsResult(strings_path=out_path, string_count=0, success=False)

        dex_files = list(tmp.rglob("*.dex"))
        if not dex_files:
            out_path.write_text("", encoding="utf-8")
            return DexStringsResult(strings_path=out_path, string_count=0, success=False)

        all_strings: set[str] = set()
        for dex in dex_files:
            rc, stdout, stderr = await run_cmd(["strings", str(dex)])
            if rc == 0 and stdout:
                for line in stdout.splitlines():
                    line = line.strip()
                    if line:
                        all_strings.add(line)

        sorted_strings = sorted(all_strings)
        out_path.write_text("\n".join(sorted_strings), encoding="utf-8")

    return DexStringsResult(
        strings_path=out_path,
        string_count=len(sorted_strings),
        success=True,
    )
