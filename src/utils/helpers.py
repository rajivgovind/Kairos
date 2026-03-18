"""Utility functions: hashing, subprocess, file I/O."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
from pathlib import Path


async def sha256_file(path: Path) -> str:
    """Compute SHA-256 of a file in 64KB chunks via executor."""
    loop = asyncio.get_running_loop()

    def _hash() -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()

    return await loop.run_in_executor(None, _hash)


async def file_size_bytes(path: Path) -> int:
    """Return file size in bytes."""
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, lambda: os.path.getsize(path))


def human_size(nbytes: int) -> str:
    """Convert bytes to human-readable string, e.g. 1048576 -> '1.0 MB'."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if nbytes < 1024:
            return f"{nbytes:.1f} {unit}"
        nbytes /= 1024
    return f"{nbytes:.1f} PB"


async def run_cmd(cmd: list[str], timeout: int = 120) -> tuple[int, str, str]:
    """Run a subprocess. Return (returncode, stdout, stderr). Never raises."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return proc.returncode, stdout.decode(errors="replace"), stderr.decode(errors="replace")
    except FileNotFoundError:
        return -1, "", f"command not found: {cmd[0]}"
    except TimeoutError:
        return -1, "", f"command timed out after {timeout}s: {' '.join(cmd)}"
    except Exception as exc:
        return -1, "", str(exc)


async def detect_tool_version(name: str, cmd: list[str]) -> str | None:
    """Return first non-empty output line of a version command, or None."""
    rc, stdout, stderr = await run_cmd(cmd, timeout=10)
    if rc == -1:
        return None
    output = stdout or stderr
    for line in output.splitlines():
        line = line.strip()
        if line:
            return line
    return None


def safe_copy(src: Path, dst: Path) -> Path:
    """Copy src to dst, creating parent directories as needed."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    return dst


def apk_stem(apk_path: Path) -> str:
    """Return a filesystem-safe stem from an APK path."""
    stem = apk_path.stem
    for ch in (" ", "/", "\\"):
        stem = stem.replace(ch, "_")
    return stem


def write_json(path: Path, data: dict | list) -> None:
    """Write dict/list to JSON with indent=2, creating parents as needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def read_json(path: Path) -> dict | list:
    """Read and parse a JSON file."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def read_file_text(path: Path, max_bytes: int = 102400) -> tuple[str, bool]:
    """Read a text file up to max_bytes. Return (content, was_truncated)."""
    with open(path, "rb") as f:
        raw = f.read(max_bytes + 1)
    was_truncated = len(raw) > max_bytes
    content = raw[:max_bytes].decode(errors="replace")
    return content, was_truncated


def resolve_class_path(fqcn: str, sources_dir: Path) -> Path | None:
    """Resolve a FQCN (dotted or slashed) to a .java file under sources_dir."""
    # Normalise to slash form
    normalised = fqcn.replace(".", "/")
    candidate = sources_dir / (normalised + ".java")
    if candidate.exists():
        return candidate
    return None
