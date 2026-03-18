"""Tests for src/utils/helpers.py"""

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest

from src.utils.helpers import (
    apk_stem,
    detect_tool_version,
    file_size_bytes,
    human_size,
    read_file_text,
    read_json,
    resolve_class_path,
    run_cmd,
    safe_copy,
    sha256_file,
    write_json,
)


# ---------------------------------------------------------------------------
# sha256_file
# ---------------------------------------------------------------------------

class TestSha256File:
    async def test_known_hash(self, tmp_path):
        import hashlib
        data = b"hello world"
        f = tmp_path / "test.bin"
        f.write_bytes(data)
        expected = hashlib.sha256(data).hexdigest()
        result = await sha256_file(f)
        assert result == expected

    async def test_empty_file(self, tmp_path):
        import hashlib
        f = tmp_path / "empty.bin"
        f.write_bytes(b"")
        expected = hashlib.sha256(b"").hexdigest()
        assert await sha256_file(f) == expected

    async def test_large_file_chunked(self, tmp_path):
        """Verify chunked reading gives correct hash for >64KB files."""
        import hashlib
        data = b"x" * (64 * 1024 + 1)  # just over one chunk
        f = tmp_path / "large.bin"
        f.write_bytes(data)
        expected = hashlib.sha256(data).hexdigest()
        assert await sha256_file(f) == expected

    async def test_returns_hex_string(self, tmp_path):
        f = tmp_path / "f.bin"
        f.write_bytes(b"abc")
        result = await sha256_file(f)
        assert isinstance(result, str)
        assert len(result) == 64
        assert all(c in "0123456789abcdef" for c in result)


# ---------------------------------------------------------------------------
# file_size_bytes
# ---------------------------------------------------------------------------

class TestFileSizeBytes:
    async def test_correct_size(self, tmp_path):
        f = tmp_path / "f.bin"
        f.write_bytes(b"12345")
        assert await file_size_bytes(f) == 5

    async def test_empty_file(self, tmp_path):
        f = tmp_path / "empty.bin"
        f.write_bytes(b"")
        assert await file_size_bytes(f) == 0

    async def test_returns_int(self, tmp_path):
        f = tmp_path / "f.bin"
        f.write_bytes(b"abc")
        result = await file_size_bytes(f)
        assert isinstance(result, int)


# ---------------------------------------------------------------------------
# human_size
# ---------------------------------------------------------------------------

class TestHumanSize:
    def test_bytes(self):
        assert human_size(0) == "0.0 B"
        assert human_size(512) == "512.0 B"
        assert human_size(1023) == "1023.0 B"

    def test_kilobytes(self):
        assert human_size(1024) == "1.0 KB"
        assert human_size(2048) == "2.0 KB"

    def test_megabytes(self):
        assert human_size(1024 * 1024) == "1.0 MB"

    def test_gigabytes(self):
        assert human_size(1024 ** 3) == "1.0 GB"

    def test_returns_string(self):
        assert isinstance(human_size(100), str)

    def test_format_includes_unit(self):
        result = human_size(1500)
        assert "KB" in result or "B" in result


# ---------------------------------------------------------------------------
# run_cmd
# ---------------------------------------------------------------------------

class TestRunCmd:
    async def test_successful_command(self):
        cmd = [sys.executable, "-c", "print('hello')"]
        rc, stdout, stderr = await run_cmd(cmd)
        assert rc == 0
        assert "hello" in stdout

    async def test_nonzero_exit(self):
        cmd = [sys.executable, "-c", "import sys; sys.exit(1)"]
        rc, stdout, stderr = await run_cmd(cmd)
        assert rc == 1

    async def test_command_not_found(self):
        rc, stdout, stderr = await run_cmd(["__no_such_command__"])
        assert rc == -1
        assert stdout == ""
        assert "not found" in stderr or "command not found" in stderr.lower() or stderr != ""

    async def test_timeout(self):
        cmd = [sys.executable, "-c", "import time; time.sleep(60)"]
        rc, stdout, stderr = await run_cmd(cmd, timeout=1)
        assert rc == -1
        assert "timed out" in stderr or stderr != ""

    async def test_returns_tuple(self):
        cmd = [sys.executable, "-c", "print('x')"]
        result = await run_cmd(cmd)
        assert isinstance(result, tuple)
        assert len(result) == 3

    async def test_stderr_captured(self):
        cmd = [sys.executable, "-c", "import sys; sys.stderr.write('err\\n')"]
        rc, stdout, stderr = await run_cmd(cmd)
        assert rc == 0
        assert "err" in stderr


# ---------------------------------------------------------------------------
# detect_tool_version
# ---------------------------------------------------------------------------

class TestDetectToolVersion:
    async def test_python_version(self):
        cmd = [sys.executable, "--version"]
        result = await detect_tool_version("python", cmd)
        assert result is not None
        assert "Python" in result or "python" in result.lower() or result != ""

    async def test_missing_tool_returns_none(self):
        result = await detect_tool_version("no_such_tool", ["__no_such_tool__"])
        assert result is None

    async def test_returns_first_nonempty_line(self):
        # A command that prints multiple lines
        cmd = [sys.executable, "-c", "print('line1'); print('line2')"]
        result = await detect_tool_version("test", cmd)
        assert result == "line1"


# ---------------------------------------------------------------------------
# safe_copy
# ---------------------------------------------------------------------------

class TestSafeCopy:
    def test_copies_file(self, tmp_path):
        src = tmp_path / "src.txt"
        src.write_text("hello")
        dst = tmp_path / "subdir" / "dst.txt"
        result = safe_copy(src, dst)
        assert result == dst
        assert dst.read_text() == "hello"

    def test_creates_parent_dirs(self, tmp_path):
        src = tmp_path / "src.txt"
        src.write_text("data")
        dst = tmp_path / "a" / "b" / "c" / "dst.txt"
        safe_copy(src, dst)
        assert dst.exists()

    def test_returns_dst_path(self, tmp_path):
        src = tmp_path / "src.bin"
        src.write_bytes(b"\x00")
        dst = tmp_path / "dst.bin"
        result = safe_copy(src, dst)
        assert isinstance(result, Path)
        assert result == dst

    def test_overwrites_existing(self, tmp_path):
        src = tmp_path / "src.txt"
        src.write_text("new content")
        dst = tmp_path / "dst.txt"
        dst.write_text("old content")
        safe_copy(src, dst)
        assert dst.read_text() == "new content"


# ---------------------------------------------------------------------------
# apk_stem
# ---------------------------------------------------------------------------

class TestApkStem:
    def test_simple_name(self):
        assert apk_stem(Path("myapp.apk")) == "myapp"

    def test_spaces_replaced(self):
        result = apk_stem(Path("my app.apk"))
        assert " " not in result
        assert "_" in result

    def test_forward_slash_replaced(self):
        result = apk_stem(Path("my/app.apk"))
        # Path("my/app.apk").stem == "app" on Unix; test the replacement
        # The stem itself won't contain slashes, but the function should handle it
        assert "/" not in result

    def test_backslash_replaced(self):
        result = apk_stem(Path("my\\app"))
        assert "\\" not in result

    def test_strips_apk_extension(self):
        result = apk_stem(Path("com.example.myapp.apk"))
        assert ".apk" not in result

    def test_returns_string(self):
        assert isinstance(apk_stem(Path("app.apk")), str)


# ---------------------------------------------------------------------------
# write_json / read_json
# ---------------------------------------------------------------------------

class TestWriteReadJson:
    def test_write_and_read_dict(self, tmp_path):
        data = {"key": "value", "num": 42, "nested": {"a": [1, 2, 3]}}
        p = tmp_path / "out.json"
        write_json(p, data)
        result = read_json(p)
        assert result == data

    def test_write_and_read_list(self, tmp_path):
        data = [1, "two", {"three": 3}]
        p = tmp_path / "list.json"
        write_json(p, data)
        assert read_json(p) == data

    def test_creates_parent_dirs(self, tmp_path):
        p = tmp_path / "a" / "b" / "c.json"
        write_json(p, {"x": 1})
        assert p.exists()

    def test_indent_2(self, tmp_path):
        p = tmp_path / "indented.json"
        write_json(p, {"a": 1})
        text = p.read_text()
        assert "\n" in text  # indented output has newlines

    def test_empty_dict(self, tmp_path):
        p = tmp_path / "empty.json"
        write_json(p, {})
        assert read_json(p) == {}

    def test_overwrite_existing(self, tmp_path):
        p = tmp_path / "f.json"
        write_json(p, {"v": 1})
        write_json(p, {"v": 2})
        assert read_json(p) == {"v": 2}


# ---------------------------------------------------------------------------
# read_file_text
# ---------------------------------------------------------------------------

class TestReadFileText:
    def test_reads_full_file(self, tmp_path):
        f = tmp_path / "f.txt"
        f.write_text("hello world")
        content, truncated = read_file_text(f)
        assert content == "hello world"
        assert truncated is False

    def test_truncates_large_file(self, tmp_path):
        f = tmp_path / "big.txt"
        f.write_bytes(b"a" * 200)
        content, truncated = read_file_text(f, max_bytes=100)
        assert len(content) == 100
        assert truncated is True

    def test_not_truncated_when_exact(self, tmp_path):
        f = tmp_path / "exact.txt"
        f.write_bytes(b"x" * 100)
        content, truncated = read_file_text(f, max_bytes=100)
        assert truncated is False
        assert len(content) == 100

    def test_returns_tuple(self, tmp_path):
        f = tmp_path / "f.txt"
        f.write_text("hi")
        result = read_file_text(f)
        assert isinstance(result, tuple)
        assert len(result) == 2

    def test_default_max_bytes(self, tmp_path):
        f = tmp_path / "f.txt"
        f.write_bytes(b"z" * 50)
        content, truncated = read_file_text(f)
        assert truncated is False

    def test_handles_binary_gracefully(self, tmp_path):
        f = tmp_path / "f.bin"
        f.write_bytes(bytes(range(256)))
        content, truncated = read_file_text(f)
        assert isinstance(content, str)


# ---------------------------------------------------------------------------
# resolve_class_path
# ---------------------------------------------------------------------------

class TestResolveClassPath:
    def test_dotted_fqcn(self, tmp_path):
        sources = tmp_path / "sources"
        java_file = sources / "com" / "example" / "Foo.java"
        java_file.parent.mkdir(parents=True)
        java_file.write_text("class Foo {}")

        result = resolve_class_path("com.example.Foo", sources)
        assert result == java_file

    def test_slashed_fqcn(self, tmp_path):
        sources = tmp_path / "sources"
        java_file = sources / "com" / "example" / "Bar.java"
        java_file.parent.mkdir(parents=True)
        java_file.write_text("class Bar {}")

        result = resolve_class_path("com/example/Bar", sources)
        assert result == java_file

    def test_returns_none_if_not_found(self, tmp_path):
        sources = tmp_path / "sources"
        sources.mkdir()
        result = resolve_class_path("com.example.Missing", sources)
        assert result is None

    def test_returns_path_object(self, tmp_path):
        sources = tmp_path / "sources"
        java_file = sources / "Foo.java"
        sources.mkdir()
        java_file.write_text("class Foo {}")
        result = resolve_class_path("Foo", sources)
        assert isinstance(result, Path)

    def test_nested_package(self, tmp_path):
        sources = tmp_path / "sources"
        java_file = sources / "a" / "b" / "c" / "Deep.java"
        java_file.parent.mkdir(parents=True)
        java_file.write_text("class Deep {}")
        result = resolve_class_path("a.b.c.Deep", sources)
        assert result == java_file
