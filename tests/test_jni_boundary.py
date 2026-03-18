"""Tests for src/extraction/jni_boundary.py"""

import json
from pathlib import Path

import pytest

from src.extraction.jni_boundary import extract_jni_boundaries
from src.models import ApkMeta, JniBoundaryMap


def make_apk_meta(**kw) -> ApkMeta:
    defaults = dict(
        package_name="com.example.app", version_code=1, version_name="1.0",
        min_sdk=21, target_sdk=33, compile_sdk=None, is_debuggable=False,
        allow_backup=True, uses_cleartext=None, permissions_used=[],
        permissions_declared=[], native_code=[], signing_versions=[],
    )
    return ApkMeta(**{**defaults, **kw})


def make_java_file(sources_dir: Path, rel_path: str, content: str) -> Path:
    p = sources_dir / rel_path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)
    return p


NATIVE_CLASS = """\
package com.example.app;

public class NativeLib {
    static {
        System.loadLibrary("crypto");
    }

    public native String decryptToken(String input);
    private native int computeHash(byte[] data);
}
"""

MULTI_LIB_CLASS = """\
package com.example.app;

public class MultiLib {
    static {
        System.loadLibrary("ssl");
        System.loadLibrary("crypto");
    }

    public native void init();
}
"""

NO_NATIVE_CLASS = """\
package com.example.app;

public class MainActivity {
    public void onCreate() {}
}
"""


class TestExtractJniBoundaries:
    async def test_returns_jni_boundary_map(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        sources.mkdir(parents=True)
        result = await extract_jni_boundaries(sources, make_apk_meta())
        assert isinstance(result, JniBoundaryMap)

    async def test_empty_sources_dir(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        sources.mkdir(parents=True)
        result = await extract_jni_boundaries(sources, make_apk_meta())
        assert result.total_native_methods == 0
        assert result.native_methods == []

    async def test_missing_sources_dir(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        result = await extract_jni_boundaries(sources, make_apk_meta())
        assert result.total_native_methods == 0

    async def test_detects_native_methods(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/example/app/NativeLib.java", NATIVE_CLASS)
        result = await extract_jni_boundaries(sources, make_apk_meta())
        assert result.total_native_methods == 2

    async def test_method_names_extracted(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/example/app/NativeLib.java", NATIVE_CLASS)
        result = await extract_jni_boundaries(sources, make_apk_meta())
        method_names = [m.method_name for m in result.native_methods]
        assert "decryptToken" in method_names
        assert "computeHash" in method_names

    async def test_declaring_class_fqcn(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/example/app/NativeLib.java", NATIVE_CLASS)
        result = await extract_jni_boundaries(sources, make_apk_meta())
        classes = {m.declaring_class for m in result.native_methods}
        assert "com.example.app.NativeLib" in classes

    async def test_loaded_library_detected(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/example/app/NativeLib.java", NATIVE_CLASS)
        result = await extract_jni_boundaries(sources, make_apk_meta())
        for m in result.native_methods:
            if m.declaring_class == "com.example.app.NativeLib":
                assert m.loaded_library == "crypto"

    async def test_no_native_method_class_ignored(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/example/app/MainActivity.java", NO_NATIVE_CLASS)
        result = await extract_jni_boundaries(sources, make_apk_meta())
        assert result.total_native_methods == 0

    async def test_native_libraries_from_load_library(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/example/app/NativeLib.java", NATIVE_CLASS)
        result = await extract_jni_boundaries(sources, make_apk_meta())
        assert "crypto" in result.native_libraries

    async def test_native_libraries_from_apk_meta(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        sources.mkdir(parents=True)
        meta = make_apk_meta(native_code=["armeabi-v7a", "arm64-v8a"])
        result = await extract_jni_boundaries(sources, meta)
        assert "armeabi-v7a" in result.native_libraries
        assert "arm64-v8a" in result.native_libraries

    async def test_has_native_code_true_when_methods(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/example/app/NativeLib.java", NATIVE_CLASS)
        result = await extract_jni_boundaries(sources, make_apk_meta())
        assert result.has_native_code is True

    async def test_has_native_code_true_from_meta(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        sources.mkdir(parents=True)
        meta = make_apk_meta(native_code=["arm64-v8a"])
        result = await extract_jni_boundaries(sources, meta)
        assert result.has_native_code is True

    async def test_has_native_code_false_when_none(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        sources.mkdir(parents=True)
        result = await extract_jni_boundaries(sources, make_apk_meta())
        assert result.has_native_code is False

    async def test_is_in_exported_component_defaults_false(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/example/app/NativeLib.java", NATIVE_CLASS)
        result = await extract_jni_boundaries(sources, make_apk_meta())
        for m in result.native_methods:
            assert m.is_in_exported_component is False

    async def test_signature_line_stored(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/example/app/NativeLib.java", NATIVE_CLASS)
        result = await extract_jni_boundaries(sources, make_apk_meta())
        sig_lines = [m.signature_line for m in result.native_methods]
        assert any("decryptToken" in s for s in sig_lines)

    async def test_source_file_relative_path(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/example/app/NativeLib.java", NATIVE_CLASS)
        result = await extract_jni_boundaries(sources, make_apk_meta())
        for m in result.native_methods:
            assert "/" in m.source_file
            assert m.source_file.endswith(".java")

    async def test_jni_methods_json_written(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/example/app/NativeLib.java", NATIVE_CLASS)
        await extract_jni_boundaries(sources, make_apk_meta())
        out = tmp_path / "fingerprints" / "jni_methods.json"
        assert out.exists()
        data = json.loads(out.read_text())
        assert "native_methods" in data
        assert "total_native_methods" in data

    async def test_multiple_files(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/example/app/NativeLib.java", NATIVE_CLASS)
        make_java_file(sources, "com/example/app/MultiLib.java", MULTI_LIB_CLASS)
        result = await extract_jni_boundaries(sources, make_apk_meta())
        assert result.total_native_methods == 3  # 2 from NativeLib, 1 from MultiLib
        assert "ssl" in result.native_libraries
        assert "crypto" in result.native_libraries
