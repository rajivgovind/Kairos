"""Tests for src/extraction/library_fingerprint.py"""

import json
from pathlib import Path

import pytest

from src.extraction.library_fingerprint import fingerprint_libraries
from src.models import IdentifiedLibrary, LibraryFingerprint


def make_java_file(sources_dir: Path, rel_path: str, content: str = "class Foo {}") -> Path:
    p = sources_dir / rel_path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)
    return p


class TestFingerprintLibraries:
    async def test_returns_library_fingerprint(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        sources.mkdir(parents=True)
        result = await fingerprint_libraries(sources, None)
        assert isinstance(result, LibraryFingerprint)

    async def test_empty_sources_dir(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        sources.mkdir(parents=True)
        result = await fingerprint_libraries(sources, None)
        assert result.total_identified == 0
        assert result.libraries == []

    async def test_identifies_okhttp(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/squareup/okhttp3/OkHttpClient.java")
        make_java_file(sources, "com/squareup/okhttp3/Request.java")
        result = await fingerprint_libraries(sources, None)
        names = [lib.name for lib in result.libraries]
        assert "OkHttp" in names

    async def test_identifies_retrofit(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "retrofit2/Retrofit.java")
        result = await fingerprint_libraries(sources, None)
        names = [lib.name for lib in result.libraries]
        assert "Retrofit" in names

    async def test_identifies_gson(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/google/gson/Gson.java")
        result = await fingerprint_libraries(sources, None)
        names = [lib.name for lib in result.libraries]
        assert "Gson" in names

    async def test_file_count_correct(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/squareup/okhttp3/Client.java")
        make_java_file(sources, "com/squareup/okhttp3/Request.java")
        make_java_file(sources, "com/squareup/okhttp3/Response.java")
        result = await fingerprint_libraries(sources, None)
        okhttp = next(lib for lib in result.libraries if lib.name == "OkHttp")
        assert okhttp.file_count == 3

    async def test_categories_aggregated(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/squareup/okhttp3/Client.java")
        make_java_file(sources, "retrofit2/Retrofit.java")
        result = await fingerprint_libraries(sources, None)
        assert result.categories.get("networking", 0) == 2

    async def test_total_identified(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/squareup/okhttp3/Client.java")
        make_java_file(sources, "com/google/gson/Gson.java")
        result = await fingerprint_libraries(sources, None)
        assert result.total_identified == 2

    async def test_non_library_files_ignored(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/example/app/MainActivity.java")
        result = await fingerprint_libraries(sources, None)
        assert result.total_identified == 0

    async def test_known_cves_populated(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "org/apache/http/client/HttpClient.java")
        result = await fingerprint_libraries(sources, None)
        apache = next(lib for lib in result.libraries if lib.name == "Apache HTTP Client")
        assert apache.known_cves is not None
        assert len(apache.known_cves) > 0
        assert all("cve_id" in c for c in apache.known_cves)

    async def test_no_cves_returns_none(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "retrofit2/Retrofit.java")
        result = await fingerprint_libraries(sources, None)
        retrofit = next(lib for lib in result.libraries if lib.name == "Retrofit")
        assert retrofit.known_cves is None

    async def test_version_extracted_from_dex_strings(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/squareup/okhttp3/OkHttpClient.java")
        strings_file = tmp_path / "strings.txt"
        strings_file.write_text("OkHttp/4.9.3\nsomething else\n")
        result = await fingerprint_libraries(sources, strings_file)
        okhttp = next(lib for lib in result.libraries if lib.name == "OkHttp")
        assert okhttp.detected_version == "4.9.3"

    async def test_no_version_when_no_strings_file(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/squareup/okhttp3/OkHttpClient.java")
        result = await fingerprint_libraries(sources, None)
        okhttp = next(lib for lib in result.libraries if lib.name == "OkHttp")
        assert okhttp.detected_version is None

    async def test_libraries_json_written(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/squareup/okhttp3/Client.java")
        await fingerprint_libraries(sources, None)
        out = tmp_path / "fingerprints" / "libraries.json"
        assert out.exists()
        data = json.loads(out.read_text())
        assert "libraries" in data
        assert "total_identified" in data

    async def test_missing_sources_dir_returns_empty(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        # Don't create the dir
        result = await fingerprint_libraries(sources, None)
        assert result.total_identified == 0

    async def test_package_prefix_stored(self, tmp_path):
        sources = tmp_path / "decompiled" / "sources"
        make_java_file(sources, "com/squareup/okhttp3/Client.java")
        result = await fingerprint_libraries(sources, None)
        okhttp = next(lib for lib in result.libraries if lib.name == "OkHttp")
        assert okhttp.package_prefix == "com/squareup/okhttp3"
