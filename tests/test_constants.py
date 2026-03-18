"""Tests for src/constants.py"""

import re
import pytest
from src.constants import (
    WORKSPACE_DIRS,
    REQUIRED_TOOLS,
    DANGEROUS_PERMISSIONS,
    IMPLICIT_EXPORT_SDK_BOUNDARY,
    KNOWN_LIBRARY_PACKAGES,
    SINK_PATTERNS,
    SOURCE_PATTERNS,
    KNOWN_CVES,
)


class TestWorkspaceDirs:
    def test_is_list_of_strings(self):
        assert isinstance(WORKSPACE_DIRS, list)
        assert all(isinstance(d, str) for d in WORKSPACE_DIRS)

    def test_required_dirs_present(self):
        required = {"apk", "decompiled", "manifest", "surfaces", "fingerprints",
                    "evidence", "findings", "logs", "report"}
        assert required.issubset(set(WORKSPACE_DIRS))

    def test_v2_additions_present(self):
        # fingerprints, evidence, findings are new in v2
        assert "fingerprints" in WORKSPACE_DIRS
        assert "evidence" in WORKSPACE_DIRS
        assert "findings" in WORKSPACE_DIRS


class TestRequiredTools:
    def test_is_dict(self):
        assert isinstance(REQUIRED_TOOLS, dict)

    def test_jadx_present_and_required(self):
        assert "jadx" in REQUIRED_TOOLS
        assert REQUIRED_TOOLS["jadx"]["required"] is True
        assert "jadx" in REQUIRED_TOOLS["jadx"]["cmd"]

    def test_aapt2_present_and_required(self):
        assert "aapt2" in REQUIRED_TOOLS
        assert REQUIRED_TOOLS["aapt2"]["required"] is True

    def test_adb_present_and_optional(self):
        assert "adb" in REQUIRED_TOOLS
        assert REQUIRED_TOOLS["adb"]["required"] is False

    def test_each_tool_has_cmd_list(self):
        for name, info in REQUIRED_TOOLS.items():
            assert "cmd" in info, f"Tool {name} missing 'cmd'"
            assert isinstance(info["cmd"], list), f"Tool {name} cmd must be a list"
            assert len(info["cmd"]) > 0


class TestDangerousPermissions:
    def test_is_list(self):
        assert isinstance(DANGEROUS_PERMISSIONS, list)

    def test_minimum_permissions_present(self):
        must_have = [
            "android.permission.CAMERA",
            "android.permission.READ_CONTACTS",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.RECORD_AUDIO",
            "android.permission.READ_PHONE_STATE",
            "android.permission.SEND_SMS",
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.INTERNET",
        ]
        for perm in must_have:
            assert perm in DANGEROUS_PERMISSIONS, f"Missing: {perm}"

    def test_all_are_strings(self):
        assert all(isinstance(p, str) for p in DANGEROUS_PERMISSIONS)

    def test_all_start_with_android_permission(self):
        for p in DANGEROUS_PERMISSIONS:
            assert p.startswith("android.permission."), f"Bad format: {p}"


class TestImplicitExportSdkBoundary:
    def test_value_is_31(self):
        assert IMPLICIT_EXPORT_SDK_BOUNDARY == 31

    def test_is_int(self):
        assert isinstance(IMPLICIT_EXPORT_SDK_BOUNDARY, int)


class TestKnownLibraryPackages:
    def test_is_dict(self):
        assert isinstance(KNOWN_LIBRARY_PACKAGES, dict)

    def test_required_libraries_present(self):
        required_keys = [
            "com/squareup/okhttp3",
            "retrofit2",
            "com/google/gson",
            "com/google/firebase",
            "org/apache/http",
        ]
        for key in required_keys:
            assert key in KNOWN_LIBRARY_PACKAGES, f"Missing library key: {key}"

    def test_each_entry_has_name_and_category(self):
        for key, info in KNOWN_LIBRARY_PACKAGES.items():
            assert "name" in info, f"Library {key} missing 'name'"
            assert "category" in info, f"Library {key} missing 'category'"
            assert isinstance(info["name"], str)
            assert isinstance(info["category"], str)

    def test_uses_forward_slashes(self):
        for key in KNOWN_LIBRARY_PACKAGES:
            assert "\\" not in key, f"Key {key} uses backslash"

    def test_known_categories(self):
        valid_categories = {
            "networking", "serialization", "platform", "image_loading",
            "database", "social", "crypto", "io", "tls", "utility",
            "di", "reactive", "async",
        }
        for key, info in KNOWN_LIBRARY_PACKAGES.items():
            assert info["category"] in valid_categories, \
                f"Library {key} has unknown category: {info['category']}"


class TestSinkPatterns:
    def test_is_dict(self):
        assert isinstance(SINK_PATTERNS, dict)

    def test_required_categories_present(self):
        required = {
            "webview_load", "webview_config", "intent_sources", "navigation",
            "data_storage", "command_exec", "crypto", "secrets", "pending_intent",
            "logging", "clipboard", "content_provider_ops",
        }
        assert required.issubset(set(SINK_PATTERNS.keys()))

    def test_each_pattern_entry_has_required_fields(self):
        for category, patterns in SINK_PATTERNS.items():
            assert isinstance(patterns, list), f"Category {category} is not a list"
            for i, pat in enumerate(patterns):
                assert "pattern" in pat, f"{category}[{i}] missing 'pattern'"
                assert "sink_type" in pat, f"{category}[{i}] missing 'sink_type'"
                assert "severity_hint" in pat, f"{category}[{i}] missing 'severity_hint'"

    def test_severity_hints_are_valid(self):
        valid = {"critical", "high", "medium", "low", "info"}
        for category, patterns in SINK_PATTERNS.items():
            for pat in patterns:
                assert pat["severity_hint"] in valid, \
                    f"Invalid severity_hint '{pat['severity_hint']}' in {category}"

    def test_patterns_are_valid_regex(self):
        for category, patterns in SINK_PATTERNS.items():
            for pat in patterns:
                try:
                    re.compile(pat["pattern"])
                except re.error as e:
                    pytest.fail(f"Invalid regex in {category}: {pat['pattern']!r} -> {e}")

    def test_webview_load_has_loadurl(self):
        patterns = [p["pattern"] for p in SINK_PATTERNS["webview_load"]]
        assert any("loadUrl" in p for p in patterns)

    def test_command_exec_has_runtime(self):
        patterns = [p["pattern"] for p in SINK_PATTERNS["command_exec"]]
        assert any("Runtime" in p for p in patterns)

    def test_secrets_has_aws_and_google_key_patterns(self):
        patterns = [p["pattern"] for p in SINK_PATTERNS["secrets"]]
        assert any("AKIA" in p for p in patterns), "Missing AWS key pattern"
        assert any("AIza" in p for p in patterns), "Missing Google API key pattern"


class TestSourcePatterns:
    def test_is_dict(self):
        assert isinstance(SOURCE_PATTERNS, dict)

    def test_required_categories_present(self):
        required = {"intent_data", "intent_extras", "uri_parts", "provider_input"}
        assert required.issubset(set(SOURCE_PATTERNS.keys()))

    def test_each_pattern_entry_has_required_fields(self):
        for category, patterns in SOURCE_PATTERNS.items():
            assert isinstance(patterns, list)
            for i, pat in enumerate(patterns):
                assert "pattern" in pat, f"{category}[{i}] missing 'pattern'"
                assert "source_type" in pat, f"{category}[{i}] missing 'source_type'"

    def test_patterns_are_valid_regex(self):
        for category, patterns in SOURCE_PATTERNS.items():
            for pat in patterns:
                try:
                    re.compile(pat["pattern"])
                except re.error as e:
                    pytest.fail(f"Invalid regex in {category}: {pat['pattern']!r} -> {e}")

    def test_intent_data_has_getdata(self):
        patterns = [p["pattern"] for p in SOURCE_PATTERNS["intent_data"]]
        assert any("getData" in p for p in patterns)


class TestKnownCves:
    def test_is_dict(self):
        assert isinstance(KNOWN_CVES, dict)

    def test_keys_match_library_names(self):
        library_names = {v["name"] for v in KNOWN_LIBRARY_PACKAGES.values()}
        for lib_name in KNOWN_CVES:
            assert lib_name in library_names, \
                f"CVE entry for '{lib_name}' has no matching library"

    def test_cve_entries_have_required_fields(self):
        for lib_name, cves in KNOWN_CVES.items():
            assert isinstance(cves, list)
            for cve in cves:
                assert "cve_id" in cve, f"{lib_name} CVE missing 'cve_id'"
                assert "severity" in cve, f"{lib_name} CVE missing 'severity'"
                assert "affected_versions" in cve, f"{lib_name} CVE missing 'affected_versions'"
                assert "description" in cve, f"{lib_name} CVE missing 'description'"

    def test_cve_ids_start_with_cve(self):
        for lib_name, cves in KNOWN_CVES.items():
            for cve in cves:
                assert cve["cve_id"].startswith("CVE-"), \
                    f"Bad CVE ID format: {cve['cve_id']}"
