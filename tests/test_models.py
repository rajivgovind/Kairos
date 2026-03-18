"""Tests for src/models.py"""

import dataclasses
from pathlib import Path
import pytest

from src.models import (
    ToolVersionInfo,
    WorkspaceInfo,
    DecompileResult,
    DexStringsResult,
    ApkMeta,
    IntentFilterData,
    ComponentData,
    ManifestData,
    NetworkSecurityConfig,
    ExportedComponent,
    ExportedSurfaces,
    DeepLinkEntry,
    DeepLinkMap,
    IdentifiedLibrary,
    LibraryFingerprint,
    JniMethod,
    JniBoundaryMap,
    ExtractionResult,
    SourceFile,
    ComponentCodeSlice,
    GlobalCodeSlice,
    PatternMatch,
    PatternIndex,
    TaintHint,
    TaintHintIndex,
    TriagedComponent,
    TriageResult,
    EvidenceBundle,
    IndexingResult,
    AnalysisCategory,
    Finding,
    FindingEvidence,
    AttackVector,
    ExploitabilityScore,
    ComponentFindings,
    AttackChain,
    ChainStep,
    DeduplicationResult,
    ReportSummary,
    CorrelationResult,
    AnalysisResult,
)


# ---------------------------------------------------------------------------
# Helper: build minimal valid instances
# ---------------------------------------------------------------------------

def make_tool_version_info(**kw):
    defaults = {"available": True, "version": "4.9.0", "required": True}
    return ToolVersionInfo(**{**defaults, **kw})


def make_workspace_info(**kw):
    defaults = {
        "run_id": "abc123def456",
        "workspace_dir": Path("/tmp/ws"),
        "apk_copy_path": Path("/tmp/ws/apk/app.apk"),
        "apk_original_path": Path("/tmp/app.apk"),
        "apk_sha256": "a" * 64,
        "apk_size_bytes": 1024,
        "apk_size_human": "1.0 KB",
        "tools": {},
        "warnings": [],
        "created_at": "2026-03-09T00:00:00Z",
    }
    return WorkspaceInfo(**{**defaults, **kw})


def make_apk_meta(**kw):
    defaults = {
        "package_name": "com.example.app",
        "version_code": 1,
        "version_name": "1.0.0",
        "min_sdk": 21,
        "target_sdk": 33,
        "compile_sdk": 33,
        "is_debuggable": False,
        "allow_backup": True,
        "uses_cleartext": None,
        "permissions_used": [],
        "permissions_declared": [],
        "native_code": [],
        "signing_versions": ["v2"],
    }
    return ApkMeta(**{**defaults, **kw})


def make_intent_filter(**kw):
    defaults = {
        "actions": [],
        "categories": [],
        "data_schemes": [],
        "data_hosts": [],
        "data_paths": [],
        "data_path_types": [],
        "data_mime_types": [],
        "auto_verify": False,
    }
    return IntentFilterData(**{**defaults, **kw})


def make_component_data(**kw):
    defaults = {
        "name": "com.example.app.MainActivity",
        "short_name": ".MainActivity",
        "type": "activity",
        "exported": True,
        "exported_reason": "explicit_true",
        "permission": None,
        "intent_filters": [],
        "launch_mode": None,
        "task_affinity": None,
        "authority": None,
        "authorities": [],
        "read_permission": None,
        "write_permission": None,
        "grant_uri_permissions": False,
        "path_permissions": [],
    }
    return ComponentData(**{**defaults, **kw})


def make_manifest_data(**kw):
    defaults = {
        "package": "com.example.app",
        "min_sdk": 21,
        "target_sdk": 33,
        "app_flags": {},
        "permissions_used": [],
        "permissions_declared": [],
        "dangerous_permissions": [],
        "components": [],
        "raw_xml_path": Path("/tmp/AndroidManifest.xml"),
    }
    return ManifestData(**{**defaults, **kw})


def make_source_file(**kw):
    defaults = {
        "relative_path": "com/example/app/MainActivity.java",
        "content": "public class MainActivity {}",
        "line_count": 1,
        "was_truncated": False,
        "relationship": "primary",
    }
    return SourceFile(**{**defaults, **kw})


def make_pattern_match(**kw):
    defaults = {
        "file_path": "com/example/Foo.java",
        "class_name": "com.example.Foo",
        "line_number": 42,
        "line_content": "webView.loadUrl(url);",
        "pattern_category": "webview_load",
        "sink_or_source_type": "webview_url_load",
        "severity_hint": "high",
        "context_before": [],
        "context_after": [],
    }
    return PatternMatch(**{**defaults, **kw})


def make_taint_hint(**kw):
    defaults = {
        "class_name": "com.example.Foo",
        "source_line": 10,
        "source_type": "intent_uri",
        "source_expression": "getIntent().getData()",
        "sink_line": 20,
        "sink_type": "webview_url_load",
        "sink_expression": "webView.loadUrl(url)",
        "variable_chain": ["url"],
        "confidence": "high",
        "method_name": "onCreate",
    }
    return TaintHint(**{**defaults, **kw})


# ---------------------------------------------------------------------------
# Tests: all models are dataclasses
# ---------------------------------------------------------------------------

ALL_MODEL_CLASSES = [
    ToolVersionInfo, WorkspaceInfo, DecompileResult, DexStringsResult,
    ApkMeta, IntentFilterData, ComponentData, ManifestData,
    NetworkSecurityConfig, ExportedComponent, ExportedSurfaces,
    DeepLinkEntry, DeepLinkMap, IdentifiedLibrary, LibraryFingerprint,
    JniMethod, JniBoundaryMap, ExtractionResult, SourceFile,
    ComponentCodeSlice, GlobalCodeSlice, PatternMatch, PatternIndex,
    TaintHint, TaintHintIndex, TriagedComponent, TriageResult,
    EvidenceBundle, IndexingResult, AnalysisCategory,
    Finding, FindingEvidence, AttackVector, ExploitabilityScore,
    ComponentFindings, AttackChain, ChainStep,
    DeduplicationResult, ReportSummary, CorrelationResult, AnalysisResult,
]


@pytest.mark.parametrize("cls", ALL_MODEL_CLASSES)
def test_is_dataclass(cls):
    assert dataclasses.is_dataclass(cls), f"{cls.__name__} is not a dataclass"


@pytest.mark.parametrize("cls", ALL_MODEL_CLASSES)
def test_not_instance_of_dataclass(cls):
    # The class itself should be a dataclass type, not an instance
    assert isinstance(cls, type)


# ---------------------------------------------------------------------------
# Tests: WorkspaceInfo
# ---------------------------------------------------------------------------

class TestWorkspaceInfo:
    def test_instantiation(self):
        ws = make_workspace_info()
        assert ws.run_id == "abc123def456"
        assert isinstance(ws.workspace_dir, Path)
        assert isinstance(ws.tools, dict)
        assert isinstance(ws.warnings, list)

    def test_run_id_is_string(self):
        ws = make_workspace_info(run_id="deadbeef1234")
        assert isinstance(ws.run_id, str)

    def test_warnings_list(self):
        ws = make_workspace_info(warnings=["missing adb"])
        assert ws.warnings == ["missing adb"]


# ---------------------------------------------------------------------------
# Tests: DecompileResult
# ---------------------------------------------------------------------------

class TestDecompileResult:
    def test_instantiation(self):
        result = DecompileResult(
            decompiled_dir=Path("/tmp/decompiled"),
            sources_dir=Path("/tmp/decompiled/sources"),
            resources_dir=Path("/tmp/decompiled/resources"),
            source_file_count=100,
            error_count=2,
            log_path=Path("/tmp/logs/jadx.log"),
            success=True,
        )
        assert result.success is True
        assert result.source_file_count == 100

    def test_failure_state(self):
        result = DecompileResult(
            decompiled_dir=Path("/tmp/decompiled"),
            sources_dir=Path("/tmp/decompiled/sources"),
            resources_dir=Path("/tmp/decompiled/resources"),
            source_file_count=0,
            error_count=10,
            log_path=Path("/tmp/logs/jadx.log"),
            success=False,
        )
        assert result.success is False
        assert result.source_file_count == 0


# ---------------------------------------------------------------------------
# Tests: ApkMeta
# ---------------------------------------------------------------------------

class TestApkMeta:
    def test_instantiation(self):
        meta = make_apk_meta()
        assert meta.package_name == "com.example.app"
        assert meta.target_sdk == 33

    def test_compile_sdk_optional(self):
        meta = make_apk_meta(compile_sdk=None)
        assert meta.compile_sdk is None

    def test_uses_cleartext_optional(self):
        meta = make_apk_meta(uses_cleartext=None)
        assert meta.uses_cleartext is None

        meta2 = make_apk_meta(uses_cleartext=True)
        assert meta2.uses_cleartext is True

    def test_native_code_list(self):
        meta = make_apk_meta(native_code=["armeabi-v7a", "arm64-v8a"])
        assert "arm64-v8a" in meta.native_code


# ---------------------------------------------------------------------------
# Tests: IntentFilterData
# ---------------------------------------------------------------------------

class TestIntentFilterData:
    def test_instantiation(self):
        ifd = make_intent_filter(
            actions=["android.intent.action.VIEW"],
            categories=["android.intent.category.BROWSABLE"],
            data_schemes=["https"],
        )
        assert "android.intent.action.VIEW" in ifd.actions
        assert ifd.auto_verify is False

    def test_auto_verify(self):
        ifd = make_intent_filter(auto_verify=True)
        assert ifd.auto_verify is True

    def test_data_path_types_list(self):
        ifd = make_intent_filter(
            data_path_types=[{"value": "/product/", "type": "prefix"}]
        )
        assert len(ifd.data_path_types) == 1
        assert ifd.data_path_types[0]["type"] == "prefix"


# ---------------------------------------------------------------------------
# Tests: ComponentData
# ---------------------------------------------------------------------------

class TestComponentData:
    def test_activity(self):
        comp = make_component_data(type="activity")
        assert comp.type == "activity"

    def test_provider_fields(self):
        comp = make_component_data(
            type="provider",
            authority="com.example.provider",
            authorities=["com.example.provider"],
            read_permission="com.example.READ",
            grant_uri_permissions=True,
        )
        assert comp.authority == "com.example.provider"
        assert comp.grant_uri_permissions is True

    def test_exported_reason_values(self):
        valid_reasons = {
            "explicit_true", "explicit_false",
            "implicit_has_filter", "implicit_no_filter", "default",
        }
        for reason in valid_reasons:
            comp = make_component_data(exported_reason=reason)
            assert comp.exported_reason == reason

    def test_intent_filters_list(self):
        ifd = make_intent_filter(actions=["android.intent.action.VIEW"])
        comp = make_component_data(intent_filters=[ifd])
        assert len(comp.intent_filters) == 1


# ---------------------------------------------------------------------------
# Tests: ManifestData
# ---------------------------------------------------------------------------

class TestManifestData:
    def test_instantiation(self):
        comp = make_component_data()
        manifest = make_manifest_data(
            components=[comp],
            dangerous_permissions=["android.permission.CAMERA"],
        )
        assert manifest.package == "com.example.app"
        assert len(manifest.components) == 1
        assert "android.permission.CAMERA" in manifest.dangerous_permissions

    def test_app_flags_dict(self):
        manifest = make_manifest_data(
            app_flags={"debuggable": True, "allowBackup": False}
        )
        assert manifest.app_flags["debuggable"] is True


# ---------------------------------------------------------------------------
# Tests: NetworkSecurityConfig
# ---------------------------------------------------------------------------

class TestNetworkSecurityConfig:
    def test_instantiation(self):
        nsc = NetworkSecurityConfig(
            allows_cleartext_global=False,
            cleartext_domains=["example.com"],
            trust_anchors=["system"],
            pin_sets=[{"domain": "example.com", "pins": ["abc123"], "expiration": "2027-01-01"}],
            debug_overrides_enabled=False,
        )
        assert nsc.allows_cleartext_global is False
        assert "example.com" in nsc.cleartext_domains


# ---------------------------------------------------------------------------
# Tests: ExportedSurfaces and ExportedComponent
# ---------------------------------------------------------------------------

class TestExportedSurfaces:
    def test_instantiation(self):
        comp = ExportedComponent(
            name="com.example.app.MainActivity",
            type="activity",
            permission_required=None,
            is_browsable=True,
            accepts_all_actions=False,
            accepted_actions=["android.intent.action.VIEW"],
            accepted_schemes=["https"],
            accepted_mime_types=[],
            risk_flags=["exported_no_permission", "browsable"],
        )
        surfaces = ExportedSurfaces(
            total_components=5,
            exported_count=2,
            unprotected_count=1,
            components=[comp],
        )
        assert surfaces.exported_count == 2
        assert surfaces.unprotected_count == 1
        assert len(surfaces.components) == 1
        assert "browsable" in comp.risk_flags


# ---------------------------------------------------------------------------
# Tests: DeepLinkMap and DeepLinkEntry
# ---------------------------------------------------------------------------

class TestDeepLinkMap:
    def test_instantiation(self):
        entry = DeepLinkEntry(
            component="com.example.app.MainActivity",
            component_type="activity",
            scheme="myapp",
            host="open",
            path_patterns=["/product/"],
            uri_templates=["myapp://open/product/{param}"],
            is_browsable=False,
            is_default=True,
            is_http=False,
            is_verified=None,
            mime_types=[],
            risk_notes=["custom_scheme_no_verification"],
        )
        dlmap = DeepLinkMap(
            total_deeplinks=1,
            browsable_count=0,
            custom_scheme_count=1,
            deeplinks=[entry],
        )
        assert dlmap.total_deeplinks == 1
        assert dlmap.custom_scheme_count == 1
        assert entry.scheme == "myapp"
        assert "custom_scheme_no_verification" in entry.risk_notes


# ---------------------------------------------------------------------------
# Tests: LibraryFingerprint and IdentifiedLibrary
# ---------------------------------------------------------------------------

class TestLibraryFingerprint:
    def test_instantiation(self):
        lib = IdentifiedLibrary(
            name="OkHttp",
            package_prefix="com/squareup/okhttp3",
            category="networking",
            detected_version="4.9.0",
            file_count=15,
            known_cves=[{"cve_id": "CVE-2023-3635", "severity": "high",
                         "affected_versions": "<4.11.0", "description": "test"}],
        )
        fp = LibraryFingerprint(
            libraries=[lib],
            total_identified=1,
            categories={"networking": 1},
        )
        assert fp.total_identified == 1
        assert fp.categories["networking"] == 1
        assert lib.detected_version == "4.9.0"

    def test_known_cves_optional(self):
        lib = IdentifiedLibrary(
            name="Retrofit",
            package_prefix="retrofit2",
            category="networking",
            detected_version=None,
            file_count=5,
            known_cves=None,
        )
        assert lib.known_cves is None
        assert lib.detected_version is None


# ---------------------------------------------------------------------------
# Tests: JniBoundaryMap and JniMethod
# ---------------------------------------------------------------------------

class TestJniBoundaryMap:
    def test_instantiation(self):
        method = JniMethod(
            declaring_class="com.example.app.NativeLib",
            method_name="decryptToken",
            signature_line="public native String decryptToken(String input);",
            loaded_library="crypto",
            is_in_exported_component=False,
            source_file="com/example/app/NativeLib.java",
        )
        jni_map = JniBoundaryMap(
            native_methods=[method],
            total_native_methods=1,
            native_libraries=["crypto"],
            has_native_code=True,
        )
        assert jni_map.has_native_code is True
        assert jni_map.total_native_methods == 1
        assert method.loaded_library == "crypto"


# ---------------------------------------------------------------------------
# Tests: ExtractionResult
# ---------------------------------------------------------------------------

class TestExtractionResult:
    def test_instantiation(self):
        result = ExtractionResult(
            workspace=make_workspace_info(),
            apk_meta=make_apk_meta(),
            decompile=DecompileResult(
                decompiled_dir=Path("/tmp/d"),
                sources_dir=Path("/tmp/d/sources"),
                resources_dir=Path("/tmp/d/resources"),
                source_file_count=50,
                error_count=0,
                log_path=Path("/tmp/logs/jadx.log"),
                success=True,
            ),
            dex_strings=DexStringsResult(
                strings_path=Path("/tmp/strings.txt"),
                string_count=100,
                success=True,
            ),
            manifest=make_manifest_data(),
            network_config=None,
            surfaces=ExportedSurfaces(0, 0, 0, []),
            deeplinks=DeepLinkMap(0, 0, 0, []),
            libraries=LibraryFingerprint([], 0, {}),
            jni_boundaries=JniBoundaryMap([], 0, [], False),
            static_analysis_path=Path("/tmp/ws/report/static_analysis.json"),
            duration_seconds=3.14,
            errors=[],
        )
        assert result.duration_seconds == 3.14
        assert result.network_config is None
        assert result.errors == []


# ---------------------------------------------------------------------------
# Tests: SourceFile and Code Slices
# ---------------------------------------------------------------------------

class TestSourceFile:
    def test_instantiation(self):
        sf = make_source_file()
        assert sf.relationship == "primary"
        assert sf.was_truncated is False

    def test_truncated(self):
        sf = make_source_file(was_truncated=True)
        assert sf.was_truncated is True

    def test_relationships(self):
        valid = {"primary", "superclass", "referenced", "inner_class"}
        for rel in valid:
            sf = make_source_file(relationship=rel)
            assert sf.relationship == rel


class TestComponentCodeSlice:
    def test_instantiation(self):
        sf = make_source_file()
        ccs = ComponentCodeSlice(
            component_name="com.example.app.MainActivity",
            primary_source=sf,
            dependency_sources=[],
            total_lines=1,
            resolution_errors=[],
        )
        assert ccs.component_name == "com.example.app.MainActivity"
        assert ccs.primary_source is sf

    def test_no_primary_source(self):
        ccs = ComponentCodeSlice(
            component_name="com.example.app.Unknown",
            primary_source=None,
            dependency_sources=[],
            total_lines=0,
            resolution_errors=["class not found"],
        )
        assert ccs.primary_source is None
        assert len(ccs.resolution_errors) == 1


class TestGlobalCodeSlice:
    def test_instantiation(self):
        gcs = GlobalCodeSlice(
            application_class=make_source_file(relationship="primary"),
            build_config=None,
            security_related_files=[],
            total_files=1,
        )
        assert gcs.build_config is None
        assert gcs.total_files == 1


# ---------------------------------------------------------------------------
# Tests: PatternMatch and PatternIndex
# ---------------------------------------------------------------------------

class TestPatternMatch:
    def test_instantiation(self):
        pm = make_pattern_match()
        assert pm.line_number == 42
        assert pm.severity_hint == "high"
        assert isinstance(pm.context_before, list)
        assert isinstance(pm.context_after, list)


class TestPatternIndex:
    def test_instantiation(self):
        pm = make_pattern_match()
        idx = PatternIndex(
            matches=[pm],
            by_class={"com.example.Foo": [pm]},
            by_category={"webview_load": [pm]},
            total_matches=1,
            total_files_scanned=10,
        )
        assert idx.total_matches == 1
        assert idx.total_files_scanned == 10
        assert "com.example.Foo" in idx.by_class


# ---------------------------------------------------------------------------
# Tests: TaintHint and TaintHintIndex
# ---------------------------------------------------------------------------

class TestTaintHint:
    def test_instantiation(self):
        th = make_taint_hint()
        assert th.confidence == "high"
        assert th.method_name == "onCreate"

    def test_confidence_values(self):
        for conf in ["high", "medium", "low"]:
            th = make_taint_hint(confidence=conf)
            assert th.confidence == conf

    def test_method_name_optional(self):
        th = make_taint_hint(method_name=None)
        assert th.method_name is None


class TestTaintHintIndex:
    def test_instantiation(self):
        th = make_taint_hint()
        idx = TaintHintIndex(
            hints=[th],
            by_class={"com.example.Foo": [th]},
            total_hints=1,
        )
        assert idx.total_hints == 1


# ---------------------------------------------------------------------------
# Tests: Triage
# ---------------------------------------------------------------------------

class TestTriagedComponent:
    def test_instantiation(self):
        tc = TriagedComponent(
            component_name="com.example.app.MainActivity",
            component_type="activity",
            score=7.5,
            score_breakdown={"has_deeplinks": 2.0, "is_unprotected": 3.0},
            applicable_categories=["deeplink_injection", "webview_security"],
            estimated_tool_calls=11,
        )
        assert tc.score == 7.5
        assert "deeplink_injection" in tc.applicable_categories


class TestTriageResult:
    def test_instantiation(self):
        tc = TriagedComponent(
            component_name="com.example.app.MainActivity",
            component_type="activity",
            score=7.5,
            score_breakdown={},
            applicable_categories=[],
            estimated_tool_calls=5,
        )
        tr = TriageResult(
            ranked_components=[tc],
            globals_score=3.0,
            total_components=1,
            estimated_analysis_budget={"com.example.app.MainActivity": 5},
        )
        assert tr.total_components == 1
        assert tr.globals_score == 3.0


# ---------------------------------------------------------------------------
# Tests: EvidenceBundle
# ---------------------------------------------------------------------------

class TestEvidenceBundle:
    def test_component_bundle(self):
        bundle = EvidenceBundle(
            bundle_id="com.example.app.MainActivity",
            bundle_type="component",
            component_name="com.example.app.MainActivity",
            component_type="activity",
            triage_score=7.5,
            applicable_categories=["deeplink_injection"],
            estimated_tool_calls=11,
            manifest_excerpt={},
            deeplink_entries=[],
            risk_flags=["exported_no_permission"],
            source_code=[make_source_file()],
            pattern_matches=[],
            taint_hints=[],
            jni_methods=[],
            library_context=[],
            network_config_summary=None,
            app_context={"package": "com.example.app", "target_sdk": 33},
        )
        assert bundle.bundle_type == "component"
        assert bundle.network_config_summary is None

    def test_globals_bundle(self):
        bundle = EvidenceBundle(
            bundle_id="globals",
            bundle_type="globals",
            component_name=None,
            component_type=None,
            triage_score=2.0,
            applicable_categories=["credential_exposure", "crypto_weaknesses"],
            estimated_tool_calls=8,
            manifest_excerpt={},
            deeplink_entries=[],
            risk_flags=[],
            source_code=[],
            pattern_matches=[],
            taint_hints=[],
            jni_methods=[],
            library_context=[],
            network_config_summary={"allows_cleartext_global": False},
            app_context={},
        )
        assert bundle.bundle_id == "globals"
        assert bundle.component_name is None


# ---------------------------------------------------------------------------
# Tests: IndexingResult
# ---------------------------------------------------------------------------

class TestIndexingResult:
    def test_instantiation(self):
        idx = IndexingResult(
            pattern_index=PatternIndex([], {}, {}, 0, 0),
            taint_hints=TaintHintIndex([], {}, 0),
            triage=TriageResult([], 0.0, 0, {}),
            bundles=[],
            total_bundles=0,
            duration_seconds=1.5,
            errors=[],
        )
        assert idx.total_bundles == 0
        assert idx.duration_seconds == 1.5


# ---------------------------------------------------------------------------
# Tests: AnalysisCategory
# ---------------------------------------------------------------------------

class TestAnalysisCategory:
    def test_instantiation(self):
        cat = AnalysisCategory(
            id="deeplink_injection",
            name="Deep Link Injection",
            description="Test description",
            applies_to=["activity", "receiver"],
            analysis_steps="Step 1. Do something.",
            red_flags=["flag1"],
            false_positive_notes="Some notes.",
        )
        assert cat.id == "deeplink_injection"
        assert "activity" in cat.applies_to


# ---------------------------------------------------------------------------
# Tests: Finding and ComponentFindings
# ---------------------------------------------------------------------------

def _make_finding(**kw):
    defaults = {
        "id": "FINDING-001",
        "category": "deeplink_injection",
        "title": "URI Not Validated",
        "severity": "high",
        "confidence": "high",
        "component": "com.example.app.MainActivity",
        "description": "Deep link URI passed directly to WebView.loadUrl().",
        "evidence": FindingEvidence(
            files_read=["MainActivity.java"],
            key_code_locations=["MainActivity.java:92"],
            taint_hint_used=True,
            pattern_matches_used=["webview_url_load"],
        ),
        "attack_vector": AttackVector(
            entry_point="deep link",
            payload_example="myapp://evil.com",
            delivery="browser link",
            preconditions=["None"],
            impact="XSS in WebView",
        ),
        "exploitability": ExploitabilityScore(
            attack_complexity="low",
            privileges_required="none",
            user_interaction="required",
            scope_change=False,
            requires_physical_access=False,
            requires_rooted_device=False,
            requires_debug_build=False,
        ),
        "remediation": "Validate URI scheme before loading.",
        "cwe": "CWE-601",
        "related_components": [],
    }
    defaults.update(kw)
    return Finding(**defaults)


class TestFinding:
    def test_instantiation(self):
        finding = _make_finding()
        assert finding.severity == "high"
        assert finding.cwe == "CWE-601"
        assert finding.evidence.taint_hint_used is True

    def test_empty_cwe(self):
        finding = _make_finding(cwe="")
        assert finding.cwe == ""


class TestComponentFindings:
    def test_instantiation(self):
        cf = ComponentFindings(
            component_name="com.example.app.MainActivity",
            bundle_id="com.example.app.MainActivity",
            findings=[],
            categories_analyzed=["deeplink_injection"],
            categories_skipped=[],
            source_files_read=5,
            supplemental_tool_calls=0,
            duration_seconds=5.2,
            agent_notes="No findings.",
        )
        assert cf.source_files_read == 5


# ---------------------------------------------------------------------------
# Tests: AttackChain and CorrelationResult
# ---------------------------------------------------------------------------

class TestAttackChain:
    def test_instantiation(self):
        chain = AttackChain(
            chain_id="CHAIN-001",
            title="Deep Link to WebView XSS",
            steps=[
                ChainStep(order=1, component="com.example.MainActivity", action="trigger deep link", finding_id="F-001"),
                ChainStep(order=2, component="com.example.WebActivity", action="XSS in WebView", finding_id="F-003"),
            ],
            overall_severity="critical",
            overall_confidence="high",
            finding_ids=["F-001", "F-003"],
        )
        assert chain.overall_severity == "critical"
        assert len(chain.finding_ids) == 2
        assert len(chain.steps) == 2


class TestReportSummary:
    def test_instantiation(self):
        summary = ReportSummary(
            total_findings=5,
            critical=3,
            high=1,
            medium=1,
            low=0,
            informational=0,
            attack_chains=1,
            categories_analyzed=["deeplink_injection", "webview_security"],
            components_analyzed=10,
            components_failed=0,
            source_files_read=50,
            libraries_identified=5,
            native_methods_found=2,
            analysis_duration_total=45.5,
        )
        assert summary.critical == 3
        assert summary.total_findings == 5
