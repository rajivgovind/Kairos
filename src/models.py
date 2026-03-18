"""All dataclasses and models for the Android Pentest Agent. Single source of truth."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


# ---------------------------------------------------------------------------
# Module 2 / Workspace helpers
# ---------------------------------------------------------------------------

@dataclass
class ToolVersionInfo:
    available: bool
    version: str | None
    required: bool


# ---------------------------------------------------------------------------
# Module 3: Workspace
# ---------------------------------------------------------------------------

@dataclass
class WorkspaceInfo:
    run_id: str
    workspace_dir: Path
    apk_copy_path: Path
    apk_original_path: Path
    apk_sha256: str
    apk_size_bytes: int
    apk_size_human: str
    tools: dict[str, ToolVersionInfo]
    warnings: list[str]
    created_at: str  # ISO 8601 UTC


# ---------------------------------------------------------------------------
# Module 4: Decompilation
# ---------------------------------------------------------------------------

@dataclass
class DecompileResult:
    decompiled_dir: Path
    sources_dir: Path
    resources_dir: Path
    source_file_count: int
    error_count: int
    log_path: Path
    success: bool


@dataclass
class DexStringsResult:
    strings_path: Path
    string_count: int
    success: bool


# ---------------------------------------------------------------------------
# Module 5: APK Metadata
# ---------------------------------------------------------------------------

@dataclass
class ApkMeta:
    package_name: str
    version_code: int
    version_name: str
    min_sdk: int
    target_sdk: int
    compile_sdk: int | None
    is_debuggable: bool
    allow_backup: bool
    uses_cleartext: bool | None
    permissions_used: list[str]
    permissions_declared: list[str]
    native_code: list[str]
    signing_versions: list[str]


# ---------------------------------------------------------------------------
# Module 6: Manifest
# ---------------------------------------------------------------------------

@dataclass
class IntentFilterData:
    actions: list[str]
    categories: list[str]
    data_schemes: list[str]
    data_hosts: list[str]
    data_paths: list[str]
    data_path_types: list[dict]
    data_mime_types: list[str]
    auto_verify: bool


@dataclass
class ComponentData:
    name: str
    short_name: str
    type: str  # "activity" | "receiver" | "service" | "provider"
    exported: bool
    exported_reason: str  # "explicit_true" | "explicit_false" | "implicit_has_filter" | "implicit_no_filter" | "default"
    permission: str | None
    intent_filters: list[IntentFilterData]
    launch_mode: str | None
    task_affinity: str | None
    # Provider-specific
    authority: str | None
    authorities: list[str]
    read_permission: str | None
    write_permission: str | None
    grant_uri_permissions: bool
    path_permissions: list[dict]


@dataclass
class ManifestData:
    package: str
    min_sdk: int
    target_sdk: int
    app_flags: dict
    permissions_used: list[str]
    permissions_declared: list[str]
    dangerous_permissions: list[str]
    components: list[ComponentData]
    raw_xml_path: Path


# ---------------------------------------------------------------------------
# Module 7: Network Security Config
# ---------------------------------------------------------------------------

@dataclass
class NetworkSecurityConfig:
    allows_cleartext_global: bool
    cleartext_domains: list[str]
    trust_anchors: list[str]
    pin_sets: list[dict]
    debug_overrides_enabled: bool


# ---------------------------------------------------------------------------
# Module 8: Exported Surfaces
# ---------------------------------------------------------------------------

@dataclass
class ExportedComponent:
    name: str
    type: str
    permission_required: str | None
    is_browsable: bool
    accepts_all_actions: bool
    accepted_actions: list[str]
    accepted_schemes: list[str]
    accepted_mime_types: list[str]
    risk_flags: list[str]


@dataclass
class ExportedSurfaces:
    total_components: int
    exported_count: int
    unprotected_count: int
    components: list[ExportedComponent]


# ---------------------------------------------------------------------------
# Module 9: Deep Links
# ---------------------------------------------------------------------------

@dataclass
class DeepLinkEntry:
    component: str
    component_type: str
    scheme: str
    host: str | None
    path_patterns: list[str]
    uri_templates: list[str]
    is_browsable: bool
    is_default: bool
    is_http: bool
    is_verified: bool | None
    mime_types: list[str]
    risk_notes: list[str]


@dataclass
class DeepLinkMap:
    total_deeplinks: int
    browsable_count: int
    custom_scheme_count: int
    deeplinks: list[DeepLinkEntry]


# ---------------------------------------------------------------------------
# Module 10: Library Fingerprinting
# ---------------------------------------------------------------------------

@dataclass
class IdentifiedLibrary:
    name: str
    package_prefix: str
    category: str
    detected_version: str | None
    file_count: int
    known_cves: list[dict] | None


@dataclass
class LibraryFingerprint:
    libraries: list[IdentifiedLibrary]
    total_identified: int
    categories: dict[str, int]


# ---------------------------------------------------------------------------
# Module 11: JNI Boundaries
# ---------------------------------------------------------------------------

@dataclass
class JniMethod:
    declaring_class: str
    method_name: str
    signature_line: str
    loaded_library: str | None
    is_in_exported_component: bool
    source_file: str


@dataclass
class JniBoundaryMap:
    native_methods: list[JniMethod]
    total_native_methods: int
    native_libraries: list[str]
    has_native_code: bool


# ---------------------------------------------------------------------------
# Module 12: Extraction Pipeline Result
# ---------------------------------------------------------------------------

@dataclass
class ExtractionResult:
    workspace: WorkspaceInfo
    apk_meta: ApkMeta
    decompile: DecompileResult
    dex_strings: DexStringsResult
    manifest: ManifestData
    network_config: NetworkSecurityConfig | None
    surfaces: ExportedSurfaces
    deeplinks: DeepLinkMap
    libraries: LibraryFingerprint
    jni_boundaries: JniBoundaryMap
    static_analysis_path: Path
    duration_seconds: float
    errors: list[str]


# ---------------------------------------------------------------------------
# Module 13: Code Slicer
# ---------------------------------------------------------------------------

@dataclass
class SourceFile:
    relative_path: str
    content: str
    line_count: int
    was_truncated: bool
    relationship: str  # "primary" | "superclass" | "referenced" | "inner_class"


@dataclass
class ComponentCodeSlice:
    component_name: str
    primary_source: SourceFile | None
    dependency_sources: list[SourceFile]
    total_lines: int
    resolution_errors: list[str]


@dataclass
class GlobalCodeSlice:
    application_class: SourceFile | None
    build_config: SourceFile | None
    security_related_files: list[SourceFile]
    total_files: int


# ---------------------------------------------------------------------------
# Module 14: Pattern Scanner
# ---------------------------------------------------------------------------

@dataclass
class PatternMatch:
    file_path: str
    class_name: str
    line_number: int
    line_content: str
    pattern_category: str
    sink_or_source_type: str
    severity_hint: str
    context_before: list[str]
    context_after: list[str]


@dataclass
class PatternIndex:
    matches: list[PatternMatch]
    by_class: dict[str, list[PatternMatch]]
    by_category: dict[str, list[PatternMatch]]
    total_matches: int
    total_files_scanned: int


# ---------------------------------------------------------------------------
# Module 15: Taint Hints
# ---------------------------------------------------------------------------

@dataclass
class TaintHint:
    class_name: str
    source_line: int
    source_type: str
    source_expression: str
    sink_line: int
    sink_type: str
    sink_expression: str
    variable_chain: list[str]
    confidence: str  # "high" | "medium" | "low"
    method_name: str | None


@dataclass
class TaintHintIndex:
    hints: list[TaintHint]
    by_class: dict[str, list[TaintHint]]
    total_hints: int


# ---------------------------------------------------------------------------
# Module 16: Triage
# ---------------------------------------------------------------------------

@dataclass
class TriagedComponent:
    component_name: str
    component_type: str
    score: float
    score_breakdown: dict
    applicable_categories: list[str]
    estimated_tool_calls: int


@dataclass
class TriageResult:
    ranked_components: list[TriagedComponent]
    globals_score: float
    total_components: int
    estimated_analysis_budget: dict


# ---------------------------------------------------------------------------
# Module 17: Evidence Bundle
# ---------------------------------------------------------------------------

@dataclass
class EvidenceBundle:
    bundle_id: str
    bundle_type: str  # "component" | "globals"
    component_name: str | None
    component_type: str | None
    triage_score: float
    applicable_categories: list[str]
    estimated_tool_calls: int
    manifest_excerpt: dict
    deeplink_entries: list[dict]
    risk_flags: list[str]
    source_code: list[SourceFile]
    pattern_matches: list[PatternMatch]
    taint_hints: list[TaintHint]
    jni_methods: list[JniMethod]
    library_context: list[dict]
    network_config_summary: dict | None
    app_context: dict


# ---------------------------------------------------------------------------
# Module 18: Indexing Pipeline Result
# ---------------------------------------------------------------------------

@dataclass
class IndexingResult:
    pattern_index: PatternIndex
    taint_hints: TaintHintIndex
    triage: TriageResult
    bundles: list[EvidenceBundle]
    total_bundles: int
    duration_seconds: float
    errors: list[str]


# ---------------------------------------------------------------------------
# Module 19: Analysis Categories
# ---------------------------------------------------------------------------

@dataclass
class AnalysisCategory:
    id: str
    name: str
    description: str
    applies_to: list[str]
    analysis_steps: str
    red_flags: list[str]
    false_positive_notes: str


# ---------------------------------------------------------------------------
# Phase 3: Vulnerability Findings
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Phase 3: Finding Evidence & Attack Vector
# ---------------------------------------------------------------------------

@dataclass
class FindingEvidence:
    files_read: list[str]
    key_code_locations: list[str]
    taint_hint_used: bool
    pattern_matches_used: list[str]


@dataclass
class AttackVector:
    entry_point: str
    payload_example: str
    delivery: str
    preconditions: list[str]
    impact: str


@dataclass
class ExploitabilityScore:
    attack_complexity: str  # "low" | "medium" | "high"
    privileges_required: str  # "none" | "low" | "high"
    user_interaction: str  # "none" | "required"
    scope_change: bool
    requires_physical_access: bool
    requires_rooted_device: bool
    requires_debug_build: bool


@dataclass
class Finding:
    id: str
    category: str
    title: str
    severity: str  # "critical" | "high" | "medium" | "low" | "informational"
    confidence: str  # "high" | "medium" | "low"
    component: str
    description: str
    evidence: FindingEvidence
    attack_vector: AttackVector
    exploitability: ExploitabilityScore
    remediation: str
    cwe: str
    related_components: list[str] = field(default_factory=list)


@dataclass
class ComponentFindings:
    component_name: str
    bundle_id: str
    findings: list[Finding]
    categories_analyzed: list[str]
    categories_skipped: list[str]
    source_files_read: int
    supplemental_tool_calls: int
    duration_seconds: float
    agent_notes: str
    errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Phase 3: Analysis Result
# ---------------------------------------------------------------------------

@dataclass
class AnalysisResult:
    component_findings: list[ComponentFindings]
    total_findings: int
    components_analyzed: int
    components_failed: int
    failed_components: list[str]
    duration_seconds: float


# ---------------------------------------------------------------------------
# Phase 4: Correlation & Reporting
# ---------------------------------------------------------------------------

@dataclass
class ChainStep:
    order: int
    component: str
    action: str
    finding_id: str | None


@dataclass
class AttackChain:
    chain_id: str
    title: str
    steps: list[ChainStep]
    overall_severity: str
    overall_confidence: str
    finding_ids: list[str]


@dataclass
class DeduplicationResult:
    unique_findings: list[Finding]
    duplicates_removed: int
    merge_log: list[dict]


@dataclass
class ReportSummary:
    total_findings: int
    critical: int
    high: int
    medium: int
    low: int
    informational: int
    attack_chains: int
    categories_analyzed: list[str]
    components_analyzed: int
    components_failed: int
    source_files_read: int
    libraries_identified: int
    native_methods_found: int
    analysis_duration_total: float


@dataclass
class CorrelationResult:
    final_findings: list[Finding]
    attack_chains: list[AttackChain]
    summary: ReportSummary
    duration_seconds: float
