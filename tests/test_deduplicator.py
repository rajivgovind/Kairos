"""Tests for src/correlation/deduplicator.py"""

from __future__ import annotations

import pytest

from src.correlation.deduplicator import deduplicate_findings
from src.models import (
    AttackVector,
    ComponentFindings,
    ExploitabilityScore,
    Finding,
    FindingEvidence,
)


def _make_finding(
    id="F-001", component="com.example.Act", cwe="CWE-79",
    severity="high", confidence="high", locations=None,
):
    return Finding(
        id=id,
        category="webview_security",
        title="Test Finding",
        severity=severity,
        confidence=confidence,
        component=component,
        description="Test",
        evidence=FindingEvidence(
            files_read=["Act.java"],
            key_code_locations=locations or ["Act.java:10"],
            taint_hint_used=False,
            pattern_matches_used=["webview_url_load"],
        ),
        attack_vector=AttackVector(
            entry_point="deep link", payload_example="",
            delivery="browser", preconditions=[], impact="XSS",
        ),
        exploitability=ExploitabilityScore(
            attack_complexity="low", privileges_required="none",
            user_interaction="none", scope_change=False,
            requires_physical_access=False, requires_rooted_device=False,
            requires_debug_build=False,
        ),
        remediation="Fix it.",
        cwe=cwe,
        related_components=[],
    )


def _make_cf(findings):
    return ComponentFindings(
        component_name="test",
        bundle_id="test",
        findings=findings,
        categories_analyzed=["webview_security"],
        categories_skipped=[],
        source_files_read=1,
        supplemental_tool_calls=0,
        duration_seconds=1.0,
        agent_notes="",
    )


class TestDeduplicateFindings:
    def test_no_duplicates(self):
        f1 = _make_finding(id="F-001", cwe="CWE-79", locations=["A.java:10"])
        f2 = _make_finding(id="F-002", cwe="CWE-89", locations=["B.java:20"])
        result = deduplicate_findings([_make_cf([f1, f2])])
        assert len(result.unique_findings) == 2
        assert result.duplicates_removed == 0

    def test_same_cwe_same_component_overlapping_locations(self):
        f1 = _make_finding(id="F-001", cwe="CWE-79", locations=["A.java:10", "A.java:20", "A.java:30"])
        f2 = _make_finding(id="F-002", cwe="CWE-79", locations=["A.java:10", "A.java:20", "A.java:40"])
        result = deduplicate_findings([_make_cf([f1, f2])])
        assert len(result.unique_findings) == 1
        assert result.duplicates_removed == 1
        assert len(result.merge_log) == 1

    def test_keeps_higher_severity(self):
        f1 = _make_finding(id="F-001", cwe="CWE-79", severity="medium", locations=["A.java:10"])
        f2 = _make_finding(id="F-002", cwe="CWE-79", severity="critical", locations=["A.java:10"])
        result = deduplicate_findings([_make_cf([f1, f2])])
        assert len(result.unique_findings) == 1
        assert result.unique_findings[0].severity == "critical"

    def test_near_duplicate_different_components(self):
        f1 = _make_finding(id="F-001", component="com.example.A", cwe="CWE-79", locations=["Shared.java:10"])
        f2 = _make_finding(id="F-002", component="com.example.B", cwe="CWE-79", locations=["Shared.java:10"])
        result = deduplicate_findings([_make_cf([f1]), _make_cf([f2])])
        assert len(result.unique_findings) == 1
        assert result.duplicates_removed == 1
        # Merged finding should have related component
        assert len(result.unique_findings[0].related_components) >= 1

    def test_no_overlap_not_deduplicated(self):
        f1 = _make_finding(id="F-001", cwe="CWE-79", locations=["A.java:10"])
        f2 = _make_finding(id="F-002", cwe="CWE-79", locations=["B.java:99"])
        result = deduplicate_findings([_make_cf([f1, f2])])
        assert len(result.unique_findings) == 2

    def test_empty_input(self):
        result = deduplicate_findings([])
        assert len(result.unique_findings) == 0
        assert result.duplicates_removed == 0

    def test_different_cwe_not_deduplicated(self):
        f1 = _make_finding(id="F-001", cwe="CWE-79", locations=["A.java:10"])
        f2 = _make_finding(id="F-002", cwe="CWE-89", locations=["A.java:10"])
        result = deduplicate_findings([_make_cf([f1, f2])])
        assert len(result.unique_findings) == 2
