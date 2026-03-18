"""Tests for src/correlation/chain_detector.py"""

from __future__ import annotations

import pytest
from pathlib import Path

from src.correlation.chain_detector import detect_attack_chains
from src.models import (
    AttackVector,
    ComponentData,
    ExploitabilityScore,
    ExportedComponent,
    ExportedSurfaces,
    Finding,
    FindingEvidence,
    IntentFilterData,
    ManifestData,
)


def _make_finding(
    id="F-001", component="com.example.Act", category="deeplink_injection",
    severity="high", cwe="CWE-79", related=None, pattern_matches=None,
):
    return Finding(
        id=id,
        category=category,
        title="Test Finding",
        severity=severity,
        confidence="high",
        component=component,
        description="Test",
        evidence=FindingEvidence(
            files_read=[], key_code_locations=[],
            taint_hint_used=False,
            pattern_matches_used=pattern_matches or [],
        ),
        attack_vector=AttackVector(
            entry_point="", payload_example="",
            delivery="", preconditions=[], impact="",
        ),
        exploitability=ExploitabilityScore(
            attack_complexity="low", privileges_required="none",
            user_interaction="none", scope_change=False,
            requires_physical_access=False, requires_rooted_device=False,
            requires_debug_build=False,
        ),
        remediation="",
        cwe=cwe,
        related_components=related or [],
    )


def _make_manifest():
    return ManifestData(
        package="com.example", min_sdk=21, target_sdk=33,
        app_flags={}, permissions_used=[], permissions_declared=[],
        dangerous_permissions=[], components=[], raw_xml_path=Path(""),
    )


def _make_surfaces(names):
    return ExportedSurfaces(
        total_components=len(names), exported_count=len(names), unprotected_count=len(names),
        components=[
            ExportedComponent(
                name=n, type="activity", permission_required=None,
                is_browsable=False, accepts_all_actions=False,
                accepted_actions=[], accepted_schemes=[], accepted_mime_types=[],
                risk_flags=[],
            )
            for n in names
        ],
    )


class TestDetectAttackChains:
    def test_intent_redirect_to_webview_chain(self):
        f1 = _make_finding(
            id="F-001", component="com.example.Entry",
            category="intent_extras", pattern_matches=["activity_launch"],
        )
        f2 = _make_finding(
            id="F-002", component="com.example.WebView",
            category="webview_security",
        )
        chains = detect_attack_chains(
            [f1, f2], _make_manifest(),
            _make_surfaces(["com.example.Entry", "com.example.WebView"]),
        )
        assert len(chains) >= 1
        chain_ids = set()
        for c in chains:
            chain_ids.update(c.finding_ids)
        assert "F-001" in chain_ids
        assert "F-002" in chain_ids

    def test_deeplink_to_related_chain(self):
        f1 = _make_finding(
            id="F-001", component="com.example.DL",
            category="deeplink_injection",
            related=["com.example.Target"],
        )
        f2 = _make_finding(
            id="F-002", component="com.example.Target",
            category="webview_security",
        )
        chains = detect_attack_chains(
            [f1, f2], _make_manifest(),
            _make_surfaces(["com.example.DL", "com.example.Target"]),
        )
        assert len(chains) >= 1

    def test_provider_traversal_chain(self):
        f1 = _make_finding(
            id="F-001", component="com.example.Prov",
            category="content_providers", cwe="CWE-22",
        )
        f2 = _make_finding(
            id="F-002", component="globals",
            category="credential_exposure", cwe="CWE-798",
        )
        chains = detect_attack_chains(
            [f1, f2], _make_manifest(),
            _make_surfaces(["com.example.Prov"]),
        )
        assert len(chains) >= 1
        assert chains[0].overall_severity == "critical"

    def test_no_chain_unrelated(self):
        f1 = _make_finding(
            id="F-001", component="com.example.A",
            category="miscellaneous", cwe="CWE-489",
        )
        f2 = _make_finding(
            id="F-002", component="com.example.B",
            category="miscellaneous", cwe="CWE-530",
        )
        chains = detect_attack_chains(
            [f1, f2], _make_manifest(),
            _make_surfaces(["com.example.A", "com.example.B"]),
        )
        assert len(chains) == 0

    def test_chains_deduplicated(self):
        f1 = _make_finding(
            id="F-001", component="com.example.Entry",
            category="deeplink_injection",
            related=["com.example.WV"],
            pattern_matches=["activity_launch"],
        )
        f2 = _make_finding(
            id="F-002", component="com.example.WV",
            category="webview_security",
        )
        chains = detect_attack_chains(
            [f1, f2], _make_manifest(),
            _make_surfaces(["com.example.Entry", "com.example.WV"]),
        )
        # Should not have duplicate chains with same finding IDs
        seen_keys = set()
        for c in chains:
            key = frozenset(c.finding_ids)
            assert key not in seen_keys
            seen_keys.add(key)

    def test_empty_findings(self):
        chains = detect_attack_chains([], _make_manifest(), _make_surfaces([]))
        assert chains == []
