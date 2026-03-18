"""Module 23: Chain detector — identifies multi-component attack chains."""

from __future__ import annotations

from src.models import (
    AttackChain,
    ChainStep,
    ExportedSurfaces,
    Finding,
    ManifestData,
)


def _severity_rank(severity: str) -> int:
    return {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}.get(severity, 0)


def _max_severity(*severities: str) -> str:
    ranked = [("critical", 5), ("high", 4), ("medium", 3), ("low", 2), ("informational", 1)]
    max_rank = max(_severity_rank(s) for s in severities)
    for name, rank in ranked:
        if rank == max_rank:
            return name
    return "informational"


def _max_confidence(*confidences: str) -> str:
    ranked = {"high": 3, "medium": 2, "low": 1}
    max_rank = max(ranked.get(c, 0) for c in confidences)
    for name, rank in ranked.items():
        if rank == max_rank:
            return name
    return "low"


def detect_attack_chains(
    findings: list[Finding],
    manifest: ManifestData,
    surfaces: ExportedSurfaces,
) -> list[AttackChain]:
    """Detect multi-component attack chains from findings.

    Uses heuristics to identify:
    1. Intent redirection chains
    2. Deep link -> sensitive action chains
    3. Provider -> file access chains
    4. Broadcast -> state mutation chains
    """
    chains: list[AttackChain] = []
    chain_counter = 0

    # Build index
    exported_names = {c.name for c in surfaces.components}
    findings_by_component: dict[str, list[Finding]] = {}
    for f in findings:
        findings_by_component.setdefault(f.component, []).append(f)

    # Build related-components graph
    for f in findings:
        for related in f.related_components:
            if related in findings_by_component and related != f.component:
                related_findings = findings_by_component[related]
                for rf in related_findings:
                    chain = _try_build_chain(f, rf, manifest, exported_names)
                    if chain:
                        chain_counter += 1
                        chain.chain_id = f"CHAIN-{chain_counter:03d}"
                        chains.append(chain)

    # Heuristic: Look for intent redirection chains
    intent_redirect_findings = [
        f for f in findings
        if f.category in ("intent_extras", "deeplink_injection")
        and any(
            t in f.evidence.pattern_matches_used
            for t in ("activity_launch", "activity_launch_result", "service_start")
        )
    ]

    webview_findings = [
        f for f in findings
        if f.category == "webview_security"
    ]

    for redirect_f in intent_redirect_findings:
        for wv_f in webview_findings:
            if redirect_f.component != wv_f.component:
                chain_counter += 1
                chains.append(AttackChain(
                    chain_id=f"CHAIN-{chain_counter:03d}",
                    title=f"Intent redirect from {redirect_f.component} to WebView in {wv_f.component}",
                    steps=[
                        ChainStep(
                            order=1,
                            component=redirect_f.component,
                            action=f"Attacker sends intent/deep link to exported {redirect_f.component}",
                            finding_id=redirect_f.id,
                        ),
                        ChainStep(
                            order=2,
                            component=wv_f.component,
                            action=f"Redirected intent reaches WebView in {wv_f.component} with attacker-controlled URL",
                            finding_id=wv_f.id,
                        ),
                    ],
                    overall_severity=_max_severity(redirect_f.severity, wv_f.severity, "high"),
                    overall_confidence=_max_confidence(redirect_f.confidence, wv_f.confidence),
                    finding_ids=[redirect_f.id, wv_f.id],
                ))

    # Heuristic: Provider path traversal + sensitive file storage
    provider_findings = [
        f for f in findings
        if f.category == "content_providers"
        and "CWE-22" in (f.cwe or "")
    ]

    credential_findings = [
        f for f in findings
        if f.category == "credential_exposure"
    ]

    for pf in provider_findings:
        for cf in credential_findings:
            chain_counter += 1
            chains.append(AttackChain(
                chain_id=f"CHAIN-{chain_counter:03d}",
                title=f"Provider path traversal to access secrets via {pf.component}",
                steps=[
                    ChainStep(
                        order=1,
                        component=pf.component,
                        action="Exploit path traversal in content provider",
                        finding_id=pf.id,
                    ),
                    ChainStep(
                        order=2,
                        component=cf.component,
                        action="Read sensitive files containing hardcoded credentials",
                        finding_id=cf.id,
                    ),
                ],
                overall_severity="critical",
                overall_confidence=_max_confidence(pf.confidence, cf.confidence),
                finding_ids=[pf.id, cf.id],
            ))

    # Deduplicate chains (by finding_ids set)
    seen: set[frozenset[str]] = set()
    unique_chains: list[AttackChain] = []
    for chain in chains:
        key = frozenset(chain.finding_ids)
        if key not in seen:
            seen.add(key)
            unique_chains.append(chain)

    return unique_chains


def _try_build_chain(
    finding_a: Finding,
    finding_b: Finding,
    manifest: ManifestData,
    exported_names: set[str],
) -> AttackChain | None:
    """Try to build a chain from two related findings."""
    # Deep link -> sensitive action
    if (
        finding_a.category == "deeplink_injection"
        and finding_b.category in ("webview_security", "content_providers", "intent_extras")
    ):
        return AttackChain(
            chain_id="",  # filled by caller
            title=f"Deep link in {finding_a.component} enables {finding_b.category} in {finding_b.component}",
            steps=[
                ChainStep(
                    order=1,
                    component=finding_a.component,
                    action="Attacker triggers deep link handler",
                    finding_id=finding_a.id,
                ),
                ChainStep(
                    order=2,
                    component=finding_b.component,
                    action=f"Exploits {finding_b.category} vulnerability",
                    finding_id=finding_b.id,
                ),
            ],
            overall_severity=_max_severity(finding_a.severity, finding_b.severity),
            overall_confidence=_max_confidence(finding_a.confidence, finding_b.confidence),
            finding_ids=[finding_a.id, finding_b.id],
        )

    # Broadcast -> state mutation
    if (
        finding_a.category == "broadcast_service_abuse"
        and finding_b.category in ("miscellaneous", "credential_exposure")
    ):
        return AttackChain(
            chain_id="",
            title=f"Broadcast abuse in {finding_a.component} affects {finding_b.component}",
            steps=[
                ChainStep(
                    order=1,
                    component=finding_a.component,
                    action="Attacker sends crafted broadcast",
                    finding_id=finding_a.id,
                ),
                ChainStep(
                    order=2,
                    component=finding_b.component,
                    action="Mutated state leads to security bypass",
                    finding_id=finding_b.id,
                ),
            ],
            overall_severity=_max_severity(finding_a.severity, finding_b.severity),
            overall_confidence="low",
            finding_ids=[finding_a.id, finding_b.id],
        )

    return None
