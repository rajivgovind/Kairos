"""Module 22: Deduplicator — merges duplicate findings across components."""

from __future__ import annotations

from src.models import DeduplicationResult, Finding


def _code_location_overlap(locs_a: list[str], locs_b: list[str]) -> float:
    """Compute overlap ratio between two lists of code locations."""
    if not locs_a or not locs_b:
        return 0.0
    set_a = set(locs_a)
    set_b = set(locs_b)
    intersection = set_a & set_b
    union = set_a | set_b
    return len(intersection) / len(union) if union else 0.0


def _severity_rank(severity: str) -> int:
    """Rank severity for comparison (higher = more severe)."""
    return {
        "critical": 5,
        "high": 4,
        "medium": 3,
        "low": 2,
        "informational": 1,
    }.get(severity, 0)


def _confidence_rank(confidence: str) -> int:
    """Rank confidence for comparison."""
    return {"high": 3, "medium": 2, "low": 1}.get(confidence, 0)


def deduplicate_findings(all_component_findings: list) -> DeduplicationResult:
    """Merge duplicate and near-duplicate findings.

    Args:
        all_component_findings: List of ComponentFindings from Phase 3.

    Returns:
        DeduplicationResult with unique findings and merge log.
    """
    # Flatten all findings
    all_findings: list[Finding] = []
    for cf in all_component_findings:
        all_findings.extend(cf.findings)

    if not all_findings:
        return DeduplicationResult(
            unique_findings=[],
            duplicates_removed=0,
            merge_log=[],
        )

    merged_into: dict[int, int] = {}  # index -> merged_into_index
    merge_log: list[dict] = []

    for i in range(len(all_findings)):
        if i in merged_into:
            continue
        for j in range(i + 1, len(all_findings)):
            if j in merged_into:
                continue

            fi = all_findings[i]
            fj = all_findings[j]

            # Rule 1: Same CWE, same component, overlapping code locations
            if (
                fi.cwe and fj.cwe and fi.cwe == fj.cwe
                and fi.component == fj.component
                and _code_location_overlap(
                    fi.evidence.key_code_locations,
                    fj.evidence.key_code_locations,
                ) >= 0.5
            ):
                # Keep the higher severity/confidence one
                if (
                    _severity_rank(fj.severity) > _severity_rank(fi.severity)
                    or (
                        _severity_rank(fj.severity) == _severity_rank(fi.severity)
                        and _confidence_rank(fj.confidence) > _confidence_rank(fi.confidence)
                    )
                ):
                    # j is better, merge i into j
                    merged_into[i] = j
                    _merge_evidence(all_findings[j], all_findings[i])
                    merge_log.append({
                        "kept": fj.id,
                        "merged": [fi.id],
                        "reason": "same CWE, same component, overlapping code locations",
                    })
                    break
                else:
                    merged_into[j] = i
                    _merge_evidence(all_findings[i], all_findings[j])
                    merge_log.append({
                        "kept": fi.id,
                        "merged": [fj.id],
                        "reason": "same CWE, same component, overlapping code locations",
                    })
                continue

            # Rule 2: Same CWE, different components, same sink (file+line)
            if (
                fi.cwe and fj.cwe and fi.cwe == fj.cwe
                and fi.component != fj.component
            ):
                # Check if they point to the same sink
                fi_locs = set(fi.evidence.key_code_locations)
                fj_locs = set(fj.evidence.key_code_locations)
                if fi_locs & fj_locs:
                    # Near-duplicate: merge into the higher severity one
                    if _severity_rank(fj.severity) > _severity_rank(fi.severity):
                        merged_into[i] = j
                        _merge_evidence(all_findings[j], all_findings[i])
                        merge_log.append({
                            "kept": fj.id,
                            "merged": [fi.id],
                            "reason": "same CWE, same sink, different entry points",
                        })
                        break
                    else:
                        merged_into[j] = i
                        _merge_evidence(all_findings[i], all_findings[j])
                        merge_log.append({
                            "kept": fi.id,
                            "merged": [fj.id],
                            "reason": "same CWE, same sink, different entry points",
                        })

    # Collect unique findings
    unique = [f for i, f in enumerate(all_findings) if i not in merged_into]

    return DeduplicationResult(
        unique_findings=unique,
        duplicates_removed=len(merged_into),
        merge_log=merge_log,
    )


def _merge_evidence(keeper: Finding, donor: Finding) -> None:
    """Merge evidence from donor into keeper."""
    # Merge file lists
    keeper_files = set(keeper.evidence.files_read)
    for f in donor.evidence.files_read:
        if f not in keeper_files:
            keeper.evidence.files_read.append(f)

    # Merge code locations
    keeper_locs = set(keeper.evidence.key_code_locations)
    for loc in donor.evidence.key_code_locations:
        if loc not in keeper_locs:
            keeper.evidence.key_code_locations.append(loc)

    # Merge pattern matches used
    keeper_pms = set(keeper.evidence.pattern_matches_used)
    for pm in donor.evidence.pattern_matches_used:
        if pm not in keeper_pms:
            keeper.evidence.pattern_matches_used.append(pm)

    # Merge related components
    keeper_rc = set(keeper.related_components)
    for rc in donor.related_components:
        if rc not in keeper_rc:
            keeper.related_components.append(rc)
    if donor.component not in keeper_rc:
        keeper.related_components.append(donor.component)

    # If donor had taint hint, note it
    if donor.evidence.taint_hint_used:
        keeper.evidence.taint_hint_used = True
