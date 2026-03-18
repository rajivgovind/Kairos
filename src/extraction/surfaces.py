"""Module 8: Exported component surface scanner."""

from __future__ import annotations

from pathlib import Path

from src.models import (
    ComponentData,
    ExportedComponent,
    ExportedSurfaces,
    ManifestData,
)
from src.utils.helpers import write_json

_BROWSABLE = "android.intent.category.BROWSABLE"


def _compute_risk_flags(
    comp: ComponentData,
    is_browsable: bool,
    accepted_schemes: list[str],
    app_debuggable: bool,
) -> list[str]:
    flags: list[str] = []

    if not comp.permission:
        flags.append("exported_no_permission")

    if is_browsable:
        flags.append("browsable")

    # accepts_arbitrary_data: has a data element with scheme but no host restriction
    for ifd in comp.intent_filters:
        if ifd.data_schemes and not ifd.data_hosts:
            flags.append("accepts_arbitrary_data")
            break

    if comp.type == "provider":
        if not comp.read_permission and not comp.permission:
            flags.append("provider_world_readable")
        if comp.grant_uri_permissions:
            flags.append("provider_grants_uri")

    if comp.exported_reason in ("implicit_has_filter", "implicit_no_filter"):
        flags.append("implicit_export")

    if app_debuggable:
        flags.append("debuggable_component")

    return flags


async def scan_exported_surfaces(manifest: ManifestData) -> ExportedSurfaces:
    """Scan manifest for exported components and compute risk flags."""
    app_debuggable = manifest.app_flags.get("debuggable", False)
    exported_components: list[ExportedComponent] = []

    for comp in manifest.components:
        if not comp.exported:
            continue

        # Flatten intent filter data
        all_actions: list[str] = []
        all_schemes: list[str] = []
        all_mime_types: list[str] = []
        is_browsable = False

        for ifd in comp.intent_filters:
            for action in ifd.actions:
                if action not in all_actions:
                    all_actions.append(action)
            for scheme in ifd.data_schemes:
                if scheme not in all_schemes:
                    all_schemes.append(scheme)
            for mime in ifd.data_mime_types:
                if mime not in all_mime_types:
                    all_mime_types.append(mime)
            if _BROWSABLE in ifd.categories:
                is_browsable = True

        accepts_all_actions = len(all_actions) == 0 and len(comp.intent_filters) > 0

        risk_flags = _compute_risk_flags(comp, is_browsable, all_schemes, app_debuggable)

        exported_components.append(ExportedComponent(
            name=comp.name,
            type=comp.type,
            permission_required=comp.permission,
            is_browsable=is_browsable,
            accepts_all_actions=accepts_all_actions,
            accepted_actions=all_actions,
            accepted_schemes=all_schemes,
            accepted_mime_types=all_mime_types,
            risk_flags=risk_flags,
        ))

    unprotected_count = sum(
        1 for ec in exported_components
        if ec.permission_required is None
    )

    surfaces = ExportedSurfaces(
        total_components=len(manifest.components),
        exported_count=len(exported_components),
        unprotected_count=unprotected_count,
        components=exported_components,
    )

    # Determine output dir: look for sibling "surfaces" next to wherever manifest lives
    surfaces_dir = manifest.raw_xml_path.parent.parent / "surfaces"
    surfaces_dir.mkdir(parents=True, exist_ok=True)

    def _ec_to_dict(ec: ExportedComponent) -> dict:
        return {
            "name": ec.name,
            "type": ec.type,
            "permission_required": ec.permission_required,
            "is_browsable": ec.is_browsable,
            "accepts_all_actions": ec.accepts_all_actions,
            "accepted_actions": ec.accepted_actions,
            "accepted_schemes": ec.accepted_schemes,
            "accepted_mime_types": ec.accepted_mime_types,
            "risk_flags": ec.risk_flags,
        }

    write_json(surfaces_dir / "exported_components.json", {
        "total_components": surfaces.total_components,
        "exported_count": surfaces.exported_count,
        "unprotected_count": surfaces.unprotected_count,
        "components": [_ec_to_dict(ec) for ec in surfaces.components],
    })

    return surfaces
