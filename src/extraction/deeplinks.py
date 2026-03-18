"""Module 9: Deep link enumeration."""

from __future__ import annotations

from itertools import product
from pathlib import Path

from src.models import ComponentData, DeepLinkEntry, DeepLinkMap, ManifestData
from src.utils.helpers import write_json

_BROWSABLE = "android.intent.category.BROWSABLE"
_DEFAULT = "android.intent.category.DEFAULT"
_HTTP_SCHEMES = {"http", "https"}
_DEBUG_KEYWORDS = {"debug", "dev", "test", "staging"}


def _build_uri_template(scheme: str, host: str | None, path: str | None, path_type: str | None) -> str:
    if host is None:
        # scheme:///path
        if path:
            return f"{scheme}:///{path.lstrip('/')}"
        return f"{scheme}:///"
    if path is None:
        return f"{scheme}://{host}/"
    clean_path = "/" + path.lstrip("/")
    if path_type == "prefix":
        return f"{scheme}://{host}{clean_path}{{param}}"
    return f"{scheme}://{host}{clean_path}"


def _compute_risk_notes(
    scheme: str,
    host: str | None,
    is_browsable: bool,
    auto_verify: bool,
    data_schemes: list[str],
    data_hosts: list[str],
    path_type: str | None,
) -> list[str]:
    notes: list[str] = []

    if scheme.lower() not in _HTTP_SCHEMES:
        notes.append("custom_scheme_no_verification")
    elif not auto_verify:
        notes.append("http_no_autoverify")

    if host is None or host == "*":
        notes.append("wildcard_host")

    if path_type == "pattern":
        notes.append("wildcard_path")

    lower_scheme = scheme.lower()
    if any(k in lower_scheme for k in _DEBUG_KEYWORDS):
        notes.append("debug_scheme")

    if len(data_schemes) > 1 and any(s in _HTTP_SCHEMES for s in data_schemes) and \
       any(s not in _HTTP_SCHEMES for s in data_schemes):
        notes.append("multiple_schemes")

    return notes


async def scan_deeplinks(manifest: ManifestData) -> DeepLinkMap:
    """Enumerate all deep link entries from the manifest."""
    entries: list[DeepLinkEntry] = []
    seen_templates: set[str] = set()

    for comp in manifest.components:
        for ifd in comp.intent_filters:
            if not ifd.data_schemes:
                # Action-only filter — nothing to produce
                continue

            is_browsable = _BROWSABLE in ifd.categories
            is_default = _DEFAULT in ifd.categories
            auto_verify = ifd.auto_verify

            # Build Cartesian product: schemes × hosts × path_types
            schemes = ifd.data_schemes
            hosts: list[str | None] = ifd.data_hosts if ifd.data_hosts else [None]

            # Build (path_value, path_type) pairs
            path_pairs: list[tuple[str | None, str | None]] = []
            if ifd.data_path_types:
                for pt in ifd.data_path_types:
                    path_pairs.append((pt["value"], pt["type"]))
            else:
                path_pairs = [(None, None)]

            component_templates: list[str] = []
            component_path_patterns: list[str] = []

            for scheme, host, (path_val, path_type) in product(schemes, hosts, path_pairs):
                is_http = scheme.lower() in _HTTP_SCHEMES
                is_verified = auto_verify if is_http else None

                template = _build_uri_template(scheme, host, path_val, path_type)
                if template not in seen_templates:
                    seen_templates.add(template)
                    component_templates.append(template)

                if path_val and path_val not in component_path_patterns:
                    component_path_patterns.append(path_val)

            if not component_templates:
                continue

            # Risk notes (computed per filter, using first scheme/host as representative)
            rep_scheme = schemes[0]
            rep_host = hosts[0] if hosts else None
            rep_path_type = path_pairs[0][1] if path_pairs else None
            risk_notes = list(set(_compute_risk_notes(
                rep_scheme, rep_host, is_browsable, auto_verify,
                ifd.data_schemes, ifd.data_hosts, rep_path_type,
            )))

            is_http_entry = any(s.lower() in _HTTP_SCHEMES for s in schemes)
            is_verified_entry = auto_verify if is_http_entry else None

            entries.append(DeepLinkEntry(
                component=comp.name,
                component_type=comp.type,
                scheme=schemes[0],
                host=hosts[0],
                path_patterns=component_path_patterns,
                uri_templates=component_templates,
                is_browsable=is_browsable,
                is_default=is_default,
                is_http=is_http_entry,
                is_verified=is_verified_entry,
                mime_types=ifd.data_mime_types,
                risk_notes=risk_notes,
            ))

    browsable_count = sum(1 for e in entries if e.is_browsable)
    custom_scheme_count = sum(1 for e in entries if not e.is_http)

    dl_map = DeepLinkMap(
        total_deeplinks=len(entries),
        browsable_count=browsable_count,
        custom_scheme_count=custom_scheme_count,
        deeplinks=entries,
    )

    # Write output relative to the manifest XML
    surfaces_dir = manifest.raw_xml_path.parent.parent / "surfaces"
    surfaces_dir.mkdir(parents=True, exist_ok=True)

    def _entry_to_dict(e: DeepLinkEntry) -> dict:
        return {
            "component": e.component,
            "component_type": e.component_type,
            "scheme": e.scheme,
            "host": e.host,
            "path_patterns": e.path_patterns,
            "uri_templates": e.uri_templates,
            "is_browsable": e.is_browsable,
            "is_default": e.is_default,
            "is_http": e.is_http,
            "is_verified": e.is_verified,
            "mime_types": e.mime_types,
            "risk_notes": e.risk_notes,
        }

    write_json(surfaces_dir / "deeplinks.json", {
        "total_deeplinks": dl_map.total_deeplinks,
        "browsable_count": dl_map.browsable_count,
        "custom_scheme_count": dl_map.custom_scheme_count,
        "deeplinks": [_entry_to_dict(e) for e in entries],
    })

    return dl_map
