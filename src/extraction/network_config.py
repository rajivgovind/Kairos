"""Module 7: Network Security Config parser."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from src.models import NetworkSecurityConfig
from src.utils.helpers import write_json


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.lower() == "true"


def _config_ref_to_filename(config_ref: str) -> str:
    """Convert @xml/network_security_config -> network_security_config.xml"""
    name = config_ref.split("/")[-1]
    return name + ".xml"


async def parse_network_security_config(
    decompiled_dir: Path,
    config_ref: str | None,
) -> NetworkSecurityConfig | None:
    """Parse the Network Security Config XML file."""
    if config_ref is None:
        return None

    filename = _config_ref_to_filename(config_ref)
    xml_path = decompiled_dir / "resources" / "res" / "xml" / filename

    out_dir = decompiled_dir.parent / "manifest"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "network_security_config.json"

    allows_cleartext_global = False
    cleartext_domains: list[str] = []
    trust_anchors: list[str] = []
    pin_sets: list[dict] = []
    debug_overrides_enabled = False

    if not xml_path.exists():
        # Return a safe default — cleartext disallowed
        result = NetworkSecurityConfig(
            allows_cleartext_global=False,
            cleartext_domains=[],
            trust_anchors=["system"],
            pin_sets=[],
            debug_overrides_enabled=False,
        )
        write_json(out_path, {
            "allows_cleartext_global": result.allows_cleartext_global,
            "cleartext_domains": result.cleartext_domains,
            "trust_anchors": result.trust_anchors,
            "pin_sets": result.pin_sets,
            "debug_overrides_enabled": result.debug_overrides_enabled,
            "warning": f"NSC file not found: {xml_path}",
        })
        return result

    tree = ET.parse(xml_path)
    root = tree.getroot()

    # base-config
    base_config = root.find("base-config")
    if base_config is not None:
        allows_cleartext_global = _parse_bool(
            base_config.get("cleartextTrafficPermitted"), default=False
        )
        for ta_elem in base_config.findall(".//trust-anchors/certificates"):
            src = ta_elem.get("src", "")
            if src and src not in trust_anchors:
                trust_anchors.append(src)

    # domain-config elements
    for dc in root.findall("domain-config"):
        cleartext = _parse_bool(dc.get("cleartextTrafficPermitted"), default=False)
        domains = [d.text.strip() for d in dc.findall("domain") if d.text]
        if cleartext:
            cleartext_domains.extend(domains)

        # Trust anchors inside domain-config
        for ta_elem in dc.findall(".//trust-anchors/certificates"):
            src = ta_elem.get("src", "")
            if src and src not in trust_anchors:
                trust_anchors.append(src)

        # Pin sets
        pin_set_elem = dc.find("pin-set")
        if pin_set_elem is not None:
            expiration = pin_set_elem.get("expiration", "")
            pins = []
            for pin in pin_set_elem.findall("pin"):
                digest = pin.get("digest", "SHA-256")
                value = pin.text.strip() if pin.text else ""
                if value:
                    pins.append(f"{digest}:{value}")
            if domains:
                pin_sets.append({
                    "domains": domains,
                    "pins": pins,
                    "expiration": expiration,
                })

    # debug-overrides
    debug_elem = root.find("debug-overrides")
    if debug_elem is not None:
        debug_overrides_enabled = True
        for ta_elem in debug_elem.findall(".//trust-anchors/certificates"):
            src = ta_elem.get("src", "")
            if src and src not in trust_anchors:
                trust_anchors.append(src)

    # Default trust anchor if none found
    if not trust_anchors:
        trust_anchors.append("system")

    result = NetworkSecurityConfig(
        allows_cleartext_global=allows_cleartext_global,
        cleartext_domains=cleartext_domains,
        trust_anchors=trust_anchors,
        pin_sets=pin_sets,
        debug_overrides_enabled=debug_overrides_enabled,
    )

    write_json(out_path, {
        "allows_cleartext_global": result.allows_cleartext_global,
        "cleartext_domains": result.cleartext_domains,
        "trust_anchors": result.trust_anchors,
        "pin_sets": result.pin_sets,
        "debug_overrides_enabled": result.debug_overrides_enabled,
    })

    return result
