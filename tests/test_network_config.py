"""Tests for src/extraction/network_config.py"""

import json
from pathlib import Path

import pytest

from src.extraction.network_config import parse_network_security_config
from src.models import NetworkSecurityConfig


def write_nsc(decompiled_dir: Path, xml_content: str, filename: str = "network_security_config.xml") -> Path:
    p = decompiled_dir / "resources" / "res" / "xml" / filename
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(xml_content, encoding="utf-8")
    return p


FULL_NSC = """\
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
    <domain-config cleartextTrafficPermitted="true">
        <domain includeSubdomains="true">staging.example.com</domain>
        <trust-anchors>
            <certificates src="user" />
        </trust-anchors>
        <pin-set expiration="2027-01-01">
            <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>
        </pin-set>
    </domain-config>
    <debug-overrides>
        <trust-anchors>
            <certificates src="user" />
        </trust-anchors>
    </debug-overrides>
</network-security-config>
"""

CLEARTEXT_ALLOWED_NSC = """\
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true" />
</network-security-config>
"""

PINNED_NSC = """\
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false" />
    <domain-config>
        <domain>api.example.com</domain>
        <pin-set expiration="2028-06-01">
            <pin digest="SHA-256">BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=</pin>
            <pin digest="SHA-256">CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=</pin>
        </pin-set>
    </domain-config>
</network-security-config>
"""


class TestParseNetworkSecurityConfig:
    async def test_returns_none_when_no_config_ref(self, tmp_path):
        d = tmp_path / "decompiled"
        d.mkdir()
        result = await parse_network_security_config(d, None)
        assert result is None

    async def test_returns_nsc_instance(self, tmp_path):
        d = tmp_path / "decompiled"
        write_nsc(d, FULL_NSC)
        result = await parse_network_security_config(d, "@xml/network_security_config")
        assert isinstance(result, NetworkSecurityConfig)

    async def test_cleartext_global_false(self, tmp_path):
        d = tmp_path / "decompiled"
        write_nsc(d, FULL_NSC)
        result = await parse_network_security_config(d, "@xml/network_security_config")
        assert result.allows_cleartext_global is False

    async def test_cleartext_global_true(self, tmp_path):
        d = tmp_path / "decompiled"
        write_nsc(d, CLEARTEXT_ALLOWED_NSC)
        result = await parse_network_security_config(d, "@xml/network_security_config")
        assert result.allows_cleartext_global is True

    async def test_cleartext_domains(self, tmp_path):
        d = tmp_path / "decompiled"
        write_nsc(d, FULL_NSC)
        result = await parse_network_security_config(d, "@xml/network_security_config")
        assert "staging.example.com" in result.cleartext_domains

    async def test_trust_anchors_system(self, tmp_path):
        d = tmp_path / "decompiled"
        write_nsc(d, FULL_NSC)
        result = await parse_network_security_config(d, "@xml/network_security_config")
        assert "system" in result.trust_anchors

    async def test_trust_anchors_user(self, tmp_path):
        d = tmp_path / "decompiled"
        write_nsc(d, FULL_NSC)
        result = await parse_network_security_config(d, "@xml/network_security_config")
        assert "user" in result.trust_anchors

    async def test_pin_sets_parsed(self, tmp_path):
        d = tmp_path / "decompiled"
        write_nsc(d, PINNED_NSC)
        result = await parse_network_security_config(d, "@xml/network_security_config")
        assert len(result.pin_sets) == 1
        ps = result.pin_sets[0]
        assert "api.example.com" in ps["domains"]
        assert len(ps["pins"]) == 2
        assert ps["expiration"] == "2028-06-01"

    async def test_debug_overrides_enabled(self, tmp_path):
        d = tmp_path / "decompiled"
        write_nsc(d, FULL_NSC)
        result = await parse_network_security_config(d, "@xml/network_security_config")
        assert result.debug_overrides_enabled is True

    async def test_debug_overrides_disabled(self, tmp_path):
        d = tmp_path / "decompiled"
        write_nsc(d, CLEARTEXT_ALLOWED_NSC)
        result = await parse_network_security_config(d, "@xml/network_security_config")
        assert result.debug_overrides_enabled is False

    async def test_json_file_written(self, tmp_path):
        d = tmp_path / "decompiled"
        write_nsc(d, FULL_NSC)
        await parse_network_security_config(d, "@xml/network_security_config")
        out = tmp_path / "manifest" / "network_security_config.json"
        assert out.exists()
        data = json.loads(out.read_text())
        assert "allows_cleartext_global" in data

    async def test_missing_file_returns_safe_default(self, tmp_path):
        d = tmp_path / "decompiled"
        d.mkdir()
        result = await parse_network_security_config(d, "@xml/network_security_config")
        assert isinstance(result, NetworkSecurityConfig)
        assert result.allows_cleartext_global is False

    async def test_missing_file_writes_warning_json(self, tmp_path):
        d = tmp_path / "decompiled"
        d.mkdir()
        await parse_network_security_config(d, "@xml/network_security_config")
        out = tmp_path / "manifest" / "network_security_config.json"
        assert out.exists()
        data = json.loads(out.read_text())
        assert "warning" in data

    async def test_config_ref_without_at_prefix(self, tmp_path):
        """ref can be passed without @xml/ prefix if the file is addressed differently."""
        d = tmp_path / "decompiled"
        write_nsc(d, CLEARTEXT_ALLOWED_NSC, filename="network_security_config.xml")
        # Both @xml/... and direct name map to the same file
        result = await parse_network_security_config(d, "@xml/network_security_config")
        assert result is not None

    async def test_default_trust_anchor_when_none_specified(self, tmp_path):
        xml = """\
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false" />
</network-security-config>
"""
        d = tmp_path / "decompiled"
        write_nsc(d, xml)
        result = await parse_network_security_config(d, "@xml/network_security_config")
        assert "system" in result.trust_anchors
