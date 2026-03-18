"""Module 6: AndroidManifest.xml parser."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from src.constants import DANGEROUS_PERMISSIONS, IMPLICIT_EXPORT_SDK_BOUNDARY
from src.models import ApkMeta, ComponentData, IntentFilterData, ManifestData
from src.utils.helpers import write_json

ANDROID_NS = "http://schemas.android.com/apk/res/android"
_A = f"{{{ANDROID_NS}}}"


def _attr(element: ET.Element, name: str) -> str | None:
    return element.get(f"{_A}{name}")


def _resolve_name(raw: str, package: str) -> str:
    """Resolve a component name to its fully qualified form."""
    if not raw:
        return raw
    if raw.startswith("."):
        return package + raw
    if "." not in raw:
        return package + "." + raw
    return raw


def _parse_bool(value: str | None) -> bool | None:
    if value is None:
        return None
    if value.lower() == "true":
        return True
    if value.lower() == "false":
        return False
    return None  # resource reference or unknown


def _parse_intent_filter(ifilter: ET.Element) -> IntentFilterData:
    actions: list[str] = []
    categories: list[str] = []
    data_schemes: list[str] = []
    data_hosts: list[str] = []
    data_paths: list[str] = []
    data_path_types: list[dict] = []
    data_mime_types: list[str] = []

    auto_verify_raw = _attr(ifilter, "autoVerify")
    auto_verify = _parse_bool(auto_verify_raw) or False

    for child in ifilter:
        tag = child.tag.split("}")[-1] if "}" in child.tag else child.tag
        if tag == "action":
            name = _attr(child, "name")
            if name:
                actions.append(name)
        elif tag == "category":
            name = _attr(child, "name")
            if name:
                categories.append(name)
        elif tag == "data":
            scheme = _attr(child, "scheme")
            host = _attr(child, "host")
            path = _attr(child, "path")
            path_prefix = _attr(child, "pathPrefix")
            path_pattern = _attr(child, "pathPattern")
            mime_type = _attr(child, "mimeType")

            if scheme and scheme not in data_schemes:
                data_schemes.append(scheme)
            if host and host not in data_hosts:
                data_hosts.append(host)
            if path:
                if path not in data_paths:
                    data_paths.append(path)
                data_path_types.append({"value": path, "type": "exact"})
            if path_prefix:
                if path_prefix not in data_paths:
                    data_paths.append(path_prefix)
                data_path_types.append({"value": path_prefix, "type": "prefix"})
            if path_pattern:
                if path_pattern not in data_paths:
                    data_paths.append(path_pattern)
                data_path_types.append({"value": path_pattern, "type": "pattern"})
            if mime_type and mime_type not in data_mime_types:
                data_mime_types.append(mime_type)

    return IntentFilterData(
        actions=actions,
        categories=categories,
        data_schemes=data_schemes,
        data_hosts=data_hosts,
        data_paths=data_paths,
        data_path_types=data_path_types,
        data_mime_types=data_mime_types,
        auto_verify=auto_verify,
    )


def _parse_component(
    element: ET.Element,
    comp_type: str,
    package: str,
    target_sdk: int,
    warnings: list[str],
) -> ComponentData:
    raw_name = _attr(element, "name") or ""
    name = _resolve_name(raw_name, package)
    short_name = raw_name

    exported_raw = _attr(element, "exported")
    permission = _attr(element, "permission")

    intent_filters = [
        _parse_intent_filter(child)
        for child in element
        if child.tag.split("}")[-1] == "intent-filter"
    ]
    has_filters = len(intent_filters) > 0

    if exported_raw is not None:
        exported_bool = _parse_bool(exported_raw)
        if exported_bool is True:
            exported = True
            exported_reason = "explicit_true"
        elif exported_bool is False:
            exported = False
            exported_reason = "explicit_false"
        else:
            # Resource reference
            warnings.append(
                f"Component {name}: android:exported uses resource reference '{exported_raw}', treating as unknown"
            )
            exported = has_filters
            exported_reason = "implicit_has_filter" if has_filters else "implicit_no_filter"
    else:
        if has_filters:
            exported = True
            exported_reason = "implicit_has_filter"
        else:
            exported = False
            exported_reason = "implicit_no_filter"

    # Activity-specific
    launch_mode = _attr(element, "launchMode")
    task_affinity = _attr(element, "taskAffinity")

    # Provider-specific
    authority_raw = _attr(element, "authorities")
    authority = authority_raw
    authorities = authority_raw.split(";") if authority_raw else []
    read_permission = _attr(element, "readPermission")
    write_permission = _attr(element, "writePermission")
    grant_uri_raw = _attr(element, "grantUriPermissions")
    grant_uri_permissions = _parse_bool(grant_uri_raw) or False

    path_permissions: list[dict] = []
    for child in element:
        tag = child.tag.split("}")[-1] if "}" in child.tag else child.tag
        if tag == "path-permission":
            path_permissions.append({
                "path": _attr(child, "path"),
                "pathPrefix": _attr(child, "pathPrefix"),
                "pathPattern": _attr(child, "pathPattern"),
                "permission": _attr(child, "permission"),
                "readPermission": _attr(child, "readPermission"),
                "writePermission": _attr(child, "writePermission"),
            })

    return ComponentData(
        name=name,
        short_name=short_name,
        type=comp_type,
        exported=exported,
        exported_reason=exported_reason,
        permission=permission,
        intent_filters=intent_filters,
        launch_mode=launch_mode,
        task_affinity=task_affinity,
        authority=authority,
        authorities=authorities,
        read_permission=read_permission,
        write_permission=write_permission,
        grant_uri_permissions=grant_uri_permissions,
        path_permissions=path_permissions,
    )


async def parse_manifest(decompiled_dir: Path, apk_meta: ApkMeta) -> ManifestData:
    """Parse AndroidManifest.xml from a jadx-decompiled directory."""
    warnings: list[str] = []

    # Locate manifest
    candidates = [
        decompiled_dir / "AndroidManifest.xml",
        decompiled_dir / "resources" / "AndroidManifest.xml",
    ]
    xml_path: Path | None = None
    for c in candidates:
        if c.exists():
            xml_path = c
            break
    if xml_path is None:
        raise FileNotFoundError(
            f"AndroidManifest.xml not found in {decompiled_dir}"
        )

    tree = ET.parse(xml_path)
    root = tree.getroot()

    package = root.get("package", apk_meta.package_name)

    # uses-sdk
    uses_sdk = root.find("uses-sdk")
    min_sdk = apk_meta.min_sdk
    target_sdk = apk_meta.target_sdk
    if uses_sdk is not None:
        raw_min = _attr(uses_sdk, "minSdkVersion")
        raw_target = _attr(uses_sdk, "targetSdkVersion")
        if raw_min and raw_min.isdigit():
            min_sdk = int(raw_min)
        if raw_target and raw_target.isdigit():
            target_sdk = int(raw_target)

    # permissions
    permissions_used: list[str] = []
    permissions_declared: list[str] = []
    for elem in root.findall("uses-permission"):
        name = _attr(elem, "name")
        if name:
            permissions_used.append(name)
    for elem in root.findall("permission"):
        name = _attr(elem, "name")
        if name:
            permissions_declared.append(name)

    # application attributes
    app_elem = root.find("application")
    app_flags: dict = {}
    if app_elem is not None:
        debuggable_raw = _attr(app_elem, "debuggable")
        allow_backup_raw = _attr(app_elem, "allowBackup")
        cleartext_raw = _attr(app_elem, "usesCleartextTraffic")
        nsc_ref = _attr(app_elem, "networkSecurityConfig")

        app_flags["debuggable"] = _parse_bool(debuggable_raw) or False
        app_flags["allowBackup"] = _parse_bool(allow_backup_raw)
        if app_flags["allowBackup"] is None:
            app_flags["allowBackup"] = True  # default is true
        app_flags["usesCleartextTraffic"] = _parse_bool(cleartext_raw)
        if nsc_ref:
            app_flags["networkSecurityConfig"] = nsc_ref

    # Components
    components: list[ComponentData] = []
    comp_tags = {
        "activity": "activity",
        "receiver": "receiver",
        "service": "service",
        "provider": "provider",
        "activity-alias": "activity",
    }
    if app_elem is not None:
        for tag, comp_type in comp_tags.items():
            for elem in app_elem.findall(tag):
                comp = _parse_component(elem, comp_type, package, target_sdk, warnings)
                components.append(comp)

    dangerous_permissions = [p for p in permissions_used if p in DANGEROUS_PERMISSIONS]

    # Write JSON output
    out_dir = decompiled_dir.parent / "manifest"
    out_dir.mkdir(parents=True, exist_ok=True)

    def _ifd_to_dict(ifd: IntentFilterData) -> dict:
        return {
            "actions": ifd.actions,
            "categories": ifd.categories,
            "data_schemes": ifd.data_schemes,
            "data_hosts": ifd.data_hosts,
            "data_paths": ifd.data_paths,
            "data_path_types": ifd.data_path_types,
            "data_mime_types": ifd.data_mime_types,
            "auto_verify": ifd.auto_verify,
        }

    def _comp_to_dict(c: ComponentData) -> dict:
        return {
            "name": c.name,
            "short_name": c.short_name,
            "type": c.type,
            "exported": c.exported,
            "exported_reason": c.exported_reason,
            "permission": c.permission,
            "intent_filters": [_ifd_to_dict(f) for f in c.intent_filters],
            "launch_mode": c.launch_mode,
            "task_affinity": c.task_affinity,
            "authority": c.authority,
            "authorities": c.authorities,
            "read_permission": c.read_permission,
            "write_permission": c.write_permission,
            "grant_uri_permissions": c.grant_uri_permissions,
            "path_permissions": c.path_permissions,
        }

    write_json(out_dir / "manifest.json", {
        "package": package,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "app_flags": app_flags,
        "permissions_used": permissions_used,
        "permissions_declared": permissions_declared,
        "dangerous_permissions": dangerous_permissions,
        "components": [_comp_to_dict(c) for c in components],
        "raw_xml_path": str(xml_path),
        "warnings": warnings,
    })

    return ManifestData(
        package=package,
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        app_flags=app_flags,
        permissions_used=permissions_used,
        permissions_declared=permissions_declared,
        dangerous_permissions=dangerous_permissions,
        components=components,
        raw_xml_path=xml_path,
    )
