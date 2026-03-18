"""Module 5: APK metadata extraction via aapt2."""

from __future__ import annotations

import re
from pathlib import Path

from src.models import ApkMeta
from src.utils.helpers import run_cmd


async def extract_apk_meta(apk_path: Path, log_dir: Path) -> ApkMeta:
    """Extract APK metadata using aapt2."""
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / "aapt2.log"

    rc, stdout, stderr = await run_cmd(["aapt2", "dump", "badging", str(apk_path)])
    log_content = stdout + stderr
    log_path.write_text(log_content, encoding="utf-8")

    if rc != 0 and not stdout:
        raise RuntimeError(
            f"aapt2 failed (rc={rc}). Cannot determine target_sdk. See {log_path}"
        )

    package_name = ""
    version_code = 0
    version_name = ""
    min_sdk = 0
    target_sdk: int | None = None
    compile_sdk: int | None = None
    is_debuggable = False
    allow_backup = True
    uses_cleartext: bool | None = None
    permissions_used: list[str] = []
    permissions_declared: list[str] = []
    native_code: list[str] = []
    signing_versions: list[str] = []

    for line in stdout.splitlines():
        # package: name='...' versionCode='...' versionName='...'
        m = re.match(r"package:\s+name='([^']+)'", line)
        if m:
            package_name = m.group(1)

        m = re.search(r"versionCode='([^']+)'", line)
        if m:
            try:
                version_code = int(m.group(1))
            except ValueError:
                pass

        m = re.search(r"versionName='([^']+)'", line)
        if m:
            version_name = m.group(1)

        # sdkVersion:'...' -> min_sdk
        m = re.match(r"sdkVersion:'(\d+)'", line)
        if m:
            min_sdk = int(m.group(1))

        # targetSdkVersion:'...'
        m = re.match(r"targetSdkVersion:'(\d+)'", line)
        if m:
            target_sdk = int(m.group(1))

        # compileSdkVersion
        m = re.match(r"compileSdkVersion:'(\d+)'", line)
        if m:
            compile_sdk = int(m.group(1))

        # uses-permission
        m = re.match(r"uses-permission:\s+name='([^']+)'", line)
        if m:
            permissions_used.append(m.group(1))

        # application-debuggable
        if line.strip() == "application-debuggable":
            is_debuggable = True

        # native-code: 'armeabi-v7a' 'arm64-v8a'
        if line.startswith("native-code:"):
            abis = re.findall(r"'([^']+)'", line)
            native_code.extend(abis)

        # signing-versions: ...
        if line.startswith("application-package-v"):
            m = re.match(r"application-package-v(\d+)-signature", line)
            if m:
                signing_versions.append(f"v{m.group(1)}")

    if target_sdk is None:
        raise RuntimeError(
            f"Could not parse targetSdkVersion from aapt2 output. "
            f"This is required. See {log_path}"
        )

    return ApkMeta(
        package_name=package_name,
        version_code=version_code,
        version_name=version_name,
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        compile_sdk=compile_sdk,
        is_debuggable=is_debuggable,
        allow_backup=allow_backup,
        uses_cleartext=uses_cleartext,
        permissions_used=permissions_used,
        permissions_declared=permissions_declared,
        native_code=native_code,
        signing_versions=signing_versions,
    )
