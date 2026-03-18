"""Module 3: Workspace initialisation and cleanup."""

from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from src.constants import REQUIRED_TOOLS, WORKSPACE_DIRS
from src.models import ToolVersionInfo, WorkspaceInfo
from src.utils.helpers import (
    apk_stem,
    detect_tool_version,
    file_size_bytes,
    human_size,
    sha256_file,
    write_json,
)


async def init_workspace(
    apk_path: str,
    base_dir: str = "workspace",
    force: bool = False,
) -> WorkspaceInfo:
    """Initialise a workspace for an APK engagement."""
    apk = Path(apk_path)

    # 1. Validate APK
    if not apk.exists() or not apk.is_file():
        raise ValueError(f"APK path does not exist or is not a file: {apk}")
    if apk.suffix.lower() != ".apk":
        raise ValueError(f"File does not have .apk extension: {apk}")

    # 2. Derive workspace name
    name = apk_stem(apk)

    # 3. Resolve workspace root
    workspace_dir = Path(base_dir) / name

    # 4/5. Handle existing workspace
    if workspace_dir.exists():
        if not force:
            raise FileExistsError(
                f"Workspace already exists: {workspace_dir}. Use force=True to overwrite."
            )
        shutil.rmtree(workspace_dir)

    # 6. Create subdirectories (including nested ones)
    for d in WORKSPACE_DIRS:
        (workspace_dir / d).mkdir(parents=True, exist_ok=True)
    # Nested dirs required by the spec
    (workspace_dir / "evidence" / "bundles").mkdir(parents=True, exist_ok=True)
    (workspace_dir / "findings" / "component").mkdir(parents=True, exist_ok=True)
    (workspace_dir / "findings" / "final").mkdir(parents=True, exist_ok=True)

    # 7. Copy APK
    apk_copy = workspace_dir / "apk" / apk.name
    shutil.copy2(apk, apk_copy)

    # 8. SHA-256 of copied APK
    apk_hash = await sha256_file(apk_copy)

    # 9. File size
    size_bytes = await file_size_bytes(apk_copy)
    size_human = human_size(size_bytes)

    # 10. Detect tool versions
    tools: dict[str, ToolVersionInfo] = {}
    warnings: list[str] = []
    for tool_name, info in REQUIRED_TOOLS.items():
        version = await detect_tool_version(tool_name, info["cmd"])
        tools[tool_name] = ToolVersionInfo(
            available=version is not None,
            version=version,
            required=info["required"],
        )

    # 11. Warnings
    for tool_name, tvi in tools.items():
        if not tvi.available and tvi.required:
            warnings.append(f"Required tool missing: {tool_name}")

    if force:
        warnings.append(f"Workspace force-overwritten: {workspace_dir}")

    # 12. run_id
    run_id = uuid4().hex[:12]

    # 13. Write run.json
    created_at = datetime.now(timezone.utc).isoformat()
    run_data = {
        "run_id": run_id,
        "apk_original_path": str(apk.resolve()),
        "apk_copy_path": str(apk_copy),
        "apk_sha256": apk_hash,
        "apk_size_bytes": size_bytes,
        "apk_size_human": size_human,
        "workspace_dir": str(workspace_dir),
        "tools": {
            k: {"available": v.available, "version": v.version, "required": v.required}
            for k, v in tools.items()
        },
        "warnings": warnings,
        "created_at": created_at,
        "status": "initialised",
        "phases_completed": [],
    }
    write_json(workspace_dir / "logs" / "run.json", run_data)

    # 14. Return WorkspaceInfo
    return WorkspaceInfo(
        run_id=run_id,
        workspace_dir=workspace_dir,
        apk_copy_path=apk_copy,
        apk_original_path=apk.resolve(),
        apk_sha256=apk_hash,
        apk_size_bytes=size_bytes,
        apk_size_human=size_human,
        tools=tools,
        warnings=warnings,
        created_at=created_at,
    )


async def cleanup_workspace(
    workspace_dir: str,
    keep_reports: bool = True,
) -> dict:
    """Delete workspace contents, optionally preserving report/ and findings/final/."""
    ws = Path(workspace_dir)
    deleted: list[str] = []
    kept: list[str] = []

    preserve = set()
    if keep_reports:
        preserve.add("report")
        preserve.add(str(Path("findings") / "final"))

    for child in ws.iterdir():
        rel = child.name
        if keep_reports and rel in {"report"}:
            kept.append(rel)
            continue
        if child.is_dir():
            # Check nested findings/final
            if keep_reports and rel == "findings":
                final_dir = child / "final"
                # Delete everything inside findings except final/
                for sub in child.iterdir():
                    if sub.name == "final":
                        kept.append(str(Path("findings") / "final"))
                        continue
                    if sub.is_dir():
                        shutil.rmtree(sub)
                    else:
                        sub.unlink()
                    deleted.append(str(Path("findings") / sub.name))
            else:
                shutil.rmtree(child)
                deleted.append(rel)
        else:
            child.unlink()
            deleted.append(rel)

    return {"deleted": deleted, "kept": kept}
