#!/usr/bin/env python3

from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path


SECTION_NAME = "mcp_servers.ida-hybrid-manager"
SECTION_PATTERN = re.compile(
    rf"(?ms)^\[{re.escape(SECTION_NAME)}\]\n.*?(?=^\[|\Z)"
)
WINDOWS_DRIVE_RE = re.compile(r"^(?P<drive>[a-zA-Z]):[\\/](?P<rest>.*)$")
WINDOWS_DRIVE_PREFIX_RE = re.compile(r"^[a-zA-Z]:")


def _run(command: list[str]) -> str:
    attempts = 3 if command[0].lower().endswith(".exe") else 1
    for _attempt in range(attempts):
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=False,
                encoding="utf-8",
                errors="ignore",
                timeout=5 if command[0].lower().endswith(".exe") else None,
            )
        except (OSError, subprocess.TimeoutExpired):
            result = None
        if result is None:
            continue
        if result.returncode == 0:
            return result.stdout.strip()
        if _attempt < 2:
            time.sleep(1)
    return ""


def _toml_basic_string(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
    )
    return f'"{escaped}"'


def _toml_literal_string(value: str) -> str:
    escaped = value.replace("'", "''")
    return f"'{escaped}'"


def _wsl_stage_root(value: str) -> str:
    value = value.strip()
    match = WINDOWS_DRIVE_RE.match(value)
    if match:
        rest = match.group("rest").replace("\\", "/")
        return f"/mnt/{match.group('drive').lower()}/{rest}"
    if WINDOWS_DRIVE_PREFIX_RE.match(value):
        raise ValueError(
            f"IDA_MCP_STAGE_ROOT must be absolute: {value!r}; "
            r"use E:\path or /mnt/e/path"
        )
    return value


def _windows_path(value: str) -> str:
    value = value.strip()
    match = re.match(r"^/mnt/(?P<drive>[a-zA-Z])(?:/(?P<rest>.*))?$", value)
    if match:
        rest = (match.group("rest") or "").replace("/", "\\")
        return f"{match.group('drive').upper()}:\\{rest}"
    return value


def discover_windows_host() -> str:
    env = os.getenv("IDA_MCP_CONNECT_HOST", "").strip()
    if env:
        return env.split(",", 1)[0].strip()

    commands = [
        ["sh", "-lc", "ip route show default | awk '/default/ {print $3; exit}'"],
        ["sh", "-lc", "awk '/nameserver/ {print $2; exit}' /etc/resolv.conf"],
    ]
    for command in commands:
        value = _run(command).strip()
        if value:
            return value
    return "127.0.0.1"


def _mounted_ida_install_root(mount_root: Path = Path("/mnt")) -> str:
    patterns = (
        "Program Files/IDA Professional *",
        "Program Files/IDA Pro *",
        "Program Files (x86)/IDA Professional *",
        "Program Files (x86)/IDA Pro *",
        "IDA Professional *",
        "IDA Pro *",
        "Tools/IDA Professional *",
        "Tools/IDA Pro *",
    )
    candidates: list[tuple[tuple[int, ...], str]] = []
    try:
        drives = [path for path in mount_root.iterdir() if len(path.name) == 1 and path.name.isalpha()]
    except OSError:
        return ""
    for drive in drives:
        for pattern in patterns:
            for path in drive.glob(pattern):
                if (path / "ida.exe").is_file() and (path / "idat.exe").is_file():
                    relative = str(path.relative_to(drive)).replace("/", "\\")
                    version = tuple(int(part) for part in re.findall(r"\d+", path.name))
                    candidates.append((version, f"{drive.name.upper()}:\\{relative}"))
    if not candidates:
        return ""
    return sorted(candidates, key=lambda item: (item[0], item[1].lower()), reverse=True)[0][1]


def ida_install_root_exists(value: str, mount_root: Path = Path("/mnt")) -> bool:
    match = WINDOWS_DRIVE_RE.match(value.strip())
    if not match:
        return False
    drive = mount_root / match.group("drive").lower()
    if not drive.is_dir():
        return False
    root = drive.joinpath(*[part for part in re.split(r"[\\/]", match.group("rest")) if part])
    return (root / "ida.exe").is_file() and (root / "idat.exe").is_file()


def _mounted_windows_user(users_root: Path = Path("/mnt/c/Users")) -> str:
    try:
        candidates = [
            path.name
            for path in users_root.iterdir()
            if path.is_dir()
            and (path / "AppData" / "Local").is_dir()
            and path.name.lower() not in {"default", "default user", "public", "all users"}
        ]
    except OSError:
        return ""
    return candidates[0] if len(candidates) == 1 else ""


def discover_ida_install_root() -> str:
    env = os.getenv("IDA_INSTALL_ROOT", "").strip()
    if env:
        return env

    mounted = _mounted_ida_install_root()
    if mounted:
        return mounted

    probe_script = r"""
$candidates = @(
  'C:\Program Files\IDA Professional 9.3',
  'C:\Program Files\IDA Professional 9.2',
  'C:\Program Files\IDA Professional 9.1',
  'C:\Program Files\IDA Professional 9.0',
  'C:\Program Files\IDA Pro 9.3',
  'C:\Program Files\IDA Pro 9.2',
  'C:\Program Files\IDA Pro 9.1',
  'C:\Program Files\IDA Pro 9.0'
)
foreach ($p in $candidates) {
  if (Test-Path (Join-Path $p 'ida.exe')) {
    Write-Output $p
    exit 0
  }
}
$fallback = Get-ChildItem 'C:\Program Files' -Directory -ErrorAction SilentlyContinue |
  Where-Object { $_.Name -like 'IDA*' } |
  Sort-Object Name -Descending |
  Select-Object -First 1 -ExpandProperty FullName
if ($fallback) {
  Write-Output $fallback
}
"""
    value = _run(["powershell.exe", "-NoProfile", "-Command", probe_script]).splitlines()
    if value:
        candidate = value[-1].strip()
        if candidate:
            return candidate
    return r"C:\Program Files\IDA Professional 9.3"


def discover_windows_user() -> str:
    env = os.getenv("IDA_WINDOWS_USER", "").strip()
    if env:
        return env

    mounted = _mounted_windows_user()
    if mounted:
        return mounted

    for command in (
        ["powershell.exe", "-NoProfile", "-Command", "$env:USERNAME"],
        ["cmd.exe", "/c", "echo", "%USERNAME%"],
    ):
        value = _run(command).splitlines()
        if value:
            candidate = value[-1].strip()
            if candidate:
                return candidate
    return "USER"


def render_env_inline_table(
    host: str,
    ida_install_root: str,
    stage_root: str = "",
    profile: str = "lite",
    windows_temp: str = "",
    artifact_root: str = "",
    replay_root: str = "",
    windows_user: str = "",
) -> str:
    values = [
        f"IDA_MCP_CONNECT_HOST = {_toml_basic_string(host)}",
        f"IDA_INSTALL_ROOT = {_toml_literal_string(ida_install_root)}",
        f"IDA_MCP_PROFILE = {_toml_basic_string(profile)}",
    ]
    if stage_root:
        values.append(f"IDA_MCP_STAGE_ROOT = {_toml_literal_string(_wsl_stage_root(stage_root))}")
    if windows_temp:
        values.append(f"IDA_WSL_TEMP = {_toml_literal_string(_wsl_stage_root(windows_temp))}")
    if artifact_root:
        values.append(f"IDA_MCP_ARTIFACT_DIR = {_toml_literal_string(_wsl_stage_root(artifact_root))}")
    if replay_root:
        values.append(f"IDA_MCP_REPLAY_DIR = {_toml_literal_string(_wsl_stage_root(replay_root))}")
    if windows_user:
        values.append(f"IDA_WINDOWS_USER = {_toml_basic_string(windows_user)}")
    return "{ " + ", ".join(values) + " }"


def render_wsl_server_block(
    repo_root: Path,
    host: str,
    ida_install_root: str,
    stage_root: str = "",
    profile: str = "lite",
    windows_temp: str = "",
    artifact_root: str = "",
    replay_root: str = "",
    windows_user: str = "",
) -> str:
    return "\n".join(
        [
            f"[{SECTION_NAME}]",
            f'command = "{repo_root}/.venv/bin/python"',
            'args = ["-m", "ida_hybrid_manager.server", "--transport", "stdio"]',
            f'cwd = "{repo_root}"',
            f"env = {render_env_inline_table(host, ida_install_root, stage_root, profile, windows_temp, artifact_root, replay_root, windows_user)}",
            "startup_timeout_sec = 90.0",
            "tool_timeout_sec = 120.0",
            "",
        ]
    )


def render_windows_server_block(
    repo_root: Path,
    host: str,
    ida_install_root: str,
    stage_root: str = "",
    profile: str = "lite",
    windows_temp: str = "",
    artifact_root: str = "",
    replay_root: str = "",
    windows_user: str = "",
) -> str:
    distro = os.getenv("IDA_WSL_DISTRO", "Ubuntu-24.04").strip() or "Ubuntu-24.04"
    args = [
        "-d",
        distro,
        "--cd",
        str(repo_root),
        "env",
        f"IDA_MCP_CONNECT_HOST={host}",
        f"IDA_INSTALL_ROOT={ida_install_root}",
        f"IDA_MCP_PROFILE={profile}",
    ]
    if stage_root:
        args.append(f"IDA_MCP_STAGE_ROOT={_wsl_stage_root(stage_root)}")
    if windows_temp:
        args.append(f"IDA_WSL_TEMP={_wsl_stage_root(windows_temp)}")
    if artifact_root:
        args.append(f"IDA_MCP_ARTIFACT_DIR={_wsl_stage_root(artifact_root)}")
    if replay_root:
        args.append(f"IDA_MCP_REPLAY_DIR={_wsl_stage_root(replay_root)}")
    if windows_user:
        args.append(f"IDA_WINDOWS_USER={windows_user}")
    args.extend(["./.venv/bin/python", "-m", "ida_hybrid_manager.server", "--transport", "stdio"])
    rendered_args = "[" + ", ".join(_toml_basic_string(arg) for arg in args) + "]"
    return "\n".join(
        [
            f"[{SECTION_NAME}]",
            'command = "wsl.exe"',
            f"args = {rendered_args}",
            "startup_timeout_sec = 90.0",
            "tool_timeout_sec = 120.0",
            "",
        ]
    )


def render_windows_fallback_block(
    fallback_root: str,
    repo_root: Path,
    ida_install_root: str,
    stage_root: str = "",
    profile: str = "lite",
    install_config: str = "",
) -> str:
    distro = os.getenv("IDA_WSL_DISTRO", "Ubuntu-24.04").strip() or "Ubuntu-24.04"
    fallback_root = _windows_path(fallback_root)
    args = [
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        fallback_root.rstrip("\\/") + r"\run_manager_fallback.ps1",
    ]
    if install_config:
        args.extend(["-Config", _windows_path(install_config)])
    else:
        args.extend(
            [
                "-Distro",
                distro,
                "-WslRepo",
                str(repo_root),
                "-IdaInstallRoot",
                ida_install_root,
                "-Profile",
                profile,
            ]
        )
        if stage_root:
            args.extend(["-StageRoot", _windows_path(stage_root)])
    rendered_args = "[" + ", ".join(_toml_basic_string(arg) for arg in args) + "]"
    return "\n".join(
        [
            f"[{SECTION_NAME}]",
            'command = "powershell.exe"',
            f"args = {rendered_args}",
            "startup_timeout_sec = 90.0",
            "tool_timeout_sec = 120.0",
            "",
        ]
    )


def upsert_config(path: Path, block: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    original = path.read_text(encoding="utf-8") if path.exists() else ""

    if SECTION_PATTERN.search(original):
        updated = SECTION_PATTERN.sub(lambda _match: block, original, count=1)
        action = "updated"
    else:
        prefix = original.rstrip()
        updated = f"{prefix}\n\n{block}" if prefix else block
        action = "created"

    if updated != original:
        path.write_text(updated, encoding="utf-8")
    else:
        action = "unchanged"
    return action


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    host = discover_windows_host()
    ida_install_root = discover_ida_install_root()
    stage_root = os.getenv("IDA_MCP_STAGE_ROOT", "").strip()
    windows_temp = os.getenv("IDA_WINDOWS_TEMP", "").strip()
    artifact_root = os.getenv("IDA_MCP_ARTIFACT_DIR", "").strip()
    replay_root = os.getenv("IDA_MCP_REPLAY_DIR", "").strip()
    install_config = os.getenv("IDA_MANAGER_CONFIG", "").strip()
    profile = os.getenv("IDA_MCP_PROFILE", "lite").strip().lower() or "lite"
    if profile not in {"full", "lite"}:
        raise ValueError("IDA_MCP_PROFILE must be full or lite")
    windows_user = discover_windows_user()
    fallback_root = os.getenv("IDA_WINDOWS_FALLBACK_ROOT", "").strip()
    if fallback_root:
        windows_block = render_windows_fallback_block(
            fallback_root,
            repo_root,
            ida_install_root,
            stage_root,
            profile,
            install_config,
        )
    else:
        windows_block = render_windows_server_block(
            repo_root, host, ida_install_root, stage_root, profile, windows_temp, artifact_root, replay_root, windows_user
        )
    targets = [
        (
            Path.home() / ".codex" / "config.toml",
            render_wsl_server_block(
                repo_root, host, ida_install_root, stage_root, profile, windows_temp, artifact_root, replay_root, windows_user
            ),
        ),
        (Path(f"/mnt/c/Users/{windows_user}/.codex/config.toml"), windows_block),
    ]

    print(f"detected Windows host: {host}")
    print(f"detected IDA install root: {ida_install_root}")
    for target, block in targets:
        action = upsert_config(target, block)
        print(f"{action}: {target}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
