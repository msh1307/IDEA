# Install

## 1. WSL manager

```bash
git clone <repo-url>
cd IDEA
./scripts/install_wsl.sh --root 'E:\ida-hybrid-manager'
```

This creates the WSL `.venv` and a Windows-native fallback under the selected root.
It also updates the Codex MCP config for the current WSL user and the detected
Windows user at `.codex/config.toml`.
The detected Windows host IP and IDA install root are written into the generated MCP entry.
The Windows entry selects the already-running WSL distro, otherwise it runs the
native fallback without starting WSL.

The installer stores one config at
`%LOCALAPPDATA%\ida-hybrid-manager\config.json`. The selected root and other
settings are reused by later installer runs; `native`, `staging`, `temp`,
`artifacts`, and `replay` are derived below it. `IDA_MANAGER_ROOT` remains
available for non-interactive overrides. Omitting `--root` on the first install
uses the directory containing `config.json`.

Windows dependencies are refreshed only when `pyproject.toml` changes. If WSL
interop is unavailable, the native launcher completes that refresh before use.
The installer also configures user-scoped Claude Code on WSL and Windows and
Claude Desktop while preserving unrelated Claude settings and MCP servers.

## 2. Windows IDA plugin

`install_wsl.sh` installs this bundle automatically when WSL interop is available. To refresh it manually, open PowerShell on Windows:

```powershell
cd <repo>\IDEA
.\scripts\install_plugin.ps1
```

Default target:

- `C:\Users\<user>\AppData\Roaming\Hex-Rays\IDA Pro\plugins`

What it does:

- optionally backs up the current `idea_ida_backend` and legacy `ida_mcp` plugin files
- installs the bundled `idea_ida` loader plus `idea_ida_backend` package from `plugin_overlay/`
- removes any previous `idea_ida_backend` or legacy `ida_mcp` install in the target directory

Notes:

- If your plugin directory is not `%APPDATA%\Hex-Rays\IDA Pro\plugins`, pass `-PluginRoot`.

## 3. Run the manager

From WSL:

```bash
cd IDEA
./scripts/run_manager.sh
```

Daemon endpoint:

- health API: `http://127.0.0.1:18080/healthz`

Normal Codex usage:

- Codex does not talk to the daemon directly.
- Codex still starts the normal MCP entrypoint with `--transport stdio`.
- The generated MCP config launches the Python entrypoint directly instead of `bash -lc`.
- That stdio shim checks `127.0.0.1:18080`, reuses the daemon if it exists,
  or starts it if it does not.
- Multiple agents can share the same daemon and session registry.

Current behavior:

- `list_alive_sessions` is shared across agents
- `current_session` is tracked per client
- Any tool that accepts `session_id` will use that explicit session; if omitted, it falls back to the client's current selected session.
- There is no implicit "pick the only live session" fallback. Clients should either pass `session_id` explicitly or call `select_session` first.
- `open_binary(..., reuse=true)` remains the default. Use `remove_previous_idb=true` only when you explicitly want a fresh session that discards the adjacent saved `.i64`.
- headless launches are daemon-owned
- manager-owned headless launches can stage the bundled `idea_ida_backend` package directly from the repo
- `write_session_tool_output` writes results into WSL paths
- Prefer passing `/mnt/c/...` paths directly. If a `C:\...` Windows path is supplied, the manager will normalize it to the matching WSL path before writing.
- If the original input binary already has an adjacent `.i64`, the manager stages that database too so headless analysis continues from the saved IDB instead of starting fresh.
- By default, closing a manager-owned headless session with `save=true` now copies the staged `.i64` back next to the original input binary path before staged temp files are removed.

## 4. Quick smoke test

From WSL:

```bash
./scripts/smoke_test_headless.sh
./.venv/bin/python scripts/smoke_test_stdio.py "/mnt/c/Users/USER/Downloads/for_user (48)/deploy/board_server"
```

## Notes

- The manager package is meant to be installed from Git like a normal Python project.
- The plugin bundle is self-contained and no longer depends on any pre-existing `ida_mcp` install.
- Legacy `ida_mcp` being present is not enough for GUI registration; GUI mode expects the native `idea_ida` plugin bundle.
- The IDA-side backend is now a native HTTP raw API, not an embedded MCP server.
- The first native raw tool set covers decompile/disasm/xrefs/strings/data inspection/typed reads/comments/types/structs/arrays.
- Use `inspect_environment` from the MCP server to check IDA paths, GUI plugin install state, and headless bootstrap availability.
- If your Codex or local MCP config already pins the correct Windows host path, keep using that. The code still keeps fallback probes because WSL networking is inconsistent across systems.
- The shared daemon uses a fixed port and a lock file under the current host's temp directory.
- The shared daemon health check now includes a build token derived from the daemon-side source files, so changing manager code forces daemon replacement automatically.
- The installer now tries to auto-detect the installed IDA root and writes `IDA_INSTALL_ROOT` into the MCP config. Override with `IDA_INSTALL_ROOT` if needed.
- A stored IDA root is reused only while `ida.exe` and `idat.exe` still exist. Mounted Windows drives are scanned directly before PowerShell is used.
- Codex MCP configs are not hot-reloaded. Restart Codex after `config.toml` changes.
- If IDA was already open when you patched the plugin, restart IDA or reopen the IDB.
- Session-bearing responses expose a canonical `revision` block with `txid`, `snapshot_txid`, `requires_refresh`, `attached_client_count`, and `last_writer_client_id`.
- Raw backend tool results now keep only a short summary in `content`; the full payload lives in `structuredContent`.
- Public MCP tool results always keep `structuredContent` as an object. List/scalar payloads are wrapped under `structuredContent.result`.
- Tool-result metadata also uses `revision` as the canonical session state block instead of repeating flat revision fields.
- High-level analysis tools share a common `full=true` / `detail="full"` expansion flag. Default responses stay slim and `full` opts into heavier metadata when the underlying tool supports it.
- Mutating calls may pass `expected_txid` to reject stale writes. `force=true` is available for teardown or best-effort write continuation when you explicitly want to bypass stale warnings / close guards.
- `type_workflow` now reports `db_changed` and `changed_count`, and session revision only advances when the workflow actually changes the database.
