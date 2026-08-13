# IDA Hybrid Manager

## Install

WSL:

```bash
git clone <repo-url>
cd IDEA
./scripts/install_wsl.sh --root /mnt/e/ida-hybrid-manager
```

This creates the WSL `.venv` plus a Windows-native fallback under the selected root,
then updates the Codex MCP config for the current WSL user plus the detected Windows user.
The installer now auto-detects both the Windows host IP and the IDA install root
and writes them into the generated MCP entry.

After that, `git pull && ./scripts/install_wsl.sh` reinstalls to the same paths.
The installer keeps the single source of truth at
`%LOCALAPPDATA%\ida-hybrid-manager\config.json` and derives `native`, `staging`,
`temp`, `artifacts`, and `replay` below the selected root. The first install also
works without `--root`, defaulting the root beside `config.json`.
Windows dependencies are refreshed only when `pyproject.toml` changes; a failed
WSL interop call is completed locally before the native fallback starts.
The same install also updates user-scoped Claude Code on WSL and Windows plus
Claude Desktop, replacing the legacy `ida-pro-mcp` entry only.

Windows PowerShell:

```powershell
cd <repo>\IDEA
.\scripts\install_plugin.ps1
```

Defaults:

- IDA install root: `C:\Program Files\IDA Professional 9.3`
- plugin target: `%APPDATA%\Hex-Rays\IDA Pro\plugins`

Notes:

- The Windows installer installs the native `idea_ida` GUI plugin bundle.
- If your plugin directory is non-standard, pass `-PluginRoot` to `install_plugin.ps1`.
- Headless sessions now advertise the WSL-reachable Windows host IP by default; override with `IDA_MCP_CONNECT_HOST` if needed.
- The WSL installer writes both `IDA_MCP_CONNECT_HOST` and `IDA_INSTALL_ROOT` into the generated Codex config.
- Manager-owned headless launches can bootstrap from the repo's bundled `plugin_overlay/idea_ida_backend` even if the Windows plugin has not been installed yet.
- GUI attach/open still requires the Windows plugin install because GUI session registration happens inside IDA.

## Run

WSL:

```bash
cd IDEA
./scripts/run_manager.sh
```

What runs now:

- one shared daemon on `127.0.0.1:18080`
- Codex/agents connect through the normal MCP `stdio` entrypoint
- the `stdio` client auto-reuses the daemon, or starts it if missing
- the generated Codex config now launches the stdio entrypoint directly, without a shell wrapper
- The config installer uses `IDA_MCP_PROFILE=lite` to keep the model-facing catalog small; set `IDA_MCP_PROFILE=full` only when direct top-level compatibility tools are needed.
- The Windows Codex entry uses WSL when the configured distro is already running. If WSL is off, it uses the Windows-native fallback without starting WSL. Both paths share the same manager, registry, replay, and MCP implementation; only host process/path handling differs.
- The Windows launcher selects the native fallback only while WSL or its Windows interop is unavailable, then returns to the WSL manager after recovery. Mounted Windows files are checked directly, so an interop failure is not misreported as a missing IDA installation.
- The Windows fallback accepts Windows paths and keeps its managed data below the configured Windows root. Use `--root` once; later installs reuse `config.json`. `IDA_MANAGER_ROOT` remains available for automation.

## Test

```bash
cd IDEA
./scripts/smoke_test_headless.sh
./.venv/bin/python scripts/smoke_test_stdio.py "/mnt/c/Users/USER/Downloads/for_user (48)/deploy/board_server"
```

## Restart

- If Codex was already running when `config.toml` changed, restart Codex. MCP servers are not hot-reloaded.
- If IDA was already open when the plugin changed, restart IDA or reopen the IDB.

Useful tools:

- `inspect_environment`
- `inspect`
- `read`
- `search`
- `xrefs`
- `define`
- `open_binary`
- `close_session`
- `list_alive_sessions`
- `call_session_tool`
- `list_session_tools()` returns names only by default; use `describe_session_tool` and then `call_session_tool` for low-context discovery.
- Results larger than the inline budget are retained as artifacts up to `IDA_MCP_ARTIFACT_MAX_BYTES`; use `read_artifact(artifact_id, field, pattern, start_line, line_count)` for bounded or grep-like reads. Larger results fail compactly and should be written directly with `write_session_tool_output` or an export path.
- `IDA_MCP_MAX_INLINE_BYTES` (default 16384) and `IDA_MCP_MAX_ARTIFACT_READ_BYTES` (default 16384) tune result/read budgets.
- Temporary result artifacts are cleaned opportunistically after `IDA_MCP_ARTIFACT_TTL_SEC` (default 1800s) and capped by `IDA_MCP_ARTIFACT_MAX_BYTES` (default 256MB). Writes are atomic, so a WSL/daemon interruption leaves at most a short-lived temp file; debug logs rotate at `IDA_MCP_LOG_MAX_BYTES` (default 8MB).
- `replay_function` captures a stopped live-debugger function seed (or a bounded static seed) and runs it in an isolated Unicorn worker. Reuse its `snapshot_id` with `memory_patches` to test alternate inputs; if execution faults on an uncaptured page, add that page in `regions` with `refresh=true`. Use `read_replay_memory` for bounded snapshot reads. Snapshot page permissions are enforced, so unmapped and read/write/execute protection faults are reported. Replay never writes the IDA process or IDB.
- Replay breakpoints are declarative and worker-local: `breakpoints=[{"at":"0x...","action":"inspect|skip","size":2,"capture_registers":["RAX"],"capture_memory":[{"addr":"0x...","size":64}],"set_registers":{"RAX":"0"},"writes":[...]}]` inspects before, or skips, a chosen instruction. `readback=[{"addr":"0x...","size":256}]` returns final worker memory. Legacy `hooks`/`inspect` fields remain accepted; invalid or failed hooks stop replay instead of silently changing state.
- Replay snapshots are stored under `IDA_MCP_REPLAY_DIR` (default `/tmp/ida-hybrid-manager-replay`) with atomic writes, stale-temp cleanup, TTL/total-size eviction via `IDA_MCP_REPLAY_TTL_SEC` (default 1800s) and `IDA_MCP_REPLAY_MAX_BYTES` (default 256MB); results include `fault`, `missing_pages`, and compact trace/write summaries rather than the full snapshot.
- `discard_replay_snapshot` removes one snapshot immediately without closing the IDA debugger session. Reuse the same `session_id` for many isolated replay workers; use `close_session` or the backend `dbg_exit` tool only when the actual debugger process should terminate.
- Typical loop: call `replay_function(addr, mode="live")`; if `stop_reason="memory_fault"`, call it again with the returned `snapshot_id`, `regions=[{"addr": fault.addr, "size": 4096}]`, and `refresh=true`; inspect with `read_replay_memory`, then retry using `memory_patches=[{"addr": ..., "data": ...}]`.
- Legacy plugin download output is memory-only and bounded by `IDA_MCP_OUTPUT_CACHE_TTL_SEC` (default 1800s), `IDA_MCP_OUTPUT_CACHE_MAX_SIZE` (default 100), and `IDA_MCP_OUTPUT_CACHE_MAX_BYTES` (default 64MB).
- Manager-generated Windows temp logs and orphaned staging directories older than `IDA_MCP_TEMP_TTL_SEC` (default 7 days) are cleaned on launcher startup; user IDBs, exports, and the plugin overlay are not touched.
- `IDA_MCP_STAGE_ROOT` moves only per-session binary/IDB staging to an explicit Windows or WSL path (for example `E:\ida-hybrid-staging` or `/mnt/e/ida-hybrid-staging`); logs and the plugin overlay remain under the normal Windows temp root.
- Text, instruction, and immediate searches scan bounded source slices and return `cursor.next`; pass that cursor back to continue. Text search covers IDB-defined strings without rebuilding IDA's global String-window candidate list.
- A daemon build mismatch is not forced through while an existing IDA owner PID cannot be verified/terminated; this preserves the live registry instead of orphaning the database process.
- `read_artifact`
- `write_session_tool_output`
- `decompile` defaults to `view=compact`: it keeps the function signature/body, removes only safe autogenerated local declarations, and collapses excess blank lines. Use `view=header` for the prototype/declarations or `view=full` (equivalent to `detail=full`) for exact Hex-Rays text.
- Tools that accept `session_id` will target that explicit session when provided; if omitted, they run against the current selected session for the client.
- There is no implicit "only live session" auto-pick anymore. If no `session_id` is supplied, the client must already have selected a current session.
- `open_binary(..., reuse=true)` is the default fast path. Use `remove_previous_idb=true` only when you want a fresh launch that ignores and deletes the adjacent saved `.i64`.
- Reuse selection ranks exact source/canonical paths and current IDB fingerprints ahead of staged copies; same-hash sessions no longer win by registry/name order.
- `open_binary` and `load_idb` enqueue the launch by default (`enqueue=true`) and return an `operation_id` immediately. Use `get_operation_progress(operation_id)` and `list_alive_sessions()` to follow launch/autoanalysis; pass `enqueue=false` only for the blocking compatibility mode. The queued worker still waits for autoanalysis by default, and function/decompile/xref calls remain gated until the session reports ready.
- Raw-binary architecture is explicit: pass `processor` (for example `arm`, `arm:ARMv8-A`, or `ppc`), `compiler` in IDA's `name:abi` format, `bitness` (`16`, `32`, or `64`), and optional `thumb_mode`/`thumb_address`. No architecture is auto-guessed or silently applied to a reused session; supplying any of these options disables session reuse for that call. `thumb_address` is a numeric address such as `0x1000`; omit it to set the explicit Thumb/ARM default for all segments.
- Queued autoanalysis has no fixed deadline: it follows the IDA bridge heartbeat until `autoanalysis_complete=true`. A stale heartbeat (`IDA_SESSION_HEARTBEAT_LIVENESS_SEC`, default 90s) is reported as stalled while leaving the session alive. `analysis_timeout_sec` remains for blocking compatibility mode.
- Their final `analysis` payload includes `autoanalysis_complete`, sampled progress, and `text_segments`/`executable_segments`. For each executable segment, `last_defined_end`, `last_code_end`, `last_function_end`, and `trailing_unknown_*` make a missing-code or unexplored `.text` tail explicit. These are best-effort tail indicators, not a claim that every byte before that point is valid code.
- Headless function/decompile/xref/search/export and database-mutating calls have an analysis-readiness gate. If a prior open timed out, the next dependent call resumes the wait; if analysis is still incomplete it returns `autoanalysis_incomplete` instead of a silently partial snapshot. Raw `call_session_tool` callers may pass `allow_incomplete_analysis=true` only when they intentionally want the old partial-result behavior.
- `IDA_LAUNCHER_HANDSHAKE_TIMEOUT_SEC` (default 20s, capped at 60s) watches only the Windows PowerShell launch wrapper. It never terminates the IDA child or its autoanalysis; the launch token and session heartbeat remain authoritative.
- For `write_session_tool_output`, prefer `/mnt/c/...` output paths. `C:\...` inputs are normalized to WSL paths before writing.
- If the original input binary already has an adjacent `.i64`, headless staging copies that database too and reuses it.
- When a manager-owned headless session is closed with `save=true`, the staged `.i64` is copied back next to the original binary path by default.
- backend raw tools now include `decompile`, `disasm`, `get_xrefs_to`, `get_xrefs_from`, `list_strings`, `find_bytes`, `find_text`, `find_immediates`, `find_insns`, `get_data_item`, `read_bytes`, `read_byte`, `read_word`, `read_dword`, `read_qword`, `read_array`, `hex_dump`, `set_type`, `create_struct`, `apply_struct`, and `make_array`
- Session-bearing responses now expose a canonical `revision` block:
  `txid`, `snapshot_txid`, `requires_refresh`, `attached_client_count`, `last_writer_client_id`
- Raw backend tool results now use `content` as a short summary and keep full payloads in `structuredContent` to avoid duplicating large responses like decompilation text.
- Public MCP tool results always expose `structuredContent` as an object. If the underlying payload is a list or scalar, it is wrapped as `structuredContent.result`.
- Tool-result metadata also uses `revision` as the canonical session state block instead of repeating flat session revision fields.
- High-level analysis tools now treat `full=true` (or `detail="full"`) as the common expansion switch. Defaults stay slim; `full` opts into heavier fields such as line maps or raw member bytes when supported by the tool.
- Mutating tool calls can pass `expected_txid` to reject stale writes and `force=true` to suppress stale warnings when best-effort continuation is intended.
- `close_session(..., force=true)` bypasses attached-client / in-flight-op guards and should be reserved for explicit teardown.
- `type_workflow` now reports `db_changed` and `changed_count`, so partial-success workflows can still advance session revision while all-failure workflows do not.

High-level API:

- prefer `inspect`, `read`, `search`, `xrefs`, and `define` for normal usage
- older fine-grained tools remain available as compatibility paths

## Config example

- [examples/codex-mcp-config.toml](examples/codex-mcp-config.toml)

## Files

- manager: [src/ida_hybrid_manager](src/ida_hybrid_manager)
- native IDA plugin: [plugin_overlay/idea_ida.py](plugin_overlay/idea_ida.py) and [plugin_overlay/idea_ida_backend](plugin_overlay/idea_ida_backend)
- config installer: [scripts/install_codex_config.py](scripts/install_codex_config.py)
- install notes: [INSTALL.md](INSTALL.md)
