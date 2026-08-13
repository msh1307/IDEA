import inspect
import time
import unittest
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ida_hybrid_manager import server
from ida_hybrid_manager.models import PendingLaunch, utc_now
from ida_hybrid_manager.registry import SessionRegistry


class DaemonBuildTokenTests(unittest.TestCase):
    def test_build_token_covers_entire_manager_package(self) -> None:
        self.assertIn(Path(server.__file__).resolve().parent, server.DAEMON_BUILD_FILES)

    def test_wsl_manager_url_is_reachable_from_windows(self) -> None:
        with patch.object(server.HOST, "native_windows", False), patch.object(
            server, "discover_wsl_host", return_value="172.17.80.238"
        ), patch.dict("os.environ", {}, clear=False):
            import os

            os.environ.pop("IDA_MCP_MANAGER_URL", None)
            self.assertEqual(server.manager_url(), "http://172.17.80.238:18080")

    def test_daemon_replacement_does_not_close_ida_sessions(self) -> None:
        with patch.object(server, "_listener_pid_for_port", return_value=42), patch.object(
            server, "_process_command", return_value="python -m ida_hybrid_manager.server --transport daemon"
        ), patch.object(server, "_terminate_local_process") as terminate, patch.object(
            server, "_daemon_request_sync_once", side_effect=AssertionError("IDA sessions must not be closed")
        ):
            server._replace_incompatible_daemon()
        terminate.assert_called_once_with(42)

    def test_idle_stdio_renews_daemon_lease_without_client_ping(self) -> None:
        previous_client_id = server.CLIENT_ID
        server.CLIENT_ID = "client-test"
        try:
            with patch.object(server, "_daemon_request_sync", return_value={"ok": True}) as request, patch.object(
                server, "_connect_stdio_client"
            ) as reconnect:
                self.assertTrue(server._renew_stdio_client_lease())
            request.assert_called_once_with(
                "heartbeat_client",
                {"client_id": "client-test"},
                timeout_sec=min(5.0, server.STDIO_DISCONNECT_TIMEOUT_SEC),
            )
            reconnect.assert_not_called()
            source = inspect.getsource(server._run_stdio_server)
            self.assertNotIn("send_ping", source)
            self.assertNotIn('heartbeat_failed', source)
        finally:
            server.CLIENT_ID = previous_client_id

    def test_failed_lease_renewal_does_not_replace_client(self) -> None:
        previous_client_id = server.CLIENT_ID
        server.CLIENT_ID = "client-stale"
        try:
            with patch.object(server, "_daemon_request_sync", return_value={"ok": False}), patch.object(
                server, "_connect_stdio_client"
            ) as reconnect:
                self.assertFalse(server._renew_stdio_client_lease())
            reconnect.assert_not_called()
        finally:
            server.CLIENT_ID = previous_client_id

    def test_client_disconnect_saves_managed_headless_session(self) -> None:
        registry = SessionRegistry()
        record = registry.register_managed_session(
            engine="headless",
            display_name="sample",
            binary_path="sample.bin",
            idb_path="sample.i64",
            owner_pid=42,
            endpoint_url="http://127.0.0.1:12345",
        )
        registry.update_managed_session(record.session_id, status="ready")
        with patch.object(server, "registry", registry), patch.object(
            server, "_client_current_sessions", {}
        ), patch.object(server, "_client_last_seen", {}), patch.object(
            server, "_client_infos", {}
        ), patch.object(server, "_client_cwds", {}):
            client = server._client_connect(client_name="test", client_pid=1, client_cwd="/tmp")
            client_id = client["client_id"]
            registry.attach_client(record.session_id, client_id)
            server._client_set_current_session(client_id, record.session_id)
            with patch.object(server, "_terminate_session_record", return_value={"ok": True}) as terminate:
                result = server._client_disconnect(client_id, reason="test_disconnect")

        self.assertEqual(result["auto_closed_session_ids"], [record.session_id])
        terminate.assert_called_once()
        self.assertTrue(terminate.call_args.kwargs["save"])
        self.assertEqual(terminate.call_args.kwargs["reason"], "test_disconnect")

    def test_client_disconnect_leaves_shared_session_with_remaining_client(self) -> None:
        registry = SessionRegistry()
        record = registry.register_managed_session(
            engine="headless",
            display_name="sample",
            binary_path="sample.bin",
            idb_path="sample.i64",
            owner_pid=42,
            endpoint_url="http://127.0.0.1:12345",
        )
        registry.update_managed_session(record.session_id, status="ready")
        with patch.object(server, "registry", registry), patch.object(
            server, "_client_current_sessions", {}
        ), patch.object(server, "_client_last_seen", {}), patch.object(
            server, "_client_infos", {}
        ), patch.object(server, "_client_cwds", {}):
            first_id = server._client_connect(client_name="first")["client_id"]
            second_id = server._client_connect(client_name="second")["client_id"]
            registry.attach_client(record.session_id, first_id)
            registry.attach_client(record.session_id, second_id)
            with patch.object(server, "_terminate_session_record") as terminate:
                result = server._client_disconnect(first_id, reason="shared_disconnect")

            self.assertNotIn(first_id, server._client_current_sessions)
            self.assertEqual(set(registry.get_session(record.session_id).attached_clients), {second_id})
        self.assertEqual(result["auto_closed_session_ids"], [])
        self.assertEqual(result["auto_close_errors"], [])
        terminate.assert_not_called()

    def test_tool_schema_compaction_preserves_property_named_title(self) -> None:
        compact = server._compact_tool_schema(
            {
                "title": "Root",
                "properties": {
                    "title": {"title": "Title", "type": "string"},
                    "items": {"title": "Items", "type": "array", "items": {"title": "Item", "type": "string"}},
                },
            }
        )
        self.assertNotIn("title", compact)
        self.assertEqual(compact["properties"]["title"], {"type": "string"})
        self.assertEqual(compact["properties"]["items"]["items"], {"type": "string"})

    def test_list_session_tools_defaults_to_names_only(self) -> None:
        self.assertTrue(inspect.signature(server.list_session_tools).parameters["names_only"].default)


def _stale_status() -> dict:
    return {
        "autoanalysis_complete": False,
        "status": "analyzing",
        "progress_percent": 7.14,
        "message": "AU_CODE / LOAD / 0x0",
        "phase": {"name": "AU_CODE"},
        "current": {"address": "0x0", "segment": "LOAD"},
        "function_total": 0,
        "text_segments": [],
        "source": "heartbeat",
        "checked_at": utc_now().isoformat(),
        "checked_at_epoch": time.time(),
    }


def _complete_status() -> dict:
    return {
        "autoanalysis_complete": True,
        "status": "complete",
        "progress_percent": 100.0,
        "message": "done",
        "phase": {"name": "done"},
        "current": {"address": "0x2000", "segment": ".text"},
        "function_total": 1,
        "text_segments": [{"text_like": True}],
        "source": "bridge",
        "checked_at": utc_now().isoformat(),
        "checked_at_epoch": time.time(),
    }


class WaitQueuedAutoanalysisTests(unittest.TestCase):
    def test_sweep_preserves_session_when_owner_probe_is_unknown(self) -> None:
        registry = SessionRegistry()
        record = registry.register_managed_session(
            engine="headless",
            display_name="sample",
            binary_path="sample",
            idb_path="sample.i64",
            owner_pid=42,
            endpoint_url="http://127.0.0.1:12345",
        )
        registry.update_managed_session(record.session_id, status="ready")
        with patch.object(server, "registry", registry), patch.object(
            server, "_owner_pid_alive", side_effect=RuntimeError("interop unavailable")
        ), patch.object(server, "_backend_ready", side_effect=AssertionError("backend probe should be skipped")):
            server._sweep_unreachable_sessions()

        preserved = registry.get_session(record.session_id)
        self.assertIsNotNone(preserved)
        self.assertEqual(preserved.status, "ready")
        self.assertEqual(preserved.metadata["last_owner_probe_error"], "interop unavailable")

    def test_close_preserves_session_and_staging_when_exit_is_unknown(self) -> None:
        registry = SessionRegistry()
        record = registry.register_managed_session(
            engine="headless",
            display_name="sample",
            binary_path="sample",
            idb_path="sample.i64",
            owner_pid=42,
            endpoint_url="http://127.0.0.1:12345",
            metadata={"launch_token": "launch-test", "staged_dir": "/managed/stage"},
        )
        registry.update_managed_session(record.session_id, status="ready")
        closable, error = registry.begin_close(record.session_id, force=True)
        self.assertIsNone(error)
        launcher = SimpleNamespace(
            lookup_listener_pid=lambda _url: None,
            is_managed_headless_process=lambda *_args, **_kwargs: True,
            terminate_process=lambda _pid: (_ for _ in ()).throw(RuntimeError("interop unavailable")),
            is_process_alive=lambda _pid: (_ for _ in ()).throw(RuntimeError("interop unavailable")),
            cleanup_staged_dir=lambda _path: self.fail("staging must be preserved"),
        )
        with patch.object(server, "registry", registry), patch.object(server, "_get_launcher", return_value=launcher):
            result = server._terminate_session_record(closable, save=False, reason="test")

        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "close_process_state_unknown")
        self.assertEqual(result["cleanup"]["unconfirmed_pids"], [42])
        self.assertIsNotNone(registry.get_session(record.session_id))

    def test_failed_launch_cleans_staging_only_after_confirmed_exit(self) -> None:
        pending = PendingLaunch(
            launch_token="launch-test",
            binary_path="sample",
            idb_path="sample.i64",
            engine="headless",
            port=12345,
            pid=42,
            metadata={"staged_dir": "/managed/stage"},
        )
        launcher = SimpleNamespace(
            is_managed_headless_process=lambda *_args, **_kwargs: True,
            terminate_process=lambda _pid: None,
            cleanup_staged_dir=lambda path: self.assertEqual(path, "/managed/stage"),
        )
        registry = SimpleNamespace(pop_pending_launch=lambda token: self.assertEqual(token, "launch-test"))
        with patch.object(server, "_get_launcher", return_value=launcher), patch.object(
            server, "_owner_pid_alive", return_value=False
        ), patch.object(server, "registry", registry):
            self.assertEqual(server._terminate_pending_launch(pending, step="test"), [])

    def test_failed_launch_preserves_staging_when_exit_check_fails(self) -> None:
        pending = PendingLaunch(
            launch_token="launch-test",
            binary_path="sample",
            idb_path="sample.i64",
            engine="headless",
            port=12345,
            pid=42,
            metadata={"staged_dir": "/managed/stage"},
        )
        launcher = SimpleNamespace(
            is_managed_headless_process=lambda *_args, **_kwargs: True,
            terminate_process=lambda _pid: None,
            cleanup_staged_dir=lambda _path: self.fail("staging must be preserved"),
        )
        registry = SimpleNamespace(pop_pending_launch=lambda _token: self.fail("pending launch must be preserved"))
        with patch.object(server, "_get_launcher", return_value=launcher), patch.object(
            server, "_owner_pid_alive", side_effect=RuntimeError("interop unavailable")
        ), patch.object(server, "registry", registry):
            errors = server._terminate_pending_launch(pending, step="test")
        self.assertEqual(errors[0]["step"], "verify_pending_process_exit")

    def test_queued_wait_uses_backend_status_over_heartbeat(self) -> None:
        sample_session = SimpleNamespace(
            session_id="sess-queued-test",
            status="busy",
            endpoint={"url": "http://127.0.0.1:9999"},
            last_seen=utc_now(),
            metadata={"autoanalysis": _stale_status()},
        )
        probe_statuses = iter([_stale_status(), _complete_status(), _complete_status()])

        async def _probe(*_args, **_kwargs):
            return next(probe_statuses)

        with patch.object(
            server,
            "call_backend_tool_any",
            side_effect=_probe,
        ) as run_mock, patch.object(
            server,
            "registry",
            SimpleNamespace(get_session=lambda sid: sample_session),
        ), patch.object(
            server,
            "_backend_candidates",
            return_value=[{"url": "http://127.0.0.1:9999", "transport": "native-http"}],
        ), patch.object(
            server, "_update_session_autoanalysis", side_effect=lambda *_args, **_kwargs: _complete_status()
        ):
            result = server._wait_for_queued_autoanalysis("sess-queued-test", operation="open_binary", operation_id="op")

        self.assertTrue(result.get("autoanalysis_complete"))
        self.assertEqual(run_mock.call_count, 2)
        self.assertTrue(all(call.args[1] == "wait_for_autoanalysis" for call in run_mock.call_args_list))
        self.assertTrue(all(call.args[2].get("max_work_sec") == 0.5 for call in run_mock.call_args_list))

    def test_wait_for_session_stops_when_headless_process_exits(self) -> None:
        pending = PendingLaunch(
            launch_token="launch-test",
            binary_path="sample",
            idb_path="sample.i64",
            engine="headless",
            port=12345,
            pid=42,
        )
        with patch.object(server, "registry", SimpleNamespace(list_sessions=lambda include_dead=False: [])), patch.object(
            server,
            "_get_launcher",
            return_value=SimpleNamespace(is_process_alive=lambda _pid: False),
        ):
            result = server._wait_for_session(pending, timeout_sec=30)

        self.assertIsNone(result)
        self.assertTrue(pending.metadata["process_exited_before_register"])
        self.assertIn("exited before registering", server._session_wait_error(pending))

    def test_sweep_removes_stale_gui_when_owner_exited(self) -> None:
        registry = SessionRegistry()
        record = registry.register_session(
            {
                "session": {
                    "engine": "gui",
                    "display_name": "sample",
                    "binary_path": "sample",
                    "idb_path": "sample.i64",
                    "status": "ready",
                    "endpoint": {"url": "http://127.0.0.1:12345"},
                    "owner_pid": 42,
                }
            }
        )
        record.last_seen = utc_now() - timedelta(minutes=1)

        with patch.object(server, "registry", registry), patch.object(server, "_owner_pid_alive", return_value=False):
            server._sweep_unreachable_sessions()

        self.assertEqual(registry.get_session(record.session_id).status, "dead")


if __name__ == "__main__":
    unittest.main()
