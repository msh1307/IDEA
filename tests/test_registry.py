import unittest

from ida_hybrid_manager.models import PendingLaunch
from ida_hybrid_manager.registry import SessionRegistry


class RegistryOperationTests(unittest.TestCase):
    def test_repeat_registration_preserves_manager_launch_metadata(self) -> None:
        registry = SessionRegistry()
        pending = PendingLaunch(
            launch_token="launch-test",
            binary_path="sample",
            idb_path="sample.i64",
            engine="headless",
            port=12345,
            pid=42,
            metadata={"staged_dir": "/managed/stage", "owner_client_id": "client-1"},
        )
        registry.register_pending_launch(pending)
        payload = {
            "session": {
                "engine": "headless",
                "display_name": "sample",
                "binary_path": "sample",
                "idb_path": "sample.i64",
                "status": "ready",
                "endpoint": {"url": "http://127.0.0.1:12345"},
                "owner_pid": 42,
                "metadata": {"launch_token": "launch-test", "plugin_version": "v1"},
            }
        }
        first = registry.register_session(payload)
        payload["session_id"] = first.session_id
        repeated = registry.register_session(payload)

        self.assertEqual(repeated.metadata["staged_dir"], "/managed/stage")
        self.assertEqual(repeated.metadata["owner_client_id"], "client-1")
        self.assertEqual(repeated.metadata["plugin_version"], "v1")

    def test_removed_session_does_not_suppress_operation_error(self) -> None:
        registry = SessionRegistry()
        record = registry.register_managed_session(
            engine="headless",
            display_name="sample",
            binary_path="",
            idb_path="",
            owner_pid=None,
            endpoint_url="http://127.0.0.1:12345",
        )
        registry.update_managed_session(record.session_id, status="ready")

        with self.assertRaisesRegex(RuntimeError, "operation failed"):
            with registry.track_operation(record.session_id):
                with registry._lock:
                    registry._sessions.pop(record.session_id)
                raise RuntimeError("operation failed")


if __name__ == "__main__":
    unittest.main()
