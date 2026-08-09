import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1] / "plugin_overlay"


class PluginBridgeSourceTests(unittest.TestCase):
    def test_unknown_session_reregisters_with_same_id(self) -> None:
        for path in (
            ROOT / "idea_ida_backend" / "bridge.py",
            ROOT / "ida_mcp" / "session_bridge.py",
        ):
            source = path.read_text(encoding="utf-8")
            block = source.split('get("error") == "unknown_session"', 1)[1].split("return self._send_register()", 1)[0]
            self.assertNotIn("self.session_id = None", block, str(path))
            self.assertIn("IDEA_IDA_MANAGER_URL_FILE", source, str(path))
            self.assertIn("self._refresh_published_manager_url()", source, str(path))

    def test_primary_bridge_has_single_initial_registration(self) -> None:
        bridge = (ROOT / "idea_ida_backend" / "bridge.py").read_text(encoding="utf-8")
        start = bridge.split("    def start(self) -> None:", 1)[1].split("    def request_refresh", 1)[0]
        self.assertEqual(start.count("self._send_register()"), 1)
        runtime = (ROOT / "idea_ida_backend" / "runtime.py").read_text(encoding="utf-8")
        self.assertNotIn('request_refresh("server_started")', runtime)


if __name__ == "__main__":
    unittest.main()
