import os
import unittest
from unittest.mock import MagicMock, patch

from ida_hybrid_manager import networking


class WslHostDiscoveryTests(unittest.TestCase):
    def test_discovers_windows_reachable_wsl_address(self) -> None:
        probe = MagicMock()
        probe.getsockname.return_value = ("172.17.80.238", 12345)
        with patch.object(networking.HOST, "native_windows", False), patch.object(
            networking, "candidate_windows_hosts", return_value=["172.17.80.1"]
        ), patch.object(networking.socket, "socket", return_value=probe):
            self.assertEqual(networking.discover_wsl_host(), "172.17.80.238")
        probe.connect.assert_called_once_with(("172.17.80.1", 9))
        probe.close.assert_called_once()

    def test_configured_wsl_address_avoids_discovery(self) -> None:
        with patch.object(networking.HOST, "native_windows", False), patch.dict(
            os.environ, {"IDA_MCP_WSL_HOST": "192.0.2.10"}
        ), patch.object(networking.socket, "socket", side_effect=AssertionError("no probe")):
            self.assertEqual(networking.discover_wsl_host(), "192.0.2.10")


if __name__ == "__main__":
    unittest.main()
