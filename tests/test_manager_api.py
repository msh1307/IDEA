import socket
import unittest

from ida_hybrid_manager.manager_api import ManagerApiServer, _is_loopback_address
from ida_hybrid_manager.registry import SessionRegistry


class ManagerApiTests(unittest.TestCase):
    def test_operation_access_is_loopback_only(self) -> None:
        self.assertTrue(_is_loopback_address("127.0.0.1"))
        self.assertTrue(_is_loopback_address("::1"))
        self.assertFalse(_is_loopback_address("172.17.80.1"))

    def test_required_listener_does_not_ignore_port_collision(self) -> None:
        blocker = socket.socket()
        blocker.bind(("127.0.0.1", 0))
        blocker.listen()
        port = blocker.getsockname()[1]
        server = ManagerApiServer(SessionRegistry(), host="127.0.0.1", port=port)
        try:
            with self.assertRaises(OSError):
                server.start(required=True)
        finally:
            blocker.close()


if __name__ == "__main__":
    unittest.main()
