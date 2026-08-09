import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ida_hybrid_manager.host import WslHostAdapter, _mounted_windows_path


class WslHostAdapterTests(unittest.TestCase):
    def test_mounted_windows_path_does_not_need_interop(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            mount = Path(root)
            target = mount / "c" / "Program Files" / "IDA" / "ida.exe"
            target.parent.mkdir(parents=True)
            target.touch()
            self.assertEqual(_mounted_windows_path(r"C:\Program Files\IDA\ida.exe", mount), target)

    def test_windows_path_exists_prefers_mounted_filesystem(self) -> None:
        adapter = WslHostAdapter()
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / "ida.exe"
            target.touch()
            with patch("ida_hybrid_manager.host._mounted_windows_path", return_value=target), patch.object(
                adapter, "_powershell", side_effect=AssertionError("interop should not be used")
            ):
                self.assertTrue(adapter.windows_path_exists(r"C:\IDA\ida.exe"))


if __name__ == "__main__":
    unittest.main()
