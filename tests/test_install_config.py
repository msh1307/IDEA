import tempfile
import unittest
from pathlib import Path
from subprocess import TimeoutExpired
from unittest.mock import patch

from scripts.install_codex_config import (
    _mounted_ida_install_root,
    _mounted_windows_user,
    _run as run_optional,
    ida_install_root_exists,
    render_env_inline_table,
    render_windows_fallback_block,
    render_windows_server_block,
    render_wsl_server_block,
)
from scripts.install_manager_config import _run as run_required, _windows_path, _windows_user, _wsl_path


class InstallConfigTests(unittest.TestCase):
    def test_windows_user_is_discovered_from_mounted_profile(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            local = Path(root) / "msh" / "AppData" / "Local"
            local.mkdir(parents=True)
            self.assertEqual(_mounted_windows_user(Path(root)), "msh")

    def test_optional_windows_probe_is_bounded(self) -> None:
        with patch("scripts.install_codex_config.subprocess.run", side_effect=TimeoutExpired("powershell.exe", 5)), patch(
            "scripts.install_codex_config.time.sleep"
        ):
            self.assertEqual(run_optional(["powershell.exe"]), "")

    def test_required_windows_probe_reports_timeout(self) -> None:
        with patch("scripts.install_manager_config.subprocess.run", side_effect=TimeoutExpired("powershell.exe", 5)), patch(
            "scripts.install_manager_config.time.sleep"
        ):
            with self.assertRaisesRegex(RuntimeError, "timed out"):
                run_required(["powershell.exe"])

    def test_ida_root_is_discovered_from_mounted_windows_drives(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            install = Path(root) / "e" / "Tools" / "IDA Professional 9.3"
            install.mkdir(parents=True)
            (install / "ida.exe").touch()
            (install / "idat.exe").touch()
            self.assertEqual(_mounted_ida_install_root(Path(root)), r"E:\Tools\IDA Professional 9.3")
            self.assertTrue(ida_install_root_exists(r"E:\Tools\IDA Professional 9.3", Path(root)))

    def test_installed_profiles_default_to_lite(self) -> None:
        repo = Path("/root/ida-hybrid-manager")
        wsl = render_wsl_server_block(repo, "127.0.0.1", r"C:\IDA", r"E:\stage")
        windows = render_windows_server_block(repo, "127.0.0.1", r"C:\IDA", r"E:\stage")
        self.assertIn('IDA_MCP_PROFILE = "lite"', wsl)
        self.assertIn('"IDA_MCP_PROFILE=lite"', windows)
        self.assertIn("IDA_MCP_STAGE_ROOT = '/mnt/e/stage'", wsl)
        self.assertIn('"IDA_MCP_STAGE_ROOT=/mnt/e/stage"', windows)

    def test_windows_fallback_uses_native_launcher_and_windows_stage_path(self) -> None:
        block = render_windows_fallback_block(
            "/mnt/e/ida-hybrid-manager-native",
            Path("/root/ida-hybrid-manager"),
            r"C:\IDA",
            "/mnt/e/stage",
        )
        self.assertIn('command = "powershell.exe"', block)
        self.assertIn(r'"E:\\ida-hybrid-manager-native\\run_manager_fallback.ps1"', block)
        self.assertIn(r'"E:\\stage"', block)

    def test_windows_fallback_can_use_single_install_config(self) -> None:
        block = render_windows_fallback_block(
            "/mnt/e/ida-hybrid-manager/native",
            Path("/root/ida-hybrid-manager"),
            r"C:\IDA",
            install_config=r"C:\Users\msh\AppData\Local\ida-hybrid-manager\config.json",
        )
        self.assertIn('"-Config"', block)
        self.assertIn(r'"C:\\Users\\msh\\AppData\\Local\\ida-hybrid-manager\\config.json"', block)
        self.assertNotIn('"-Distro"', block)

    def test_root_path_conversion_and_managed_data_env(self) -> None:
        self.assertEqual(_windows_path("/mnt/e/ida-hybrid-manager"), r"E:\ida-hybrid-manager")
        self.assertEqual(_wsl_path(r"E:\ida-hybrid-manager\native"), "/mnt/e/ida-hybrid-manager/native")
        env = render_env_inline_table(
            "127.0.0.1",
            r"C:\IDA",
            r"E:\ida-hybrid-manager\staging",
            windows_temp=r"E:\ida-hybrid-manager\temp",
            artifact_root=r"E:\ida-hybrid-manager\artifacts",
            replay_root=r"E:\ida-hybrid-manager\replay",
            windows_user="msh",
        )
        self.assertIn("IDA_WSL_TEMP = '/mnt/e/ida-hybrid-manager/temp'", env)
        self.assertIn("IDA_MCP_ARTIFACT_DIR = '/mnt/e/ida-hybrid-manager/artifacts'", env)
        self.assertIn('IDA_WINDOWS_USER = "msh"', env)

    def test_windows_user_is_recovered_without_windows_interop(self) -> None:
        path = Path("/mnt/c/Users/msh/AppData/Local/ida-hybrid-manager/config.json")
        self.assertEqual(_windows_user(path, {}), "msh")


if __name__ == "__main__":
    unittest.main()
