"""The installer always makes its own folder inside the chosen one and keeps an existing install's folder."""
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile
from pathlib import Path

import product
import setup_launcher as setup


class Folder(unittest.TestCase):
    def test_own_folder_inside_the_chosen_one(self):
        self.assertEqual(setup.installation_folder(r"D:\Programs"), Path(r"D:\Programs") / product.NAME)
        self.assertEqual(setup.installation_folder(r'"D:\Programs"'), Path(r"D:\Programs") / product.NAME)

    def test_not_twice(self):
        self.assertEqual(setup.installation_folder(r"D:\Programs\Яйцегейт"), Path(r"D:\Programs\Яйцегейт"))
        self.assertEqual(setup.installation_folder(r"D:\Programs\Yaytsegate"), Path(r"D:\Programs\Yaytsegate"))

    def test_drive_root_gets_a_folder(self):
        self.assertEqual(setup.installation_folder("D:\\"), Path("D:\\") / product.NAME)

    def test_relative_refused(self):
        with self.assertRaises(ValueError):
            setup.installation_folder("Programs")


class ProtectedUpdate(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.previous = self.root / "app-old" / product.EXECUTABLE
        self.payload = self.root / "payload.zip"
        with ZipFile(self.payload, "w") as archive:
            archive.writestr(product.EXECUTABLE, b"test")
            archive.writestr("_internal/data", b"test")
        self.install = setup.install

    def test_read_only_update_only_elevates_extraction(self):
        with patch.object(setup.sys, "frozen", True, create=True), \
                patch.object(setup, "protected_folder", return_value=True), \
                patch.object(setup, "install", side_effect=PermissionError), \
                patch.object(setup, "request_unpack", side_effect=lambda root: self.install(self.payload, root)) as ask:
            target = setup.install_interactive(self.payload, self.root, self.previous)
        ask.assert_called_once_with(self.root)
        self.assertEqual((target / "_internal/data").read_bytes(), b"test")
        self.assertFalse(list(self.root.glob(".install-*")))

    def test_denied_new_folder_does_not_elevate(self):
        with patch.object(setup.sys, "frozen", True, create=True), \
                patch.object(setup, "install", side_effect=PermissionError), \
                patch.object(setup, "request_unpack") as ask:
            with self.assertRaises(PermissionError):
                setup.install_interactive(self.payload, self.root / "new", self.previous)
            ask.assert_not_called()

    def test_cancel_does_not_close_previous_app(self):
        with patch.object(setup.sys, "frozen", True, create=True), \
                patch.object(setup, "protected_folder", return_value=True), \
                patch.object(setup, "install", side_effect=PermissionError), \
                patch.object(setup, "request_unpack", side_effect=OSError("cancel")), \
                patch.object(setup, "close_previous_window") as close:
            with self.assertRaisesRegex(OSError, "cancel"):
                setup.finish(self.payload, self.root, self.previous)
            close.assert_not_called()

    def test_shell_request_only_runs_unpack_mode(self):
        import ctypes
        from unittest.mock import MagicMock
        shell, kernel = MagicMock(), MagicMock()
        def execute(ref):
            info = ref._obj
            self.assertEqual(info.verb, "runas")
            self.assertIn("--unpack-update", info.params)
            self.assertIn(str(self.root), info.params)
            info.process = 123
            return 1
        shell.ShellExecuteExW.side_effect = execute
        kernel.WaitForSingleObject.return_value = 0
        with patch.object(ctypes, "WinDLL", side_effect=[shell, kernel]):
            setup.request_unpack(self.root)
        kernel.CloseHandle.assert_called_once()

    def test_no_elevation_outside_program_files(self):
        self.assertFalse(setup.protected_folder(self.root))
        self.assertFalse(setup.protected_folder(Path(r"C:\Program Files\Other")))
        self.assertFalse(setup.protected_folder(Path(r"\\host\share\Program Files\Яйцегейт")))


if __name__ == "__main__":
    unittest.main()
