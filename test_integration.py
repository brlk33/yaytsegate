from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import automatic
import integration
import product


class InstallationTests(unittest.TestCase):
    def test_setup_owns_only_its_background_task_and_settings(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / product.STATE_FILE
            preferences = root / "preferences.json"
            exe = root / product.EXECUTABLE
            exe.touch()
            with (patch.object(integration, "STATE", state), patch.object(automatic, "PREFS", preferences),
                  patch.object(integration, "inspect_task", return_value=None),
                  patch.object(integration, "install_task") as install,
                  patch.object(integration, "verify_worker") as verify,
                  patch.object(integration, "replace_task") as restore):
                self.assertTrue(integration.prepare_global(exe)["ready"])
                install.assert_called_once_with(exe.resolve())
                verify.assert_called_once_with(exe.resolve())
                self.assertEqual(automatic.preferences(), (set(), None))
                self.assertFalse(preferences.exists())
                with patch("link_router.unregister") as unregister:
                    integration.rollback()
                unregister.assert_called_once_with()
                restore.assert_called_once_with(None, str(exe.resolve()))
                self.assertFalse(state.exists())

    def test_fresh_setup_refuses_to_replace_an_unowned_task(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            exe = root / product.EXECUTABLE
            exe.touch()
            registered = {"count": 1, "args": "--background", "exe": str(root / "OtherGate.exe")}
            with (patch.object(integration, "STATE", root / product.STATE_FILE),
                  patch.object(integration, "inspect_task", return_value=registered),
                  patch.object(integration, "install_task") as install):
                with self.assertRaises(RuntimeError):
                    integration.prepare_global(exe)
                install.assert_not_called()
                self.assertIsNone(integration.state())

    def test_failed_upgrade_restores_previous_task_and_state(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            exe = root / "new" / product.EXECUTABLE
            exe.parent.mkdir()
            exe.touch()
            previous = root / "old" / product.EXECUTABLE
            registered = {"count": 1, "args": "--background", "exe": str(previous), "running": True}
            record = {"ready": True, "exe": str(previous), "version": product.VERSION}
            with (patch.object(integration, "STATE", root / product.STATE_FILE),
                  patch.object(integration, "inspect_task", return_value=registered),
                  patch.object(integration, "install_task"),
                  patch.object(integration, "verify_worker", side_effect=RuntimeError("failure")),
                  patch.object(integration, "replace_task") as restore):
                integration.write_state(record)
                with self.assertRaisesRegex(RuntimeError, "failure"):
                    integration.prepare_global(exe)
                restore.assert_called_once_with(registered, exe.resolve())
                self.assertEqual(integration.state(), record)

class CutOffSetupTests(unittest.TestCase):
    def test_cut_off_setup_is_taken_over_but_a_running_one_is_not(self):
        import time
        with TemporaryDirectory() as directory:
            root = Path(directory)
            exe = root / "app-new" / product.EXECUTABLE
            exe.parent.mkdir()
            exe.touch()
            old = root / "app-old" / product.EXECUTABLE
            registered = {"count": 1, "args": "--background", "exe": str(old), "running": False}
            with (patch.object(integration, "STATE", root / product.STATE_FILE),
                  patch.object(integration, "inspect_task", return_value=registered),
                  patch.object(integration, "install_task"), patch.object(integration, "verify_worker")):
                integration.write_state({"ready": False, "exe": str(old), "started": time.time()})
                with self.assertRaises(RuntimeError):
                    integration.prepare_global(exe)
                integration.write_state({"ready": False, "exe": str(old), "started": time.time() - 3600})
                self.assertTrue(integration.prepare_global(exe)["ready"])
                self.assertNotIn("started", integration.state())

    def test_heal_marks_a_running_task_ready(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            exe = root / "app-1" / product.EXECUTABLE
            exe.parent.mkdir()
            exe.touch()
            registered = {"count": 1, "args": "--background", "exe": str(exe), "running": True}
            with (patch.object(integration, "STATE", root / product.STATE_FILE),
                  patch.object(integration, "inspect_task", return_value=registered)):
                integration.write_state({"ready": False, "exe": str(root / "app-0" / product.EXECUTABLE)})
                self.assertTrue(integration.heal())
                self.assertTrue(integration.state()["ready"])
                self.assertFalse(integration.heal())
