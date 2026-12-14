import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import v2rayn_setup
import v2rayn_tun


class TunTests(unittest.TestCase):
    """The old «Включить TUN» button goes through the same setup as «Настроить» (v2rayn_setup)."""
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="yg-tun-"))
        (self.folder / "guiConfigs").mkdir()
        # Keep the fixture independent of an existing per-user v2rayN profile.
        (self.folder / "guiConfigs" / "guiNDB.db").touch()
        self.settings = self.folder / "guiConfigs" / "guiNConfig.json"

    def tearDown(self):
        import shutil
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_already_on_with_the_adapter_up_runs_nothing(self):
        self.settings.write_text(json.dumps({"TunModeItem": {"EnableTun": True}}), encoding="utf-8")
        run = mock.Mock()
        with mock.patch.object(v2rayn_setup, "tun_up", return_value=True):
            self.assertEqual(v2rayn_tun.enable(self.folder, run=run), "already")
        run.assert_not_called()

    def test_otherwise_the_setup_runs(self):
        self.settings.write_text(json.dumps({"TunModeItem": {"EnableTun": False}}), encoding="utf-8")
        with mock.patch.object(v2rayn_setup, "configure") as configure:
            self.assertEqual(v2rayn_tun.enable(self.folder, run="run"), "done")
        configure.assert_called_once_with(self.folder / "v2rayN.exe", run="run")


if __name__ == "__main__":
    unittest.main()
