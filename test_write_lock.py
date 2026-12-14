"""write_lock closes a folder for writing with a real deny entry, records it, and undo opens it again.
Works only in a temporary folder."""
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import privacy_audit
import write_lock


class WriteLockTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.journal = mock.patch.object(privacy_audit, "CHANGES", self.root / "changes.json")
        self.journal.start()

    def tearDown(self):
        for folder in list(write_lock.active()):
            try:
                privacy_audit.undo(write_lock.active()[folder])
            except (OSError, ValueError):
                pass
        self.journal.stop()
        self.temp.cleanup()

    def test_lock_blocks_writing_and_undo_restores(self):
        logs = self.root / "logs"
        logs.mkdir()
        change = write_lock.lock(logs, "Тест")
        self.assertTrue(write_lock.is_locked(logs))
        with self.assertRaises(PermissionError):
            (logs / "new.log").write_text("user name")
        privacy_audit.undo(change)
        self.assertFalse(write_lock.is_locked(logs))
        (logs / "new.log").write_text("ok")
        self.assertEqual((logs / "new.log").read_text(), "ok")

    def test_failed_lock_leaves_no_record(self):
        folder = self.root / "x"
        folder.mkdir()
        failing = lambda command: mock.Mock(returncode=5, stdout="Access is denied.", stderr="")
        with self.assertRaises(OSError):
            write_lock.lock(folder, "Тест", run=failing, sid="S-1-5-21-1")
        self.assertEqual(write_lock.active(), {})

    def test_only_leftover_folders_are_lockable(self):
        import app_cleanup
        rules = app_cleanup.load_rules()
        app = self.root / "App"
        (app / "logs").mkdir(parents=True)
        (app / "logs" / "main.log").write_text("x")
        (app / "Local Storage" / "leveldb").mkdir(parents=True)
        (app / "Local Storage" / "leveldb" / "000003.log").write_text("x")
        self.assertEqual(write_lock.lockable(app / "logs" / "main.log", rules), app / "logs")
        self.assertIsNone(write_lock.lockable(app / "Local Storage" / "leveldb" / "000003.log", rules))


if __name__ == "__main__":
    unittest.main()
