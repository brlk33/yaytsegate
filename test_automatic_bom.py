"""Settings written by PowerShell (the Start menu recovery) start with a BOM: they must be read as they are,
never replaced by the older backup copy (that one may still have the block on)."""
import json
import tempfile
import unittest
from pathlib import Path

import automatic


class BomTest(unittest.TestCase):
    def test_a_bom_file_is_read_and_the_old_backup_is_not_used(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "strict.json"
            automatic.write_json(path, {"kill_firewall": True})
            automatic.write_json(path, {"kill_firewall": True})   # leaves a backup with the block on
            path.write_bytes(b"\xef\xbb\xbf" + json.dumps({"kill_firewall": False}).encode("utf-8"))
            self.assertEqual(automatic.read_json(path), {"kill_firewall": False})


if __name__ == "__main__":
    unittest.main()
