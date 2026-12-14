"""The countries Windows reports to apps: found, explained, aligned and undone (fake registry, temp journal)."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import privacy_audit as audit
import region_audit
from privacy_audit import HKCU, HKLM


class Registry:
    def __init__(self):
        self.data = {}

    def read(self, hive, path, name):
        return self.data.get((hive, path, name))

    def write(self, hive, path, name, kind, value):
        if hive != HKCU and (hive, path, name) not in audit.USER_WRITABLE:
            raise PermissionError("admin")
        self.data[(hive, path, name)] = (kind, value)

    def delete(self, hive, path, name):
        self.data.pop((hive, path, name), None)


NAMES = {203: ("Россия", "RU"), 176: ("Нидерланды", "NL")}


class RegionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.reg = Registry()
        for patch in (mock.patch.object(audit, "REG", self.reg),
                      mock.patch.object(audit, "CHANGES", Path(temp.name) / "changes.json"),
                      mock.patch.object(region_audit, "country", lambda geo: NAMES.get(geo, (str(geo), "")) if geo
                                        is not None else ("", ""))):
            patch.start()
            self.addCleanup(patch.stop)

    def set(self, home=None, device=None):
        if home is not None:
            self.reg.data[(HKCU, region_audit.HOME, "Nation")] = (1, str(home))
        if device is not None:
            self.reg.data[(HKLM, region_audit.DEVICE, "DeviceRegion")] = (4, device)

    def test_nothing_set_nothing_reported(self):
        self.assertEqual(region_audit.check_region(), [])

    def test_both_countries_named_and_explained(self):
        self.set(home=203, device=203)
        finding, = region_audit.check_region()
        self.assertIn("Россия", finding.details)
        self.assertIn("VPN", finding.impact)
        self.assertEqual(finding.open_uri, "ms-settings:regionformatting")
        self.assertIsNone(finding.fix)          # already the same: nothing to align

    def test_align_device_region_and_undo(self):
        self.set(home=176, device=203)
        finding, = region_audit.check_region()
        self.assertIn("Нидерланды", finding.fix_label)
        change = finding.fix()
        self.assertEqual(self.reg.read(HKLM, region_audit.DEVICE, "DeviceRegion")[1], 176)
        audit.undo(change)
        self.assertEqual(self.reg.read(HKLM, region_audit.DEVICE, "DeviceRegion")[1], 203)

    def test_other_machine_values_stay_protected(self):
        with self.assertRaises(PermissionError):
            self.reg.write(HKLM, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", 4, 0)

    def test_real_windows_names_country(self):
        name, iso = region_audit.geo_text(203, region_audit.GEO_FRIENDLYNAME), region_audit.geo_text(
            203, region_audit.GEO_ISO2)
        self.assertEqual(iso, "RU")
        self.assertTrue(name)


if __name__ == "__main__":
    unittest.main()
