"""Hardware privacy audit (items 31–33) on a fake registry and a fake WMI answer. Nothing real is read."""
import unittest
from unittest import mock

import hardware_audit as hw
import privacy_audit
from privacy_audit import BINARY, HKCU, HKLM, SZ
from test_privacy_audit import FakeRegistry

RAW = {"disks": [{"model": "Samsung SSD", "serial": "S5GXNF0R123456"}, {"model": "USB", "serial": None}],
       "uuid": "4C4C4544-0047-3510-8052-B4C04F5A1234", "maker": "Gigabyte", "model": "X570 UD", "ram": 64 * 2 ** 30,
       "board": "Default string", "bios": "To be filled by O.E.M.",
       "gpus": [{"name": "NVIDIA GeForce RTX 3070", "driver": "32.0.15.6094"}], "cpu": "AMD Ryzen 9 5900X",
       "monitors": [{"name": "PA278CV", "serial": "S1LMQS123456"}], "sound": ["Realtek High Definition Audio"],
       "devices": [{"cls": "Camera", "name": "USB Camera"}, {"cls": "AudioEndpoint", "name": "Microphone (USB)"}],
       "os": {"caption": "Microsoft Windows 11 Pro", "build": "26100"}}


def edid(name="PA278CV", serial="S1LMQS123456"):
    data = bytearray(128)
    data[0:8] = b"\x00\xff\xff\xff\xff\xff\xff\x00"
    data[54:59] = b"\x00\x00\x00\xfc\x00"
    data[59:59 + len(name)] = name.encode()
    data[72:77] = b"\x00\x00\x00\xff\x00"
    data[77:77 + len(serial)] = serial.encode()
    return bytes(data)


class HardwareAudit(unittest.TestCase):
    def setUp(self):
        self.reg = FakeRegistry()
        self.reg.key(HKLM, r"SOFTWARE\Microsoft\Cryptography")["MachineGuid"] = (SZ, "d5aa1234-5678-90ab-cdef-1234567890ab")
        self.reg.key(HKLM, hw.DISPLAY + r"\AUS2788\5&1\Device Parameters")["EDID"] = (BINARY, edid())
        self.reg.key(HKLM, r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation")["TimeZoneKeyName"] = (
            SZ, "Russian Standard Time")
        self.reg.key(HKCU, r"Control Panel\International\Geo")["Name"] = (SZ, "RU")
        self.reg.key(HKCU, r"Control Panel\Desktop")["PreferredUILanguages"] = (7, ["ru-RU"])
        for patch in (mock.patch.object(privacy_audit, "REG", self.reg),
                      mock.patch.object(hw, "mac_addresses", return_value=["0C-EF-15-12-34-56"]),
                      mock.patch.object(hw, "locale_name", return_value="ru-RU"),
                      mock.patch.object(hw, "is_elevated", return_value=False),
                      mock.patch.object(hw, "probe", side_effect=lambda: dict(RAW))):
            patch.start()
            self.addCleanup(patch.stop)

    def by_key(self, report):
        return {item.key: item for item in report.identifiers}

    def test_general_characteristics_are_separate_from_identifiers(self):
        report = hw.run()
        traits = {trait.key: trait for trait in report.traits}
        self.assertEqual(traits["gpu"].values, ["NVIDIA GeForce RTX 3070"])
        self.assertEqual(traits["ram"].group, "hardware")
        self.assertEqual(traits["ram"].values[0].split()[0], "64")
        self.assertEqual(traits["cameras"].values, ["USB Camera"])
        self.assertEqual(traits["zone"].group, "system")
        self.assertEqual(traits["ui_language"].values, ["ru-RU"])
        self.assertEqual(traits["region"].values, ["RU"])

    def test_serials_are_masked_and_never_whole(self):
        report = hw.run()
        text = repr(report)
        for secret in ("S5GXNF0R123456", "4C4C4544-0047-3510-8052-B4C04F5A1234", "S1LMQS123456",
                       "d5aa1234-5678-90ab-cdef-1234567890ab", "0C-EF-15-12-34-56"):
            self.assertNotIn(secret, text)
        items = self.by_key(report)
        self.assertTrue(items["disk"].shown[0].startswith("S5G"))
        self.assertEqual(items["disk"].category, hw.DEVICE)

    def test_placeholders_are_not_unique_numbers(self):
        items = self.by_key(hw.run())
        self.assertFalse(items["board"].present)
        self.assertFalse(items["bios"].present)
        self.assertIn("не вписал", items["board"].note.lower() + items["board"].note)
        self.assertTrue(items["uuid"].present)

    def test_categories_and_readability(self):
        items = self.by_key(hw.run())
        self.assertEqual(items["gpu"].category, hw.MODEL)
        self.assertEqual(items["machine_guid"].category, hw.INSTALL)
        self.assertEqual(items["user"].category, hw.PROFILE)
        self.assertEqual(items["disk"].readable[hw.APP_LEVEL], hw.YES)
        self.assertEqual(items["disk"].readable[hw.BROWSER], hw.KNOWN_NO)
        self.assertEqual(items["gpu"].readable[hw.BROWSER], hw.KNOWN_YES)
        self.assertEqual(items["monitor"].readable[hw.APP_LEVEL], hw.YES)
        self.assertTrue(items["monitor"].shown[0].startswith("PA278CV: S1L"))

    def test_elevated_run_does_not_claim_ordinary_access(self):
        with mock.patch.object(hw, "is_elevated", return_value=True):
            items = self.by_key(hw.run())
        self.assertEqual(items["disk"].readable[hw.APP_LEVEL], hw.UNKNOWN)
        self.assertEqual(items["machine_guid"].readable[hw.CONSOLE], hw.UNKNOWN)

    def test_failed_probe_is_unknown_not_absent(self):
        with mock.patch.object(hw, "probe", return_value={}):
            report = hw.run()
        items = self.by_key(report)
        self.assertFalse(report.probe_ok)
        self.assertIsNone(items["disk"].present)
        self.assertEqual(items["disk"].readable[hw.CONSOLE], hw.UNKNOWN)

    def test_edid_parsing(self):
        self.assertEqual(hw.parse_edid(edid("DELL U2720Q", "ABC123")), ("DELL U2720Q", "ABC123"))
        data = bytearray(edid())
        data[72:90] = bytes(18)
        data[12:16] = (987654).to_bytes(4, "little")
        self.assertEqual(hw.parse_edid(bytes(data))[1], "987654")
        self.assertEqual(hw.parse_edid(b"short"), ("", ""))

    def test_passport_categories_and_texts(self):
        self.assertEqual(hw.passport_category("gpu1"), hw.MODEL)
        self.assertEqual(hw.passport_category("mac"), hw.DEVICE)
        self.assertEqual(hw.passport_category("machine"), hw.INSTALL)
        text = hw.remote_computer_text()
        self.assertIn("VPN", text)
        self.assertNotIn("Hyper-V", text)
        self.assertNotIn("%", hw.NOTE)


if __name__ == "__main__":
    unittest.main()
