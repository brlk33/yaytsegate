"""The made-up place: what is written where, and that the real one stays closed."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import winreg as reg

import geo_spoof
import privacy_guard

ROOT = r"Software\YaytsegateTest\Place"


def drop(path):
    try:
        with reg.OpenKey(reg.HKEY_CURRENT_USER, path) as key:
            names = [reg.EnumKey(key, i) for i in range(reg.QueryInfoKey(key)[0])]
        for name in names:
            drop(path + "\\" + name)
        reg.DeleteKey(reg.HKEY_CURRENT_USER, path)
    except OSError:
        pass


class PlaceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(drop, ROOT)
        for target, name, value in ((privacy_guard, "STATE", Path(folder.name) / "privacy.json"),
                                    (geo_spoof, "FOLDER", Path(folder.name) / "extension")):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        real = privacy_guard.set_place
        patch = mock.patch.object(privacy_guard, "set_place", side_effect=lambda allow_prompt=True: real(ROOT))
        self.set_place = patch.start()
        self.addCleanup(patch.stop)

    def chrome(self):
        return privacy_guard._read(ROOT + r"\Google\Chrome", "DefaultGeolocationSetting")

    def test_typed_places(self):
        self.assertEqual(geo_spoof.parse("берлин")[0], "Берлин")
        self.assertEqual(geo_spoof.parse("52,52; 13,4")[1:], (52.52, 13.4))
        self.assertEqual(geo_spoof.parse("-33.9 18.4")[1:], (-33.9, 18.4))
        for text in ("", "Нигде", "95, 10", "10, 200"):
            self.assertIsNone(geo_spoof.parse(text), text)

    def test_the_point_is_near_the_city_and_stays_the_same(self):
        first = geo_spoof.near(52.5, 13.4)
        self.assertEqual(first, geo_spoof.near(52.5, 13.4))
        self.assertNotEqual(first, (52.5, 13.4))
        self.assertLess(abs(first[0] - 52.5), .03)

    def test_on_and_off_leave_nothing_behind(self):
        geo_spoof.choose("own", ("Берлин", 52.5, 13.4))
        prefs = privacy_guard.firefox_prefs(ROOT)
        answer = json.loads(prefs[geo_spoof.NETWORK]["Value"].partition(",")[2])
        self.assertEqual(answer["location"], {"lat": 52.5, "lng": 13.4})
        self.assertNotIn("geo.enabled", prefs)
        self.assertEqual(self.chrome(), 2, "without the extension a site gets a refusal, not the real place")
        self.assertIn("52.5", (geo_spoof.FOLDER / "place.js").read_text(encoding="utf-8"))
        geo_spoof.choose("off")
        self.assertEqual(privacy_guard.firefox_prefs(ROOT), {})
        self.assertIsNone(self.chrome())
        self.assertIn("const place = null", (geo_spoof.FOLDER / "place.js").read_text(encoding="utf-8"))

    def test_together_with_the_browser_guard(self):
        privacy_guard.set_guard(True, ROOT)
        geo_spoof.choose("own", ("Берлин", 52.5, 13.4))
        self.assertTrue(all(privacy_guard.guard_status(ROOT).values()))
        privacy_guard.set_guard(False, ROOT)
        self.assertEqual(self.chrome(), 2)
        self.assertIn(geo_spoof.NETWORK, privacy_guard.firefox_prefs(ROOT))
        privacy_guard.set_guard(True, ROOT)
        geo_spoof.choose("off")
        self.assertEqual(privacy_guard.firefox_prefs(ROOT)["geo.enabled"]["Value"], False)
        self.assertEqual(self.chrome(), 2)

    def test_a_refusal_keeps_the_old_place(self):
        self.set_place.side_effect = OSError("no")
        with self.assertRaises(OSError):
            geo_spoof.choose("own", ("Берлин", 52.5, 13.4))
        self.assertEqual(geo_spoof.settings()["mode"], "off")

    def test_follows_the_server(self):
        place = {"city": "Amsterdam", "lat": 52.37, "lon": 4.89}
        with mock.patch("leak_check.exit_info", return_value=place) as ask, \
                mock.patch("updates.vpn_port", return_value=10808), \
                mock.patch.object(geo_spoof, "current_server", return_value="a") as server:
            self.assertFalse(geo_spoof.follow(), "not chosen: nothing is asked")
            ask.assert_not_called()
            geo_spoof.choose("vpn", server="a")
            self.assertFalse(geo_spoof.follow())
            server.return_value = "b"
            self.assertTrue(geo_spoof.follow())
            self.assertEqual(geo_spoof.settings()["server"], "b")
            self.assertEqual(geo_spoof.settings()["name"], "Amsterdam")

    def test_the_extension_changes_its_version_only_with_the_place(self):
        self.assertTrue(geo_spoof.write_extension({"mode": "own", "lat": 1.0, "lon": 2.0}))
        first = json.loads((geo_spoof.FOLDER / "manifest.json").read_text(encoding="utf-8"))["version"]
        self.assertFalse(geo_spoof.write_extension({"mode": "own", "lat": 1.0, "lon": 2.0}))
        self.assertTrue(geo_spoof.write_extension({"mode": "own", "lat": 1.5, "lon": 2.0}))
        self.assertNotEqual(first, json.loads((geo_spoof.FOLDER / "manifest.json").read_text(encoding="utf-8"))["version"])

    def test_finds_the_extension_in_a_browser(self):
        profile = geo_spoof.FOLDER.parent / "User Data" / "Default"
        profile.mkdir(parents=True)
        (profile / "Secure Preferences").write_text(json.dumps(
            {"extensions": {"settings": {geo_spoof.EXTENSION_ID: {"state": 1}}}}), encoding="utf-8")
        self.assertEqual(geo_spoof.browsers_with_it({"Brave": profile.parent}), ["Brave"])
        self.assertEqual(geo_spoof.browsers_with_it({"Brave": geo_spoof.FOLDER / "none"}), [])


if __name__ == "__main__":
    unittest.main()
