"""System blocks: what may be blocked, the browser policies written exactly, and the helper script stays in limits.
Registry writes go only to a throw-away key under HKCU\\Software\\YaytsegateTest."""
import unittest
import winreg as reg

import firewall
import privacy_guard
import system_block as sb

TEST_ROOT = r"Software\YaytsegateTest\Policies"


def drop(path):
    try:
        with reg.OpenKey(reg.HKEY_CURRENT_USER, path) as key:
            names = []
            while True:
                try:
                    names.append(reg.EnumKey(key, len(names)))
                except OSError:
                    break
        for name in names:
            drop(path + "\\" + name)
        reg.DeleteKey(reg.HKEY_CURRENT_USER, path)
    except OSError:
        pass


def values(path):
    found = {}
    try:
        with reg.OpenKey(reg.HKEY_CURRENT_USER, path) as key:
            index = 0
            while True:
                try:
                    name, value, _kind = reg.EnumValue(key, index)
                except OSError:
                    break
                found[name] = value
                index += 1
    except OSError:
        pass
    return found


class Names(unittest.TestCase):
    def test_sites_normalised(self):
        self.assertEqual(sb.site("https://www.Example.com/path?x=1"), "example.com")
        self.assertEqual(sb.site("vk.com"), "vk.com")
        self.assertEqual(sb.site("пример.рф"), "xn--e1afmkfd.xn--p1ai")
        for bad in ("", "localhost", "1.2.3.4", "a b.com", "-"):
            with self.assertRaises(ValueError):
                sb.site(bad)

    def test_apps_and_what_is_refused(self):
        self.assertEqual(sb.app(r"C:\Games\Steam\steam.exe"), "steam.exe")
        self.assertEqual(sb.app("Telegram"), "Telegram.exe")
        for bad in ("explorer.exe", "powershell.exe", "MsMpEng.exe", "v2rayN.exe", "Yaytsegate.exe",
                    "WireGuard.exe", "bad*name.exe"):
            with self.assertRaises(ValueError):
                sb.app(bad)


class Policies(unittest.TestCase):
    def setUp(self):
        drop(r"Software\YaytsegateTest")
        self.addCleanup(drop, r"Software\YaytsegateTest")

    def test_ours_replaced_others_kept(self):
        chrome = TEST_ROOT + "\\" + privacy_guard.CHROMIUM["Google Chrome"] + "\\URLBlocklist"
        with reg.CreateKeyEx(reg.HKEY_CURRENT_USER, chrome, 0, reg.KEY_SET_VALUE) as key:
            reg.SetValueEx(key, "1", 0, reg.REG_SZ, "company-blocked.com")
        sb.policy_change(["vk.com", "tiktok.com"], set())(TEST_ROOT)
        self.assertEqual(sorted(values(chrome).values()), ["company-blocked.com", "tiktok.com", "vk.com"])
        everything = set(sb.chromium_patterns(["vk.com", "tiktok.com"]) + sb.firefox_patterns(["vk.com", "tiktok.com"]))
        sb.policy_change(["tiktok.com"], everything)(TEST_ROOT)
        self.assertEqual(sorted(values(chrome).values()), ["company-blocked.com", "tiktok.com"])
        firefox = TEST_ROOT + "\\" + privacy_guard.FIREFOX + "\\WebsiteFilter\\Block"
        self.assertEqual(sorted(values(firefox).values()), ["*://*.tiktok.com/*", "*://tiktok.com/*"])

    def test_policy_keys_allowed_for_the_helper(self):
        import policy_sync
        self.assertIn(r"Google\Chrome\URLBlocklist", policy_sync.managed())
        self.assertIn(r"Mozilla\Firefox\WebsiteFilter\Block", policy_sync.managed())


class Helper(unittest.TestCase):
    def test_script_checks_entries_itself_and_only_touches_its_own(self):
        script = sb.script()
        self.assertIn(sb.MARK_BEGIN, script)
        self.assertIn("YaytsegateBlock", script)
        self.assertIn("$crit=", script)
        self.assertIn("-cmatch", script)

    def test_helper_fits_the_windows_command_line(self):
        program, arguments = firewall.launch(firewall.sync_script())
        self.assertLess(len(program) + len(arguments) + 3, 32000)


if __name__ == "__main__":
    unittest.main()
