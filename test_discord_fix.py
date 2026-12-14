import unittest

import discord_fix


class DiscordFixTests(unittest.TestCase):
    def test_arguments_touch_only_discord(self):
        args = discord_fix.arguments()
        self.assertIn("--wf-iface=$wan", args)
        self.assertIn("list-discord.txt", args)
        self.assertIn("ipset-discord.txt", args)
        self.assertNotIn("ipset-all", args)
        self.assertNotIn("GameFilter", args)
        # every profile leaves the VPN servers alone
        for profile in args.split(" --new "):
            self.assertIn("vpn-exclude.txt", profile)

    def test_files_are_checked_by_hash(self):
        sums = discord_fix.hashes()
        self.assertEqual(set(sums), set(discord_fix.CODE))
        script = discord_fix.supervisor_script(sums)
        for digest in sums.values():
            self.assertIn(digest, script)
        self.assertIn("Minecraft", script)
        self.assertIn("sc.exe stop WinDivert", script)

    def test_install_copies_into_the_protected_folder(self):
        code = discord_fix.install_code(user="PC\\person")
        self.assertIn(discord_fix.FOLDER, code)
        self.assertIn("/inheritance:r", code)
        self.assertIn("file check failed", code)


if __name__ == "__main__":
    unittest.main()
