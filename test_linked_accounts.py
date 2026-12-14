"""Linked accounts: found in sandbox files, secrets never returned, each entry erased exactly (temp folders only)."""
from contextlib import closing
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import linked_accounts as la

SECRET = "ghp_SUPERSECRET123"


class Base(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name) / "home"
        self.appdata = self.home / "AppData" / "Roaming"
        self.local = self.home / "AppData" / "Local"
        self.appdata.mkdir(parents=True)
        self.local.mkdir(parents=True)

    def write(self, relative, text, root=None):
        path = (root or self.home) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def scan(self):
        return la.scan(self.home, self.appdata, [self.appdata, self.local], use_credentials=False)

    def assert_no_secret(self, links):
        for link in links:
            self.assertNotIn(SECRET, repr(link.__dict__))


class Found(Base):
    def test_claude_code_account_and_github_connector(self):
        self.write(".claude/.credentials.json", json.dumps({
            "claudeAiOauth": {"accessToken": SECRET},
            "mcpOAuth": {"github|abc": {"serverName": "github", "serverUrl": "https://api.githubcopilot.com/mcp/",
                                        "accessToken": SECRET}}}))
        links = self.scan()
        self.assert_no_secret(links)
        sites = {(link.program, link.site, link.kind) for link in links}
        self.assertIn(("Claude Code", "claude.ai", la.ACCOUNT), sites)
        self.assertIn(("Claude Code", "github.com", la.CONNECTOR), sites)
        github = next(link for link in links if link.site == "github.com")
        self.assertEqual(github.revoke_url, "https://github.com/settings/applications")

    def test_desktop_mcp_with_plain_token_and_one_without(self):
        self.write("Claude/claude_desktop_config.json", json.dumps({"mcpServers": {
            "github": {"command": "npx", "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": SECRET}},
            "files": {"command": "npx", "args": ["/tmp"]}}}), self.appdata)
        links = [link for link in self.scan() if link.program == "Claude"]
        self.assertEqual([link.site for link in links], ["github.com"])
        self.assertTrue(links[0].plain)
        self.assert_no_secret(links)

    def test_git_gh_docker_npm_aws_netrc(self):
        self.write(".git-credentials", f"https://jaba:{SECRET}@github.com\nhttps://bob:x@gitlab.com\n")
        self.write("GitHub CLI/hosts.yml", f"github.com:\n    user: jaba\n    oauth_token: {SECRET}\n    "
                                            "git_protocol: https\n", self.appdata)
        self.write(".docker/config.json", json.dumps({"auths": {"https://index.docker.io/v1/": {"auth": SECRET}}}))
        self.write(".npmrc", f"//registry.npmjs.org/:_authToken={SECRET}\ncolor=true\n")
        self.write(".aws/credentials", f"[default]\naws_access_key_id=A\naws_secret_access_key={SECRET}\n")
        self.write(".netrc", f"machine api.heroku.com login me password {SECRET}\n")
        links = self.scan()
        self.assert_no_secret(links)
        found = {(link.program, link.site, link.account) for link in links}
        for expected in (("Git", "github.com", "jaba"), ("Git", "gitlab.com", "bob"),
                         ("GitHub CLI", "github.com", "jaba"), ("Docker", "docker.io", ""),
                         ("npm", "npmjs.org", ""), ("AWS CLI", "amazon.com", "default"),
                         (".netrc", "heroku.com", "me")):
            self.assertIn(expected, found)

    def make_cookies(self, folder, rows):
        path = folder / "Network" / "Cookies"
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB)")
            db.executemany("INSERT INTO cookies VALUES (?, ?, ?, x'00')", rows)
            db.commit()
        return path

    def test_app_cookies_signed_in_sites_only_and_browsers_skipped(self):
        self.make_cookies(self.appdata / "Claude", [(".claude.ai", "sessionKey", SECRET),
                                                    ("github.com", "_gh_sess", SECRET),
                                                    (".google-analytics.com", "_ga", "1")])
        self.make_cookies(self.local / "Google" / "Chrome" / "User Data" / "Default", [("x.com", "auth_token", "1")])
        links = [link for link in self.scan() if link.kind == la.SESSION]
        self.assertEqual({(link.program, link.site) for link in links}, {("Claude", "claude.ai"),
                                                                          ("Claude", "github.com")})
        self.assert_no_secret(links)

    def test_credential_names_mapped_without_secrets(self):
        links = la.credential_links([("git:https://github.com", 1, "jaba"), ("gh:github.com:jaba", 1, "jaba"),
                                     ("MicrosoftAccount:user=me@outlook.com", 1, "me@outlook.com"),
                                     ("TERMSRV/office.example.com", 2, "me")])
        found = {(link.program, link.site) for link in links}
        self.assertIn(("Git (Git Credential Manager)", "github.com"), found)
        self.assertIn(("GitHub CLI", "github.com"), found)
        self.assertIn(("Windows", "outlook.com"), found)
        self.assertEqual(len(links), 4)

    def test_catalogue_group_matches_program(self):
        links = [la.Link("1", "Visual Studio Code", "github.com", la.SESSION),
                 la.Link("2", "Claude", "claude.ai", la.SESSION)]
        self.assertEqual([link.id for link in la.for_program(links, "Visual Studio Code")], ["1"])


class Erase(Base):
    def test_one_connector_removed_rest_kept(self):
        path = self.write(".claude/.credentials.json", json.dumps({
            "claudeAiOauth": {"accessToken": "keep"},
            "mcpOAuth": {"github|a": {"serverName": "github", "accessToken": SECRET},
                         "notion|b": {"serverName": "notion", "accessToken": "keep2"}}}))
        link = next(link for link in self.scan() if link.site == "github.com")
        self.assertTrue(la.erase(link))
        text = path.read_text(encoding="utf-8")
        self.assertNotIn(SECRET, text)
        self.assertIn("keep2", text)
        self.assertIn("claudeAiOauth", text)
        self.assertFalse([item for item in self.scan() if item.site == "github.com"])

    def test_git_line_gh_block_aws_section_netrc_machine(self):
        git = self.write(".git-credentials", f"https://jaba:{SECRET}@github.com\nhttps://bob:x@gitlab.com\n")
        gh = self.write("GitHub CLI/hosts.yml", f"github.com:\n    user: jaba\n    oauth_token: {SECRET}\n"
                                                 "ghe.corp.com:\n    user: me\n", self.appdata)
        aws = self.write(".aws/credentials", f"[default]\nkey={SECRET}\n[work]\nkey=w\n")
        netrc = self.write(".netrc", f"machine a.com login x password {SECRET}\nmachine b.com login y password z\n")
        for link in self.scan():
            if link.site == "github.com" or link.account == "default" or link.site == "a.com":
                la.erase(link)
        self.assertEqual(git.read_text(encoding="utf-8"), "https://bob:x@gitlab.com\n")
        self.assertNotIn(SECRET, gh.read_text(encoding="utf-8"))
        self.assertIn("ghe.corp.com", gh.read_text(encoding="utf-8"))
        self.assertEqual(aws.read_text(encoding="utf-8"), "[work]\nkey=w\n")
        self.assertNotIn(SECRET, netrc.read_text(encoding="utf-8"))
        self.assertIn("b.com", netrc.read_text(encoding="utf-8"))

    def test_cookies_of_one_site_removed(self):
        path = Found.make_cookies(self, self.appdata / "Slack", [(".slack.com", "d", SECRET),
                                                                 ("app.slack.com", "session", SECRET),
                                                                 (".github.com", "user_session", "keep")])
        link = next(link for link in self.scan() if link.site == "slack.com")
        self.assertTrue(la.erase(link))
        with closing(sqlite3.connect(path)) as db:
            self.assertEqual(db.execute("SELECT host_key FROM cookies").fetchall(), [(".github.com",)])

    def test_npm_token_line_removed_other_settings_kept(self):
        npmrc = self.write(".npmrc", f"//registry.npmjs.org/:_authToken={SECRET}\ncolor=true\n")
        link, = [link for link in self.scan() if link.program == "npm"]
        la.erase(link)
        self.assertEqual(npmrc.read_text(encoding="utf-8"), "color=true\n")

    def test_credential_delete_goes_to_windows_api(self):
        link, = la.credential_links([("git:https://github.com", 1, "jaba")])
        calls = []
        la.erase(link, delete_credential=lambda target, kind: calls.append((target, kind)) or True)
        self.assertEqual(calls, [("git:https://github.com", 1)])


if __name__ == "__main__":
    unittest.main()
