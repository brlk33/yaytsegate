from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

import automatic
import package_watch as w
import routing_rules as rr
import site_access


class Packages(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.old = base / "WindowsApps/Example_1.7.0.0_x64__abcdef1234567/app/run.exe"
        self.root = base / "WindowsApps/Example_2.0.0.0_x64__abcdef1234567"
        self.exe = self.root / "app/run.exe"
        self.exe.parent.mkdir(parents=True)
        self.exe.touch()
        (self.root / 'AppxManifest.xml').write_text(
            '<Package xmlns="urn:demo"><Applications><Application Executable="app/run.exe"/></Applications></Package>')
        self.file = base / "rules.json"
        self.rows = [dict(kind="site", name="Example", target="https://example.test", id="a", route="vpn"),
                     dict(kind="app", name="Example", target=str(self.old), id="b", parent="a", route="vpn",
                          keep_server=True, private_only=False, zone=True, extra={"next": True})]
        automatic.write_json(self.file, self.rows)
        self.start(patch.object(rr, "FILE", self.file))
        self.start(patch("strict_gate.enabled", return_value=True))
        self.reg = self.start(patch.object(w, "registered", return_value=[self.root]))
        self.sync = self.start(patch("firewall.sync"))
        self.state = self.start(patch("firewall.in_sync", side_effect=[False, True]))
        self.start(patch("diagnostics.log"))

    def start(self, obj):
        self.addCleanup(obj.stop)
        return obj.start()

    def test_move_preserves_parent_route_and_unknown_fields(self):
        self.assertTrue(w.check())
        self.sync.assert_called_once_with(allow_prompt=False)
        self.assertEqual(automatic.read_json(self.file.with_name('routing-rules.before-package-update.bak')),self.rows)
        self.rows[1]['target'] = str(self.exe)
        self.assertEqual(automatic.read_json(self.file),self.rows)
        self.assertTrue(w.check())
        self.assertEqual(self.sync.call_count,1)
        self.reg.assert_called_with("Example_abcdef1234567")

    def test_still_present_old_version(self):
        self.old.parent.mkdir(parents=True)
        self.old.touch()
        self.assertTrue(w.check())
        self.assertEqual(rr.load()[1].target, str(self.exe))

    def test_missing_ambiguous_or_unregistered(self):
        for roots in ([], [self.root,self.root]):
            self.reg.return_value = roots
            self.assertFalse(w.check())
            self.assertEqual(automatic.read_json(self.file),self.rows)
        self.sync.assert_not_called()

    def test_manifest_mismatch_and_removed_app(self):
        (self.root / "AppxManifest.xml").write_text("<Package/>")
        self.assertFalse(w.check())
        self.exe.unlink()
        self.assertFalse(w.check())
        self.assertEqual(automatic.read_json(self.file),self.rows)
        self.sync.assert_not_called()

    def test_conflict_does_not_merge_profiles(self):
        self.rows.append(dict(self.rows[1],id="c",target=str(self.exe),route="direct"))
        automatic.write_json(self.file,self.rows)
        self.assertFalse(w.check())
        self.assertEqual(automatic.read_json(self.file),self.rows)

    def test_retry_after_helper_failure(self):
        self.sync.side_effect = OSError("timeout")
        with self.assertRaises(OSError):
            w.check()
        self.sync.side_effect = None
        self.state.side_effect = [False, True]
        self.assertTrue(w.check())
        self.assertEqual(self.sync.call_count,2)

    def test_other_edit_wins(self):
        new = [dict(self.rows[0],name="edited")]
        def competing_writer(target):
            automatic.write_json(self.file,new)
            return self.exe
        with patch.object(w,"candidate",side_effect=competing_writer):
            self.assertFalse(w.check())
        self.assertEqual(automatic.read_json(self.file),new)
        self.sync.assert_not_called()

    def test_no_search_for_unrelated_exe_and_no_false_confirmation(self):
        self.assertIsNone(w.identity(self.exe.parent.parent.parent.parent/"run.exe"))
        self.assertIsNone(w.identity(self.root/".."/"other.exe"))
        self.assertEqual(w.missing(rr.load()),["b"])
        self.assertFalse(site_access.verified(dict(firewall=(0,True),configuration="abc",
                                                   unresolved_apps=["b"]),dict(ok=True,configuration="abc")))

    def test_no_firewall_change_when_strict_off(self):
        with patch('strict_gate.enabled',return_value=False):
            self.assertTrue(w.check())
        self.sync.assert_not_called()

    def test_passport_never_builds_advanced_tree(self):
        from privacy_center import PrivacyCenter
        center=Mock()
        group=object()
        PrivacyCenter.open_passport(center, group)
        center.ensure_tree.assert_not_called()
        center.apps_stack.currentIndex.return_value=2
        self.assertIs(PrivacyCenter.chosen_group(center),group)

    def test_cleanup_uses_only_recorded_bytes(self):
        import app_cleanup as ac
        item = ac.Item("A",self.exe,"cache",20)
        untouched = ac.Item("B",self.exe,"cache",10)
        group = ac.Group("A",items=[item,untouched],size=45)
        changed = ac.update_totals([group],ac.Report(reclaimed={id(item):12},cancelled=True))
        self.assertEqual(changed, {id(group)})
        self.assertEqual((item.size,untouched.size,group.size),(8,10,33))
