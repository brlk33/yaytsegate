import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

import app_cleanup as cleanup
from app_cleanup import App, Place


def write(path, data=b"x" * 100, age=0):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if age:
        stamp = time.time() - age
        os.utime(path, (stamp, stamp))
    return path


class Sandbox(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        root = Path(self.folder.name)
        self.roaming, self.local, self.home, self.temp = (root / "Roaming", root / "Local", root / "home",
                                                          root / "Temp")
        for path in (self.roaming, self.local, self.home, self.temp, self.local / "Packages"):
            path.mkdir(parents=True)
        self.places = [Place("roaming", self.roaming), Place("local", self.local), Place("home", self.home),
                       Place("temp", self.temp), Place("packages", self.local / "Packages")]
        self.backups = patch.multiple(cleanup, BACKUPS=root / "backups", OPERATION=root / "operation.json")
        self.backups.start()
        self.rules = cleanup.Rules(cleanup.RULES)

    def tearDown(self):
        self.backups.stop()
        self.folder.cleanup()

    def scan(self, apps=()):
        return {group.name: group for group in cleanup.Scanner(self.places, apps, self.rules).run()}

    def kinds(self, group):
        return {item.path.name if not item.files else (item.kind, item.path.name): item.kind for item in group.items}


class ScanTests(Sandbox):
    def electron(self):
        base = self.roaming / "Chatter"
        write(base / "Cache" / "Cache_Data" / "data_1", b"c" * 1000)
        write(base / "Code Cache" / "js" / "index", b"j" * 500)
        write(base / "GPUCache" / "data_0")
        write(base / "Service Worker" / "CacheStorage" / "abc" / "1")
        write(base / "Service Worker" / "Database" / "000003.log")
        write(base / "Crashpad" / "reports" / "r.dmp")
        write(base / "logs" / "main.log")
        write(base / "Network" / "Cookies")
        write(base / "Local Storage" / "leveldb" / "000005.log")
        write(base / "Local State", b"{}")
        write(base / "machineid", b"id")
        write(base / "settings.json", b"{}")
        write(base / "Partitions" / "work" / "Cache" / "x")
        write(base / "Partitions" / "work" / "Login Data")
        return base

    def test_electron_app_is_found_by_exe_and_classified(self):
        base = self.electron()
        groups = self.scan([App("Chatter 2.3.1 (x64)", "Chatter Inc.", self.local / "Programs" / "chatter",
                                ("Chatter.exe",))])
        self.assertIn("Chatter", groups)
        group = groups["Chatter"]
        found = {item.path.relative_to(base).as_posix(): item for item in group.items}
        self.assertEqual(found["Cache"].kind, "cache")
        self.assertEqual(found["Cache"].size, 1000)
        self.assertEqual(found["Code Cache"].kind, "code_cache")
        self.assertEqual(found["GPUCache"].kind, "gpu_cache")
        self.assertEqual(found["Service Worker/CacheStorage"].kind, "sw_cache")
        self.assertEqual(found["Crashpad"].kind, "crash")
        self.assertEqual(found["logs"].kind, "logs")
        self.assertEqual(found["Partitions/work/Cache"].kind, "cache")
        for protected in ("Network", "Local Storage", "Local State", "machineid", "Partitions/work/Login Data"):
            self.assertTrue(found[protected].protected, protected)
            self.assertFalse(found[protected].checked, protected)
        self.assertNotIn("settings.json", found)
        self.assertNotIn("Service Worker/Database", found)  # leveldb journal is data, not a log
        self.assertIn("Chromium / Electron / CEF", group.engines)
        self.assertEqual(group.folders, [base])
        self.assertTrue(group.cleanable >= 1500)

    def test_publisher_and_packages_and_dev_caches(self):
        write(self.local / "Acme" / "Painter" / "Cache" / "f")
        write(self.local / "Packages" / "AcmeCorp.SuperNotes_abc123" / "TempState" / "t")
        write(self.local / "Packages" / "AcmeCorp.SuperNotes_abc123" / "LocalState" / "notes.db")
        write(self.local / "npm-cache" / "_cacache" / "index")
        write(self.local / "pip" / "cache" / "http" / "x")
        write(self.home / ".cargo" / "registry" / "cache" / "crate")
        write(self.home / ".cargo" / "bin" / "cargo.exe")
        write(self.home / ".cache" / "huggingface" / "model")
        write(self.home / ".ssh" / "id_ed25519")
        write(self.home / "Documents" / "thesis.docx")
        write(self.home / ".config" / "tool" / "project" / ".git" / "HEAD")
        write(self.home / ".config" / "tool" / "project" / "logs" / "a.log")
        groups = self.scan([App("Painter", "Acme Software GmbH", None, ("painter.exe",))])
        self.assertEqual(self.kinds(groups["Acme"])["Cache"], "cache")
        self.assertEqual(self.kinds(groups["Super Notes"])["TempState"], "temp")
        self.assertNotIn("LocalState", self.kinds(groups["Super Notes"]))
        self.assertEqual(self.kinds(groups["npm-cache"])["npm-cache"], "package_cache")
        self.assertEqual(self.kinds(groups["pip"])["cache"], "package_cache")
        self.assertEqual(self.kinds(groups[".cargo"])["cache"], "package_cache")
        self.assertEqual(self.kinds(groups[".cache"])["huggingface"], "cache")
        self.assertEqual(groups[".ssh"].items[0].kind, "keys")
        project = self.kinds(groups[".config"])
        self.assertEqual(project, {"project": "project"})  # never looked into, never ticked
        every = [item.path for group in groups.values() for item in group.items]
        self.assertFalse(any("Documents" in path.parts for path in every))

    def test_leftovers_temp_and_stale_versions(self):
        write(self.roaming / "GoneApp" / "config.ini", age=400 * cleanup.DAY)
        (self.roaming / "GoneApp").touch()
        os.utime(self.roaming / "GoneApp", (time.time() - 400 * cleanup.DAY,) * 2)
        write(self.roaming / "FreshUnknown" / "config.ini")
        write(self.temp / "old.tmp", age=3 * cleanup.DAY)
        write(self.temp / "new.tmp")
        write(self.local / "Messenger" / "app-1.2.0" / "messenger.exe")
        write(self.local / "Messenger" / "app-1.10.0" / "messenger.exe")
        write(self.local / "Messenger" / "app-1.9.3" / "messenger.exe")
        write(self.local / "Messenger" / "packages" / "Messenger-1.9.3-full.nupkg")
        groups = self.scan([App("Messenger", "", self.local / "Messenger", ("messenger.exe",))])
        gone = groups["GoneApp"]
        self.assertFalse(gone.installed)
        self.assertEqual(gone.items[0].kind, "leftover")
        self.assertFalse(gone.items[0].checked)
        self.assertNotIn("leftover", {item.kind for item in groups["FreshUnknown"].items})
        shared = next(group for group in groups.values() if group.system)
        temp = next(item for item in shared.items if item.kind == "temp")
        self.assertEqual(temp.size, 100)
        stale = sorted(item.path.name for item in groups["Messenger"].items if item.kind == "stale")
        self.assertEqual(stale, ["app-1.2.0", "app-1.9.3", "packages"])

    def test_user_rules_extend_the_built_in_ones(self):
        file = Path(self.folder.name) / "rules.json"
        file.write_text(json.dumps({"dirs": [["Render Farm", "cache"]], "protect": [["keep-me", "identity"]],
                                    "categories": {"thumbs": {"ru": "Миниатюры", "en": "Thumbnails",
                                                              "checked": True}}}), encoding="utf-8")
        rules = cleanup.load_rules(file)
        self.assertEqual(rules.dir_kind(("x", "Render Farm")), "cache")
        self.assertEqual(rules.protect(("keep-me",)), "identity")
        self.assertEqual(rules.dir_kind(("Code Cache",)), "code_cache")
        self.assertEqual(cleanup.classify(Path("a") / "Network" / "Cookies", rules), "login")
        self.assertEqual(cleanup.classify(Path("a") / "GPUCache" / "data_0", rules), "gpu_cache")
        self.assertEqual(cleanup.classify(Path("a") / "settings.json", rules), "settings")
        self.assertIsNone(cleanup.classify(Path("a") / "notes.bin", rules))


class CleanTests(Sandbox):
    def test_selective_clean_keeps_protected_and_temp_in_use(self):
        base = self.roaming / "Chatter"
        cache = write(base / "Cache" / "data")
        cookie = write(base / "Cache" / "Cookies")  # protected even inside a cache folder
        log = write(base / "main.log")
        settings = write(base / "settings.json")
        token = write(base / "Network" / "Cookies")
        old = write(self.temp / "sub" / "old.tmp", age=3 * cleanup.DAY)
        new = write(self.temp / "new.tmp")
        groups = self.scan([App("Chatter", "", None, ("chatter.exe",))])
        items = [item for group in groups.values() for item in group.items if item.checked]
        items.append(next(item for item in groups["Chatter"].items if item.kind == "login"))
        report = cleanup.clean(items, places=self.places, rules=self.rules)
        self.assertFalse(cache.exists())
        self.assertFalse(log.exists())
        self.assertFalse(old.exists())
        for kept in (cookie, settings, token, new):
            self.assertTrue(kept.exists(), kept)
        self.assertTrue((base / "Cache").is_dir())
        self.assertTrue(self.temp.is_dir())
        self.assertEqual(report.removed, 3)
        self.assertTrue(any(item.kind == "login" for item, _reason in report.refused))

    def test_nothing_outside_data_folders_is_touched(self):
        outside = write(Path(self.folder.name) / "elsewhere" / "Cache" / "f")
        documents = write(self.home / "Documents" / "Cache" / "f")
        items = [cleanup.Item("x", outside.parent, "cache", 1), cleanup.Item("x", documents.parent, "cache", 1),
                 cleanup.Item("x", self.roaming, "cache", 1)]
        write(self.roaming / "keep.txt")
        report = cleanup.clean(items, places=self.places, rules=self.rules)
        self.assertEqual((report.removed, len(report.refused)), (0, 3))
        self.assertTrue(outside.exists() and documents.exists() and (self.roaming / "keep.txt").exists())

    def test_reset_backs_up_and_restores(self):
        base = self.roaming / "Chatter"
        settings = write(base / "settings.json", b"{\"theme\": 1}")
        nested = write(base / "profiles" / "a" / "prefs.ini", b"p")
        cache = write(base / "Cache" / "data", b"c" * 5000)
        cookie = write(base / "Network" / "Cookies", b"secret")
        device = write(base / "device_id", b"42")
        project = write(base / "workspace" / "game" / ".git" / "HEAD", b"ref")
        group = self.scan([App("Chatter", "", None, ("chatter.exe",))])["Chatter"]
        archive, left = cleanup.reset(group, places=self.places, rules=self.rules, check_running=False)
        self.assertEqual(left, [])
        self.assertEqual(cleanup.verify(archive), [])
        self.assertIsNone(cleanup.pending_operation())
        self.assertTrue(archive.is_file())
        for gone in (settings, nested, cache):
            self.assertFalse(gone.exists(), gone)
        for kept in (cookie, device, project):
            self.assertTrue(kept.exists(), kept)
        with zipfile.ZipFile(archive) as bundle:
            names = set(bundle.namelist())
        self.assertIn("files/0/settings.json", names)
        self.assertNotIn("files/0/Cache/data", names)  # rebuilt by the app, not worth a backup
        self.assertNotIn("files/0/Network/Cookies", names)
        listed = cleanup.backups()
        self.assertEqual([backup.app for backup in listed], ["Chatter"])
        self.assertEqual(cleanup.restore(archive, places=self.places, check_running=False), 2)
        self.assertEqual(settings.read_bytes(), b"{\"theme\": 1}")
        self.assertEqual(nested.read_bytes(), b"p")
        cleanup.delete_backup(archive)
        self.assertEqual(cleanup.backups(), [])

    def test_reset_can_drop_sign_in_but_never_projects(self):
        base = self.roaming / "Chatter"
        cookie = write(base / "Network" / "Cookies", b"secret")
        project = write(base / "workspace" / "game" / "package.json", b"{}")
        group = self.scan([App("Chatter", "", None, ("chatter.exe",))])["Chatter"]
        cleanup.reset(group, places=self.places, rules=self.rules, check_running=False, keep_protected=False)
        self.assertFalse(cookie.exists())
        self.assertTrue(project.exists())

    def test_restore_refuses_paths_outside_data_folders(self):
        cleanup.BACKUPS.mkdir(parents=True)
        evil = cleanup.BACKUPS / "evil.zip"
        with zipfile.ZipFile(evil, "w") as bundle:
            bundle.writestr("manifest.json", json.dumps({"app": "x", "folders": [str(Path(self.folder.name))]}))
            bundle.writestr("files/0/escape.txt", "no")
        with self.assertRaises(ValueError):
            cleanup.restore(evil, places=self.places, check_running=False)
        safe = cleanup.BACKUPS / "safe.zip"
        with zipfile.ZipFile(safe, "w") as bundle:
            bundle.writestr("manifest.json", json.dumps({"app": "x", "folders": [str(self.roaming / "X")]}))
            bundle.writestr("files/0/../../escape.txt", "no")
            bundle.writestr("files/0/ok.txt", "yes")
        self.assertEqual(cleanup.restore(safe, places=self.places, check_running=False), 1)
        self.assertFalse((self.roaming.parent / "escape.txt").exists())
        self.assertEqual((self.roaming / "X" / "ok.txt").read_text(), "yes")

    def test_size_text(self):
        self.assertEqual(cleanup.size_text(512), "512 Б" if cleanup.tr("ru", "en") == "ru" else "512 B")
        self.assertIn("1.5", cleanup.size_text(1536))


def hide(path):
    import ctypes
    ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x2)


class DepthTests(Sandbox):
    def test_hidden_files_confidence_and_unknown_rest(self):
        base = self.roaming / "Chatter"
        hidden = write(base / "cache-hidden" / "Cache" / "blob")
        hide(hidden.parent)
        write(base / "notes.bin", b"n" * 300)
        write(self.roaming / "Acme" / "Cache" / "f")
        groups = self.scan([App("Chatter", "", None, ("chatter.exe",)),
                            App("Painter", "Acme Software GmbH", None, ("painter.exe",))])
        chatter = groups["Chatter"]
        cache = next(item for item in chatter.items if item.path == hidden.parent)
        self.assertTrue(cache.hidden)
        self.assertEqual(cache.confidence, cleanup.CONFIRMED)   # matched by the exe name
        self.assertEqual(groups["Acme"].items[0].confidence, cleanup.PRESUMED)  # by the publisher only
        rest = next(item for item in chatter.items if item.kind == "unknown")
        self.assertEqual(rest.size, 300)
        self.assertFalse(rest.deletable)
        report = cleanup.clean([rest], places=self.places, rules=self.rules)
        self.assertEqual(report.removed, 0)
        self.assertTrue((base / "notes.bin").exists())
        for item in chatter.items:
            self.assertTrue(item.category.consequence)
            self.assertIn(item.category.family, cleanup.FAMILIES)

    def test_install_folder_gives_only_logs_and_dumps(self):
        install = Path(self.folder.name) / "Apps" / "Editor"
        write(install / "editor.exe")
        write(install / "resources" / "cache" / "shipped.bin")
        log = write(install / "logs" / "run.log")
        dump = write(install / "crash.dmp")
        groups = self.scan([App("Editor 3", "", install, ("editor.exe",))])
        items = {item.path.name: item for item in groups["Editor 3"].items}
        self.assertIn("logs", items)
        self.assertIn("Editor", items)  # the loose crash.dmp, listed by its folder
        self.assertNotIn("cache", items)
        report = cleanup.clean([item for item in groups["Editor 3"].items if item.checked], places=self.places,
                               rules=self.rules)
        self.assertFalse(log.exists() or dump.exists())
        self.assertTrue((install / "editor.exe").exists() and (install / "resources" / "cache" / "shipped.bin").exists())
        self.assertEqual(report.removed, 2)

    def test_search_everywhere_finds_folders_outside_data_folders(self):
        drive = Path(self.folder.name) / "D"
        write(drive / "Games" / "Chatter" / "logs" / "a.log")
        write(drive / "Games" / "Chatter" / "my-video.mp4", b"v" * 50)
        write(drive / "Other" / "deep" / "x" / "Chatter Downloads" / "f")
        groups = self.scan([App("Chatter", "", None, ("chatter.exe",))])
        matcher = cleanup.Matcher([App("Chatter", "", None, ("chatter.exe",))])
        group = groups.get("Chatter") or cleanup.Group("Chatter")
        found, items = cleanup.search_everywhere(group, matcher, self.rules, drives=[drive])
        self.assertEqual(found, [drive / "Games" / "Chatter"])
        kinds = {item.kind: item for item in items}
        self.assertEqual(kinds["logs"].confidence, cleanup.PRESUMED)
        self.assertFalse(kinds["unknown"].deletable)   # the video stays
        report = cleanup.clean([kinds["logs"]], places=self.places, rules=self.rules)
        self.assertEqual(report.removed, 1)
        self.assertTrue((drive / "Games" / "Chatter" / "my-video.mp4").exists())

    def test_cancel_stops_scan_and_clean(self):
        write(self.roaming / "Chatter" / "Cache" / "f")
        cancel = __import__("threading").Event()
        cancel.set()
        with self.assertRaises(cleanup.Cancelled):
            cleanup.Scanner(self.places, [], self.rules, cancel=cancel).run()
        item = cleanup.Item("x", self.roaming / "Chatter" / "Cache", "cache", 100)
        report = cleanup.clean([item], places=self.places, rules=self.rules, cancel=cancel)
        self.assertTrue(report.cancelled)
        self.assertTrue((self.roaming / "Chatter" / "Cache" / "f").exists())

    def test_locked_file_is_reported_not_fatal(self):
        import msvcrt
        import ctypes
        from ctypes import wintypes
        locked = write(self.roaming / "Chatter" / "Cache" / "in-use")
        free = write(self.roaming / "Chatter" / "Cache" / "free")
        create = ctypes.windll.kernel32.CreateFileW
        create.restype = wintypes.HANDLE
        handle = create(str(locked), 0x80000000, 0, None, 3, 0, None)   # read, no sharing
        try:
            item = cleanup.Item("x", locked.parent, "cache", 200)
            report = cleanup.clean([item], places=self.places, rules=self.rules)
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
        self.assertFalse(free.exists())
        self.assertTrue(locked.exists())
        self.assertEqual(report.locked, [str(locked)])

    def test_plan_lists_before_deleting(self):
        write(self.roaming / "Chatter" / "Cache" / "f", b"c" * 400)
        write(self.roaming / "Chatter" / "Network" / "Cookies")
        group = self.scan([App("Chatter", "", None, ("chatter.exe",))])["Chatter"]
        preview = cleanup.plan(group.items, places=self.places)
        self.assertEqual(preview.size, 400)
        self.assertTrue(all(reason for _item, reason in preview.refused))
        self.assertTrue((self.roaming / "Chatter" / "Cache" / "f").exists())


class BackupTests(Sandbox):
    def make_backup(self, name="Chatter"):
        write(self.roaming / name / "settings.json", b"{}")
        group = self.scan([App(name, "", None, (name.casefold() + ".exe",))])[name]
        return cleanup.reset(group, places=self.places, rules=self.rules, check_running=False)[0]

    def test_damaged_backup_is_detected_and_not_restored(self):
        archive = self.make_backup()
        data = bytearray(archive.read_bytes())
        start = data.find(b"{}")  # the stored (uncompressed) file body
        with zipfile.ZipFile(archive) as bundle:
            info = bundle.getinfo("files/0/settings.json")
        with zipfile.ZipFile(archive, "a") as bundle:
            pass
        damaged = Path(self.folder.name) / "damaged.zip"
        with zipfile.ZipFile(archive) as source, zipfile.ZipFile(damaged, "w") as target:
            for entry in source.infolist():
                body = source.read(entry)
                target.writestr(entry, b"XX" if entry.filename == "files/0/settings.json" else body)
        self.assertEqual(cleanup.verify(archive), [])
        self.assertEqual(cleanup.verify(damaged), ["files/0/settings.json"])
        with self.assertRaises(OSError):
            cleanup.restore(damaged, places=self.places, check_running=False)
        self.assertFalse((self.roaming / "Chatter" / "settings.json").exists())
        self.assertEqual(cleanup.contents(archive), [(str(self.roaming / "Chatter" / "settings.json"), 2)])

    def test_retention_keeps_newest_per_app(self):
        archives = []
        for step in range(3):
            archives.append(self.make_backup())
            time.sleep(1.05)
        self.assertEqual(cleanup.prune_backups(per_app=1), 2)
        self.assertEqual([backup.path for backup in cleanup.backups()], [archives[-1]])
        self.assertEqual(cleanup.prune_backups(days=0, now=time.time() + 10, keep=archives[-1]), 0)

    def test_interrupted_reset_is_offered_for_restore(self):
        archive = self.make_backup()
        cleanup.OPERATION.write_text(json.dumps({"archive": str(archive), "app": "Chatter"}), encoding="utf-8")
        pending = cleanup.pending_operation()
        self.assertEqual(pending["app"], "Chatter")
        cleanup.restore(Path(pending["archive"]), places=self.places, check_running=False)
        self.assertIsNone(cleanup.pending_operation())
        self.assertTrue((self.roaming / "Chatter" / "settings.json").exists())


if __name__ == "__main__":
    unittest.main()
