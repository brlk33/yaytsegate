"""Key management, personal vault and encrypted cleanup backups — all inside temporary folders."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import app_cleanup as cleanup
from app_cleanup import App, Place
import backup_crypto
import file_crypto as fc
import personal_vault as pv
import user_keys
import vault

FAST = 10
WINDOWS = os.name == "nt"


class Temp(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)

    def tearDown(self):
        self.folder.cleanup()


@unittest.skipUnless(WINDOWS, "DPAPI")
class KeyringTests(Temp):
    def keyring(self):
        return user_keys.Keyring(self.root / "keys" / "keys.json")

    def test_generate_seals_private_key(self):
        ring = self.keyring()
        key = ring.ensure("files")
        self.assertTrue(key.public.startswith("age1") and key.active)
        stored = (self.root / "keys" / "keys.json").read_text(encoding="utf-8")
        self.assertNotIn("AGE-SECRET-KEY", stored.upper())
        self.assertIn("dpapi:", stored)
        self.assertEqual(ring.ensure("files"), key)
        identity = ring.identities("files")[0]
        self.assertEqual(fc.to_public(identity), key.public)

    def test_purposes_are_separate_and_rotation_keeps_old_keys(self):
        ring = self.keyring()
        files, backups = ring.ensure("files"), ring.ensure("backups")
        self.assertNotEqual(files.public, backups.public)
        old = fc.encrypt(b"old", recipients=[files.public])
        new = ring.rotate("files")
        self.assertNotEqual(new.public, files.public)
        self.assertEqual(ring.active("files"), new)
        self.assertEqual([key.active for key in ring.keys("files")], [True, False])
        self.assertEqual(fc.decrypt(old, identities=ring.identities("files")), b"old")
        with self.assertRaises(fc.WrongKey):
            fc.decrypt(old, identities=ring.identities("backups"))

    def test_seal_failure_never_stores_plaintext(self):
        ring = user_keys.Keyring(self.root / "k.json", seal=lambda text: text)
        with self.assertRaises(fc.CryptoError):
            ring.generate("files")
        self.assertFalse((self.root / "k.json").exists())

    def test_export_import_and_public_file(self):
        ring = self.keyring()
        key = ring.ensure("files")
        public_file = ring.export_public("files", self.root / "my-key.txt")
        self.assertIn(key.public, public_file.read_text(encoding="utf-8"))
        exported = ring.export_secret(key.id, self.root / "key-backup.age", "long passphrase", work=FAST)
        self.assertTrue(fc.is_age(exported))
        other = user_keys.Keyring(self.root / "other" / "keys.json")
        with self.assertRaises(fc.WrongKey):
            other.import_secret(exported, "wrong", "files")
        added = other.import_secret(exported, "long passphrase", "files")
        self.assertEqual([item.public for item in added], [key.public])
        self.assertFalse(added[0].active)

    def test_forget_needs_confirmation(self):
        ring = self.keyring()
        key = ring.ensure("files")
        with self.assertRaises(PermissionError):
            ring.forget(key.id)
        ring.forget(key.id, confirmed=True)
        self.assertEqual(ring.keys(), [])


class VaultTests(Temp):
    def make(self):
        return pv.create(self.root / "vault", "a long passphrase", work=FAST)

    def test_create_add_list_extract(self):
        box = self.make()
        source = self.root / "паспорт.jpg"
        source.write_bytes(os.urandom(200_000))
        entry = box.add(source)
        self.assertTrue(source.exists())                       # the original is never deleted
        self.assertEqual(entry.name, "паспорт.jpg")
        self.assertEqual(entry.size, 200_000)
        box.add_bytes(b"note", "заметка.txt")
        self.assertEqual([item.name for item in box.entries()], ["заметка.txt", "паспорт.jpg"])
        self.assertTrue(box.verify_copy(entry.id, source))
        out = box.extract(entry.id, self.root / "out")
        self.assertEqual(out.read_bytes(), source.read_bytes())
        self.assertEqual(box.extract(entry.id, self.root / "out").name, "паспорт (2).jpg")
        self.assertEqual(box.verify(), [])

    def test_nothing_readable_on_disk(self):
        box = self.make()
        box.add_bytes(b"TOP SECRET CONTENT", "секретное имя.docx")
        for path in (self.root / "vault").rglob("*"):
            if path.is_file():
                raw = path.read_bytes()
                self.assertNotIn(b"TOP SECRET", raw, path)
                self.assertNotIn("секретное".encode("utf-8"), raw, path)
        names = sorted(path.name for path in (self.root / "vault").iterdir())
        self.assertEqual(names, ["README.txt", "index.age", "key.age", "objects", "vault.json"])

    def test_unlock_wrong_passphrase_and_change(self):
        box = self.make()
        entry = box.add_bytes(b"data", "a.txt")
        with self.assertRaises(fc.WrongKey):
            pv.unlock(self.root / "vault", "wrong passphrase")
        again = pv.unlock(self.root / "vault", "a long passphrase")
        self.assertEqual(again.read(entry.id), b"data")
        again.change_passphrase("another long one", work=FAST)
        with self.assertRaises(fc.WrongKey):
            pv.unlock(self.root / "vault", "a long passphrase")
        self.assertEqual(pv.unlock(self.root / "vault", "another long one").read(entry.id), b"data")

    def test_lock_and_idle(self):
        box = self.make()
        entry = box.add_bytes(b"data", "a.txt")
        box.touch(now=100)
        self.assertFalse(box.lock_if_idle(60, now=150))
        self.assertTrue(box.lock_if_idle(60, now=161))
        with self.assertRaises(pv.Locked):
            box.read(entry.id)
        with self.assertRaises(pv.Locked):
            box.entries()

    def test_damage_detected_and_extract_leaves_nothing(self):
        box = self.make()
        entry = box.add_bytes(os.urandom(5000), "a.bin")
        obj = self.root / "vault" / "objects" / f"{entry.id}.age"
        data = bytearray(obj.read_bytes())
        data[-2] ^= 1
        obj.write_bytes(bytes(data))
        self.assertEqual(len(box.verify()), 1)
        with self.assertRaises(fc.Damaged):
            box.extract(entry.id, self.root / "out")
        self.assertEqual(list((self.root / "out").iterdir()), [])
        self.assertFalse(box.verify_copy(entry.id, self.root / "vault" / "README.txt"))

    def test_remove_rename_and_leftovers(self):
        box = self.make()
        keep = box.add_bytes(b"1", "keep.txt")
        drop = box.add_bytes(b"2", "drop.txt")
        box.rename(keep.id, "../../evil\\name?.txt")
        self.assertEqual(box.entry(keep.id).name, "name_.txt")
        box.remove(drop.id)
        self.assertEqual([item.id for item in box.entries()], [keep.id])
        self.assertFalse((self.root / "vault" / "objects" / f"{drop.id}.age").exists())
        stray = self.root / "vault" / "objects" / ("f" * 32 + ".age")
        stray.write_bytes(b"x")
        (self.root / "vault" / "objects" / "y.age.part").write_bytes(b"x")
        self.assertEqual(box.tidy(), 2)
        self.assertEqual(box.verify(), [])

    def test_new_vault_needs_empty_folder_and_long_passphrase(self):
        (self.root / "busy").mkdir()
        (self.root / "busy" / "file").write_text("x")
        with self.assertRaises(fc.CryptoError):
            pv.create(self.root / "busy", "a long passphrase", work=FAST)
        with self.assertRaises(fc.CryptoError):
            pv.create(self.root / "new", "short", work=FAST)
        self.assertFalse(pv.is_vault(self.root / "busy"))

    def test_safe_name(self):
        self.assertEqual(pv.safe_name("CON.txt"), "_CON.txt")
        self.assertEqual(pv.safe_name("a<b>.txt"), "a_b_.txt")
        self.assertEqual(pv.safe_name(".."), "file")


@unittest.skipUnless(WINDOWS, "DPAPI")
class EncryptedBackupTests(Temp):
    def setUp(self):
        super().setUp()
        root = self.root
        self.roaming = root / "Roaming"
        self.roaming.mkdir()
        self.places = [Place("roaming", self.roaming)]
        self.patches = [patch.multiple(cleanup, BACKUPS=root / "backups", OPERATION=root / "operation.json"),
                        patch.object(backup_crypto, "SETTINGS", root / "backup-encryption.json"),
                        patch.object(user_keys, "KEYRING", root / "keys" / "keys.json")]
        for item in self.patches:
            item.start()
        self.rules = cleanup.Rules(cleanup.RULES)

    def tearDown(self):
        for item in self.patches:
            item.stop()
        super().tearDown()

    def make_backup(self, body=b"{\"theme\": 1}"):
        (self.roaming / "Chatter").mkdir(exist_ok=True)
        (self.roaming / "Chatter" / "settings.json").write_bytes(body)
        scanner = cleanup.Scanner(self.places, [App("Chatter", "", None, ("chatter.exe",))], self.rules)
        group = {group.name: group for group in scanner.run()}["Chatter"]
        return cleanup.reset(group, places=self.places, rules=self.rules, check_running=False)[0]

    def test_off_by_default_plain_zip(self):
        archive = self.make_backup()
        self.assertEqual(archive.suffix, ".zip")
        self.assertFalse(backup_crypto.enabled())

    def test_encrypted_reset_lists_verifies_and_restores(self):
        backup_crypto.set_enabled(True)
        archive = self.make_backup()
        self.assertTrue(archive.name.endswith(".zip.age"))
        self.assertEqual(sorted(path.name for path in cleanup.BACKUPS.iterdir()),
                         sorted([archive.name, backup_crypto.meta_path(archive).name]))
        self.assertNotIn(b"theme", archive.read_bytes())
        self.assertEqual(cleanup.verify(archive), [])
        listed = cleanup.backups()
        self.assertEqual([(item.app, item.files) for item in listed], [("Chatter", 1)])
        self.assertFalse(cleanup.manifest(archive)["portable"])
        self.assertEqual(cleanup.contents(archive), [(str(self.roaming / "Chatter" / "settings.json"), 12)])
        self.assertFalse((self.roaming / "Chatter" / "settings.json").exists())
        self.assertEqual(cleanup.restore(archive, places=self.places, check_running=False), 1)
        self.assertEqual((self.roaming / "Chatter" / "settings.json").read_bytes(), b"{\"theme\": 1}")
        cleanup.delete_backup(archive)
        self.assertEqual(list(cleanup.BACKUPS.iterdir()), [])

    def test_old_plain_backups_still_restore_after_turning_on(self):
        old = self.make_backup(b"old")
        backup_crypto.set_enabled(True)
        new = self.make_backup(b"new")
        self.assertEqual({item.path for item in cleanup.backups()}, {old, new})
        self.assertEqual(cleanup.restore(old, places=self.places, check_running=False), 1)
        self.assertEqual((self.roaming / "Chatter" / "settings.json").read_bytes(), b"old")

    def test_portable_copy_opens_with_recovery_key_only(self):
        backup_crypto.set_enabled(True)
        (self.root / "usb").mkdir()
        backup_crypto.make_recovery_key(self.root / "usb" / "recovery.age", "recovery passphrase", work=FAST)
        archive = self.make_backup()
        self.assertTrue(cleanup.manifest(archive)["portable"])
        # another computer: no DPAPI key, only the recovery file
        empty = user_keys.Keyring(self.root / "elsewhere" / "keys.json")
        with self.assertRaises(fc.WrongKey):
            backup_crypto.meta(archive, keyring=empty)
        keys = backup_crypto.recovery_identities(self.root / "usb" / "recovery.age", "recovery passphrase")
        self.assertEqual(backup_crypto.meta(archive, keyring=empty, identities=keys)["app"], "Chatter")
        with backup_crypto.open_zip(archive, keyring=empty, identities=keys) as bundle:
            self.assertEqual(bundle.read("files/0/settings.json"), b"{\"theme\": 1}")

    def test_unreadable_encrypted_backup_is_still_listed(self):
        backup_crypto.set_enabled(True)
        archive = self.make_backup()
        with patch.object(user_keys.Keyring, "identities", return_value=[fc.new_identity()]):
            listed = cleanup.backups()
            self.assertEqual([(item.path, item.app, item.files) for item in listed], [(archive, "Chatter", 0)])
            with self.assertRaises(ValueError):
                cleanup.restore(archive, places=self.places, check_running=False)

    def test_encryption_failure_stops_reset_before_deleting(self):
        backup_crypto.set_enabled(True)
        with patch.object(backup_crypto, "protect", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.make_backup()
        self.assertTrue((self.roaming / "Chatter" / "settings.json").exists())
        self.assertEqual(list(cleanup.BACKUPS.iterdir()), [])

    def test_protect_checks_and_keeps_plain_on_failure(self):
        zipped = self.root / "x.zip"
        with zipfile.ZipFile(zipped, "w") as bundle:
            bundle.writestr("manifest.json", json.dumps({"app": "X", "folders": []}))
        ring = user_keys.Keyring(self.root / "keys" / "keys.json")
        with patch.object(backup_crypto, "_sha256", return_value="0" * 64):
            with self.assertRaises(fc.Damaged):
                backup_crypto.protect(zipped, keyring=ring)
        self.assertEqual([path.name for path in self.root.glob("x.*")], ["x.zip"])
        sealed = backup_crypto.protect(zipped, keyring=ring)
        self.assertFalse(zipped.exists())
        self.assertTrue(sealed.exists())


if __name__ == "__main__":
    unittest.main()
