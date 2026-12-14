"""App passport: facts found in an app's data, in UTF-8 and UTF-16, with honest states. Only temp folders."""
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import app_passport
from app_passport import Fact


def facts():
    return [Fact("user", ("Имя", "Name"), ["Alice"], "Al•••"),
            Fact("gpu", ("Видеокарта", "Video card"), ["GeForce RTX 9090"], "GeForce RTX 9090"),
            Fact("host", ("Компьютер", "Computer"), ["DESKTOP-ZZ"], "DE•••")]


class PassportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "settings.json").write_text('{"owner": "alice", "gpu": "x"}', encoding="utf-8")
        (self.root / "Local Storage").mkdir()
        (self.root / "Local Storage" / "000003.log").write_bytes("GeForce RTX 9090".encode("utf-16-le"))
        (self.root / "logo.png").write_bytes(b"DESKTOP-ZZ")   # pictures are not searched

    def test_found_in_utf8_and_utf16_case_insensitive(self):
        result, complete = app_passport.scan([self.root], facts())
        self.assertTrue(complete)
        states = {fact.key: fact.state for fact in result}
        self.assertEqual(states, {"user": "found", "gpu": "found", "host": "not-found"})
        self.assertTrue(result[0].files[0].endswith("settings.json"))

    def test_limits_make_the_rest_unchecked_not_absent(self):
        with mock.patch.object(app_passport, "MAX_FILES", 0):
            result, complete = app_passport.scan([self.root], facts())
        self.assertFalse(complete)
        self.assertEqual({fact.state for fact in result}, {"unchecked"})

    def test_mask_never_shows_the_whole_value(self):
        self.assertEqual(app_passport.mask("westcoast"), "we••••••")
        self.assertEqual(app_passport.mask("ab"), "••")

    def test_summary_names_what_was_found(self):
        result, _complete = app_passport.scan([self.root], facts())
        nothing = app_passport.summary([Fact("x", ("X", "X"), ["zzz"], "z", state="not-found")])
        text = app_passport.summary(result)
        self.assertNotEqual(text, nothing)
        self.assertIn(result[1].title[1:], text)

    def test_machine_facts_have_masked_identifiers(self):
        for fact in app_passport.machine_facts():
            if fact.key in {"user", "host", "machine"}:
                self.assertNotIn(fact.values[0], fact.shown)


if __name__ == "__main__":
    unittest.main()
