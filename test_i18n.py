from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import i18n
import routing_rules


class TestLanguage(unittest.TestCase):
    def test_saved_language_changes_visible_validation_messages(self):
        with TemporaryDirectory() as folder, patch.object(i18n, "PREFERENCE", Path(folder) / "language.txt"):
            self.assertEqual(i18n.language(), "ru")
            with self.assertRaisesRegex(ValueError, "не должно быть пробелов"):
                routing_rules.website("invalid example.com")
            i18n.set_language("en")
            self.assertEqual(i18n.PREFERENCE.read_text(encoding="utf-8"), "en")
            with self.assertRaisesRegex(ValueError, "can't have spaces"):
                routing_rules.website("invalid example.com")
            i18n.set_language("ru")
            self.assertEqual(i18n.language(), "ru")


if __name__ == "__main__":
    unittest.main()
