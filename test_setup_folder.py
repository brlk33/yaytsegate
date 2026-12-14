"""The installer always makes its own folder inside the chosen one and keeps an existing install's folder."""
import unittest
from pathlib import Path

import product
import setup_launcher as setup


class Folder(unittest.TestCase):
    def test_own_folder_inside_the_chosen_one(self):
        self.assertEqual(setup.installation_folder(r"D:\Programs"), Path(r"D:\Programs") / product.NAME)
        self.assertEqual(setup.installation_folder(r'"D:\Programs"'), Path(r"D:\Programs") / product.NAME)

    def test_not_twice(self):
        self.assertEqual(setup.installation_folder(r"D:\Programs\Яйцегейт"), Path(r"D:\Programs\Яйцегейт"))
        self.assertEqual(setup.installation_folder(r"D:\Programs\Yaytsegate"), Path(r"D:\Programs\Yaytsegate"))

    def test_drive_root_gets_a_folder(self):
        self.assertEqual(setup.installation_folder("D:\\"), Path("D:\\") / product.NAME)

    def test_relative_refused(self):
        with self.assertRaises(ValueError):
            setup.installation_folder("Programs")


if __name__ == "__main__":
    unittest.main()
