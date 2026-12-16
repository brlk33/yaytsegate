"""Only the current section is lit: a pointer that crossed the others leaves nothing behind."""
import os
import unittest
import unittest.mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QElapsedTimer
from PySide6.QtWidgets import QApplication, QWidget

from ui import motion


class HoverTest(unittest.TestCase):
    def test_a_quick_pass_leaves_nothing(self):
        app = QApplication.instance() or QApplication([])
        widget = QWidget()
        hover = motion.Hover(widget)
        with unittest.mock.patch.object(motion, "enabled", return_value=True):
            hover.go(1.0)
            hover.go(0.0)
        clock = QElapsedTimer()
        clock.start()
        while clock.elapsed() < 400:
            app.processEvents()
        self.assertEqual(hover.amount, 0.0)


if __name__ == "__main__":
    unittest.main()
