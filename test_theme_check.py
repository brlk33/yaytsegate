"""Run in a separate Qt process so no user settings or active network tasks are involved."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class ThemeDuringCheck(unittest.TestCase):
    def test_sidebar_switch_preserves_running_check_and_russian_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, str(Path(__file__).resolve()), "--probe"],
                           env=dict(os.environ, LOCALAPPDATA=tmp, QT_QPA_PLATFORM="offscreen",
                                    YAYTSEGATE_THEME=""), timeout=60, check=True)


def probe():
    from types import SimpleNamespace
    import settings_app as s
    def fail(*error):
        import traceback
        traceback.print_exception(*error)
        os._exit(5)
    sys.excepthook = fail
    s.Snapshot.start = lambda self: None
    s.site_icons.installed_programs = lambda: []
    s.save_appearance(theme="light")
    s.set_language("ru")
    app = s.create_application()
    w = s.Window()
    w.show()
    pending = []
    s.run_task = lambda *a: pending.append(a)
    w.data = {"client": SimpleNamespace(family="v2rayn", info=SimpleNamespace(exe="stub"))}
    w.run_setup(True)
    w.data = {}
    for width, scale, theme in [(960, 1, "dark"), (570, 1.3, "light"), (820, 1.1, "dark")]:
        w.resize(width, 700 if width == 960 else 550)
        s.set_scale(scale)
        w.theme_button.click()
        for _ in range(8):
            app.processEvents()
        assert s.C["name"] == s.appearance()["theme"] == theme
        assert w.setup_busy and len(pending) == 1
        h = w.hero
        assert h.title.text() == "Проверяем…" and len(h.steps.rows) == 8
        assert h.steps.isVisible() and h.bar.value() == 40
        if width == 960:
            assert h.bar.y() < h.steps.y()
            assert h.steps.mapTo(w, h.steps.rect().bottomLeft()).y() < w.height() - 48
        for _, line in h.steps.rows:
            assert line.height() >= line.heightForWidth(line.width()), line.text()
    h.steps.show_steps([("Готово", "done")])
    assert all(line.isHidden() for _, line in h.steps.rows[1:])
    w.close()


if __name__ == "__main__":
    if "--probe" in sys.argv:
        probe()
    else:
        unittest.main()

