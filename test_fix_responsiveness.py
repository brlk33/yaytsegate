"""Regression checks for UI stalls, helper replies and passive browser requests."""
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock
import os

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
from PySide6.QtWidgets import QApplication, QWidget
import settings_app as app
import firewall
import integration
import policy_sync as ps

qt = QApplication.instance() or app.create_application()


class FontEngine(unittest.TestCase):
    def test_windows_only_and_no_platform_overrides(self):
        with mock.patch.object(app.sys, "platform", "win32"), mock.patch.dict(os.environ):
            os.environ.pop("QT_QPA_PLATFORM", None)
            self.assertEqual(app._window_args(), app.sys.argv[:1] + ["-platform", "windows:fontengine=gdi"])
            self.assertNotIn("QT_QPA_PLATFORM", os.environ)
            for value in ("offscreen", "windows:fontengine=directwrite"):
                os.environ["QT_QPA_PLATFORM"] = value
                self.assertEqual(app._window_args(), app.sys.argv[:1])
            del os.environ["QT_QPA_PLATFORM"]
            with mock.patch.object(app.sys, "platform", "darwin"):
                self.assertEqual(app._window_args(), app.sys.argv[:1])


class Mailbox(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        for key in ('OPS', 'RESULT'):
            patch = mock.patch.object(ps, key, Path(temp.name) / key)
            patch.start()
            self.addCleanup(patch.stop)
        self.ops = [{'p': 'Test', 'n': 'Test', 't': 'String', 'v': 'test'}]

    def test_the_hidden_console_is_the_task_action_and_fits(self):
        program, args = firewall.launch(firewall.sync_script(), direct=True)
        self.assertEqual(program, str(integration.PS))
        self.assertIn('-WindowStyle Hidden', args)
        self.assertLess(len(args) + len(program) + 3, 32000)
        self.assertIn(integration.literal(program), firewall.helper_install_code('test'))

    def test_old_reply_is_not_success_and_pending_is_cleared(self):
        def start(*args, **kw):
            ps.RESULT.write_text('old ok 1')
        with mock.patch.object(firewall, 'helper_state', return_value='ok'), \
                mock.patch.object(integration, 'ps', start), \
                mock.patch.object(ps.time, 'monotonic', side_effect=[1, 15]), self.assertRaises(OSError):
            ps.apply(self.ops)
        self.assertFalse(ps.OPS.exists())

    def test_matching_response_must_pass_readback(self):
        def start(*args, **kw):
            import json
            token = json.loads(ps.OPS.read_text())[0]['request']
            ps.RESULT.write_text(token + ' ok 1')
        with mock.patch.object(firewall, 'helper_state', return_value='ok'), \
                mock.patch.object(integration, 'ps', start), mock.patch.object(ps, 'difference') as diff:
            diff.return_value = self.ops
            with self.assertRaises(OSError):
                ps.apply(self.ops)
            diff.return_value = []
            self.assertEqual(ps.apply(self.ops), 1)
        self.assertFalse(ps.OPS.exists())

    def test_no_new_request_without_permission(self):
        with mock.patch.object(firewall, 'helper_state', return_value='old'), \
                mock.patch.object(firewall, 'install_helper') as install, self.assertRaises(OSError):
            ps.apply(self.ops, allow_prompt=False)
        install.assert_not_called()
        self.assertFalse(ps.OPS.exists())

    def test_concurrent_mirror_writers_wait_their_turn(self):
        entered = threading.Event()
        def second():
            with ps.exclusive():
                entered.set()
        with ps.exclusive():
            thread = threading.Thread(target=second)
            thread.start()
            self.assertFalse(entered.wait(.2))
        thread.join(3)
        self.assertTrue(entered.is_set())


class Fixes(QWidget):
    show_leaks = app.Window.show_leaks
    leak_progress = app.Window.leak_progress

    def __init__(self):
        super().__init__()
        self.data = {}
        self.guard_toggle = mock.Mock()
        self.footer = mock.Mock()
        self.check_leaks = mock.Mock()


class FixFlow(unittest.TestCase):
    def test_repeated_fixes_use_one_worker_and_recheck_after_result(self):
        import clock
        import privacy_guard
        for fail in (True, False):
            with self.subTest(fail=fail):
                win = Fixes()
                win.show()
                threads = []
                def apply(on):
                    threads.append(threading.current_thread())
                    time.sleep(.15)
                    if fail:
                        raise OSError('helper did not answer')
                with mock.patch.object(app, 'show_dialog', return_value='fix'), \
                        mock.patch.object(clock, 'changed', return_value=False), \
                        mock.patch.object(privacy_guard, 'set_guard', side_effect=apply), \
                        mock.patch.object(privacy_guard, 'guard_status', return_value={'Brave':True}), \
                        mock.patch.object(app, 'alert') as alert:
                    win.show_leaks([('warn', 'a', '', 'guard'), ('warn', 'b', '', 'guard')])
                    self.assertTrue(win.fix_running)
                    self.assertTrue(win.findChild(QWidget,'leakProgress').isVisible())
                    win.check_leaks.assert_not_called()
                    until = time.monotonic() + 4
                    while not win.check_leaks.called and time.monotonic() < until:
                        qt.processEvents()
                        time.sleep(.005)
                    self.assertEqual(len(threads), 1)
                    self.assertIsNot(threads[0], threading.main_thread())
                    self.assertEqual(alert.called, fail)
                    win.check_leaks.assert_called_once()
                    self.assertEqual(bool(win.check_leaks.call_args.kwargs['rechecked']), not fail)
                    self.assertFalse(win.fix_running)
                    self.assertEqual(win.guard_toggle.setChecked.called, not fail)
                win.close()

    def test_cached_render_never_queries_processes(self):
        class Client:
            @property
            def running(self):
                raise AssertionError("A widget must not enumerate Windows processes")
        for running in (True, False):
            self.assertIs(app.display_running({'client':Client(), 'client_running':running}), running)

