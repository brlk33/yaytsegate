"""Practical checks of app_monitor with a real controlled test program (temporary folders only)."""
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
import uuid
import winreg

import psutil

import app_cleanup
import app_monitor

SCRIPT = textwrap.dedent('''
    import ctypes, os, socket, subprocess, sys, time
    data, port = sys.argv[1], int(sys.argv[2])
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(6)"])
    time.sleep(1.5)
    with open(os.path.join(data, "settings.json"), "w") as f: f.write("{}")
    os.makedirs(os.path.join(data, "Cache"), exist_ok=True)
    with open(os.path.join(data, "Cache", "blob"), "wb") as f: f.write(b"x" * 10)
    hidden = os.path.join(data, "hidden.dat")
    with open(hidden, "w") as f: f.write("h")
    ctypes.windll.kernel32.SetFileAttributesW(hidden, 2)
    os.rename(os.path.join(data, "settings.json"), os.path.join(data, "settings.old.json"))
    os.remove(os.path.join(data, "Cache", "blob"))
    held = open(os.path.join(data, "held.log"), "w")
    tcp = socket.create_connection(("127.0.0.1", port))
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind(("127.0.0.1", 0))
    time.sleep(5)
    held.close(); tcp.close(); udp.close(); child.wait()
''')


class MonitorTests(unittest.TestCase):
    def test_real_program_files_children_network(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            data = root / "FakeApp"
            data.mkdir()
            script = root / "fakeapp.py"
            script.write_text(SCRIPT, encoding="utf-8")
            server = socket.create_server(("127.0.0.1", 0))
            accepted = []
            def accept_test_client():
                try:
                    accepted.append(server.accept())
                except OSError:
                    pass  # the test closed its listener before the child could connect

            accepting = threading.Thread(target=accept_test_client, daemon=True)
            accepting.start()
            process = subprocess.Popen([sys.executable, str(script), str(data), str(server.getsockname()[1])])
            group = app_cleanup.Group("FakeApp", folders=[data])
            monitor = app_monitor.Monitor(group, roots=lambda: [psutil.Process(process.pid)] if process.poll() is None
                                          else [], watch_system=False)
            try:
                deadline = time.time() + 6
                while time.time() < deadline:
                    monitor.sample()
                    time.sleep(.5)
                process.wait(timeout=15)
                time.sleep(.5)
                monitor.sample()
            finally:
                monitor.close()
                server.close()
                accepting.join(timeout=2)
                for connection, _ in accepted:
                    connection.close()
                if process.poll() is None:
                    process.kill()
            events = list(monitor.events)
            kinds = {(event.kind, event.operation) for event in events}
            self.assertIn(("process", "started"), kinds)
            self.assertIn(("process", "ended"), kinds)
            # the venv launcher starts the real interpreter as a child, which starts its own child
            started = {event.pid for event in events if event.kind == "process" and event.operation == "started"}
            self.assertGreaterEqual(len(started), 2, "child processes seen")
            files = {(Path(event.target).name, event.operation) for event in events if event.kind == "file"}
            for expected in (("settings.json", "created"), ("Cache", "folder"), ("hidden.dat", "created"),
                             ("settings.json", "renamed_from"), ("settings.old.json", "renamed_to"),
                             ("blob", "deleted")):
                self.assertIn(expected, files)
            self.assertTrue(any(event.kind == "open" and event.target.endswith("held.log") and event.pid in started
                                for event in events), "open file with PID")
            tcp = [endpoint for endpoint in monitor.endpoints.values() if endpoint.protocol == "TCP"]
            self.assertTrue(any(endpoint.address == "127.0.0.1" and endpoint.kind == "local" for endpoint in tcp))
            self.assertTrue(any(endpoint.protocol == "UDP" for endpoint in monitor.endpoints.values()))
            self.assertTrue(monitor.report())
            exported = root / "report.json"
            monitor.export(exported)
            self.assertIn("events", exported.read_text(encoding="utf-8"))
            for thread in monitor.threads:
                thread.join(timeout=3)
                self.assertFalse(thread.is_alive(), "watchers stop")

    def test_registry_change_in_own_test_key(self):
        name = "ProbeKey" + uuid.uuid4().hex[:8]
        path = "Software\\" + name
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, path) as key:
            winreg.SetValueEx(key, "Mode", 0, winreg.REG_SZ, "a")
        try:
            group = app_cleanup.Group(name)
            with tempfile.TemporaryDirectory() as folder:
                monitor = app_monitor.Monitor(group, roots=lambda: [], folders=[folder], watch_system=False)
                try:
                    self.assertEqual(monitor.registry_paths, [path])
                    time.sleep(.3)
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as key:
                        winreg.SetValueEx(key, "Mode", 0, winreg.REG_SZ, "b")
                        winreg.SetValueEx(key, "Added", 0, winreg.REG_DWORD, 1)
                    deadline = time.time() + 5
                    while time.time() < deadline and len([e for e in monitor.events if e.kind == "registry"]) < 2:
                        time.sleep(.1)
                    before = app_monitor.snapshot(group)
                    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, path + "\\Sub") as key:
                        winreg.SetValueEx(key, "Deep", 0, winreg.REG_SZ, "x")
                    after = app_monitor.snapshot(group)
                finally:
                    monitor.close()
            operations = {(event.operation, event.target.rsplit("\\", 1)[-1]) for event in monitor.events
                          if event.kind == "registry"}
            self.assertIn(("changed", "Mode"), operations)
            self.assertIn(("created", "Added"), operations)
            added, _removed, _changed = app_monitor.compare(before, after)["registry"]
            self.assertTrue(any(item.endswith("Sub\\Deep") for item in added))
        finally:
            for sub in (path + "\\Sub", path):
                try:
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
                except OSError:
                    pass

    def test_purpose_never_claims_more_than_known(self):
        self.assertEqual(app_monitor.purpose("", "93.184.216.34"), "unknown")
        self.assertEqual(app_monitor.purpose("api.example.org", "93.184.216.34"), "unknown")
        self.assertEqual(app_monitor.purpose("telemetry.example.org", "93.184.216.34"), "named")
        self.assertEqual(app_monitor.purpose("www.google-analytics.com", "142.250.0.1"), "listed")
        self.assertEqual(app_monitor.purpose("", "192.168.1.5"), "local")
        self.assertEqual(app_monitor.company("a.b.example.co.uk"), "example.co.uk")


if __name__ == "__main__":
    unittest.main()


class NetworkErrorTests(unittest.TestCase):
    def test_a_refused_query_is_reported_not_taken_for_no_connections(self):
        from unittest import mock
        import psutil
        import app_monitor

        class Broken:
            def net_connections(self, kind):
                raise RuntimeError("GetExtendedUdpTable failed")
        errors = []
        with mock.patch("gate.tcp_table", side_effect=OSError("no table")), \
                mock.patch.object(psutil, "Process", lambda pid: Broken()):
            found = app_monitor.connections_of({4242}, errors)
        self.assertEqual(found, [])
        self.assertEqual({source for source, _text in errors}, {"tcp", 4242})
