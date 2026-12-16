"""Drive the real window through «Настроить» and «Kill switch для сайтов» for the Windows Sandbox check
(tests/windows-sandbox/ui.ps1). Runs only with `--ui-check <folder> <phase>` and YG_UI_CHECK=1 in the environment, so a
stray argument does nothing. Writes <folder>/<phase>.json and <phase>.png and exits.

Phases: setup (VPN up: «Настроить»), check («Проверить снова»), home (only read Home), steel (turn the kill switch for sites on), off (turn it off), novpn (VPN stopped:
«Настроить» again), unticked («Настроить» without TUN, the v2rayN start and Brave), kill-all / kill-apps / kill-off (the
kill switch; kill-apps takes YG_UI_APP2), place (a place of the person's own), place-off, tabs (the sections one
after another for 75 s with a check running). "stalls" in the result: every moment the window was silent. A phase whose name contains "denied" answers the Windows prompt with «Нет» (Windows Sandbox has
no UAC, so the refusal is put in at the prompt itself: firewall.elevated raises what Windows returns)."""
import json
import time
from pathlib import Path

from PySide6.QtCore import QTimer


def run(app, folder, phase):
    import privacy_guard
    import settings_app
    import strict_gate
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    privacy_guard.update(guide_done=True)
    import os
    import routing_rules
    if phase.startswith("setup") and os.environ.get("YG_UI_APP") and not routing_rules.load():
        # a site and an app on the list, as a person would add them in «Сайты и приложения»
        routing_rules.save([routing_rules.make_rule("site", "", "example.com"),
                            routing_rules.make_rule("app", "Other", os.environ["YG_UI_APP"])])
    settings_app.confirm = lambda *args, **kwargs: True     # the turn-off question
    import firewall
    prompts = []
    real_elevated = firewall.elevated
    if "denied" in phase:
        def refuse(code, stage):
            prompts.append(stage)
            raise OSError(f"{stage}: The operation was canceled by the user.")
        firewall.elevated = refuse
    else:
        def counted(code, stage):   # every Windows prompt is counted
            prompts.append(stage)
            return real_elevated(code, stage)
        firewall.elevated = counted
    if "fault-" in phase:   # a stage of the v2rayN setup that fails on purpose (v2rayn_setup.fault_stage)
        os.environ["YG_FAULT"] = phase.split("fault-", 1)[1].split("-")[0]
    window = settings_app.Window()
    window.resize(1100, 760)
    window.show()
    started = time.monotonic()
    result = {"phase": phase, "events": [], "prompts": prompts}
    state = {"step": "wait-data"}

    def note(text):
        result["events"].append(f"{time.monotonic() - started:6.1f}s {text}")

    def snapshot_ready():
        return bool(window.data) and "client" in window.data

    beat = {"at": time.monotonic(), "own": False}
    stalls = result["stalls"] = []

    def heart():
        beat["at"] = time.monotonic()

    pulse = QTimer(window)
    pulse.timeout.connect(heart)
    pulse.start(20)

    def watch_stalls():
        """The window must answer all the time: where the main thread is whenever it is silent for 250 ms."""
        import sys
        import threading
        import traceback
        main = threading.main_thread().ident
        while not state.get("closed"):
            silent = time.monotonic() - beat["at"]
            if silent > .25 and not beat["own"]:
                at = beat["at"]
                frame = sys._current_frames().get(main)
                where = [f"{Path(item.filename).name}:{item.lineno} {item.name}"
                         for item in traceback.extract_stack(frame)][-7:] if frame else []
                while beat["at"] == at and not beat["own"] and not state.get("closed"):
                    time.sleep(.02)
                stalls.append({"ms": round((time.monotonic() - at) * 1000), "at": round(at - started, 1),
                               "where": where})
            time.sleep(.03)
    import threading as _threading
    _threading.Thread(target=watch_stalls, daemon=True).start()

    def finish():
        beat["own"] = True      # what follows reads the firewall and the network here, only for the report
        state["closed"] = True
        window.setWindowTitle("ui-check: report")
        check, steel = window.home_memory()
        data = window.data or {}
        client = data.get("client")
        result.update({
            "client": getattr(client, "name", None), "running": bool(client and client.running),
            "installed": data.get("installed"), "strict": strict_gate.settings().get("enabled"),
            "firewall": data.get("firewall"), "home_check": check, "steel_check": steel,
            "egg": window.hero.egg.state, "hero_title": window.hero.title.text(), "hero_text": window.hero.text.text(),
            "mini": window.sidebar.status.findChildren(type(window.hero.title))[0].text()
            if window.sidebar.status.findChildren(type(window.hero.title)) else "",
            "steel_switch": window.home_steel.isChecked(), "seconds": round(time.monotonic() - started, 1)})
        try:
            import firewall
            result["firewall_now"] = {"wanted": firewall.wanted(), "current": firewall.current(),
                                      "in_sync": firewall.in_sync(), "helper": firewall.helper_state()}
        except Exception as error:   # the report says what broke instead of stopping
            result["firewall_now"] = repr(error)
        try:
            import firewall
            import geo_spoof
            result["kill"] = {"mode": strict_gate.kill_mode(), "status": firewall.kill_status(),
                              "apps": [item["name"] for item in strict_gate.kill_apps()]}
            result["place"] = {"mode": geo_spoof.settings().get("mode"), "point": bool(geo_spoof.point()),
                               "firefox": sorted(geo_spoof.firefox_prefs())}
        except Exception as error:
            result["kill"] = repr(error)
        try:
            import leak_check
            import updates
            port = updates.vpn_port()
            result["exit_info"] = {"port": port, "answer": sorted(leak_check.exit_info(port)) if port else None}
        except Exception as error:   # the full reason, for the test only
            result["exit_info"] = {"port": locals().get("port"), "error": repr(error)}
        try:   # v2rayN after «Настроить»: states only, no server names, addresses or ids
            import v2rayn_setup
            exe = getattr(getattr(client, "info", None), "exe", None)
            saved = v2rayn_setup.load()
            result["vpn"] = {"version": v2rayn_setup.file_version(exe) if exe else "",
                             "configured": bool(exe) and v2rayn_setup.configured(exe),
                             "task": v2rayn_setup.task_state(), "tun_up": v2rayn_setup.tun_up(),
                             "settings": {key: v2rayn_setup.value(v2rayn_setup.read_settings(exe.parent), *key.split("."))
                                          for key in ("TunModeItem.EnableTun", "UiItem.AutoHideStartup",
                                                      "GuiItem.AutoRun")} if exe else {},
                             "server_remembered": bool(saved.get("server")),
                             "status": {key: value for key, value in (v2rayn_setup.status(exe) or {}).items()
                                        if key in ("running", "tun", "mark")} if exe else None,
                             "problem": ((v2rayn_setup.status(exe) or {}).get("problem") or [None])[0] if exe else None}
        except Exception as error:
            result["vpn"] = repr(error)
        window.grab().save(str(folder / f"{phase}.png"))
        (folder / f"{phase}.json").write_text(json.dumps(result, ensure_ascii=False, indent=1, default=str),
                                              encoding="utf-8")
        window.close()          # stops the snapshot thread and the privacy center, like closing the window
        QTimer.singleShot(1500, lambda: app.exit(0))

    def start_work():
        """What the kill switch and location cards do on a click, in a thread like there."""
        if phase.startswith("unticked"):
            window.run_setup(chosen={"autostart", "firewall", "check"})
            state["step"] = "setup"
            return

        def work():
            import firewall
            import geo_spoof
            at = time.monotonic()
            try:
                if phase.startswith("kill-"):
                    app2 = os.environ.get("YG_UI_APP2")
                    apps = [{"name": "Plain", "exe": app2}] if phase.startswith("kill-apps") and app2 else None
                    note("kill: " + str(firewall.set_kill(phase.split("-")[1], apps)))
                elif phase.startswith("place-off"):
                    geo_spoof.choose("off")
                else:
                    geo_spoof.choose("own", ("Berlin", 52.52, 13.405))
            except Exception as error:
                note("error: " + repr(error))
            note(f"took {time.monotonic() - at:.1f}s")
            state["done"] = True
        import threading
        threading.Thread(target=work, daemon=True).start()

    def tick():
        elapsed = time.monotonic() - started
        if elapsed > 240:
            note("timeout in " + state["step"])
            finish()
            return
        if state["step"] == "wait-data":
            if snapshot_ready() and elapsed > 3:
                note(f"data: client={getattr(window.data.get('client'), 'name', None)}")
                window.snapshot.refresh()
                if phase.startswith("tabs"):
                    state["step"], state["page"], state["until"] = "tabs", 0, elapsed + 75
                elif phase.startswith(("kill-", "place", "unticked")):
                    state["step"] = "work"
                    start_work()
                elif phase.startswith(("setup", "novpn")):
                    window.run_setup()
                    state["step"] = "setup"
                elif phase.startswith("check"):   # «Проверить снова»: no prompt, no restart
                    window.run_setup(check_only=True)
                    state["step"] = "setup"
                elif phase.startswith("recover"):   # «Вернуть как было»: the helper, then a check without a prompt
                    window.recover_vpn()
                    state["step"], state["until"] = "settle", elapsed + 60
                elif phase.startswith("home"):    # what Home says now, without pressing anything
                    state["step"], state["until"] = "settle", elapsed + 4
                elif phase.startswith("steel"):
                    window.set_steel(True)
                    state["step"] = "steel"
                elif phase == "off":
                    window.set_steel(False)
                    state["step"] = "settle"
                    state["until"] = elapsed + 4
                note("started " + state["step"])
        elif state["step"] == "tabs":       # a person clicking through the sections while everything runs
            pages = [item if isinstance(item, str) else item[0] for group in settings_app.NAV for item in group]
            window.select_page(pages[state["page"] % len(pages)])
            state["page"] += 1
            if state["page"] == 5:
                window.run_setup(check_only=True)
            if elapsed > state["until"]:
                note(f"{state['page']} sections opened")
                finish()
                return
        elif state["step"] == "work":
            if state.get("done"):
                note("work done")
                window.snapshot.refresh()
                state["step"], state["until"] = "settle", elapsed + 4
        elif state["step"] == "setup":
            if not getattr(window, "setup_busy", False):
                note("setup done")
                window.snapshot.refresh()
                state["step"], state["until"] = "settle", elapsed + 4
        elif state["step"] == "steel":
            if not getattr(window, "steel_busy", False):
                note("steel done")
                window.snapshot.refresh()
                state["step"], state["until"] = "settle", elapsed + 4
        elif state["step"] == "settle" and elapsed > state["until"]:
            finish()
            return
        QTimer.singleShot(250, tick)

    QTimer.singleShot(500, tick)
    return app.exec()
