"""Drive the real window through «Настроить» and «Усиленная защита» for the Windows Sandbox check
(tests/windows-sandbox/ui.ps1). Runs only with `--ui-check <folder> <phase>` and YG_UI_CHECK=1 in the environment, so a
stray argument does nothing. Writes <folder>/<phase>.json and <phase>.png and exits.

Phases: setup (VPN up: «Настроить»), check («Проверить снова»), home (only read Home), steel (turn enhanced protection on), off (turn it off), novpn (VPN stopped:
«Настроить» again). A phase whose name contains "denied" answers the Windows prompt with «Нет» (Windows Sandbox has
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

    def finish():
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
                if phase.startswith(("setup", "novpn")):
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
