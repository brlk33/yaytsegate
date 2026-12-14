"""The page that shows which time zone sites see.

Yaytsegate used to start a site's browser itself under a DevTools pipe to give it the VPN country's zone.
A browser driven that way looks automated to sites (GitHub and others can flag the account as a bot), and
every new start restored the previous tabs again. It is gone: the core sets the Windows clock to the VPN
country's zone instead (core/src/zone.rs), and links always open in the ordinary browser.
"""
import os
import subprocess

import gate

ZONE_FILE = gate.ENV / "vpn-zone.txt"      # written by old versions; removed on sight
RUNNING = gate.ENV / "zone-browsers.json"  # the same
CHECK = gate.ENV / "zone-check.html"
CHECK_PAGE = """<!doctype html><meta charset="utf-8"><title>Яйцегейт · часовой пояс</title>
<style>body{font:17px "Segoe UI Variable Text","Segoe UI",system-ui;background:#191919;color:#f1ede6;display:grid;
place-items:center;height:92vh;margin:0}main{max-width:520px;text-align:center}b{font-size:46px;display:block;
margin:8px 0 2px}.z{font-size:20px;color:#b9b2a7}</style>
<main><div>Сайты в этом браузере видят время</div><b id=t></b><div class=z id=z></div></main>
<script>
const tick = () => { t.textContent = new Date().toLocaleTimeString("ru-RU", {hour: "2-digit", minute: "2-digit"}); };
tick(); setInterval(tick, 1000);
z.textContent = Intl.DateTimeFormat().resolvedOptions().timeZone;
</script>"""


def remember_zone(_iana=""):
    """Kept for callers; clears what old versions left behind."""
    for leftover in (ZONE_FILE, RUNNING):
        try:
            leftover.unlink(missing_ok=True)
        except OSError:
            pass


def wanted():
    return None


def controlled(_pid):
    return False


def check():
    """Open the check page in the ordinary browser."""
    import link_router
    CHECK.write_text(CHECK_PAGE, encoding="utf-8")
    browser = link_router.fallback() or link_router.system_default()
    if browser:
        subprocess.Popen([browser, CHECK.as_uri()], close_fds=True)
    else:
        os.startfile(CHECK)
