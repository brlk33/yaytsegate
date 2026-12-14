"""One result model for the network-privacy checks (leaks, DNS, LAN): honest states, no percentages.

A check is one of four states:
* FOUND     — the problem was seen: a test confirmed it, or the setting that causes it is on;
* POSSIBLE  — the setup allows it, but nothing was seen leaving (a potential leak, not a confirmed one);
* CLEAR     — checked, nothing found (true only for what was tested: `method` says what that was);
* UNCHECKED — could not be checked (`detail` says why). Never counted as "no problem".

`sent` names what an outside server received for this check ("" when nothing left the computer).
"""
from dataclasses import dataclass, field
import ipaddress

FOUND, POSSIBLE, CLEAR, UNCHECKED = "found", "possible", "clear", "unchecked"
STATES = (FOUND, POSSIBLE, CLEAR, UNCHECKED)
STATE_NAMES = {FOUND: ("Найдено", "Found"), POSSIBLE: ("Возможно", "Possible"),
               CLEAR: ("Не найдено", "Not found"), UNCHECKED: ("Не проверено", "Not checked")}


@dataclass
class Check:
    id: str                 # stable: "udp.stun", "dns.encryption", "lan.rdp"…
    group: str              # "sites", "apps", "udp", "dns", "proxy", "lan", "wifi"…
    state: str              # one of STATES
    title: str              # plain words, one line
    detail: str = ""        # what exactly was seen
    method: str = ""        # what was tested and how (the limit of the result)
    sent: str = ""          # what an outside server received, "" when nothing left the computer
    fix: str | None = None  # an action the window can offer, same names as leak_check ("guard", "strict"…)
    advice: str = ""        # the standard Windows way to fix it, when there is one
    data: dict = field(default_factory=dict)   # raw facts for the window (never full real addresses)

    def legacy(self):
        """(state, title, detail, fix) as leak_check rows: found→bad, possible/unchecked→warn, clear→ok."""
        state = {FOUND: "bad", POSSIBLE: "warn", UNCHECKED: "warn", CLEAR: "ok"}[self.state]
        return state, self.title, self.detail, self.fix


def worst(checks):
    """The most serious state among checks; UNCHECKED ranks above CLEAR so that a gap is never 'all clear'."""
    order = {FOUND: 0, POSSIBLE: 1, UNCHECKED: 2, CLEAR: 3}
    return min((check.state for check in checks), key=order.__getitem__, default=UNCHECKED)


def counts(checks):
    found = {state: 0 for state in STATES}
    for check in checks:
        found[check.state] += 1
    return found


def mask(address):
    """185.12.33.4 -> 185.12.*.*; an IPv6 keeps its first two groups. Real addresses are never shown whole."""
    try:
        parsed = ipaddress.ip_address(str(address).strip().strip("[]").split("%")[0])
    except ValueError:
        return ""
    if parsed.version == 4:
        return ".".join(str(parsed).split(".")[:2] + ["*", "*"])
    return ":".join(parsed.exploded.split(":")[:2]) + ":…"


def is_local(address):
    try:
        parsed = ipaddress.ip_address(str(address).strip().strip("[]").split("%")[0])
    except ValueError:
        return False
    return parsed.is_private or parsed.is_loopback or parsed.is_link_local or parsed.is_unspecified
