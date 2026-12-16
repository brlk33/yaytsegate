"""A made-up place for sites that ask where you are: the city of the VPN server or a point of your own.

Without it a browser asks Windows or looks at the Wi-Fi around and tells the real place, VPN or not.

* Firefox reads the place from its own setting (geo.provider.network.url), written as a policy by the helper.
* Chromium browsers (Brave, Chrome, Edge…) have no such setting. A small extension of ours answers the page instead.
  Only the person can add it: chrome://extensions → Developer mode → Load unpacked. Yaytsegate keeps its files up to
  date; the extension looks at them every half a minute and reloads itself when the place changes.

The real place stays closed by the browser policy all the time, so if the extension is switched off a site gets a
refusal, not the truth. Nothing here sends anything anywhere except the one lookup of the server's city.
"""
import base64
import hashlib
import json
import math
import re
import time

import gate
from i18n import tr

FOLDER = gate.ENV / "place-extension"
MODES = ("off", "vpn", "own")
REFRESH = 30 * 60
# The public key fixes the extension's id, so Yaytsegate can tell whether a browser has it.
KEY = ("MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArDaQ43p8PBJbpM7LqueS1PmgBQnueVuoIIKP/u1iwAmzEtqIob/2"
       "dYx5I71DrCdAqrFuDkizuNbYBHidXiBUDlJPWBqdq+g59YI1ktOEp49puzbkkM0dWd+cKPzOR2Ws6TlnTd9Lntf5SrDAUDZT"
       "fkAUTAh7OYMMZ+ovUeXbH6lLcsW7ss1IMKXmN2nGaXc2vs+hAQ0ExtZlh9NBSnU9Txza80BZ9OYVviO+OM2K8ShclnFNbDzb"
       "7fAsaxqgyRQ5OCqvJQDZMK8GHu/jgea1mEVdT6giSBLPkEGfJzZqdyOi+pjCNYdlcbVZO5qu96IoubWJXQGyZpy8Nl230tX1"
       "XQIDAQAB")
EXTENSION_ID = "".join(chr(ord("a") + int(c, 16)) for c in hashlib.sha256(base64.b64decode(KEY)).hexdigest()[:32])
NETWORK, WINDOWS = "geo.provider.network.url", "geo.provider.ms-windows-location"
CITIES = {
    "Амстердам": (52.3728, 4.8936), "Берлин": (52.5170, 13.3889), "Варшава": (52.2319, 21.0067),
    "Вена": (48.2084, 16.3725), "Вильнюс": (54.6870, 25.2829), "Дубай": (25.2653, 55.2925),
    "Ереван": (40.1777, 44.5126), "Лондон": (51.5074, -0.1278), "Лос-Анджелес": (34.0537, -118.2428),
    "Мадрид": (40.4167, -3.7036), "Нью-Йорк": (40.7127, -74.0060), "Париж": (48.8589, 2.3200),
    "Прага": (50.0875, 14.4213), "Рига": (56.9494, 24.1052), "Рим": (41.8933, 12.4829),
    "Сингапур": (1.2900, 103.8520), "Стамбул": (41.0064, 28.9759), "Стокгольм": (59.3251, 18.0711),
    "Таллин": (59.4372, 24.7454), "Тбилиси": (41.6934, 44.8015), "Токио": (35.6769, 139.7639),
    "Франкфурт": (50.1106, 8.6821), "Хельсинки": (60.1675, 24.9427), "Цюрих": (47.3744, 8.5410),
}

PAGE = r"""(() => {
  const place = @@PLACE@@;
  if (!place || !navigator.geolocation) return;
  const own = new WeakMap();
  const coords = () => {
    const made = Object.create(GeolocationCoordinates.prototype);
    own.set(made, {latitude: place.lat, longitude: place.lon, accuracy: place.accuracy, altitude: null,
                   altitudeAccuracy: null, heading: null, speed: null});
    return made;
  };
  const position = () => {
    const made = Object.create(GeolocationPosition.prototype);
    own.set(made, {coords: coords(), timestamp: Date.now()});
    return made;
  };
  for (const type of [GeolocationCoordinates, GeolocationPosition]) {
    for (const [name, field] of Object.entries(Object.getOwnPropertyDescriptors(type.prototype))) {
      if (!field.get) continue;
      field.get = new Proxy(field.get, {apply: (real, self, args) =>
        own.has(self) && name in own.get(self) ? own.get(self)[name] : Reflect.apply(real, self, args)});
      Object.defineProperty(type.prototype, name, field);
    }
    const json = type.prototype.toJSON;
    if (json) type.prototype.toJSON = new Proxy(json, {apply: (real, self, args) => {
      if (!own.has(self)) return Reflect.apply(real, self, args);
      const copy = {...own.get(self)};
      if (copy.coords) copy.coords = copy.coords.toJSON();
      return copy;
    }});
  }
  let last = 0;
  const watches = new Map();
  const api = Geolocation.prototype;
  const answer = done => setTimeout(() => done(position()), 120 + Math.random() * 300);
  api.getCurrentPosition = new Proxy(api.getCurrentPosition, {apply: (real, self, args) =>
    typeof args[0] === "function" ? void answer(args[0]) : Reflect.apply(real, self, args)});
  api.watchPosition = new Proxy(api.watchPosition, {apply: (real, self, args) => {
    if (typeof args[0] !== "function") return Reflect.apply(real, self, args);
    const id = ++last;
    watches.set(id, answer(value => watches.has(id) && args[0](value)));
    return id;
  }});
  api.clearWatch = new Proxy(api.clearWatch, {apply: (real, self, args) => {
    clearTimeout(watches.get(args[0]));
    watches.delete(args[0]);
  }});
  const state = Object.getOwnPropertyDescriptor(PermissionStatus.prototype, "state");
  const asked = new WeakSet();
  Permissions.prototype.query = new Proxy(Permissions.prototype.query, {apply: async (real, self, args) => {
    const result = await Reflect.apply(real, self, args);
    if (args[0] && args[0].name === "geolocation") asked.add(result);
    return result;
  }});
  state.get = new Proxy(state.get, {apply: (real, self, args) =>
    asked.has(self) ? "granted" : Reflect.apply(real, self, args)});
  Object.defineProperty(PermissionStatus.prototype, "state", state);
})();
"""
WORKER = """// Yaytsegate rewrites these files when the place changes; a newer version on disk means: load it.
const look = async () => {
  try {
    const fresh = await (await fetch(chrome.runtime.getURL("manifest.json"), {cache: "no-store"})).json();
    if (fresh.version !== chrome.runtime.getManifest().version) chrome.runtime.reload();
  } catch (error) { /* the files are being written: next time */ }
};
chrome.alarms.create("look", {periodInMinutes: 0.5});
chrome.alarms.onAlarm.addListener(look);
chrome.runtime.onStartup.addListener(look);
"""


def settings():
    """{"mode": off|vpn|own, "lat", "lon", "name", "at", "server"}"""
    import privacy_guard
    data = privacy_guard.settings().get("place")
    data = dict(data) if isinstance(data, dict) else {}
    if data.get("mode") not in MODES:
        data["mode"] = "off"
    return data


def point(data=None):
    """(lat, lon) that sites get, or None while the real place is simply closed."""
    data = data or settings()
    lat, lon = data.get("lat"), data.get("lon")
    return (lat, lon) if data["mode"] != "off" and valid(lat, lon) else None


def valid(lat, lon):
    return all(isinstance(x, (int, float)) and math.isfinite(x) for x in (lat, lon)) and abs(lat) <= 90 and abs(lon) <= 180


def near(lat, lon):
    """A point within about 2 km: every user of a city's exact centre would look alike. The same city always gives
    the same point on this computer."""
    import privacy_guard
    salt = privacy_guard.settings().get("place_salt")
    if not isinstance(salt, str) or len(salt) < 16:
        import secrets
        salt = secrets.token_hex(16)
        privacy_guard.update(place_salt=salt)
    raw = hashlib.sha256(f"{salt}|{lat:.4f}|{lon:.4f}".encode()).digest()
    angle, far = raw[0] / 256 * math.tau, .3 + raw[1] / 256 * 1.7
    north = far * math.cos(angle) / 111.2
    east = far * math.sin(angle) / (111.2 * max(.05, math.cos(math.radians(lat))))
    return round(max(-90, min(90, lat + north)), 6), round((lon + east + 180) % 360 - 180, 6)


def parse(text):
    """"Берлин" or "52.52, 13.405" → (name, lat, lon); None when it is neither."""
    text = text.strip()
    for name, (lat, lon) in CITIES.items():
        if text.casefold() == name.casefold():
            return (name, *near(lat, lon))
    found = re.fullmatch(r"\s*(-?\d{1,3}(?:[.,]\d+)?)\s*[,;\s]\s*(-?\d{1,3}(?:[.,]\d+)?)\s*", text)
    if not found:
        return None
    lat, lon = (float(part.replace(",", ".")) for part in found.groups())
    return (f"{lat:g}, {lon:g}", lat, lon) if valid(lat, lon) else None


# ------------------------------------------------------------------ Firefox


def firefox_prefs(data=None):
    where = point(data)
    if where is None:
        return {}
    answer = json.dumps({"location": {"lat": where[0], "lng": where[1]}, "accuracy": 900}, separators=(",", ":"))
    return {NETWORK: "data:application/json," + answer, WINDOWS: False}


# ------------------------------------------------------------------ the extension


def write_extension(data=None):
    """The extension's files for the current place. Returns True when they changed."""
    where = point(data)
    place = {"lat": where[0], "lon": where[1], "accuracy": 900} if where else None
    page = PAGE.replace("@@PLACE@@", json.dumps(place))
    stamp = hashlib.sha256((page + WORKER).encode()).digest()
    version = "1.%d.%d" % (int.from_bytes(stamp[:2], "big"), int.from_bytes(stamp[2:4], "big"))
    manifest = {
        "manifest_version": 3, "name": tr("Яйцегейт: местоположение", "Yaytsegate: location"), "version": version,
        "description": tr("Сайты видят место, которое выбрано в Яйцегейте.", "Sites see the place chosen in Yaytsegate."),
        "key": KEY, "permissions": ["alarms"], "background": {"service_worker": "worker.js"},
        "content_scripts": [{"matches": ["<all_urls>"], "js": ["place.js"], "run_at": "document_start",
                             "world": "MAIN", "all_frames": True, "match_origin_as_fallback": True}]}
    wanted = {"place.js": page, "worker.js": WORKER,
              "manifest.json": json.dumps(manifest, ensure_ascii=False, indent=1)}    # last: it tells of the change
    FOLDER.mkdir(parents=True, exist_ok=True)
    changed = False
    for name, text in wanted.items():
        path = FOLDER / name
        try:
            if path.read_text(encoding="utf-8") == text:
                continue
        except (OSError, UnicodeError):
            pass
        spare = path.with_suffix(".tmp")
        spare.write_text(text, encoding="utf-8")
        spare.replace(path)
        changed = True
    return changed


def browsers_with_it(roots=None):
    """Names of the Chromium browsers where the extension is added and on."""
    import os
    from pathlib import Path
    local = Path(os.environ.get("LOCALAPPDATA", ""))
    roots = roots or {"Brave": local / "BraveSoftware/Brave-Browser/User Data", "Chrome": local / "Google/Chrome/User Data",
                      "Edge": local / "Microsoft/Edge/User Data", "Vivaldi": local / "Vivaldi/User Data"}
    found = []
    for name, root in roots.items():
        try:
            profiles = [item for item in root.iterdir() if item.name == "Default" or item.name.startswith("Profile ")]
        except OSError:
            continue
        for path in (profile / file for profile in profiles for file in ("Secure Preferences", "Preferences")):
            try:
                entry = json.loads(path.read_text(encoding="utf-8"))["extensions"]["settings"][EXTENSION_ID]
            except (OSError, ValueError, KeyError, TypeError):
                continue
            if isinstance(entry, dict) and entry.get("state", 1) == 1 and not entry.get("disable_reasons"):
                found.append(name)
                break
    return found


# ------------------------------------------------------------------ changing it


def server_place(port):
    """(city, lat, lon) of the VPN server, asked through the VPN itself."""
    import leak_check
    info = leak_check.exit_info(port, timeout=10)
    if not valid(info.get("lat"), info.get("lon")):
        raise OSError(tr("Сервис не сказал, в каком городе сервер.", "The service didn't say which city the server is in."))
    return (info.get("city") or info.get("country") or "VPN", *near(info["lat"], info["lon"]))


def choose(mode, own=None, allow_prompt=True, port=None, server=""):
    """Switch the place. own: (name, lat, lon). Raises OSError with a plain reason; then nothing has changed."""
    import privacy_guard
    before = settings()
    data = {"mode": mode}
    if mode == "vpn":
        if port is None:
            import updates
            port = updates.vpn_port()
        if not port:
            raise OSError(tr("VPN не запущен, поэтому город сервера неизвестен. Запустите VPN и выберите ещё раз.",
                             "The VPN isn't running, so the server's city is unknown. Start the VPN and choose again."))
        try:
            data["name"], data["lat"], data["lon"] = server_place(port)
        except ValueError as error:
            raise OSError(tr("Сервис ответил непонятно. Попробуйте ещё раз.", "The service gave an odd answer. Try again.")) from error
        data.update(at=time.time(), server=server)
    elif mode == "own":
        data["name"], data["lat"], data["lon"] = own
    privacy_guard.update(place=data)
    try:
        privacy_guard.set_place(allow_prompt=allow_prompt)
        write_extension(data)
    except OSError:
        privacy_guard.update(place=before)
        raise
    return data


def current_server():
    import v2rayn_setup
    from pathlib import Path
    exe = v2rayn_setup.load().get("exe")
    try:
        profile = v2rayn_setup.current_profile(Path(exe).parent) if exe else None
    except (OSError, ValueError, TypeError):
        profile = None
    return str(getattr(profile, "id", "") or "")


def follow(now=None):
    """The background's turn: another VPN server means another city. Quiet; a failed lookup keeps the last place."""
    data = settings()
    if data["mode"] != "vpn":
        return False
    now = time.time() if now is None else now
    server = current_server()
    if server == data.get("server", "") and 0 <= now - float(data.get("at") or 0) < REFRESH:
        return False
    import updates
    port = updates.vpn_port()
    if not port:
        return False
    choose("vpn", allow_prompt=False, port=port, server=server)
    return True
