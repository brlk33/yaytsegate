"""Which programs are tied to which sites and accounts on this computer, and erasing that local knowledge.

A program "knows" an account through what it keeps on the disk:
* Windows Credential Manager entries (Git, GitHub CLI, Office, Teams, Docker…): only the entry's name and user
  name are read, never the secret itself;
* known sign-in files: Git's .git-credentials, GitHub CLI hosts.yml, Claude Code's .credentials.json (the Claude
  account and every MCP connector signed in with OAuth), MCP settings of Claude Desktop, VS Code and Cursor,
  Docker, npm, AWS and .netrc;
* sign-in cookies of desktop apps built on Chromium/Electron (Claude, Slack, Discord, VS Code…): only the site and
  the cookie NAME are read, never its value. Browsers are left to the browser cleanup.

Erasing removes exactly that entry: one credential, one line, one JSON key, one site's cookies. Nothing is kept,
because a backup of a token would keep the very thing the person asked to erase: the window says so and asks first.

What is NOT on the computer: a link made on a website (a GitHub account connected to claude.ai, an app allowed into
a Google account) lives on that site's servers. Erasing local data signs the program out; the site keeps the link
until it is revoked there. REVOKE gives the page where each site does that.
"""
from contextlib import closing
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import sqlite3

from i18n import tr

TOKEN, SESSION, KEY, CONNECTOR, ACCOUNT = "token", "session", "key", "connector", "account"
KINDS = {TOKEN: ("Токен доступа", "Access token"), SESSION: ("Вход (cookies сеанса)", "Sign-in (session cookies)"),
         KEY: ("Ключ или пароль", "Key or password"), CONNECTOR: ("Подключённый сервис", "Connected service"),
         ACCOUNT: ("Учётная запись", "Account")}

# Where a site revokes the links it keeps on its side.
REVOKE = {
    "github.com": "https://github.com/settings/applications",
    "gitlab.com": "https://gitlab.com/-/user_settings/applications",
    "google.com": "https://myaccount.google.com/connections",
    "microsoft.com": "https://account.live.com/consent/Manage",
    "live.com": "https://account.live.com/consent/Manage",
    "claude.ai": "https://claude.ai/settings/connectors",
    "anthropic.com": "https://claude.ai/settings/connectors",
    "slack.com": "https://slack.com/apps/manage",
    "atlassian.com": "https://id.atlassian.com/manage-profile/apps",
    "atlassian.net": "https://id.atlassian.com/manage-profile/apps",
    "dropbox.com": "https://www.dropbox.com/account/connected_apps",
    "npmjs.org": "https://www.npmjs.com/settings/~/tokens",
    "npmjs.com": "https://www.npmjs.com/settings/~/tokens",
    "docker.io": "https://app.docker.com/settings/personal-access-tokens",
    "docker.com": "https://app.docker.com/settings/personal-access-tokens",
    "notion.so": "https://www.notion.so/profile/integrations",
    "linear.app": "https://linear.app/settings/account/security",
    "figma.com": "https://www.figma.com/settings",
    "discord.com": "https://discord.com/channels/@me",
    "amazon.com": "https://console.aws.amazon.com/iam/home#/security_credentials",
}
SERVICES = {   # names of MCP servers and connectors -> site
    "github": "github.com", "gitlab": "gitlab.com", "google": "google.com", "gmail": "google.com",
    "gdrive": "google.com", "drive": "google.com", "calendar": "google.com", "slack": "slack.com",
    "notion": "notion.so", "linear": "linear.app", "atlassian": "atlassian.com", "jira": "atlassian.com",
    "confluence": "atlassian.com", "figma": "figma.com", "dropbox": "dropbox.com", "sentry": "sentry.io",
    "stripe": "stripe.com", "asana": "asana.com", "supabase": "supabase.com", "vercel": "vercel.com",
    "cloudflare": "cloudflare.com", "huggingface": "huggingface.co", "discord": "discord.com",
}
SECRET_NAME = re.compile(r"token|secret|key|password|passwd|pat\b|auth|credential|bearer", re.I)
SESSION_COOKIE = re.compile(r"sess|auth|token|login|logged|sid$|^sid|user|jwt|__secure-|__host-|account|remember",
                            re.I)
SKIP_DIRS = {"Google", "Microsoft", "Mozilla", "BraveSoftware", "Vivaldi", "Chromium", "Yandex", "Opera Software",
             "Packages", "Temp", "Yaytsegate", "CrashDumps", "D3DSCache", "pip", "npm-cache", "Programs"}
APP_NAMES = {"code": "Visual Studio Code", "discord": "Discord", "slack": "Slack", "claude": "Claude",
             "cursor": "Cursor", "notion": "Notion", "figma": "Figma", "obsidian": "Obsidian", "postman": "Postman",
             "github desktop": "GitHub Desktop", "microsoft teams": "Microsoft Teams", "spotify": "Spotify",
             "zoom": "Zoom", "telegram desktop": "Telegram", "whatsapp": "WhatsApp", "linear": "Linear",
             "windsurf": "Windsurf", "1password": "1Password", "signal": "Signal", "element": "Element"}


@dataclass
class Link:
    id: str
    program: str
    site: str                 # registrable domain or a service name
    kind: str
    account: str = ""         # user name when the source says it; never a secret
    source: str = ""          # where it is kept, in plain words
    place: str = ""           # file path or credential name
    plain: bool = False       # the secret itself lies in a readable file
    details: list = field(default_factory=list)   # e.g. cookie names, server URL
    erase: tuple = ()         # (method, arguments) used by erase()

    @property
    def revoke_url(self):
        return revoke_url(self.site)

    @property
    def kind_title(self):
        return tr(*KINDS[self.kind])


def registrable(host):
    host = str(host or "").strip(".").lower().split(":")[0]
    if not host or re.fullmatch(r"[\d.]+", host):
        return host
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in ("co", "com", "org", "net", "gov", "ac") and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def revoke_url(site):
    site = registrable(site)
    return REVOKE.get(site, "")


def site_of_service(name, url=""):
    if url:
        host = re.sub(r"^[a-z]+://", "", str(url).lower()).split("/")[0]
        if host:
            site = registrable(host)
            for key, known in SERVICES.items():   # api.githubcopilot.com, mcp.notion.com…
                if key in site:
                    return known
            return site
    lowered = str(name or "").lower()
    for key, site in SERVICES.items():
        if key in lowered:
            return site
    return str(name or "")


def app_name(folder):
    return APP_NAMES.get(str(folder).lower(), str(folder))


# ------------------------------------------------------------------ Windows Credential Manager


class CREDENTIAL(ctypes.Structure):
    _fields_ = [("Flags", wintypes.DWORD), ("Type", wintypes.DWORD), ("TargetName", wintypes.LPWSTR),
                ("Comment", wintypes.LPWSTR), ("LastWritten", wintypes.FILETIME),
                ("CredentialBlobSize", wintypes.DWORD), ("CredentialBlob", ctypes.c_void_p),
                ("Persist", wintypes.DWORD), ("AttributeCount", wintypes.DWORD), ("Attributes", ctypes.c_void_p),
                ("TargetAlias", wintypes.LPWSTR), ("UserName", wintypes.LPWSTR)]


def credentials():
    """[(target, type, user)] of this user's Credential Manager. The secret part is never read."""
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    count = wintypes.DWORD()
    found = ctypes.POINTER(ctypes.POINTER(CREDENTIAL))()
    if not advapi.CredEnumerateW(None, 0, ctypes.byref(count), ctypes.byref(found)):
        return []
    try:
        return [(found[index].contents.TargetName or "", int(found[index].contents.Type),
                 found[index].contents.UserName or "") for index in range(count.value)]
    finally:
        advapi.CredFree(found)


CRED_PROGRAMS = [   # (pattern on the entry name, program)
    (r"^git:", "Git (Git Credential Manager)"), (r"^gh:", "GitHub CLI"), (r"vscode", "Visual Studio Code"),
    (r"^cursor", "Cursor"), (r"MicrosoftOffice|Microsoft_OC", "Microsoft Office"), (r"msteams|Teams", "Microsoft Teams"),
    (r"OneDrive", "OneDrive"), (r"MicrosoftAccount|WindowsLive|virtualapp/didlogical|SSO_POP", "Windows"),
    (r"docker", "Docker"), (r"claude|anthropic", "Claude"), (r"^TERMSRV/", tr("Удалённый рабочий стол", "Remote Desktop")),
    (r"Adobe", "Adobe"), (r"^npm", "npm"), (r"^Xbl|Xbox", "Xbox"), (r"GitHub", "GitHub"), (r"JetBrains", "JetBrains"),
]


PART = re.compile(r"\s*\(Part\d+\)\s*$", re.I)
BLOB = re.compile(r"\s*\([A-Za-z0-9+/=_-]{16,}\)")


def credential_links(entries=None):
    """One link per credential; a long one Windows stores in pieces ("…(Part1)" … "(Part9)") is one link."""
    pieces = {}
    for target, kind, user in (credentials() if entries is None else entries):
        pieces.setdefault(PART.sub("", target), []).append((target, kind, user))
    links = []
    for base, parts in pieces.items():
        target, kind, user = parts[0]
        link = _credential_link(base, kind, user)
        if len(parts) > 1:
            link.erase = ("credentials", tuple((item[0], item[1]) for item in parts))
            link.details = [tr(f"частей: {len(parts)}", f"pieces: {len(parts)}")]
        links.append(link)
    return links


def _credential_link(target, kind, user):
    program = next((name for pattern, name in CRED_PROGRAMS if re.search(pattern, target, re.I)), "")
    url = re.search(r"https?://([^/\s;:]+)", target)
    host = url.group(1) if url else ""
    if not host:
        bare = re.search(r"(?:^|[:=/@])((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[:/]|$)", target, re.I)
        host = bare.group(1) if bare else ""
    site = registrable(host) if host else site_of_service(BLOB.sub("", target))
    if program == "Windows":
        site = site if "." in site else "microsoft.com"
    if not program:
        program = re.split(r"[:/_=]", target, 1)[0] or tr("Неизвестная программа", "Unknown program")
    return Link("cred:" + target, program, site or BLOB.sub("", target),
                ACCOUNT if program == "Windows" else TOKEN,
                user if user not in ("PersonalAccessToken", "Personal Access Token") else "",
                tr("Диспетчер учётных данных Windows", "Windows Credential Manager"), target,
                erase=("credential", target, kind))


# ------------------------------------------------------------------ files


def _read_json(path):
    try:
        if path.is_file() and path.stat().st_size < 4 << 20:
            return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        pass
    return None


def git_links(home):
    path = home / ".git-credentials"
    links = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return links
    for line in lines:
        match = re.match(r"^\s*(\w+)://(?:([^:@/]*)(?::[^@/]*)?@)?([^/\s]+)", line)
        if match:
            links.append(Link(f"git:{match.group(3)}:{match.group(2)}", "Git", registrable(match.group(3)), TOKEN,
                              match.group(2) or "", tr("Файл .git-credentials (открытым текстом)",
                                                       ".git-credentials file (plain text)"), str(path), True,
                              erase=("git_line", str(path), match.group(3), match.group(2) or "")))
    return links


def gh_links(home, appdata):
    links = []
    for path in (appdata / "GitHub CLI" / "hosts.yml", home / ".config" / "gh" / "hosts.yml"):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for match in re.finditer(r"^([^\s#][^:\n]*):\s*\n((?:[ \t]+.*\n?)*)", text, re.M):
            host, body = match.group(1).strip(), match.group(2)
            user = re.search(r"^\s*user:\s*(\S+)", body, re.M)
            plain = bool(re.search(r"^\s*oauth_token:\s*\S+", body, re.M))
            links.append(Link(f"gh:{host}", "GitHub CLI", registrable(host), TOKEN, user.group(1) if user else "",
                              tr("Настройки GitHub CLI", "GitHub CLI settings") +
                              (tr(" (токен открытым текстом)", " (token in plain text)") if plain else ""),
                              str(path), plain, erase=("yaml_block", str(path), host)))
    return links


def claude_code_links(home):
    path = home / ".claude" / ".credentials.json"
    data = _read_json(path)
    links = []
    if not isinstance(data, dict):
        return links
    if isinstance(data.get("claudeAiOauth"), dict):
        links.append(Link("claude-code:account", "Claude Code", "claude.ai", ACCOUNT, "",
                          tr("Вход в Claude Code", "Claude Code sign-in"), str(path), True,
                          erase=("json_key", str(path), ["claudeAiOauth"])))
    for key, value in (data.get("mcpOAuth") or {}).items():
        value = value if isinstance(value, dict) else {}
        name = value.get("serverName") or key.split("|")[0]
        url = value.get("serverUrl", "")
        links.append(Link(f"claude-code:mcp:{key}", "Claude Code", site_of_service(name, url), CONNECTOR, "",
                          tr(f"Подключение «{name}» (OAuth)", f"Connector “{name}” (OAuth)"), str(path), True,
                          [url] if url else [], erase=("json_key", str(path), ["mcpOAuth", key])))
    return links


def mcp_config_links(program, path, section):
    """MCP servers whose settings carry a key or token in plain text (env variables or headers)."""
    data = _read_json(path)
    links = []
    servers = data.get(section) if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        return links
    for name, server in servers.items():
        if not isinstance(server, dict):
            continue
        secrets = [key for part in ("env", "headers") for key, value in (server.get(part) or {}).items()
                   if SECRET_NAME.search(key) and value and not str(value).startswith("${")]
        if not secrets:
            continue
        url = server.get("url", "")
        links.append(Link(f"mcp:{path}:{name}", program, site_of_service(name, url), CONNECTOR, "",
                          tr(f"Сервер MCP «{name}»: ключ в настройках открытым текстом",
                             f"MCP server “{name}”: key in the settings in plain text"), str(path), True,
                          [", ".join(secrets)], erase=("json_key", str(path), [section, name])))
    return links


def tool_links(home):
    links = []
    docker = _read_json(home / ".docker" / "config.json")
    for registry, value in ((docker or {}).get("auths") or {}).items():
        if isinstance(value, dict) and value.get("auth"):
            links.append(Link(f"docker:{registry}", "Docker", registrable(re.sub(r"^https?://", "", registry).split("/")[0]),
                              KEY, "", tr("Docker: пароль открытым текстом", "Docker: password in plain text"),
                              str(home / ".docker" / "config.json"), True,
                              erase=("json_key", str(home / ".docker" / "config.json"), ["auths", registry])))
    npmrc = home / ".npmrc"
    try:
        for line in npmrc.read_text(encoding="utf-8", errors="replace").splitlines():
            match = re.match(r"^\s*//([^/:]+)[^:]*:_auth(?:Token)?\s*=", line)
            if match:
                links.append(Link(f"npm:{match.group(1)}", "npm", registrable(match.group(1)), TOKEN, "",
                                  tr("Файл .npmrc (токен открытым текстом)", ".npmrc file (token in plain text)"),
                                  str(npmrc), True, erase=("npm_line", str(npmrc), match.group(1))))
    except OSError:
        pass
    aws = home / ".aws" / "credentials"
    try:
        for profile in re.findall(r"^\[([^\]]+)\]", aws.read_text(encoding="utf-8", errors="replace"), re.M):
            links.append(Link(f"aws:{profile}", "AWS CLI", "amazon.com", KEY, profile,
                              tr("Ключи AWS открытым текстом", "AWS keys in plain text"), str(aws), True,
                              erase=("ini_section", str(aws), profile)))
    except OSError:
        pass
    netrc = home / ".netrc"
    try:
        text = netrc.read_text(encoding="utf-8", errors="replace")
        for machine, login in re.findall(r"machine\s+(\S+)(?:\s+login\s+(\S+))?", text):
            links.append(Link(f"netrc:{machine}", ".netrc", registrable(machine), KEY, login,
                              tr("Файл .netrc (пароль открытым текстом)", ".netrc file (password in plain text)"),
                              str(netrc), True, erase=("netrc", str(netrc), machine)))
    except OSError:
        pass
    return links


def file_links(home=None, appdata=None):
    home = Path(home or Path.home())
    appdata = Path(appdata or os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    links = git_links(home) + gh_links(home, appdata) + claude_code_links(home) + tool_links(home)
    for program, path, section in (
            ("Claude", appdata / "Claude" / "claude_desktop_config.json", "mcpServers"),
            ("Claude Code", home / ".claude.json", "mcpServers"),
            ("Visual Studio Code", appdata / "Code" / "User" / "mcp.json", "servers"),
            ("Cursor", home / ".cursor" / "mcp.json", "mcpServers"),
            ("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json", "mcpServers")):
        links += mcp_config_links(program, path, section)
    return links


# ------------------------------------------------------------------ app sign-in cookies


def cookie_files(roots, depth=4):
    """(program, cookies file) of Chromium-based desktop apps under the given roots; browsers are skipped."""
    found = []

    def walk(folder, program, level):
        try:
            entries = list(os.scandir(folder))
        except OSError:
            return
        for entry in entries:
            try:
                if entry.is_file() and entry.name == "Cookies":
                    found.append((program, Path(entry.path)))
                elif entry.is_dir(follow_symlinks=False) and level < depth and entry.name not in SKIP_DIRS and \
                        entry.name not in ("Cache", "Code Cache", "GPUCache", "Service Worker", "blob_storage",
                                           "node_modules", "IndexedDB", "Local Storage", "Session Storage",
                                           "logs", "Crashpad", "extensions"):
                    walk(entry.path, program or app_name(entry.name), level + 1)
            except OSError:
                continue
    for root in roots:
        walk(root, "", 0)
    return found


def cookie_sites(path):
    """{site: sorted cookie names} — names only; values are never selected."""
    sites = {}
    uri = Path(path).as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True, timeout=2)) as db:
        for host, name in db.execute("SELECT host_key, name FROM cookies"):
            sites.setdefault(registrable(host), set()).add(name)
    return {site: sorted(names) for site, names in sites.items() if site}


def cookie_links(roots=None):
    if roots is None:
        home = Path.home()
        roots = [Path(os.environ.get("APPDATA", home / "AppData" / "Roaming")),
                 Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))]
    links = []
    for program, path in cookie_files(roots):
        try:
            sites = cookie_sites(path)
        except sqlite3.Error:
            continue
        for site, names in sites.items():
            signed = [name for name in names if SESSION_COOKIE.search(name)]
            if not signed:
                continue      # analytics and preferences only: not a sign-in
            links.append(Link(f"cookies:{path}:{site}", program, site, SESSION, "",
                              tr("Cookies входа в программе", "Sign-in cookies in the app"), str(path),
                              details=signed[:6], erase=("cookies", str(path), site)))
    return links


# ------------------------------------------------------------------ all


def scan(home=None, appdata=None, cookie_roots=None, entries=None, use_credentials=True):
    """Every link found, grouped later by program. Read-only; never reads a secret value."""
    links = file_links(home, appdata)
    if use_credentials:
        try:
            links += credential_links(entries)
        except (OSError, AttributeError):
            pass
    links += cookie_links(cookie_roots)
    links.sort(key=lambda link: (link.program.lower(), link.site, link.kind))
    return links


def by_program(links):
    grouped = {}
    for link in links:
        grouped.setdefault(link.program, []).append(link)
    return grouped


def for_program(links, name):
    """Links that belong to an app group of the catalogue (by name, loosely)."""
    key = re.sub(r"[^a-z0-9]", "", str(name).lower())
    return [link for link in links if key and (key in re.sub(r"[^a-z0-9]", "", link.program.lower()) or
                                               re.sub(r"[^a-z0-9]", "", link.program.lower()) in key)]


# ------------------------------------------------------------------ erase


class Busy(OSError):
    """The program holds the file: it has to be closed first."""


def _rewrite(path, change):
    path = Path(path)
    text = path.read_text(encoding="utf-8-sig", errors="strict")
    new = change(text)
    if new == text:
        return False
    temporary = path.with_name(path.name + ".yg-tmp")
    temporary.write_text(new, encoding="utf-8", newline="")
    os.replace(temporary, path)
    return True


def _drop_json_key(text, keys):
    data = json.loads(text)
    holder = data
    for key in keys[:-1]:
        holder = holder.get(key) if isinstance(holder, dict) else None
    if isinstance(holder, dict) and keys[-1] in holder:
        del holder[keys[-1]]
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def _drop_lines(text, drop):
    return "".join(item for item in text.splitlines(keepends=True) if not drop(item))


def _git_line(host, user):
    def drop(line):
        match = re.match(r"^\s*\w+://(?:([^:@/]*)(?::[^@/]*)?@)?([^/\s]+)", line)
        return bool(match) and match.group(2) == host and (match.group(1) or "") == user
    return drop


def _npm_line(host):
    return lambda line: bool(re.match(r"^\s*//" + re.escape(host) + r"[^:\s]*:_auth(?:Token)?\s*=", line))


def _drop_block(text, header, pattern):
    """Remove a top-level block (YAML key / INI section / netrc machine) and the lines that belong to it."""
    lines = text.splitlines(keepends=True)
    out, skipping = [], False
    for item in lines:
        starts = pattern(item)
        if starts is not None:
            skipping = starts == header
        if not skipping:
            out.append(item)
    return "".join(out)


def erase(link, *, delete_credential=None):
    """Remove exactly this link from the computer. Returns True when something was removed."""
    method, *args = link.erase
    if method == "credentials":
        return any([erase(Link(link.id, link.program, link.site, link.kind, erase=("credential", target, kind)),
                          delete_credential=delete_credential) for target, kind in args[0]])
    if method == "credential":
        target, kind = args
        if delete_credential is None:
            advapi = ctypes.WinDLL("advapi32", use_last_error=True)
            if not advapi.CredDeleteW(ctypes.c_wchar_p(target), wintypes.DWORD(kind), 0):
                raise ctypes.WinError(ctypes.get_last_error())
            return True
        return bool(delete_credential(target, kind))
    if method == "json_key":
        return _rewrite(args[0], lambda text: _drop_json_key(text, args[1]))
    if method == "git_line":
        return _rewrite(args[0], lambda text: _drop_lines(text, _git_line(args[1], args[2])))
    if method == "npm_line":
        return _rewrite(args[0], lambda text: _drop_lines(text, _npm_line(args[1])))
    if method == "yaml_block":
        return _rewrite(args[0], lambda text: _drop_block(
            text, args[1], lambda line: line.split(":")[0].strip() if line[:1] not in (" ", "\t", "#", "\n", "\r")
            and ":" in line else None))
    if method == "ini_section":
        return _rewrite(args[0], lambda text: _drop_block(
            text, args[1], lambda line: re.match(r"^\[([^\]]+)\]", line).group(1) if line.startswith("[") else None))
    if method == "netrc":
        return _rewrite(args[0], lambda text: re.sub(r"(?ms)^\s*machine\s+" + re.escape(args[1]) +
                                                     r"\b.*?(?=^\s*(?:machine|default)\b|\Z)", "", text))
    if method == "cookies":
        path, site = args
        try:
            with closing(sqlite3.connect(Path(path).as_uri() + "?mode=rw", uri=True, timeout=2)) as db:
                db.execute("PRAGMA secure_delete=ON")
                with db:
                    removed = db.execute("DELETE FROM cookies WHERE lower(trim(host_key, '.')) = ? OR "
                                         "lower(host_key) LIKE ?", (site, "%." + site)).rowcount
                db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
                return removed > 0
        except sqlite3.OperationalError as error:
            if "locked" in str(error).lower() or "busy" in str(error).lower():
                raise Busy(tr(f"Закройте «{link.program}» и попробуйте снова. Пока программа открыта, файл не изменить.",
                              f"Close “{link.program}” and try again. The file can't be changed while the program is "
                              f"open.")) from error
            raise
    raise ValueError(method)
