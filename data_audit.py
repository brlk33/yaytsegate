"""Which of Yaytsegate's own files are stored readable (plaintext) and what kind of data they hold.

Read-only: walks the data folder (default %LOCALAPPDATA%\\Yaytsegate), looks at names and at most the first
1 MiB of small text files, changes nothing. Values of secrets are never returned or logged — only the
names of the fields that hold them.

Protection levels:
    "age"    — encrypted file (age format);
    "dpapi"  — secrets inside are sealed with Windows DPAPI (vault.py);
    "plain"  — readable by any program running as this user;
    "binary" — not text (updates, icons): nothing to judge.
"""
from dataclasses import dataclass, field
import fnmatch
import json
import os
from pathlib import Path

from i18n import tr
import file_crypto
import product
import vault

READ_LIMIT = 1 << 20
SECRET_FIELD = ("password", "passwd", "secret", "token", "private", "apikey", "api_key", "credential", "psk", "uuid",
                "passphrase")

# (pattern on the path relative to the data folder, kind, sensitive)
KINDS = (
    ("keys/*", "keys", True),
    ("app-backups/*.zip.age", "backup", True),
    ("app-backups/*.meta.age", "backup", True),
    ("app-backups/*.zip", "backup", True),
    ("tunnels/*", "vpn", True),
    ("logs/*", "log", True),
    ("snapshots/*", "history", True),
    ("known-destinations.json", "history", True),
    ("client.json", "vpn", True),
    ("sticky-servers.json", "vpn", True),
    ("server-ip-kinds.json", "vpn", False),
    ("v2ray-path.txt", "settings", False),
    ("exit-info.json", "diagnostics", True),
    ("last-leak-check.json", "diagnostics", True),
    ("privacy-*.json", "diagnostics", False),
    ("setup-diagnostics.txt", "diagnostics", False),
    ("*-result.txt", "diagnostics", False),
    ("app-passports*", "passport", False),
    ("passports/*", "passport", False),
    ("updates/*", "update", False),
    ("lists/*", "settings", False),
    ("*.part", "temp", True),
    ("*.tmp", "temp", True),
    ("*.yg-restore", "temp", True),
    ("*.lock", "temp", False),
    ("*.json", "settings", False),
    ("*.txt", "settings", False),
)

LABELS = {
    "keys": ("Ключи шифрования", "Encryption keys"),
    "backup": ("Резервные копии программ", "App backups"),
    "vpn": ("Настройки VPN и серверов", "VPN and server settings"),
    "log": ("Журналы", "Logs"),
    "history": ("История сетевых подключений", "Network connection history"),
    "diagnostics": ("Результаты проверок", "Check results"),
    "passport": ("Паспорта программ", "App passports"),
    "update": ("Обновления", "Updates"),
    "settings": ("Настройки", "Settings"),
    "temp": ("Временные файлы", "Temporary files"),
    "other": ("Прочее", "Other"),
}

NOTES = {
    "vpn": ("Ядру VPN эти данные нужны в открытом виде при каждом подключении; пароли клиентов при этом хранятся "
            "под DPAPI.",
            "The VPN core needs these in the clear on every connection; client passwords are kept under DPAPI."),
    "log": ("Журналы могут содержать адреса сайтов и серверов.", "Logs may contain site and server addresses."),
    "history": ("Показывает, куда подключались программы.", "Shows where apps connected to."),
    "backup": ("Незашифрованная копия читается любой программой от твоего имени. Шифрование копий включается "
               "в настройках очистки.",
               "An unencrypted backup is readable by any program running as you. Backup encryption is in the "
               "cleanup settings."),
    "temp": ("Остаток прерванной операции; его можно удалить.", "Left over from an interrupted operation; safe to "
             "delete."),
}


@dataclass
class StoredFile:
    path: Path
    relative: str
    kind: str
    protection: str           # age, dpapi, plain, binary
    sensitive: bool
    size: int
    plain_fields: list = field(default_factory=list)   # names of fields holding readable secrets
    sealed_fields: list = field(default_factory=list)

    @property
    def label(self):
        return tr(*LABELS.get(self.kind, LABELS["other"]))

    @property
    def note(self):
        pair = NOTES.get(self.kind)
        if self.plain_fields:
            fields = tr("В файле открыто записаны секреты: ", "Readable secrets in the file: ") + ", ".join(
                self.plain_fields[:10]) + ("…" if len(self.plain_fields) > 10 else "")
            return fields + (" " + tr(*pair) if pair and self.kind == "vpn" else "")
        return tr(*pair) if pair and self.protection == "plain" else ""

    @property
    def problem(self):
        """True when the file is worth the user's attention: secrets in the clear or sensitive plaintext."""
        return bool(self.plain_fields) or (self.sensitive and self.protection == "plain")


def kind_of(relative):
    relative = relative.replace("\\", "/")
    for pattern, kind, sensitive in KINDS:
        if fnmatch.fnmatch(relative.lower(), pattern):
            return kind, sensitive
    return "other", False


def _is_secret_name(name):
    name = str(name).lower().replace("-", "_")
    return any(word in name for word in SECRET_FIELD)


def _scan_json(value, trail, plain, sealed):
    if isinstance(value, dict):
        for key, item in value.items():
            path = f"{trail}.{key}" if trail else str(key)
            if isinstance(item, str) and (_is_secret_name(key) or trail.endswith("secrets")):
                if vault.is_sealed(item):
                    sealed.append(path)
                elif item:
                    plain.append(path)
            else:
                _scan_json(item, path, plain, sealed)
    elif isinstance(value, list):
        for index, item in enumerate(value[:1000]):
            _scan_json(item, f"{trail}[{index}]", plain, sealed)


def inspect_file(path, root):
    path, root = Path(path), Path(root)
    relative = path.relative_to(root).as_posix()
    kind, sensitive = kind_of(relative)
    size = path.stat().st_size
    if file_crypto.is_age(path):
        return StoredFile(path, relative, kind, "age", sensitive, size)
    head = b""
    if size <= READ_LIMIT:
        try:
            head = path.read_bytes()
        except OSError:
            head = b""
    else:
        with open(path, "rb") as stream:
            head = stream.read(4096)
    if head.startswith(b"PK\x03\x04") or b"\0" in head[:4096]:
        protection = "plain" if relative.lower().endswith(".zip") else "binary"
        return StoredFile(path, relative, kind, protection, sensitive and protection == "plain", size)
    plain, sealed = [], []
    if size <= READ_LIMIT:
        try:
            _scan_json(json.loads(head.decode("utf-8-sig")), "", plain, sealed)
        except (ValueError, UnicodeDecodeError):
            pass
    protection = "dpapi" if sealed and not plain else "plain"
    return StoredFile(path, relative, kind, protection, sensitive, size, plain, sealed)


def audit(root=None):
    """Every file under the data folder with its kind and protection, problems first."""
    root = Path(root or product.data_dir())
    found = []
    if not root.is_dir():
        return found
    for folder, folders, files in os.walk(root):
        folders[:] = [name for name in folders if not os.path.islink(os.path.join(folder, name))]
        for name in files:
            path = Path(folder) / name
            try:
                if path.is_file() and not path.is_symlink():
                    found.append(inspect_file(path, root))
            except OSError:
                continue
    return sorted(found, key=lambda item: (not item.problem, item.kind, item.relative))


def summary(items):
    """{"files", "encrypted", "sealed", "plain_sensitive", "plain_secrets"} counts for a short report line."""
    return {
        "files": len(items),
        "encrypted": sum(item.protection == "age" for item in items),
        "sealed": sum(item.protection == "dpapi" for item in items),
        "plain_sensitive": sum(item.sensitive and item.protection == "plain" for item in items),
        "plain_secrets": sum(bool(item.plain_fields) for item in items),
    }


def by_kind(items):
    groups = {}
    for item in items:
        groups.setdefault(item.kind, []).append(item)
    return groups
