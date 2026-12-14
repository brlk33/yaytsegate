"""Personal vault: a folder of files encrypted with a passphrase, in the standard age format.

Layout of a vault folder (everything but README is encrypted, file names included):
    vault.json      {"format": "yaytsegate-vault", "version": 1} — only says "this is a vault"
    key.age         the vault's private age key, locked with the passphrase (age scrypt, N = 2**18)
    index.age       names, sizes, dates and SHA-256 of the files, encrypted to the vault key
    objects/<random id>.age   one file each, encrypted to the vault key
    README.txt      how to open it without Yaytsegate (only the age tool and the passphrase are needed)

Unlocking runs scrypt once on key.age; after that files are opened with the vault key, so a passphrase
change only rewrites key.age. Every write goes to "<name>.part" and is renamed when complete; a crash
leaves at most a ".part" or an object not yet in the index, which tidy() removes. Nothing decrypted is
written anywhere except where the user extracts a file to.

Limits the window must explain: a lost passphrase cannot be recovered; an unlocked vault and extracted
files are readable by any program running as this user; Python cannot reliably wipe a key from memory,
so lock() only drops our reference to it. Originals are never deleted here — `verify_copy` proves a
file can be restored before the window offers to delete the original.
"""
from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import re
import secrets
import time

from i18n import tr
import file_crypto

MARKER = "vault.json"
FORMAT = "yaytsegate-vault"
KEY = "key.age"
INDEX = "index.age"
OBJECTS = "objects"
README = "README.txt"
DEFAULT_IDLE = 10 * 60
RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{n}" for n in range(1, 10)), *(f"LPT{n}" for n in range(1, 10))}


class Locked(file_crypto.CryptoError):
    pass


@dataclass(frozen=True)
class Entry:
    id: str
    name: str
    size: int
    added: float
    sha256: str


def is_vault(folder):
    try:
        data = json.loads((Path(folder) / MARKER).read_text(encoding="utf-8"))
        return data.get("format") == FORMAT and (Path(folder) / KEY).is_file()
    except (OSError, ValueError, AttributeError):
        return False


def safe_name(name):
    """A file name that Windows accepts and that cannot leave the target folder."""
    name = Path(str(name).replace("\\", "/")).name
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip().rstrip(".")
    if not name:
        name = "file"
    if name.split(".")[0].upper() in RESERVED:
        name = "_" + name
    return name[:200]


class _Hashing(io.RawIOBase):
    def __init__(self, stream):
        self.stream, self.hasher, self.size = stream, hashlib.sha256(), 0

    def readable(self):
        return True

    def readinto(self, buffer):
        data = self.stream.read(len(buffer))
        buffer[:len(data)] = data
        self.hasher.update(data)
        self.size += len(data)
        return len(data)


class _HashSink:
    def __init__(self, sink=None):
        self.sink, self.hasher, self.size = sink, hashlib.sha256(), 0

    def write(self, data):
        self.hasher.update(data)
        self.size += len(data)
        if self.sink is not None:
            self.sink.write(data)


def _readme():
    return tr(
        "Это личное хранилище Яйцегейта. Все файлы и их имена зашифрованы в открытом формате age.\n"
        "Открыть без Яйцегейта (нужна программа age с age-encryption.org и пароль хранилища):\n"
        "  age -d key.age > vault-key.txt\n"
        "  age -d -i vault-key.txt index.age      (список файлов)\n"
        "  age -d -i vault-key.txt objects\\<id>.age > файл\n"
        "Удалите vault-key.txt после этого. Если пароль забыт, файлы восстановить невозможно.\n",
        "This is a Yaytsegate personal vault. All files and their names are encrypted in the open age format.\n"
        "To open it without Yaytsegate (needs the age tool from age-encryption.org and the vault passphrase):\n"
        "  age -d key.age > vault-key.txt\n"
        "  age -d -i vault-key.txt index.age      (the list of files)\n"
        "  age -d -i vault-key.txt objects\\<id>.age > file\n"
        "Delete vault-key.txt afterwards. A forgotten passphrase cannot be recovered.\n")


def create(folder, passphrase, *, work=file_crypto.DEFAULT_WORK):
    """Make a new vault in an empty (or missing) folder and return it unlocked."""
    folder = Path(folder)
    if folder.exists() and any(folder.iterdir()):
        raise file_crypto.CryptoError(tr("Для нового хранилища нужна пустая папка.", "A new vault needs an empty "
                                         "folder."))
    if not passphrase or len(passphrase) < 8:
        raise file_crypto.CryptoError(tr("Пароль хранилища — не короче 8 символов. Лучше фраза из нескольких слов.",
                                         "The vault passphrase must be at least 8 characters; a few words are better."))
    (folder / OBJECTS).mkdir(parents=True, exist_ok=True)
    identity = file_crypto.new_identity()
    _write_key(folder, identity, passphrase, work)
    vault = Vault(folder, identity)
    vault._save_index({})
    (folder / README).write_text(_readme(), encoding="utf-8")
    file_crypto.write_atomically(folder / MARKER, lambda sink: sink.write(
        json.dumps({"format": FORMAT, "version": 1}).encode("utf-8")))
    return vault


def _write_key(folder, identity, passphrase, work):
    body = f"# Yaytsegate vault key\n{identity}\n".encode("ascii")
    file_crypto.write_atomically(Path(folder) / KEY, lambda sink: file_crypto.encrypt_stream(
        io.BytesIO(body), sink, passphrase=passphrase, work=work))


def unlock(folder, passphrase, *, max_work=file_crypto.MAX_WORK):
    """Open a vault with its passphrase. WrongKey if the passphrase does not fit."""
    folder = Path(folder)
    if not is_vault(folder):
        raise file_crypto.CryptoError(tr("Это не хранилище Яйцегейта.", "This is not a Yaytsegate vault."))
    plain = file_crypto.decrypt((folder / KEY).read_bytes(), passphrase=passphrase, max_work=max_work)
    identities = file_crypto.identities_from_text(plain.decode("ascii", "replace"))
    if len(identities) != 1:
        raise file_crypto.Damaged(tr("Ключ хранилища повреждён.", "The vault key is damaged."))
    vault = Vault(folder, identities[0])
    vault._load_index()
    return vault


class Vault:
    def __init__(self, folder, identity):
        self.folder = Path(folder)
        self._identity = identity
        self._recipient = file_crypto.to_public(identity)
        self._entries = {}
        self.touch()

    # ---------------------------------------------------------------- lock

    @property
    def locked(self):
        return self._identity is None

    def lock(self):
        """Forget the key and the file list. The window calls this on idle, on Windows lock/sign-out and on exit."""
        self._identity = self._recipient = None
        self._entries = {}

    def touch(self, now=None):
        self.last_used = now if now is not None else time.monotonic()

    def lock_if_idle(self, seconds=DEFAULT_IDLE, now=None):
        now = now if now is not None else time.monotonic()
        if not self.locked and now - self.last_used >= seconds:
            self.lock()
        return self.locked

    def _need(self):
        if self.locked:
            raise Locked(tr("Хранилище заблокировано — введи пароль.", "The vault is locked — enter the passphrase."))
        self.touch()

    # ---------------------------------------------------------------- index

    def _object(self, entry_id):
        if not re.fullmatch(r"[0-9a-f]{32}", entry_id):
            raise KeyError(entry_id)
        return self.folder / OBJECTS / f"{entry_id}{file_crypto.SUFFIX}"

    def _load_index(self):
        plain = file_crypto.decrypt((self.folder / INDEX).read_bytes(), identities=[self._identity])
        data = json.loads(plain.decode("utf-8"))
        self._entries = {key: Entry(key, row["name"], int(row["size"]), float(row["added"]), row["sha256"])
                         for key, row in data.get("entries", {}).items()}

    def _save_index(self, entries):
        rows = {key: {"name": entry.name, "size": entry.size, "added": entry.added, "sha256": entry.sha256}
                for key, entry in entries.items()}
        body = json.dumps({"version": 1, "entries": rows}, ensure_ascii=False).encode("utf-8")
        file_crypto.write_atomically(self.folder / INDEX, lambda sink: file_crypto.encrypt_stream(
            io.BytesIO(body), sink, recipients=[self._recipient]))
        self._entries = dict(entries)

    def entries(self):
        self._need()
        return sorted(self._entries.values(), key=lambda entry: (entry.name.casefold(), entry.added))

    def entry(self, entry_id):
        self._need()
        return self._entries[entry_id]

    # ---------------------------------------------------------------- adding

    def _store(self, stream, name):
        entry_id = secrets.token_hex(16)
        reader = _Hashing(stream)
        file_crypto.write_atomically(self._object(entry_id), lambda sink: file_crypto.encrypt_stream(
            io.BufferedReader(reader), sink, recipients=[self._recipient]))
        entry = Entry(entry_id, safe_name(name), reader.size, time.time(), reader.hasher.hexdigest())
        self._save_index({**self._entries, entry_id: entry})
        return entry

    def add(self, path, name=None):
        """Encrypt a file into the vault. The original stays where it is."""
        self._need()
        path = Path(path)
        with open(path, "rb") as stream:
            return self._store(stream, name or path.name)

    def add_bytes(self, data, name):
        self._need()
        return self._store(io.BytesIO(data), name)

    # ---------------------------------------------------------------- reading

    def _open(self, entry_id, sink):
        entry = self.entry(entry_id)
        checked = _HashSink(sink)
        with open(self._object(entry_id), "rb") as stream:
            file_crypto.decrypt_stream(stream, checked, identities=[self._identity])
        if checked.hasher.hexdigest() != entry.sha256 or checked.size != entry.size:
            raise file_crypto.Damaged(tr(f"Файл «{entry.name}» в хранилище повреждён.",
                                         f"“{entry.name}” in the vault is damaged."))
        return entry

    def read(self, entry_id):
        """The file's contents in memory, for viewing without writing it to disk."""
        sink = io.BytesIO()
        self._open(entry_id, sink)
        return sink.getvalue()

    def extract(self, entry_id, folder, name=None):
        """Decrypt a file into `folder` under its own name (never replacing another file). Returns the path."""
        entry = self.entry(entry_id)
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=True)
        target = file_crypto.free_name(folder / safe_name(name or entry.name))
        return file_crypto.write_atomically(target, lambda sink: self._open(entry_id, sink))

    def verify_copy(self, entry_id, original):
        """True if the vault copy decrypts to exactly the bytes of `original` — check before deleting an original."""
        try:
            checked = _HashSink()
            self._open(entry_id, checked)
        except file_crypto.CryptoError:
            return False
        hasher = hashlib.sha256()
        with open(original, "rb") as stream:
            while chunk := stream.read(1 << 20):
                hasher.update(chunk)
        return hasher.hexdigest() == checked.hasher.hexdigest()

    # ---------------------------------------------------------------- changing

    def rename(self, entry_id, name):
        entry = self.entry(entry_id)
        self._save_index({**self._entries, entry_id: Entry(entry.id, safe_name(name), entry.size, entry.added,
                                                           entry.sha256)})

    def remove(self, entry_id):
        """Take a file out of the vault for good (the window asks first). Index first, then the object."""
        self.entry(entry_id)
        entries = dict(self._entries)
        entries.pop(entry_id)
        self._save_index(entries)
        self._object(entry_id).unlink(missing_ok=True)

    def change_passphrase(self, new_passphrase, *, work=file_crypto.DEFAULT_WORK):
        self._need()
        if not new_passphrase or len(new_passphrase) < 8:
            raise file_crypto.CryptoError(tr("Пароль хранилища — не короче 8 символов.",
                                             "The vault passphrase must be at least 8 characters."))
        _write_key(self.folder, self._identity, new_passphrase, work)

    # ---------------------------------------------------------------- checks

    def verify(self):
        """Problems in plain words: missing or damaged files. Empty list means every file opens and matches."""
        self._need()
        problems = []
        for entry in self.entries():
            if not self._object(entry.id).is_file():
                problems.append(tr(f"Нет файла «{entry.name}».", f"“{entry.name}” is missing."))
                continue
            try:
                self._open(entry.id, _HashSink())
            except file_crypto.CryptoError:
                problems.append(tr(f"Файл «{entry.name}» повреждён.", f"“{entry.name}” is damaged."))
        return problems

    def leftovers(self):
        """Encrypted pieces in objects/ that no entry uses (an interrupted add or remove) and ".part" files."""
        self._need()
        found = []
        for path in (self.folder / OBJECTS).iterdir():
            stem = path.name[:-len(file_crypto.SUFFIX)] if path.name.endswith(file_crypto.SUFFIX) else None
            if path.is_file() and (path.name.endswith(".part") or stem not in self._entries):
                found.append(path)
        found += [path for path in self.folder.glob("*.part") if path.is_file()]
        return found

    def tidy(self):
        """Remove leftovers(). They are only our own encrypted pieces, never user files. Returns the count."""
        removed = 0
        for path in self.leftovers():
            path.unlink(missing_ok=True)
            removed += 1
        return removed


def limits_text():
    return tr(
        "Пароль хранилища нигде не сохраняется: если его забыть, файлы не восстановить никак.\n"
        "Пока хранилище открыто, и после того как файл извлечён, его может прочитать любая программа, "
        "запущенная от твоего имени. Хранилище закрывается само при бездействии и при блокировке Windows.\n"
        "Оригиналы после добавления остаются на месте. Удаляй их, только когда Яйцегейт проверил, что копия "
        "открывается.\nЧтобы не потерять всё вместе с диском, копируй папку хранилища целиком на другой "
        "носитель — она уже зашифрована.",
        "The vault passphrase is stored nowhere: forget it and the files cannot be recovered.\n"
        "While the vault is open, and once a file is extracted, any program running as you can read it. The vault "
        "locks itself when idle and when Windows is locked.\n"
        "Originals stay in place after adding. Delete them only after Yaytsegate has checked the copy opens.\n"
        "To survive a disk failure copy the whole vault folder to another drive — it is already encrypted.")


__all__ = ["Entry", "Locked", "Vault", "create", "unlock", "is_vault", "safe_name", "limits_text", "DEFAULT_IDLE"]
