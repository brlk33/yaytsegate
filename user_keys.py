"""The user's own age keys: made here, private part sealed with Windows DPAPI, one key set per purpose.

Purposes are kept apart so a leak or rotation of one does not touch the other:
* "files"   — files sent to this user by others (the public key "age1..." is what the user hands out);
* "backups" — app-cleanup backups (backup_crypto).

Rotation makes a new active key and keeps the old ones "retired": they no longer encrypt anything new,
but still open older files. A private key leaves this computer only as an age file locked with a
passphrase (export_secret), which is the portable copy for a reinstall or another computer.

DPAPI ties the sealed keys to this Windows user. It does not stop a malicious program that already runs
as this user; it does stop someone who copies the files or the disk without the Windows password.
The keyring file holds no plaintext private key; it is rewritten atomically.
"""
from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import time

from i18n import tr
import file_crypto
import product
import vault

KEYRING = product.data_dir() / "keys" / "keys.json"
PURPOSES = {
    "files": ("Файлы для меня", "Files sent to me"),
    "backups": ("Резервные копии", "Backups"),
}


@dataclass(frozen=True)
class Key:
    id: str
    purpose: str
    public: str
    created: float
    active: bool
    label: str = ""

    @property
    def purpose_label(self):
        return tr(*PURPOSES.get(self.purpose, (self.purpose, self.purpose)))


def key_id(public):
    return hashlib.sha256(public.encode("ascii")).hexdigest()[:12]


class Keyring:
    def __init__(self, path=None, *, seal=None, unseal=None):
        self.path = Path(path) if path else KEYRING
        self._seal = seal or vault.seal
        self._unseal = unseal or vault.unseal

    # ---------------------------------------------------------------- storage

    def _load(self):
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []
        except (OSError, ValueError):
            raise file_crypto.CryptoError(tr("Файл ключей повреждён.", "The key file is damaged.")) from None
        rows = data.get("keys") if isinstance(data, dict) else None
        return [row for row in rows or [] if isinstance(row, dict) and row.get("public") and row.get("secret")]

    def _save(self, rows):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps({"version": 1, "keys": rows}, ensure_ascii=False, indent=1).encode("utf-8")
        file_crypto.write_atomically(self.path, lambda sink: sink.write(text))

    def _sealed(self, identity):
        sealed = self._seal(identity)
        if not vault.is_sealed(sealed) or sealed == identity:
            raise file_crypto.CryptoError(tr("Не удалось защитить ключ средствами Windows — ключ не сохранён.",
                                             "Windows could not protect the key — it was not saved."))
        return sealed

    @staticmethod
    def _key(row):
        return Key(row["id"], row["purpose"], row["public"], float(row.get("created", 0)), bool(row.get("active")),
                   str(row.get("label", "")))

    # ---------------------------------------------------------------- reading

    def keys(self, purpose=None):
        """Keys newest first; `purpose` limits them to one purpose."""
        rows = [row for row in self._load() if purpose is None or row.get("purpose") == purpose]
        return sorted((self._key(row) for row in rows), key=lambda key: key.created, reverse=True)

    def active(self, purpose):
        return next((key for key in self.keys(purpose) if key.active), None)

    def public(self, purpose):
        """The public key that new files for `purpose` are encrypted to (made on first use)."""
        return self.ensure(purpose).public

    def identities(self, purpose=None):
        """Private keys that may open files of `purpose`: the active one first, then retired ones."""
        found = []
        for key in sorted(self.keys(purpose), key=lambda key: not key.active):
            identity = self._secret(key.id)
            if identity:
                found.append(identity)
        return found

    def _secret(self, wanted):
        for row in self._load():
            if row["id"] == wanted:
                identity = self._unseal(row["secret"])
                if identity and file_crypto.is_identity(identity) and file_crypto.to_public(identity) == row["public"]:
                    return identity
                return ""
        raise KeyError(wanted)

    # ---------------------------------------------------------------- changing

    def _add(self, identity, purpose, label, active=True):
        if purpose not in PURPOSES:
            raise ValueError(purpose)
        public = file_crypto.to_public(identity)
        rows = self._load()
        if any(row["public"] == public for row in rows):
            raise file_crypto.CryptoError(tr("Этот ключ уже есть.", "This key is already here."))
        if active:
            for row in rows:
                if row.get("purpose") == purpose:
                    row["active"] = False
        row = {"id": key_id(public), "purpose": purpose, "label": label, "created": time.time(), "public": public,
               "secret": self._sealed(identity), "active": active}
        rows.append(row)
        self._save(rows)
        return self._key(row)

    def generate(self, purpose, label=""):
        """A new key for `purpose`; it becomes the active one (the previous one is retired, not deleted)."""
        identity = file_crypto.new_hybrid_identity() if purpose == "files" else file_crypto.new_identity()
        return self._add(identity, purpose, label)

    rotate = generate

    def ensure(self, purpose):
        return self.active(purpose) or self.generate(purpose)

    def retire(self, wanted):
        """Stop using a key for new files (for example after a suspected leak). It still opens old files."""
        rows = self._load()
        for row in rows:
            if row["id"] == wanted:
                row["active"] = False
        self._save(rows)

    def forget(self, wanted, *, confirmed=False):
        """Delete a private key for good. Files encrypted only to it can never be opened again.

        The window must ask the user first and pass confirmed=True."""
        if not confirmed:
            raise PermissionError(tr("Удаление ключа нужно подтвердить.", "Deleting a key must be confirmed."))
        rows = self._load()
        left = [row for row in rows if row["id"] != wanted]
        if len(left) == len(rows):
            raise KeyError(wanted)
        self._save(left)

    # ---------------------------------------------------------------- moving keys

    def export_public(self, purpose, path):
        """Write the public key to a text file to give to other people. It is safe to share."""
        key = self.ensure(purpose)
        text = (f"# {tr('Публичный ключ Яйцегейта (age). Его можно отдавать кому угодно.', 'Yaytsegate public key (age). Safe to share.')}\n"
                f"# {time.strftime('%Y-%m-%d')} · {key.id}\n{key.public}\n")
        path = Path(path)
        path.write_text(text, encoding="utf-8")
        return path

    def export_secret(self, wanted, path, passphrase, *, work=file_crypto.DEFAULT_WORK):
        """A portable copy of a private key: an age file locked with `passphrase`.

        Opening it with `age -d` gives a standard age identity file. Without it (or the passphrase) files and
        backups encrypted to this key cannot be opened after Windows is reinstalled."""
        identity = self._secret(wanted)
        if not identity:
            raise file_crypto.CryptoError(tr("Ключ не читается на этом компьютере.", "The key cannot be read here."))
        key = next(key for key in self.keys() if key.id == wanted)
        body = (f"# created: {time.strftime('%Y-%m-%dT%H:%M:%S')}\n# purpose: {key.purpose}\n"
                f"# public key: {key.public}\n{identity}\n").encode("ascii")
        path = Path(path)
        file_crypto.write_atomically(path, lambda sink: file_crypto.encrypt_stream(
            io.BytesIO(body), sink, passphrase=passphrase, work=work))
        return path

    def import_secret(self, path, passphrase, purpose, label="", *, active=False):
        """Bring back keys from export_secret (or any passphrase-locked age identity file). Returns the keys added.

        Imported keys are retired by default: they open old files, new files use the current key."""
        plain = file_crypto.decrypt(Path(path).read_bytes(), passphrase=passphrase).decode("ascii", "replace")
        added = []
        for identity in file_crypto.identities_from_text(plain):
            public = file_crypto.to_public(identity)
            if any(key.public == public for key in self.keys()):
                continue
            added.append(self._add(identity, purpose, label, active=active))
        return added


def default():
    return Keyring()


def leaked_key_steps():
    """What to do when a private key may have leaked (shown by the window)."""
    return tr(
        "1. Сделай новый ключ (кнопка «Обновить ключ») — новые файлы будут шифроваться им.\n"
        "2. Отправь новый публичный ключ тем, кто шифрует для тебя, и попроси больше не использовать старый.\n"
        "3. Старый ключ оставь, пока нужны старые файлы: он их открывает, но новых не шифрует.\n"
        "4. Если старые файлы больше не нужны или могли попасть к чужим — удали их и старый ключ.",
        "1. Make a new key (“Rotate key”) — new files will use it.\n"
        "2. Send the new public key to people who encrypt for you and ask them to stop using the old one.\n"
        "3. Keep the old key while you need old files: it opens them but encrypts nothing new.\n"
        "4. If old files are no longer needed or may have leaked — delete them and the old key.")


__all__ = ["Key", "Keyring", "PURPOSES", "KEYRING", "default", "leaked_key_steps", "key_id"]
