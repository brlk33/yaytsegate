"""Encrypted app-cleanup backups (opt-in): "<name>.zip.age" plus a small "<name>.meta.age" for listing.

Two kinds of copies, and the window must say which one the user has:
* tied to this Windows user — encrypted to the "backups" key from user_keys, whose private part is sealed
  with DPAPI. Opens only here, under this Windows account. Lost with a Windows reinstall.
* portable — additionally encrypted to recovery keys the user keeps elsewhere (make_recovery_key writes a
  passphrase-locked key file, e.g. on a USB stick). Opens on any computer with that file and passphrase.

protect() encrypts a finished backup zip, proves the encrypted copy decrypts to the same bytes, and only
then removes the plaintext zip Yaytsegate itself just made. Old unencrypted ".zip" backups keep working.
Restoring decrypts into memory, or for large backups into a temporary file that is deleted right after.
"""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import re
import tempfile
import time
import zipfile

from i18n import tr
import file_crypto
import product
import user_keys

SETTINGS = product.data_dir() / "backup-encryption.json"
SUFFIX = ".zip.age"
META = ".meta.age"
IN_MEMORY = 64 * 1024 * 1024
PURPOSE = "backups"


# ------------------------------------------------------------------ settings


def settings(path=None):
    try:
        data = json.loads(Path(path or SETTINGS).read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {"enabled": bool(data.get("enabled")),
                    "recovery": [key for key in data.get("recovery", []) if file_crypto.is_recipient(key)]}
    except (OSError, ValueError):
        pass
    return {"enabled": False, "recovery": []}


def _save(data, path=None):
    path = Path(path or SETTINGS)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, ensure_ascii=False, indent=1).encode("utf-8")
    file_crypto.write_atomically(path, lambda sink: sink.write(text))


def enabled(path=None):
    return settings(path)["enabled"]


def set_enabled(on, *, keyring=None, path=None):
    """Turn encryption of new backups on or off. Turning it on makes the backup key if there is none."""
    if on:
        (keyring or user_keys.default()).ensure(PURPOSE)
    data = settings(path)
    data["enabled"] = bool(on)
    _save(data, path)


def add_recovery(public, *, path=None):
    data = settings(path)
    public = file_crypto.check_recipient(public)
    if public not in data["recovery"]:
        data["recovery"].append(public)
    _save(data, path)
    return public


def remove_recovery(public, *, path=None):
    data = settings(path)
    data["recovery"] = [key for key in data["recovery"] if key != public]
    _save(data, path)


def make_recovery_key(target, passphrase, *, work=file_crypto.DEFAULT_WORK, path=None):
    """Write a new recovery key to `target` (a file the user keeps away from this PC), locked with `passphrase`.

    New backups are then also encrypted to it, so they open after a Windows reinstall. Returns its public key.
    Backups made before this stay tied to this Windows user."""
    identity = file_crypto.new_identity()
    public = file_crypto.to_public(identity)
    body = (f"# Yaytsegate backup recovery key\n# public key: {public}\n{identity}\n").encode("ascii")
    file_crypto.write_atomically(Path(target), lambda sink: file_crypto.encrypt_stream(
        io.BytesIO(body), sink, passphrase=passphrase, work=work))
    return add_recovery(public, path=path)


def recovery_identities(key_file, passphrase):
    """Private keys from a recovery key file (to restore on another computer)."""
    plain = file_crypto.decrypt(Path(key_file).read_bytes(), passphrase=passphrase)
    return file_crypto.identities_from_text(plain.decode("ascii", "replace"))


def kind_text(portable):
    if portable:
        return tr("Эта копия откроется и на другом компьютере. Понадобятся файл ключа и пароль от него.",
                  "This copy opens on another computer too. You need the key file and its password.")
    return tr("Эта копия открывается только здесь. Переустановите Windows — она пропадёт.",
              "This copy opens only here. Reinstall Windows and it's lost.")


# ------------------------------------------------------------------ files


def is_encrypted(path):
    return str(path).lower().endswith(SUFFIX)


def meta_path(path):
    path = Path(path)
    return path.with_name(path.name[:-len(SUFFIX)] + META)


def recipients(keyring=None, path=None):
    keyring = keyring or user_keys.default()
    return [keyring.public(PURPOSE), *settings(path)["recovery"]]


def _identities(keyring, extra):
    found = list(extra)
    try:
        found += (keyring or user_keys.default()).identities(PURPOSE)
    except file_crypto.CryptoError:
        pass
    if not found:
        raise file_crypto.WrongKey(tr("Эту копию сделали на другом компьютере или под другим именем в Windows. Чтобы "
                                      "открыть её, нужен файл ключа.",
                                      "This copy was made on another computer or under another Windows name. You "
                                      "need the key file to open it."))
    return found


def _sha256(path):
    hasher = hashlib.sha256()
    with open(path, "rb") as stream:
        while chunk := stream.read(1 << 20):
            hasher.update(chunk)
    return hasher.hexdigest()


class _Digest:
    def __init__(self):
        self.hasher = hashlib.sha256()

    def write(self, data):
        self.hasher.update(data)


def protect(archive, *, keyring=None, settings_path=None):
    """Encrypt a backup zip into "<name>.zip.age" (+ ".meta.age"), check it, remove the plaintext zip.

    On any failure the encrypted files are removed and the plain zip is left untouched; the error is raised."""
    archive = Path(archive)
    keyring = keyring or user_keys.default()
    targets = recipients(keyring, settings_path)
    with zipfile.ZipFile(archive) as bundle:
        manifest = json.loads(bundle.read("manifest.json").decode("utf-8"))
    manifest["portable"] = len(targets) > 1
    encrypted = archive.with_name(archive.stem + SUFFIX)
    meta = meta_path(encrypted)
    try:
        file_crypto.encrypt_file(archive, encrypted, recipients=targets, overwrite=True)
        file_crypto.write_atomically(meta, lambda sink: file_crypto.encrypt_stream(
            io.BytesIO(json.dumps(manifest, ensure_ascii=False).encode("utf-8")), sink, recipients=targets))
        check = _Digest()
        with open(encrypted, "rb") as stream:
            file_crypto.decrypt_stream(stream, check, identities=keyring.identities(PURPOSE))
        if check.hasher.hexdigest() != _sha256(archive):
            raise file_crypto.Damaged(tr("Копия получилась с ошибкой, поэтому Яйцегейт остановился. Ваши данные на "
                                         "месте.",
                                         "The copy had an error, so Yaytsegate stopped. Your data is in place."))
    except BaseException:
        encrypted.unlink(missing_ok=True)
        meta.unlink(missing_ok=True)
        raise
    archive.unlink()
    return encrypted


def meta(path, *, keyring=None, identities=()):
    """The backup's manifest (app, created, folders, sha256, portable) from its small encrypted companion."""
    plain = file_crypto.decrypt(meta_path(path).read_bytes(), identities=_identities(keyring, identities))
    data = json.loads(plain.decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("folders"), list):
        raise ValueError(tr("Это не резервная копия Яйцегейта.", "This is not a Yaytsegate backup."))
    return data


@contextlib.contextmanager
def open_zip(path, *, keyring=None, identities=()):
    """A zipfile.ZipFile over a decrypted backup. Small ones stay in memory; big ones use a temporary file
    that is deleted when the block ends."""
    path = Path(path)
    keys = _identities(keyring, identities)
    if path.stat().st_size <= IN_MEMORY:
        buffer = io.BytesIO()
        with open(path, "rb") as stream:
            file_crypto.decrypt_stream(stream, buffer, identities=keys)
        buffer.seek(0)
        with zipfile.ZipFile(buffer) as bundle:
            yield bundle
        return
    with tempfile.TemporaryFile(prefix="yg-restore-") as buffer:
        with open(path, "rb") as stream:
            file_crypto.decrypt_stream(stream, buffer, identities=keys)
        buffer.seek(0)
        with zipfile.ZipFile(buffer) as bundle:
            yield bundle


def remove(path):
    """Delete an encrypted backup and its companion."""
    path = Path(path)
    path.unlink()
    meta_path(path).unlink(missing_ok=True)


def name_parts(path):
    """(app slug, created) guessed from "<slug>-YYYYmmdd-HHMMSS.zip.age" when the key is missing."""
    stem = Path(path).name[:-len(SUFFIX)]
    found = re.fullmatch(r"(.+)-(\d{8}-\d{6})(?:-\d+)?", stem)
    try:
        return found.group(1), time.mktime(time.strptime(found.group(2), "%Y%m%d-%H%M%S"))
    except (AttributeError, ValueError):
        return stem, Path(path).stat().st_mtime
