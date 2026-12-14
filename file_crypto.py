"""Files encrypted in the age v1 format (https://age-encryption.org/v1), readable by `age`, `rage` and other tools.

Only the file format is written here. Every primitive comes from the `cryptography` library, which the
app already ships: X25519, HKDF-SHA-256, HMAC-SHA-256, ChaCha20-Poly1305 and scrypt. No extra
dependency, so the installer does not grow.

Two ways to lock a file:
* a passphrase (age "scrypt" stanza): the person who gets the file needs the passphrase;
* recipients' public keys (classic X25519 or hybrid ML-KEM-768 + X25519): only the holders of the private keys can open it.

    encrypt_file(path, passphrase="...")             -> path + ".age"
    encrypt_file(path, recipients=["age1..."])       -> path + ".age"
    decrypt_file(path_age, passphrase="...")         -> the original file next to it
    decrypt_file(path_age, identities=["AGE-SECRET-KEY-1..."])
    new_identity() -> "AGE-SECRET-KEY-1..."; to_public(identity) -> "age1..."

Files are written to "<target>.part" first and renamed only when complete, so a failure never leaves a
half-written file under the real name. A decrypted ".part" that fails its check is removed.
"""
import base64
import hashlib
import hmac
import io
import os
from pathlib import Path
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, hpke
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from i18n import tr

INTRO = b"age-encryption.org/v1\n"
ARMOR_BEGIN = b"-----BEGIN AGE ENCRYPTED FILE-----"
ARMOR_END = b"-----END AGE ENCRYPTED FILE-----"
X25519_LABEL = b"age-encryption.org/v1/X25519"
SCRYPT_LABEL = b"age-encryption.org/v1/scrypt"
CHUNK = 64 * 1024
TAG = 16
SEALED_CHUNK = CHUNK + TAG
DEFAULT_WORK = 18        # scrypt N = 2**18: about a second and 256 MiB, as the reference age tool does
MAX_WORK = 22            # refuse files that would make us spend minutes and gigabytes on one passphrase try
MAX_LINE = 4096
MAX_STANZAS = 256
MAX_ARMOR = 256 * 1024 * 1024     # armored files are decoded in memory; bigger ones should be binary
SUFFIX = ".age"
RECIPIENT_HRP = "age"
IDENTITY_HRP = "age-secret-key-"


class CryptoError(ValueError):
    """Something the user can be told in plain words (str(error) is that text)."""


class NotAge(CryptoError):
    pass


class WrongKey(CryptoError):
    pass


class Damaged(CryptoError):
    pass


def _not_age():
    return NotAge(tr("Это не зашифрованный файл формата age.", "This is not an age-encrypted file."))


def _damaged(detail=""):
    return Damaged(tr("Файл повреждён или изменён после шифрования.", "The file is damaged or was changed after "
                      "encryption.") + (f" ({detail})" if detail else ""))


# ------------------------------------------------------------------ Bech32 (BIP 173), used for age keys

_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    generator = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    check = 1
    for value in values:
        top = check >> 25
        check = (check & 0x1FFFFFF) << 5 ^ value
        for index in range(5):
            check ^= generator[index] if (top >> index) & 1 else 0
    return check


def _expand(hrp):
    return [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]


def _convert(data, source, target, pad):
    accumulator, bits, result, top = 0, 0, [], (1 << target) - 1
    for value in data:
        accumulator = (accumulator << source) | value
        bits += source
        while bits >= target:
            bits -= target
            result.append((accumulator >> bits) & top)
    if pad and bits:
        result.append((accumulator << (target - bits)) & top)
    elif not pad and (bits >= source or (accumulator << (target - bits)) & top):
        raise ValueError("bad padding")
    return result


def bech32_encode(hrp, data):
    values = _convert(data, 8, 5, True)
    checksum = _polymod(_expand(hrp) + values + [0] * 6) ^ 1
    values += [(checksum >> 5 * (5 - index)) & 31 for index in range(6)]
    return hrp + "1" + "".join(_CHARSET[value] for value in values)


def bech32_decode(text):
    """(hrp, bytes) of a Bech32 string; ValueError if it is not valid. No 90-character limit (age keys)."""
    if text.lower() != text and text.upper() != text:
        raise ValueError("mixed case")
    text = text.lower()
    split = text.rfind("1")
    if split < 1 or split + 7 > len(text) or any(not 33 <= ord(char) <= 126 for char in text):
        raise ValueError("bad bech32")
    hrp, rest = text[:split], text[split + 1:]
    if any(char not in _CHARSET for char in rest):
        raise ValueError("bad character")
    values = [_CHARSET.index(char) for char in rest]
    if _polymod(_expand(hrp) + values) != 1:
        raise ValueError("bad checksum")
    return hrp, bytes(_convert(values[:-6], 5, 8, False))


# ------------------------------------------------------------------ keys


def _bad_key(text):
    shown = text if len(text) < 24 or not text.upper().startswith("AGE-SECRET") else "AGE-SECRET-KEY-…"
    return CryptoError(tr(f"Это не ключ age: {shown}", f"This is not an age key: {shown}"))


PQ_ID = "age-secret-key-pq-"
PQ_RECIPIENT = "age1pq"
PQ_TYPE = b"mlkem768x25519"
PQ_INFO = b"age-encryption.org/" + PQ_TYPE
PQ_SUITE = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.CHACHA20_POLY1305)


def new_hybrid_identity():
    """C2SP age v1.1 hybrid identity. Only the 32-byte X-Wing seed is stored."""
    return bech32_encode(PQ_ID, secrets.token_bytes(32)).upper()


def _components(seed):
    expanded = hashlib.shake_256(seed).digest(96)
    return (MLKEM768PrivateKey.from_seed_bytes(expanded[:64]),
            X25519PrivateKey.from_private_bytes(expanded[64:]))


def _hybrid_public(raw):
    return hpke.MLKEM768X25519PublicKey(MLKEM768PublicKey.from_public_bytes(raw[:1184]),
                                        X25519PublicKey.from_public_bytes(raw[1184:]))


def new_identity():
    """A new private key, "AGE-SECRET-KEY-1..."; keep it secret."""
    return bech32_encode(IDENTITY_HRP, secrets.token_bytes(32)).upper()


def _identity_key(text):
    try:
        hrp, raw = bech32_decode(text.strip())
    except ValueError:
        raise _bad_key(text) from None
    if hrp == PQ_ID and len(raw) == 32:
        return hpke.MLKEM768X25519PrivateKey(*_components(raw))
    if hrp != IDENTITY_HRP or len(raw) != 32:
        raise _bad_key(text)
    return X25519PrivateKey.from_private_bytes(raw)


def _public_bytes(key):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def to_public(identity):
    """The public key "age1..." for a private key; it can be given to anyone."""
    key = _identity_key(identity)
    if isinstance(key, hpke.MLKEM768X25519PrivateKey):
        ml, x = _components(bech32_decode(identity.strip())[1])
        return bech32_encode(PQ_RECIPIENT, ml.public_key().public_bytes_raw() + x.public_key().public_bytes_raw())
    return bech32_encode(RECIPIENT_HRP, _public_bytes(key.public_key()))


def check_recipient(text):
    """The recipient in canonical form; CryptoError if it is not a supported age public key."""
    text = (text or "").strip()
    try:
        hrp, raw = bech32_decode(text)
        if hrp == PQ_RECIPIENT and len(raw) == 1216:
            _hybrid_public(raw)
            return bech32_encode(hrp, raw)
    except ValueError:
        raise _bad_key(text) from None
    if hrp != RECIPIENT_HRP or len(raw) != 32:
        raise _bad_key(text)
    return bech32_encode(RECIPIENT_HRP, raw)


def is_identity(text):
    try:
        _identity_key(text)
        return True
    except CryptoError:
        return False


def is_recipient(text):
    try:
        check_recipient(text)
        return True
    except CryptoError:
        return False


def identities_from_text(text):
    """Private keys found in an identity file (lines starting with "#" are comments, as in age-keygen output)."""
    found = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            _identity_key(line)
            found.append(line)
    return found


# ------------------------------------------------------------------ format pieces


def _b64(data):
    return base64.b64encode(data).rstrip(b"=")


def _unb64(text):
    if b"=" in text or len(text) % 4 == 1:
        raise _damaged("base64")
    try:
        raw = base64.b64decode(text + b"=" * (-len(text) % 4), validate=True)
    except ValueError:
        raise _damaged("base64") from None
    if _b64(raw) != text:
        raise _damaged("base64")
    return raw


def _hkdf(key, salt, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(key)


def _wrap(key, file_key):
    return ChaCha20Poly1305(key).encrypt(b"\0" * 12, file_key, None)


def _unwrap(key, body):
    try:
        return ChaCha20Poly1305(key).decrypt(b"\0" * 12, body, None)
    except InvalidTag:
        return None


def _scrypt(passphrase, salt, work):
    if not passphrase:
        raise CryptoError(tr("Пустая парольная фраза не защищает файл.", "An empty passphrase does not protect a file."))
    secret = passphrase.encode("utf-8") if isinstance(passphrase, str) else bytes(passphrase)
    return Scrypt(salt=SCRYPT_LABEL + salt, length=32, n=1 << work, r=8, p=1).derive(secret)


def _stanza(kind, args, body):
    line = b"-> " + b" ".join([kind, *args]) + b"\n"
    encoded = _b64(body)
    lines = [encoded[start:start + 64] for start in range(0, len(encoded), 64)]
    if not lines or len(lines[-1]) == 64:
        lines.append(b"")
    return line + b"".join(part + b"\n" for part in lines)


def _read_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        part = stream.read(size - len(data))
        if not part:
            break
        data += part
    return bytes(data)


def _nonce(counter, last):
    return counter.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


def _header(stanzas, file_key):
    raw = INTRO + b"".join(stanzas) + b"---"
    mac = hmac.new(_hkdf(file_key, b"", b"header"), raw, "sha256").digest()
    return raw + b" " + _b64(mac) + b"\n"


def _readline(stream):
    line = stream.readline(MAX_LINE)
    if not line.endswith(b"\n"):
        raise _damaged("header")
    return line


def _parse_header(stream):
    """([(type, [args], body)], header bytes covered by the MAC, mac)."""
    first = stream.readline(MAX_LINE)
    if first != INTRO:
        raise _not_age()
    raw, stanzas = bytearray(first), []
    while True:
        line = _readline(stream)
        if line.startswith(b"---"):
            if not line.startswith(b"--- "):
                raise _damaged("header")
            raw += b"---"
            mac = _unb64(line[4:-1])
            if len(mac) != 32 or not stanzas:
                raise _damaged("header")
            return stanzas, bytes(raw), mac
        if not line.startswith(b"-> ") or len(stanzas) >= MAX_STANZAS:
            raise _damaged("header")
        raw += line
        args = line[3:-1].split(b" ")
        if any(not arg or any(not 33 <= byte <= 126 for byte in arg) for arg in args):
            raise _damaged("header")
        parts = []
        while True:
            body = _readline(stream)
            raw += body
            text = body[:-1]
            if len(text) > 64:
                raise _damaged("header")
            parts.append(text)
            if len(text) < 64:
                break
        stanzas.append((args[0], args[1:], _unb64(b"".join(parts))))


def _dearmor(stream):
    """A binary stream for an ASCII-armored age file, or the stream itself if it is not armored.

    Armor is strict, as in the reference implementation: whitespace only before BEGIN and after END, LF or CRLF
    line ends, 64-column lines with a non-empty last one, canonical padded base64."""
    leading = b""
    while len(leading) < MAX_LINE:
        byte = stream.read(1)
        if byte not in (b" ", b"\t", b"\r", b"\n"):
            leading += byte
            break
        leading += byte
    start = leading + stream.read(len(ARMOR_BEGIN) - 1)
    if not start.lstrip(b" \t\r\n").startswith(ARMOR_BEGIN):
        return io.BufferedReader(_Prefixed(start, stream))
    text = (start + stream.read(MAX_ARMOR + 1)).lstrip(b" \t\r\n")
    if len(text) > MAX_ARMOR:
        raise _damaged("armor")
    end = text.find(ARMOR_END)
    if end < 0 or text[end + len(ARMOR_END):].strip(b" \t\r\n"):
        raise _damaged("armor")
    lines = text[:end].split(b"\n")
    lines = [line[:-1] if line.endswith(b"\r") else line for line in lines]
    if lines[0] != ARMOR_BEGIN or lines[-1] != b"":
        raise _damaged("armor")
    data = lines[1:-1]
    if any(len(line) != 64 for line in data[:-1]) or (data and not 0 < len(data[-1]) <= 64):
        raise _damaged("armor")
    joined = b"".join(data)
    try:
        raw = base64.b64decode(joined, validate=True)
    except ValueError:
        raise _damaged("armor") from None
    if base64.b64encode(raw) != joined:
        raise _damaged("armor")
    return io.BytesIO(raw)


class _Prefixed(io.RawIOBase):
    """A readable stream that first returns `prefix`, then the rest of `stream`."""

    def __init__(self, prefix, stream):
        self.prefix, self.stream = prefix, stream

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.prefix:
            size = min(len(buffer), len(self.prefix))
            buffer[:size] = self.prefix[:size]
            self.prefix = self.prefix[size:]
            return size
        data = self.stream.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)


# ------------------------------------------------------------------ streams


def encrypt_stream(source, sink, *, recipients=(), passphrase=None, work=DEFAULT_WORK):
    """Read plaintext from `source`, write an age file to `sink`. Exactly one of recipients / passphrase."""
    recipients = [check_recipient(item) for item in recipients]
    if bool(recipients) == bool(passphrase):
        raise CryptoError(tr("Нужна либо парольная фраза, либо ключи получателей.",
                             "Give either a passphrase or recipients' keys."))
    file_key = secrets.token_bytes(16)
    stanzas = []
    if passphrase:
        if not 1 <= work <= MAX_WORK:
            raise CryptoError("work factor")
        salt = secrets.token_bytes(16)
        stanzas.append(_stanza(b"scrypt", [_b64(salt), str(work).encode()], _wrap(_scrypt(passphrase, salt, work),
                                                                                       file_key)))
    if len({r.startswith("age1pq1") for r in recipients}) > 1:
        raise CryptoError(tr("Используй ключи одного типа. Старый ключ ослабит защиту.",
                             "Use one key type. A legacy key would weaken protection."))
    for recipient in dict.fromkeys(recipients):
        hrp, public = bech32_decode(recipient)
        if hrp == PQ_RECIPIENT:
            sealed = PQ_SUITE.encrypt(file_key, _hybrid_public(public), PQ_INFO)
            stanzas.append(_stanza(PQ_TYPE, [_b64(sealed[:1120])], sealed[1120:]))
            continue
        ephemeral = X25519PrivateKey.generate()
        share = _public_bytes(ephemeral.public_key())
        shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(public))
        stanzas.append(_stanza(b"X25519", [_b64(share)], _wrap(_hkdf(shared, share + public, X25519_LABEL), file_key)))
    sink.write(_header(stanzas, file_key))
    nonce = secrets.token_bytes(16)
    sink.write(nonce)
    cipher = ChaCha20Poly1305(_hkdf(file_key, nonce, b"payload"))
    counter, current = 0, _read_exact(source, CHUNK)
    while True:
        following = _read_exact(source, CHUNK) if len(current) == CHUNK else b""
        last = not following
        sink.write(cipher.encrypt(_nonce(counter, last), current, None))
        if last:
            return
        counter, current = counter + 1, following


def _file_key(stanzas, identities, passphrase, max_work):
    kinds = [stanza[0] for stanza in stanzas]
    if b"scrypt" in kinds:
        if len(stanzas) != 1:
            raise _damaged("scrypt")
        _kind, args, body = stanzas[0]
        if len(args) != 2 or not args[1].isdigit() or args[1].startswith(b"0") or len(body) != 32:
            raise _damaged("scrypt")
        salt, work = _unb64(args[0]), int(args[1])
        if len(salt) != 16:
            raise _damaged("scrypt")
        if not passphrase:
            raise WrongKey(tr("Файл закрыт парольной фразой — введи её.", "The file is locked with a passphrase — "
                              "enter it."))
        if work > max_work:
            raise CryptoError(tr("Параметры пароля в файле слишком тяжёлые — такой файл не открываем.",
                                 "The file asks for too much work to check the passphrase — not opening it."))
        file_key = _unwrap(_scrypt(passphrase, salt, work), body)
        if file_key is None:
            raise WrongKey(tr("Парольная фраза не подходит.", "Wrong passphrase."))
        return file_key
    keys = [_identity_key(item) for item in identities]
    for kind, args, body in stanzas:
        if kind == PQ_TYPE:
            if len(args) != 1 or len(body) != 32:
                raise _damaged("hybrid")
            enc = _unb64(args[0])
            if len(enc) != 1120:
                raise _damaged("hybrid")
            # HPKE reports both malformed low-order shares and unrelated recipients as InvalidTag.
            # age requires a malformed header to be rejected even when more recipients follow.
            try:
                X25519PrivateKey.generate().exchange(X25519PublicKey.from_public_bytes(enc[-32:]))
            except ValueError:
                raise _damaged("hybrid") from None
            for key in keys:
                if isinstance(key, hpke.MLKEM768X25519PrivateKey):
                    try:
                        return PQ_SUITE.decrypt(enc + body, key, PQ_INFO)
                    except InvalidTag:
                        continue
                    except ValueError:
                        raise _damaged("hybrid") from None
            continue
        if kind != b"X25519":
            continue
        if len(args) != 1 or len(body) != 32:
            raise _damaged("X25519")
        share = _unb64(args[0])
        if len(share) != 32:
            raise _damaged("X25519")
        for key in keys:
            if not isinstance(key, X25519PrivateKey):
                continue
            try:
                shared = key.exchange(X25519PublicKey.from_public_bytes(share))
            except ValueError:
                raise _damaged("X25519") from None
            if not any(shared):
                raise _damaged("X25519")
            file_key = _unwrap(_hkdf(shared, share + _public_bytes(key.public_key()), X25519_LABEL), body)
            if file_key is not None:
                return file_key
    if passphrase and not keys:
        raise WrongKey(tr("Файл закрыт ключом, а не паролем.", "The file is locked with a key, not a passphrase."))
    raise WrongKey(tr("Ни один из твоих ключей не подходит к этому файлу.", "None of your keys opens this file."))


def decrypt_stream(source, sink, *, identities=(), passphrase=None, max_work=MAX_WORK):
    """Read an age file (binary or armored) from `source`, write the plaintext to `sink`.

    Each 64 KiB chunk is checked before it is written; on Damaged the caller must discard what `sink` got."""
    source = _dearmor(source)
    stanzas, raw, mac = _parse_header(source)
    file_key = _file_key(stanzas, identities, passphrase, max_work)
    if not hmac.compare_digest(hmac.new(_hkdf(file_key, b"", b"header"), raw, "sha256").digest(), mac):
        raise _damaged("header MAC")
    nonce = _read_exact(source, 16)
    if len(nonce) != 16:
        raise _damaged("nonce")
    cipher = ChaCha20Poly1305(_hkdf(file_key, nonce, b"payload"))
    counter, current = 0, _read_exact(source, SEALED_CHUNK)
    while True:
        following = _read_exact(source, SEALED_CHUNK) if len(current) == SEALED_CHUNK else b""
        last = not following
        if len(current) < TAG:
            raise _damaged("truncated")
        try:
            plain = cipher.decrypt(_nonce(counter, last), current, None)
        except InvalidTag:
            # The chunk may be genuine but in the wrong place (final chunk with data after it, or the file
            # ends without a final chunk). Like the reference reader, release it and then report the damage.
            if not last or len(current) == SEALED_CHUNK:   # only full chunks can be non-final
                try:
                    sink.write(cipher.decrypt(_nonce(counter, not last), current, None))
                except InvalidTag:
                    pass
            raise _damaged(f"chunk {counter}") from None
        if last and not plain and counter:
            raise _damaged("empty last chunk")
        sink.write(plain)
        if last:
            return
        counter, current = counter + 1, following


def encrypt(data, **options):
    sink = io.BytesIO()
    encrypt_stream(io.BytesIO(data), sink, **options)
    return sink.getvalue()


def decrypt(data, **options):
    sink = io.BytesIO()
    decrypt_stream(io.BytesIO(data), sink, **options)
    return sink.getvalue()


# ------------------------------------------------------------------ files


def free_name(path):
    """`path` itself if nothing is there, else "name (2).ext", "name (3).ext"... Never overwrites."""
    path = Path(path)
    if not path.exists():
        return path
    stem, suffix = (path.name[:-len(SUFFIX)], SUFFIX) if path.name.endswith(SUFFIX) else (path.stem, path.suffix)
    for number in range(2, 10000):
        candidate = path.with_name(f"{stem} ({number}){suffix}")
        if not candidate.exists():
            return candidate
    raise CryptoError(tr("Не нашлось свободного имени файла.", "No free file name."))


def write_atomically(target, produce):
    """Call produce(binary stream) on "<target>.part", then rename it to `target`. Removes the part on failure."""
    target = Path(target)
    partial = target.with_name(target.name + ".part")
    try:
        with open(partial, "wb") as sink:
            produce(sink)
            sink.flush()
            os.fsync(sink.fileno())
        os.replace(partial, target)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    return target


def encrypt_file(source, target=None, *, recipients=(), passphrase=None, work=DEFAULT_WORK, overwrite=False):
    """Encrypt a file into `target` (default: "<source>.age" next to it, never replacing another file)."""
    source = Path(source)
    target = Path(target) if target else source.with_name(source.name + SUFFIX)
    if not overwrite:
        target = free_name(target)
    with open(source, "rb") as stream:
        return write_atomically(target, lambda sink: encrypt_stream(stream, sink, recipients=recipients,
                                                                    passphrase=passphrase, work=work))


def decrypt_file(source, target=None, *, identities=(), passphrase=None, max_work=MAX_WORK, overwrite=False):
    """Decrypt an age file into `target` (default: the name without ".age", never replacing another file)."""
    source = Path(source)
    if target is None:
        name = source.name[:-len(SUFFIX)] if source.name.lower().endswith(SUFFIX) and len(source.name) > 4 else \
            source.name + ".decrypted"
        target = source.with_name(name)
    target = Path(target)
    if not overwrite:
        target = free_name(target)
    with open(source, "rb") as stream:
        return write_atomically(target, lambda sink: decrypt_stream(stream, sink, identities=identities,
                                                                    passphrase=passphrase, max_work=max_work))


def is_age(path):
    try:
        with open(path, "rb") as stream:
            start = stream.read(len(ARMOR_BEGIN))
        return start.startswith(INTRO) or start == ARMOR_BEGIN
    except OSError:
        return False


def inspect(path):
    """How a file is locked, without a key: {"passphrase": bool, "recipients": number of key stanzas}."""
    with open(path, "rb") as stream:
        stanzas = _parse_header(_dearmor(stream))[0]
    kinds = [stanza[0] for stanza in stanzas]
    return {"passphrase": b"scrypt" in kinds, "recipients": kinds.count(b"X25519") + kinds.count(PQ_TYPE)}


def encrypt_for_sending(paths, folder, *, recipients=(), passphrase=None, work=DEFAULT_WORK):
    """Encrypt each file into `folder` (e.g. the send-prep outbox) as "<name>.age". Originals stay as they are.

    For "clean and encrypt" the window first runs the cleaning step (send_prep / image_meta) and passes its
    output files here."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    return [encrypt_file(path, folder / (Path(path).name + SUFFIX), recipients=recipients, passphrase=passphrase,
                         work=work) for path in paths]


def instructions(passphrase):
    """Plain words for the person who sends the file: how the recipient opens it and how to share the secret."""
    if passphrase:
        return tr(
            "Файл зашифрован в формате age паролем. Получателю нужна программа age (age-encryption.org) или "
            "Яйцегейт: «age -d файл.age > файл» и ввести пароль.\n"
            "Пароль не отправляй тем же путём, что и файл: если письмо или чат прочитают, прочитают и пароль. "
            "Скажи его голосом, при встрече или через другой мессенджер.\n"
            "Обычный сайт или облако не сможет показать или обработать зашифрованный файл — шифруй только то, что "
            "будет открывать человек.",
            "The file is encrypted in the age format with a passphrase. The recipient needs the age tool "
            "(age-encryption.org) or Yaytsegate: “age -d file.age > file” and enter the passphrase.\n"
            "Do not send the passphrase the same way as the file: whoever reads that email or chat reads it too. "
            "Say it by voice, in person or over a different messenger.\n"
            "An ordinary website or cloud cannot show or process an encrypted file — encrypt only what a person will "
            "open.")
    return tr(
        "Файл зашифрован в формате age для ключа получателя (age1…). Открыть его сможет только владелец "
        "закрытого ключа: «age -d -i ключ.txt файл.age > файл».\n"
        "Пароль передавать не нужно. Сверь публичный ключ с получателем по другому каналу, чтобы не зашифровать "
        "для чужого ключа.\n"
        "Обычный сайт или облако не сможет показать или обработать зашифрованный файл.",
        "The file is encrypted in the age format for the recipient's key (age1…). Only the holder of the private key "
        "can open it: “age -d -i key.txt file.age > file”.\n"
        "No password needs to be shared. Check the public key with the recipient over another channel so you do not "
        "encrypt for someone else's key.\n"
        "An ordinary website or cloud cannot show or process an encrypted file.")
