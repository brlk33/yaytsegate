"""file_crypto against the official age test vectors (C2SP CCTV, testdata/age-cctv).

Each vector says what decrypting must give: success with a payload hash, or a specific failure. "armor failure" and "header failure" are
the same error to our callers (Damaged / NotAge), as the vector README allows.
"""
import collections
import hashlib
import io
from pathlib import Path
import unittest
import zlib

import file_crypto as fc

VECTORS = Path(__file__).with_name("testdata") / "age-cctv"


class _Digest:
    def __init__(self):
        self.hasher = hashlib.sha256()

    def write(self, data):
        self.hasher.update(data)


def load(path):
    raw = path.read_bytes()
    head, body = raw.split(b"\n\n", 1)
    meta = collections.defaultdict(list)
    for line in head.decode("utf-8").splitlines():
        key, value = line.split(": ", 1)
        meta[key].append(value)
    if meta.get("compressed") == ["zlib"]:
        body = zlib.decompress(body)
    return meta, body


def outcome(meta, body, sink):
    try:
        fc.decrypt_stream(io.BytesIO(body), sink, identities=meta.get("identity", []),
                          passphrase=(meta.get("passphrase") or [None])[0])
    except fc.WrongKey:
        return "no match"
    except fc.Damaged as error:
        text = str(error)
        if "header MAC" in text:
            return "HMAC failure"
        if "nonce" in text:
            return "header failure"
        if any(word in text for word in ("chunk", "truncated", "empty last")):
            return "payload failure"
        return "header failure"
    except fc.CryptoError:
        return "header failure"
    return "success"


class AgeVectorTests(unittest.TestCase):
    def test_official_vectors(self):
        files = [path for path in sorted(VECTORS.iterdir()) if path.name != "SOURCE.txt"]
        self.assertGreater(len(files), 100)
        checked = 0
        for path in files:
            meta, body = load(path)
            with self.subTest(vector=path.name):
                sink = _Digest()
                got = outcome(meta, body, sink)
                alias = {"armor failure": "header failure"}
                expected = meta["expect"][0]
                self.assertEqual(alias.get(got, got), alias.get(expected, expected), meta.get("comment"))
                if expected in ("success", "payload failure") and "payload" in meta:
                    self.assertEqual(sink.hasher.hexdigest(), meta["payload"][0])
                checked += 1
        self.assertEqual(checked, len(files))

    def test_hybrid_round_trip_and_no_silent_downgrade(self):
        key = fc.new_hybrid_identity()
        public = fc.to_public(key)
        self.assertTrue(public.startswith("age1pq1"))
        encrypted = fc.encrypt(b"hybrid", recipients=[public])
        self.assertEqual(fc.decrypt(encrypted, identities=[fc.new_identity(), key]), b"hybrid")
        with self.assertRaises(fc.CryptoError):
            fc.encrypt(b"mixed", recipients=[public, fc.to_public(fc.new_identity())])

    def test_our_files_round_trip_through_vector_identities(self):
        # A vector identity (made by the reference tool) works as a recipient for files we write.
        meta, _body = load(VECTORS / "x25519")
        identity = meta["identity"][0]
        sealed = fc.encrypt(b"interop", recipients=[fc.to_public(identity)])
        self.assertEqual(fc.decrypt(sealed, identities=[identity]), b"interop")


if __name__ == "__main__":
    unittest.main()
