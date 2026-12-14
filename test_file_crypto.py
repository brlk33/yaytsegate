import io
import os
from pathlib import Path
import tempfile
import unittest

import file_crypto as fc

FAST = 10   # scrypt work factor for tests; real files use 18


class Bech32Tests(unittest.TestCase):
    def test_known_bip173_strings(self):
        for valid in ("A12UEL5L", "a12uel5l", "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
                      "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w"):
            fc.bech32_decode(valid)
        for invalid in ("A1G7SGD8", "a12UEL5L", "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxx", "1qzzfhee"):
            with self.assertRaises(ValueError):
                fc.bech32_decode(invalid)

    def test_round_trip(self):
        data = bytes(range(32))
        text = fc.bech32_encode("age", data)
        self.assertEqual(fc.bech32_decode(text), ("age", data))


class KeyTests(unittest.TestCase):
    def test_identity_and_recipient(self):
        identity = fc.new_identity()
        self.assertTrue(identity.startswith("AGE-SECRET-KEY-1"))
        public = fc.to_public(identity)
        self.assertTrue(public.startswith("age1"))
        self.assertEqual(len(public), 62)
        self.assertEqual(fc.check_recipient(" " + public.upper() + "\n"), public)
        self.assertTrue(fc.is_identity(identity) and fc.is_recipient(public))
        self.assertFalse(fc.is_recipient(identity) or fc.is_identity(public))

    def test_bad_key_message_does_not_echo_secret(self):
        identity = fc.new_identity()
        with self.assertRaises(fc.CryptoError) as caught:
            fc.check_recipient(identity)
        self.assertNotIn(identity[20:], str(caught.exception))

    def test_identity_file_comments(self):
        identity = fc.new_identity()
        text = f"# created: now\n# public key: {fc.to_public(identity)}\n{identity}\n"
        self.assertEqual(fc.identities_from_text(text), [identity])


class FormatTests(unittest.TestCase):
    def sizes(self):
        return [0, 1, fc.CHUNK - 1, fc.CHUNK, fc.CHUNK + 1, 2 * fc.CHUNK, 3 * fc.CHUNK + 17]

    def test_passphrase_round_trip_all_chunk_edges(self):
        for size in self.sizes():
            data = os.urandom(size)
            sealed = fc.encrypt(data, passphrase="correct horse", work=FAST)
            self.assertTrue(sealed.startswith(b"age-encryption.org/v1\n-> scrypt "))
            self.assertEqual(fc.decrypt(sealed, passphrase="correct horse"), data, size)

    def test_payload_length_matches_age_stream(self):
        for size in self.sizes():
            sealed = fc.encrypt(os.urandom(size), recipients=[fc.to_public(fc.new_identity())])
            header_end = sealed.index(b"\n", sealed.index(b"\n---") + 1) + 1
            chunks = max(1, -(-size // fc.CHUNK))
            self.assertEqual(len(sealed) - header_end, 16 + size + chunks * fc.TAG, size)

    def test_recipients_round_trip_and_multiple(self):
        alice, bob, eve = fc.new_identity(), fc.new_identity(), fc.new_identity()
        data = b"secret plan" * 1000
        sealed = fc.encrypt(data, recipients=[fc.to_public(alice), fc.to_public(bob)])
        self.assertEqual(sealed.count(b"\n-> X25519 "), 2)
        self.assertEqual(fc.decrypt(sealed, identities=[bob]), data)
        self.assertEqual(fc.decrypt(sealed, identities=[eve, alice]), data)
        with self.assertRaises(fc.WrongKey):
            fc.decrypt(sealed, identities=[eve])

    def test_wrong_passphrase(self):
        sealed = fc.encrypt(b"x", passphrase="one", work=FAST)
        with self.assertRaises(fc.WrongKey):
            fc.decrypt(sealed, passphrase="two")
        with self.assertRaises(fc.WrongKey):
            fc.decrypt(sealed, identities=[fc.new_identity()])

    def test_needs_exactly_one_method(self):
        with self.assertRaises(fc.CryptoError):
            fc.encrypt(b"x")
        with self.assertRaises(fc.CryptoError):
            fc.encrypt(b"x", passphrase="p", recipients=[fc.to_public(fc.new_identity())])

    def test_scrypt_work_is_capped(self):
        sealed = fc.encrypt(b"x", passphrase="p", work=FAST)
        with self.assertRaises(fc.CryptoError):
            fc.decrypt(sealed, passphrase="p", max_work=FAST - 1)

    def test_tampering_is_detected_everywhere(self):
        identity = fc.new_identity()
        sealed = bytearray(fc.encrypt(os.urandom(fc.CHUNK + 100), recipients=[fc.to_public(identity)]))
        header_end = sealed.index(b"\n", sealed.index(b"\n---") + 1) + 1
        for position in (30, header_end - 5, header_end + 3, header_end + 20, len(sealed) - 1):
            broken = bytearray(sealed)
            broken[position] ^= 0x01
            with self.assertRaises(fc.CryptoError, msg=position):
                fc.decrypt(bytes(broken), identities=[identity])
        for cut in (header_end + 10, header_end + 16 + fc.SEALED_CHUNK, len(sealed) - 1):
            with self.assertRaises(fc.Damaged, msg=cut):
                fc.decrypt(bytes(sealed[:cut]), identities=[identity])
        with self.assertRaises(fc.Damaged):   # extra data after the last chunk
            fc.decrypt(bytes(sealed) + b"x" * 40, identities=[identity])

    def test_dropping_whole_last_chunk_is_detected(self):
        identity = fc.new_identity()
        sealed = fc.encrypt(os.urandom(2 * fc.CHUNK + 5), recipients=[fc.to_public(identity)])
        with self.assertRaises(fc.Damaged):
            fc.decrypt(sealed[:-(5 + fc.TAG)], identities=[identity])

    def test_not_age(self):
        with self.assertRaises(fc.NotAge):
            fc.decrypt(b"hello world\n", passphrase="p")

    def test_armored_input(self):
        import base64
        identity = fc.new_identity()
        sealed = fc.encrypt(b"armored", recipients=[fc.to_public(identity)])
        body = base64.b64encode(sealed)
        lines = b"\n".join(body[i:i + 64] for i in range(0, len(body), 64))
        armored = fc.ARMOR_BEGIN + b"\n" + lines + b"\n" + fc.ARMOR_END + b"\n"
        self.assertEqual(fc.decrypt(armored, identities=[identity]), b"armored")

    def test_header_stanza_wrapping(self):
        line = fc._stanza(b"t", [b"a"], b"\0" * 48)   # 64 base64 chars → needs a final empty line
        self.assertTrue(line.endswith(b"\n\n"))
        stanzas, _raw, _mac = fc._parse_header(io.BytesIO(
            fc.INTRO + line + b"--- " + fc._b64(b"\0" * 32) + b"\n"))
        self.assertEqual(stanzas[0][2], b"\0" * 48)


class FileTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)

    def tearDown(self):
        self.folder.cleanup()

    def test_encrypt_and_decrypt_files_without_overwriting(self):
        source = self.root / "отчёт.pdf"
        source.write_bytes(b"%PDF" + os.urandom(1000))
        sealed = fc.encrypt_file(source, passphrase="pass phrase", work=FAST)
        self.assertEqual(sealed.name, "отчёт.pdf.age")
        self.assertTrue(fc.is_age(sealed))
        self.assertEqual(fc.inspect(sealed), {"passphrase": True, "recipients": 0})
        again = fc.encrypt_file(source, passphrase="pass phrase", work=FAST)
        self.assertEqual(again.name, "отчёт.pdf (2).age")
        opened = fc.decrypt_file(sealed, passphrase="pass phrase")
        self.assertEqual(opened.name, "отчёт (2).pdf")          # the original is not replaced
        self.assertEqual(opened.read_bytes(), source.read_bytes())
        self.assertEqual(sorted(path.name for path in self.root.glob("*.part")), [])

    def test_failed_decrypt_leaves_no_partial_plaintext(self):
        identity = fc.new_identity()
        source = self.root / "big.bin"
        source.write_bytes(os.urandom(3 * fc.CHUNK))
        sealed = fc.encrypt_file(source, recipients=[fc.to_public(identity)])
        data = bytearray(sealed.read_bytes())
        data[-3] ^= 1
        sealed.write_bytes(bytes(data))
        with self.assertRaises(fc.Damaged):
            fc.decrypt_file(sealed, self.root / "out.bin", identities=[identity])
        self.assertEqual([path.name for path in self.root.iterdir()], ["big.bin", "big.bin.age"])

    def test_encrypt_for_sending(self):
        files = []
        for name in ("a.jpg", "b.txt"):
            (self.root / name).write_bytes(name.encode())
            files.append(self.root / name)
        out = fc.encrypt_for_sending(files, self.root / "outbox", recipients=[fc.to_public(fc.new_identity())])
        self.assertEqual([path.name for path in out], ["a.jpg.age", "b.txt.age"])
        self.assertTrue(all(path.exists() for path in files))

    def test_instructions_warn_about_sharing_passphrase(self):
        self.assertIn("age", fc.instructions(True))
        self.assertTrue(fc.instructions(False))


if __name__ == "__main__":
    unittest.main()
