"""Tests for the vault format. Run from the repo root:

    python3 -m unittest discover -s tests -v
"""
import os
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.exceptions import InvalidTag  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC  # noqa: E402

import InstantENCDEC as cv  # noqa: E402

PASSWORD = "correct horse battery"
PLAINTEXT = b"quarterly numbers\n" * 50


def make_v1_vault(plaintext: bytes, password: str) -> bytes:
    """Build a vault exactly the way version 1 of the tool did."""
    salt, nonce = os.urandom(16), os.urandom(12)
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480000).derive(
        password.encode("utf-8"))
    return salt + nonce + AESGCM(key).encrypt(nonce=nonce, data=plaintext, associated_data=None)


def flip(blob: bytes, index: int, mask: int = 0x01) -> bytes:
    b = bytearray(blob)
    b[index] ^= mask
    return bytes(b)


class V2FormatTests(unittest.TestCase):
    def test_round_trip_default_kdf(self):
        blob = cv.encrypt_bytes(PLAINTEXT, PASSWORD)
        self.assertEqual(cv.decrypt_bytes(blob, PASSWORD), PLAINTEXT)
        self.assertEqual(len(blob), len(PLAINTEXT) + cv.HEADER_SIZE + cv.TAG_SIZE)

    def test_header_layout(self):
        blob = cv.encrypt_bytes(PLAINTEXT, PASSWORD)
        self.assertTrue(blob.startswith(b"CVLT"))
        version, kdf, *_ = struct.unpack_from(">BBIII", blob, 4)
        self.assertEqual(version, 2)
        self.assertEqual(kdf, cv.default_kdf())

    def test_round_trip_scrypt(self):
        blob = cv.encrypt_bytes(PLAINTEXT, PASSWORD, kdf=cv.KDF_SCRYPT)
        self.assertEqual(blob[5], cv.KDF_SCRYPT)
        self.assertEqual(cv.decrypt_bytes(blob, PASSWORD), PLAINTEXT)

    @unittest.skipIf(cv.Argon2id is None, "cryptography without Argon2id")
    def test_round_trip_argon2id(self):
        blob = cv.encrypt_bytes(PLAINTEXT, PASSWORD, kdf=cv.KDF_ARGON2ID)
        self.assertEqual(blob[5], cv.KDF_ARGON2ID)
        self.assertEqual(cv.decrypt_bytes(blob, PASSWORD), PLAINTEXT)

    def test_empty_file(self):
        blob = cv.encrypt_bytes(b"", PASSWORD)
        self.assertEqual(cv.decrypt_bytes(blob, PASSWORD), b"")

    def test_fresh_salt_and_nonce_every_time(self):
        a = cv.encrypt_bytes(PLAINTEXT, PASSWORD)
        b = cv.encrypt_bytes(PLAINTEXT, PASSWORD)
        self.assertNotEqual(a[:cv.HEADER_SIZE], b[:cv.HEADER_SIZE])

    def test_wrong_password(self):
        blob = cv.encrypt_bytes(PLAINTEXT, PASSWORD)
        with self.assertRaises(InvalidTag):
            cv.decrypt_bytes(blob, PASSWORD + "x")

    def test_tampered_header_is_rejected(self):
        blob = cv.encrypt_bytes(PLAINTEXT, PASSWORD)
        params = 4 + 2  # first byte of the KDF parameters
        cases = {
            "magic": 0,
            "kdf id": 5,
            "param 1 (low byte)": params + 3,
            "param 2 (low byte)": params + 7,
            "param 3 (low byte)": params + 11,
            "salt": cv.HEADER_SIZE - cv.NONCE_SIZE - 1,
            "nonce": cv.HEADER_SIZE - 1,
        }
        for name, index in cases.items():
            with self.subTest(name), self.assertRaises((InvalidTag, cv.VaultError)):
                cv.decrypt_bytes(flip(blob, index), PASSWORD)

    def test_newer_version_is_reported(self):
        blob = cv.encrypt_bytes(PLAINTEXT, PASSWORD)
        newer = blob[:4] + bytes([3]) + blob[5:]
        with self.assertRaises(cv.VaultError) as ctx:
            cv.decrypt_bytes(newer, PASSWORD)
        self.assertIn("newer version", str(ctx.exception))

    def test_tampered_ciphertext_and_tag_are_rejected(self):
        blob = cv.encrypt_bytes(PLAINTEXT, PASSWORD)
        for index in (cv.HEADER_SIZE, len(blob) - 1):
            with self.subTest(index=index), self.assertRaises(InvalidTag):
                cv.decrypt_bytes(flip(blob, index), PASSWORD)

    def test_truncated_vault_is_rejected(self):
        blob = cv.encrypt_bytes(PLAINTEXT, PASSWORD)
        for size in (0, 10, cv.HEADER_SIZE, cv.HEADER_SIZE + 5, len(blob) - 1):
            with self.subTest(size=size), self.assertRaises((InvalidTag, cv.VaultError)):
                cv.decrypt_bytes(blob[:size], PASSWORD)

    def test_absurd_kdf_parameters_are_not_used(self):
        # A crafted header asking for 4 TiB of memory must be refused before any
        # key derivation runs, not attempted.
        blob = cv.encrypt_bytes(PLAINTEXT, PASSWORD, kdf=cv.KDF_ARGON2ID if cv.Argon2id else cv.KDF_SCRYPT)
        crafted = blob[:6] + struct.pack(">III", 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF) + blob[18:]
        self.assertIsNone(cv._parse_header(crafted))
        with self.assertRaises(InvalidTag):
            cv.decrypt_bytes(crafted, PASSWORD)


class LegacyV1Tests(unittest.TestCase):
    def test_v1_vault_still_decrypts(self):
        blob = make_v1_vault(PLAINTEXT, PASSWORD)
        self.assertEqual(cv.decrypt_bytes(blob, PASSWORD), PLAINTEXT)

    def test_v1_vault_with_short_password_still_decrypts(self):
        # The minimum length applies to new vaults only.
        blob = make_v1_vault(PLAINTEXT, "pw")
        self.assertEqual(cv.decrypt_bytes(blob, "pw"), PLAINTEXT)

    def test_v1_wrong_password(self):
        blob = make_v1_vault(PLAINTEXT, PASSWORD)
        with self.assertRaises(InvalidTag):
            cv.decrypt_bytes(blob, "wrong password!")

    def test_v1_vault_whose_salt_starts_with_magic(self):
        # A random v1 salt can begin with b"CVLT"; it must still open.
        salt = b"CVLT" + bytes([9]) + os.urandom(11)
        nonce = os.urandom(12)
        key = cv.derive_key_legacy(PASSWORD, salt)
        blob = salt + nonce + AESGCM(key).encrypt(nonce, PLAINTEXT, None)
        self.assertEqual(cv.decrypt_bytes(blob, PASSWORD), PLAINTEXT)


class PasswordPolicyTests(unittest.TestCase):
    def test_short_password_refused_for_new_vaults(self):
        with self.assertRaises(cv.PasswordTooShort):
            cv.encrypt_bytes(PLAINTEXT, "x" * (cv.MIN_PASSWORD_LENGTH - 1))
        cv.encrypt_bytes(PLAINTEXT, "x" * cv.MIN_PASSWORD_LENGTH)  # exactly the minimum is fine

    def test_v2_decrypt_does_not_check_length(self):
        blob = cv.encrypt_bytes(PLAINTEXT, PASSWORD)
        with self.assertRaises(InvalidTag):  # wrong, but not refused for being short
            cv.decrypt_bytes(blob, "a")


class FileTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_encrypt_then_decrypt_file(self):
        src = self.dir / "notes.txt"
        src.write_bytes(PLAINTEXT)
        vault = cv.encrypt_file(str(src), PASSWORD)
        self.assertEqual(vault, str(src) + ".vault")
        self.assertEqual(os.stat(vault).st_mode & 0o777, 0o600)
        src.unlink()
        out = cv.decrypt_file(vault, PASSWORD)
        self.assertEqual(out, str(src))
        self.assertEqual(src.read_bytes(), PLAINTEXT)

    def test_legacy_vault_file_decrypts(self):
        vault = self.dir / "old.pdf.vault"
        vault.write_bytes(make_v1_vault(PLAINTEXT, PASSWORD))
        out = cv.decrypt_file(str(vault), PASSWORD)
        self.assertEqual(Path(out).read_bytes(), PLAINTEXT)

    def test_short_password_writes_nothing(self):
        src = self.dir / "a.txt"
        src.write_bytes(PLAINTEXT)
        with self.assertRaises(cv.PasswordTooShort):
            cv.encrypt_file(str(src), "short")
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ["a.txt"])

    def test_wrong_password_leaves_no_output(self):
        src = self.dir / "b.txt"
        src.write_bytes(PLAINTEXT)
        vault = cv.encrypt_file(str(src), PASSWORD)
        src.unlink()
        with self.assertRaises(InvalidTag):
            cv.decrypt_file(vault, "not the password")
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ["b.txt.vault"])

    def test_error_messages(self):
        self.assertEqual(cv.error_message(InvalidTag()), "Incorrect password or corrupted file.")
        self.assertIn("at least 12", cv.error_message(cv.PasswordTooShort(
            "Use a password of at least 12 characters.")))


if __name__ == "__main__":
    unittest.main()
