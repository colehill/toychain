"""Tests for nonce encoding, PoW digests, mining, and verification."""

from __future__ import annotations

import unittest

from toychain.errors import ProofOfWorkError
from toychain.hashing import meets_difficulty
from toychain.pow import (
    MAX_NONCE,
    MiningResult,
    find_proof,
    nonce_bytes,
    pow_digest,
    validate_nonce,
    verify_proof,
)


class NonceTests(unittest.TestCase):
    def test_nonce_encoding_is_unsigned_big_endian(self) -> None:
        self.assertEqual(nonce_bytes(0), b"\x00" * 8)
        self.assertEqual(nonce_bytes(1), b"\x00" * 7 + b"\x01")
        self.assertEqual(nonce_bytes(0x0102030405060708), bytes.fromhex("0102030405060708"))
        self.assertEqual(nonce_bytes(MAX_NONCE), b"\xff" * 8)

    def test_invalid_nonces_are_rejected(self) -> None:
        for nonce in (-1, MAX_NONCE + 1, True, False, 1.5, "1", None):
            with self.subTest(nonce=nonce_with_repr(nonce)):
                with self.assertRaises(ProofOfWorkError):
                    validate_nonce(nonce)

    def test_nonce_bytes_known_value(self) -> None:
        self.assertEqual(nonce_bytes(258), (258).to_bytes(8, "big"))


def nonce_with_repr(value: object) -> str:
    return f"{value!r} ({type(value).__name__})"


class DigestTests(unittest.TestCase):
    def test_pow_digest_known_vector(self) -> None:
        self.assertEqual(
            pow_digest(b"payload", 7),
            "715e6cf369d41eb71fa56eb2f045629d65fd08850d27de18cec9f627d83fc81a",
        )

    def test_pow_digest_accepts_bytes_like_payload(self) -> None:
        expected = pow_digest(b"payload", 7)
        self.assertEqual(pow_digest(bytearray(b"payload"), 7), expected)
        self.assertEqual(pow_digest(memoryview(b"payload"), 7), expected)

    def test_pow_digest_rejects_bad_types(self) -> None:
        with self.assertRaises(ProofOfWorkError):
            pow_digest("payload", 0)  # type: ignore[arg-type]
        with self.assertRaises(ProofOfWorkError):
            pow_digest(b"payload", -1)

    def test_digest_changes_with_nonce_and_payload(self) -> None:
        self.assertNotEqual(pow_digest(b"payload", 0), pow_digest(b"payload", 1))
        self.assertNotEqual(pow_digest(b"payload", 0), pow_digest(b"payload!", 0))


class MiningTests(unittest.TestCase):
    def test_difficulty_zero_returns_first_nonce(self) -> None:
        result = find_proof(b"easy", 0)
        self.assertEqual(result.nonce, 0)
        self.assertEqual(result.attempts, 1)
        self.assertEqual(result.digest, pow_digest(b"easy", 0))
        self.assertTrue(verify_proof(b"easy", result.nonce, 0, expected_digest=result.digest))

    def test_finding_and_verifying_a_real_proof(self) -> None:
        payload = b"toy block payload"
        result = find_proof(payload, 10)
        self.assertEqual(result.attempts, result.nonce + 1)
        self.assertTrue(meets_difficulty(result.digest, 10))
        self.assertTrue(
            verify_proof(payload, result.nonce, 10, expected_digest=result.digest)
        )
        self.assertTrue(verify_proof(payload, result.nonce, 10))

    def test_mining_is_deterministic(self) -> None:
        first = find_proof(b"deterministic", 8)
        second = find_proof(b"deterministic", 8)
        self.assertEqual(first, second)

    def test_start_nonce_is_respected(self) -> None:
        result = find_proof(b"offset", 4, start_nonce=100)
        self.assertGreaterEqual(result.nonce, 100)
        self.assertEqual(result.attempts, result.nonce - 100 + 1)

    def test_max_attempts_can_succeed_or_fail(self) -> None:
        result = find_proof(b"bounded", 0, max_attempts=1)
        self.assertEqual(result.nonce, 0)
        with self.assertRaises(ProofOfWorkError):
            find_proof(b"bounded", 256, max_attempts=20)

    def test_exhausting_nonce_space_raises(self) -> None:
        with self.assertRaisesRegex(ProofOfWorkError, "nonce space exhausted"):
            find_proof(b"at the end", 256, start_nonce=MAX_NONCE, max_attempts=2)
        with self.assertRaisesRegex(ProofOfWorkError, "invalid start_nonce"):
            find_proof(b"at the end", 0, start_nonce=MAX_NONCE + 1)  # type: ignore[arg-type]

    def test_invalid_mining_parameters(self) -> None:
        with self.assertRaises(ProofOfWorkError):
            find_proof(b"x", 257)
        with self.assertRaises(ProofOfWorkError):
            find_proof(b"x", -1)
        with self.assertRaises(ProofOfWorkError):
            find_proof(b"x", 0, max_attempts=0)
        with self.assertRaises(ProofOfWorkError):
            find_proof(b"x", 0, max_attempts=True)
        with self.assertRaises(ProofOfWorkError):
            find_proof(b"x", 0, start_nonce=-1)
        with self.assertRaises(ProofOfWorkError):
            find_proof("not bytes", 0)  # type: ignore[arg-type]


class VerificationAndResultTests(unittest.TestCase):
    def test_verify_rejects_wrong_digest_and_target(self) -> None:
        result = find_proof(b"verify", 8)
        self.assertFalse(
            verify_proof(b"verify", result.nonce, 8, expected_digest="0" * 64)
        )
        self.assertFalse(verify_proof(b"other", result.nonce, 8))
        self.assertFalse(verify_proof(b"verify", result.nonce + 1, 8))
        self.assertFalse(verify_proof(b"verify", result.nonce, 255))

    def test_verify_rejects_malformed_expected_digest(self) -> None:
        for digest in ("short", "A" * 64, 12, None):
            with self.subTest(digest=digest):
                if digest is None:
                    continue
                with self.assertRaises(ProofOfWorkError):
                    verify_proof(b"x", 0, 0, expected_digest=digest)  # type: ignore[arg-type]

    def test_mining_result_validation(self) -> None:
        valid = MiningResult(nonce=0, digest="0" * 64, attempts=1)
        self.assertEqual(valid.nonce, 0)
        with self.assertRaises(ProofOfWorkError):
            MiningResult(nonce=-1, digest="0" * 64, attempts=1)
        with self.assertRaises(ProofOfWorkError):
            MiningResult(nonce=0, digest="bad", attempts=1)
        with self.assertRaises(ProofOfWorkError):
            MiningResult(nonce=0, digest="0" * 64, attempts=0)
        with self.assertRaises(ProofOfWorkError):
            MiningResult(nonce=0, digest="0" * 64, attempts=True)


if __name__ == "__main__":
    unittest.main()
