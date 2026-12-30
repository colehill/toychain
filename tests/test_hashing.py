"""Tests for deterministic hashing, encoding, and difficulty arithmetic."""

from __future__ import annotations

import unittest

from toychain.errors import HashingError
from toychain.hashing import (
    canonical_hash,
    canonical_json_bytes,
    canonical_json_text,
    difficulty_target,
    domain_hash,
    ensure_difficulty,
    is_hex_digest,
    leading_zero_bits,
    meets_difficulty,
    sha256_bytes,
    sha256_hex,
    sha256_text,
    validate_chain_id,
    validate_hash,
)


class HashPrimitiveTests(unittest.TestCase):
    def test_sha256_known_vectors(self) -> None:
        self.assertEqual(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        self.assertEqual(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertEqual(len(sha256_bytes(b"abc")), 32)
        self.assertEqual(sha256_bytes(b"abc").hex(), sha256_hex(b"abc"))

    def test_bytes_like_inputs_are_supported(self) -> None:
        expected = sha256_hex(b"abc")
        self.assertEqual(sha256_hex(bytearray(b"abc")), expected)
        self.assertEqual(sha256_hex(memoryview(b"abc")), expected)

    def test_sha256_text_uses_utf8(self) -> None:
        self.assertEqual(sha256_text("café"), sha256_hex("café".encode("utf-8")))
        self.assertNotEqual(sha256_text("café"), sha256_text("cafe"))

    def test_sha256_rejects_non_bytes_like(self) -> None:
        with self.assertRaises(TypeError):
            sha256_bytes("abc")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            sha256_hex(123)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            sha256_text(b"abc")  # type: ignore[arg-type]


class CanonicalJsonTests(unittest.TestCase):
    def test_key_order_and_whitespace_are_canonical(self) -> None:
        first = {"z": [3, 2, 1], "a": {"y": True, "x": None}}
        second = {"a": {"x": None, "y": True}, "z": [3, 2, 1]}
        expected = '{"a":{"x":null,"y":true},"z":[3,2,1]}'
        self.assertEqual(canonical_json_text(first), expected)
        self.assertEqual(canonical_json_text(second), expected)
        self.assertEqual(canonical_json_bytes(first), expected.encode("utf-8"))
        self.assertEqual(canonical_hash(first), canonical_hash(second))

    def test_unicode_is_emitted_as_utf8(self) -> None:
        self.assertEqual(canonical_json_text({"word": "café"}), '{"word":"café"}')
        self.assertEqual(canonical_json_bytes({"word": "café"}), b'{"word":"caf\xc3\xa9"}')

    def test_canonical_hash_known_vector(self) -> None:
        value = {"b": 2, "a": 1}
        self.assertEqual(
            canonical_hash(value),
            "43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777",
        )

    def test_non_finite_numbers_are_rejected(self) -> None:
        for value in (float("nan"), float("inf"), float("-inf"), {"x": float("nan")}):
            with self.subTest(value=value), self.assertRaises(HashingError):
                canonical_json_bytes(value)

    def test_non_string_keys_are_rejected(self) -> None:
        with self.assertRaises(HashingError):
            canonical_json_text({1: "one", "two": 2})

    def test_unsupported_values_are_rejected(self) -> None:
        with self.assertRaises(HashingError):
            canonical_json_text({"bad": object()})
        with self.assertRaises(HashingError):
            canonical_json_text({"bad": b"bytes"})

    def test_circular_reference_is_rejected(self) -> None:
        value: dict[str, object] = {}
        value["self"] = value
        with self.assertRaises(HashingError):
            canonical_json_bytes(value)

    def test_surrogate_text_is_rejected(self) -> None:
        with self.assertRaises(HashingError):
            canonical_json_bytes({"bad": "\ud800"})
        with self.assertRaises(HashingError):
            canonical_json_text({"bad": "\ud800"})


class DomainAndDigestTests(unittest.TestCase):
    def test_domain_separation_changes_hashes(self) -> None:
        first = domain_hash("domain-a", b"payload")
        second = domain_hash("domain-b", b"payload")
        self.assertNotEqual(first, second)
        self.assertEqual(first, domain_hash(b"domain-a", b"payload"))
        self.assertEqual(
            first,
            sha256_hex(b"domain-a\x00payload"),
        )

    def test_domain_rejects_empty_or_nul(self) -> None:
        for domain in ("", b"", b"bad\x00domain"):
            with self.subTest(domain=domain), self.assertRaises(ValueError):
                domain_hash(domain, b"x")
        with self.assertRaises(TypeError):
            domain_hash(123, b"x")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            domain_hash("ok", "not-bytes")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            domain_hash("\ud800", b"x")

    def test_hex_digest_validation_is_strict(self) -> None:
        digest = "0" * 64
        self.assertTrue(is_hex_digest(digest))
        self.assertEqual(validate_hash(digest), digest)
        self.assertFalse(is_hex_digest("A" * 64), "uppercase must not be canonical")
        self.assertFalse(is_hex_digest("0" * 63))
        self.assertFalse(is_hex_digest("g" * 64))
        self.assertFalse(is_hex_digest(None))
        self.assertFalse(is_hex_digest(123))
        with self.assertRaises(ValueError):
            validate_hash("0" * 63)

    def test_hex_digest_custom_length(self) -> None:
        self.assertTrue(is_hex_digest("a" * 40, length=40))
        with self.assertRaises(ValueError):
            is_hex_digest("a", length=0)
        with self.assertRaises(ValueError):
            is_hex_digest("a", length=True)  # type: ignore[arg-type]


class DifficultyTests(unittest.TestCase):
    def test_leading_zero_bit_vectors(self) -> None:
        self.assertEqual(leading_zero_bits("0" * 64), 256)
        self.assertEqual(leading_zero_bits("0" * 63 + "1"), 255)
        self.assertEqual(leading_zero_bits("8" + "0" * 63), 0)
        self.assertEqual(leading_zero_bits("7" + "f" * 63), 1)
        self.assertEqual(leading_zero_bits("0f" + "0" * 62), 4)

    def test_leading_zero_bits_rejects_malformed_digest(self) -> None:
        with self.assertRaises(HashingError):
            leading_zero_bits("not-a-digest")

    def test_difficulty_targets(self) -> None:
        self.assertEqual(difficulty_target(0), 1 << 256)
        self.assertEqual(difficulty_target(1), 1 << 255)
        self.assertEqual(difficulty_target(256), 1)

    def test_difficulty_boundaries(self) -> None:
        target_4 = 1 << 252
        below = f"{target_4 - 1:064x}"
        at = f"{target_4:064x}"
        above = f"{target_4 + 1:064x}"
        self.assertTrue(meets_difficulty(below, 4))
        self.assertFalse(meets_difficulty(at, 4))
        self.assertFalse(meets_difficulty(above, 4))
        self.assertTrue(meets_difficulty("f" * 64, 0))
        self.assertTrue(meets_difficulty("0" * 64, 256))
        self.assertFalse(meets_difficulty("0" * 63 + "1", 256))

    def test_invalid_difficulty_values(self) -> None:
        for value in (-1, 257, True, False, 1.5, "4", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    ensure_difficulty(value)
                with self.assertRaises(ValueError):
                    difficulty_target(value)  # type: ignore[arg-type]

    def test_meets_difficulty_rejects_bad_digest(self) -> None:
        with self.assertRaises(HashingError):
            meets_difficulty("A" * 64, 1)
        with self.assertRaises(HashingError):
            meets_difficulty("short", 1)


class ChainIdTests(unittest.TestCase):
    def test_valid_chain_ids(self) -> None:
        for chain_id in ("a", "toychain-demo-v1", "A0._:-", "x" * 64):
            with self.subTest(chain_id=chain_id):
                self.assertEqual(validate_chain_id(chain_id), chain_id)

    def test_invalid_chain_ids(self) -> None:
        for chain_id in ("", " leading", "trailing ", "has space", "bad/slash", "x" * 65, "-leading", None, 5):
            with self.subTest(chain_id=chain_id), self.assertRaises(ValueError):
                validate_chain_id(chain_id)


if __name__ == "__main__":
    unittest.main()
