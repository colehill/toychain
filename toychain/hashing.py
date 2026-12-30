"""Deterministic hashing helpers shared by every part of the toy chain.

The important property in this module is *canonicalization*: two semantically
equal Python dictionaries must always produce identical bytes before hashing,
regardless of insertion order or JSON whitespace.  All protocol hashes are
lowercase, 64-character SHA-256 hex strings.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .errors import HashingError

SHA256_BYTES = 32
SHA256_HEX_LENGTH = 64
MAX_DIFFICULTY_BITS = 256
_LOWER_HEX = frozenset("0123456789abcdef")
_CHAIN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")


def _as_bytes(data: bytes | bytearray | memoryview, *, name: str) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like, got {type(data).__name__}")
    return bytes(data)


def sha256_bytes(data: bytes | bytearray | memoryview) -> bytes:
    """Return the raw 32-byte SHA-256 digest of a bytes-like object."""

    return hashlib.sha256(_as_bytes(data, name="data")).digest()


def sha256_hex(data: bytes | bytearray | memoryview) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of a bytes-like object."""

    return sha256_bytes(data).hex()


def sha256_text(text: str) -> str:
    """UTF-8 encode *text* and return its lowercase SHA-256 hex digest."""

    if not isinstance(text, str):
        raise TypeError("text must be a str")
    return sha256_hex(text.encode("utf-8"))


def canonical_json_text(value: Any) -> str:
    """Serialize *value* to deterministic, compact JSON.

    Keys are sorted, separators contain no incidental whitespace, Unicode is
    emitted directly as UTF-8, and non-finite floats are rejected because JSON
    has no portable representation for them.

    Raises:
        HashingError: If *value* is not JSON-serializable or contains a
            circular reference, non-string mapping key, or non-finite number.
    """

    try:
        text = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
            check_circular=True,
        )
        text.encode("utf-8")
        return text
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise HashingError(f"value is not canonicalizable: {exc}") from exc


def canonical_json_bytes(value: Any) -> bytes:
    """Return the UTF-8 bytes of :func:`canonical_json_text`."""

    return canonical_json_text(value).encode("utf-8")


def canonical_hash(value: Any) -> str:
    """Hash the canonical JSON representation of *value* with SHA-256."""

    return sha256_hex(canonical_json_bytes(value))


def domain_hash(domain: str | bytes, payload: bytes | bytearray | memoryview) -> str:
    """Hash *payload* under a NUL-delimited domain separator.

    Domain separation prevents one protocol object's hash from being accepted
    as another object's hash even when their payload bytes are identical.
    """

    if isinstance(domain, str):
        try:
            domain_bytes = domain.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(f"domain is not valid Unicode: {exc}") from exc
    elif isinstance(domain, (bytes, bytearray)):
        domain_bytes = bytes(domain)
    else:
        raise TypeError("domain must be str or bytes-like")
    if not domain_bytes or b"\x00" in domain_bytes:
        raise ValueError("domain must be non-empty and may not contain NUL bytes")
    return sha256_hex(domain_bytes + b"\x00" + _as_bytes(payload, name="payload"))


def is_hex_digest(value: object, *, length: int = SHA256_HEX_LENGTH) -> bool:
    """Return whether *value* is a canonical lowercase hexadecimal digest.

    Canonical lowercase form is enforced to avoid case-based malleability in
    serialized blocks, transactions, and signatures.
    """

    if not isinstance(length, int) or isinstance(length, bool) or length <= 0:
        raise ValueError("length must be a positive integer")
    return (
        isinstance(value, str)
        and len(value) == length
        and all(character in _LOWER_HEX for character in value)
    )


def validate_hash(value: object, *, name: str = "hash") -> str:
    """Return *value* if it is a canonical SHA-256 hex digest, else raise."""

    if not is_hex_digest(value):
        raise ValueError(f"{name} must be {SHA256_HEX_LENGTH} lowercase hex characters")
    return value  # type: ignore[return-value]


def validate_chain_id(chain_id: object) -> str:
    """Validate and return a chain identifier.

    Identifiers are 1-64 ASCII characters, begin with an alphanumeric character,
    and may continue with alphanumerics plus ``.``, ``_``, ``:``, or ``-``.
    """

    if not isinstance(chain_id, str) or not _CHAIN_ID_RE.fullmatch(chain_id):
        raise ValueError(
            "chain_id must be 1-64 ASCII characters matching "
            "[A-Za-z0-9][A-Za-z0-9._:-]*"
        )
    return chain_id


def ensure_difficulty(difficulty: object) -> int:
    """Validate that *difficulty* is an integer number of leading zero bits."""

    if not isinstance(difficulty, int) or isinstance(difficulty, bool):
        raise ValueError("difficulty must be an integer between 0 and 256")
    if not 0 <= difficulty <= MAX_DIFFICULTY_BITS:
        raise ValueError("difficulty must be between 0 and 256 inclusive")
    return difficulty


def difficulty_target(difficulty: int) -> int:
    """Return the exclusive integer target for a leading-zero-bit difficulty.

    A digest meets the difficulty when ``int(digest, 16) < target``.  With
    ``difficulty == 0`` the target is ``2**256`` and every digest passes.  With
    ``difficulty == 256`` the target is 1 and only the all-zero digest passes.
    """

    bits = ensure_difficulty(difficulty)
    return 1 << (MAX_DIFFICULTY_BITS - bits)


def leading_zero_bits(digest_hex: str) -> int:
    """Count leading zero bits in a canonical 64-character SHA-256 digest."""

    try:
        digest = validate_hash(digest_hex, name="digest")
    except ValueError as exc:
        raise HashingError(str(exc)) from exc
    value = int(digest, 16)
    return MAX_DIFFICULTY_BITS if value == 0 else MAX_DIFFICULTY_BITS - value.bit_length()


def meets_difficulty(digest_hex: str, difficulty: int) -> bool:
    """Return whether *digest_hex* has at least *difficulty* leading zero bits."""

    bits = ensure_difficulty(difficulty)
    try:
        digest = validate_hash(digest_hex, name="digest")
    except ValueError as exc:
        raise HashingError(str(exc)) from exc
    return int(digest, 16) < (1 << (MAX_DIFFICULTY_BITS - bits))


