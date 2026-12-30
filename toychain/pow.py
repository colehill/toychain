"""Hashcash-style proof of work over SHA-256.

The proof is intentionally simple: append an unsigned 64-bit big-endian nonce
to a domain-separated payload and search for a SHA-256 digest whose integer
value is below ``2**(256 - difficulty)``.  There is no timestamp or adaptive
retargeting in this toy implementation.
"""

from __future__ import annotations

from dataclasses import dataclass

from .errors import ProofOfWorkError
from .hashing import ensure_difficulty, is_hex_digest, meets_difficulty, sha256_hex

POW_DOMAIN = b"toychain:proof-of-work:v1"
NONCE_BYTES = 8
MAX_NONCE = (1 << (NONCE_BYTES * 8)) - 1
_VALID_PAYLOAD_TYPES = (bytes, bytearray, memoryview)


@dataclass(frozen=True, slots=True)
class MiningResult:
    """The outcome of a successful proof-of-work search."""

    nonce: int
    digest: str
    attempts: int

    def __post_init__(self) -> None:
        validate_nonce(self.nonce)
        if not is_hex_digest(self.digest):
            raise ProofOfWorkError("digest must be 64 lowercase hex characters")
        if (
            not isinstance(self.attempts, int)
            or isinstance(self.attempts, bool)
            or self.attempts <= 0
        ):
            raise ProofOfWorkError("attempts must be a positive integer")


def validate_nonce(nonce: object) -> int:
    """Validate an unsigned 64-bit nonce."""

    if not isinstance(nonce, int) or isinstance(nonce, bool):
        raise ProofOfWorkError("nonce must be an integer")
    if not 0 <= nonce <= MAX_NONCE:
        raise ProofOfWorkError(f"nonce must be between 0 and {MAX_NONCE}")
    return nonce


def nonce_bytes(nonce: int) -> bytes:
    """Encode a validated nonce as 8 big-endian bytes."""

    return validate_nonce(nonce).to_bytes(NONCE_BYTES, byteorder="big", signed=False)


def _payload_bytes(payload: object) -> bytes:
    if not isinstance(payload, _VALID_PAYLOAD_TYPES):
        raise ProofOfWorkError("payload must be bytes-like")
    return bytes(payload)


def pow_digest(payload: bytes | bytearray | memoryview, nonce: int) -> str:
    """Return ``SHA256(domain || payload || uint64_be(nonce))`` as lowercase hex."""

    payload_bytes = _payload_bytes(payload)
    return sha256_hex(POW_DOMAIN + b"\x00" + payload_bytes + nonce_bytes(nonce))


def find_proof(
    payload: bytes | bytearray | memoryview,
    difficulty: int,
    *,
    start_nonce: int = 0,
    max_attempts: int | None = None,
) -> MiningResult:
    """Search sequential nonces until the difficulty target is met.

    Args:
        payload: Bytes committed by the proof, passed verbatim after domain
            separation.
        difficulty: Required number of leading zero bits (0 through 256).
        start_nonce: First 64-bit unsigned nonce to try.
        max_attempts: Optional positive bound on the number of nonces tried.
            If exhausted, :class:`ProofOfWorkError` is raised.

    Returns:
        A :class:`MiningResult` containing the nonce, digest, and number of
        attempts.  Difficulty zero always succeeds on the first nonce.

    Raises:
        ProofOfWorkError: For invalid arguments, nonce exhaustion, or an
            exhausted attempt budget.
    """

    payload_bytes = _payload_bytes(payload)
    try:
        bits = ensure_difficulty(difficulty)
    except ValueError as exc:
        raise ProofOfWorkError(str(exc)) from exc
    try:
        nonce = validate_nonce(start_nonce)
    except ProofOfWorkError as exc:
        raise ProofOfWorkError(f"invalid start_nonce: {exc}") from exc
    if max_attempts is not None:
        if not isinstance(max_attempts, int) or isinstance(max_attempts, bool):
            raise ProofOfWorkError("max_attempts must be a positive integer or None")
        if max_attempts <= 0:
            raise ProofOfWorkError("max_attempts must be a positive integer")

    attempts = 0
    while nonce <= MAX_NONCE:
        if max_attempts is not None and attempts >= max_attempts:
            break
        digest = pow_digest(payload_bytes, nonce)
        attempts += 1
        if meets_difficulty(digest, bits):
            return MiningResult(nonce=nonce, digest=digest, attempts=attempts)
        nonce += 1

    if max_attempts is not None and attempts >= max_attempts:
        raise ProofOfWorkError(
            f"no proof found within {max_attempts} attempts at difficulty {bits}"
        )
    raise ProofOfWorkError("nonce space exhausted before finding a proof")


def verify_proof(
    payload: bytes | bytearray | memoryview,
    nonce: int,
    difficulty: int,
    *,
    expected_digest: str | None = None,
) -> bool:
    """Validate a proof directly or with a previously computed digest.

    Malformed *nonce*, *difficulty*, *payload*, or *expected_digest* values
    raise :class:`ProofOfWorkError`; a well-formed but insufficient proof
    returns ``False``.
    """

    try:
        bits = ensure_difficulty(difficulty)
    except ValueError as exc:
        raise ProofOfWorkError(str(exc)) from exc
    actual = pow_digest(payload, nonce)
    valid = meets_difficulty(actual, bits)
    if expected_digest is not None:
        if not is_hex_digest(expected_digest):
            raise ProofOfWorkError(
                "expected_digest must be 64 lowercase hex characters"
            )
        valid = valid and actual == expected_digest
    return valid
