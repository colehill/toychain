"""Transaction data model and deterministic signing payloads.

Transactions are immutable value objects.  Their signature is an HMAC-SHA256
demonstration value produced by :mod:`toychain.wallet`; it is not an
asymmetric digital signature.  The signing payload deliberately includes the
chain identifier, sender, recipient, amount, fee, nonce, and timestamp so that
changing any of those fields invalidates the signature.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from typing import Any

from .errors import TransactionError
from .hashing import (
    canonical_hash,
    canonical_json_bytes,
    canonical_json_text,
    is_hex_digest,
    validate_chain_id,
)

DEFAULT_CHAIN_ID = "toychain-demo-v1"
TRANSACTION_DOMAIN = b"toychain:transaction:v1"
MAX_LABEL_LENGTH = 128
_TRANSACTION_FIELDS = frozenset(
    {"sender", "recipient", "amount", "fee", "nonce", "timestamp", "chain_id", "signature"}
)


def _validate_label(value: object, *, name: str) -> str:
    if not isinstance(value, str):
        raise TransactionError(f"{name} must be a string")
    if not value:
        raise TransactionError(f"{name} may not be empty")
    if len(value) > MAX_LABEL_LENGTH:
        raise TransactionError(f"{name} may not exceed {MAX_LABEL_LENGTH} characters")
    if value != value.strip():
        raise TransactionError(f"{name} may not have leading or trailing whitespace")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise TransactionError(f"{name} may not contain control characters")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise TransactionError(f"{name} must be valid Unicode: {exc}") from exc
    return value


def _validate_nonnegative_integer(value: object, *, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TransactionError(f"{name} must be an integer")
    if value < 0:
        raise TransactionError(f"{name} may not be negative")
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise TransactionError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


@dataclass(frozen=True, slots=True)
class Transaction:
    """A signed transfer between two addresses.

    Args:
        sender: Address that authorizes and funds the transfer.
        recipient: Address receiving ``amount``.
        amount: Strictly positive number of base units transferred.
        fee: Nonnegative number of base units paid to the block miner.
        nonce: Sender-local sequence number, starting at zero.
        timestamp: Nonnegative creator timestamp in seconds.
        chain_id: Network identifier included in the signature payload.
        signature: Hex HMAC-SHA256 demonstration signature, or empty while
            unsigned.

    Instances validate field types and ranges at construction.  A transaction
    remains structurally valid while unsigned; chain and wallet operations can
    require a signature explicitly.
    """

    sender: str
    recipient: str
    amount: int
    fee: int = 0
    nonce: int = 0
    timestamp: int = 0
    chain_id: str = DEFAULT_CHAIN_ID
    signature: str = ""

    def __post_init__(self) -> None:
        self.validate(require_signature=False)

    def validate(self, *, require_signature: bool = False) -> None:
        """Validate all fields, raising :class:`TransactionError` on failure.

        Args:
            require_signature: When true, an empty signature is rejected.  A
                non-empty signature must always be canonical 64-character
                lowercase hexadecimal, even when signature verification is not
                requested.
        """

        _validate_label(self.sender, name="sender")
        _validate_label(self.recipient, name="recipient")
        if not isinstance(self.amount, int) or isinstance(self.amount, bool):
            raise TransactionError("amount must be an integer")
        if self.amount <= 0:
            raise TransactionError("amount must be strictly positive")
        _validate_nonnegative_integer(self.fee, name="fee")
        _validate_nonnegative_integer(self.nonce, name="nonce")
        _validate_nonnegative_integer(self.timestamp, name="timestamp")
        if not isinstance(self.chain_id, str):
            raise TransactionError("chain_id must be a string")
        try:
            validate_chain_id(self.chain_id)
        except ValueError as exc:
            raise TransactionError(str(exc)) from exc
        if not isinstance(self.signature, str):
            raise TransactionError("signature must be a string")
        if self.signature and not is_hex_digest(self.signature):
            raise TransactionError(
                "signature must be 64 lowercase hex characters when present"
            )
        if require_signature and not self.signature:
            raise TransactionError("transaction signature is required")

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible dictionary containing every field."""

        return {
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": self.amount,
            "fee": self.fee,
            "nonce": self.nonce,
            "timestamp": self.timestamp,
            "chain_id": self.chain_id,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, raw: object) -> "Transaction":
        """Build a transaction from an exact-schema dictionary.

        Missing fields, unexpected fields, wrong value types, and out-of-range
        values raise :class:`TransactionError`.
        """

        if not isinstance(raw, dict):
            raise TransactionError("transaction must be a JSON object")
        keys = set(raw)
        if keys != _TRANSACTION_FIELDS:
            missing = sorted(_TRANSACTION_FIELDS - keys)
            extra = sorted(str(key) for key in keys - _TRANSACTION_FIELDS)
            detail: list[str] = []
            if missing:
                detail.append(f"missing fields: {', '.join(missing)}")
            if extra:
                detail.append(f"unexpected fields: {', '.join(extra)}")
            raise TransactionError("; ".join(detail))
        try:
            return cls(
                sender=raw["sender"],
                recipient=raw["recipient"],
                amount=raw["amount"],
                fee=raw["fee"],
                nonce=raw["nonce"],
                timestamp=raw["timestamp"],
                chain_id=raw["chain_id"],
                signature=raw["signature"],
            )
        except TransactionError:
            raise
        except (TypeError, ValueError) as exc:
            raise TransactionError(f"invalid transaction: {exc}") from exc

    def to_json(self) -> str:
        """Return compact canonical JSON for this transaction."""

        return canonical_json_text(self.to_dict())

    @classmethod
    def from_json(cls, text: object) -> "Transaction":
        """Parse strict JSON and then validate it with :meth:`from_dict`."""

        if not isinstance(text, str):
            raise TransactionError("transaction JSON must be a string")
        try:
            raw = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except TransactionError:
            raise
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            raise TransactionError(f"invalid transaction JSON: {exc}") from exc
        return cls.from_dict(raw)

    def signing_payload(self) -> bytes:
        """Return the domain-separated canonical bytes covered by a signature.

        The signature field itself is excluded so a wallet can sign the payload
        and attach the resulting signature without changing what was signed.
        """

        unsigned = self.to_dict()
        unsigned.pop("signature")
        return TRANSACTION_DOMAIN + b"\x00" + canonical_json_bytes(unsigned)

    @property
    def txid(self) -> str:
        """Return the canonical hash of the complete transaction, signature included."""

        return canonical_hash(self.to_dict())

    def with_signature(self, signature: str) -> "Transaction":
        """Return a copy carrying *signature* after validating its format."""

        if not isinstance(signature, str) or not is_hex_digest(signature):
            raise TransactionError("signature must be 64 lowercase hex characters")
        return replace(self, signature=signature)

    def __repr__(self) -> str:
        signature = f"{self.signature[:8]}..." if self.signature else "<unsigned>"
        return (
            f"Transaction(sender={self.sender!r}, recipient={self.recipient!r}, "
            f"amount={self.amount}, fee={self.fee}, nonce={self.nonce}, "
            f"timestamp={self.timestamp}, chain_id={self.chain_id!r}, "
            f"signature={signature})"
        )


__all__ = [
    "DEFAULT_CHAIN_ID",
    "MAX_LABEL_LENGTH",
    "TRANSACTION_DOMAIN",
    "Transaction",
]
