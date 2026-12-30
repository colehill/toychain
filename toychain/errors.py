"""Exception hierarchy for :mod:`toychain`.

The project deliberately uses a small hierarchy so callers can either catch a
specific failure (for example :class:`InsufficientBalanceError`) or handle all
toy-chain validation failures through :class:`ToyChainError`.
"""

from __future__ import annotations


class ToyChainError(Exception):
    """Base class for every error raised by the package."""


class ValidationError(ToyChainError):
    """Base class for malformed or invalid protocol objects."""


class HashingError(ValidationError):
    """Raised when a value cannot be deterministically serialized or hashed."""


class ProofOfWorkError(ValidationError):
    """Raised when a proof-of-work search fails or is given invalid input."""


class MerkleError(ValidationError):
    """Raised for malformed Merkle leaves, proofs, or trees."""


class WalletError(ToyChainError):
    """Raised for wallet key, signing, or registry errors."""


class TransactionError(ValidationError):
    """Raised when a transaction is malformed."""


class BlockError(ValidationError):
    """Raised when a block or block header is malformed."""


class ChainError(ValidationError):
    """Raised for blockchain construction or mining errors."""


class ChainValidationError(ChainError):
    """Raised when a chain violates a consensus or ledger rule."""


class LedgerError(ToyChainError):
    """Base class for ledger-state errors."""


class InsufficientBalanceError(LedgerError):
    """Raised when an account cannot cover a transaction amount plus fee."""

    def __init__(self, address: str, required: int, available: int) -> None:
        self.address = address
        self.required = required
        self.available = available
        super().__init__(
            f"address {address!r} needs {required} but only has {available}"
        )


class InvalidNonceError(LedgerError):
    """Raised when a transaction nonce does not match an account's next nonce."""

    def __init__(self, address: str, expected: int, actual: int) -> None:
        self.address = address
        self.expected = expected
        self.actual = actual
        super().__init__(
            f"address {address!r} expects nonce {expected}, got {actual}"
        )
