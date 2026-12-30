"""Demonstration wallets using keyed HMAC-SHA256 from the standard library.

SECURITY WARNING
================
HMAC is a *symmetric* primitive: the same secret both signs and verifies.  This
means any node that can verify a wallet's transaction can also forge one.  The
wallet and registry here exist to demonstrate deterministic signing payloads,
constant-time comparison, replay protection through nonces/chain IDs, and
wallet registry lookup.  They are **not** a replacement for real public-key
signatures such as Ed25519 or ECDSA, and this project must not be used to
protect real value.

Keys for the demo are derived with PBKDF2-HMAC-SHA256 when created from a
passphrase.  The default salt is public and fixed only to make examples
reproducible; real key derivation would use a unique random salt.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Iterable

from .errors import TransactionError, WalletError
from .hashing import is_hex_digest
from .transaction import Transaction

HMAC_DOMAIN = b"toychain:hmac-sha256-demo:v1"
ADDRESS_DOMAIN = b"toychain:wallet-address:v1"
DEFAULT_KDF_SALT = b"toychain-demo-wallet-salt-v1"
DEFAULT_KDF_ITERATIONS = 100_000
MIN_SECRET_BYTES = 16
SECRET_BYTES = 32
ADDRESS_HEX_LENGTH = 40


def _bytes_like(value: object, *, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise WalletError(f"{name} must be bytes-like")
    return bytes(value)


def _validate_secret(secret: object, *, minimum_bytes: int = 1) -> bytes:
    key = _bytes_like(secret, name="secret")
    if len(key) < minimum_bytes:
        raise WalletError(
            f"secret must contain at least {minimum_bytes} bytes"
        )
    return key


def _encode_text(value: str, *, name: str) -> bytes:
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise WalletError(f"{name} must be valid Unicode: {exc}") from exc


def hmac_sign(
    secret: bytes | bytearray | memoryview,
    message: bytes | bytearray | memoryview,
) -> str:
    """Return a domain-separated HMAC-SHA256 digest as lowercase hexadecimal.

    The key may be any non-empty bytes-like value.  Messages are domain
    separated so this signature cannot be reused as a raw SHA-256 or PoW digest.
    """

    key = _validate_secret(secret)
    payload = _bytes_like(message, name="message")
    return hmac.new(key, HMAC_DOMAIN + b"\x00" + payload, hashlib.sha256).hexdigest()


def hmac_verify(
    secret: bytes | bytearray | memoryview,
    message: bytes | bytearray | memoryview,
    signature: object,
) -> bool:
    """Verify an HMAC signature in constant time.

    Returns ``False`` for a malformed or non-canonical signature.  Invalid keys
    or messages still raise :class:`WalletError` so programmer errors are not
    silently interpreted as a failed verification.
    """

    key = _validate_secret(secret)
    payload = _bytes_like(message, name="message")
    if not is_hex_digest(signature):
        return False
    expected = hmac.new(key, HMAC_DOMAIN + b"\x00" + payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def wallet_address_from_secret(secret: bytes | bytearray | memoryview) -> str:
    """Derive a deterministic 40-hex-character demo address from *secret*."""

    key = _validate_secret(secret, minimum_bytes=MIN_SECRET_BYTES)
    digest = hashlib.sha256(ADDRESS_DOMAIN + b"\x00" + key).hexdigest()
    return digest[:ADDRESS_HEX_LENGTH]


def is_wallet_address(value: object) -> bool:
    """Return whether *value* has the canonical 40-character lowercase hex form."""

    return is_hex_digest(value, length=ADDRESS_HEX_LENGTH)


class Wallet:
    """A demo identity that signs bytes and transactions with HMAC-SHA256.

    The signing secret is kept in a private attribute and is omitted from the
    object's repr.  Create wallets with :meth:`generate` for random 256-bit
    demo keys or :meth:`from_passphrase` for reproducible examples.
    """

    __slots__ = ("_secret", "address")

    def __init__(self, secret: bytes | bytearray | memoryview) -> None:
        key = _validate_secret(secret, minimum_bytes=MIN_SECRET_BYTES)
        self._secret = key
        self.address = wallet_address_from_secret(key)

    @classmethod
    def generate(cls) -> "Wallet":
        """Create a wallet from 32 cryptographically random bytes."""

        return cls(secrets.token_bytes(SECRET_BYTES))

    @classmethod
    def from_passphrase(
        cls,
        passphrase: str,
        *,
        salt: str | bytes = DEFAULT_KDF_SALT,
        iterations: int = DEFAULT_KDF_ITERATIONS,
    ) -> "Wallet":
        """Derive a reproducible demo wallet with PBKDF2-HMAC-SHA256.

        ``salt`` may be text or bytes.  A fixed default salt is used for
        reproducible documentation examples and is not suitable for real keys.
        """

        if not isinstance(passphrase, str) or not passphrase:
            raise WalletError("passphrase must be a non-empty string")
        if isinstance(salt, str):
            salt_bytes = _encode_text(salt, name="salt")
        elif isinstance(salt, (bytes, bytearray)):
            salt_bytes = bytes(salt)
        else:
            raise WalletError("salt must be str or bytes-like")
        if not salt_bytes:
            raise WalletError("salt may not be empty")
        if not isinstance(iterations, int) or isinstance(iterations, bool) or iterations <= 0:
            raise WalletError("iterations must be a positive integer")
        derived = hashlib.pbkdf2_hmac(
            "sha256",
            _encode_text(passphrase, name="passphrase"),
            salt_bytes,
            iterations,
            dklen=SECRET_BYTES,
        )
        return cls(derived)

    def sign(self, message: bytes | bytearray | memoryview) -> str:
        """Sign arbitrary bytes-like *message* and return a 64-character hex HMAC."""

        return hmac_sign(self._secret, message)

    def verify(self, message: bytes | bytearray | memoryview, signature: object) -> bool:
        """Verify *signature* for *message* with constant-time comparison."""

        return hmac_verify(self._secret, message, signature)

    def sign_transaction(self, transaction: Transaction) -> Transaction:
        """Sign an unsigned transaction whose sender is this wallet's address.

        Raises:
            WalletError: If *transaction* is not a Transaction, belongs to a
                different sender, or already carries a signature.
        """

        if not isinstance(transaction, Transaction):
            raise WalletError("transaction must be a Transaction instance")
        if transaction.sender != self.address:
            raise WalletError("wallet address does not match transaction sender")
        if transaction.signature:
            raise WalletError("transaction is already signed")
        try:
            transaction.validate(require_signature=False)
        except TransactionError as exc:
            raise WalletError(f"cannot sign invalid transaction: {exc}") from exc
        return transaction.with_signature(self.sign(transaction.signing_payload()))

    def verify_transaction(self, transaction: Transaction) -> bool:
        """Return whether *transaction* carries this wallet's valid signature."""

        if not isinstance(transaction, Transaction):
            return False
        if transaction.sender != self.address or not transaction.signature:
            return False
        try:
            transaction.validate(require_signature=True)
        except TransactionError:
            return False
        return self.verify(transaction.signing_payload(), transaction.signature)

    def __repr__(self) -> str:
        return f"Wallet(address={self.address!r}, secret=<redacted>)"


class WalletRegistry:
    """Address-to-wallet lookup used for chain-level signature verification.

    A registry necessarily holds the symmetric demo secrets used for HMAC
    verification.  This mirrors an authority that knows every demo key, not a
    real decentralized network.
    """

    __slots__ = ("_wallets",)

    def __init__(self, wallets: Iterable[Wallet] = ()) -> None:
        self._wallets: dict[str, Wallet] = {}
        for wallet in wallets:
            self.register(wallet)

    def register(self, wallet: Wallet) -> None:
        """Register *wallet*, rejecting non-wallets and duplicate addresses."""

        if not isinstance(wallet, Wallet):
            raise WalletError("only Wallet instances may be registered")
        if wallet.address in self._wallets:
            raise WalletError(f"wallet address already registered: {wallet.address}")
        self._wallets[wallet.address] = wallet

    def get(self, address: str) -> Wallet | None:
        """Return the registered wallet for *address*, or ``None``."""

        return self._wallets.get(address)

    def verify_transaction(self, transaction: Transaction) -> bool:
        """Return whether the sender is registered and signed the transaction."""

        if not isinstance(transaction, Transaction):
            return False
        wallet = self._wallets.get(transaction.sender)
        return wallet is not None and wallet.verify_transaction(transaction)

    @property
    def addresses(self) -> tuple[str, ...]:
        """Return registered addresses in deterministic sorted order."""

        return tuple(sorted(self._wallets))

    def __contains__(self, address: object) -> bool:
        return isinstance(address, str) and address in self._wallets

    def __len__(self) -> int:
        return len(self._wallets)

    def __repr__(self) -> str:
        return f"WalletRegistry(addresses={list(self.addresses)!r})"


__all__ = [
    "ADDRESS_HEX_LENGTH",
    "DEFAULT_KDF_ITERATIONS",
    "DEFAULT_KDF_SALT",
    "HMAC_DOMAIN",
    "MIN_SECRET_BYTES",
    "Wallet",
    "WalletRegistry",
    "hmac_sign",
    "hmac_verify",
    "is_wallet_address",
    "wallet_address_from_secret",
]
