"""Block headers, block bodies, genesis construction, and block mining.

A block hash is exactly its proof-of-work digest:
``SHA256("toychain:proof-of-work:v1" || 0x00 || header_without_nonce ||
uint64_be(nonce))``.  The header commits to the chain ID, height, previous
block hash, Merkle root of transaction IDs, timestamp, difficulty, miner, and
protocol version.  This makes any change to a mined block invalidate its hash
and every later block's ``previous_hash`` link.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from typing import Any

from .errors import BlockError, ProofOfWorkError, TransactionError
from .hashing import (
    canonical_json_bytes,
    canonical_json_text,
    ensure_difficulty,
    is_hex_digest,
    meets_difficulty,
    validate_chain_id,
)
from .merkle import EMPTY_MERKLE_ROOT, calculate_merkle_root
from .pow import MAX_NONCE, find_proof, pow_digest, validate_nonce
from .transaction import DEFAULT_CHAIN_ID, Transaction
from .wallet import is_wallet_address

PROTOCOL_VERSION = 1
GENESIS_TIMESTAMP = 0
GENESIS_PREVIOUS_HASH = "0" * 64
GENESIS_MINER = "0" * 40
_HEADER_FIELDS = frozenset(
    {
        "version",
        "chain_id",
        "height",
        "previous_hash",
        "merkle_root",
        "timestamp",
        "difficulty",
        "miner",
        "nonce",
    }
)
_BLOCK_FIELDS = frozenset({"header", "transactions"})


def _require_nonnegative_int(value: object, *, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise BlockError(f"{name} must be a nonnegative integer")
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BlockError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


@dataclass(frozen=True, slots=True)
class BlockHeader:
    """Immutable block metadata committed to by proof of work."""

    chain_id: str
    height: int
    previous_hash: str
    merkle_root: str
    timestamp: int
    difficulty: int
    miner: str
    nonce: int = 0
    version: int = PROTOCOL_VERSION

    def __post_init__(self) -> None:
        self.validate_structure()

    def validate_structure(self) -> None:
        """Validate field types, ranges, and digest/address formats."""

        if not isinstance(self.version, int) or isinstance(self.version, bool):
            raise BlockError("version must be an integer")
        if self.version != PROTOCOL_VERSION:
            raise BlockError(
                f"unsupported block version {self.version}; expected {PROTOCOL_VERSION}"
            )
        if not isinstance(self.chain_id, str):
            raise BlockError("chain_id must be a string")
        try:
            validate_chain_id(self.chain_id)
        except ValueError as exc:
            raise BlockError(str(exc)) from exc
        _require_nonnegative_int(self.height, name="height")
        if not is_hex_digest(self.previous_hash):
            raise BlockError("previous_hash must be 64 lowercase hex characters")
        if not is_hex_digest(self.merkle_root):
            raise BlockError("merkle_root must be 64 lowercase hex characters")
        _require_nonnegative_int(self.timestamp, name="timestamp")
        try:
            ensure_difficulty(self.difficulty)
        except ValueError as exc:
            raise BlockError(str(exc)) from exc
        if not is_wallet_address(self.miner):
            raise BlockError("miner must be a 40-character lowercase hex wallet address")
        try:
            validate_nonce(self.nonce)
        except ProofOfWorkError as exc:
            raise BlockError(str(exc)) from exc

    def to_dict(self, *, include_nonce: bool = True) -> dict[str, Any]:
        """Return the header as a JSON-compatible dictionary."""

        result: dict[str, Any] = {
            "version": self.version,
            "chain_id": self.chain_id,
            "height": self.height,
            "previous_hash": self.previous_hash,
            "merkle_root": self.merkle_root,
            "timestamp": self.timestamp,
            "difficulty": self.difficulty,
            "miner": self.miner,
        }
        if include_nonce:
            result["nonce"] = self.nonce
        return result

    @classmethod
    def from_dict(cls, raw: object) -> "BlockHeader":
        """Build and validate a header from an exact-schema dictionary."""

        if not isinstance(raw, dict):
            raise BlockError("block header must be a JSON object")
        keys = set(raw)
        if keys != _HEADER_FIELDS:
            missing = sorted(_HEADER_FIELDS - keys)
            extra = sorted(str(key) for key in keys - _HEADER_FIELDS)
            details: list[str] = []
            if missing:
                details.append(f"missing fields: {', '.join(missing)}")
            if extra:
                details.append(f"unexpected fields: {', '.join(extra)}")
            raise BlockError("; ".join(details))
        return cls(
            version=raw["version"],
            chain_id=raw["chain_id"],
            height=raw["height"],
            previous_hash=raw["previous_hash"],
            merkle_root=raw["merkle_root"],
            timestamp=raw["timestamp"],
            difficulty=raw["difficulty"],
            miner=raw["miner"],
            nonce=raw["nonce"],
        )

    def pow_payload(self) -> bytes:
        """Return canonical header bytes excluding the nonce."""

        return canonical_json_bytes(self.to_dict(include_nonce=False))

    @property
    def hash(self) -> str:
        """Return the block hash, including the current nonce."""

        return pow_digest(self.pow_payload(), self.nonce)

    @property
    def has_valid_pow(self) -> bool:
        """Return whether this header's hash meets its declared difficulty."""

        return meets_difficulty(self.hash, self.difficulty)

    def __repr__(self) -> str:
        return (
            f"BlockHeader(chain_id={self.chain_id!r}, height={self.height}, "
            f"hash={self.hash!r}, previous_hash={self.previous_hash!r}, nonce={self.nonce})"
        )


@dataclass(frozen=True, slots=True)
class Block:
    """A block header plus an ordered tuple of transactions.

    The constructor enforces types and converts transaction iterables to a
    tuple, but cross-field validity (Merkle commitment and proof of work) is
    checked by :meth:`validate`.  This separation lets validation report
    precise consensus errors instead of failing during parsing.
    """

    header: BlockHeader
    transactions: tuple[Transaction, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.header, BlockHeader):
            raise BlockError("block header must be a BlockHeader instance")
        if isinstance(self.transactions, (str, bytes, bytearray, memoryview)):
            raise BlockError("transactions must be an iterable of Transaction objects")
        try:
            normalized = tuple(self.transactions)
        except TypeError as exc:
            raise BlockError("transactions must be iterable") from exc
        if not all(isinstance(transaction, Transaction) for transaction in normalized):
            raise BlockError("every block item must be a Transaction instance")
        object.__setattr__(self, "transactions", normalized)

    @property
    def hash(self) -> str:
        """Return this block's hash (its header hash)."""

        return self.header.hash

    @property
    def transaction_hashes(self) -> tuple[str, ...]:
        """Return transaction IDs in block order."""

        return tuple(transaction.txid for transaction in self.transactions)

    @property
    def computed_merkle_root(self) -> str:
        """Recompute the committed Merkle root from the current transactions."""

        return calculate_merkle_root(self.transaction_hashes)

    def _validate_contents(self) -> None:
        for index, transaction in enumerate(self.transactions):
            try:
                transaction.validate(require_signature=False)
            except TransactionError as exc:
                raise BlockError(f"transaction {index} is invalid: {exc}") from exc
        computed = self.computed_merkle_root
        if computed != self.header.merkle_root:
            raise BlockError(
                "merkle_root does not match transactions: "
                f"header={self.header.merkle_root}, computed={computed}"
            )

    def validate(self) -> None:
        """Validate transaction structure, Merkle commitment, and proof of work.

        Signature authenticity and ledger rules require network context and are
        therefore enforced by :func:`toychain.chain.validate_chain`.
        """

        self._validate_contents()
        if not self.header.has_valid_pow:
            raise BlockError(
                f"block hash {self.hash} does not meet difficulty "
                f"{self.header.difficulty}"
            )

    @classmethod
    def create(
        cls,
        *,
        chain_id: str,
        height: int,
        previous_hash: str,
        transactions: object = (),
        difficulty: int,
        miner: str,
        timestamp: int,
    ) -> "Block":
        """Create an unmined candidate block with a correctly computed Merkle root.

        The returned block has ``nonce == 0`` and may not yet satisfy its
        difficulty target.  Call :meth:`mine` to produce a valid block.
        """

        if isinstance(transactions, (str, bytes, bytearray, memoryview, Transaction)):
            raise BlockError("transactions must be an iterable of Transaction objects")
        try:
            transaction_tuple = tuple(transactions)  # type: ignore[arg-type]
        except TypeError as exc:
            raise BlockError("transactions must be iterable") from exc
        if not all(isinstance(transaction, Transaction) for transaction in transaction_tuple):
            raise BlockError("every block item must be a Transaction instance")
        merkle_root = calculate_merkle_root(
            tuple(transaction.txid for transaction in transaction_tuple)
        )
        header = BlockHeader(
            chain_id=chain_id,
            height=height,
            previous_hash=previous_hash,
            merkle_root=merkle_root,
            timestamp=timestamp,
            difficulty=difficulty,
            miner=miner,
            nonce=0,
        )
        return cls(header=header, transactions=transaction_tuple)

    @classmethod
    def genesis(
        cls,
        *,
        chain_id: str = DEFAULT_CHAIN_ID,
        timestamp: int = GENESIS_TIMESTAMP,
        miner: str = GENESIS_MINER,
    ) -> "Block":
        """Construct the deterministic, difficulty-zero genesis block.

        The genesis block has no transactions, no predecessor, no mining
        reward, and nonce zero.  Its hash still commits to the configured chain
        ID, timestamp, and miner address.
        """

        header = BlockHeader(
            chain_id=chain_id,
            height=0,
            previous_hash=GENESIS_PREVIOUS_HASH,
            merkle_root=EMPTY_MERKLE_ROOT,
            timestamp=timestamp,
            difficulty=0,
            miner=miner,
            nonce=0,
        )
        block = cls(header=header, transactions=())
        block.validate()
        return block

    def mine(self) -> "Block":
        """Return a block whose nonce satisfies the header's difficulty target.

        Mining is deterministic and non-mutating.  An already valid block is
        returned unchanged.  Invalid transaction contents or a Merkle mismatch
        raise :class:`BlockError` before any hashing search begins.
        """

        self._validate_contents()
        if self.header.has_valid_pow:
            return self
        try:
            result = find_proof(self.header.pow_payload(), self.header.difficulty)
        except ProofOfWorkError as exc:
            raise BlockError(f"proof-of-work search failed: {exc}") from exc
        mined_header = replace(self.header, nonce=result.nonce)
        mined = Block(header=mined_header, transactions=self.transactions)
        mined.validate()
        return mined

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible block dictionary."""

        return {
            "header": self.header.to_dict(),
            "transactions": [transaction.to_dict() for transaction in self.transactions],
        }

    @classmethod
    def from_dict(cls, raw: object) -> "Block":
        """Build a block from an exact-schema dictionary.

        Header fields and transaction fields are validated, while Merkle and
        proof-of-work consistency remain the job of :meth:`validate` or chain
        validation.
        """

        if not isinstance(raw, dict) or set(raw) != _BLOCK_FIELDS:
            raise BlockError("block must contain exactly 'header' and 'transactions'")
        transactions_raw = raw["transactions"]
        if not isinstance(transactions_raw, list):
            raise BlockError("block transactions must be a list")
        try:
            transactions = tuple(
                Transaction.from_dict(transaction) for transaction in transactions_raw
            )
        except TransactionError as exc:
            raise BlockError(f"invalid block transaction: {exc}") from exc
        try:
            header = BlockHeader.from_dict(raw["header"])
        except BlockError:
            raise
        return cls(header=header, transactions=transactions)

    def to_json(self) -> str:
        """Return compact canonical JSON for this block."""

        return canonical_json_text(self.to_dict())

    @classmethod
    def from_json(cls, text: object) -> "Block":
        """Parse strict JSON and build a block."""

        if not isinstance(text, str):
            raise BlockError("block JSON must be a string")
        try:
            raw = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except BlockError:
            raise
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            raise BlockError(f"invalid block JSON: {exc}") from exc
        return cls.from_dict(raw)

    def __repr__(self) -> str:
        return (
            f"Block(height={self.header.height}, hash={self.hash!r}, "
            f"transactions={len(self.transactions)}, nonce={self.header.nonce})"
        )


__all__ = [
    "Block",
    "BlockHeader",
    "GENESIS_MINER",
    "GENESIS_PREVIOUS_HASH",
    "GENESIS_TIMESTAMP",
    "MAX_NONCE",
    "PROTOCOL_VERSION",
]
