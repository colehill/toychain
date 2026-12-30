"""Blockchain construction, mining, and full-state validation.

Validation is deliberately fail-closed.  A verifier must approve every
transaction's HMAC demonstration signature, and every transaction is replayed
against a fresh ledger so nonce ordering, double-spend prevention, fees, and
block rewards are checked from genesis.  With no transactions, a verifier is
not required because there is nothing to authenticate.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Iterator
from typing import TypeAlias

from .block import (
    GENESIS_MINER,
    GENESIS_PREVIOUS_HASH,
    GENESIS_TIMESTAMP,
    PROTOCOL_VERSION,
    Block,
)
from .errors import (
    BlockError,
    ChainError,
    ChainValidationError,
    LedgerError,
    TransactionError,
)
from .hashing import ensure_difficulty, is_hex_digest, validate_chain_id
from .ledger import Ledger
from .merkle import EMPTY_MERKLE_ROOT
from .transaction import DEFAULT_CHAIN_ID, Transaction

DEFAULT_DIFFICULTY = 2
DEFAULT_BLOCK_REWARD = 50

SignatureVerifier: TypeAlias = Callable[[Transaction], bool]


def _unix_time() -> int:
    return int(time.time())


def _require_nonnegative_int(value: object, *, name: str, error_type: type[Exception]) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise error_type(f"{name} must be a nonnegative integer")
    return value


def _verify_transaction_signature(
    transaction: Transaction,
    verifier: SignatureVerifier | None,
    *,
    context: str,
) -> None:
    """Call *verifier* for an already structurally validated transaction."""

    if verifier is None:
        raise ChainValidationError(
            f"{context}: signature verification requires a verifier"
        )
    try:
        accepted = verifier(transaction)
    except Exception as exc:  # noqa: BLE001 - untrusted callback boundary
        raise ChainValidationError(
            f"{context}: signature verifier raised {type(exc).__name__}: {exc}"
        ) from exc
    if accepted is not True:
        raise ChainValidationError(f"{context}: invalid transaction signature")


def _apply_block_transactions(
    block: Block,
    ledger: Ledger,
    *,
    chain_id: str,
    block_reward: int,
    verifier: SignatureVerifier | None,
    verify_signatures: bool,
    credit_reward: bool,
) -> None:
    """Validate signatures and apply all transactions in *block* to *ledger*.

    On any failure the caller should discard or avoid committing *ledger*;
    the helper may have partially applied earlier transactions in the block.
    """

    header = block.header
    total_fees = 0
    for transaction_index, transaction in enumerate(block.transactions):
        context = f"block {header.height} transaction {transaction_index}"
        try:
            transaction.validate(require_signature=verify_signatures)
        except TransactionError as exc:
            raise ChainValidationError(f"{context}: {exc}") from exc
        if transaction.chain_id != chain_id:
            raise ChainValidationError(
                f"{context}: transaction chain_id {transaction.chain_id!r} does not "
                f"match chain {chain_id!r}"
            )
        if transaction.timestamp > header.timestamp:
            raise ChainValidationError(
                f"{context}: transaction timestamp {transaction.timestamp} is later "
                f"than block timestamp {header.timestamp}"
            )
        if verify_signatures:
            _verify_transaction_signature(
                transaction, verifier, context=context
            )
        try:
            ledger.apply_transaction(transaction, expected_chain_id=chain_id)
        except LedgerError as exc:
            raise ChainValidationError(f"{context}: {exc}") from exc
        total_fees += transaction.fee

    if credit_reward:
        try:
            ledger.credit(header.miner, block_reward + total_fees)
        except LedgerError as exc:  # pragma: no cover - header miner is prevalidated
            raise ChainValidationError(
                f"block {header.height}: could not credit miner reward: {exc}"
            ) from exc


def _validate_chain_state(
    blocks: Iterable[Block],
    *,
    chain_id: str,
    difficulty: int,
    block_reward: int,
    verifier: SignatureVerifier | None,
    verify_signatures: bool,
    expected_genesis_hash: str | None,
) -> Ledger:
    try:
        block_tuple = tuple(blocks)
    except TypeError as exc:
        raise ChainValidationError("blocks must be an iterable of Block objects") from exc
    if not block_tuple:
        raise ChainValidationError("chain must contain at least a genesis block")

    try:
        validated_chain_id = validate_chain_id(chain_id)
    except ValueError as exc:
        raise ChainValidationError(f"invalid expected chain_id: {exc}") from exc
    try:
        expected_difficulty = ensure_difficulty(difficulty)
    except ValueError as exc:
        raise ChainValidationError(str(exc)) from exc
    _require_nonnegative_int(
        block_reward, name="block_reward", error_type=ChainValidationError
    )
    if verifier is not None and not callable(verifier):
        raise ChainValidationError("verifier must be callable or None")
    if not isinstance(verify_signatures, bool):
        raise ChainValidationError("verify_signatures must be a boolean")
    if expected_genesis_hash is not None and not is_hex_digest(expected_genesis_hash):
        raise ChainValidationError(
            "expected_genesis_hash must be 64 lowercase hex characters or None"
        )

    ledger = Ledger()
    previous: Block | None = None

    for position, block in enumerate(block_tuple):
        if not isinstance(block, Block):
            raise ChainValidationError(
                f"chain item {position} must be a Block, got {type(block).__name__}"
            )
        header = block.header
        context = f"block at position {position} (height {header.height})"

        if header.chain_id != validated_chain_id:
            raise ChainValidationError(
                f"{context}: chain_id {header.chain_id!r} does not match "
                f"expected {validated_chain_id!r}"
            )
        if header.version != PROTOCOL_VERSION:  # pragma: no cover - header enforces it
            raise ChainValidationError(
                f"{context}: unsupported version {header.version}"
            )

        if previous is None:
            if position != 0:  # pragma: no cover - loop invariant
                raise ChainValidationError(f"{context}: invalid genesis position")
            if header.height != 0:
                raise ChainValidationError(
                    f"{context}: genesis height must be 0, got {header.height}"
                )
            if header.previous_hash != GENESIS_PREVIOUS_HASH:
                raise ChainValidationError(
                    f"{context}: genesis previous_hash must be all zeroes"
                )
            if header.difficulty != 0:
                raise ChainValidationError(
                    f"{context}: genesis difficulty must be 0, got {header.difficulty}"
                )
            if header.nonce != 0:
                raise ChainValidationError(
                    f"{context}: genesis nonce must be 0, got {header.nonce}"
                )
            if block.transactions:
                raise ChainValidationError(f"{context}: genesis may not contain transactions")
            if header.merkle_root != EMPTY_MERKLE_ROOT:
                raise ChainValidationError(
                    f"{context}: genesis merkle_root must be the empty-tree root"
                )
            try:
                block.validate()
            except BlockError as exc:
                raise ChainValidationError(f"{context}: {exc}") from exc
            if (
                expected_genesis_hash is not None
                and header.hash != expected_genesis_hash
            ):
                raise ChainValidationError(
                    f"{context}: genesis hash {header.hash} does not match trusted "
                    f"genesis hash {expected_genesis_hash}"
                )
            previous = block
            continue

        if header.height != previous.header.height + 1:
            raise ChainValidationError(
                f"{context}: height must be {previous.header.height + 1}, "
                f"got {header.height}"
            )
        if header.previous_hash != previous.hash:
            raise ChainValidationError(
                f"{context}: previous_hash does not match prior block hash"
            )
        if header.difficulty != expected_difficulty:
            raise ChainValidationError(
                f"{context}: difficulty must be {expected_difficulty}, "
                f"got {header.difficulty}"
            )
        if header.timestamp < previous.header.timestamp:
            raise ChainValidationError(
                f"{context}: timestamp {header.timestamp} is earlier than prior "
                f"block timestamp {previous.header.timestamp}"
            )

        try:
            block.validate()
        except BlockError as exc:
            raise ChainValidationError(f"{context}: {exc}") from exc

        _apply_block_transactions(
            block,
            ledger,
            chain_id=validated_chain_id,
            block_reward=block_reward,
            verifier=verifier,
            verify_signatures=verify_signatures,
            credit_reward=True,
        )
        previous = block

    return ledger


def validate_chain(
    blocks: Iterable[Block],
    *,
    chain_id: str = DEFAULT_CHAIN_ID,
    difficulty: int = DEFAULT_DIFFICULTY,
    block_reward: int = DEFAULT_BLOCK_REWARD,
    verifier: SignatureVerifier | None = None,
    verify_signatures: bool = True,
    expected_genesis_hash: str | None = None,
) -> None:
    """Validate an entire chain from genesis and raise on the first violation.

    This function checks, in order:

    * genesis shape (height 0, zero predecessor, difficulty 0, nonce 0, empty
      transactions, empty Merkle root);
    * every block's header structure, Merkle root, and proof of work;
    * contiguous heights, exact ``previous_hash`` links, chain ID, configured
      difficulty, and nondecreasing timestamps;
    * every transaction's structure, chain ID, timestamp bound, and signature;
    * deterministic ledger replay including sender nonces, amount-plus-fee
      balances, fee accrual, and block rewards for non-genesis blocks.

    Args:
        blocks: Iterable of blocks beginning with genesis.
        chain_id: Expected network identifier.
        difficulty: Expected fixed difficulty for all non-genesis blocks.
        block_reward: Reward minted to each non-genesis miner, plus fees.
        verifier: Callable accepting a :class:`Transaction` and returning
            exactly ``True`` for a valid signature.  Required whenever the chain
            contains transactions and ``verify_signatures`` is true.
        verify_signatures: Set to ``False`` only for structural/ledger analysis;
            transaction signatures are then treated as opaque data.  Ledger
            nonces still prevent replay of exact transactions.
        expected_genesis_hash: Optional trusted genesis block hash.  For a real
            network this should always be pinned out-of-band so a valid-looking
            alternate genesis cannot substitute for the intended chain.

    Raises:
        ChainValidationError: On the first rule violation, with block and
            transaction context in the message.
    """

    _validate_chain_state(
        blocks,
        chain_id=chain_id,
        difficulty=difficulty,
        block_reward=block_reward,
        verifier=verifier,
        verify_signatures=verify_signatures,
        expected_genesis_hash=expected_genesis_hash,
    )


class Blockchain:
    """A live toy chain with deterministic mining and full validation support.

    The chain starts from a genesis block and always validates candidate blocks
    before committing them to memory.  It is intentionally small and in-process:
    there is no peer-to-peer layer, fork choice, dynamic difficulty, or disk
    persistence.
    """

    __slots__ = (
        "chain_id",
        "difficulty",
        "block_reward",
        "verifier",
        "_clock",
        "_blocks",
        "_ledger",
    )

    def __init__(
        self,
        *,
        chain_id: str = DEFAULT_CHAIN_ID,
        difficulty: int = DEFAULT_DIFFICULTY,
        block_reward: int = DEFAULT_BLOCK_REWARD,
        verifier: SignatureVerifier | None = None,
        clock: Callable[[], int] | None = None,
        genesis_timestamp: int = GENESIS_TIMESTAMP,
        genesis_miner: str = GENESIS_MINER,
    ) -> None:
        try:
            validated_chain_id = validate_chain_id(chain_id)
        except ValueError as exc:
            raise ChainError(str(exc)) from exc
        try:
            validated_difficulty = ensure_difficulty(difficulty)
        except ValueError as exc:
            raise ChainError(str(exc)) from exc
        _require_nonnegative_int(
            block_reward, name="block_reward", error_type=ChainError
        )
        if verifier is not None and not callable(verifier):
            raise ChainError("verifier must be callable or None")
        if clock is not None and not callable(clock):
            raise ChainError("clock must be callable or None")
        try:
            genesis = Block.genesis(
                chain_id=validated_chain_id,
                timestamp=genesis_timestamp,
                miner=genesis_miner,
            )
        except BlockError as exc:
            raise ChainError(f"invalid genesis configuration: {exc}") from exc

        self.chain_id = validated_chain_id
        self.difficulty = validated_difficulty
        self.block_reward = block_reward
        self.verifier = verifier
        self._clock = _unix_time if clock is None else clock
        self._blocks: list[Block] = [genesis]
        self._ledger = Ledger()

    @property
    def blocks(self) -> tuple[Block, ...]:
        """Return an immutable snapshot of all committed blocks."""

        return tuple(self._blocks)

    @property
    def head(self) -> Block:
        """Return the latest committed block."""

        return self._blocks[-1]

    @property
    def height(self) -> int:
        """Return the latest block height (genesis is height zero)."""

        return self.head.header.height

    @property
    def ledger(self) -> Ledger:
        """Return an independent copy of the current ledger state."""

        return self._ledger.copy()

    @property
    def balances(self) -> dict[str, int]:
        """Return a copy of current balances."""

        return self._ledger.balances

    @property
    def nonces(self) -> dict[str, int]:
        """Return a copy of current next-nonce values."""

        return self._ledger.nonces

    def balance_of(self, address: str) -> int:
        """Return the current balance for a wallet address."""

        return self._ledger.balance_of(address)

    def nonce_of(self, address: str) -> int:
        """Return the next transaction nonce expected from a wallet address."""

        return self._ledger.nonce_of(address)

    def _next_timestamp(self, timestamp: int | None) -> int:
        if timestamp is None:
            try:
                raw_timestamp = self._clock()
            except Exception as exc:  # noqa: BLE001 - untrusted callback boundary
                raise ChainError(f"clock raised {type(exc).__name__}: {exc}") from exc
        else:
            raw_timestamp = timestamp
        checked = _require_nonnegative_int(
            raw_timestamp, name="timestamp", error_type=ChainError
        )
        if checked < self.head.header.timestamp:
            raise ChainError(
                f"timestamp {checked} is earlier than head timestamp "
                f"{self.head.header.timestamp}"
            )
        return checked

    def mine_block(
        self,
        miner: str,
        transactions: Iterable[Transaction] = (),
        *,
        timestamp: int | None = None,
    ) -> Block:
        """Validate, mine, and append one block.

        Transactions are validated against a copy of the live ledger *before*
        the proof-of-work search, so invalid nonces, overspending, bad
        signatures, or wrong chain IDs fail without mining.  The miner receives
        ``block_reward + sum(fees)`` after all transactions apply.

        Args:
            miner: Wallet address receiving the block reward and transaction fees.
            transactions: Ordered iterable of signed transactions.  Multiple
                transactions from one sender must use sequential nonces.
            timestamp: Optional block timestamp; defaults to the injected clock.
                It must be at least the head block's timestamp.

        Raises:
            BlockError: If block construction or mining fails.
            ChainValidationError: If transaction/signature/state rules fail.
            ChainError: If the timestamp or clock is invalid.
        """

        block_timestamp = self._next_timestamp(timestamp)
        candidate = Block.create(
            chain_id=self.chain_id,
            height=self.height + 1,
            previous_hash=self.head.hash,
            transactions=transactions,
            difficulty=self.difficulty,
            miner=miner,
            timestamp=block_timestamp,
        )

        next_ledger = self._ledger.copy()
        _apply_block_transactions(
            candidate,
            next_ledger,
            chain_id=self.chain_id,
            block_reward=self.block_reward,
            verifier=self.verifier,
            verify_signatures=True,
            credit_reward=True,
        )
        mined = candidate.mine()
        self._blocks.append(mined)
        self._ledger = next_ledger
        return mined

    def add_block(self, block: Block) -> None:
        """Validate *block* as the next chain element and append it atomically."""

        if not isinstance(block, Block):
            raise ChainValidationError("block must be a Block instance")
        candidate_blocks = (*self._blocks, block)
        next_ledger = _validate_chain_state(
            candidate_blocks,
            chain_id=self.chain_id,
            difficulty=self.difficulty,
            block_reward=self.block_reward,
            verifier=self.verifier,
            verify_signatures=True,
            expected_genesis_hash=self._blocks[0].hash,
        )
        self._blocks.append(block)
        self._ledger = next_ledger

    def validate(self, *, verify_signatures: bool = True) -> None:
        """Replay and validate the entire chain, raising on any violation."""

        validate_chain(
            self._blocks,
            chain_id=self.chain_id,
            difficulty=self.difficulty,
            block_reward=self.block_reward,
            verifier=self.verifier,
            verify_signatures=verify_signatures,
            expected_genesis_hash=self._blocks[0].hash,
        )

    def __len__(self) -> int:
        return len(self._blocks)

    def __iter__(self) -> Iterator[Block]:
        return iter(tuple(self._blocks))

    def __repr__(self) -> str:
        return (
            f"Blockchain(chain_id={self.chain_id!r}, height={self.height}, "
            f"difficulty={self.difficulty}, head={self.head.hash!r})"
        )


__all__ = [
    "Blockchain",
    "DEFAULT_BLOCK_REWARD",
    "DEFAULT_DIFFICULTY",
    "SignatureVerifier",
    "validate_chain",
]
