"""Account balances, sender nonces, and transaction state transitions.

The ledger is a deterministic state machine.  Applying a transaction:

1. validates the transaction and its address/chain identifiers;
2. requires ``transaction.nonce == next_nonce[sender]``;
3. requires ``balance[sender] >= amount + fee``;
4. debits ``amount + fee`` from the sender and credits ``amount`` to the
   recipient; and
5. increments the sender's next nonce.

Transaction fees are held outside account balances by this low-level class.
The chain layer accumulates those fees and credits them, together with the
block reward, to the block miner after all transactions in the block succeed.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .errors import (
    InsufficientBalanceError,
    InvalidNonceError,
    LedgerError,
    TransactionError,
)
from .transaction import Transaction
from .wallet import is_wallet_address


def _require_address(value: object, *, name: str = "address") -> str:
    if not is_wallet_address(value):
        raise LedgerError(f"{name} must be a 40-character lowercase hex wallet address")
    return value  # type: ignore[return-value]


def _require_nonnegative_integer(value: object, *, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise LedgerError(f"{name} must be a nonnegative integer")
    return value


class Ledger:
    """Mutable account state with copy-on-read snapshots."""

    __slots__ = ("_balances", "_nonces")

    def __init__(
        self,
        balances: Mapping[str, int] | None = None,
        nonces: Mapping[str, int] | None = None,
    ) -> None:
        self._balances: dict[str, int] = {}
        self._nonces: dict[str, int] = {}
        if balances is not None:
            if not isinstance(balances, Mapping):
                raise LedgerError("balances must be a mapping")
            for address, amount in balances.items():
                self._balances[_require_address(address)] = _require_nonnegative_integer(
                    amount, name="balance"
                )
        if nonces is not None:
            if not isinstance(nonces, Mapping):
                raise LedgerError("nonces must be a mapping")
            for address, nonce in nonces.items():
                self._nonces[_require_address(address)] = _require_nonnegative_integer(
                    nonce, name="nonce"
                )

    def balance_of(self, address: str) -> int:
        """Return *address*'s balance, defaulting to zero."""

        checked = _require_address(address)
        return self._balances.get(checked, 0)

    def nonce_of(self, address: str) -> int:
        """Return the next nonce expected from *address*, defaulting to zero."""

        checked = _require_address(address)
        return self._nonces.get(checked, 0)

    def credit(self, address: str, amount: int) -> None:
        """Add newly minted rewards or fees to *address*.

        A zero-value credit is validated and then treated as a no-op.
        """

        checked = _require_address(address)
        value = _require_nonnegative_integer(amount, name="credit amount")
        if value:
            self._balances[checked] = self._balances.get(checked, 0) + value

    def apply_transaction(
        self,
        transaction: Transaction,
        *,
        expected_chain_id: str | None = None,
    ) -> None:
        """Apply one valid transaction atomically or raise a ledger error.

        All checks complete before any balance or nonce is modified.

        Raises:
            LedgerError: For a non-transaction value, malformed transaction,
                invalid address, or mismatched chain ID.
            InvalidNonceError: If the transaction nonce is not the sender's next
                nonce.
            InsufficientBalanceError: If the sender cannot cover amount plus fee.
        """

        if not isinstance(transaction, Transaction):
            raise LedgerError("ledger only accepts Transaction instances")
        try:
            transaction.validate(require_signature=False)
        except TransactionError as exc:
            raise LedgerError(f"cannot apply invalid transaction: {exc}") from exc
        _require_address(transaction.sender, name="transaction sender")
        _require_address(transaction.recipient, name="transaction recipient")
        if expected_chain_id is not None and transaction.chain_id != expected_chain_id:
            raise LedgerError(
                f"transaction chain_id {transaction.chain_id!r} does not match "
                f"expected {expected_chain_id!r}"
            )

        expected_nonce = self.nonce_of(transaction.sender)
        if transaction.nonce != expected_nonce:
            raise InvalidNonceError(
                transaction.sender, expected=expected_nonce, actual=transaction.nonce
            )

        available = self.balance_of(transaction.sender)
        required = transaction.amount + transaction.fee
        if available < required:
            raise InsufficientBalanceError(
                transaction.sender, required=required, available=available
            )

        self._balances[transaction.sender] = available - required
        self._balances[transaction.recipient] = (
            self._balances.get(transaction.recipient, 0) + transaction.amount
        )
        self._nonces[transaction.sender] = expected_nonce + 1

    def copy(self) -> "Ledger":
        """Return an independent snapshot of balances and nonces."""

        return Ledger(balances=self._balances, nonces=self._nonces)

    @property
    def balances(self) -> dict[str, int]:
        """Return a sorted copy of all nonzero balances (plus explicit zero entries)."""

        return {address: self._balances[address] for address in sorted(self._balances)}

    @property
    def nonces(self) -> dict[str, int]:
        """Return a sorted copy of all explicitly advanced sender nonces."""

        return {address: self._nonces[address] for address in sorted(self._nonces)}

    @property
    def total_supply(self) -> int:
        """Return the sum of all account balances (fees held in escrow excluded)."""

        return sum(self._balances.values())

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible snapshot for inspection and debugging."""

        return {"balances": self.balances, "nonces": self.nonces}

    def __repr__(self) -> str:
        return f"Ledger(balances={self.balances!r}, nonces={self.nonces!r})"


__all__ = ["Ledger"]
