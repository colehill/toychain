"""Tests for balances, nonces, atomic transaction application, and snapshots."""

from __future__ import annotations

import unittest

from toychain.errors import (
    InsufficientBalanceError,
    InvalidNonceError,
    LedgerError,
)
from toychain.ledger import Ledger
from toychain.transaction import Transaction
from toychain.wallet import Wallet


class LedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.alice = Wallet(b"a" * 32)
        self.bob = Wallet(b"b" * 32)
        self.miner = Wallet(b"c" * 32)
        self.ledger = Ledger()

    def tx(
        self,
        *,
        sender: str | None = None,
        recipient: str | None = None,
        amount: int = 10,
        fee: int = 1,
        nonce: int = 0,
        chain_id: str = "demo",
    ) -> Transaction:
        return Transaction(
            sender or self.alice.address,
            recipient or self.bob.address,
            amount,
            fee=fee,
            nonce=nonce,
            chain_id=chain_id,
        )

    def test_new_accounts_default_to_zero(self) -> None:
        self.assertEqual(self.ledger.balance_of(self.alice.address), 0)
        self.assertEqual(self.ledger.nonce_of(self.alice.address), 0)
        self.assertEqual(self.ledger.balances, {})
        self.assertEqual(self.ledger.nonces, {})
        self.assertEqual(self.ledger.total_supply, 0)

    def test_credit_and_sorted_balance_views(self) -> None:
        self.ledger.credit(self.bob.address, 20)
        self.ledger.credit(self.alice.address, 100)
        self.ledger.credit(self.miner.address, 0)
        self.assertEqual(self.ledger.balance_of(self.alice.address), 100)
        self.assertEqual(self.ledger.balance_of(self.bob.address), 20)
        self.assertEqual(self.ledger.total_supply, 120)
        self.assertEqual(list(self.ledger.balances), sorted((self.alice.address, self.bob.address)))
        self.assertNotIn(self.miner.address, self.ledger.balances)

    def test_apply_transaction_deducts_amount_and_fee(self) -> None:
        self.ledger.credit(self.alice.address, 100)
        transaction = self.tx(amount=20, fee=3)
        self.assertIsNone(self.ledger.apply_transaction(transaction, expected_chain_id="demo"))
        self.assertEqual(self.ledger.balance_of(self.alice.address), 77)
        self.assertEqual(self.ledger.balance_of(self.bob.address), 20)
        self.assertEqual(self.ledger.nonce_of(self.alice.address), 1)
        self.assertEqual(self.ledger.total_supply, 97, "three-unit fee is held in escrow")
        self.ledger.credit(self.miner.address, transaction.fee)
        self.assertEqual(self.ledger.total_supply, 100)

    def test_zero_fee_and_self_transfer(self) -> None:
        self.ledger.credit(self.alice.address, 10)
        zero_fee = self.tx(recipient=self.bob.address, amount=4, fee=0)
        self.ledger.apply_transaction(zero_fee)
        self.assertEqual(self.ledger.balance_of(self.alice.address), 6)
        self.assertEqual(self.ledger.balance_of(self.bob.address), 4)
        self.assertEqual(self.ledger.nonce_of(self.alice.address), 1)

        self_transfer = self.tx(recipient=self.alice.address, amount=3, fee=1, nonce=1)
        self.ledger.apply_transaction(self_transfer)
        self.assertEqual(self.ledger.balance_of(self.alice.address), 5)
        self.assertEqual(self.ledger.nonce_of(self.alice.address), 2)
        self.assertEqual(self.ledger.total_supply, 9, "only the one-unit fee leaves balances")

    def test_sequential_nonces_are_required(self) -> None:
        self.ledger.credit(self.alice.address, 100)
        self.ledger.apply_transaction(self.tx(amount=1, nonce=0))
        self.ledger.apply_transaction(self.tx(amount=1, nonce=1))
        self.assertEqual(self.ledger.nonce_of(self.alice.address), 2)
        self.assertEqual(self.ledger.balance_of(self.alice.address), 96)

        replay = self.tx(amount=1, nonce=0)
        with self.assertRaises(InvalidNonceError) as caught:
            self.ledger.apply_transaction(replay)
        self.assertEqual(caught.exception.expected, 2)
        self.assertEqual(caught.exception.actual, 0)
        self.assertEqual(caught.exception.address, self.alice.address)
        self.assertEqual(self.ledger.balance_of(self.alice.address), 96, "failure is atomic")
        self.assertEqual(self.ledger.nonce_of(self.alice.address), 2)

    def test_future_nonce_is_rejected_atomically(self) -> None:
        self.ledger.credit(self.alice.address, 100)
        with self.assertRaises(InvalidNonceError) as caught:
            self.ledger.apply_transaction(self.tx(nonce=1))
        self.assertEqual(caught.exception.expected, 0)
        self.assertEqual(caught.exception.actual, 1)
        self.assertEqual(self.ledger.balances, {self.alice.address: 100})

    def test_insufficient_balance_includes_fee_and_is_atomic(self) -> None:
        self.ledger.credit(self.alice.address, 12)
        transaction = self.tx(amount=10, fee=3)
        with self.assertRaises(InsufficientBalanceError) as caught:
            self.ledger.apply_transaction(transaction)
        self.assertEqual(caught.exception.address, self.alice.address)
        self.assertEqual(caught.exception.required, 13)
        self.assertEqual(caught.exception.available, 12)
        self.assertEqual(self.ledger.balance_of(self.alice.address), 12)
        self.assertEqual(self.ledger.balance_of(self.bob.address), 0)
        self.assertEqual(self.ledger.nonce_of(self.alice.address), 0)

    def test_exact_balance_is_accepted(self) -> None:
        self.ledger.credit(self.alice.address, 13)
        self.ledger.apply_transaction(self.tx(amount=10, fee=3))
        self.assertEqual(self.ledger.balance_of(self.alice.address), 0)
        self.assertEqual(self.ledger.balance_of(self.bob.address), 10)

    def test_chain_id_must_match_when_expected(self) -> None:
        self.ledger.credit(self.alice.address, 100)
        with self.assertRaisesRegex(LedgerError, "does not match"):
            self.ledger.apply_transaction(self.tx(chain_id="wrong"), expected_chain_id="demo")
        self.assertEqual(self.ledger.balance_of(self.alice.address), 100)
        self.assertEqual(self.ledger.nonce_of(self.alice.address), 0)

    def test_invalid_transaction_addresses_are_rejected(self) -> None:
        invalid_sender = Transaction("alice-label", self.bob.address, 1)
        with self.assertRaisesRegex(LedgerError, "sender"):
            self.ledger.apply_transaction(invalid_sender)
        invalid_recipient = Transaction(self.alice.address, "bob-label", 1)
        with self.assertRaisesRegex(LedgerError, "recipient"):
            self.ledger.apply_transaction(invalid_recipient)

    def test_non_transaction_is_rejected(self) -> None:
        with self.assertRaises(LedgerError):
            self.ledger.apply_transaction({"sender": self.alice.address})  # type: ignore[arg-type]

    def test_credit_rejects_invalid_addresses_and_amounts(self) -> None:
        for address in ("short", "A" * 40, None, 5):
            with self.subTest(address=address), self.assertRaises(LedgerError):
                self.ledger.credit(address, 1)  # type: ignore[arg-type]
        for amount in (-1, True, False, 1.5, "1", None):
            with self.subTest(amount=amount), self.assertRaises(LedgerError):
                self.ledger.credit(self.alice.address, amount)  # type: ignore[arg-type]

    def test_lookup_and_balance_operations_validate_addresses(self) -> None:
        with self.assertRaises(LedgerError):
            self.ledger.balance_of("bad")
        with self.assertRaises(LedgerError):
            self.ledger.nonce_of("bad")

    def test_large_integer_values_are_supported(self) -> None:
        huge = 10**30
        self.ledger.credit(self.alice.address, huge)
        self.ledger.apply_transaction(self.tx(amount=huge - 5, fee=2))
        self.assertEqual(self.ledger.balance_of(self.alice.address), 3)
        self.assertEqual(self.ledger.balance_of(self.bob.address), huge - 5)

    def test_copy_and_exposed_views_are_independent(self) -> None:
        self.ledger.credit(self.alice.address, 50)
        snapshot = self.ledger.copy()
        snapshot.credit(self.bob.address, 10)
        snapshot.apply_transaction(self.tx(amount=5, fee=1))
        self.assertEqual(self.ledger.balance_of(self.bob.address), 0)
        self.assertEqual(self.ledger.balance_of(self.alice.address), 50)
        self.assertEqual(self.ledger.nonce_of(self.alice.address), 0)

        balances = self.ledger.balances
        balances[self.alice.address] = 999_999
        nonces = self.ledger.nonces
        nonces[self.alice.address] = 999
        self.assertEqual(self.ledger.balance_of(self.alice.address), 50)
        self.assertEqual(self.ledger.nonce_of(self.alice.address), 0)

    def test_constructor_and_snapshot_methods(self) -> None:
        ledger = Ledger(
            balances={self.alice.address: 10},
            nonces={self.alice.address: 2},
        )
        self.assertEqual(ledger.balance_of(self.alice.address), 10)
        self.assertEqual(ledger.nonce_of(self.alice.address), 2)
        snapshot = ledger.to_dict()
        self.assertEqual(snapshot, {"balances": {self.alice.address: 10}, "nonces": {self.alice.address: 2}})
        snapshot["balances"][self.alice.address] = 0
        self.assertEqual(ledger.balance_of(self.alice.address), 10)
        self.assertIn(self.alice.address, repr(ledger))

    def test_constructor_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(LedgerError):
            Ledger(balances=[])  # type: ignore[arg-type]
        with self.assertRaises(LedgerError):
            Ledger(nonces=[])  # type: ignore[arg-type]
        with self.assertRaises(LedgerError):
            Ledger(balances={"bad": 1})
        with self.assertRaises(LedgerError):
            Ledger(balances={self.alice.address: -1})
        with self.assertRaises(LedgerError):
            Ledger(nonces={self.alice.address: True})


if __name__ == "__main__":
    unittest.main()
