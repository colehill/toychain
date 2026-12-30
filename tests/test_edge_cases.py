"""Cross-module and boundary edge cases discovered during code review."""

from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
import json
import unittest

from toychain.block import (
    GENESIS_PREVIOUS_HASH,
    MAX_NONCE,
    Block,
    BlockHeader,
)
from toychain.chain import Blockchain, validate_chain
from toychain.errors import (
    BlockError,
    ChainValidationError,
    TransactionError,
)
from toychain.ledger import Ledger
from toychain.merkle import (
    MerkleProof,
    MerkleTree,
    calculate_merkle_root,
    verify_merkle_proof,
)
from toychain.transaction import DEFAULT_CHAIN_ID, Transaction
from toychain.wallet import Wallet, WalletRegistry


class EdgeCaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.alice = Wallet(b"a" * 32)
        self.bob = Wallet(b"b" * 32)
        self.miner = Wallet(b"m" * 32)
        self.registry = WalletRegistry((self.alice, self.bob, self.miner))

    def sign(
        self,
        wallet: Wallet,
        recipient: str,
        amount: int,
        **kwargs: object,
    ) -> Transaction:
        values: dict[str, object] = {
            "fee": 0,
            "nonce": 0,
            "timestamp": 0,
            "chain_id": DEFAULT_CHAIN_ID,
        }
        values.update(kwargs)
        return wallet.sign_transaction(
            Transaction(wallet.address, recipient, amount, **values)  # type: ignore[arg-type]
        )

    def test_complete_chain_serialization_round_trip(self) -> None:
        chain = Blockchain(
            difficulty=3,
            verifier=self.registry.verify_transaction,
            clock=lambda: 1000,
        )
        chain.mine_block(self.alice.address)
        transaction = self.sign(
            self.alice,
            self.bob.address,
            10,
            fee=2,
            nonce=0,
            timestamp=1000,
        )
        chain.mine_block(self.miner.address, [transaction])
        chain.validate()

        restored_blocks = []
        for block in chain.blocks:
            restored = Block.from_json(block.to_json())
            self.assertEqual(restored, block)
            restored.validate()
            restored_blocks.append(restored)
        restored_block = Block.from_dict(chain.head.to_dict())
        self.assertEqual(restored_block, chain.head)

        validate_chain(
            restored_blocks,
            chain_id=chain.chain_id,
            difficulty=chain.difficulty,
            block_reward=chain.block_reward,
            verifier=self.registry.verify_transaction,
            expected_genesis_hash=chain.blocks[0].hash,
        )
        self.assertEqual(chain.balances[self.alice.address], 38)
        self.assertEqual(chain.balances[self.bob.address], 10)
        self.assertEqual(chain.balances[self.miner.address], 52)

    def test_trusted_genesis_hash_is_an_effective_anchor(self) -> None:
        trusted = Block.genesis()
        alternate = Block.genesis(timestamp=99, miner=self.alice.address)
        self.assertNotEqual(trusted.hash, alternate.hash)

        validate_chain([trusted], expected_genesis_hash=trusted.hash)
        validate_chain([alternate], expected_genesis_hash=alternate.hash)
        with self.assertRaisesRegex(ChainValidationError, "trusted genesis hash"):
            validate_chain([alternate], expected_genesis_hash=trusted.hash)
        for bad_anchor in ("bad", "A" * 64, 5):
            with self.subTest(anchor=bad_anchor), self.assertRaises(ChainValidationError):
                validate_chain([trusted], expected_genesis_hash=bad_anchor)  # type: ignore[arg-type]

    def test_verifier_must_return_literal_true(self) -> None:
        genesis = Block.genesis()
        funding = Block.create(
            chain_id=DEFAULT_CHAIN_ID,
            height=1,
            previous_hash=genesis.hash,
            difficulty=0,
            miner=self.alice.address,
            timestamp=10,
        ).mine()
        transaction = self.sign(self.alice, self.bob.address, 1, timestamp=10)
        payout = Block.create(
            chain_id=DEFAULT_CHAIN_ID,
            height=2,
            previous_hash=funding.hash,
            transactions=(transaction,),
            difficulty=0,
            miner=self.miner.address,
            timestamp=11,
        ).mine()
        for result in (False, None, 1, "true"):
            with self.subTest(result=result), self.assertRaisesRegex(
                ChainValidationError, "invalid transaction signature"
            ):
                validate_chain(
                    [genesis, funding, payout],
                    difficulty=0,
                    verifier=lambda _transaction, result=result: result,  # type: ignore[return-value]
                )
        validate_chain(
            [genesis, funding, payout],
            difficulty=0,
            verifier=lambda _transaction: True,
        )

    def test_large_integer_accounting_and_reward(self) -> None:
        reward = 10**30
        chain = Blockchain(
            difficulty=0,
            block_reward=reward,
            verifier=self.registry.verify_transaction,
        )
        chain.mine_block(self.alice.address, timestamp=10)
        self.assertEqual(chain.balance_of(self.alice.address), reward)
        amount = reward - 123_456
        transaction = self.sign(
            self.alice,
            self.bob.address,
            amount,
            fee=7,
            nonce=0,
            timestamp=10,
        )
        chain.mine_block(self.miner.address, [transaction], timestamp=11)
        self.assertEqual(chain.balance_of(self.alice.address), 123_449)
        self.assertEqual(chain.balance_of(self.bob.address), amount)
        self.assertEqual(chain.balance_of(self.miner.address), reward + 7)
        chain.validate()

    def test_duplicate_transaction_in_one_block_is_rejected_atomically(self) -> None:
        chain = Blockchain(
            difficulty=0,
            verifier=self.registry.verify_transaction,
        )
        chain.mine_block(self.alice.address, timestamp=10)
        transaction = self.sign(
            self.alice,
            self.bob.address,
            1,
            nonce=0,
            timestamp=10,
        )
        head_before = chain.head
        ledger_before = chain.ledger.to_dict()
        with self.assertRaisesRegex(ChainValidationError, "expects nonce 1, got 0"):
            chain.mine_block(self.miner.address, [transaction, transaction], timestamp=11)
        self.assertEqual(chain.head, head_before)
        self.assertEqual(chain.ledger.to_dict(), ledger_before)

    def test_zero_timestamps_are_valid_when_non_regressing(self) -> None:
        chain = Blockchain(
            difficulty=0,
            verifier=self.registry.verify_transaction,
        )
        chain.mine_block(self.alice.address, timestamp=0)
        transaction = self.sign(self.alice, self.bob.address, 1, timestamp=0)
        chain.mine_block(self.miner.address, [transaction], timestamp=0)
        self.assertEqual(chain.height, 2)
        chain.validate()

    def test_merkle_proofs_integrate_with_block_transaction_ids(self) -> None:
        transactions = tuple(
            Transaction(
                self.alice.address,
                self.bob.address,
                index + 1,
                nonce=index,
                chain_id=DEFAULT_CHAIN_ID,
            )
            for index in range(5)
        )
        block = Block.create(
            chain_id=DEFAULT_CHAIN_ID,
            height=1,
            previous_hash=GENESIS_PREVIOUS_HASH,
            transactions=transactions,
            difficulty=0,
            miner=self.miner.address,
            timestamp=10,
        ).mine()
        tree = MerkleTree(block.transaction_hashes)
        self.assertEqual(tree.root, block.header.merkle_root)
        for index, transaction in enumerate(transactions):
            proof = tree.proof(index)
            self.assertTrue(proof.verify(block.header.merkle_root))
            self.assertTrue(
                MerkleTree(block.transaction_hashes).proof(index).verify(
                    block.computed_merkle_root
                )
            )
            self.assertEqual(
                proof.leaf,
                transaction.txid.encode("ascii"),
            )
        changed = replace(transactions[2], amount=99)
        changed_root = MerkleTree(
            [*block.transaction_hashes[:2], changed.txid, *block.transaction_hashes[3:]]
        ).root
        self.assertNotEqual(changed_root, block.header.merkle_root)
        self.assertFalse(
            verify_merkle_proof(
                changed.txid,
                tree.proof(2),
                block.header.merkle_root,
            )
        )

    def test_all_proofs_verify_for_257_leaves(self) -> None:
        tree = MerkleTree([f"leaf-{index}" for index in range(257)])
        self.assertEqual(tree.leaf_count, 257)
        for index in range(257):
            proof = tree.proof(index)
            self.assertTrue(proof.verify(tree.root), f"failed at index {index}")
        self.assertEqual(tree.proof(256).leaf_index, 256)

    def test_leaf_boundaries_do_not_collide(self) -> None:
        self.assertNotEqual(calculate_merkle_root(["ab", "c"]), calculate_merkle_root(["a", "bc"]))
        self.assertNotEqual(calculate_merkle_root(["a", "b"]), calculate_merkle_root(["b", "a"]))
        self.assertNotEqual(calculate_merkle_root(["a\x00b"]), calculate_merkle_root(["a", "b"]))

    def test_proof_survives_json_round_trip(self) -> None:
        proof = MerkleTree([b"\x00\xff", b"second", b"third"]).proof(0)
        encoded = json.dumps(proof.to_dict(), sort_keys=True)
        restored = MerkleProof.from_dict(json.loads(encoded))
        self.assertEqual(restored, proof)
        self.assertTrue(restored.verify())

    def test_frozen_protocol_values_cannot_be_mutated(self) -> None:
        transaction = Transaction(
            self.alice.address,
            self.bob.address,
            1,
        )
        header = Block.genesis().header
        with self.assertRaises(FrozenInstanceError):
            transaction.amount = 2  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            header.nonce = 1  # type: ignore[misc]

    def test_boolean_values_are_not_accepted_as_integer_fields(self) -> None:
        raw_tx = Transaction(self.alice.address, self.bob.address, 1).to_dict()
        with self.assertRaises(TransactionError):
            Transaction.from_dict({**raw_tx, "amount": True})
        with self.assertRaises(TransactionError):
            Transaction.from_dict({**raw_tx, "fee": False})
        raw_block = Block.genesis().to_dict()
        raw_block["header"]["height"] = False
        with self.assertRaises(BlockError):
            Block.from_dict(raw_block)

    def test_maximum_nonce_is_valid_in_headers_and_zero_difficulty_mining(self) -> None:
        header = BlockHeader(
            chain_id="demo",
            height=1,
            previous_hash="0" * 64,
            merkle_root=calculate_merkle_root([]),
            timestamp=10,
            difficulty=0,
            miner=self.miner.address,
            nonce=MAX_NONCE,
        )
        self.assertTrue(header.has_valid_pow)
        self.assertEqual(len(header.hash), 64)
        block = Block(header)
        mined = block.mine()
        self.assertEqual(mined, block)
        self.assertIs(mined, block, "an already valid block is returned unchanged")
        self.assertEqual(mined.header.nonce, MAX_NONCE)

    def test_multiple_empty_blocks_at_nonzero_difficulty_validate(self) -> None:
        chain = Blockchain(difficulty=5)
        hashes = [chain.head.hash]
        for timestamp in (1, 2, 3):
            block = chain.mine_block(self.miner.address, timestamp=timestamp)
            self.assertTrue(block.header.has_valid_pow)
            hashes.append(block.hash)
        self.assertEqual(len(set(hashes)), 4)
        chain.validate()

    def test_silent_mutation_of_an_earlier_block_breaks_later_link(self) -> None:
        chain = Blockchain(
            difficulty=0,
            verifier=self.registry.verify_transaction,
            clock=lambda: 10,
        )
        funding = chain.mine_block(self.alice.address, timestamp=10)
        transaction = self.sign(
            self.alice,
            self.bob.address,
            10,
            nonce=0,
            timestamp=10,
        )
        original_payout = chain.mine_block(self.miner.address, [transaction], timestamp=10)
        chain.mine_block(self.miner.address, timestamp=10)
        chain.validate()

        altered_transaction = self.sign(
            self.alice,
            self.bob.address,
            9,
            nonce=0,
            timestamp=10,
        )
        altered_payout = Block.create(
            chain_id=chain.chain_id,
            height=2,
            previous_hash=funding.hash,
            transactions=(altered_transaction,),
            difficulty=0,
            miner=self.miner.address,
            timestamp=10,
        ).mine()
        self.assertNotEqual(altered_payout.hash, original_payout.hash)
        altered_chain = (
            chain.blocks[0],
            funding,
            altered_payout,
            chain.blocks[3],
        )
        with self.assertRaisesRegex(ChainValidationError, "previous_hash"):
            validate_chain(
                altered_chain,
                difficulty=0,
                verifier=self.registry.verify_transaction,
            )

    def test_deterministic_independent_chains_produce_identical_hashes(self) -> None:
        def build() -> list[str]:
            chain = Blockchain(
                difficulty=4,
                verifier=self.registry.verify_transaction,
                clock=lambda: 1234,
            )
            chain.mine_block(self.alice.address)
            transaction = self.sign(
                self.alice,
                self.bob.address,
                5,
                fee=1,
                nonce=0,
                timestamp=1234,
            )
            chain.mine_block(self.miner.address, [transaction])
            return [block.hash for block in chain.blocks]

        self.assertEqual(build(), build())

    def test_ledger_explicit_zero_balance_is_preserved_in_snapshot(self) -> None:
        ledger = Ledger(balances={self.alice.address: 0})
        self.assertEqual(ledger.balance_of(self.alice.address), 0)
        self.assertEqual(ledger.balances, {self.alice.address: 0})
        ledger.credit(self.alice.address, 0)
        self.assertEqual(ledger.balances, {self.alice.address: 0})


if __name__ == "__main__":
    unittest.main()
