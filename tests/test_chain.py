"""End-to-end tests for mining, ledger integration, and chain validation."""

from __future__ import annotations

from dataclasses import replace
import unittest

from toychain.block import (
    GENESIS_MINER,
    GENESIS_PREVIOUS_HASH,
    Block,
    BlockHeader,
)
from toychain.chain import (
    DEFAULT_BLOCK_REWARD,
    DEFAULT_DIFFICULTY,
    Blockchain,
    validate_chain,
)
from toychain.errors import ChainError, ChainValidationError
from toychain.hashing import meets_difficulty
from toychain.merkle import EMPTY_MERKLE_ROOT
from toychain.transaction import DEFAULT_CHAIN_ID, Transaction
from toychain.wallet import Wallet, WalletRegistry


class ChainTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.alice = Wallet(b"a" * 32)
        self.bob = Wallet(b"b" * 32)
        self.charlie = Wallet(b"c" * 32)
        self.miner = Wallet(b"m" * 32)
        self.outsider = Wallet(b"o" * 32)
        self.registry = WalletRegistry(
            (self.alice, self.bob, self.charlie, self.miner)
        )

    def new_chain(
        self,
        *,
        difficulty: int = 0,
        block_reward: int = DEFAULT_BLOCK_REWARD,
        chain_id: str = DEFAULT_CHAIN_ID,
        use_verifier: bool = True,
        clock: object = None,
    ) -> Blockchain:
        return Blockchain(
            chain_id=chain_id,
            difficulty=difficulty,
            block_reward=block_reward,
            verifier=self.registry.verify_transaction if use_verifier else None,
            clock=clock,  # type: ignore[arg-type]
        )

    def signed_tx(
        self,
        wallet: Wallet,
        recipient: str,
        amount: int,
        *,
        fee: int = 0,
        nonce: int = 0,
        timestamp: int = 0,
        chain_id: str = DEFAULT_CHAIN_ID,
    ) -> Transaction:
        unsigned = Transaction(
            wallet.address,
            recipient,
            amount,
            fee=fee,
            nonce=nonce,
            timestamp=timestamp,
            chain_id=chain_id,
        )
        return wallet.sign_transaction(unsigned)

    def funded_chain(self, *, difficulty: int = 0, amount: int = 50) -> Blockchain:
        chain = self.new_chain(difficulty=difficulty, block_reward=amount)
        chain.mine_block(self.alice.address, timestamp=10)
        return chain

    def external_block(
        self,
        previous: Block,
        transactions: tuple[Transaction, ...] = (),
        *,
        chain_id: str = DEFAULT_CHAIN_ID,
        difficulty: int = 0,
        miner: str | None = None,
        timestamp: int | None = None,
        height: int | None = None,
    ) -> Block:
        return Block.create(
            chain_id=chain_id,
            height=previous.header.height + 1 if height is None else height,
            previous_hash=previous.hash,
            transactions=transactions,
            difficulty=difficulty,
            miner=self.miner.address if miner is None else miner,
            timestamp=previous.header.timestamp + 1 if timestamp is None else timestamp,
        ).mine()


class ConstructionTests(ChainTestCase):
    def test_default_constructor_creates_valid_genesis_only_chain(self) -> None:
        chain = Blockchain()
        self.assertEqual(len(chain), 1)
        self.assertEqual(chain.height, 0)
        self.assertEqual(chain.chain_id, DEFAULT_CHAIN_ID)
        self.assertEqual(chain.difficulty, DEFAULT_DIFFICULTY)
        self.assertEqual(chain.block_reward, DEFAULT_BLOCK_REWARD)
        self.assertIsNone(chain.verifier)
        self.assertEqual(chain.blocks, (Block.genesis(),))
        self.assertEqual(chain.balances, {})
        self.assertEqual(chain.nonces, {})
        self.assertEqual(list(chain), list(chain.blocks))
        self.assertIn("height=0", repr(chain))
        chain.validate()

    def test_custom_genesis_configuration(self) -> None:
        chain = Blockchain(
            chain_id="custom-chain",
            difficulty=0,
            block_reward=7,
            genesis_timestamp=123,
            genesis_miner=self.miner.address,
        )
        self.assertEqual(chain.head, Block.genesis(chain_id="custom-chain", timestamp=123, miner=self.miner.address))
        self.assertEqual(chain.block_reward, 7)
        chain.validate()

    def test_invalid_constructor_arguments(self) -> None:
        cases: list[dict[str, object]] = [
            {"chain_id": "bad id"},
            {"chain_id": 5},
            {"difficulty": -1},
            {"difficulty": 257},
            {"difficulty": True},
            {"block_reward": -1},
            {"block_reward": True},
            {"block_reward": 1.5},
            {"verifier": "not callable"},
            {"clock": "not callable"},
            {"genesis_timestamp": -1},
            {"genesis_miner": "short"},
        ]
        for kwargs in cases:
            with self.subTest(kwargs=kwargs), self.assertRaises(ChainError):
                Blockchain(**kwargs)  # type: ignore[arg-type]

    def test_exposed_snapshots_are_independent(self) -> None:
        chain = self.new_chain(block_reward=10)
        blocks = chain.blocks
        self.assertIsInstance(blocks, tuple)
        balances = chain.balances
        balances[self.alice.address] = 999
        nonces = chain.nonces
        nonces[self.alice.address] = 99
        ledger = chain.ledger
        ledger.credit(self.alice.address, 100)
        self.assertEqual(chain.balance_of(self.alice.address), 0)
        self.assertEqual(chain.nonce_of(self.alice.address), 0)

    def test_lookup_helpers_validate_addresses(self) -> None:
        chain = self.new_chain()
        with self.assertRaises(Exception):
            chain.balance_of("invalid")
        with self.assertRaises(Exception):
            chain.nonce_of("invalid")


class MiningTests(ChainTestCase):
    def test_mine_empty_block_and_credit_reward(self) -> None:
        chain = self.new_chain()
        block = chain.mine_block(self.miner.address, timestamp=10)
        self.assertEqual(chain.height, 1)
        self.assertEqual(len(chain), 2)
        self.assertEqual(block.header.height, 1)
        self.assertEqual(block.header.previous_hash, Block.genesis().hash)
        self.assertEqual(block.header.miner, self.miner.address)
        self.assertEqual(block.header.timestamp, 10)
        self.assertEqual(block.transactions, ())
        self.assertEqual(block.header.merkle_root, EMPTY_MERKLE_ROOT)
        self.assertEqual(chain.balance_of(self.miner.address), 50)
        self.assertEqual(chain.nonce_of(self.miner.address), 0)
        self.assertEqual(chain.ledger.total_supply, 50)
        chain.validate()

    def test_zero_block_reward_mints_nothing(self) -> None:
        chain = self.new_chain(block_reward=0)
        chain.mine_block(self.miner.address, timestamp=10)
        self.assertEqual(chain.balances, {})
        chain.validate()

    def test_transaction_transfer_fee_and_reward_accounting(self) -> None:
        chain = self.funded_chain()
        self.assertEqual(chain.balance_of(self.alice.address), 50)
        transaction = self.signed_tx(
            self.alice,
            self.bob.address,
            amount=10,
            fee=2,
            nonce=0,
            timestamp=10,
        )
        block = chain.mine_block(self.miner.address, [transaction], timestamp=10)
        self.assertEqual(block.transactions, (transaction,))
        self.assertEqual(chain.balance_of(self.alice.address), 38)
        self.assertEqual(chain.balance_of(self.bob.address), 10)
        self.assertEqual(chain.balance_of(self.miner.address), 52)
        self.assertEqual(chain.nonce_of(self.alice.address), 1)
        self.assertEqual(chain.ledger.total_supply, 100)
        chain.validate()

    def test_multiple_transactions_require_sequential_nonces(self) -> None:
        chain = self.funded_chain()
        first = self.signed_tx(self.alice, self.bob.address, 5, fee=1, nonce=0, timestamp=10)
        second = self.signed_tx(self.alice, self.charlie.address, 7, fee=2, nonce=1, timestamp=10)
        chain.mine_block(self.miner.address, (tx for tx in (first, second)), timestamp=11)
        self.assertEqual(chain.balance_of(self.alice.address), 35)
        self.assertEqual(chain.balance_of(self.bob.address), 5)
        self.assertEqual(chain.balance_of(self.charlie.address), 7)
        self.assertEqual(chain.balance_of(self.miner.address), 53)
        self.assertEqual(chain.nonce_of(self.alice.address), 2)
        self.assertEqual(chain.ledger.total_supply, 100)
        chain.validate()

    def test_transactions_can_spend_funds_received_earlier_in_block(self) -> None:
        chain = self.funded_chain()
        alice_to_bob = self.signed_tx(self.alice, self.bob.address, 20, nonce=0, timestamp=10)
        bob_to_charlie = self.signed_tx(self.bob, self.charlie.address, 8, fee=1, nonce=0, timestamp=10)
        chain.mine_block(self.miner.address, [alice_to_bob, bob_to_charlie], timestamp=10)
        self.assertEqual(chain.balance_of(self.alice.address), 30)
        self.assertEqual(chain.balance_of(self.bob.address), 11)
        self.assertEqual(chain.balance_of(self.charlie.address), 8)
        self.assertEqual(chain.balance_of(self.miner.address), 51)
        chain.validate()

    def test_mining_enforces_real_proof_of_work(self) -> None:
        chain = self.new_chain(difficulty=6)
        block = chain.mine_block(self.miner.address, timestamp=10)
        self.assertTrue(meets_difficulty(block.hash, 6))
        self.assertTrue(block.header.has_valid_pow)
        self.assertEqual(chain.height, 1)
        chain.validate()

    def test_default_clock_and_injected_clock(self) -> None:
        ticks = iter([100, 100, 102])
        chain = self.new_chain(clock=lambda: next(ticks))
        first = chain.mine_block(self.miner.address)
        second = chain.mine_block(self.miner.address)
        third = chain.mine_block(self.miner.address)
        self.assertEqual((first.header.timestamp, second.header.timestamp, third.header.timestamp), (100, 100, 102))
        self.assertEqual(chain.head, third)

        default_chain = Blockchain(difficulty=0)
        block = default_chain.mine_block(self.miner.address)
        self.assertGreater(block.header.timestamp, 0)

    def test_clock_failures_and_regressions_are_wrapped(self) -> None:
        def broken_clock() -> int:
            raise RuntimeError("clock offline")

        chain = self.new_chain(clock=broken_clock)
        with self.assertRaisesRegex(ChainError, "clock raised RuntimeError"):
            chain.mine_block(self.miner.address)

        for value in (True, -1, 1.5, "10"):
            bad_chain = self.new_chain(clock=lambda value=value: value)  # type: ignore[misc]
            with self.subTest(value=value), self.assertRaises(ChainError):
                bad_chain.mine_block(self.miner.address)

        ticks = iter([5, 4])
        regressing = self.new_chain(clock=lambda: next(ticks))
        regressing.mine_block(self.miner.address)
        with self.assertRaisesRegex(ChainError, "earlier than head"):
            regressing.mine_block(self.miner.address)

    def test_explicit_timestamp_must_not_regress(self) -> None:
        chain = self.new_chain()
        chain.mine_block(self.miner.address, timestamp=20)
        head_before = chain.head
        for timestamp in (-1, 19, True, 20.5):
            with self.subTest(timestamp=timestamp), self.assertRaises(ChainError):
                chain.mine_block(self.miner.address, timestamp=timestamp)  # type: ignore[arg-type]
        self.assertEqual(chain.head, head_before)


class MiningRejectionTests(ChainTestCase):
    def assert_rejected_without_mutation(
        self,
        chain: Blockchain,
        miner: str,
        transactions: object,
        *,
        error: type[Exception] = ChainValidationError,
        message: str | None = None,
        timestamp: int = 10,
    ) -> None:
        head_before = chain.head
        length_before = len(chain)
        ledger_before = chain.ledger.to_dict()
        context = self.assertRaisesRegex(error, message) if message else self.assertRaises(error)
        with context:
            chain.mine_block(miner, transactions, timestamp=timestamp)  # type: ignore[arg-type]
        self.assertEqual(chain.head, head_before)
        self.assertEqual(len(chain), length_before)
        self.assertEqual(chain.ledger.to_dict(), ledger_before)

    def test_insufficient_balance_rejected_before_mining(self) -> None:
        chain = self.new_chain()
        transaction = self.signed_tx(self.alice, self.bob.address, 1)
        self.assert_rejected_without_mutation(
            chain, self.miner.address, [transaction], message="needs 1 but only has 0"
        )

    def test_fee_counts_toward_required_balance(self) -> None:
        chain = self.new_chain(block_reward=10)
        chain.mine_block(self.alice.address, timestamp=10)
        transaction = self.signed_tx(self.alice, self.bob.address, 9, fee=2, timestamp=10)
        self.assert_rejected_without_mutation(
            chain, self.miner.address, [transaction], message="needs 11 but only has 10", timestamp=11
        )

    def test_reward_from_current_block_cannot_be_spent(self) -> None:
        chain = self.new_chain()
        transaction = self.signed_tx(self.alice, self.bob.address, 1)
        self.assert_rejected_without_mutation(
            chain, self.alice.address, [transaction], message="only has 0"
        )

    def test_future_and_replayed_nonces_are_rejected(self) -> None:
        chain = self.funded_chain()
        future = self.signed_tx(self.alice, self.bob.address, 1, nonce=1, timestamp=10)
        self.assert_rejected_without_mutation(
            chain, self.miner.address, [future], message="expects nonce 0, got 1", timestamp=11
        )

        first = self.signed_tx(self.alice, self.bob.address, 1, nonce=0, timestamp=10)
        chain.mine_block(self.miner.address, [first], timestamp=11)
        replay = self.signed_tx(self.alice, self.bob.address, 2, nonce=0, timestamp=10)
        self.assert_rejected_without_mutation(
            chain, self.miner.address, [replay], message="expects nonce 1, got 0", timestamp=12
        )

    def test_unsigned_transaction_is_rejected(self) -> None:
        chain = self.funded_chain()
        unsigned = Transaction(self.alice.address, self.bob.address, 1, timestamp=10)
        self.assert_rejected_without_mutation(
            chain, self.miner.address, [unsigned], message="signature is required", timestamp=11
        )

    def test_signed_transaction_requires_configured_verifier(self) -> None:
        chain = self.new_chain(use_verifier=False)
        chain.mine_block(self.alice.address, timestamp=10)
        transaction = self.signed_tx(self.alice, self.bob.address, 1, timestamp=10)
        self.assert_rejected_without_mutation(
            chain, self.miner.address, [transaction], message="requires a verifier", timestamp=11
        )

    def test_tampered_transaction_signature_is_rejected(self) -> None:
        chain = self.funded_chain()
        signed = self.signed_tx(self.alice, self.bob.address, 1, timestamp=10)
        tampered = replace(signed, amount=2)
        self.assert_rejected_without_mutation(
            chain, self.miner.address, [tampered], message="invalid transaction signature", timestamp=11
        )

    def test_unregistered_sender_signature_is_rejected(self) -> None:
        chain = self.funded_chain()
        fund_outsider = self.signed_tx(self.alice, self.outsider.address, 10, timestamp=10)
        chain.mine_block(self.miner.address, [fund_outsider], timestamp=11)
        outsider_tx = self.signed_tx(self.outsider, self.bob.address, 5, timestamp=11)
        self.assert_rejected_without_mutation(
            chain, self.miner.address, [outsider_tx], message="invalid transaction signature", timestamp=12
        )

    def test_wrong_chain_id_transaction_is_rejected(self) -> None:
        chain = self.new_chain(chain_id="main-chain")
        chain.mine_block(self.alice.address, timestamp=10)
        transaction = self.signed_tx(
            self.alice, self.bob.address, 1, timestamp=10, chain_id="other-chain"
        )
        self.assert_rejected_without_mutation(
            chain, self.miner.address, [transaction], message="does not match chain", timestamp=11
        )

    def test_future_transaction_timestamp_is_rejected(self) -> None:
        chain = self.funded_chain()
        transaction = self.signed_tx(self.alice, self.bob.address, 1, timestamp=11)
        self.assert_rejected_without_mutation(
            chain, self.miner.address, [transaction], message="later than block timestamp", timestamp=10
        )

    def test_second_transaction_failure_rolls_back_entire_candidate(self) -> None:
        chain = self.funded_chain()
        valid = self.signed_tx(self.alice, self.bob.address, 1, nonce=0, timestamp=10)
        invalid = self.signed_tx(self.alice, self.bob.address, 1, nonce=2, timestamp=10)
        self.assert_rejected_without_mutation(
            chain, self.miner.address, [valid, invalid], message="expects nonce 1, got 2", timestamp=11
        )

    def test_self_transfer_and_self_mining_accounting(self) -> None:
        chain = self.funded_chain()
        self_transfer = self.signed_tx(self.alice, self.alice.address, 5, fee=1, timestamp=10)
        chain.mine_block(self.miner.address, [self_transfer], timestamp=11)
        self.assertEqual(chain.balance_of(self.alice.address), 49)
        self.assertEqual(chain.balance_of(self.miner.address), 51)
        chain.validate()


class AddBlockTests(ChainTestCase):
    def test_external_valid_block_is_validated_and_committed(self) -> None:
        chain = self.new_chain()
        block = self.external_block(chain.head, difficulty=0)
        self.assertIsNone(chain.add_block(block))
        self.assertEqual(chain.head, block)
        self.assertEqual(chain.balance_of(self.miner.address), 50)
        chain.validate()

    def test_wrong_types_and_broken_links_are_rejected_atomically(self) -> None:
        chain = self.new_chain()
        chain.mine_block(self.miner.address, timestamp=10)
        invalid_blocks: list[object] = ["not a block", None]
        valid = self.external_block(chain.head)
        invalid_blocks.extend(
            [
                Block(replace(valid.header, height=3), valid.transactions),
                Block(replace(valid.header, previous_hash="f" * 64), valid.transactions),
                Block(replace(valid.header, chain_id="other-chain"), valid.transactions),
                Block(replace(valid.header, timestamp=9), valid.transactions),
            ]
        )
        ledger_before = chain.ledger.to_dict()
        for block in invalid_blocks:
            with self.subTest(block=repr(block)), self.assertRaises(ChainValidationError):
                chain.add_block(block)  # type: ignore[arg-type]
            self.assertEqual(len(chain), 2)
            self.assertEqual(chain.ledger.to_dict(), ledger_before)

    def test_wrong_difficulty_and_bad_pow_are_rejected(self) -> None:
        chain = self.new_chain(difficulty=4)
        wrong_difficulty = self.external_block(chain.head, difficulty=3)
        with self.assertRaisesRegex(ChainValidationError, "difficulty must be 4"):
            chain.add_block(wrong_difficulty)

        valid = self.external_block(chain.head, difficulty=4)
        invalid_nonce = 0
        while BlockHeader(**{**valid.header.to_dict(), "nonce": invalid_nonce}).has_valid_pow:
            invalid_nonce += 1
        bad_pow = Block(replace(valid.header, nonce=invalid_nonce), valid.transactions)
        with self.assertRaisesRegex(ChainValidationError, "does not meet difficulty"):
            chain.add_block(bad_pow)
        self.assertEqual(len(chain), 1)

    def test_external_transaction_block_requires_verifier_and_valid_state(self) -> None:
        chain = self.funded_chain()
        transaction = self.signed_tx(self.alice, self.bob.address, 10, timestamp=10)
        block = self.external_block(chain.head, (transaction,), timestamp=11)
        chain.add_block(block)
        self.assertEqual(chain.balance_of(self.bob.address), 10)
        self.assertEqual(chain.balance_of(self.miner.address), 50)
        chain.validate()

        no_verifier = self.new_chain(use_verifier=False)
        no_verifier.mine_block(self.alice.address, timestamp=10)
        external = self.external_block(no_verifier.head, (transaction,), timestamp=11)
        with self.assertRaisesRegex(ChainValidationError, "requires a verifier"):
            no_verifier.add_block(external)

    def test_externally_supplied_overdraft_and_bad_nonce_are_rejected(self) -> None:
        chain = self.funded_chain()
        overdraft = self.signed_tx(self.alice, self.bob.address, 100, timestamp=10)
        block = self.external_block(chain.head, (overdraft,), timestamp=11)
        with self.assertRaisesRegex(ChainValidationError, "needs 100"):
            chain.add_block(block)

        bad_nonce = self.signed_tx(self.alice, self.bob.address, 1, nonce=5, timestamp=10)
        block = self.external_block(chain.head, (bad_nonce,), timestamp=11)
        with self.assertRaisesRegex(ChainValidationError, "expects nonce 0, got 5"):
            chain.add_block(block)
        self.assertEqual(chain.height, 1)


class StandaloneValidationTests(ChainTestCase):
    def test_empty_and_non_block_inputs_are_rejected(self) -> None:
        with self.assertRaisesRegex(ChainValidationError, "at least a genesis"):
            validate_chain([])
        with self.assertRaises(ChainValidationError):
            validate_chain([Block.genesis(), "not a block"])  # type: ignore[list-item]
        with self.assertRaises(ChainValidationError):
            validate_chain(Block.genesis())  # type: ignore[arg-type]

    def test_invalid_validation_parameters(self) -> None:
        genesis = Block.genesis()
        cases: list[dict[str, object]] = [
            {"chain_id": "bad id"},
            {"difficulty": -1},
            {"difficulty": True},
            {"block_reward": -1},
            {"block_reward": True},
            {"verifier": "not callable"},
            {"verify_signatures": 1},
        ]
        for kwargs in cases:
            with self.subTest(kwargs=kwargs), self.assertRaises(ChainValidationError):
                validate_chain([genesis], **kwargs)  # type: ignore[arg-type]

    def test_genesis_violations_are_rejected(self) -> None:
        genesis = Block.genesis()
        invalid_genesis = [
            Block(replace(genesis.header, height=1), ()),
            Block(replace(genesis.header, previous_hash="f" * 64), ()),
            Block(replace(genesis.header, difficulty=1), ()),
            Block(replace(genesis.header, nonce=1), ()),
            Block(replace(genesis.header, merkle_root="f" * 64), ()),
            Block.genesis(chain_id="other-chain"),
        ]
        for block in invalid_genesis:
            with self.subTest(block=block.header), self.assertRaises(ChainValidationError):
                validate_chain([block])

        transaction = self.signed_tx(self.alice, self.bob.address, 1)
        tx_genesis = Block.create(
            chain_id=DEFAULT_CHAIN_ID,
            height=0,
            previous_hash=GENESIS_PREVIOUS_HASH,
            transactions=(transaction,),
            difficulty=0,
            miner=GENESIS_MINER,
            timestamp=0,
        )
        with self.assertRaisesRegex(ChainValidationError, "genesis may not contain transactions"):
            validate_chain([tx_genesis])

    def test_broken_links_heights_and_timestamps(self) -> None:
        genesis = Block.genesis()
        first = self.external_block(genesis, timestamp=10)

        bad_height = Block(replace(first.header, height=2), first.transactions)
        with self.assertRaisesRegex(ChainValidationError, "height must be 1"):
            validate_chain([genesis, bad_height], difficulty=0)

        bad_link = Block(replace(first.header, previous_hash="f" * 64), first.transactions)
        with self.assertRaisesRegex(ChainValidationError, "previous_hash"):
            validate_chain([genesis, bad_link], difficulty=0)

        early = self.external_block(genesis, timestamp=9)
        later = self.external_block(first, timestamp=8)
        with self.assertRaisesRegex(ChainValidationError, "earlier than prior"):
            validate_chain([genesis, first, later], difficulty=0)

    def test_merkle_pow_difficulty_and_chain_id_tampering(self) -> None:
        genesis = Block.genesis()
        transaction = self.signed_tx(self.alice, self.bob.address, 1)
        first = self.external_block(genesis, timestamp=10)

        bad_merkle = Block(
            replace(first.header, merkle_root="f" * 64),
            (transaction,),
        )
        with self.assertRaisesRegex(ChainValidationError, "merkle_root"):
            validate_chain([genesis, bad_merkle], difficulty=0)

        lower_difficulty_chain = [genesis, first]
        with self.assertRaisesRegex(ChainValidationError, "difficulty must be 2"):
            validate_chain(lower_difficulty_chain, difficulty=2)

        wrong_chain_id = Block(replace(first.header, chain_id="other-chain"), ())
        with self.assertRaisesRegex(ChainValidationError, "chain_id"):
            validate_chain([genesis, wrong_chain_id], difficulty=0)

        chain = self.new_chain(difficulty=4)
        first = self.external_block(chain.head, difficulty=4, timestamp=10)
        invalid_nonce = 0
        while BlockHeader(**{**first.header.to_dict(), "nonce": invalid_nonce}).has_valid_pow:
            invalid_nonce += 1
        bad_pow = Block(replace(first.header, nonce=invalid_nonce), first.transactions)
        with self.assertRaisesRegex(ChainValidationError, "does not meet difficulty"):
            validate_chain([genesis, bad_pow], difficulty=4)

    def test_ledger_violations_in_otherwise_valid_blocks(self) -> None:
        genesis = Block.genesis()
        funding = self.external_block(genesis, miner=self.alice.address, timestamp=10)

        overdraft = self.signed_tx(self.alice, self.bob.address, 100, timestamp=10)
        payout = self.external_block(funding, (overdraft,), timestamp=11)
        with self.assertRaisesRegex(ChainValidationError, "needs 100"):
            validate_chain(
                [genesis, funding, payout],
                difficulty=0,
                verifier=self.registry.verify_transaction,
            )

        future = self.signed_tx(self.alice, self.bob.address, 1, timestamp=20)
        early_block = self.external_block(funding, (future,), timestamp=11)
        with self.assertRaisesRegex(ChainValidationError, "later than block timestamp"):
            validate_chain(
                [genesis, funding, early_block],
                difficulty=0,
                verifier=self.registry.verify_transaction,
            )

    def test_replayed_transaction_across_blocks_is_rejected(self) -> None:
        genesis = Block.genesis()
        funding = self.external_block(genesis, miner=self.alice.address, timestamp=10)
        transaction = self.signed_tx(self.alice, self.bob.address, 1, nonce=0, timestamp=10)
        second = self.external_block(funding, (transaction,), timestamp=11)
        replay_block = self.external_block(second, (transaction,), timestamp=12)
        with self.assertRaisesRegex(ChainValidationError, "expects nonce 1, got 0"):
            validate_chain(
                [genesis, funding, second, replay_block],
                difficulty=0,
                verifier=self.registry.verify_transaction,
            )

    def test_signature_rules_and_verifier_failure_modes(self) -> None:
        genesis = Block.genesis()
        funding = self.external_block(genesis, miner=self.alice.address, timestamp=10)
        unsigned = Transaction(self.alice.address, self.bob.address, 1, timestamp=10)
        unsigned_block = self.external_block(funding, (unsigned,), timestamp=11)

        with self.assertRaisesRegex(ChainValidationError, "signature is required"):
            validate_chain(
                [genesis, funding, unsigned_block],
                difficulty=0,
                verifier=self.registry.verify_transaction,
            )
        with self.assertRaisesRegex(ChainValidationError, "requires a verifier"):
            validate_chain(
                [genesis, funding, self.external_block(
                    funding,
                    (self.signed_tx(self.alice, self.bob.address, 1, timestamp=10),),
                    timestamp=11,
                )],
                difficulty=0,
            )

        wrong_signature = Transaction(self.alice.address, self.bob.address, 1, timestamp=10)
        wrong_signature = wrong_signature.with_signature(self.bob.sign(wrong_signature.signing_payload()))
        wrong_sig_block = self.external_block(funding, (wrong_signature,), timestamp=11)
        with self.assertRaisesRegex(ChainValidationError, "invalid transaction signature"):
            validate_chain(
                [genesis, funding, wrong_sig_block],
                difficulty=0,
                verifier=self.registry.verify_transaction,
            )
        validate_chain(
            [genesis, funding, wrong_sig_block],
            difficulty=0,
            verifier=self.registry.verify_transaction,
            verify_signatures=False,
        )

        def raising_verifier(transaction: Transaction) -> bool:
            raise RuntimeError("verifier crashed")

        with self.assertRaisesRegex(ChainValidationError, "verifier raised RuntimeError"):
            validate_chain(
                [genesis, funding, self.external_block(
                    funding,
                    (self.signed_tx(self.alice, self.bob.address, 1, timestamp=10),),
                    timestamp=11,
                )],
                difficulty=0,
                verifier=raising_verifier,
            )

    def test_cross_chain_transaction_is_rejected(self) -> None:
        genesis = Block.genesis()
        funding = self.external_block(genesis, miner=self.alice.address, timestamp=10)
        cross_chain = self.signed_tx(
            self.alice,
            self.bob.address,
            1,
            timestamp=10,
            chain_id="other-chain",
        )
        block = self.external_block(funding, (cross_chain,), timestamp=11)
        with self.assertRaisesRegex(ChainValidationError, "does not match chain"):
            validate_chain(
                [genesis, funding, block],
                difficulty=0,
                verifier=self.registry.verify_transaction,
            )

    def test_block_reward_can_be_configured_for_validation(self) -> None:
        genesis = Block.genesis()
        chain_blocks = [genesis]
        previous = genesis
        for height, (miner, reward) in enumerate(
            ((self.alice, 10), (self.bob, 25)), start=1
        ):
            block = Block.create(
                chain_id=DEFAULT_CHAIN_ID,
                height=height,
                previous_hash=previous.hash,
                transactions=(),
                difficulty=0,
                miner=miner.address,
                timestamp=height,
            ).mine()
            chain_blocks.append(block)
            previous = block
        validate_chain(chain_blocks, difficulty=0, block_reward=25)

        transaction = self.signed_tx(self.alice, self.bob.address, 20, timestamp=1)
        spend_block = Block.create(
            chain_id=DEFAULT_CHAIN_ID,
            height=3,
            previous_hash=previous.hash,
            transactions=(transaction,),
            difficulty=0,
            miner=self.miner.address,
            timestamp=3,
        ).mine()
        with self.assertRaisesRegex(ChainValidationError, "needs 20 but only has 10"):
            validate_chain(
                [*chain_blocks, spend_block],
                difficulty=0,
                block_reward=10,
                verifier=self.registry.verify_transaction,
            )


if __name__ == "__main__":
    unittest.main()
