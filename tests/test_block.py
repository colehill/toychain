"""Tests for block headers, Merkle commitments, mining, and serialization."""

from __future__ import annotations

from dataclasses import replace
import json
import unittest

from toychain.block import (
    GENESIS_MINER,
    GENESIS_PREVIOUS_HASH,
    GENESIS_TIMESTAMP,
    PROTOCOL_VERSION,
    Block,
    BlockHeader,
)
from toychain.errors import BlockError
from toychain.merkle import EMPTY_MERKLE_ROOT
from toychain.transaction import Transaction

ALICE = "a" * 40
BOB = "b" * 40
MINER = "c" * 40
OTHER_HASH = "f" * 64


def make_transaction(amount: int = 10, nonce: int = 0) -> Transaction:
    return Transaction(ALICE, BOB, amount, fee=1, nonce=nonce, timestamp=5, chain_id="demo")


def make_header(**overrides: object) -> BlockHeader:
    values: dict[str, object] = {
        "chain_id": "demo",
        "height": 1,
        "previous_hash": OTHER_HASH,
        "merkle_root": EMPTY_MERKLE_ROOT,
        "timestamp": 10,
        "difficulty": 0,
        "miner": MINER,
        "nonce": 0,
    }
    values.update(overrides)
    return BlockHeader(**values)  # type: ignore[arg-type]


class BlockHeaderTests(unittest.TestCase):
    def test_valid_header_and_defaults(self) -> None:
        header = make_header()
        self.assertEqual(header.version, PROTOCOL_VERSION)
        self.assertEqual(header.height, 1)
        self.assertEqual(len(header.hash), 64)
        self.assertTrue(header.has_valid_pow)
        self.assertEqual(header.pow_payload()[0:1], b"{")
        self.assertNotIn(b'"nonce"', header.pow_payload())
        self.assertIn("BlockHeader(", repr(header))

    def test_header_hash_commits_to_every_hashed_field(self) -> None:
        base = make_header()
        variations = [
            make_header(chain_id="other"),
            make_header(height=2),
            make_header(previous_hash="e" * 64),
            make_header(merkle_root="d" * 64),
            make_header(timestamp=11),
            make_header(difficulty=1),
            make_header(miner=ALICE),
            make_header(nonce=1),
        ]
        self.assertEqual(len({base.hash, *(header.hash for header in variations)}), 9)

    def test_invalid_header_fields(self) -> None:
        invalid_cases: list[tuple[str, object]] = [
            ("version", 2),
            ("version", True),
            ("chain_id", ""),
            ("chain_id", "bad id"),
            ("chain_id", 5),
            ("height", -1),
            ("height", True),
            ("height", 1.5),
            ("previous_hash", "0" * 63),
            ("previous_hash", "A" * 64),
            ("merkle_root", "not-a-hash"),
            ("timestamp", -1),
            ("timestamp", False),
            ("difficulty", 257),
            ("difficulty", -1),
            ("difficulty", True),
            ("miner", ""),
            ("miner", "A" * 40),
            ("miner", "short"),
            ("nonce", -1),
            ("nonce", 1 << 64),
            ("nonce", True),
        ]
        for field, value in invalid_cases:
            with self.subTest(field=field, value=repr(value)):
                with self.assertRaises(BlockError, msg=f"{field}={value!r}"):
                    make_header(**{field: value})

    def test_header_dict_round_trip(self) -> None:
        header = make_header()
        raw = header.to_dict()
        self.assertEqual(BlockHeader.from_dict(raw), header)
        self.assertEqual(header.to_dict(include_nonce=False), {key: value for key, value in raw.items() if key != "nonce"})

    def test_header_dict_schema_is_strict(self) -> None:
        raw = make_header().to_dict()
        missing = dict(raw)
        missing.pop("miner")
        with self.assertRaisesRegex(BlockError, "missing fields"):
            BlockHeader.from_dict(missing)
        with self.assertRaisesRegex(BlockError, "unexpected fields"):
            BlockHeader.from_dict({**raw, "extra": 1})
        with self.assertRaises(BlockError):
            BlockHeader.from_dict([])
        with self.assertRaises(BlockError):
            BlockHeader.from_dict({**raw, "nonce": -1})


class GenesisAndConstructionTests(unittest.TestCase):
    def test_genesis_fields_and_known_hash(self) -> None:
        genesis = Block.genesis()
        self.assertEqual(genesis.header.height, 0)
        self.assertEqual(genesis.header.previous_hash, GENESIS_PREVIOUS_HASH)
        self.assertEqual(genesis.header.merkle_root, EMPTY_MERKLE_ROOT)
        self.assertEqual(genesis.header.timestamp, GENESIS_TIMESTAMP)
        self.assertEqual(genesis.header.difficulty, 0)
        self.assertEqual(genesis.header.miner, GENESIS_MINER)
        self.assertEqual(genesis.header.nonce, 0)
        self.assertEqual(genesis.transactions, ())
        self.assertEqual(
            genesis.hash,
            "b040e6fe0758a6cd5eae56c6ce957033dce9fd3fb68156c1e3b826818b800268",
        )
        self.assertIsNone(genesis.validate())

    def test_genesis_commits_to_configuration(self) -> None:
        base = Block.genesis()
        self.assertNotEqual(base.hash, Block.genesis(chain_id="other").hash)
        self.assertNotEqual(base.hash, Block.genesis(timestamp=1).hash)
        self.assertNotEqual(base.hash, Block.genesis(miner=ALICE).hash)

    def test_genesis_rejects_invalid_configuration(self) -> None:
        for kwargs in (
            {"timestamp": -1},
            {"chain_id": "bad id"},
            {"miner": "short"},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(BlockError):
                Block.genesis(**kwargs)  # type: ignore[arg-type]

    def test_create_computes_root_and_coerces_transactions(self) -> None:
        transactions = (make_transaction(10, 0), make_transaction(5, 1))
        block = Block.create(
            chain_id="demo",
            height=1,
            previous_hash=OTHER_HASH,
            transactions=(transaction for transaction in transactions),
            difficulty=0,
            miner=MINER,
            timestamp=10,
        )
        self.assertIsInstance(block.transactions, tuple)
        self.assertEqual(block.transactions, transactions)
        self.assertEqual(block.header.merkle_root, block.computed_merkle_root)
        self.assertEqual(block.transaction_hashes, tuple(tx.txid for tx in transactions))
        self.assertNotEqual(block.header.merkle_root, EMPTY_MERKLE_ROOT)
        self.assertEqual(block.header.nonce, 0)
        self.assertEqual(block.hash, block.header.hash)
        self.assertIsNone(block.validate())

    def test_create_rejects_bad_transaction_containers(self) -> None:
        kwargs = {
            "chain_id": "demo",
            "height": 1,
            "previous_hash": OTHER_HASH,
            "difficulty": 0,
            "miner": MINER,
            "timestamp": 10,
        }
        for transactions in ("text", b"bytes", None, 5, ["not a transaction"], make_transaction()):
            with self.subTest(transactions=transactions), self.assertRaises(BlockError):
                Block.create(transactions=transactions, **kwargs)  # type: ignore[arg-type]

    def test_block_constructor_rejects_wrong_types(self) -> None:
        header = make_header()
        with self.assertRaises(BlockError):
            Block("not a header", ())  # type: ignore[arg-type]
        with self.assertRaises(BlockError):
            Block(header, "not transactions")  # type: ignore[arg-type]
        with self.assertRaises(BlockError):
            Block(header, 5)  # type: ignore[arg-type]
        with self.assertRaises(BlockError):
            Block(header, [make_transaction(), "bad"])  # type: ignore[list-item]
        block = Block(header, [make_transaction()])  # type: ignore[arg-type]
        self.assertIsInstance(block.transactions, tuple)

    def test_missing_and_extra_transactions_break_merkle_commitment(self) -> None:
        transactions = (make_transaction(10, 0), make_transaction(5, 1))
        block = Block.create(
            chain_id="demo",
            height=1,
            previous_hash=OTHER_HASH,
            transactions=transactions,
            difficulty=0,
            miner=MINER,
            timestamp=10,
        )
        missing = Block(block.header, transactions[:1])
        with self.assertRaisesRegex(BlockError, "merkle_root"):
            missing.validate()
        extra = Block(block.header, (*transactions, make_transaction(1, 2)))
        with self.assertRaisesRegex(BlockError, "merkle_root"):
            extra.validate()
        with self.assertRaisesRegex(BlockError, "merkle_root"):
            extra.mine()

    def test_empty_created_block_uses_empty_merkle_root(self) -> None:
        block = Block.create(
            chain_id="demo",
            height=1,
            previous_hash=OTHER_HASH,
            difficulty=0,
            miner=MINER,
            timestamp=10,
        )
        self.assertEqual(block.header.merkle_root, EMPTY_MERKLE_ROOT)
        block.validate()


class MiningTests(unittest.TestCase):
    def test_mining_finds_valid_nonce_and_preserves_contents(self) -> None:
        candidate = Block.create(
            chain_id="demo",
            height=1,
            previous_hash=OTHER_HASH,
            transactions=(make_transaction(),),
            difficulty=8,
            miner=MINER,
            timestamp=10,
        )
        mined = candidate.mine()
        self.assertTrue(mined.header.has_valid_pow)
        self.assertEqual(mined.transactions, candidate.transactions)
        self.assertEqual(mined.header.merkle_root, candidate.header.merkle_root)
        self.assertEqual(mined.header.previous_hash, candidate.header.previous_hash)
        self.assertGreaterEqual(mined.header.nonce, 0)
        self.assertEqual(mined.header.miner, candidate.header.miner)
        self.assertIsNone(mined.validate())
        self.assertEqual(mined.mine(), mined, "mining a valid block must be idempotent")

    def test_tampered_nonce_fails_validation(self) -> None:
        mined = Block.create(
            chain_id="demo",
            height=1,
            previous_hash=OTHER_HASH,
            difficulty=8,
            miner=MINER,
            timestamp=10,
        ).mine()
        invalid_nonce = 0
        while BlockHeader(**{**mined.header.to_dict(), "nonce": invalid_nonce}).has_valid_pow:
            invalid_nonce += 1
        tampered = Block(replace(mined.header, nonce=invalid_nonce), mined.transactions)
        with self.assertRaisesRegex(BlockError, "does not meet difficulty"):
            tampered.validate()

    def test_difficulty_zero_needs_no_hashing_search(self) -> None:
        candidate = Block.create(
            chain_id="demo",
            height=1,
            previous_hash=OTHER_HASH,
            difficulty=0,
            miner=MINER,
            timestamp=10,
        )
        self.assertIs(candidate.mine(), candidate)
        self.assertEqual(candidate.header.nonce, 0)

    def test_mining_is_deterministic(self) -> None:
        kwargs = {
            "chain_id": "demo",
            "height": 1,
            "previous_hash": OTHER_HASH,
            "difficulty": 6,
            "miner": MINER,
            "timestamp": 10,
        }
        self.assertEqual(Block.create(**kwargs).mine(), Block.create(**kwargs).mine())


class BlockSerializationTests(unittest.TestCase):
    def test_dict_and_json_round_trip(self) -> None:
        mined = Block.create(
            chain_id="demo",
            height=1,
            previous_hash=OTHER_HASH,
            transactions=(make_transaction(10, 0), make_transaction(7, 1)),
            difficulty=6,
            miner=MINER,
            timestamp=10,
        ).mine()
        raw = mined.to_dict()
        self.assertEqual(Block.from_dict(raw), mined)
        self.assertEqual(Block.from_json(mined.to_json()), mined)
        self.assertEqual(json.loads(mined.to_json()), raw)
        Block.from_dict(raw).validate()

    def test_from_dict_does_not_hide_merkle_or_pow_errors(self) -> None:
        mined = Block.create(
            chain_id="demo",
            height=1,
            previous_hash=OTHER_HASH,
            transactions=(make_transaction(),),
            difficulty=0,
            miner=MINER,
            timestamp=10,
        )
        raw = mined.to_dict()
        raw["header"]["merkle_root"] = EMPTY_MERKLE_ROOT
        parsed = Block.from_dict(raw)
        with self.assertRaisesRegex(BlockError, "merkle_root"):
            parsed.validate()

    def test_malformed_block_dicts_and_json(self) -> None:
        raw = Block.genesis().to_dict()
        with self.assertRaises(BlockError):
            Block.from_dict({**raw, "extra": 1})
        with self.assertRaises(BlockError):
            Block.from_dict({"header": raw["header"]})
        with self.assertRaises(BlockError):
            Block.from_dict({**raw, "transactions": {}})
        with self.assertRaises(BlockError):
            Block.from_dict({**raw, "transactions": [{"bad": True}]})
        with self.assertRaises(BlockError):
            Block.from_dict("not a dict")
        for text in ("{", "[]", None, 5):
            with self.subTest(text=text), self.assertRaises(BlockError):
                Block.from_json(text)

    def test_from_json_rejects_duplicate_keys(self) -> None:
        duplicate_header = (
            '{"version":1,"version":1,"chain_id":"demo","height":0,'
            '"previous_hash":"' + GENESIS_PREVIOUS_HASH + '",'
            '"merkle_root":"' + EMPTY_MERKLE_ROOT + '",'
            '"timestamp":0,"difficulty":0,"miner":"' + GENESIS_MINER + '","nonce":0}'
        )
        with self.assertRaisesRegex(BlockError, "duplicate JSON key"):
            Block.from_json('{"header":' + duplicate_header + ',"transactions":[]}')


if __name__ == "__main__":
    unittest.main()
