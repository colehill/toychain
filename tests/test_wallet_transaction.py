"""Tests for transaction modeling plus HMAC demonstration wallet behavior."""

from __future__ import annotations

import json
import hashlib
import hmac
from dataclasses import replace
import unittest

from toychain.errors import TransactionError, WalletError
from toychain.hashing import canonical_hash, canonical_json_text
from toychain.transaction import DEFAULT_CHAIN_ID, Transaction
from toychain.wallet import (
    ADDRESS_HEX_LENGTH,
    Wallet,
    WalletRegistry,
    hmac_sign,
    hmac_verify,
    is_wallet_address,
    wallet_address_from_secret,
)

SENDER = "a" * 40
RECIPIENT = "b" * 40
OTHER = "c" * 40
VALID_SIGNATURE = "12" * 32


def make_transaction(**overrides: object) -> Transaction:
    values: dict[str, object] = {
        "sender": SENDER,
        "recipient": RECIPIENT,
        "amount": 12,
        "fee": 3,
        "nonce": 4,
        "timestamp": 5,
        "chain_id": "demo",
    }
    values.update(overrides)
    return Transaction(**values)  # type: ignore[arg-type]


class TransactionValidationTests(unittest.TestCase):
    def test_defaults_and_fields(self) -> None:
        transaction = Transaction(SENDER, RECIPIENT, 10)
        self.assertEqual(transaction.fee, 0)
        self.assertEqual(transaction.nonce, 0)
        self.assertEqual(transaction.timestamp, 0)
        self.assertEqual(transaction.chain_id, DEFAULT_CHAIN_ID)
        self.assertEqual(transaction.signature, "")
        self.assertIsNone(transaction.validate(require_signature=False))

    def test_unsigned_transaction_fails_when_signature_required(self) -> None:
        with self.assertRaises(TransactionError):
            Transaction(SENDER, RECIPIENT, 10).validate(require_signature=True)

    def test_signed_required_and_optional_validation(self) -> None:
        transaction = make_transaction(signature=VALID_SIGNATURE)
        self.assertIsNone(transaction.validate())
        self.assertIsNone(transaction.validate(require_signature=True))

    def test_invalid_labels(self) -> None:
        invalid = (
            "",
            " leading",
            "trailing ",
            "has\nnewline",
            "has\x00nul",
            "\ud800",
            5,
            None,
            "x" * 129,
        )
        for field in ("sender", "recipient"):
            for value in invalid:
                with self.subTest(field=field, value=repr(value)):
                    with self.assertRaises(TransactionError):
                        make_transaction(**{field: value})

    def test_unicode_labels_are_allowed(self) -> None:
        transaction = make_transaction(sender="alice-é", recipient="bob-日本")
        self.assertEqual(transaction.sender, "alice-é")

    def test_invalid_amounts(self) -> None:
        for amount in (0, -1, True, False, 1.5, "10", None):
            with self.subTest(amount=repr(amount)), self.assertRaises(TransactionError):
                make_transaction(amount=amount)

    def test_invalid_nonnegative_integer_fields(self) -> None:
        for field in ("fee", "nonce", "timestamp"):
            for value in (-1, True, False, 1.5, "1", None):
                with self.subTest(field=field, value=repr(value)):
                    with self.assertRaises(TransactionError):
                        make_transaction(**{field: value})

    def test_invalid_chain_ids(self) -> None:
        for chain_id in ("", "bad id", "x" * 65, "-leading", 5, None):
            with self.subTest(chain_id=repr(chain_id)), self.assertRaises(TransactionError):
                make_transaction(chain_id=chain_id)

    def test_invalid_signature_format(self) -> None:
        for signature in ("abc", "A" * 64, "g" * 64, "0" * 63, 5, None):
            with self.subTest(signature=repr(signature)), self.assertRaises(TransactionError):
                make_transaction(signature=signature)


class TransactionPayloadAndIdTests(unittest.TestCase):
    def test_signing_payload_known_vector(self) -> None:
        transaction = make_transaction()
        self.assertEqual(
            transaction.signing_payload(),
            b'toychain:transaction:v1\x00{"amount":12,"chain_id":"demo","fee":3,'
            b'"nonce":4,"recipient":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",'
            b'"sender":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","timestamp":5}',
        )

    def test_signature_is_excluded_from_signing_payload(self) -> None:
        unsigned = make_transaction()
        signed = unsigned.with_signature(VALID_SIGNATURE)
        self.assertEqual(unsigned.signing_payload(), signed.signing_payload())
        self.assertNotEqual(unsigned.txid, signed.txid)

    def test_unsigned_txid_known_vector(self) -> None:
        self.assertEqual(
            make_transaction().txid,
            "46f902f02e3f05ba5f419d6942bd808433687fb3fc07988415ba4a4df602e30b",
        )

    def test_every_signed_field_changes_payload_and_txid(self) -> None:
        base = make_transaction()
        changes = {
            "sender": OTHER,
            "recipient": OTHER,
            "amount": 13,
            "fee": 4,
            "nonce": 5,
            "timestamp": 6,
            "chain_id": "other-chain",
        }
        for field, value in changes.items():
            with self.subTest(field=field):
                changed = make_transaction(**{field: value})
                self.assertNotEqual(base.signing_payload(), changed.signing_payload())
                self.assertNotEqual(base.txid, changed.txid)

    def test_txid_is_canonical_complete_transaction_hash(self) -> None:
        transaction = make_transaction(signature=VALID_SIGNATURE)
        self.assertEqual(transaction.txid, canonical_hash(transaction.to_dict()))

    def test_with_signature_validates_format(self) -> None:
        transaction = make_transaction()
        signed = transaction.with_signature(VALID_SIGNATURE)
        self.assertEqual(signed.signature, VALID_SIGNATURE)
        for bad in ("", "short", "A" * 64, None):
            with self.subTest(bad=bad), self.assertRaises(TransactionError):
                transaction.with_signature(bad)  # type: ignore[arg-type]


class TransactionSerializationTests(unittest.TestCase):
    def test_dict_round_trip(self) -> None:
        original = make_transaction(signature=VALID_SIGNATURE)
        raw = original.to_dict()
        self.assertEqual(
            set(raw),
            {"sender", "recipient", "amount", "fee", "nonce", "timestamp", "chain_id", "signature"},
        )
        self.assertEqual(Transaction.from_dict(raw), original)

    def test_json_round_trip_and_canonical_output(self) -> None:
        original = make_transaction(signature=VALID_SIGNATURE)
        encoded = original.to_json()
        self.assertEqual(encoded, canonical_json_text(original.to_dict()))
        self.assertEqual(Transaction.from_json(encoded), original)
        self.assertEqual(json.loads(encoded), original.to_dict())

    def test_from_dict_rejects_wrong_schema(self) -> None:
        raw = make_transaction().to_dict()
        missing = dict(raw)
        missing.pop("fee")
        with self.assertRaisesRegex(TransactionError, "missing fields"):
            Transaction.from_dict(missing)
        with self.assertRaisesRegex(TransactionError, "unexpected fields"):
            Transaction.from_dict({**raw, "extra": 1})
        with self.assertRaises(TransactionError):
            Transaction.from_dict([])
        with self.assertRaises(TransactionError):
            Transaction.from_dict({**raw, "amount": "12"})
        with self.assertRaises(TransactionError):
            Transaction.from_dict({**raw, "signature": "bad"})

    def test_from_json_rejects_malformed_json_and_duplicate_keys(self) -> None:
        for text in ("{", "[]", "null", 5, None):
            with self.subTest(text=repr(text)), self.assertRaises(TransactionError):
                Transaction.from_json(text)
        duplicate = (
            '{"sender":"' + SENDER + '","sender":"' + RECIPIENT + '","recipient":"'
            + RECIPIENT + '","amount":1,"fee":0,"nonce":0,"timestamp":0,'
            '"chain_id":"demo","signature":""}'
        )
        with self.assertRaisesRegex(TransactionError, "duplicate JSON key"):
            Transaction.from_json(duplicate)


class HmacDemoTests(unittest.TestCase):
    def test_hmac_known_vector(self) -> None:
        self.assertEqual(
            hmac_sign(b"key", b"message"),
            "92831a66c3282e385fd19a98900018c1321e711ec92094bcfd1bbb754e05e937",
        )

    def test_hmac_accepts_bytes_like_values(self) -> None:
        expected = hmac_sign(b"key", b"message")
        self.assertEqual(hmac_sign(bytearray(b"key"), memoryview(b"message")), expected)
        self.assertTrue(hmac_verify(bytearray(b"key"), memoryview(b"message"), expected))

    def test_hmac_verification_rejects_wrong_values(self) -> None:
        signature = hmac_sign(b"key", b"message")
        self.assertFalse(hmac_verify(b"other-key", b"message", signature))
        self.assertFalse(hmac_verify(b"key", b"other-message", signature))
        self.assertFalse(hmac_verify(b"key", b"message", "0" * 64))
        self.assertFalse(hmac_verify(b"key", b"message", signature.upper()))
        for malformed in ("", "short", None, 5, b"bytes"):
            with self.subTest(signature=malformed):
                self.assertFalse(hmac_verify(b"key", b"message", malformed))

    def test_hmac_invalid_key_or_message_raises(self) -> None:
        for key in (b"", "key", None, 5):
            with self.subTest(key=key), self.assertRaises(WalletError):
                hmac_sign(key, b"message")  # type: ignore[arg-type]
        with self.assertRaises(WalletError):
            hmac_sign(b"key", "message")  # type: ignore[arg-type]
        with self.assertRaises(WalletError):
            hmac_verify(b"key", "message", "0" * 64)  # type: ignore[arg-type]

    def test_hmac_message_domain_separation(self) -> None:
        signature = hmac_sign(b"secret-key-material", b"same")
        self.assertNotEqual(signature, hmac_sign(b"secret-key-material", b"same\x00"))
        self.assertNotEqual(
            signature,
            hmac.new(b"secret-key-material", b"same", hashlib.sha256).hexdigest(),
        )


class WalletTests(unittest.TestCase):
    def test_address_derivation_known_vector(self) -> None:
        secret = b"A" * 32
        self.assertEqual(
            wallet_address_from_secret(secret),
            "522b2dd43a07158624062b90bf353c1fda1a2c16",
        )
        self.assertEqual(len(wallet_address_from_secret(secret)), ADDRESS_HEX_LENGTH)

    def test_address_format_validation(self) -> None:
        self.assertTrue(is_wallet_address("a" * 40))
        for value in ("A" * 40, "a" * 39, "g" * 40, "", None, 5):
            with self.subTest(value=value):
                self.assertFalse(is_wallet_address(value))

    def test_address_requires_minimum_secret_length(self) -> None:
        with self.assertRaises(WalletError):
            wallet_address_from_secret(b"short")
        with self.assertRaises(WalletError):
            wallet_address_from_secret(b"x" * 15)

    def test_generate_creates_distinct_wallets_and_redacts_secret(self) -> None:
        first = Wallet.generate()
        second = Wallet.generate()
        self.assertNotEqual(first.address, second.address)
        self.assertTrue(is_wallet_address(first.address))
        self.assertIn("redacted", repr(first))
        self.assertNotIn(first._secret.hex(), repr(first))

    def test_wallet_enforces_secret_type_and_length(self) -> None:
        for secret in (b"short", "", "a string secret that is long enough", None, 123):
            with self.subTest(secret=repr(secret)), self.assertRaises(WalletError):
                Wallet(secret)  # type: ignore[arg-type]
        self.assertEqual(Wallet(bytearray(b"x" * 16)).address, Wallet(b"x" * 16).address)

    def test_passphrase_wallet_is_reproducible(self) -> None:
        first = Wallet.from_passphrase("alice", iterations=1000)
        second = Wallet.from_passphrase("alice", iterations=1000)
        self.assertEqual(first.address, second.address)
        self.assertEqual(first.address, "4af5093df941ec634b11dcec6d2bd6fc36f340d8")
        self.assertEqual(first.sign(b"x"), second.sign(b"x"))

    def test_passphrase_salt_and_iterations_change_key(self) -> None:
        base = Wallet.from_passphrase("alice", iterations=10)
        other_salt = Wallet.from_passphrase("alice", salt="different", iterations=10)
        other_iterations = Wallet.from_passphrase("alice", iterations=11)
        self.assertNotEqual(base.address, other_salt.address)
        self.assertNotEqual(base.address, other_iterations.address)

    def test_passphrase_unicode_and_custom_salt(self) -> None:
        unicode_wallet = Wallet.from_passphrase("pässwörd-日本", iterations=10)
        byte_salt = Wallet.from_passphrase("alice", salt=b"salty", iterations=10)
        text_salt = Wallet.from_passphrase("alice", salt="salty", iterations=10)
        self.assertEqual(byte_salt.address, text_salt.address)
        self.assertTrue(is_wallet_address(unicode_wallet.address))

    def test_invalid_passphrase_arguments(self) -> None:
        for passphrase in ("", "\ud800", None, b"alice", 5):
            with self.subTest(passphrase=passphrase), self.assertRaises(WalletError):
                Wallet.from_passphrase(passphrase, iterations=10)  # type: ignore[arg-type]
        for salt in ("", "\ud800", b"", None, 5):
            with self.subTest(salt=salt), self.assertRaises(WalletError):
                Wallet.from_passphrase("alice", salt=salt, iterations=10)  # type: ignore[arg-type]
        for iterations in (0, -1, True, False, 1.5, "10"):
            with self.subTest(iterations=iterations), self.assertRaises(WalletError):
                Wallet.from_passphrase("alice", iterations=iterations)  # type: ignore[arg-type]

    def test_sign_and_verify(self) -> None:
        wallet = Wallet(b"w" * 32)
        signature = wallet.sign(b"hello")
        self.assertTrue(wallet.verify(b"hello", signature))
        self.assertFalse(wallet.verify(b"hello!", signature))
        self.assertFalse(wallet.verify(b"hello", "0" * 64))
        with self.assertRaises(WalletError):
            wallet.sign("not bytes")  # type: ignore[arg-type]


class WalletTransactionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.alice = Wallet(b"a" * 32)
        self.bob = Wallet(b"b" * 32)
        self.unsigned = Transaction(self.alice.address, self.bob.address, 12, fee=3, nonce=4, timestamp=5, chain_id="demo")

    def test_sign_and_verify_transaction(self) -> None:
        signed = self.alice.sign_transaction(self.unsigned)
        self.assertNotEqual(signed.signature, "")
        self.assertEqual(len(signed.signature), 64)
        self.assertEqual(signed.signing_payload(), self.unsigned.signing_payload())
        self.assertTrue(self.alice.verify_transaction(signed))
        self.assertFalse(self.bob.verify_transaction(signed))

    def test_transaction_signature_matches_hmac_of_payload(self) -> None:
        signed = self.alice.sign_transaction(self.unsigned)
        self.assertEqual(signed.signature, hmac_sign(self.alice._secret, signed.signing_payload()))

    def test_wrong_sender_cannot_sign(self) -> None:
        with self.assertRaisesRegex(WalletError, "does not match"):
            self.bob.sign_transaction(self.unsigned)

    def test_already_signed_transaction_is_rejected(self) -> None:
        signed = self.alice.sign_transaction(self.unsigned)
        with self.assertRaisesRegex(WalletError, "already signed"):
            self.alice.sign_transaction(signed)

    def test_non_transaction_cannot_be_signed(self) -> None:
        with self.assertRaises(WalletError):
            self.alice.sign_transaction({"sender": self.alice.address})  # type: ignore[arg-type]

    def test_tampering_after_signing_invalidates_signature(self) -> None:
        signed = self.alice.sign_transaction(self.unsigned)
        for field, value in {
            "recipient": self.alice.address,
            "amount": 999,
            "fee": 0,
            "nonce": 5,
            "timestamp": 6,
            "chain_id": "other-chain",
        }.items():
            with self.subTest(field=field):
                tampered = replace(signed, **{field: value})
                self.assertFalse(self.alice.verify_transaction(tampered))

    def test_unsigned_and_non_transactions_do_not_verify(self) -> None:
        self.assertFalse(self.alice.verify_transaction(self.unsigned))
        self.assertFalse(self.alice.verify_transaction(None))  # type: ignore[arg-type]

    def test_signatures_are_bound_to_the_sender_key(self) -> None:
        signed = self.alice.sign_transaction(self.unsigned)
        forged = replace(signed, signature=self.bob.sign(signed.signing_payload()))
        self.assertFalse(self.alice.verify_transaction(forged))

    def test_wrong_chain_id_signature_does_not_verify_other_chain(self) -> None:
        signed = self.alice.sign_transaction(self.unsigned)
        other_chain = replace(signed, chain_id="other-chain")
        self.assertFalse(self.alice.verify_transaction(other_chain))


class WalletRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.alice = Wallet(b"a" * 32)
        self.bob = Wallet(b"b" * 32)
        self.registry = WalletRegistry([self.alice])

    def test_register_lookup_and_addresses(self) -> None:
        self.registry.register(self.bob)
        self.assertEqual(len(self.registry), 2)
        self.assertEqual(self.registry.addresses, tuple(sorted((self.alice.address, self.bob.address))))
        self.assertIs(self.registry.get(self.alice.address), self.alice)
        self.assertIsNone(self.registry.get("f" * 40))
        self.assertIn(self.alice.address, self.registry)
        self.assertNotIn(None, self.registry)
        self.assertIn(self.alice.address, repr(self.registry))

    def test_duplicate_and_invalid_registration(self) -> None:
        with self.assertRaisesRegex(WalletError, "already registered"):
            self.registry.register(Wallet(b"a" * 32))
        with self.assertRaises(WalletError):
            self.registry.register("not a wallet")  # type: ignore[arg-type]
        with self.assertRaises(WalletError):
            WalletRegistry(["not a wallet"])  # type: ignore[list-item]

    def test_registry_verifies_only_registered_valid_signed_transactions(self) -> None:
        transaction = Transaction(self.alice.address, self.bob.address, 10)
        signed = self.alice.sign_transaction(transaction)
        self.assertTrue(self.registry.verify_transaction(signed))
        self.assertFalse(self.registry.verify_transaction(transaction))
        self.assertFalse(self.registry.verify_transaction(replace(signed, amount=11)))
        self.assertFalse(self.registry.verify_transaction(None))  # type: ignore[arg-type]

        bob_tx = self.bob.sign_transaction(Transaction(self.bob.address, self.alice.address, 5))
        self.assertFalse(self.registry.verify_transaction(bob_tx))
        self.registry.register(self.bob)
        self.assertTrue(self.registry.verify_transaction(bob_tx))


if __name__ == "__main__":
    unittest.main()
