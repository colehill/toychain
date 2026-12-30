"""Tests for Merkle construction, odd promotion, proofs, and serialization."""

from __future__ import annotations

import base64
import hashlib
from dataclasses import replace
import unittest

from toychain.errors import MerkleError
from toychain.merkle import (
    EMPTY_MERKLE_ROOT,
    INTERNAL_PREFIX,
    LEAF_PREFIX,
    MerkleProof,
    MerkleProofStep,
    MerkleTree,
    calculate_merkle_root,
    hash_leaf,
    hash_pair,
    verify_merkle_proof,
)


def reference_leaf(leaf: bytes) -> str:
    """Independent leaf hash used to cross-check the implementation."""

    return hashlib.sha256(LEAF_PREFIX + leaf).hexdigest()


def reference_pair(left: str, right: str) -> str:
    """Independent internal-node hash used to cross-check the implementation."""

    return hashlib.sha256(
        INTERNAL_PREFIX + bytes.fromhex(left) + bytes.fromhex(right)
    ).hexdigest()


class HashingAndEmptyTreeTests(unittest.TestCase):
    def test_empty_tree_has_no_root_but_blocks_have_constant_root(self) -> None:
        tree = MerkleTree([])
        self.assertIsNone(tree.root)
        self.assertEqual(tree.leaf_count, 0)
        self.assertEqual(tree.height, 0)
        self.assertEqual(tree.levels, ())
        self.assertEqual(tree.leaves, ())
        self.assertEqual(len(tree), 0)
        self.assertEqual(
            EMPTY_MERKLE_ROOT,
            "4f0d592783d132bb80375a38f9c327e77504d4380ad86d11daed6f25191cd7c6",
        )
        self.assertEqual(calculate_merkle_root([]), EMPTY_MERKLE_ROOT)

    def test_leaf_hash_is_domain_separated(self) -> None:
        self.assertEqual(hash_leaf(b"alpha"), reference_leaf(b"alpha"))
        self.assertNotEqual(hash_leaf(b"alpha"), hashlib.sha256(b"alpha").hexdigest())
        self.assertNotEqual(hash_leaf(b"alpha"), hash_pair(hash_leaf("a"), hash_leaf("b")))

    def test_pair_hash_is_order_sensitive_and_domain_separated(self) -> None:
        left = hash_leaf("left")
        right = hash_leaf("right")
        self.assertEqual(hash_pair(left, right), reference_pair(left, right))
        self.assertNotEqual(hash_pair(left, right), hash_pair(right, left))
        self.assertNotEqual(
            hash_pair(left, right),
            hashlib.sha256(bytes.fromhex(left) + bytes.fromhex(right)).hexdigest(),
        )

    def test_pair_hash_rejects_bad_digests(self) -> None:
        valid = "0" * 64
        with self.assertRaises(MerkleError):
            hash_pair("A" * 64, valid)
        with self.assertRaises(MerkleError):
            hash_pair(valid, "short")
        with self.assertRaises(MerkleError):
            hash_pair(None, valid)  # type: ignore[arg-type]

    def test_leaves_accept_bytes_and_utf8_text(self) -> None:
        tree = MerkleTree([b"raw", "café", bytearray(b"x"), memoryview(b"y"), b""])
        self.assertEqual(tree.leaves, (b"raw", "café".encode(), b"x", b"y", b""))
        self.assertEqual(tree.root, calculate_merkle_root(tree.leaves))

    def test_invalid_tree_leaves_are_rejected(self) -> None:
        for leaves in ("single", b"single", None, 123):
            with self.subTest(leaves=leaves), self.assertRaises(TypeError):
                MerkleTree(leaves)
        with self.assertRaises(TypeError):
            MerkleTree([b"ok", 7])


class TreeShapeTests(unittest.TestCase):
    def test_single_leaf_root_and_empty_proof(self) -> None:
        tree = MerkleTree(["only"])
        proof = tree.proof(0)
        self.assertEqual(tree.root, reference_leaf(b"only"))
        self.assertEqual(tree.height, 0)
        self.assertEqual(proof.siblings, ())
        self.assertTrue(proof.verify())
        self.assertTrue(proof.verify(tree.root))
        self.assertTrue(verify_merkle_proof("only", proof, tree.root))

    def test_three_leaf_tree_promotes_the_odd_node(self) -> None:
        leaves = [b"a", b"b", b"c"]
        tree = MerkleTree(leaves)
        left = reference_pair(reference_leaf(b"a"), reference_leaf(b"b"))
        expected_root = reference_pair(left, reference_leaf(b"c"))
        self.assertEqual(tree.root, expected_root)
        self.assertEqual(
            tree.levels,
            (
                tuple(reference_leaf(leaf) for leaf in leaves),
                (left, reference_leaf(b"c")),
                (expected_root,),
            ),
        )
        self.assertEqual(tree.height, 2)
        for index in range(3):
            with self.subTest(index=index):
                self.assertTrue(tree.proof(index).verify(expected_root))

    def test_four_leaf_tree_matches_manual_root(self) -> None:
        tree = MerkleTree([b"A", b"B", b"C", b"D"])
        hashes = [reference_leaf(bytes([character])) for character in b"ABCD"]
        expected = reference_pair(
            reference_pair(hashes[0], hashes[1]),
            reference_pair(hashes[2], hashes[3]),
        )
        self.assertEqual(tree.root, expected)
        self.assertEqual(
            expected,
            "5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca",
        )
        self.assertEqual(tree.height, 2)

    def test_three_leaf_root_known_vector(self) -> None:
        root = MerkleTree([b"a", b"b", b"c"]).root
        self.assertEqual(
            root,
            "36642e73c2540ab121e3a6bf9545b0a24982cd830eb13d3cd19de3ce6c021ec1",
        )

    def test_five_leaf_odd_promotions(self) -> None:
        tree = MerkleTree([b"0", b"1", b"2", b"3", b"4"])
        level0 = [reference_leaf(bytes([ord("0") + i])) for i in range(5)]
        n01 = reference_pair(level0[0], level0[1])
        n23 = reference_pair(level0[2], level0[3])
        level1 = [n01, n23, level0[4]]
        level2 = [reference_pair(n01, n23), level0[4]]
        expected = reference_pair(level2[0], level2[1])
        self.assertEqual(tree.root, expected)
        self.assertEqual(tree.levels[1], tuple(level1))
        self.assertEqual(tree.levels[2], tuple(level2))
        self.assertEqual(tree.proof(4).siblings, (MerkleProofStep(level2[0], "left"),))
        self.assertEqual(tree.proof(0).siblings[0], MerkleProofStep(level0[1], "right"))
        for index in range(5):
            with self.subTest(index=index):
                self.assertTrue(tree.proof(index).verify(expected))

    def test_duplicate_leaves_still_have_distinct_indexed_proofs(self) -> None:
        tree = MerkleTree(["same", "same", "same"])
        first = tree.proof(0)
        last = tree.proof(2)
        self.assertEqual(first.leaf, last.leaf)
        self.assertEqual(first.root, last.root)
        self.assertNotEqual(first.leaf_index, last.leaf_index)
        self.assertNotEqual(first.siblings, last.siblings)
        self.assertTrue(first.verify())
        self.assertTrue(last.verify())

    def test_every_proof_verifies_for_many_tree_sizes(self) -> None:
        for count in (1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33):
            tree = MerkleTree([f"leaf-{index}" for index in range(count)])
            for index in range(count):
                proof = tree.proof(index)
                self.assertEqual(proof.leaf_count, count)
                self.assertTrue(proof.verify(tree.root), f"count={count} index={index}")

    def test_out_of_range_and_bad_index_types(self) -> None:
        tree = MerkleTree(["a", "b"])
        with self.assertRaises(IndexError):
            tree.proof(-1)
        with self.assertRaises(IndexError):
            tree.proof(2)
        with self.assertRaises(IndexError):
            MerkleTree([]).proof(0)
        with self.assertRaises(TypeError):
            tree.proof(True)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            tree.proof(1.0)  # type: ignore[arg-type]


class ProofVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tree = MerkleTree(["alpha", "beta", "gamma", "delta"])
        self.proof = self.tree.proof(1)

    def test_valid_proof_and_standalone_verifier(self) -> None:
        self.assertTrue(self.proof.verify())
        self.assertTrue(self.proof.verify(self.tree.root))
        self.assertTrue(verify_merkle_proof("beta", self.proof, self.tree.root))
        self.assertTrue(verify_merkle_proof(b"beta", self.proof, self.tree.root))

    def test_explicit_expected_root_must_match(self) -> None:
        self.assertFalse(self.proof.verify("0" * 64))
        self.assertFalse(self.proof.verify("not-a-root"))
        self.assertTrue(self.proof.verify(self.proof.root))

    def test_wrong_leaf_fails(self) -> None:
        self.assertFalse(verify_merkle_proof("gamma", self.proof, self.tree.root))
        self.assertFalse(verify_merkle_proof(b"", self.proof, self.tree.root))

    def test_tampered_leaf_root_and_sibling_fail(self) -> None:
        wrong_leaf = replace(self.proof, leaf=b"BETA")
        self.assertFalse(wrong_leaf.verify(self.tree.root))
        wrong_root = replace(self.proof, root="0" * 64)
        self.assertFalse(wrong_root.verify())
        bad_step = replace(self.proof.siblings[0], sibling="0" * 64)
        wrong_sibling = replace(
            self.proof,
            siblings=(bad_step, *self.proof.siblings[1:]),
        )
        self.assertFalse(wrong_sibling.verify(self.tree.root))

    def test_consistent_but_false_index_path_fails(self) -> None:
        wrong_index = replace(
            self.proof,
            leaf_index=0,
            siblings=(
                replace(self.proof.siblings[0], position="right"),
                replace(self.proof.siblings[1], position="right"),
            ),
        )
        self.assertFalse(wrong_index.verify(self.tree.root))

    def test_inconsistent_proof_path_is_rejected_at_construction(self) -> None:
        with self.assertRaises(MerkleError):
            replace(self.proof, leaf_index=0)
        with self.assertRaises(MerkleError):
            replace(
                self.proof,
                siblings=(replace(self.proof.siblings[0], position="right"), *self.proof.siblings[1:]),
            )

    def test_standalone_verifier_rejects_non_proof(self) -> None:
        with self.assertRaises(TypeError):
            verify_merkle_proof("beta", {"root": self.tree.root}, self.tree.root)  # type: ignore[arg-type]

    def test_step_and_proof_validation(self) -> None:
        with self.assertRaises(MerkleError):
            MerkleProofStep("0" * 64, "middle")  # type: ignore[arg-type]
        with self.assertRaises(MerkleError):
            MerkleProofStep("short", "left")
        with self.assertRaises(MerkleError):
            replace(self.proof, leaf_count=0)
        with self.assertRaises(MerkleError):
            replace(self.proof, leaf_index=4)
        with self.assertRaises(MerkleError):
            MerkleProof(
                leaf=b"x",
                leaf_index=0,
                leaf_count=2,
                siblings=[],
                root="0" * 64,  # type: ignore[arg-type]
            )

    def test_surrogate_leaves_and_malformed_proof_types(self) -> None:
        with self.assertRaisesRegex(MerkleError, "valid Unicode"):
            MerkleTree(["\ud800"])
        with self.assertRaises(MerkleError):
            replace(self.proof, leaf="not bytes")  # type: ignore[arg-type]
        with self.assertRaises(MerkleError):
            replace(
                self.proof,
                siblings=(self.proof.siblings[0], "not a step"),  # type: ignore[arg-type]
            )
        with self.assertRaises(MerkleError):
            replace(self.proof, leaf_index=True)
        self.assertIn("MerkleTree(", repr(self.tree))


class ProofSerializationTests(unittest.TestCase):
    def test_round_trip(self) -> None:
        tree = MerkleTree([b"\x00binary\xff", "text"])
        original = tree.proof(0)
        encoded = original.to_dict()
        self.assertEqual(encoded["leaf"], base64.b64encode(b"\x00binary\xff").decode("ascii"))
        restored = MerkleProof.from_dict(encoded)
        self.assertEqual(restored, original)
        self.assertTrue(restored.verify(tree.root))

    def test_malformed_serialized_proofs(self) -> None:
        proof = MerkleTree(["a", "b"]).proof(0)
        raw = proof.to_dict()
        with self.assertRaises(MerkleError):
            MerkleProof.from_dict({**raw, "extra": True})
        with self.assertRaises(MerkleError):
            MerkleProof.from_dict({**raw, "leaf": "not base64!!"})
        with self.assertRaises(MerkleError):
            MerkleProof.from_dict({**raw, "siblings": "wrong"})
        with self.assertRaises(MerkleError):
            MerkleProof.from_dict({**raw, "siblings": [{"sibling": "0" * 64}]})
        with self.assertRaises(MerkleError):
            MerkleProof.from_dict({**raw, "leaf": b"bytes"})
        with self.assertRaises(MerkleError):
            MerkleProofStep.from_dict({"sibling": "0" * 64, "position": "left", "x": 1})


if __name__ == "__main__":
    unittest.main()
