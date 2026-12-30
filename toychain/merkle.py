"""Binary Merkle trees with domain-separated hashes and inclusion proofs.

Design choices
==============

* Leaves are hashed as ``SHA256(0x00 || leaf_bytes)``.
* Internal nodes are hashed as ``SHA256(0x01 || left_digest || right_digest)``.

The distinct one-byte prefixes prevent an internal 65-byte preimage from being
interpreted as a leaf and prevent second-preimage confusion between levels.

When a level has an odd number of nodes, its final node is *promoted* unchanged
to the next level rather than duplicated.  This keeps every distinct leaf in a
distinct position and makes proofs for trailing leaves shorter when possible.
An empty tree has ``root is None``; block headers use
:data:`EMPTY_MERKLE_ROOT` for that case so the header field is always a digest.
"""

from __future__ import annotations

import base64
import binascii
import hmac
from dataclasses import dataclass
from typing import Any, Literal

from .errors import MerkleError
from .hashing import is_hex_digest, sha256_hex

LEAF_PREFIX = b"\x00"
INTERNAL_PREFIX = b"\x01"
EMPTY_MERKLE_ROOT = sha256_hex(b"toychain:empty-merkle-tree:v1\x00")
_LEAF_TYPES = (bytes, bytearray, memoryview)
_STEP_FIELDS = frozenset({"sibling", "position"})
_PROOF_FIELDS = frozenset({"leaf", "leaf_index", "leaf_count", "siblings", "root"})

SiblingPosition = Literal["left", "right"]


def _normalize_leaf(leaf: object) -> bytes:
    if isinstance(leaf, _LEAF_TYPES):
        return bytes(leaf)
    if isinstance(leaf, str):
        try:
            return leaf.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise MerkleError(f"leaf string is not valid Unicode: {exc}") from exc
    raise TypeError(f"leaf must be bytes-like or str, got {type(leaf).__name__}")


def _validate_digest(value: object, *, name: str) -> str:
    if not is_hex_digest(value):
        raise MerkleError(f"{name} must be 64 lowercase hex characters")
    return value  # type: ignore[return-value]


def hash_leaf(leaf: bytes | bytearray | memoryview | str) -> str:
    """Return the domain-separated digest of a leaf."""

    return sha256_hex(LEAF_PREFIX + _normalize_leaf(leaf))


def hash_pair(left: str, right: str) -> str:
    """Return the digest of two child digests in left-to-right order."""

    left_digest = _validate_digest(left, name="left digest")
    right_digest = _validate_digest(right, name="right digest")
    return sha256_hex(
        INTERNAL_PREFIX + bytes.fromhex(left_digest) + bytes.fromhex(right_digest)
    )


def _expected_directions(leaf_count: int, leaf_index: int) -> tuple[SiblingPosition, ...]:
    """Reconstruct sibling positions from a leaf's index and tree size."""

    count = leaf_count
    index = leaf_index
    directions: list[SiblingPosition] = []
    while count > 1:
        if index % 2 == 1:
            directions.append("left")
        elif index + 1 < count:
            directions.append("right")
        index //= 2
        count = (count + 1) // 2
    return tuple(directions)


@dataclass(frozen=True, slots=True)
class MerkleProofStep:
    """One Merkle path node and whether it sits left or right of the path."""

    sibling: str
    position: SiblingPosition

    def __post_init__(self) -> None:
        _validate_digest(self.sibling, name="sibling digest")
        if self.position not in ("left", "right"):
            raise MerkleError("sibling position must be 'left' or 'right'")

    def to_dict(self) -> dict[str, str]:
        """Return a JSON-compatible representation."""

        return {"sibling": self.sibling, "position": self.position}

    @classmethod
    def from_dict(cls, raw: object) -> "MerkleProofStep":
        """Parse an exact-schema step dictionary."""

        if not isinstance(raw, dict) or set(raw) != _STEP_FIELDS:
            raise MerkleError("Merkle proof step must have exactly 'sibling' and 'position'")
        return cls(sibling=raw["sibling"], position=raw["position"])


@dataclass(frozen=True, slots=True)
class MerkleProof:
    """A self-contained inclusion proof for one leaf in a non-empty tree."""

    leaf: bytes
    leaf_index: int
    leaf_count: int
    siblings: tuple[MerkleProofStep, ...]
    root: str

    def __post_init__(self) -> None:
        if not isinstance(self.leaf, _LEAF_TYPES):
            raise MerkleError("proof leaf must be bytes-like")
        object.__setattr__(self, "leaf", bytes(self.leaf))
        if not isinstance(self.siblings, tuple):
            raise MerkleError("proof siblings must be a tuple")
        if not all(isinstance(step, MerkleProofStep) for step in self.siblings):
            raise MerkleError("proof siblings must contain MerkleProofStep objects")
        _validate_digest(self.root, name="proof root")
        if (
            not isinstance(self.leaf_count, int)
            or isinstance(self.leaf_count, bool)
            or self.leaf_count < 1
        ):
            raise MerkleError("leaf_count must be a positive integer")
        if not isinstance(self.leaf_index, int) or isinstance(self.leaf_index, bool):
            raise MerkleError("leaf_index must be an integer")
        if not 0 <= self.leaf_index < self.leaf_count:
            raise MerkleError("leaf_index must be within [0, leaf_count)")
        expected_positions = _expected_directions(self.leaf_count, self.leaf_index)
        actual_positions = tuple(step.position for step in self.siblings)
        if actual_positions != expected_positions:
            raise MerkleError(
                "proof sibling positions are inconsistent with leaf_index and leaf_count"
            )

    def verify(self, expected_root: str | None = None) -> bool:
        """Return whether this proof reconstructs its root and optional expected root.

        Passing ``expected_root`` is recommended whenever the root came from an
        independently trusted source such as a block header.
        """

        if expected_root is not None:
            if not is_hex_digest(expected_root):
                return False
            if not hmac.compare_digest(expected_root, self.root):
                return False
        current = hash_leaf(self.leaf)
        for step in self.siblings:
            if step.position == "left":
                current = hash_pair(step.sibling, current)
            else:
                current = hash_pair(current, step.sibling)
        return hmac.compare_digest(current, self.root)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation (leaf bytes use standard base64)."""

        return {
            "leaf": base64.b64encode(self.leaf).decode("ascii"),
            "leaf_index": self.leaf_index,
            "leaf_count": self.leaf_count,
            "siblings": [step.to_dict() for step in self.siblings],
            "root": self.root,
        }

    @classmethod
    def from_dict(cls, raw: object) -> "MerkleProof":
        """Parse and validate an exact-schema proof dictionary."""

        if not isinstance(raw, dict) or set(raw) != _PROOF_FIELDS:
            raise MerkleError("Merkle proof must contain exactly the proof fields")
        encoded_leaf = raw["leaf"]
        if not isinstance(encoded_leaf, str):
            raise MerkleError("proof leaf must be a base64 string")
        try:
            leaf = base64.b64decode(encoded_leaf, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise MerkleError(f"proof leaf is not valid base64: {exc}") from exc
        siblings_raw = raw["siblings"]
        if not isinstance(siblings_raw, list):
            raise MerkleError("proof siblings must be a list")
        siblings = tuple(MerkleProofStep.from_dict(step) for step in siblings_raw)
        return cls(
            leaf=leaf,
            leaf_index=raw["leaf_index"],
            leaf_count=raw["leaf_count"],
            siblings=siblings,
            root=raw["root"],
        )


class MerkleTree:
    """An immutable Merkle tree built from a sequence of raw leaves.

    ``bytes`` leaves are used verbatim; ``str`` leaves are UTF-8 encoded.  The
    original leaves and all computed levels are exposed as read-only tuples.
    """

    __slots__ = ("_leaves", "_levels")

    def __init__(self, leaves: object) -> None:
        if isinstance(leaves, (str, *_LEAF_TYPES)):
            raise TypeError(
                "leaves must be an iterable of individual leaves; wrap a single leaf in a list"
            )
        normalized = tuple(_normalize_leaf(leaf) for leaf in leaves)  # type: ignore[union-attr]
        self._leaves = normalized
        if not normalized:
            self._levels: tuple[tuple[str, ...], ...] = ()
            return

        levels: list[tuple[str, ...]] = [tuple(hash_leaf(leaf) for leaf in normalized)]
        while len(levels[-1]) > 1:
            current = levels[-1]
            next_level: list[str] = []
            for index in range(0, len(current), 2):
                if index + 1 < len(current):
                    next_level.append(hash_pair(current[index], current[index + 1]))
                else:
                    next_level.append(current[index])
            levels.append(tuple(next_level))
        self._levels = tuple(levels)

    @property
    def leaves(self) -> tuple[bytes, ...]:
        """Return the normalized leaf bytes in original order."""

        return self._leaves

    @property
    def levels(self) -> tuple[tuple[str, ...], ...]:
        """Return all tree levels from leaf hashes to the root."""

        return self._levels

    @property
    def root(self) -> str | None:
        """Return the root digest, or ``None`` for an empty tree."""

        return self._levels[-1][0] if self._levels else None

    @property
    def leaf_count(self) -> int:
        """Return the number of leaves."""

        return len(self._leaves)

    @property
    def height(self) -> int:
        """Return the number of edges from leaves to root (zero for 0-1 leaves)."""

        return max(0, len(self._levels) - 1)

    def proof(self, index: int) -> MerkleProof:
        """Build an inclusion proof for leaf *index*.

        Raises:
            TypeError: If *index* is not an integer.
            IndexError: If the tree is empty or *index* is out of range.
        """

        if not isinstance(index, int) or isinstance(index, bool):
            raise TypeError("leaf index must be an integer")
        if not 0 <= index < self.leaf_count:
            raise IndexError(
                f"leaf index {index} out of range for tree with {self.leaf_count} leaves"
            )

        siblings: list[MerkleProofStep] = []
        current_index = index
        for level in self._levels[:-1]:
            if current_index % 2 == 1:
                siblings.append(
                    MerkleProofStep(sibling=level[current_index - 1], position="left")
                )
            elif current_index + 1 < len(level):
                siblings.append(
                    MerkleProofStep(sibling=level[current_index + 1], position="right")
                )
            current_index //= 2

        root = self.root
        if root is None:  # pragma: no cover - guarded by the index check above
            raise MerkleError("cannot build a proof for an empty tree")
        return MerkleProof(
            leaf=self._leaves[index],
            leaf_index=index,
            leaf_count=self.leaf_count,
            siblings=tuple(siblings),
            root=root,
        )

    def __len__(self) -> int:
        return self.leaf_count

    def __repr__(self) -> str:
        return f"MerkleTree(leaf_count={self.leaf_count}, root={self.root!r})"


def verify_merkle_proof(
    leaf: bytes | bytearray | memoryview | str,
    proof: MerkleProof,
    expected_root: str | None = None,
) -> bool:
    """Verify that *leaf* belongs to *proof* and optionally to *expected_root*."""

    if not isinstance(proof, MerkleProof):
        raise TypeError("proof must be a MerkleProof instance")
    normalized_leaf = _normalize_leaf(leaf)
    if not hmac.compare_digest(normalized_leaf, proof.leaf):
        return False
    return proof.verify(expected_root)


def calculate_merkle_root(leaves: object) -> str:
    """Return a tree root, substituting :data:`EMPTY_MERKLE_ROOT` for no leaves."""

    root = MerkleTree(leaves).root
    return EMPTY_MERKLE_ROOT if root is None else root


__all__ = [
    "EMPTY_MERKLE_ROOT",
    "INTERNAL_PREFIX",
    "LEAF_PREFIX",
    "MerkleProof",
    "MerkleProofStep",
    "MerkleTree",
    "calculate_merkle_root",
    "hash_leaf",
    "hash_pair",
    "verify_merkle_proof",
]
