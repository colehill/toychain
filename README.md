# ToyChain

ToyChain is a dependency-free, educational blockchain implementation in Python.
It demonstrates five connected ideas using only the standard library:

- deterministic SHA-256 hashing over canonical JSON;
- leading-zero-bit proof of work with a 64-bit nonce;
- domain-separated binary Merkle trees and inclusion proofs;
- HMAC-SHA256 demonstration wallets, transaction signing, and replay protection;
- whole-chain validation with proof of work, signatures, nonces, balances, fees,
  Merkle commitments, timestamps, and block rewards.

> **Security warning:** ToyChain uses **HMAC**, a symmetric primitive, to keep
> the project dependency-free while demonstrating signatures. A verifier must
> hold the same secret as the signer and can therefore forge signatures. This is
> not a public-key blockchain, has no peer-to-peer network or fork choice, and
> must not be used to protect real value. See
> [docs/EXPLANATION.md](docs/EXPLANATION.md) for the full threat model and design
> rationale.

## Requirements

- Python 3.11 or newer
- No third-party packages

## Quick Start

Run the included demo from the repository root:

```bash
python3 -m examples.demo
```

Or use the package directly:

```python
from toychain import Blockchain, MerkleTree, Transaction, Wallet, WalletRegistry

alice = Wallet.from_passphrase("alice-demo", iterations=10_000)
bob = Wallet.from_passphrase("bob-demo", iterations=10_000)
miner = Wallet.from_passphrase("miner-demo", iterations=10_000)

registry = WalletRegistry((alice, bob, miner))
chain = Blockchain(
    difficulty=3,
    verifier=registry.verify_transaction,
)

# Block 1 mints the 50-unit block reward to Alice.
chain.mine_block(alice.address, timestamp=1_700_000_000)

# Alice signs a transfer. chain_id, sender, recipient, amount, fee, nonce, and
# timestamp are all committed by the HMAC signature.
unsigned = Transaction(
    sender=alice.address,
    recipient=bob.address,
    amount=17,
    fee=3,
    nonce=0,
    timestamp=1_700_000_001,
)
signed = alice.sign_transaction(unsigned)

block_two = chain.mine_block(
    miner.address,
    [signed],
    timestamp=1_700_000_001,
)

# Replay the complete chain from genesis and validate every rule.
chain.validate()

assert chain.balance_of(alice.address) == 30
assert chain.balance_of(bob.address) == 17
assert chain.balance_of(miner.address) == 53
assert chain.nonce_of(alice.address) == 1

# Every block's Merkle root commits to its ordered transaction IDs.
proof = MerkleTree(block_two.transaction_hashes).proof(0)
assert proof.verify(block_two.header.merkle_root)
```

## Project Layout

| Path | Responsibility |
| --- | --- |
| `toychain/hashing.py` | SHA-256 helpers, canonical JSON, domain hashing, difficulty arithmetic |
| `toychain/pow.py` | Nonce encoding, PoW digest, deterministic mining, proof verification |
| `toychain/merkle.py` | Merkle tree construction, odd-node promotion, inclusion proofs, proof JSON |
| `toychain/transaction.py` | Immutable transactions, signing payload, transaction IDs, strict JSON |
| `toychain/wallet.py` | HMAC demo keys, addresses, wallets, registry, constant-time verification |
| `toychain/block.py` | Block headers, block bodies, genesis block, mining, strict JSON |
| `toychain/ledger.py` | Balances, sender nonces, atomic transaction application, snapshots |
| `toychain/chain.py` | Full-chain validation, `Blockchain` mining/admission, trusted genesis pinning |
| `toychain/errors.py` | Cohesive exception hierarchy |
| `toychain/__init__.py` | Public API re-exports |
| `examples/demo.py` | Deterministic end-to-end demonstration |
| `docs/EXPLANATION.md` | Detailed protocol, algorithm, review, and limitation documentation |
| `tests/` | `unittest` suite covering primitives, tampering, state transitions, and integration |

## What Is Validated

`validate_chain(...)` and `Blockchain.validate()` replay a chain from genesis and
enforce:

1. Genesis has height 0, a zero predecessor, difficulty 0, nonce 0, no
   transactions, and the fixed empty-Merkle root. A caller can also pin a trusted
   genesis hash; `Blockchain` does this automatically.
2. Every block header has valid field types, formats, chain ID, and protocol
   version.
3. Every block hash meets its declared fixed difficulty target.
4. Non-genesis heights are contiguous, every `previous_hash` matches the prior
   block hash, timestamps never decrease, and difficulty matches the configured
   network difficulty.
5. Every block's recomputed Merkle root equals its header commitment.
6. Every transaction has valid structure, the correct chain ID, a timestamp no
   later than its block, and a verifier-approved signature.
7. Transactions replay against a fresh ledger with strict sender nonces and
   `balance >= amount + fee`, preventing overspending and replay.
8. Fees and the configured block reward are credited to the miner after all
   transactions in the non-genesis block succeed.

`verify_signatures=False` exists only for structural or ledger analysis; it
clearly skips signature authenticity while retaining every other check.

## Merkle Trees

- Leaf hash: `SHA256(0x00 || leaf_bytes)`.
- Internal hash: `SHA256(0x01 || left_digest || right_digest)`.
- An odd final node at a level is promoted unchanged, not duplicated.
- Empty tree root inside blocks:
  `SHA256("toychain:empty-merkle-tree:v1" || 0x00)`.
- Proofs commit to a leaf index, leaf count, ordered sibling hashes, and path
  directions. Verification reconstructs the root and rejects inconsistent paths.

See `MerkleTree([...]).proof(index)` and `verify_merkle_proof(leaf, proof, root)`.

## Running Tests

The suite uses only `unittest` and has no installation step:

```bash
python3 -m unittest discover -s tests -v
```

The 208 tests cover known-answer vectors, boundary values, malformed schemas,
duplicate JSON keys, Unicode, PoW search boundaries, Merkle tree sizes up to
257 leaves, proof tampering, HMAC key separation, transaction malleability,
wallet lookup, atomic ledger failures, mining rollback, block admission,
signature callbacks, forks after mutation, large integers, and complete
serialize/validate round trips.

Useful narrower runs:

```bash
python3 -m unittest tests.test_hashing tests.test_pow tests.test_merkle -v
python3 -m unittest tests.test_wallet_transaction -v
python3 -m unittest tests.test_block tests.test_ledger tests.test_chain -v
python3 -m unittest tests.test_edge_cases -v
```

## Deliberate Scope Limits

ToyChain is designed to be readable rather than production-ready. In addition to
the symmetric-HMAC warning above, it omits:

- real public-key signatures and secure key storage;
- a mempool, fee market, or transaction prioritization;
- peer-to-peer gossip, block propagation, or fork choice;
- dynamic difficulty retargeting and cumulative-work comparisons;
- persistence, database indexing, pruning, or light clients;
- smart contracts, scripting, or decimal token units;
- Byzantine-fault-tolerant consensus and protection against clock manipulation.

The full explanation and review notes are in
[docs/EXPLANATION.md](docs/EXPLANATION.md).

## About this project

Built end to end by DeepSeek (deepseek-v4.1-flash) running in Codex, as part of an overnight coding run. 208 unit tests pass with `python3 -m unittest discover -s tests`.
