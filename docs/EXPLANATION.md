# ToyChain Explained

This document walks through the protocol implemented by the `toychain` package,
explains why each rule exists, and records the code-review improvements and
remaining limitations. The implementation uses only Python's standard library so
every cryptographic operation is visible and testable.

## 1. Scope and Mental Model

ToyChain models a small account-based blockchain:

```text
Wallet --signs--> Transaction --included in--> Block --linked into--> Chain
                                                   |                    |
                                                   +-- Merkle root      +-- Ledger replay
                                                   +-- PoW hash         +-- Signatures
                                                                        +-- Nonces / balances
```

Each block commits to an ordered list of transactions through a Merkle root and
to its predecessor through `previous_hash`. Miners repeatedly hash a header with
different nonces until the digest has enough leading zero bits. A validator
starts with an empty ledger at genesis, replays every transaction and reward,
and rejects the chain on the first broken rule.

The code separates concerns into small modules:

| Module | Core question |
| --- | --- |
| `hashing.py` | How do we turn structured values into stable bytes and digests? |
| `pow.py` | How is work computed, searched, and checked? |
| `merkle.py` | How do we commit to ordered data and prove one item belongs? |
| `transaction.py` | What is a transfer, and which bytes does a signer authorize? |
| `wallet.py` | How does the HMAC demo identity sign and verify? |
| `block.py` | How do headers, bodies, genesis, and mining fit together? |
| `ledger.py` | How do balances and nonces change atomically? |
| `chain.py` | Which rules make an ordered sequence of blocks valid? |

## 2. Canonical Encoding and Hashing

### 2.1 Canonical JSON

Hashing a Python dictionary with arbitrary formatting would make equivalent
objects produce different hashes. `canonical_json_bytes(...)` therefore uses:

```python
json.dumps(
    value,
    sort_keys=True,
    separators=(",", ":"),
    ensure_ascii=False,
    allow_nan=False,
    check_circular=True,
)
```

followed by UTF-8 encoding. The resulting representation has sorted keys, no
optional whitespace, direct Unicode output, no `NaN`/`Infinity`, and no circular
references. All protocol hashes are lowercase, 64-character SHA-256 hex strings.
Uppercase hexadecimal is rejected wherever a protocol digest or signature is
parsed, avoiding case-based malleability.

### 2.2 Domain Separation

The same payload bytes must not be interchangeable between protocol roles.
Every role uses a distinct prefix:

| Purpose | Prefix / construction |
| --- | --- |
| Generic domain hash | `domain || 0x00 || payload` |
| Merkle leaf | `0x00 || leaf_bytes` |
| Merkle internal node | `0x01 || left_32_bytes || right_32_bytes` |
| PoW | `"toychain:proof-of-work:v1" || 0x00 || payload || uint64_be(nonce)` |
| Transaction signing payload | `"toychain:transaction:v1" || 0x00 || canonical_json(unsigned_tx)` |
| HMAC demo signature | `HMAC-SHA256(secret, "toychain:hmac-sha256-demo:v1" || 0x00 || message)` |
| Wallet address | `SHA256("toychain:wallet-address:v1" || 0x00 || secret)[:40]` |
| Empty block Merkle root | `SHA256("toychain:empty-merkle-tree:v1" || 0x00)` |

Consequently, a Merkle leaf digest cannot be reinterpreted as an internal node,
and an HMAC over a raw message differs from an HMAC over a transaction payload
even when raw payload bytes coincide.

### 2.3 Difficulty Arithmetic

Difficulty is an integer from 0 through 256 representing required leading zero
bits. For difficulty `d`, the exclusive target is:

```text
target(d) = 2 ** (256 - d)
```

A digest `h` passes when:

```text
int(h, 16) < target(d)
```

Examples:

- `d = 0`: target is `2**256`; every digest passes.
- `d = 1`: the first bit must be zero (`int(h, 16) < 2**255`).
- `d = 4`: the first hexadecimal digit must be zero (the top four bits).
- `d = 256`: target is 1; only the all-zero digest passes.

The test suite checks exact boundary digests (`target - 1`, `target`, and
`target + 1`) rather than only sampling successful hashes.

## 3. Proof of Work

### 3.1 Header Preimage

`BlockHeader.pow_payload()` is the canonical JSON of every header field except
`nonce`:

```text
version, chain_id, height, previous_hash, merkle_root,
timestamp, difficulty, miner
```

The block hash is:

```text
SHA256(
    "toychain:proof-of-work:v1" || 0x00 ||
    canonical_header_without_nonce ||
    uint64_big_endian(nonce)
)
```

The nonce is an unsigned 64-bit integer in `[0, 2**64 - 1]`. Booleans, negative
numbers, floats, and values above the maximum are rejected. Big-endian encoding
keeps the byte representation used by tests, documentation, and independent
implementations unambiguous.

### 3.2 Mining and Verification

`find_proof(payload, difficulty)` tries consecutive nonces beginning at
`start_nonce`. It returns a `MiningResult(nonce, digest, attempts)` or raises
`ProofOfWorkError` when an attempt budget is exhausted or the nonce space ends.
At difficulty `d`, the expected number of hashes is `2**d`, assuming SHA-256
behaves as a random oracle. Difficulty is fixed per chain here; there is no
retargeting.

`verify_proof(...)` recalculates the digest and checks the target. When an
`expected_digest` is supplied, it must be canonical 64-character lowercase hex
and must equal the recomputed digest.

`Block.mine()` is deterministic and non-mutating. It validates transaction
contents and the Merkle commitment before searching, returns an already-valid
block unchanged, and otherwise returns a new frozen `Block` with the discovered
nonce.

### 3.3 Why PoW Alone Is Not Enough

PoW makes rewriting a block expensive, but does not define transaction validity,
ownership, or which chain is canonical. ToyChain combines PoW with Merkle
commitments, signatures, ledger rules, a chain ID, and an optional trusted
genesis hash. It intentionally omits peer-to-peer fork choice and cumulative-work
comparison.

## 4. Merkle Trees

### 4.1 Construction

Leaves can be bytes-like objects or text (UTF-8 encoded). Each leaf becomes:

```text
leaf_hash = SHA256(0x00 || leaf_bytes)
```

Adjacent pairs become:

```text
parent = SHA256(0x01 || bytes.fromhex(left_hash) || bytes.fromhex(right_hash))
```

The one-byte domain prefixes prevent a 65-byte internal preimage from being
presented as a leaf and prevent cross-level substitution. When a level has an
odd number of nodes, its last node is **promoted unchanged** to the next level.
This differs from Bitcoin's duplicate-last convention and avoids creating two
identical leaves for the same position.

For leaves `L0..L4`:

```text
level 0: H(L0)          H(L1)          H(L2)          H(L3)          H(L4)
level 1: H(H0 || H1)                   H(H2 || H3)                   H4
level 2: H(H01 || H23)                                               H4
level 3: H(H0123 || H4)
```

The tree stores every level as an immutable tuple. An empty raw tree has
`root is None`; `calculate_merkle_root([])` substitutes the constant empty root
used by empty block headers.

### 4.2 Inclusion Proofs

For leaf index `i`, `MerkleTree.proof(i)` records:

- the raw leaf bytes;
- `leaf_index` and `leaf_count`;
- an ordered tuple of `MerkleProofStep(sibling, position)`, where position is
  `"left"` or `"right"`.

Promoted nodes contribute no sibling step. Verification starts with
`hash_leaf(leaf)` and folds every sibling on the indicated side. It also
reconstructs the required left/right sequence from `leaf_count` and
`leaf_index`; a proof whose sibling positions are inconsistent with its claimed
index is rejected at construction. A final constant-time digest comparison
checks the reconstructed root and any explicitly trusted expected root.

Proofs serialize to JSON-compatible dictionaries using standard base64 for raw
leaf bytes. Deserialization enforces exact keys, validates base64, validates
digests, and reconstructs the immutable proof dataclasses.

### 4.3 Use in Blocks

A block commits to ordered transaction IDs:

```text
merkle_root = MerkleTree([tx.txid for tx in block.transactions]).root
```

Each `tx.txid` is itself `SHA256(canonical_json(full_transaction))`, including
the signature. Therefore the Merkle root commits to every signed field of every
transaction in order. Changing, inserting, removing, or reordering a transaction
changes the computed root and invalidates the block.

## 5. Wallets, HMAC Signatures, and Transactions

### 5.1 Important Security Distinction

The wallet uses **HMAC-SHA256**, which is symmetric. The signer and verifier use
the same secret. This demonstrates domain-separated messages, deterministic
signing payloads, constant-time comparison, key separation, and replay
protection without adding a third-party cryptography dependency. It is not a
digital signature scheme: any node capable of verifying a wallet's signature is
also capable of forging it.

In this demo, `WalletRegistry` acts as an authority that knows every registered
demo wallet and exposes `registry.verify_transaction` as the chain's verifier
callback. A real currency needs asymmetric signatures such as Ed25519 or ECDSA,
where public verification does not expose the signing key.

### 5.2 Keys and Addresses

- `Wallet.generate()` uses 32 random bytes from `secrets.token_bytes`.
- `Wallet.from_passphrase(...)` derives 32 bytes with PBKDF2-HMAC-SHA256. The
  default salt and iteration count are public and fixed only for reproducible
  documentation examples.
- A wallet requires at least 16 secret bytes and redacts its secret from
  `repr(...)`.
- Address = first 40 lowercase hex characters (160 bits) of:

```text
SHA256("toychain:wallet-address:v1" || 0x00 || secret)
```

### 5.3 Transaction Fields

| Field | Rule | Purpose |
| --- | --- | --- |
| `sender` | non-empty label, no surrounding whitespace/control chars, at most 128 chars | Account debited and identity bound by the signature |
| `recipient` | same label rules | Account credited |
| `amount` | strictly positive integer | Units transferred |
| `fee` | nonnegative integer | Units paid to the miner after the block succeeds |
| `nonce` | nonnegative integer | Sender-local replay protection |
| `timestamp` | nonnegative integer | Must not exceed its containing block's timestamp |
| `chain_id` | 1-64 ASCII identifier | Binds signatures and blocks to one network |
| `signature` | empty or 64 lowercase hex chars | HMAC-SHA256 demo signature |

Booleans are rejected wherever integers are required. Chain and ledger layers
further require `sender`, `recipient`, and `miner` to have the 40-character
wallet address form.

### 5.4 Signing Payload and Transaction ID

The signing payload excludes `signature`:

```text
payload = "toychain:transaction:v1" || 0x00 ||
          canonical_json({
              sender, recipient, amount, fee, nonce, timestamp, chain_id
          })
```

The wallet computes:

```text
signature = HMAC-SHA256(
    secret,
    "toychain:hmac-sha256-demo:v1" || 0x00 || payload
)
```

and stores its lowercase hex digest. Verification calls `hmac.compare_digest`.

The transaction ID hashes the complete transaction, including its signature:

```text
txid = SHA256(canonical_json(full_transaction))
```

Thus signing changes the transaction ID, and every signed field is committed by
both the signature and the block's Merkle root.

### 5.5 Replay Protection

Replay protection has three layers:

1. **Chain ID:** signatures commit to `chain_id`; a transaction signed for one
   network fails another network's validation.
2. **Sender nonce:** each sender starts at nonce 0 and must increment by exactly
   one per applied transaction. An exact replay or a skipped nonce fails.
3. **Inclusion commitment:** changing a transaction's contents invalidates its
   signature and changes its transaction ID, Merkle root, and block hash.

Nonces are account state, not globally unique IDs. Two different transactions
with the same sender and nonce cannot both apply, even if their recipients or
amounts differ.

## 6. Blocks and Genesis

### 6.1 Header Fields

| Field | Meaning |
| --- | --- |
| `version` | Must equal `PROTOCOL_VERSION` (currently 1) |
| `chain_id` | Network identifier |
| `height` | Zero for genesis, then exactly previous height + 1 |
| `previous_hash` | All-zero digest for genesis, otherwise previous block hash |
| `merkle_root` | Commitment to ordered transaction IDs, or empty-tree root |
| `timestamp` | Nonnegative integer; never decreases along the chain |
| `difficulty` | Required leading zero bits; 0 for genesis |
| `miner` | 40-hex address receiving block reward and fees |
| `nonce` | Unsigned 64-bit PoW nonce; 0 for genesis |

Headers are frozen dataclasses. Construction validates types, ranges, digest
formats, chain IDs, protocol version, and address format.

### 6.2 Block Bodies

A block stores transactions as an immutable tuple. `Block.create(...)` computes
the Merkle root from transaction IDs and returns an unmined candidate with nonce
0. `Block.validate()` checks transaction structure, Merkle consistency, and PoW.
Signature authenticity and ledger rules are contextual and therefore enforced by
the chain layer.

`Block.from_dict(...)` and `Block.from_json(...)` validate schemas and field
formats but deliberately do not hide Merkle or PoW failures: those remain
visible through `validate()` or `validate_chain()`. Duplicate JSON keys are
rejected.

### 6.3 Genesis

The default genesis block has:

- height 0, previous hash all zeroes;
- no transactions and the fixed empty Merkle root;
- difficulty 0 and nonce 0;
- timestamp 0 and miner address all zeroes;
- the default chain ID `toychain-demo-v1`.

Its hash is:

```text
b040e6fe0758a6cd5eae56c6ce957033dce9fd3fb68156c1e3b826818b800268
```

Genesis has no block reward. `Blockchain` accepts custom chain ID, timestamp, and
miner for experimentation, and every non-genesis block must equal the configured
difficulty.

### 6.4 Trusted Genesis Anchor

Structural genesis checks alone allow an attacker to create a different
valid-looking genesis with the same `chain_id`. During review, an optional
`expected_genesis_hash` parameter was added to `validate_chain(...)`. When
provided, the genesis hash must match it. `Blockchain` pins its own genesis hash
automatically for full validation and `add_block(...)`.

Production systems should distribute a genesis hash or checkpoint through an
independent trusted channel.

## 7. Ledger State Transition

### 7.1 State

The ledger tracks:

- `balances[address]`, defaulting to 0;
- `nonces[address]`, the next required sender nonce, defaulting to 0.

Units are unbounded Python integers. There is no floating-point supply or
overflow wrap.

### 7.2 Applying a Transaction

For each transaction, in block order:

```text
validate fields and address formats
require transaction.chain_id == chain.chain_id
require transaction.timestamp <= block.timestamp
require valid signature (unless explicitly disabled for analysis)

expected = nonces.get(sender, 0)
require transaction.nonce == expected
require balances.get(sender, 0) >= transaction.amount + transaction.fee

balances[sender]    -= transaction.amount + transaction.fee
balances[recipient] += transaction.amount
nonces[sender]       = expected + 1
fees_accumulated    += transaction.fee
```

All checks complete before mutation, so an individual `Ledger.apply_transaction`
failure leaves balances and nonces unchanged. For a multi-transaction block,
`Blockchain.mine_block` and `add_block` operate on a copied ledger and commit it
only after every transaction succeeds; any later failure discards the entire
candidate block.

### 7.3 Fees and Block Rewards

During transaction application, fees leave the sender's balance and are held in
local escrow. After every transaction in a non-genesis block succeeds, the miner
receives:

```text
block_reward + sum(transaction.fee for transaction in block.transactions)
```

Default `block_reward` is 50 units. Genesis mints nothing.

Consequences:

- A sender can spend funds received earlier in the same block because
  transactions apply in order.
- A sender cannot spend the block reward being created in the current block; it
  is credited only after all transactions.
- A sender including a transaction to themself pays the fee and keeps the
  transferred amount, so their net balance decreases by the fee.
- `Ledger.total_supply` excludes fees held in low-level escrow; after the chain
  credits the miner, total supply equals rewards minted so far.

## 8. Chain Validation Algorithm

`validate_chain(blocks, chain_id=..., difficulty=..., block_reward=..., verifier=..., verify_signatures=True, expected_genesis_hash=None)`
rejects the first violation with a `ChainValidationError` that includes block
and transaction context.

### 8.1 Genesis Checks

1. The sequence is non-empty and every item is a `Block`.
2. Height is 0 and `previous_hash` is all zeroes.
3. Difficulty is 0 and nonce is 0.
4. Transactions are empty and `merkle_root` is the fixed empty root.
5. Block-level structure, Merkle root, and PoW validation passes.
6. If `expected_genesis_hash` is supplied, the genesis hash matches it.

### 8.2 Non-Genesis Block Checks

1. `chain_id` matches the expected network.
2. `height == previous.height + 1`.
3. `previous_hash == previous.hash`.
4. `difficulty == expected configured difficulty`.
5. `timestamp >= previous.timestamp`.
6. Transactions are structurally valid, the Merkle root recomputes exactly, and
   the block hash meets the configured difficulty target.

### 8.3 Transaction and Ledger Checks

For every transaction, in order:

1. Validate field rules. When signatures are enabled, an empty signature fails.
2. Require transaction `chain_id` to equal the chain ID.
3. Require transaction timestamp no later than the block timestamp.
4. If signatures are enabled, require a verifier and require it to return
   exactly `True`. Exceptions from the callback become `ChainValidationError`.
5. Apply atomically to the replay ledger, checking nonce and amount-plus-fee.
6. Accumulate fees.

After all transactions in a non-genesis block, credit
`block_reward + fees` to `header.miner`.

### 8.4 Signature Verification Modes

- With the default `verify_signatures=True`, any chain containing a transaction
  requires a verifier. A verifier is not required for empty blocks because there
  is nothing to authenticate.
- With `verify_signatures=False`, signature authenticity is deliberately skipped
  but structural fields, chain ID, timestamp, Merkle root, PoW, nonces, balances,
  fees, and rewards are still validated. This mode is explicitly unsuitable for
  deciding whether funds are authorized.

## 9. Mining and Admission Flows

### 9.1 `Blockchain.mine_block(miner, transactions=(), timestamp=None)`

1. Resolve a nondecreasing timestamp from the explicit argument or injected
   clock; wrap clock exceptions and invalid values as `ChainError`.
2. Create an unmined candidate with the next height, current head hash, fixed
   difficulty, computed Merkle root, and nonce 0.
3. Copy the current ledger.
4. Validate signatures, timestamps, chain IDs, nonces, and balances against that
   copy, and credit the miner reward and fees to the copy. Invalid transactions
   fail before any PoW search.
5. Search for a nonce that satisfies the header target.
6. Append the mined block and replace the live ledger with the validated copy.

### 9.2 `Blockchain.add_block(block)`

`add_block` appends the candidate to a tuple containing the existing chain and
runs full `_validate_chain_state` replay, including the trusted genesis hash,
configured difficulty, block reward, verifier, block rules, and ledger rules.
Only on success does it commit the block and the freshly derived ledger.

This is intentionally `O(total chain size)` per admission. It favors obvious
correctness over index management in a teaching codebase.

## 10. Serialization

Transactions, headers, blocks, and Merkle proofs have deterministic dictionary
representations. JSON parsing is strict:

- exact key sets are required for transactions, headers, and blocks;
- duplicate JSON object keys are rejected with a custom `object_pairs_hook`;
- arrays are not coerced into mappings and scalar strings are not coerced into
  integers;
- booleans never pass integer checks;
- malformed base64 leaves fail proof parsing;
- `NaN` and `Infinity` cannot be produced because canonical JSON disables them.

`Block.from_dict` and `Block.from_json` preserve Merkle/PoW mismatches for
validation reporting rather than attempting to repair them. The edge-case suite
serializes and deserializes an entire multi-block, proof-of-work chain and then
replays it through `validate_chain`.

## 11. Test Strategy

The suite uses `unittest` only:

| Test module | Focus |
| --- | --- |
| `test_hashing.py` | SHA-256 vectors, canonical JSON, Unicode, non-finite values, domain separation, difficulty boundaries, chain IDs |
| `test_pow.py` | Nonce encoding, digest vectors, deterministic mining, attempts, nonce exhaustion, malformed inputs |
| `test_merkle.py` | Domain hashes, odd promotion, tree shapes, 0-33 and duplicate leaves, proof path/root tampering, JSON |
| `test_wallet_transaction.py` | HMAC vectors, key separation, passphrase wallets, address derivation, transaction rules, mutation detection, registry lookup |
| `test_block.py` | Genesis vectors, header commits, Merkle mismatch, mining idempotence, nonce tampering, strict serialization |
| `test_ledger.py` | Credit, fees, self-transfer, atomic nonce/balance failures, large integers, snapshot isolation |
| `test_chain.py` | End-to-end mining, rewards, nonce ordering, rollback, external admission, genesis rules, links, forks, verifier failures |
| `test_edge_cases.py` | Full chain round trip, genesis pinning, literal-true verifiers, 10^30 values, 257-leaf proofs, duplicate in-block transactions, silent mutation, determinism |

Known-answer vectors are hardcoded for SHA-256, canonical JSON, HMAC, PoW digest,
address derivation, transaction payload/ID, Merkle roots, and the default genesis
hash. Merkle structure is also cross-checked with independent leaf/pair helper
functions inside the tests.

## 12. Self-Review and Refactoring Log

After the initial implementation passed its first tests, the code was reviewed
and refined:

1. **Rejected non-canonical PoW digests:** `MiningResult` and
   `verify_proof(expected_digest=...)` originally checked only string length.
   They now require 64 lowercase hexadecimal characters through `is_hex_digest`.
2. **Added a trusted genesis anchor:** `validate_chain` gained
   `expected_genesis_hash`, and `Blockchain` pins its own genesis automatically.
   This closes substitution of a different valid-looking genesis with the same
   chain ID.
3. **Required literally `True` from verifier callbacks:** truthy values such as
   `1` or `"yes"` no longer silently authorize a transaction.
4. **Removed dead and redundant code:** unused imports, an unused mapping helper,
   redundant Merkle exception branches, and an unreachable duplicate PoW check
   were removed.
5. **Clarified mining tests:** tautological or chance-dependent assertions were
   replaced with deterministic boundary checks and explicit nonce searches for
   an invalid nonce.
6. **Expanded edge cases:** added complete-chain round trips, 257-leaf proof
   coverage, 10^30-value accounting, duplicate transaction rollback, frozen
   dataclass mutation checks, zero-timestamp chains, deterministic independent
   chains, and earlier-block mutation invalidating later links.
7. **Normalized Unicode failures:** labels, passphrases, salts, canonical JSON,
   and domain separators now reject lone surrogates with package-specific
   validation errors instead of leaking late `UnicodeEncodeError` exceptions.

## 13. Threat Model: What the Tests Demonstrate

The suite demonstrates rejection of:

- changed transaction amounts, recipients, fees, nonces, timestamps, chain IDs,
  or signatures;
- redistribution of funds without a valid registered signature;
- replayed transactions and skipped sender nonces;
- overdrafts when amount plus fee exceeds the sender balance;
- spending the current block's uncredited reward;
- altered, removed, added, or reordered transactions that break a block Merkle
  root;
- changed header fields or nonces that break PoW or downstream `previous_hash`
  links;
- lowered difficulty, wrong chain IDs, wrong heights, timestamp regressions, and
  malformed or substituted genesis blocks;
- malformed JSON, duplicate JSON keys, booleans in integer fields, and
  non-canonical hex;
- malformed Merkle proofs, wrong leaves, wrong roots, swapped sibling sides,
  false leaf indexes, and inconsistent path metadata;
- partially valid blocks whose later transaction fails, with no ledger or chain
  mutation committed.

It does **not** defend against compromised demo secrets, malicious verifier
code trusted by the caller, host clock manipulation, resource-exhaustion attacks
outside the tested bounds, or consensus attacks requiring a network layer.

## 14. Production Differences and Possible Extensions

A production blockchain would replace or extend:

- **HMAC with asymmetric signatures:** Ed25519 or ECDSA, public-key addresses,
  secure key storage, and independent verification without shared secrets.
- **Fixed difficulty with retargeting:** measure block intervals, adjust targets,
  cap per-block changes, and choose chains by cumulative work.
- **In-memory state with persisted storage:** write-ahead logs, authenticated
  state, crash recovery, and indexing.
- **Single miner flow with a mempool:** signature/state prechecks, dependency
  tracking, fee prioritization, eviction, and replacement policies.
- **Explicit caller timestamps with network time rules:** bounded future drift,
  median-time-past, and deterministic validation.
- **Basic accounts with native assets:** decimal denominations, monetary policy,
  script or VM rules, and supply accounting.
- **Single node with networking and fork choice:** peer discovery, gossip,
  compact block relay, reorganization handling, and eclipse resistance.
- **Direct validation with authenticated checkpoints:** trusted genesis
  distribution, light-client proofs, and state commitments.

Even as a toy, the current code preserves the crucial habit of making every rule
deterministic, replayable, domain-separated, and directly testable.

## 15. Glossary

- **Canonical JSON:** compact, sorted-key, UTF-8 JSON used as hash input.
- **Digest:** raw or hexadecimal output of a hash function.
- **Difficulty:** number of leading zero bits required in a block hash.
- **Domain separation:** unique prefixes ensuring hashes for different purposes
  cannot be substituted.
- **Genesis block:** the fixed first block and root of trust.
- **HMAC:** keyed hash used here as a symmetric signing demonstration.
- **Ledger:** balances and next sender nonces replayed from genesis.
- **Merkle proof:** sibling path proving one leaf belongs to a root.
- **Nonce:** 64-bit header counter searched during mining; also a per-sender
  transaction sequence number in transaction fields. Context distinguishes them.
- **PoW:** proof of work; a hash below the difficulty target.
- **Promotion:** carrying an unpaired Merkle node unchanged to the next level.
- **Trusted genesis hash:** out-of-band expected hash preventing genesis
  substitution.
