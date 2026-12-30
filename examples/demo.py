"""Run a deterministic end-to-end ToyChain demonstration.

Execute from the repository root with::

    python3 -m examples.demo
"""

from __future__ import annotations

from toychain import (
    Blockchain,
    MerkleTree,
    Transaction,
    Wallet,
    WalletRegistry,
    verify_merkle_proof,
)


def main() -> None:
    """Build a small valid chain, print its state, and demonstrate proofs."""

    alice = Wallet.from_passphrase("alice-demo", iterations=10_000)
    bob = Wallet.from_passphrase("bob-demo", iterations=10_000)
    miner = Wallet.from_passphrase("miner-demo", iterations=10_000)
    registry = WalletRegistry((alice, bob, miner))

    chain = Blockchain(
        chain_id="toychain-demo-v1",
        difficulty=3,
        block_reward=50,
        verifier=registry.verify_transaction,
    )

    print("Wallets")
    print(f"  alice: {alice.address}")
    print(f"  bob:   {bob.address}")
    print(f"  miner: {miner.address}")
    print()

    print("Genesis")
    print(f"  hash: {chain.head.hash}")
    print()

    first = chain.mine_block(alice.address, timestamp=1_700_000_000)
    print("Block 1: coinbase-style reward to Alice")
    print(f"  hash:  {first.hash}")
    print(f"  nonce: {first.header.nonce}")
    print(f"  alice: {chain.balance_of(alice.address)}")
    print()

    unsigned = Transaction(
        sender=alice.address,
        recipient=bob.address,
        amount=17,
        fee=3,
        nonce=0,
        timestamp=1_700_000_001,
    )
    signed = alice.sign_transaction(unsigned)
    second = chain.mine_block(
        miner.address,
        [signed],
        timestamp=1_700_000_001,
    )

    print("Block 2: signed transfer from Alice to Bob")
    print(f"  hash:        {second.hash}")
    print(f"  nonce:       {second.header.nonce}")
    print(f"  txid:        {signed.txid}")
    print(f"  merkle root: {second.header.merkle_root}")
    print(f"  alice:       {chain.balance_of(alice.address)}")
    print(f"  bob:         {chain.balance_of(bob.address)}")
    print(f"  miner:       {chain.balance_of(miner.address)}")
    print()

    chain.validate()
    print("Chain validation: PASS")

    tree = MerkleTree(second.transaction_hashes)
    proof = tree.proof(0)
    assert proof.verify(second.header.merkle_root)
    print("Merkle inclusion proof: PASS")
    assert not verify_merkle_proof(b"tampered", proof, second.header.merkle_root)
    print("Tampered Merkle proof rejection: PASS")


if __name__ == "__main__":
    main()
