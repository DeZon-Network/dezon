# blocks.capnp – Block and Transaction schemas.

@0xb2c3d4e5f6a7b8c9;

using import "types.capnp".Hash;
using import "types.capnp".Address;
using import "types.capnp".Signature;
using import "types.capnp".BLSAggregate;

# Block header: metadata and commitments for the block.
struct BlockHeader {
    # Chain identifier (32 bytes: all-zeros for main, ColonyId for Colonies).
    chainId @0 :Data;

    # Hash of the parent block.
    parentHash @1 :Hash;

    # Block height (number).
    height @2 :UInt64;

    # Unix timestamp when the block was proposed.
    timestamp @3 :UInt64;

    # Address of the block proposer (selected by PoS).
    proposer @4 :Address;

    # Merkle root of all transactions in this block.
    transactionsRoot @5 :Hash;

    # Root hash of the world state after applying this block.
    stateRoot @6 :Hash;

    # Commitment to the current committee (hash of committee info).
    committeeRoot @7 :Hash;

    # Seed for VRF-based committee selection (derived from parent).
    vrfSeed @8 :Data;

    # BLS signature of the block proposer.
    proposerSignature @9 :Data;
}

# A transaction in a block: a coin transfer or a multisig transfer.
struct Transaction {
    # Transaction type discriminant: 1 = Transfer, 2 = Multisig.
    txType @0 :UInt8;

    # Address of the transaction sender / multisig account.
    proposer @1 :Address;

    # Recipient address (inner recipient for multisig).
    recipient @2 :Address;

    # Amount to transfer (u128 serialized as 16 LE bytes).
    amount @3 :Data;

    # Transaction nonce.
    nonce @4 :UInt64;

    # Gas price (u128 serialized as 16 LE bytes).
    gasPrice @5 :Data;

    # Transaction signature.
    signature @6 :Data;

    # Multisig payload (only present for TxType::Multisig = 2).
    multisigPayload @7 :MultisigPayload;
}

# A single signer's partial signature contribution for a multisig transaction.
struct MultisigSig {
    # Index into the authorized signers array (0-based).
    signerIndex @0 :UInt32;

    # 48-byte BLS signature (compressed G1, min_pk).
    signature @1 :Data;
}

# Payload carried inside a TxType::Multisig (type=2) transaction.
struct MultisigPayload {
    # Destination address for the inner transfer.
    innerRecipient @0 :Address;

    # Amount to transfer (u128 as 16 LE bytes).
    innerAmount @1 :Data;

    # Nonce for replay protection.
    innerNonce @2 :UInt64;

    # Collected partial signatures from authorized signers.
    signatures @3 :List(MultisigSig);
}

# A complete block containing header and transactions.
struct Block {
    # Block header.
    header @0 :BlockHeader;

    # Ordered list of transactions in this block.
    transactions @1 :List(Transaction);

    # Hash of this block (computed from header bytes).
    hash @2 :Hash;
}
