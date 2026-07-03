# blocks.capnp – Block, Transaction, and RAG-Proof schemas.

@0xb2c3d4e5f6a7b8c9;

using import "types.capnp".Hash;
using import "types.capnp".Address;
using import "types.capnp".Signature;
using import "types.capnp".BLSAggregate;

# Cryptographic + semantic proof attached to each transaction.
# Produced by the committee via BLS aggregation and vector similarity checks.
struct RAGProof {
    # Aggregated BLS signature from committee members who agreed.
    aggregateSignature @0 :BLSAggregate;

    # Cosine similarity scores from each validator (query embedding similarity).
    querySimilarityScores @1 :List(Float32);

    # Cosine similarity scores for output embeddings.
    outputSimilarityScores @2 :List(Float32);

    # Merkle root commitments from each validator (proves context integrity).
    contextCommitments @3 :List(Hash);

    # Individual validator votes: (address, approved: bool).
    validatorVotes @4 :List(ValidatorVote);

    # Minimum similarity threshold required for agreement (e.g. 0.85).
    agreementThreshold @5 :Float32;

    # Number of committee members required for 2/3 majority.
    requiredAgreement @6 :UInt32;
}

# A single validator's vote on a RAG proposal.
struct ValidatorVote {
    # Address of the voting validator.
    voter @0 :Address;
    # Whether the validator approved the proposal.
    approved @1 :Bool;
    # Computed query embedding similarity score.
    querySimilarity @2 :Float32;
    # Computed output embedding similarity score.
    outputSimilarity @3 :Float32;
    # Validator's own Merkle root of retrieved chunks.
    merkleRoot @4 :Hash;
    # Signature of the vote.
    signature @5 :Data;
}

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

# A transaction in a block, wrapping a RAG proposal + proof, or a coin transfer.
struct Transaction {
    # Transaction type discriminant: 0 = Proposal, 1 = Transfer, 2 = Multisig.
    txType @7 :UInt8;

    # Hash of the RAG proposal data (zero hash for transfers).
    proposalHash @0 :Hash;

    # Serialized RAG proposal bytes (empty for transfers).
    proposalData @1 :Data;

    # The RAG proof produced by the committee (None if pending validation or transfer).
    ragProof @2 :RAGProof;

    # Address of the transaction proposer / sender.
    proposer @3 :Address;

    # Recipient address (zero address for proposals).
    recipient @9 :Address;

    # Amount to transfer (u128 serialized as 16 LE bytes, zero for proposals).
    amount @8 :Data;

    # Transaction nonce.
    nonce @4 :UInt64;

    # Gas price (u128 serialized as 16 LE bytes).
    gasPrice @5 :Data;

    # Transaction signature.
    signature @6 :Data;

    # Multisig payload (only present for TxType::Multisig = 2).
    multisigPayload @10 :MultisigPayload;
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
