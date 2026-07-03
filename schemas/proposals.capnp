# proposals.capnp – RAG Proposal schema for structured AI-driven transactions.

@0xa1b2c3d4e5f6a7b8;

using import "types.capnp".Hash;
using import "types.capnp".Address;
using import "types.capnp".PublicKey;

# A RAG Proposal represents a verifiable AI-generated transaction.
# The proposer embeds the query, retrieved context chunks, LLM output,
# embedding vectors, and a Merkle commitment to the source chunks.
struct RAGProposal {
    # The original query/task that triggers the RAG pipeline.
    query @0 :Text;

    # Retrieved document chunks from the Knowledge Base (each as raw bytes).
    chunks @1 :List(Data);

    # Hashes of each chunk, used to build the Merkle root.
    chunkHashes @2 :List(Data);

    # The generated output text from the LLM given the RAG context.
    outputText @3 :Text;

    # Embedding vector of the query (f32 array serialized as bytes).
    queryEmbedding @4 :Data;

    # Embedding vector of the generated output (f32 array serialized as bytes).
    outputEmbedding @5 :Data;

    # Merkle root commitment to all retrieved chunks (proves chunk integrity).
    chunksMerkleRoot @6 :Hash;

    # Public key of the proposer.
    proposerPubkey @7 :PublicKey;

    # Nonce for replay protection.
    nonce @8 :UInt64;

    # Maximum gas the proposer is willing to pay (u128 as 16 LE bytes).
    gasLimit @9 :Data;

    # Gas price in smallest token unit (u128 as 16 LE bytes).
    gasPrice @10 :Data;

    # Unix timestamp (seconds) when the proposal was created.
    timestamp @11 :UInt64;

    # Signature over all proposal fields by the proposer.
    signature @12 :Data;  # Serialized BLS signature (48 bytes)
}
