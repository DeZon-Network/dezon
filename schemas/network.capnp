# network.capnp – P2P message types for gossipsub and request-response protocols.

@0xd4e5f6a7b8c9d0e1;

using import "types.capnp".Hash;
using import "types.capnp".Address;

# The top-level message for gossipsub topics.
# The anonymous union discriminates between message types.
struct GossipMessage {
    union {
        # A new block has been produced and should be propagated.
        block @0 :BlockMessage;

        # A new RAG proposal has been submitted.
        proposal @1 :ProposalMessage;

        # A transaction (without full RAG proof yet).
        transaction @2 :TransactionMessage;

        # Committee-related message.
        committee @3 :CommitteeGossip;
    }
}

# Gossip message wrapper for a complete block.
struct BlockMessage {
    # Serialized block bytes (Cap'n Proto encoded).
    blockData @0 :Data;

    # Block hash for quick filtering.
    blockHash @1 :Hash;

    # Sender's address for anti-spam.
    sender @2 :Address;
}

# Gossip message wrapper for a RAG proposal.
struct ProposalMessage {
    # Serialized RAG proposal bytes (Cap'n Proto encoded).
    proposalData @0 :Data;

    # Proposal hash for deduplication.
    proposalHash @1 :Hash;

    # Sender's address.
    sender @2 :Address;
}

# Gossip message wrapper for a transaction.
struct TransactionMessage {
    # Serialized transaction bytes.
    txData @0 :Data;

    # Transaction hash.
    txHash @1 :Hash;

    # Sender's address.
    sender @2 :Address;
}

# Gossip message wrapper for committee info.
struct CommitteeGossip {
    # Serialized CommitteeMessage bytes.
    committeeData @0 :Data;

    # Sender's address.
    sender @1 :Address;
}

# Request-response protocol: a request from a peer.
# The anonymous union discriminates between request types.
struct DirectRequest {
    union {
        # Request the full block data by hash.
        blockRequest @0 :BlockRequest;

        # Request transactions by hash.
        transactionRequest @1 :TransactionRequest;

        # Request committee state.
        committeeRequest @2 :CommitteeStateRequest;

        # Request a peer's status (height, peer count, etc.).
        statusRequest @3 :StatusRequest;

        # Submit a RAG proposal directly to a validator.
        submitProposal @4 :SubmitProposalRequest;
    }
}

# Request-response protocol: a response to a peer.
# The anonymous union discriminates between response types.
struct DirectResponse {
    union {
        blockResponse @0 :BlockResponse;
        transactionResponse @1 :TransactionResponse;
        committeeResponse @2 :CommitteeStateResponse;
        statusResponse @3 :StatusResponse;
        submitProposalResponse @4 :SubmitProposalResponse;
    }
}

# Block sync request/response.
struct BlockRequest {
    hash @0 :Hash;
}
struct BlockResponse {
    found @0 :Bool;
    blockData @1 :Data;  # Serialized Block
}

# Transaction request/response.
struct TransactionRequest {
    hash @0 :Hash;
}
struct TransactionResponse {
    found @0 :Bool;
    txData @1 :Data;
}

# Committee state request/response.
struct CommitteeStateRequest {
    lastKnownHeight @0 :UInt64;
}
struct CommitteeStateResponse {
    currentHeight @0 :UInt64;
    committeeData @1 :Data;  # Serialized CommitteeInfo list
}

# Peer status request/response.
struct StatusRequest {}
struct StatusResponse {
    peerId @0 :Text;
    nodeType @1 :Text;  # "light", "full", "validator"
    chainHeight @2 :UInt64;
    peerCount @3 :UInt32;
    committeeActive @4 :Bool;
}

# Proposal submission request/response.
struct SubmitProposalRequest {
    proposalData @0 :Data;
    sender @1 :Address;
    signature @2 :Data;
}
struct SubmitProposalResponse {
    accepted @0 :Bool;
    proposalHash @1 :Hash;
    message @2 :Text;
}
