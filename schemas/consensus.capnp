# consensus.capnp – Committee, voting, and consensus-related messages.

@0xc3d4e5f6a7b8c9d0;

using import "types.capnp".Address;
using import "types.capnp".Hash;
using import "types.capnp".Signature;
using import "types.capnp".BLSAggregate;

# Information about the current committee.
struct CommitteeInfo {
    # Ordered list of committee member addresses.
    members @0 :List(Address);

    # The VRF seed used to select this committee.
    seed @1 :Data;

    # Block height at which this committee was formed.
    formationHeight @2 :UInt64;

    # Block height at which this committee expires (rotation every 10 blocks).
    expirationHeight @3 :UInt64;

    # Required agreement threshold (fraction, e.g. 0.67 for 2/3).
    threshold @4 :Float32;

    # Hash of the committee info for inclusion in block header.
    hash @5 :Hash;
}

# A message exchanged during consensus for committee operations.
# The anonymous union discriminates between message types.
struct CommitteeMessage {
    union {
        # Announce a new committee formation.
        announcement @0 :CommitteeAnnouncement;

        # A validator's vote on a subject (e.g., a block).
        vote @1 :VoteMessage;

        # Signal that a new round/epoch begins (every 10 blocks).
        newRound @2 :NewRound;

        # Request the current committee state.
        syncRequest @3 :CommitteeSyncRequest;

        # Response with current committee state.
        syncResponse @4 :CommitteeSyncResponse;
    }
}

# Announce the formation of a new committee.
struct CommitteeAnnouncement {
    committee @0 :CommitteeInfo;
    blockHash @1 :Hash;
    signature @2 :Data;
}

# A signed vote from a committee member on a subject hash.
struct VoteMessage {
    # Hash of the subject being voted on (e.g., a block hash).
    subjectHash @0 :Hash;

    # The voter's address.
    voter @1 :Address;

    # Whether the voter approved.
    approved @2 :Bool;

    # BLS signature of the vote.
    signature @3 :Data;
}

# Signal a new consensus round (epoch rotation).
struct NewRound {
    roundNumber @0 :UInt64;
    seed @1 :Data;
    newCommittee @2 :CommitteeInfo;
    blockHash @3 :Hash;
    signature @4 :Data;
}

# Request to sync committee state from a peer.
struct CommitteeSyncRequest {
    lastKnownHeight @0 :UInt64;
    requester @1 :Address;
}

# Response with committee state for syncing.
struct CommitteeSyncResponse {
    currentHeight @0 :UInt64;
    committees @1 :List(CommitteeInfo);
}

# Stake information for a validator.
struct StakeInfo {
    # The validator's address.
    validator @0 :Address;

    # Amount staked (u128 serialized as 16 LE bytes).
    amount @1 :Data;

    # Block height at which the stake was locked.
    lockHeight @2 :UInt64;

    # Block height at which the stake can be unlocked.
    unlockHeight @3 :UInt64;

    # Whether the stake is currently active (not slashed).
    active @4 :Bool;
}
