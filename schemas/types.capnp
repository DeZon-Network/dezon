# types.capnp – Primitive cryptographic and identity types used across all schemas.

@0x89fdc86a7c6e43a5;

# A 32-byte SHA-256 hash. Used for block hashes, transaction hashes, Merkle roots, etc.
struct Hash {
    bytes @0 :Data;   # Exactly 32 bytes
}

# A BLS12-381 public key (compressed, 48 bytes).
struct PublicKey {
    bytes @0 :Data;   # 48 bytes, compressed G2 point
}

# A BLS12-381 signature (compressed, 48 bytes).
struct Signature {
    bytes @0 :Data;   # 48 bytes, compressed G1 point
}

# A 20-byte account address derived from a public key.
struct Address {
    bytes @0 :Data;   # Exactly 20 bytes
}

# An aggregated BLS signature with the count of signers.
struct BLSAggregate {
    signature @0 :Signature;
    signerCount @1 :UInt32;
    # Optional: bitmap of signer indices for verification (2/3 threshold)
    signerBitmap @2 :Data;
}
