# Dezon — PROJECT.md

## What the Project Does

Dezon is a Rust-based blockchain that uses **RAG-based proofs** to make AI-driven decisions verifiable and auditable on-chain. Rather than trusting a single AI model's output, Dezon requires a committee of validator nodes to independently re-run the same RAG (Retrieval-Augmented Generation) pipeline — embedding a query, searching a knowledge base, generating an answer — and then reach a consensus on the result using cosine similarity of embeddings and Merkle commitments of retrieved chunks. A supermajority (>2/3) of the committee must agree before the decision is committed as an immutable block.

Beyond single-chain operation, Dezon introduces **Colonies** — sovereign, independently secured sub-chains. Each Colony runs its own consensus engine, validator set, stake pool, and VRF entropy. Colonies periodically anchor checkpoints (BLS aggregate signatures) to the main chain for verifiable finality, and a two-way native-coin bridge with escrow-backed capacity limits enables token transfers between chains. The main chain never executes Colony transactions — it only verifies checkpoint signatures, ensuring bounded damage if a Colony is compromised.

## Tech Stack

| Category | Technology | Role |
|----------|-----------|------|
| Language | Rust (stable, edition 2021) | Primary implementation language |
| Async runtime | tokio | Async I/O, task scheduling, signal handling |
| P2P networking | libp2p (gossipsub, request-response, mDNS, Kademlia DHT, QUIC/TCP) | Peer-to-peer block and proposal propagation |
| Wire format | Cap'n Proto (capnp 0.22) | Binary serialization for P2P messages |
| Cryptography | blst (BLS12-381) | BLS key generation, signing, and signature aggregation |
| Hashing | sha2 (SHA-256) | Block hashes, Merkle trees, transfer IDs, checkpoint hashes |
| Vector database | Qdrant (Edge mode, via qdrant-client) | Distributed knowledge base for RAG similarity search |
| LLM integration | Ollama / OpenAI-compatible endpoints (via reqwest) | Embedding generation and text generation HTTP APIs |
| Persistence | RocksDB | Chain state, block storage, stake tracking |
| HTTP server | axum + tower + tower-http | REST API for node interactions |
| CLI | clap (derive + env) | Command-line interfaces for node and wallet binaries |
| Serialization | serde + serde_json + bincode + hex | JSON config, binary encoding, hex display |
| Randomness | rand + rand_chacha | VRF entropy, committee selection |
| Logging | tracing + tracing-subscriber | Structured logging with env-filter and JSON output |

## Main Goals

1. **Verifiable AI decisions on-chain** — Make every AI-generated decision reproducible and auditable by requiring independent RAG re-execution and committee consensus, with cosine similarity thresholds and Merkle chunk commitments as proof.

2. **Sovereign sub-chains (Colonies)** — Enable hierarchical multi-chain architectures where each Colony has its own independent security model, validator set, and consensus parameters, anchored to the main chain via BLS-aggregate checkpoints.

3. **Bounded cross-chain security** — Limit damage from a compromised Colony through escrow-backed bridge capacity, optimistic challenge periods, and checkpoint equivocation detection (conflicting hashes at the same height are provable misbehavior).

4. **Practical IoT readiness** — Support light nodes that only store recent blocks and can propose (but not validate), making the system deployable on resource-constrained IoT gateways with hierarchical Colony topologies.

5. **Local-first AI** — Run the entire RAG pipeline (embeddings, vector search, generation) using local models (Ollama) and a local vector DB (Qdrant Edge), avoiding dependency on centralized AI services.

6. **Strong cryptographic guarantees** — Use BLS12-381 aggregate signatures for efficient multi-validator proof compression, VRF-based stake-weighted committee selection for bias resistance, and Merkle trees for tamper-evident chunk commitments.

## Important Dependencies

### Core blockchain infrastructure
- **blst** — BLS12-381 signatures and key aggregation. Used for validator identity, proposal signing, vote aggregation, and Colony checkpoint anchors.
- **libp2p** — Full-featured P2P networking stack. Gossipsub for block/proposal broadcast, request-response for state sync, mDNS for local peer discovery, Kademlia DHT for content routing.
- **rocksdb** — Embedded key-value store. Persists blocks, chain state (balances, stakes, nonces), and Merkle state trie.
- **capnp / capnp-futures** — Cap'n Proto 0.22 for zero-copy wire format serialization of all P2P messages (blocks, proposals, committee votes, network messages).

### RAG / AI pipeline
- **qdrant-client** — Client for Qdrant vector database in Edge mode. Stores embedded KB chunks and performs similarity search during RAG query execution.
- **reqwest** — HTTP client for calling local LLM endpoints (Ollama `/api/embed` and `/api/generate`, or any OpenAI-compatible server).

### HTTP API and CLI
- **axum** — Ergonomic async HTTP framework powering the node REST API (status, balance, proposals, staking, Colony management, bridge operations).
- **tower / tower-http** — Middleware layer for the API server (CORS, tracing).
- **clap** — CLI argument parsing for both `dezon-node` and `dezon-wallet` binaries with derive macros and env variable support.

### Cryptography and randomness
- **sha2** — SHA-256 for block/header hashing, Merkle tree construction, checkpoint hashing, and transfer ID derivation.
- **rand / rand_chacha** — ChaCha20-based CSPRNG for VRF entropy derivation and stake-weighted committee/proposer selection.

### Utilities
- **serde / serde_json / bincode / hex** — Serialization stack: JSON for config and API payloads, bincode for efficient binary persistence, hex for address and hash display.
- **tracing / tracing-subscriber** — Structured diagnostic logging with dynamic filtering and optional JSON output for production observability.
- **chrono / uuid** — Timestamps and unique identifier generation.
