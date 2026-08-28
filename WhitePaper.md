# Colony-Mainnet Architecture: Scalable Harvest Data Synchronization

## Abstract

This architecture enables efficient, scalable ingestion and synchronization of high-volume streaming data ("harvest") from distributed streamers into a mainnet ledger. It uses a hierarchical design with Colonies containing Hives of H nodes, shared mainnet W nodes for batching, and a BFT-style Mainnet Committee for verification and commitment to isolated per-colony DAGs. Core features include two-stage compression, tunable batching with partial-data tolerance, a DHT-based lookup index, staked storage nodes, and aligned economic incentives. The design prioritizes throughput, fault tolerance, and data availability while minimizing synchronization bottlenecks.

## 1. System Components

- **Streamers**: Data sources (clients, sensors, etc.) sending structured packets (`topic`, `streamerID`, `timestamp`, payload). n:1 mapping to H nodes.
- **Colonies**: Isolated domains, each with its own Hive(s) and dedicated DAG on mainnet. Colonies pay fees.
- **Hives**: Groups of H nodes for redundancy and load balancing within a colony.
- **H Nodes**: Edge ingestion nodes. Target capacity: ~10 requests per second (RPS). Scale horizontally by adding nodes and redistributing streamers.
- **W Nodes**: Shared mainnet nodes that dynamically discover and connect to H nodes across colonies.
- **Mainnet Committee**: BFT-style validators handling proposals, merging, voting, and finality.
- **Storage Layer**: Dedicated nodes requiring stake for participation, with a scoring mechanism to enforce data availability and quality.
- **DZN**: Native token/unit for rewards, fees, and staking.

## 2. Data Flow and Processing Pipeline

### 2.1 Ingestion at H Nodes
- Streamers send data to assigned H nodes.
- On H node failure, streamers immediately reconnect to another accessible H node in the Hive/colony.
- H nodes perform **two-stage processing**:
  1. Gorilla compression (optimized for timestamped streams).
  2. Symmetric encryption using colony-configured private key (no rotation in base design).
- Accumulate and pack data (tunable threshold, e.g., ~1000 items per block initially).
- Propose packed blocks to dynamically discovered W nodes.

### 2.2 W Node Batching
- W nodes (shared mainnet) receive blocks from H nodes of a specific colony.
- Perform preliminary batching and forward a proposal to the Mainnet Committee.

### 2.3 Committee Processing and Frame Construction
- Committee member receives proposal and queries other W nodes for the matching batch (time-windowed).
- **Missed Block Handling** (tunable base size, e.g., 10 blocks):
  - Merge/sort incoming blocks by timestamp.
  - If misses push total beyond threshold (e.g., ≥20), split into multiple frames (example: 24 blocks → 10 + 14).
- Each **Frame** contains sorted streamer data for a colony within the batch window.

### 2.4 DHT Indexing
- For each Frame, construct a **DHT lookup table**:
  - Maps combinations of `streamerID` + time range → bucket hash address(es).
  - Enables efficient discovery of specific streamer data ranges without scanning full batches.
- Structure is extensible (e.g., composite keys, range trees, or Merkle-indexed entries). Further optimization possible for query performance and proof generation.

### 2.5 Voting, Commitment, and Storage
- Committee performs **BFT-style voting** on the Frame + DHT.
- Upon sufficient quorum (e.g., 2/3+), append DHT (with bucket hashes and ranges) to the colony-specific **DAG** (rooted at genesis; fully isolated per colony).
- Full data lands in **sharded, replicated buckets** hosted on staked dedicated storage nodes.
- Storage nodes use a scoring system to incentivize/reward reliable availability.

## 3. Incentives and Economics

- **Rewards per Proposal** (in DZN units):
  - 20% shared among participating W nodes.
  - 20% to network treasury.
  - 60% to the committee proposer.
- **Fees**: Colonies pay base processing fees + bucket gas fees (set by storage providers).
- **Staking**: Required for storage nodes and likely committee/W participation to align security and availability.

This model encourages broad participation while funding infrastructure.

## 4. Fault Tolerance and Security

- **H Node Failures**: Streamers auto-reconnect to alternative H nodes.
- **Partial Data**: Handled gracefully via merging/splitting logic.
- **Malicious W Nodes**: Deferred for future mitigation (potential slashing via staking, reputation scoring, or cryptographic proofs).
- **Data Availability**: Enforced via staking + scoring on dedicated nodes.
- **Encryption & Integrity**: Symmetric keys per colony; assume standard validation at each layer.
- **Open Areas**: Full malicious actor strategies, key management in compromised colonies, and long-term DAG pruning/growth.

## 5. Scalability and Performance

- **Horizontal Scaling**: Add H nodes (per ~10 RPS), Hives, or colonies. Dynamic W node discovery supports growth.
- **Efficiency Gains**: Compression reduces bandwidth; batching amortizes consensus costs; DHT enables selective retrieval.
- **Targets**: High streamer counts per colony via parallel H nodes; tunable batch sizes based on empirical testing.

## 6. Benefits, Trade-offs, and Future Work

**Key Benefits**:
- Strong isolation and parallelism across colonies.
- Robust handling of unreliable edge data sources.
- Clear incentive alignment and economic sustainability.
- Query-friendly indexing via DHT.

**Trade-offs**:
- Batching introduces some latency for finality (trade-off for throughput).
- Dynamic discovery and multi-node coordination add complexity.
- Storage staking/scoring requires careful tuning to avoid centralization.

**Future Directions**:
- Optimize DHT structure and BFT parameters.
- Implement malicious W node defenses (slashing, audits).
- Dynamic H node load balancing and auto-scaling.
- Simulations for RPS targets, miss rates, and economic modeling.
- Cross-colony extensions (if needed later) and advanced pruning.

---

**Version**: 0.2 (Updated with clarifications)  
**Date**: July 2026
