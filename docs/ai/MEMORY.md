# MEMORY.md — Session History & Architecture Decisions

> Last updated: 2026-08-28

---

## Session: RAG/LLM Removal — Simple PoS Base (2026-08-28)

### Objective
Remove all RAG/LLM concepts (proposals, similarity thresholds, Qdrant, Ollama,
embeddings, KB indexing) to leave a **simple PoS chain base** for the upcoming
consensus redesign (see WhitePaper.md — Colony/harvest architecture). Landed on
local `main`.

### What Was Done
- **Deleted modules**: `dezon-core/src/rag/*`, `consensus/validator.rs`,
  `types/proposal.rs` (RAGProposal), `types/rag_proof.rs` (RAGProof +
  ValidatorVote), `tests/rag_test.rs`, `kb/`, `schemas/proposals.capnp`,
  `docs/ai/PROJECT.md`
- **New slim `ValidatorVote`** (`types/vote.rs`): `{voter, approved, signature}`
  keyed by subject hash — kept as scaffolding for the future BFT consensus
  (user decision). `CommitteeManager::has_enough_votes` now counts *approving*
  votes; added `approval_count()`
- **Transaction model**: only `Transfer` and `Multisig` variants; removed
  `proposal_hash`/`proposal_data`/`rag_proof` fields and proposal constructors
- **Cap'n Proto schemas cleaned** (wire compat intentionally broken — devnet):
  blocks.capnp Transaction renumbered; consensus.capnp `ValidationVoteMessage`
  → slim `VoteMessage`; network.capnp proposal variants/structs removed
- **Removed**: `publish_proposal`/`deserialize_proposal` (p2p), `PROPOSAL_TOPIC`,
  `index-kb` + RAG CLI flags + NodeConfig RAG fields (node), `submit-rag` +
  `sign --proposal-file` (wallet), `/api/proposals` (api)
- **Deps removed**: qdrant-client, uuid, tokio-test (workspace); core: tokio,
  futures, thiserror, chrono, reqwest; node: bincode; wallet: dezon-colony
- **Docker**: removed qdrant service/env/volumes and `COPY kb/` (build breaker)
- **Fixed pre-existing**: `tower` missing `util` feature (api tests could not
  compile); clippy `-D warnings` now passes workspace-wide (clone-on-Copy etc.)
- **Docs**: README rewritten as PoS L1 + Colonies; AGENTS.md synced

### State After
- 300+ tests pass (core 118 unit + 13 integration, colony 140 + 12, p2p 7,
  api 6, node 6), clippy `-D warnings` clean, fmt applied
- `DEFAULT_SIMILARITY_THRESHOLD` no longer exists; quorum is
  `DEFAULT_AGREEMENT_RATIO = 0.67` via `CommitteeInfo::required_votes()`
- Note: local `main` and `origin/main` (PR #1 merge) have diverged; pushing is
  a separate decision

---

## Session: Colony Lifecycle & Registration Feature

### Objective
Implemented the full Colony lifecycle and registration feature: renamed
`clony` → `colony` across the entire codebase, and built the colony-side
lifecycle system (creation, join, config sync, IoT tx ingestion, batching,
custom consensus, lifecycle states).

### What Was Done

**Full rename `clony` → `colony`:**
- Renamed `crates/dezon-clony/` → `crates/colony/`
- `dezon-core`: `ClonyId` → `ColonyId`, `ChainId::Clony` → `ChainId::Colony`,
  `clony_default()` → `colony_default()`, hash prefixes `DEZON_CLONY:` → `DEZON_COLONY:`
- All downstream crates updated (api, wallet, node, p2p)
- Docs (AGENTS.md, README.md, MEMORY.md, PROJECT.md) and schemas updated
- **Breaking:** Colony ID derivations now use `DEZON_COLONY:` prefix (no deployed state to migrate)

**New Colony modules in `dezon-colony`:**
| Module | Description |
|--------|-------------|
| `config.rs` | Colony configuration (YAML): batch params, encoding keys, consensus script, allowlist |
| `node_manager.rs` | Node membership: join requests, allowlist auto-approve, owner approval |
| `iot_tx.rs` | IoT transaction type: JSON data + hash + BLS signature |
| `encoding.rs` | AES-256-GCM encryption for IoT payloads (base64 key management) |
| `consensus_script.rs` | Lua consensus engine (rlua) + built-in RoundRobinConsensus |
| `batch.rs` | Batch block production: size + interval triggers, Merkle root, state transitions |
| `manager.rs` | ColonyManager facade composing all subsystems |

**Lifecycle state machine updated:**
- `Pending` → `Active` → `Paused` / `Terminated`
- Consolidated `Closed`/`Slashed`/`Rejected` → `Terminated` (with `termination_reason`)

**New CLI commands (wallet):**
- `colony-join`, `colony-submit-tx`, `colony-config`, `colony-approve`, `colony-update-config`

**New API endpoints:**
- `POST /api/colony/:id/join`, `POST /api/colony/:id/submit-tx`
- `GET /api/colony/:id/config`, `PUT /api/colony/:id/config`
- `POST /api/colony/:id/approve`

**New dependencies:**
- `rlua` (Lua scripting), `aes-gcm` (AES-256-GCM), `serde_yaml` (YAML config), `base64`

**Sample artifacts:**
- `examples/colony-config.yaml`, `examples/iot-transaction.json`, `examples/consensus-script.lua`
- `docs/colony-guide.md` (comprehensive how-to guide)

### Test Results
- 140 unit tests in `dezon-colony` (lib) — all passing
- 12 integration tests in `dezon-colony/tests/multichain_test.rs` — all passing

### Architecture Decisions
1. **Lua VM per invocation** — `rlua::Lua` is not `Send`/`Sync`, so `LuaConsensusEngine`
   stores only the script source and creates a fresh VM per call. Colonies are
   private/low-throughput, so the overhead is acceptable.
2. **JSON instead of bincode** for types containing `serde_json::Value` — bincode
   cannot deserialize `serde_json::Value`. All `to_bytes`/`from_bytes` methods on
   config, iot_tx, batch, and manager snapshot use JSON.
3. **Lifecycle consolidation** — Reduced 6 states (Proposed/Active/Paused/Closed/Slashed/Rejected)
   to 4 (Pending/Active/Paused/Terminated) per the feature spec. `Terminated` carries
   an optional `termination_reason`.
4. **API endpoints are stubs** — The handlers return placeholder JSON (matching the
   response shape). Wiring to `ColonyManager` requires integrating the multi-chain
   runtime into the node, which is out of scope for this feature.

---

## Session: Full 10-Phase Implementation (Phases 2–10)

### Objective
Completed the full implementation roadmap from workspace scaffolding through
multi-chain testnet, covering all core blockchain functionality plus Colonies,
checkpointing, bridging, Cap'n Proto wire format, HTTP API, and integration tests.

### What Was Done

#### Phase 2: u128 Token Migration
All balance, stake, gas, reward, and escrow fields migrated to `u128` with
18-decimal precision (1 token = 10^18 base units).

#### Phase 3: Chain Primitives Extension
- `ChainId` enum: `Main([u8; 32])` or `Colony(ColonyId)`
- `ColonyId([u8; 32])` with `from_seed()`, `derive()`, `short_display()`
- `ChainParams` with per-chain config: `committee_size`, `committee_rotation_interval`, etc.
- Block headers carry `chain_id: ChainId` for multi-chain identification

#### Phase 4: Colony Registry
- `ColonyRegistry` with full lifecycle state machine: Proposed → Active → Paused → Closed/Slashed
- `validate_transition()` enforces valid state changes
- `ColonyRecord` tracks escrow, bridge accounting (bridged_in/bridged_out), genesis hash
- 37 unit tests covering all transitions, accounting, serialization

#### Phase 5: Per-Chain Runtime
- `MultiChainRuntime` in `dezon-node` managing independent chain instances
- `ChainInstance` wrapping `Blockchain`, `CommitteeManager`, `PosManager` per chain
- Main chain + Colony chains with independent consensus engines

#### Phase 6: Checkpointing
- `Checkpoint` struct with BLS aggregate signature, signer count, validator set hash
- `CheckpointManager` enforces monotonic height progression
- Equivocation detection: conflicting block hashes at same height → slashable offense
- Idempotent re-submission support (same height + same hash)

#### Phase 7: Two-Way Bridge
- `BridgeManager` with lock (main→Colony) and unlock (Colony→main) flows
- Capacity bounded by `escrow_amount + bridged_in - bridged_out`
- Optimistic challenge period (default 100 blocks) before unlock completion
- Transfer lifecycle: Pending → Confirmed → Completed / Failed / Challenged
- `fail_transfer()` refunds locked amounts

#### Phase 8: Cap'n Proto Wire Integration
- `crates/p2p/build.rs` compiles schemas from `schemas/` at `$OUT_DIR`
- Generated code wrapped in named modules: `types_capnp`, `blocks_capnp`, etc.
- `wire.rs` provides encode/decode functions using capnp 0.22 API:
  - `write_message_to_words()` / `read_message_from_flat_slice()`
  - `reborrow()` pattern for nested builder initialization
  - `Data` fields: `get_bytes()` returns `Result<&[u8], Error>` in 0.22
  - `text::Reader`: `get_text()?.to_string()?` (double unwrap)
- 6 wire roundtrip tests

#### Phase 9: HTTP API (axum)
- 11 REST endpoints on `dezon-api`:
  - GET `/api/status`, `/api/chain/info`, `/api/balance/:address`
  - POST `/api/proposals`, `/api/stake`, GET `/api/stake/:address`
  - POST `/api/colony/create`, GET `/api/colony/:id`
  - POST `/api/bridge/deposit`, POST `/api/bridge/withdraw`
- `ApiState` uses `Arc<RwLock<T>>` for shared state between P2P runtime and HTTP API
- `spawn_server()` for embedding API in node runtime
- Wallet CLI extended with `colony create/info`, `bridge deposit/withdraw` commands
- 5 API integration tests using `tower::ServiceExt`

#### Phase 10: Multi-Chain Testnet + Docs
- `multichain_test.rs` with 12 integration tests:
  - Registry lifecycle (propose/activate/pause/resume/close/slash)
  - Bridge accounting (capacity, lock/unlock flows)
  - Checkpoint monotonic height + equivocation detection
  - 3-chain testnet simulation (main + 2 colonies with independent state)
- README.md rewritten with full architecture docs, Colony model, HTTP API reference
- **All 195 tests pass** across the entire workspace

### Key API Signatures

| Method | Signature |
|--------|-----------|
| `ColonyRegistry::propose_colony` | `(&mut self, owner: Address, name: String, escrow: u128, params: Option<ChainParams>, height: u64) -> Result<ColonyRecord>` |
| `ColonyRegistry::activate_colony` | `(&mut self, colony_id: &ColonyId, genesis_hash: [u8; 32], height: u64) -> Result<()>` |
| `ColonyRegistry::pause_colony` | `(&mut self, colony_id: &ColonyId) -> Result<()>` |
| `ColonyRegistry::resume_colony` | `(&mut self, colony_id: &ColonyId) -> Result<()>` |
| `ColonyRegistry::terminate_colony` | `(&mut self, colony_id: &ColonyId) -> Result<()>` |
| `ColonyRegistry::slash_colony` | `(&mut self, colony_id: &ColonyId) -> Result<u128>` |
| `ColonyRegistry::get_mut` | `(&mut self, colony_id: &ColonyId) -> Result<&mut ColonyRecord>` |
| `Checkpoint::new` | `(colony_id, colony_height, block_hash, aggregate_sig, signer_count, next_val_hash, main_height, submitter)` |
| `BridgeManager::new` | `(colony_id, capacity, challenge_period_blocks)` |
| `BridgeManager::initiate_lock` | `(&mut self, amount, sender, recipient, source_height, created_at) -> Result<BridgeTransfer>` |
| `BridgeManager::initiate_unlock` | `(&mut self, amount, sender, recipient, source_height, created_at) -> Result<BridgeTransfer>` |

### Important: Cap'n Proto 0.22 Patterns

- `write_message_to_words(&message)` replaces old `write_message`
- `read_message_from_flat_slice(&mut slice, opts)` replaces old `read_message`
- All builders take `self` by value — use `reborrow()` for chained init: `builder.reborrow().init_field()`
- `Data` fields: `get_bytes()` returns `Result<data::Reader<'a>, Error>` — need `?`
- `text::Reader`: use `get_text()?.to_string()?` (Result from getter + Utf8Error from to_string)
- Module wrapping: `pub mod types_capnp { include!(concat!(env!("OUT_DIR"), "/types_capnp.rs")); }`

### Architecture Decisions

1. **`dezon-core` is the shared foundation** — All other crates depend on it; zero internal crate deps.
2. **Colonies are sovereign** — Independent validator sets, stake, committee, VRF entropy.
3. **Bridge uses escrow accounting** — Colony compromise bounded to escrowed amount.
4. **RAGProof has two thresholds** — `agreement_threshold` (0.67 supermajority) and `similarity_threshold` (0.85 cosine) are separate.
5. **Integration tests co-located** — `crates/core/tests/`, `crates/colony/tests/`.
6. **Cap'n Proto schemas at workspace root** — `schemas/` directory, built by `crates/p2p/build.rs`.
7. **`Arc<RwLock<T>>` for shared state** — Enables sharing between P2P runtime and HTTP API.

### Current Project State

- **Branch**: `develop`
- **Last commit**: `6d6c039 initialize code base`
- **Build status**: ✅ All 195 tests pass, 0 failures
- **Lint warnings**: ~30 unused import/variable warnings (non-blocking)

### TODO / Next Steps

1. Commit all changes on `develop`
2. Clean up lint warnings (`cargo fix`, manual cleanup)
3. Run `cargo clippy -- -D warnings` with zero warnings target
4. Implement full P2P gossip message handling (block relay, proposal relay)
5. Add Qdrant integration tests (requires running Qdrant instance)
6. IoT gateway extensions (future)
7. Formal security audit (before production use)

---

## Session: Monorepo Refactoring & Colony Introduction (sess_e4ee5b60)

### Objective
Refactored the single-crate Dezon project into a Cargo workspace monorepo with
six crates, and introduced the **Colony** concept — sovereign sub-chains with
independent security.

### What Was Done

#### 1. Workspace Restructuring (`src/` → `crates/`)

The flat `src/` layout was split into a Cargo workspace with 6 crates:

| Crate | Role |
|---|---|
| `dezon-core` | Core primitives: types, crypto, chain, consensus, RAG |
| `dezon-colony` | Colony registry, lifecycle, checkpointing, bridge |
| `dezon-p2p` | libp2p behaviour, gossipsub, request-response, Cap'n Proto |
| `dezon-api` | HTTP API server (axum) for node interactions |
| `dezon-node` | Node binary (`dezon-node`): multi-chain runtime with P2P, HTTP API |
| `dezon-wallet` | Wallet binary (`dezon-wallet`): keys, staking, bridging, Colony launch |

Old `src/`, `tests/`, `build.rs` directories were removed. All source files moved
into their respective crate directories. Integration tests live under
`crates/core/tests/`.

The root `Cargo.toml` now uses `[workspace]` with shared `version = "0.2.0"`,
`edition = "2021"`, and a `[workspace.dependencies]` section so every crate
references dependencies via `workspace = true`.

#### 2. Bug Fixes Applied

- **RAGProof design bug**: `agreement_threshold` was overloaded for both
  supermajority ratio AND similarity threshold. Split into separate fields.
- **Similarity test fix**: Changed test vectors to avoid false assertion failures.

#### 3. Cap'n Proto Schemas

Schema files at workspace root under `schemas/`, compiled by `crates/p2p/build.rs`.

### Architecture Decisions

1. **Workspace resolver = "2"** — Uses Cargo's new resolver.
2. **Internal crates reference via `workspace = true`** — All deps in root `[workspace.dependencies]`.
3. **Version bump to 0.2.0** — Reflecting the major structural change.

### Files That No Longer Exist

- `src/` (entire directory)
- `tests/` (moved to `crates/core/tests/`)
- `build.rs` (moved to `crates/p2p/build.rs`)

---

## Key Constants & Defaults

From `consensus/committee.rs`:
- `DEFAULT_AGREEMENT_RATIO = 0.67` — 2/3 supermajority
- `DEFAULT_SIMILARITY_THRESHOLD = 0.85` — minimum cosine similarity

From root `Cargo.toml`:
- Workspace version: `0.2.0`
- Rust edition: `2021`
- Resolver: `2`
