# Dezon — IoT-based Blockchain with Sovereign Sub-Chains

## Colony DAG · release candidate

Run `cargo run --locked -p dezon -- demo`. This release uses fresh test identities,
a Core DAG and one DAG per Colony. Each Hive has one active gateway and inherits the
Colony's PRIVATE, PUBLIC or PUBLISHED mode. H gateways buffer signed readings
during outages and support automatic packet delivery with `--worker`. A staked
W node accepts signed packet headers and submits one Colony batch to Core. Restricted
publishing stops after 60 seconds without a verified policy refresh, or sooner if the grant expires.
No live network is enabled.

New networks always use QUIC HotStuff. `init DIR` writes genesis, validator
journals and transport identities. `run DIR INDEX PORT --quic-bind ADDR` starts
a validator. Operator RPC stays on loopback. The observer needs only public
genesis and its own transport identity. The Hive build remains separate.

## Legacy node and wallet


Dezon is a practical **Proof-of-Stake L1 blockchain** built for IoT-based solutions, with **Colonies** — sovereign, independently secured sub-chains for hierarchical multi-chain architectures.

> Built in pure Rust. P2P via `libp2p`, messaging via Cap'n Proto, BLS signatures via `blst`, chain state via RocksDB, HTTP API via axum.

---



## Table of Contents

- [Architecture](#architecture)
- [Multi-Chain Model (Colonies)](#multi-chain-model-colonies)
- [Repository Layout](#repository-layout)
- [Prerequisites](#prerequisites)
- [Build](#build)
- [Run with Docker](#run-with-docker)
- [Run a 3-Node Local Network](#run-a-3-node-local-network)
- [Wallet Tool](#wallet-tool)
- [HTTP API](#http-api)
- [Consensus (PoS + Committees)](#consensus-pos--committees)
- [Configuration](#configuration)
- [Testing](#testing)
- [Security Notes](#security-notes)

---



## Architecture

```
                              ┌────────────────────────────────────────┐
                              │           Dezon Node (Rust)            │
                              │                                        │
   submit transaction ───────▶│  CLI / HTTP API (axum)                 │
                              │     │                                  │
                              │     ▼                                  │
                              │  Multi-Chain Runtime                   │
                              │   ├─ Main Chain                        │
                              │   ├─ Colony A (sovereign sub-chain)    │
                              │   ├─ Colony B (sovereign sub-chain)    │
                              │   └─ Bridge + Checkpointing            │
                              │     │                                  │
                              │  Consensus (per-chain)                 │
                              │   ├─ Committee (VRF-selected)          │
                              │   ├─ Stake-weighted proposer choice    │
                              │   ├─ >2/3 supermajority voting         │
                              │   └─ BLS signatures / aggregation      │
                              │     │                                  │
                              │     ▼  Block (header + txs)            │
                              │  P2P (libp2p)                          │
                              │   ├─ gossipsub: blocks / committee     │
                              │   ├─ request-response: sync / status   │
                              │   ├─ mDNS: local discovery             │
                              │   └─ Cap'n Proto wire format           │
                              │     │                                  │
                              │     ▼                                  │
                              │  RocksDB (chain state, stakes, blocks) │
                              └────────────────────────────────────────┘
                                              │ ▲
                          gossip / req-resp   │ │
                                              ▼ │
                                     (other peers)
```



### Node Types


| Type          | Chain           | Transactions       | Stake | Committee | Use Case              |
| ------------- | --------------- | ------------------ | ----- | --------- | --------------------- |
| **Light**     | last 100 blocks | submit only        | ❌     | ❌         | IoT gateways, clients |
| **Full**      | full history    | submit + validate  | ❌     | ❌         | archivers, RPC        |
| **Validator** | full history    | submit + validate  | ✅     | ✅         | block producers       |

---



## Multi-Chain Model (Colonies)

Dezon supports **Colonies** — sovereign sub-chains that are independently secured but anchored to the main chain.

### Lifecycle

```
Proposed → Active → Paused → Active   (toggle pause)
             │         └→ Closed       (owner closes)
             └→ Slashed                 (misbehavior detected)
Proposed → Rejected                    (creator cancels)
```


### Key Components


| Component             | Description                                                                                                              |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| **Colony Registry**   | On-main-chain registry tracking all Colonies, their state, escrow, and bridge accounting                                 |
| **Checkpoints**       | Periodic BLS-aggregate anchors from each Colony to the main chain (monotonic height, equivocation detection)             |
| **Bridge**            | Two-way native coin bridge: Lock/Mint (main→Colony) and Burn/Unlock (Colony→main) with capacity limits bounded by escrow |
| **Per-Chain Runtime** | Independent consensus engines, validator sets, stake, and VRF entropy per chain                                          |



### Bridge Security Model

- Bridge capacity is bounded by `escrow_amount + bridged_in - bridged_out`
- An optimistic **challenge period** (default 100 blocks) allows fraud proofs before unlocking
- Colony compromise is bounded to the escrowed amount on the main chain
- Checkpoints carry BLS aggregate signatures verifiable on the main chain without executing Colony Transactions

---



## Repository Layout

```
dezon/
├── Cargo.toml              # Workspace root (members, shared deps)
├── schemas/                # Cap'n Proto message definitions
│   ├── types.capnp         # Hash, Address, PublicKey, Signature
│   ├── blocks.capnp        # Block, BlockHeader, Transaction, MultisigPayload
│   ├── consensus.capnp     # CommitteeMessage, VoteMessage, StakeInfo
│   └── network.capnp       # GossipMessage, DirectRequest/Response
├── crates/
│   ├── dezon-core/          # Foundation (no internal deps)
│   │   └── src/
│   │       ├── types/       # Shared structs (Transaction, Block, votes, etc.)
│   │       ├── crypto/      # BLS signatures, VRF, Merkle trees, HD wallet (BIP-39 + SLIP-0010)
│   │       ├── chain/       # Blockchain core, genesis, state, RocksDB store
│   │       └── consensus/   # PoS, committee selection, voting, proposer
│   ├── dezon-colony/         # Colony registry, lifecycle, checkpointing, bridge
│   ├── dezon-p2p/           # libp2p networking, Cap'n Proto codegen
│   ├── dezon-api/           # HTTP API server (axum + tower)
│   ├── dezon-node/          # Node binary: multi-chain runtime, P2P, CLI (clap)
│   ├── dezon-wallet/        # Wallet binary: HD wallet (BIP-39), keygen, staking, bridging, CLI
│   ├── protocol/            # Ledger, proofs and access rules
│   ├── dezon/               # Validator, observer and CLI
│   └── hive/                # Hive gateway for signed sensor readings
└── README.md
```



### Crate Dependency Graph

```
dezon-core          (foundation — no internal deps)
dezon-colony         → dezon-core
dezon-p2p           → dezon-core
dezon-api           → dezon-core, dezon-colony
dezon-node          → dezon-core, dezon-p2p, dezon-api
dezon-wallet        → dezon-core
```

---



## Prerequisites


| Tool               | Version        | Purpose                             |
| ------------------ | -------------- | ----------------------------------- |
| **Rust**           | stable (1.75+) | Build toolchain                     |
| **C/C++ compiler** | gcc / clang    | RocksDB, blst native deps           |
| **capnp**          | ≥ 1.0          | Cap'n Proto compiler (schema codegen) |



### Install prerequisites (macOS)

```bash
# Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Cap'n Proto compiler + RocksDB native libs
brew install capnp rocksdb
```



### Install prerequisites (Ubuntu/Debian)

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
sudo apt-get install -y build-essential capnproto librocksdb-dev libssl-dev pkg-config
```

---



## Build

```bash
git clone <repo-url> dezon && cd dezon
cargo build --release
```

The `build.rs` in `crates/p2p/` compiles all `.capnp` schemas into Rust via `capnpc`.
Two binaries are produced:

- `target/release/dezon-node` — the node
- `target/release/dezon-wallet` — the wallet CLI

---



## Run with Docker

The repo ships a multi-stage `Dockerfile` and a `docker-compose.yml` that bring
up **one Dezon node** in any role (validator / full / light), without installing
Rust, Cap'n Proto, or RocksDB on the host. The node's role and ports are chosen
via the environment, so the same compose file boots any node type.


### 1. Configure (`.env`)

```bash
cp .env.example .env
# Edit .env: set DEZON_NODE_TYPE and (for non-validators) DEZON_BOOTSTRAP.
```



### 2. Build and start

```bash
docker compose up --build     # boots a validator by default
```

This builds a single `dezon:dev` image (cached via `cargo-chef`, so subsequent
rebuilds are fast) and runs one service:


| Service | Container    | Host ports (default) | Role                              |
| ------- | ------------ | -------------------- | --------------------------------- |
| `node`  | `dezon-node` | `7000`, `8000`       | Dezon node (validator by default) |


Node state (RocksDB) and the auto-generated BLS key persist in the `node-data`
volume, so restarting keeps chain state intact.

### Run a different node role

Override the role, ports, and bootstrap peer inline — no edits to the compose
file. Each command starts one node; run them in separate terminals to form a
small network (the first node must be the validator others peer with):

```bash
# Terminal 1 — validator
docker compose up --build node

# Terminal 2 — full node peered with the host's validator
DEZON_NODE_TYPE=full DEZON_P2P_PORT=7001 DEZON_API_PORT=8001 \
  DEZON_BOOTSTRAP=/dns4/host.docker.internal/tcp/7000 \
  docker compose up node

# Terminal 3 — light node peered with the validator
DEZON_NODE_TYPE=light DEZON_P2P_PORT=7002 DEZON_API_PORT=8002 \
  DEZON_BOOTSTRAP=/dns4/host.docker.internal/tcp/7000 \
  docker compose up node
```

> Inter-container mDNS multicast doesn't cross Docker's bridge network, so
> non-validator nodes need an explicit `--peer` (here `host.docker.internal`,
> i.e. the validator's published host port).



### Interact with the running node

```bash
# Node status
curl http://localhost:8000/api/status

# Wallet commands (run a one-off container, talk to the node's API)
docker compose run --rm node dezon-wallet keygen --output /tmp/key.json
docker compose run --rm node dezon-wallet info --key-file /tmp/key.json \
    --node http://node:8000
```



### Notes

- `DEZON_BOOTSTRAP` is whitespace-separated; each entry becomes a `--peer`.
- To rebuild after code changes: `docker compose build` (or `up --build`).
- To wipe chain state and start fresh: `docker compose down -v`.

---



## Run a 3-Node Local Network

This starts one **validator** (proposes blocks), one **full** node (validates), and one **light** node (submits transactions).

Create the validator chain first with `dezon-node genesis` (see Treasury Signer Generation). `start` opens that chain and does not create one.

### 1. Start the validator node

```bash
# Terminal 1
./dezon-node  start \
    --node-type validator \
    --port 7000 \
    --api-port 8000 \
    --data-dir ./data/validator \
    --key-file ./keys/validator.json
```



### 2. Start a full node (peered with the validator)

```bash
# Terminal 2
./dezon-node  start \
    --node-type full \
    --port 7001 \
    --api-port 8001 \
    --peer /ip4/127.0.0.1/tcp/7000 \
    --data-dir ./data/full \
    --key-file ./keys/full.json
```



### 3. Start a light node (peered with the validator)

```bash
# Terminal 3
./dezon-node  start \
    --node-type light \
    --port 7002 \
    --api-port 8002 \
    --peer /ip4/127.0.0.1/tcp/7000 \
    --data-dir ./data/light \
    --key-file ./keys/light.json
```



### 4. Submit a transfer from the light node

```bash
./dezon-wallet transfer \
    --amount 1000000000000000000 \
    --to 0xRecipientAddressHere \
    --key-file ./keys/light.json \
    --node http://localhost:8002
```


### 5. Check node status

```bash
./dezon-node  status --node http://localhost:8000
```

---



## Wallet Tool



### Key Generation (legacy, non-HD)

```bash
# Generate a new random BLS keypair (standalone, not HD)
./dezon-wallet keygen --output my_key.json

# Show wallet info (address, pubkey)
./dezon-wallet info --key-file my_key.json
```



### HD Wallet (BIP-39 + SLIP-0010)

Production-grade key derivation from a mnemonic seed phrase. Uses **BIP-39**
(24-word mnemonic, 256-bit entropy) and **SLIP-0010** (hardened-only child key
derivation) to produce BLS12-381 keypairs. The default Dezon derivation path is
`m/44'/1183'/account'/0'/index'` (coin type 1183, all hardened).

```bash
# Generate a new HD wallet (outputs 24-word mnemonic + key file)
# ⚠️  Write down the mnemonic — it is displayed ONLY ONCE.
./dezon-wallet hd-generate --output my_key.json

# With a BIP-39 passphrase ("25th word") for plausible deniability
./dezon-wallet hd-generate --passphrase "my-secret-pass" --output my_key.json

# Specify account and key index
./dezon-wallet hd-generate --account 0 --index 0 --output my_key.json

# Restore a wallet from a mnemonic phrase
./dezon-wallet hd-restore \
    "abandon abandon abandon ... (24 words)" \
    --output restored_key.json

# Restore with passphrase
./dezon-wallet hd-restore \
    "abandon abandon abandon ..." \
    --passphrase "my-secret-pass" \
    --account 0 --index 3 \
    --output restored_key.json

# Derive a key at a custom SLIP-0010 path
./dezon-wallet hd-derive \
    "abandon abandon abandon ..." \
    --path "m/44'/1183'/0'/0'/5'" \
    --output custom_key.json
```



### Treasury Signer Generation

Each of the seven treasury signers generates a key on their own machine,
from their own mnemonic. Only the public key leaves that machine.

```bash
# On each signer's machine, with that signer's own mnemonic
./dezon-wallet treasury-gen \
    "this signer's mnemonic phrase" \
    --output-dir treasury_keys/
```

Collect the seven `public_key_hex` values, plus the treasury address, into
`treasury.json`:

```json
{
  "address": "0x…20-byte treasury address…",
  "threshold": 5,
  "signers": ["…48-byte public key…", "…", "…", "…", "…", "…", "…"]
}
```

Then create the chain. `dezon-node start` opens an existing chain and refuses
an empty data directory.

```bash
./dezon-node genesis --treasury-config treasury.json --data-dir ./data/validator
```

The 5-of-7 threshold means any 5 of the 7 signers can authorize a treasury
transfer. Secret keys stay on the signer machines.



### Transactions & Staking

```bash
# Stake tokens (validator key)
./dezon-wallet stake --amount 1000 \
    --key-file my_key.json --node http://localhost:8000

# Transfer tokens to another address
./dezon-wallet transfer \
    --amount 1000000000000000000 \
    --to 0xRecipientAddressHere \
    --key-file my_key.json --node http://localhost:8000

# Check balance
./dezon-wallet balance \
    --key-file my_key.json --node http://localhost:8000
```



### Colonies & Bridge

```bash
# Create a Colony (sub-chain)
./dezon-wallet colony-create \
    --name "iot-sensors" --escrow 1000000000000000000 \
    --key-file my_key.json --node http://localhost:8000

# Get Colony info
./dezon-wallet colony-info --colony-id <colony-id> \
    --node http://localhost:8000

# Bridge deposit (main → Colony)
./dezon-wallet bridge-deposit \
    --colony-id <colony-id> --amount 500000000000000000 \
    --recipient <address> --key-file my_key.json --node http://localhost:8000

# Bridge withdraw (Colony → main)
./dezon-wallet bridge-withdraw \
    --colony-id <colony-id> --amount 200000000000000000 \
    --recipient <address> --key-file my_key.json --node http://localhost:8000
```



### Multisig (Treasury / Shared Accounts)

```bash
# Query multisig account info
./dezon-wallet multisig info 0xTreasuryAddressHere \
    --node http://localhost:8000

# Build a multisig payload (returns signing hash for offline signing)
./dezon-wallet multisig build \
    --multisig-address 0xTreasuryAddressHere \
    --to-address 0xRecipientHere \
    --amount 1000000000000000000 \
    --node http://localhost:8000

# Sign the payload (each signer runs this with their own key)
./dezon-wallet multisig sign \
    --signing-hash <hex_hash_from_build_output> \
    --signer-index 0 \
    --key-file signer_0_key.json

# Execute the fully-signed multisig transfer
./dezon-wallet multisig execute \
    --multisig-address 0xTreasuryAddressHere \
    --to-address 0xRecipientHere \
    --amount 1000000000000000000 \
    --signatures-file collected_sigs.json \
    --node http://localhost:8000
```

---



## HTTP API

The node exposes a REST API on the configured `--api-port` (default 8000).
Interactive docs are served at `/swagger-ui` (generated via utoipa).


| Endpoint                 | Method | Description                                                |
| ------------------------ | ------ | ---------------------------------------------------------- |
| `/api/status`            | GET    | Node status, height, peer count                            |
| `/api/chain/info`        | GET    | Chain parameters and current state                         |
| `/api/balance/:address`  | GET    | Token balance for an address                               |
| `/api/nonce/:address`    | GET    | Next nonce for an address                                  |
| `/api/transfer`          | POST   | Transfer tokens to an address                              |
| `/api/stake`             | POST   | Stake tokens                                               |
| `/api/stake/:address`    | GET    | Get staking info for an address                            |
| `/api/colony/create`     | POST   | Create a new Colony sub-chain                              |
| `/api/colony/:id`        | GET    | Get Colony info and state                                  |
| `/api/bridge/deposit`    | POST   | Bridge deposit (main → Colony)                             |
| `/api/bridge/withdraw`   | POST   | Bridge withdraw (Colony → main)                            |
| `/api/multisig/:address` | GET    | Multisig account info (signers, threshold, nonce, balance) |
| `/api/multisig/build`    | POST   | Build multisig payload (returns signing hash)              |
| `/api/multisig/execute`  | POST   | Execute a fully-signed multisig transfer                   |


Example:

```bash
curl http://localhost:8000/api/status
# {"node_type":"validator","height":42,"peer_count":2,"chain_id":"dezon-main"}

curl http://localhost:8000/api/balance/0x1234...
# {"address":"0x1234...","balance":1000000000000000000}

curl -X POST http://localhost:8000/api/transfer \
  -H "Content-Type: application/json" \
  -d '{"sender":"0xAbc...","to_address":"0xDef...","amount":"1000000000000000000"}'
# {"accepted":true,"tx_hash":"0x...","from":"0xAbc...","to":"0xDef...","amount":"1000000000000000000","message":"Transfer accepted"}

# Query multisig treasury info
curl http://localhost:8000/api/multisig/0xTreasury...
# {"address":"0xTreasury...","signers":["0x...","0x...",...],"threshold":5,"nonce":0,"balance":"1000000000000000000000000000"}

# Build a multisig payload for signing
curl -X POST http://localhost:8000/api/multisig/build \
  -H "Content-Type: application/json" \
  -d '{"multisig_address":"0xTreasury...","to_address":"0xRecipient...","amount":"1000000000000000000"}'
# {"accepted":true,"signing_hash":"abc123...","nonce":0,...}

# Execute a fully-signed multisig transfer
curl -X POST http://localhost:8000/api/multisig/execute \
  -H "Content-Type: application/json" \
  -d '{"multisig_address":"0xTreasury...","to_address":"0xRecipient...","amount":"1000000000000000000","signatures":[{"signer_index":0,"signature":"0x..."},{"signer_index":1,"signature":"0x..."},...]}'
```

---



## Consensus (PoS + Committees)

- **Stake**: Validators lock tokens via `State::stake()`. Balances use `u128` with 18 decimals.
- **VRF seed**: Each block header carries a `vrf_seed` derived from the parent.
- **Committee rotation**: Configurable interval (default 10 blocks); a committee of
configurable size (default 5) validators is deterministically selected via
VRF-seeded, stake-weighted sampling. Per-chain independent committees for Colonies.
- **Proposer selection**: Highest-VRF-output committee member proposes each block.
- **Voting**: Committee members sign `ValidatorVote`s over a subject hash;
a subject is finalized once approving votes reach the quorum (⌈N·⅔⌉ by default).
- **Slashing**: Invalid validation or double-signing triggers stake slashing.

---



## Configuration

All flags map to environment variables or can be set via a JSON config file.
Key options (`dezon-node start --help`):


| Flag          | Default | Description                      |
| ------------- | ------- | -------------------------------- |
| `--node-type` | `full`  | `light` / `full` / `validator`   |
| `--port`      | `7000`  | P2P listen port                  |
| `--api-port`  | `8000`  | Local HTTP API port              |
| `--peer`      | —       | Bootstrap multiaddr (repeatable) |
| `--data-dir`  | `./data`| RocksDB directory                |
| `--key-file`  | `node_key.json` | Node BLS key file         |

---



## Testing

```bash
# All tests (300+ tests across 6 crates)
cargo test --workspace

# Core: crypto, chain, consensus, multisig (118 unit + 13 integration)
cargo test -p dezon-core

# Colony: registry, lifecycle, checkpoint, bridge (140 unit + 12 integration)
cargo test -p dezon-colony

# P2P: Cap'n Proto wire roundtrip (7 tests)
cargo test -p dezon-p2p

# API: axum HTTP endpoints (6 tests)
cargo test -p dezon-api

# Node: multi-chain runtime (6 tests)
cargo test -p dezon-node

# Lint + format
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt
```

---



## Security Notes

- **Rogue-key attacks** are mitigated by requiring each validator's signature to
be individually verified before BLS aggregation (proof-of-possession model).
- **All messages are signed** with the sender's BLS key; unsigned or
badly-signed gossip messages are dropped.
- **Stake slashing** penalizes validators that sign invalid blocks or votes.
- **Colony escrow** bounds the maximum damage from a compromised sub-chain.
- **Checkpoint equivocation detection** catches Colonies submitting conflicting
checkpoints at the same height.
- **Bridge challenge period** allows fraud proofs before unlocking tokens.
- **HD wallet** uses BIP-39 (256-bit entropy) + SLIP-0010 (hardened-only derivation)
with domain separation (`SHA-256("DEZON_BLS:" || key || chain_code)`) when
converting SLIP-0010 output to BLS12-381 key material. Mnemonic-derived seeds
are zeroized from memory on drop.
- This is **research / reference software**. It has not received a formal
security audit — do not use it to secure real value without further review.

---



## License

Dual-licensed under MIT OR Apache-2.0.
