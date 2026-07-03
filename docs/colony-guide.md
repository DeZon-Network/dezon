# Colony Lifecycle Guide

This guide explains how to create Colonies, join nodes, submit IoT data,
and manage the Colony lifecycle on the Dezon blockchain.

## Overview

A **Colony** is a private, sovereign, lightweight sub-chain optimized for
IoT/edge execution. Colonies are **private only** — no public discovery or
open joining. A Colony can consist of 1 or more nodes. Registration on the
mainnet requires staking a mainnet validator/node to the Colony.

### Key Concepts


| Concept              | Description                                                                    |
| -------------------- | ------------------------------------------------------------------------------ |
| **Colony Owner**     | The mainnet node (staker) that created the Colony. Has admin powers.           |
| **Colony ID**        | A unique 32-byte identifier derived from the owner address + nonce.            |
| **Colony Config**    | A YAML file shared across all nodes (consensus, batching, encoding).           |
| **Node Member**      | A node that has joined the Colony (auto-approved or owner-approved).           |
| **IoT Transaction**  | A sensor/device data record with JSON payload + optional AES-256-GCM encoding. |
| **Batch Block**      | An aggregated set of IoT transactions (triggered by size or interval).         |
| **Consensus Script** | A Lua script that validates txs, selects producers, and applies state.         |




## Lifecycle States

```
  Pending → Active → Paused → Active  (toggle pause)
           Active → Terminated         (owner terminates)
           Paused → Terminated          (owner terminates)
           Pending → Terminated          (cancellation)
```


| State      | Block Production | New Joins | Bridge Withdrawals |
| ---------- | ---------------- | --------- | ------------------ |
| Pending    | ❌                | ❌         | ❌                  |
| Active     | ✅                | ✅         | ❌                  |
| Paused     | ❌                | ❌         | ✅                  |
| Terminated | ❌                | ❌         | ✅                  |


---



## 1. Creating a Colony

A Colony is created by a mainnet node that stakes resources to it.

### Via CLI

```bash
# Create a Colony (requires a mainnet keypair)
dezon-wallet colony-create \
  --name "factory-sensors" \
  --escrow 10000000000000000000 \
  --key-file key.json \
  --node http://localhost:8000
```

This calls `POST /api/colony/create` on the node, which:

1. Derives a unique `colony_id` from the staker's address + nonce.
2. Creates a `ColonyRecord` in the `Pending` state.
3. Generates a default `ColonyConfig` (YAML).
4. Returns the `colony_id` for the owner to distribute.



### Via API

```bash
curl -X POST http://localhost:8000/api/colony/create \
  -H "Content-Type: application/json" \
  -d '{
    "name": "factory-sensors",
    "creator": "0x3f2ae8d5c91f04e84a5e6d4e7c0f1b2a3c4d5e6f",
    "escrow": 10000000000000000000
  }'
```

---



## 2. Colony Configuration

The Colony config is a YAML file distributed to all joining nodes. See
`[examples/colony-config.yaml](../examples/colony-config.yaml)` for a full example.

### Key Fields


| Field                 | Default       | Description                                         |
| --------------------- | ------------- | --------------------------------------------------- |
| `batch_size`          | 1000          | Number of transactions before a batch is produced   |
| `batch_interval_secs` | 1800 (30 min) | Time-based batch trigger                            |
| `consensus_script`    | `default`     | Built-in round-robin, inline Lua, or path to `.lua` |
| `encoding_keys`       | (empty)       | Map of `key_id → base64 AES-256 key`                |
| `allowed_nodes`       | (empty)       | Node IDs that auto-approve on join                  |
| `custom_fields`       | (empty)       | Arbitrary runtime parameters                        |




### Generating Encoding Keys

Encoding keys are 32-byte (256-bit) values for AES-256-GCM encryption. Generate one:

```bash
# Using OpenSSL
openssl rand -base64 32

# Or using the wallet (future feature)
```

Add it to the config under `encoding_keys`:

```yaml
encoding_keys:
  primary: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
```

---



## 3. Joining a Colony

Nodes join a Colony by submitting a join request with their credentials.

### Via CLI

```bash
# Request to join a Colony
dezon-wallet colony-join \
  --colony-id <colony_id_hex> \
  --node-id "node-gateway-01" \
  --key-file key.json \
  --node http://localhost:8000
```

This calls `POST /api/colony/:id/join`. The node's status depends on the
allowlist:

- **On allowlist** → Auto-approved, immediately `Active`.
- **Not on allowlist** → Queued as `Pending`, awaits owner approval.



### Owner Approves a Pending Join

```bash
dezon-wallet colony-approve \
  --colony-id <colony_id_hex> \
  --node-id "node-gateway-01" \
  --key-file owner-key.json \
  --node http://localhost:8000
```

---



## 4. Submitting IoT Data

Devices submit sensor data as IoT transactions.

### Via CLI

```bash
# Submit a temperature reading
dezon-wallet colony-submit-tx \
  --colony-id <colony_id_hex> \
  --sender "sensor-temp-001" \
  --data '{"temperature": 23.5, "humidity": 45}' \
  --key-id primary \
  --node http://localhost:8000
```

If `--key-id` is specified and the Colony has encoding keys configured, the
data payload is encrypted with AES-256-GCM before storage.

### Sample IoT Transaction

See `[examples/iot-transaction.json](../examples/iot-transaction.json)`:

```json
{
  "sender": "sensor-temp-001",
  "data": {
    "temperature": 23.5,
    "humidity": 45.2,
    "timestamp": "2026-07-02T12:00:00Z"
  },
  "timestamp": 1782019200,
  "nonce": 1
}
```

---



## 5. Custom Consensus Scripts

Colonies can define a custom consensus logic via a Lua script. The script
must define three functions:

1. `validate_tx(data_json, sender, timestamp)` → `true/false`
2. `select_producer(round, member_count)` → `1-based index`
3. `apply_state(state_json, txs_json)` → `new state JSON`

See `[examples/consensus-script.lua](../examples/consensus-script.lua)` for a
complete example with IoT temperature validation.

### Inline vs. Path

```yaml
# Inline Lua script
consensus_script:
  type: inline
  value: |
    function validate_tx(...) ... end

# Path to a .lua file
consensus_script:
  type: path
  value: "./consensus.lua"

# Built-in round-robin (no custom script)
consensus_script:
  type: default
```

---



## 6. Batch Production

Colonies aggregate IoT transactions into **Batch Blocks** based on two triggers:

1. **Size trigger**: `pending_txs >= batch_size` (default 1000)
2. **Interval trigger**: `now - last_batch >= batch_interval_secs` (default 30 min)

Each Batch Block contains:

- All transactions (or their Merkle root)
- State root / aggregate stats from the consensus script
- Batch metadata (start/end height, timestamp, colony_id)
- Hash of the entire batch

---



## 7. Lifecycle Management



### Pause a Colony

```bash
# (Future API endpoint: POST /api/colony/:id/pause)
```

Pausing stops block production but preserves data. Bridge withdrawals are allowed.

### Resume a Colony

```bash
# (Future API endpoint: POST /api/colony/:id/resume)
```



### Terminate a Colony

```bash
# (Future API endpoint: POST /api/colony/:id/terminate)
```

Termination is permanent. Bridge withdrawals remain available.

---



## API Reference


| Method | Endpoint                    | Description                         |
| ------ | --------------------------- | ----------------------------------- |
| POST   | `/api/colony/create`        | Create a new Colony                 |
| GET    | `/api/colony/:id`           | Get Colony info                     |
| POST   | `/api/colony/:id/join`      | Request to join a Colony            |
| POST   | `/api/colony/:id/submit-tx` | Submit an IoT transaction           |
| GET    | `/api/colony/:id/config`    | Get Colony configuration            |
| PUT    | `/api/colony/:id/config`    | Update Colony configuration (owner) |
| POST   | `/api/colony/:id/approve`   | Approve a pending node join (owner) |
| POST   | `/api/bridge/deposit`       | Deposit tokens into a Colony        |
| POST   | `/api/bridge/withdraw`      | Withdraw tokens from a Colony       |


Swagger UI: `http://localhost:8000/api/docs`

---



## CLI Reference


| Command                     | Description                   |
| --------------------------- | ----------------------------- |
| `colony-create`             | Create a new Colony           |
| `colony-info <colony_id>`   | Query Colony info             |
| `colony-join`               | Request to join a Colony      |
| `colony-submit-tx`          | Submit IoT data               |
| `colony-config <colony_id>` | Get Colony config             |
| `colony-approve`            | Owner approves a pending join |
| `colony-update-config`      | Owner updates Colony config   |
| `bridge-deposit`            | Deposit tokens via bridge     |
| `bridge-withdraw`           | Withdraw tokens via bridge    |


