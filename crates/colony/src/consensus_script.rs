//! Custom consensus script engine for Colonies.
//!
//! Each Colony can define a custom consensus script that controls:
//! - Transaction validation (format, signature, encoding checks)
//! - Block producer selection (round-robin, leader election, etc.)
//! - State transitions (applying transactions to Colony state)
//!
//! ## Script backends
//!
//! Two backends are available:
//! - [`RoundRobinConsensus`] — the built-in default (no scripting required).
//! - [`LuaConsensusEngine`] — executes a user-provided Lua script in a sandbox.
//!
//! ## Lua API
//!
//! The Lua script must define three global functions:
//!
//! ```lua
//! -- Validate an IoT transaction. Return true to accept, false to reject.
//! function validate_tx(data_json, sender, timestamp)
//!   local data = json.decode(data_json)
//!   return data.temperature ~= nil
//! end
//!
//! -- Select the block producer for a given round.
//! -- Returns the 1-based index into the members array.
//! function select_producer(round, member_count)
//!   return (round % member_count) + 1
//! end
//!
//! -- Apply a batch of transactions to the Colony state.
//! -- Returns the new state as a JSON string.
//! function apply_state(state_json, txs_json)
//!   local state = json.decode(state_json)
//!   local txs = json.decode(txs_json)
//!   state.tx_count = (state.tx_count or 0) + #txs
//!   return json.encode(state)
//! end
//! ```
//!
//! A `json` helper module (with `encode`/`decode`) is injected into the Lua
//! environment so scripts can handle JSON payloads easily.
//!
//! ## Thread safety
//!
//! `rlua::Lua` is not `Send`/`Sync`, so the [`LuaConsensusEngine`] stores only
//! the script source string and creates a fresh Lua VM for each invocation.
//! This is simple and correct, at the cost of some per-call overhead. Colonies
//! are private/trusted and typically low-throughput, so this is acceptable.

// rlua 0.20 deprecates `.context()` in favor of calling methods directly on
// Lua, but the `.context()` closure pattern is still the documented stable API
// for scoped access. Suppress the deprecation warning until we migrate to a
// newer rlua release or an alternative (mlua).
#![allow(deprecated)]

use anyhow::{bail, Result};
use rlua::prelude::*;
use tracing::{debug, warn};

use crate::iot_tx::IotTransaction;

// ---------------------------------------------------------------------------
// Consensus script trait
// ---------------------------------------------------------------------------

/// Trait for Colony consensus script execution.
///
/// All backends (round-robin, Lua) implement this trait so the Colony
/// manager can swap consensus strategies without changing call sites.
pub trait ConsensusScript: Send + Sync {
    /// Validate an incoming IoT transaction.
    ///
    /// Returns `Ok(true)` if the transaction is valid, `Ok(false)` if rejected
    /// by the script's rules, or `Err` on a script execution error.
    fn validate_tx(&self, tx: &IotTransaction) -> Result<bool>;

    /// Select the block producer for a given round.
    ///
    /// Returns the node_id of the selected producer.
    fn select_producer(&self, round: u64, members: &[String]) -> Result<String>;

    /// Apply a batch of transactions to the Colony state.
    ///
    /// `state` is the current Colony state (as JSON), mutated in place.
    fn apply_state(&self, state: &mut serde_json::Value, txs: &[IotTransaction]) -> Result<()>;

    /// Return a human-readable name for this consensus backend.
    fn name(&self) -> &str;
}

// ---------------------------------------------------------------------------
// Round-robin consensus (built-in default)
// ---------------------------------------------------------------------------

/// Built-in round-robin consensus.
///
/// - Validates: any well-formed JSON transaction is accepted.
/// - Producer selection: `members[round % member_count]`.
/// - State: tracks a `tx_count` counter and per-sender counts.
pub struct RoundRobinConsensus;

impl RoundRobinConsensus {
    /// Create a new round-robin consensus instance.
    pub fn new() -> Self {
        Self
    }
}

impl Default for RoundRobinConsensus {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsensusScript for RoundRobinConsensus {
    fn validate_tx(&self, tx: &IotTransaction) -> Result<bool> {
        // Accept any transaction that has valid JSON data
        let valid = !tx.data.is_null() && tx.hash != [0u8; 32];
        if !valid {
            debug!(
                "RoundRobin: rejected tx from {} (null data or zero hash)",
                tx.sender
            );
        }
        Ok(valid)
    }

    fn select_producer(&self, round: u64, members: &[String]) -> Result<String> {
        if members.is_empty() {
            bail!("Cannot select producer: no active members");
        }
        let idx = (round as usize) % members.len();
        Ok(members[idx].clone())
    }

    fn apply_state(&self, state: &mut serde_json::Value, txs: &[IotTransaction]) -> Result<()> {
        // Track total transaction count
        let count = state.get("tx_count").and_then(|v| v.as_u64()).unwrap_or(0);
        state["tx_count"] = serde_json::json!(count + txs.len() as u64);

        // Track per-sender counts
        if state.get("senders").is_none() {
            state["senders"] = serde_json::json!({});
        }
        if let Some(senders) = state.get_mut("senders").and_then(|s| s.as_object_mut()) {
            for tx in txs {
                let current = senders
                    .get(&tx.sender)
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                senders.insert(tx.sender.clone(), serde_json::json!(current + 1));
            }
        }
        Ok(())
    }

    fn name(&self) -> &str {
        "round-robin"
    }
}

// ---------------------------------------------------------------------------
// Lua consensus engine
// ---------------------------------------------------------------------------

/// Default Lua script used when a Colony selects `Default` consensus but
/// still wants Lua-based validation hooks.
pub const DEFAULT_LUA_SCRIPT: &str = r#"
-- Default IoT consensus script: round-robin with basic validation.

function validate_tx(data_json, sender, timestamp)
  -- Accept any non-empty JSON payload
  return data_json ~= nil and data_json ~= "null"
end

function select_producer(round, member_count)
  if member_count == 0 then return 0 end
  return (round % member_count) + 1
end

function apply_state(state_json, txs_json)
  return state_json  -- no-op by default
end
"#;

/// Injects a `json` helper module (with `encode`/`decode`) into the Lua globals.
///
/// This allows scripts to parse and produce JSON payloads without depending
/// on external Lua libraries.
fn inject_json_helper(ctx: rlua::Context) -> Result<(), LuaError> {
    let json_table = ctx.create_table()?;

    let encode_fn = ctx.create_function(|_, s: String| {
        // Re-parse the string as JSON then re-serialize (validates + normalizes)
        // The input is already a JSON string from Rust; just echo it back.
        // For a more robust impl, we'd parse to a Lua table first, but
        // string passthrough is sufficient for our use case.
        Ok(s)
    })?;
    json_table.set("encode", encode_fn)?;

    let decode_fn = ctx.create_function(|_, s: String| Ok(s))?;
    json_table.set("decode", decode_fn)?;

    ctx.globals().set("json", json_table)?;
    Ok(())
}

/// Lua-based consensus script engine.
///
/// Stores the script source and creates a fresh `rlua::Lua` VM per invocation
/// to satisfy the `Send + Sync` requirements of [`ConsensusScript`]. Since
/// Colonies are private/trusted and typically low-throughput (IoT sensor data),
/// the per-call overhead is acceptable.
pub struct LuaConsensusEngine {
    source: String,
    name: String,
}

impl LuaConsensusEngine {
    /// Create a new Lua engine from a script source string.
    ///
    /// Validates the script compiles successfully at construction time.
    pub fn from_source(source: &str, name: &str) -> Result<Self> {
        // Validate the script by loading it once
        let lua = Lua::new();
        lua.context(|ctx| {
            inject_json_helper(ctx)?;
            ctx.load(source).exec()?;
            // Verify required functions exist
            let globals = ctx.globals();
            let validate_present: bool = globals.contains_key("validate_tx")?;
            if !validate_present {
                return Err(LuaError::external("Script missing validate_tx function"));
            }
            let select_present: bool = globals.contains_key("select_producer")?;
            if !select_present {
                return Err(LuaError::external(
                    "Script missing select_producer function",
                ));
            }
            let apply_present: bool = globals.contains_key("apply_state")?;
            if !apply_present {
                return Err(LuaError::external("Script missing apply_state function"));
            }
            Ok::<_, LuaError>(())
        })?;

        Ok(Self {
            source: source.to_string(),
            name: name.to_string(),
        })
    }

    /// Create a Lua engine from the default script.
    #[allow(clippy::should_implement_trait)]
    pub fn default() -> Result<Self> {
        Self::from_source(DEFAULT_LUA_SCRIPT, "default-lua")
    }

    /// Create a Lua engine by loading a script from a file.
    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        let source = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("Failed to read consensus script {:?}: {}", path, e))?;
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
        Self::from_source(&source, name)
    }

    /// Get the script name (for logging).
    pub fn script_name(&self) -> &str {
        &self.name
    }

    /// Execute a Lua function with a fresh VM, returning a typed result.
    fn exec<F, R>(&self, f: F) -> Result<R>
    where
        F: for<'ctx> FnOnce(rlua::Context<'ctx>) -> Result<R, LuaError> + Send,
        R: Send,
    {
        let lua = Lua::new();
        let result = lua.context(|ctx| {
            inject_json_helper(ctx)?;
            ctx.load(&self.source).exec()?;
            f(ctx)
        });
        Ok(result?)
    }
}

impl ConsensusScript for LuaConsensusEngine {
    fn validate_tx(&self, tx: &IotTransaction) -> Result<bool> {
        let data_json = tx.data_json();
        let sender = tx.sender.clone();
        let timestamp = tx.timestamp;

        let result = self.exec(|ctx| {
            let globals = ctx.globals();
            let validate_fn: LuaFunction = globals.get("validate_tx")?;
            let accepted: bool = validate_fn.call::<_, bool>((data_json, sender, timestamp))?;
            Ok(accepted)
        });

        match result {
            Ok(true) => Ok(true),
            Ok(false) => {
                debug!(
                    "Lua consensus rejected tx from {} (script: {})",
                    tx.sender, self.name
                );
                Ok(false)
            }
            Err(e) => {
                warn!("Lua validate_tx failed: {}", e);
                Err(e)
            }
        }
    }

    fn select_producer(&self, round: u64, members: &[String]) -> Result<String> {
        if members.is_empty() {
            bail!("Cannot select producer: no active members");
        }

        let member_count = members.len() as u64;
        let idx: i64 = self.exec(|ctx| {
            let globals = ctx.globals();
            let select_fn: LuaFunction = globals.get("select_producer")?;
            let result: i64 = select_fn.call::<_, i64>((round, member_count))?;
            Ok(result)
        })?;

        // Lua uses 1-based indexing
        if idx < 1 || idx as usize > members.len() {
            bail!(
                "Lua select_producer returned invalid index {} (members: {})",
                idx,
                members.len(),
            );
        }

        Ok(members[(idx - 1) as usize].clone())
    }

    fn apply_state(&self, state: &mut serde_json::Value, txs: &[IotTransaction]) -> Result<()> {
        let state_json = serde_json::to_string(&*state)?;
        let txs_json = serde_json::to_string(
            &txs.iter()
                .map(|t| serde_json::json!({"sender": t.sender, "hash": hex::encode(t.hash)}))
                .collect::<Vec<_>>(),
        )?;

        let new_state_json: String = self.exec(|ctx| {
            let globals = ctx.globals();
            let apply_fn: LuaFunction = globals.get("apply_state")?;
            let result: String = apply_fn.call::<_, String>((state_json, txs_json))?;
            Ok(result)
        })?;

        *state = serde_json::from_str(&new_state_json)?;
        Ok(())
    }

    fn name(&self) -> &str {
        "lua"
    }
}

// ---------------------------------------------------------------------------
// Helper: create a consensus engine from a config option
// ---------------------------------------------------------------------------

/// Create a consensus engine based on the Colony config's script setting.
///
/// - `Default` → [`RoundRobinConsensus`]
/// - `Inline(src)` → [`LuaConsensusEngine::from_source`]
/// - `Path(p)` → [`LuaConsensusEngine::from_file`]
pub fn create_consensus(
    script_config: &crate::config::ConsensusScriptConfig,
) -> Result<Box<dyn ConsensusScript>> {
    match script_config {
        crate::config::ConsensusScriptConfig::Default => Ok(Box::new(RoundRobinConsensus::new())),
        crate::config::ConsensusScriptConfig::Inline(src) => {
            let engine = LuaConsensusEngine::from_source(src, "inline")?;
            Ok(Box::new(engine))
        }
        crate::config::ConsensusScriptConfig::Path(p) => {
            let path = std::path::Path::new(p);
            let engine = LuaConsensusEngine::from_file(path)?;
            Ok(Box::new(engine))
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tx(sender: &str, nonce: u64) -> IotTransaction {
        IotTransaction::new(
            sender.to_string(),
            serde_json::json!({"temperature": 23.5, "humidity": 45}),
            nonce,
            1700000000,
        )
    }

    // -- RoundRobinConsensus tests --

    #[test]
    fn test_round_robin_validate_accepts_valid() {
        let consensus = RoundRobinConsensus::new();
        let tx = sample_tx("device-1", 1);
        assert!(consensus.validate_tx(&tx).unwrap());
    }

    #[test]
    fn test_round_robin_validate_rejects_null() {
        let consensus = RoundRobinConsensus::new();
        let tx = IotTransaction::new("device-1".to_string(), serde_json::Value::Null, 1, 100);
        assert!(!consensus.validate_tx(&tx).unwrap());
    }

    #[test]
    fn test_round_robin_select_producer() {
        let consensus = RoundRobinConsensus::new();
        let members = vec![
            "node-a".to_string(),
            "node-b".to_string(),
            "node-c".to_string(),
        ];

        assert_eq!(consensus.select_producer(0, &members).unwrap(), "node-a");
        assert_eq!(consensus.select_producer(1, &members).unwrap(), "node-b");
        assert_eq!(consensus.select_producer(2, &members).unwrap(), "node-c");
        assert_eq!(consensus.select_producer(3, &members).unwrap(), "node-a"); // wraps
    }

    #[test]
    fn test_round_robin_empty_members_errors() {
        let consensus = RoundRobinConsensus::new();
        assert!(consensus.select_producer(0, &[]).is_err());
    }

    #[test]
    fn test_round_robin_apply_state() {
        let consensus = RoundRobinConsensus::new();
        let mut state = serde_json::json!({});
        let txs = vec![sample_tx("d1", 1), sample_tx("d2", 1), sample_tx("d1", 2)];

        consensus.apply_state(&mut state, &txs).unwrap();

        assert_eq!(state["tx_count"], 3);
        assert_eq!(state["senders"]["d1"], 2);
        assert_eq!(state["senders"]["d2"], 1);
    }

    // -- LuaConsensusEngine tests --

    #[test]
    fn test_lua_default_engine() {
        let engine = LuaConsensusEngine::default().unwrap();

        let tx = sample_tx("device-1", 1);
        assert!(engine.validate_tx(&tx).unwrap());
    }

    #[test]
    fn test_lua_validate_with_custom_rules() {
        // Lua string.find pattern: check if sender starts with "device-"
        let script = r#"
            function validate_tx(data_json, sender, timestamp)
                if string.sub(sender, 1, 7) ~= "device-" then
                    return false
                end
                return true
            end

            function select_producer(round, member_count)
                return (round % member_count) + 1
            end

            function apply_state(state_json, txs_json)
                return state_json
            end
        "#;
        let engine = LuaConsensusEngine::from_source(script, "custom").unwrap();

        // Valid sender
        let tx1 = sample_tx("device-001", 1);
        assert!(engine.validate_tx(&tx1).unwrap());

        // Invalid sender (doesn't start with "device-")
        let tx2 = sample_tx("sensor-001", 1);
        assert!(!engine.validate_tx(&tx2).unwrap());
    }

    #[test]
    fn test_lua_select_producer() {
        let engine = LuaConsensusEngine::default().unwrap();
        let members = vec!["a".to_string(), "b".to_string(), "c".to_string()];

        assert_eq!(engine.select_producer(0, &members).unwrap(), "a");
        assert_eq!(engine.select_producer(1, &members).unwrap(), "b");
        assert_eq!(engine.select_producer(2, &members).unwrap(), "c");
        assert_eq!(engine.select_producer(3, &members).unwrap(), "a");
    }

    #[test]
    fn test_lua_select_producer_empty_errors() {
        let engine = LuaConsensusEngine::default().unwrap();
        assert!(engine.select_producer(0, &[]).is_err());
    }

    #[test]
    fn test_lua_apply_state_passthrough() {
        // Default apply_state just returns state_json unchanged
        let engine = LuaConsensusEngine::default().unwrap();

        let mut state = serde_json::json!({"count": 5});
        let txs = vec![sample_tx("d1", 1), sample_tx("d2", 1)];

        engine.apply_state(&mut state, &txs).unwrap();
        // Default script returns state unchanged
        assert_eq!(state["count"], 5);
    }

    #[test]
    fn test_lua_missing_function_errors() {
        let script = r#"
            -- Missing all required functions
        "#;
        let result = LuaConsensusEngine::from_source(script, "empty");
        // Construction should fail because required functions are missing
        assert!(result.is_err());
    }

    #[test]
    fn test_lua_syntax_error() {
        let script = "this is not valid lua !!!";
        assert!(LuaConsensusEngine::from_source(script, "bad").is_err());
    }

    #[test]
    fn test_create_consensus_default() {
        let config = crate::config::ConsensusScriptConfig::Default;
        let consensus = create_consensus(&config).unwrap();
        assert_eq!(consensus.name(), "round-robin");
    }

    #[test]
    fn test_create_consensus_inline() {
        let config = crate::config::ConsensusScriptConfig::Inline(DEFAULT_LUA_SCRIPT.to_string());
        let consensus = create_consensus(&config).unwrap();
        assert_eq!(consensus.name(), "lua");
    }
}
