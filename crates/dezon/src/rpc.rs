//! Loopback JSON-RPC endpoint. Certified state advances only through HotStuff finality.
use crate::{consensus::Node, ledger::Op, peers::Replica, registry::Colony};
use anyhow::{bail, Context, Result};
use axum::{
    extract::{DefaultBodyLimit, State},
    routing::post,
    Json, Router,
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

fn summary(c: &Colony) -> Value {
    json!({"colony_id":c.id,"access_mode":c.mode,"owner":c.owner,"policy_version":c.version,"active":c.active,"genesis_hash":c.graph.genesis,"registration_tx_hash":c.registration_tx_hash,"root":c.graph.root(),"tips":c.graph.tips})
}
pub fn query(n: &Node, method: &str, p: &Value) -> Result<Value> {
    let s = &n.state;
    let param = |k: &str| p[k].as_str().context("missing parameter");
    let colony = || s.registry.lookup("colony_id", param("colony_id")?);
    Ok(match method {
        "core_getNetwork" => {
            json!({"previous":n.previous()?,"network":s.domain.network,"genesis":s.domain.genesis,"version":s.domain.version,"sequence":s.sequence,"committee":n.committee()?.keys().collect::<Vec<_>>()})
        }
        "core_getBalance" => {
            json!({"balance":s.balance(param("key")?).to_string(),"nonce":s.nonce(param("key")?)})
        }
        "core_getStake" => {
            let v = s.stakes.get(param("key")?).context("unknown stake")?;
            json!({"amount":v.value.to_string(),"start":v.start,"exit":v.exit,"unlock":v.exit.map(|e|e+1000)})
        }
        "core_getWorker" => {
            let v = s.workers.get(param("key")?).context("unknown worker")?;
            json!({"amount":v.value.to_string(),"start":v.start,"exit":v.exit,"unlock":v.exit.map(|e|e+1000),"active":s.active_workers().iter().any(|k| k == param("key").unwrap_or_default())})
        }
        "core_estimateFee" => json!(serde_json::from_value::<Op>(p["op"].clone())?
            .fee(s.pricing.as_ref(), s.sequence)?
            .to_string()),
        "core_getPricing" => json!({
            "sequence": s.sequence,
            "pricing": s.pricing,
            "usd_nanos_per_dzn": s.pricing.as_ref().map(|p| p.price_at(s.sequence)).transpose()?,
        }),
        "core_getCertifiedHeader" => {
            let seq = p["sequence"].as_u64().unwrap_or(s.sequence);
            let cp = n
                .history
                .get(seq.checked_sub(1).context("no checkpoint")? as usize)
                .context("unknown checkpoint")?;
            let committee = if seq == s.sequence {
                n.committee()?
            } else {
                let mut past = Node::new(n.genesis.clone())?;
                for c in n.history.iter().take(seq as usize) {
                    past.commit(c.clone(), None)?;
                }
                past.committee()?
            };
            let next = committee
                .into_iter()
                .map(|(k, w)| (k, w.to_string()))
                .collect::<std::collections::BTreeMap<_, _>>();
            json!({"header":cp.header,"proposal":cp.proposal,"finality":cp.finality,"next":next})
        }
        "core_getCheckpoint" => {
            let i = p["sequence"]
                .as_u64()
                .unwrap_or(s.sequence)
                .checked_sub(1)
                .context("no checkpoint")?;
            serde_json::to_value(n.history.get(i as usize).context("unknown checkpoint")?)?
        }
        "core_getReceipt" => {
            serde_json::to_value(s.receipts.get(param("id")?).context("not finalized")?)?
        }
        "core_getColony" => summary(s.registry.lookup(param("by")?, param("value")?)?),
        "core_listColoniesByOwner" => json!(s
            .registry
            .owned(param("owner")?)
            .into_iter()
            .skip(p["offset"].as_u64().unwrap_or(0) as usize)
            .take(100)
            .collect::<Vec<_>>()),
        "core_getLease" => {
            let id = dezon_protocol::hash(&(param("provider")?, param("packet")?))?;
            json!({"sequence":s.sequence,"lease":s.leases.get(&id)})
        }
        "colony_getProof" => {
            json!({"proof":crate::frames::FrameProof::build(s,param("packet")?)?,"sequence":s.sequence})
        }
        "core_getDelivery" => {
            let stored = s.packets.get(param("packet")?);
            json!({"domain":s.domain,"sequence":s.sequence,"workers":s.active_workers(),"header":stored.map(|record| &record.header)})
        }
        "core_getPacket" => json!(s
            .packets
            .get(param("packet")?)
            .context("packet not finalized")?),
        "colony_getFrame" => json!(s
            .frames
            .get(param("vertex")?)
            .filter(|f| Some(f.colony.as_str()) == p["colony_id"].as_str())
            .context("unknown frame")?),
        "colony_findPackets" => {
            let c = colony()?;
            let hive = param("hive_id")?;
            json!(s
                .packets
                .iter()
                .filter(|(_, r)| {
                    let m = &r.header.message.meta;
                    m.colony == c.id
                        && m.hive == hive
                        && m.window >= p["from"].as_u64().unwrap_or(0)
                        && m.window <= p["to"].as_u64().unwrap_or(u64::MAX)
                })
                .take(100)
                .collect::<std::collections::BTreeMap<_, _>>())
        }
        "colony_listHives" => json!(colony()?.hives.keys().collect::<Vec<_>>()),
        "colony_getHive" => json!(colony()?.policy(param("hive_id")?)?),
        "dag_getTips" | "dag_getVertex" | "dag_getProof" => {
            let id = param("chain_id")?;
            let g = if id == "core" {
                &s.core
            } else {
                &s.registry.lookup("colony_id", id)?.graph
            };
            match method {
                "dag_getTips" => json!(g.tips),
                "dag_getProof" => {
                    json!({"root":g.root(),"sequence":s.sequence,"proof":g.proof(param("hash")?)?})
                }
                _ => json!(g.vertices.get(param("hash")?).context("missing vertex")?),
            }
        }
        _ => bail!("method not found"),
    })
}
pub type Shared = Arc<Mutex<Replica>>;
pub type Status = Arc<Mutex<Value>>;
async fn dispatch(
    State((replica, status)): State<(Shared, Status)>,
    Json(v): Json<Value>,
) -> Json<Value> {
    let id = &v["id"];
    if v["jsonrpc"] != "2.0" || id.is_null() || !v["method"].is_string() {
        return Json(
            json!({"jsonrpc":"2.0","id":id,"error":{"code":-32600,"message":"invalid request"}}),
        );
    }
    let result = if v["method"] == "core_getConsensus" {
        status
            .lock()
            .map_err(|_| anyhow::anyhow!("status unavailable"))
            .and_then(|s| {
                anyhow::ensure!(!s.is_null(), "HotStuff disabled");
                Ok(s.clone())
            })
    } else {
        replica
            .lock()
            .map_err(|_| anyhow::anyhow!("replica unavailable"))
            .and_then(|mut r| r.handle(v["method"].as_str().unwrap_or_default(), &v["params"]))
    };
    Json(match result {
        Ok(value) => json!({"jsonrpc":"2.0","id":id,"result":value}),
        Err(e) => {
            json!({"jsonrpc":"2.0","id":id,"error":{"code":if e.to_string()=="method not found"{-32601}else{-32000},"message":e.to_string()}})
        }
    })
}
pub fn router(r: Replica) -> Router {
    shared_router(Arc::new(Mutex::new(r)), Arc::new(Mutex::new(Value::Null)))
}
pub fn shared_router(r: Shared, status: Status) -> Router {
    Router::new()
        .route("/rpc", post(dispatch))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .with_state((r, status))
}
