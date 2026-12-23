//! Single-validator vote journal and bounded peer requests. No private keys cross the wire.
use crate::{consensus::*, ledger::*};
use anyhow::{bail, ensure, Context, Result};
use dezon_protocol::{bytes, hash, pos, Secret};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Serialize, Deserialize)]
struct Lock {
    proposal: Checkpoint,
    sequence: u64,
    digest: String,
}
pub struct Replica {
    pub node: Node,
    pub path: PathBuf,
    pub key: Secret,
    pub pending: Map<Tx>,
}
impl Replica {
    pub fn submit(&mut self, tx: Tx) -> Result<Value> {
        tx.authenticate(&self.node.state.domain)?;
        let id = tx.id()?;
        if let Some(r) = self.node.state.receipts.get(&id) {
            return Ok(json!({"id":id,"receipt":r}));
        }
        if self.pending.contains_key(&id) {
            return Ok(json!({"id":id,"status":"pending"}));
        }
        if self.node.genesis.hotstuff {
            ensure!(
                serde_json::to_vec(&tx)?.len() <= 65536,
                "transaction too large"
            );
        }
        ensure!(self.pending.len() < 256, "queue full");
        self.node.preview(&tx)?;
        self.pending.insert(id.clone(), tx);
        Ok(json!({"id":id,"status":"pending"}))
    }
    /// A signer keeps its lock across restarts. Never release a vote for a conflicting subject.
    fn vote(&self, c: &Checkpoint, phase: &str) -> Result<Value> {
        let committee = self.node.committee()?;
        let key = pos::public_key(&self.key)?;
        ensure!(committee.contains_key(&key), "nonmember");
        self.node.evaluate(c)?;
        c.verify_proposal()?;
        if phase == pos::PRECOMMIT {
            c.verify_prevotes(&committee)?;
        }
        let file = self.path.with_extension("vote");
        let mut proposal = c.clone();
        proposal.prevotes.clear();
        proposal.precommits.clear();
        let lock = Lock {
            proposal,
            sequence: c.header.sequence,
            digest: hash(&c.header)?,
        };
        if file.try_exists()? {
            let old: Lock = serde_json::from_slice(&std::fs::read(&file)?)?;
            ensure!(
                old.sequence < lock.sequence
                    || (old.sequence == lock.sequence && old.digest == lock.digest),
                "conflicting persisted vote"
            );
        }
        atomic_write(&file, &lock)?;
        Ok(json!([
            key,
            pos::sign(&self.key, phase, &bytes(&c.header)?)?
        ]))
    }
    pub fn handle(&mut self, method: &str, p: &Value) -> Result<Value> {
        if self.node.genesis.hotstuff && method.starts_with("peer_") {
            bail!("legacy peer methods disabled");
        }
        match method {
            "core_getNetwork" => {
                let mut net = crate::rpc::query(&self.node, method, p)?;
                net["replica"] = json!(pos::public_key(&self.key)?);
                Ok(net)
            }
            "core_sendTransaction" => self.submit(serde_json::from_value(p.clone())?),
            "worker_submitPacket" => {
                let h: dezon_protocol::packet::Commitment = serde_json::from_value(p.clone())?;
                let m = &h.message.meta;
                let policy = self
                    .node
                    .state
                    .registry
                    .lookup("colony_id", &m.colony)?
                    .policy(&m.hive)?;
                h.verify("packet/v1")?;
                h.message.check(&policy)?;
                ensure!(
                    policy.operator == h.key
                        && self
                            .node
                            .genesis
                            .workers
                            .contains(&pos::public_key(&self.key)?),
                    "unauthorized worker or operator"
                );
                Ok(json!(dezon_protocol::Signed::new(
                    &self.key,
                    "worker/v1",
                    hash(&h)?
                )?))
            }
            "peer_locked" => {
                let file = self.path.with_extension("vote");
                if file.try_exists()? {
                    let lock: Lock = serde_json::from_slice(&std::fs::read(file)?)?;
                    if lock.sequence == self.node.state.sequence + 1 {
                        return Ok(serde_json::to_value(lock.proposal)?);
                    }
                }
                Ok(Value::Null)
            }
            "peer_propose" => {
                let txs = if p["transactions"].is_null() {
                    self.pending.values().cloned().collect()
                } else {
                    serde_json::from_value(p["transactions"].clone())?
                };
                let mut c = self
                    .node
                    .prepare(txs, p["round"].as_u64().unwrap_or_default())?;
                ensure!(
                    pos::public_key(&self.key)? == c.header.proposer,
                    "wrong proposer"
                );
                let file = self.path.with_extension("proposal");
                if file.try_exists()? {
                    let old: Checkpoint = serde_json::from_slice(&std::fs::read(&file)?)?;
                    if old.header.sequence == c.header.sequence {
                        return Ok(serde_json::to_value(old)?);
                    }
                }
                c.proposal = pos::sign(&self.key, "proposal/v1", &bytes(&c.header)?)?;
                atomic_write(&file, &c)?;
                Ok(serde_json::to_value(c)?)
            }
            "peer_prevote" | "peer_precommit" => {
                let phase = if method == "peer_prevote" {
                    pos::PREVOTE
                } else {
                    pos::PRECOMMIT
                };
                self.vote(&serde_json::from_value(p.clone())?, phase)
            }
            "peer_commit" => {
                let c: Checkpoint = serde_json::from_value(p.clone())?;
                self.node.commit(c, Some(&self.path))?;
                self.pending
                    .retain(|id, _| !self.node.state.receipts.contains_key(id));
                Ok(json!(self.node.state.sequence))
            }
            "peer_pending" => Ok(serde_json::to_value(
                self.pending.values().collect::<Vec<_>>(),
            )?),
            _ => crate::rpc::query(&self.node, method, p),
        }
    }
}

pub async fn call(url: &str, method: &str, params: &Value) -> Result<Value> {
    ensure!(
        url.starts_with("http://127.0.0.1:") || url.starts_with("https://"),
        "loopback or HTTPS required"
    );
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(4))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let r: Value = client
        .post(format!("{url}/rpc"))
        .json(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    if let Some(err) = r.get("error") {
        bail!("{}", err);
    }
    Ok(r.get("result").context("missing result")?.clone())
}
/// Negotiate the single supported pilot version before requesting any peer data.
pub fn peer_domain(net: &Value) -> Result<dezon_protocol::Domain> {
    let domain: dezon_protocol::Domain = serde_json::from_value(json!({
        "version":net["version"],"network":net["network"],"genesis":net["genesis"]
    }))?;
    ensure!(
        domain.version == 1
            && matches!(
                domain.network.as_str(),
                "local" | "dezon-testnet-1" | "dezon-rehearsal-1"
            ),
        "unsupported peer domain"
    );
    ensure!(
        domain.genesis.len() == 64
            && domain
                .genesis
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid genesis"
    );
    Ok(domain)
}

/// Recover by submitting complete certified checkpoints to a lagging replica for local replay.
pub async fn sync(from: &str, to: &str) -> Result<()> {
    let target = call(from, "core_getNetwork", &json!({})).await?;
    let ours = call(to, "core_getNetwork", &json!({})).await?;
    ensure!(
        peer_domain(&target)? == peer_domain(&ours)?,
        "peer domain mismatch"
    );
    let height = ours["sequence"].as_u64().context("missing local height")?;
    let head = target["sequence"]
        .as_u64()
        .context("missing remote height")?;
    ensure!(height <= head, "refusing backward sync");
    if height == head {
        ensure!(
            target["previous"] == ours["previous"],
            "conflicting checkpoint"
        );
        return Ok(());
    }
    for sequence in ours["sequence"]
        .as_u64()
        .context("height")?
        .checked_add(1)
        .context("height overflow")?
        ..=target["sequence"].as_u64().context("height")?
    {
        let c = call(from, "core_getCheckpoint", &json!({"sequence":sequence})).await?;
        call(to, "peer_commit", &c).await?;
    }
    let after = call(to, "core_getNetwork", &json!({})).await?;
    ensure!(
        after["previous"] == target["previous"] && after["sequence"] == target["sequence"],
        "sync head mismatch"
    );
    Ok(())
}
pub async fn step(peers: &[String], round: u64) -> Result<Value> {
    // A prior attempt may have timed out after some validators persisted a vote.
    // Retry the same subject even if its proposer has since gone offline.
    let mut locked = None;
    let mut previous = None;
    let mut available = Vec::new();
    for peer in peers {
        if let Ok(net) = call(peer, "core_getNetwork", &json!({})).await {
            let identity = (
                peer_domain(&net)?,
                net["sequence"].clone(),
                net["previous"].clone(),
            );
            if let Some(expected) = &previous {
                ensure!(
                    expected == &identity,
                    "peers disagree on network or checkpoint, sync first"
                );
            }
            previous = Some(identity);
            available.push(peer);
            if let Ok(v) = call(peer, "peer_locked", &json!({})).await {
                if !v.is_null() {
                    if let Some(first) = &locked {
                        ensure!(&v == first, "conflicting persisted proposals");
                    }
                    locked = Some(v);
                }
            }
        }
    }
    let mut pending = Map::new();
    for p in &available {
        if let Ok(v) = call(p, "peer_pending", &json!({})).await {
            for tx in serde_json::from_value::<Vec<Tx>>(v)? {
                pending.insert(tx.id()?, tx);
            }
        }
    }
    let payload =
        json!({"transactions":pending.into_values().take(256).collect::<Vec<_>>(),"round":round});
    let mut proposal = locked;
    for p in &available {
        if proposal.is_some() {
            break;
        }
        if let Ok(v) = call(p, "peer_propose", &payload).await {
            proposal = Some(v);
            break;
        }
    }
    let mut c: Checkpoint = serde_json::from_value(proposal.context("no proposer available")?)?;
    c.verify_proposal()?;
    for method in ["peer_prevote", "peer_precommit"] {
        let v = serde_json::to_value(&c)?;
        for p in &available {
            if let Ok(pair) = call(p, method, &v).await {
                let (k, sig): (String, String) = serde_json::from_value(pair)?;
                if method == "peer_prevote" {
                    c.prevotes.insert(k, sig);
                } else {
                    c.precommits.insert(k, sig);
                }
            }
        }
    }
    let v = serde_json::to_value(&c)?;
    let mut applied = 0;
    for p in &available {
        if call(p, "peer_commit", &v).await.is_ok() {
            applied += 1;
        }
    }
    ensure!(applied > 0, "no verified checkpoint committed");
    Ok(json!({"sequence":c.header.sequence,"state_root":c.header.state_root,"replicas":applied}))
}
