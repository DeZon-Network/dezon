//! Single-validator replica and bounded peer requests. No private keys cross the wire.
use crate::{consensus::*, ledger::*};
use anyhow::{bail, ensure, Context, Result};
use dezon_protocol::{pos, Secret};
use serde_json::{json, Value};
use std::path::PathBuf;

pub struct Replica {
    pub node: Node,
    pub path: PathBuf,
    pub key: Secret,
    pub pending: Map<Tx>,
}
impl Replica {
    pub fn submit(&mut self, tx: Tx) -> Result<Value> {
        tx.authenticate(&self.node.state.domain)?;
        ensure!(
            !crate::hotstuff::names_validator(&tx, &pos::public_key(&self.key)?),
            "evidence names this validator"
        );
        let id = tx.id()?;
        if let Some(r) = self.node.state.receipts.get(&id) {
            return Ok(json!({"id":id,"receipt":r}));
        }
        if self.pending.contains_key(&id) {
            return Ok(json!({"id":id,"status":"pending"}));
        }
        ensure!(
            serde_json::to_vec(&tx)?.len() <= 65536,
            "transaction too large"
        );
        ensure!(self.pending.len() < 256, "queue full");
        self.node.preview(&tx)?;
        self.pending.insert(id.clone(), tx);
        Ok(json!({"id":id,"status":"pending"}))
    }
    pub fn handle(&mut self, method: &str, p: &Value) -> Result<Value> {
        if method.starts_with("peer_") {
            bail!("legacy peer methods disabled");
        }
        match method {
            "core_getNetwork" => {
                let mut net = crate::rpc::query(&self.node, method, p)?;
                net["replica"] = json!(pos::public_key(&self.key)?);
                Ok(net)
            }
            "core_sendTransaction" => self.submit(serde_json::from_value(p.clone())?),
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
