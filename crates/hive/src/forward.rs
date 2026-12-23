//! Single-flight delivery. Local SQLite transactions never span a worker or storage request.
use super::*;
use dezon_protocol::{
    pos,
    transaction::{Op, Tx},
};

#[derive(Clone, Debug, Default, clap::Args)]
pub struct Forward {
    /// Maximum batch age in seconds. Lowering it can increase packet fees.
    #[arg(long,default_value_t=120,value_parser=clap::value_parser!(u64).range(1..=120))]
    seal_after: u64,
    /// Enable delivery to a worker. Repeat for failover, in order.
    #[arg(long)]
    worker: Vec<String>,
    /// Optional paid copy. Requires the operator to be the Colony fee payer.
    #[arg(long, requires_all=["worker","provider_key","days"])]
    provider: Option<String>,
    #[arg(long, requires = "provider")]
    provider_key: Option<String>,
    #[arg(long,requires="provider",value_parser=clap::value_parser!(u64).range(1..=90))]
    days: Option<u64>,
}

pub fn loopback(url: &str) -> bool {
    url.strip_prefix("http://127.0.0.1:")
        .and_then(|port| port.parse::<u16>().ok())
        .is_some_and(|p| p > 0)
}

impl Forward {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.worker.len() <= 8
                && self
                    .worker
                    .iter()
                    .chain(&self.provider)
                    .all(|s| loopback(s)),
            "expected loopback endpoints"
        );
        if let Some(key) = &self.provider_key {
            pos::parse_key(key)?;
        }
        Ok(())
    }

    async fn attest(
        &self,
        client: &reqwest::Client,
        packet: &Commitment,
        workers: &Value,
    ) -> Result<Signed<String>> {
        let id = hash(packet)?;
        for url in &self.worker {
            let Ok(v) = rpc(client, url, "worker_submitPacket", json!(packet)).await else {
                continue;
            };
            let Ok(w) = from_value::<Signed<String>>(v) else {
                continue;
            };
            if w.message == id
                && workers
                    .as_array()
                    .is_some_and(|keys| keys.iter().any(|k| k == &w.key))
                && w.verify("worker/v1").is_ok()
            {
                return Ok(w);
            }
        }
        bail!("no authorized worker available")
    }

    async fn upload(
        &self,
        client: &reqwest::Client,
        packet: &Packet,
        height: u64,
    ) -> Result<Option<Lease>> {
        let Some(url) = &self.provider else {
            return Ok(None);
        };
        let deadline = height.checked_add(100).context("checkpoint overflow")?;
        let days = self.days.context("missing lease duration")?;
        let terms = Terms::new(&packet.header, days, deadline, 1)?;
        let quote: Signed<Terms> = from_value(
            rpc(
                client,
                url,
                "store_quote",
                json!({
                    "header":packet.header,"days":days,"deadline":deadline,"serial":1
                }),
            )
            .await?,
        )?;
        quote.verify("quote/v1")?;
        ensure!(
            Some(&quote.key) == self.provider_key.as_ref()
                && hash(&quote.message)? == hash(&terms)?,
            "unexpected quote"
        );
        let receipt: Lease = from_value(
            rpc(
                client,
                url,
                "store_put",
                json!({"packet":packet,"quote":quote}),
            )
            .await?,
        )?;
        receipt.verify("stored/v1")?;
        ensure!(
            quote.key == receipt.key && hash(&receipt.message)? == hash(&terms)?,
            "unexpected provider receipt"
        );
        Ok(Some(receipt))
    }

    fn validate_retry(&self, tx: &Tx) -> Result<()> {
        let Op::SubmitPacket { lease, .. } = &tx.body.op else {
            bail!("unexpected operation")
        };
        ensure!(
            lease.as_ref().map(|l| &l.key) == self.provider_key.as_ref()
                && lease.as_ref().map(|l| l.message.days) == self.days,
            "pending delivery has different storage terms"
        );
        Ok(())
    }
}

pub async fn rpc(
    client: &reqwest::Client,
    url: &str,
    method: &str,
    params: Value,
) -> Result<Value> {
    let resp: Value = client
        .post(format!("{url}/rpc"))
        .json(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    ensure!(
        resp["id"] == 1 && resp["jsonrpc"] == "2.0",
        "unexpected response"
    );
    if let Some(err) = resp.get("error") {
        bail!("{method}: {}", err["message"])
    }
    resp.get("result").cloned().context("missing result")
}

pub async fn tick(state: &Arc<Mutex<Server>>, cfg: &Forward) -> Result<()> {
    let (client, core, policy, packet, mut attempt) = {
        let mut server = state.lock().await;
        let (live, offline) = server.refresh(false).await?;
        let current = !offline && live == server.pinned && live.active;
        let edge = server.edge()?;
        let now = clock()?;
        edge.prune(now).await?;
        if current {
            edge.seal_due(now, cfg.seal_after).await?;
        }
        let Some(packet) = edge.outbox().await? else {
            return Ok(());
        };
        let attempt = edge.delivery(&packet.header).await?;
        (
            server.client.clone(),
            server.core.clone(),
            live,
            packet,
            attempt,
        )
    };
    let h = &packet.header;
    let id = hash(h)?;
    let digest = &h.message.digest;
    let status = rpc(&client, &core, "core_getDelivery", json!({"packet":id})).await?;
    let domain: dezon_protocol::Domain = from_value(status["domain"].clone())?;
    ensure!(domain == policy.domain, "network changed");
    if !status["header"].is_null() {
        let confirmed: Commitment = from_value(status["header"].clone())?;
        ensure!(hash(&confirmed)? == id, "wrong confirmation");
        return state.lock().await.edge()?.finalized(digest, clock()?).await;
    }
    if cfg.worker.is_empty() {
        return Ok(());
    }
    h.message.check(&policy)?;
    ensure!(policy.operator == h.key, "stale gateway operator");
    let height = status["sequence"].as_u64().context("missing height")?;
    if attempt.as_ref().is_some_and(|t| t.body.expiry <= height) {
        attempt = None;
    }
    let tx = match attempt {
        Some(tx) => {
            cfg.validate_retry(&tx)?;
            tx
        }
        None => {
            let worker = cfg.attest(&client, h, &status["workers"]).await?;
            let lease = cfg.upload(&client, &packet, height).await?;
            let mut s = state.lock().await;
            let (live, _) = s.refresh(false).await?;
            ensure!(
                live == policy && live == s.pinned && live.active,
                "stale policy"
            );
            s.edge()?.prepare_delivery(h, worker, lease, height).await?
        }
    };
    let result = rpc(&client, &core, "core_sendTransaction", json!(tx)).await?;
    ensure!(result["id"] == tx.id()?, "unexpected transaction response");
    if result["receipt"]["accepted"] == false {
        state.lock().await.edge()?.rejected(digest).await?;
        bail!("transaction rejected, retain packet for next attempt")
    }
    ensure!(
        result["status"] == "pending" || result["receipt"]["accepted"] == true,
        "missing transaction status"
    );
    state.lock().await.edge()?.proposed(digest).await
}
