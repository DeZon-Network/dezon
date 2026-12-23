//! Read-only pull transport for an isolated five-seat pilot network.
//! No network request is awaited while the replica is locked.
use crate::{
    consensus::*,
    hotstuff::*,
    ledger::*,
    peers::Replica,
    rpc::{self, Shared, Status},
};
use anyhow::{ensure, Context, Result};
use axum::{
    extract::{Path, State},
    routing::get,
    Json, Router,
};
use dezon_protocol::hash;
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, task::JoinSet};

#[derive(Serialize, Deserialize)]
pub(crate) struct Observation {
    pub(crate) domain: dezon_protocol::Domain,
    pub(crate) decision: Option<Checkpoint>,
    pub(crate) snapshot: Option<Snapshot>,
    pub(crate) pending: Vec<Tx>,
}
type Published = Arc<Mutex<Option<Snapshot>>>;

const LIMIT: usize = 256 * 1024;
fn bounded<'a>(txs: impl Iterator<Item = &'a Tx>) -> Vec<Tx> {
    let mut room = LIMIT;
    txs.take(256)
        .filter(|tx| {
            let len = serde_json::to_vec(tx).map_or(usize::MAX, |v| v.len());
            if len > room {
                return false;
            }
            room -= len;
            true
        })
        .cloned()
        .collect()
}
async fn observe(
    State((shared, published)): State<(Shared, Published)>,
    Path(sequence): Path<u64>,
) -> Json<Observation> {
    let r = shared.lock().expect("replica");
    let history = &r.node.history;
    Json(Observation {
        domain: r.node.state.domain.clone(),
        decision: history
            .get(sequence.saturating_sub(1) as usize)
            .or_else(|| history.last())
            .cloned(),
        snapshot: published.lock().expect("snapshot").clone(),
        pending: bounded(r.pending.values()),
    })
}
async fn fetch(client: reqwest::Client, url: String, height: u64) -> Result<Observation> {
    let mut response = client
        .get(format!("{url}/state/{height}"))
        .send()
        .await?
        .error_for_status()?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            body.len() + chunk.len() <= 2 * 1024 * 1024,
            "oversized peer message"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&body)?)
}
pub(crate) struct Driver {
    pub(crate) journal: Journal,
    started: Instant,
    since: Instant,
}
impl Driver {
    pub(crate) fn load(r: &Replica) -> Result<Self> {
        let now = Instant::now();
        Ok(Self {
            journal: Journal::load(&r.path, &r.node, &r.key)?,
            started: now,
            since: now,
        })
    }

    fn reset(&mut self) {
        self.started = Instant::now();
        self.since = self.started;
    }
    pub(crate) fn tick(
        &mut self,
        r: &mut Replica,
        observations: Vec<Observation>,
    ) -> Result<&'static str> {
        let n = &mut r.node;
        let height = n.state.sequence + 1;
        let mut peers = Vec::new();
        let mut incoming = Vec::new();
        let mut incoming_txs = Map::new();
        let mut candidate = None;
        for o in observations {
            if o.domain != n.state.domain {
                continue;
            }
            if let Some(cp) = o.decision {
                if cp.header.sequence == height
                    && verify_decision(&cp, &n.committee()?).is_ok()
                    && n.evaluate(&cp).is_ok()
                {
                    if let Some(ref other) = candidate {
                        ensure!(&cp.header == other, "conflicting final certificates");
                    }
                    candidate = Some(cp.header.clone());
                    peers.push(cp);
                } else if cp.header.sequence == n.state.sequence
                    && n.history
                        .last()
                        .is_some_and(|last| last.header != cp.header)
                    && cp.finality.is_some()
                {
                    // Only independently verified forks trigger a halt.
                    let mut past = Node::new(n.genesis.clone())?;
                    for old in n.history.iter().take(n.history.len() - 1) {
                        past.commit(old.clone(), None)?;
                    }
                    ensure!(
                        past.commit(cp, None).is_err(),
                        "conflicting final certificates"
                    );
                }
            }
            if let Some(s) = o.snapshot {
                incoming.push(s);
            }
            for tx in o.pending.into_iter().take(256) {
                if let Ok(id) = tx.id() {
                    if !n.state.receipts.contains_key(&id)
                        && !r.pending.contains_key(&id)
                        && tx.authenticate(&n.state.domain).is_ok()
                    {
                        incoming_txs.insert(id, tx);
                    }
                }
            }
        }
        let mut decision = peers.pop();
        if self.journal.height() < height {
            self.journal = Journal::new(n, &r.key)?;
            self.journal.save(&r.path, &r.key)?;
            self.reset();
        }
        if decision.is_none() {
            if self.journal.height() > height {
                return Ok("recovering verified history");
            }
            let before = hash(&self.journal)?;
            let view = self.journal.view();
            let deadline = Duration::from_secs(if view == 0 {
                9
            } else {
                (4 + view.saturating_mul(2).min(16)).min(20)
            });
            if self.journal.snapshot.is_some() && self.since.elapsed() >= deadline {
                self.journal
                    .timeout(n, &r.key, view.checked_add(1).context("view overflow")?)?;
            }
            incoming_txs.extend(r.pending.clone());
            let ready = view > 0 || self.started.elapsed() >= Duration::from_secs(4);
            decision = self.journal.advance(
                n,
                &r.key,
                &incoming,
                bounded(incoming_txs.values()),
                ready,
            )?;
            if before != hash(&self.journal)? {
                self.journal.save(&r.path, &r.key)?;
            }
            if self.journal.view() != view {
                self.since = Instant::now();
            }
        }
        if let Some(cp) = decision {
            n.commit(cp, Some(&r.path))?;
            r.pending.retain(|id, _| !n.state.receipts.contains_key(id));
            if self.journal.height() <= n.state.sequence {
                self.journal = Journal::new(n, &r.key)?;
                self.journal.save(&r.path, &r.key)?;
            }
            self.reset();
            return Ok("verified finality");
        }
        Ok(if self.journal.snapshot.is_none() {
            "outside committee"
        } else if incoming.len() < 3 {
            "waiting for quorum"
        } else if self.journal.view() > 0 {
            "leader change"
        } else {
            "awaiting proposal or votes"
        })
    }
}

pub async fn serve(
    r: Replica,
    listener: TcpListener,
    bind: SocketAddr,
    peers: Vec<String>,
) -> Result<()> {
    ensure!((4..=16).contains(&peers.len()), "configure peer URLs");
    let mut driver = Driver::load(&r)?;
    let status: Status = Arc::new(Mutex::new(driver.journal.status(&r.node, "starting")?));
    let published: Published = Arc::new(Mutex::new(None));
    let shared = Arc::new(Mutex::new(r));
    let routes = Router::new()
        .route("/state/:sequence", get(observe))
        .with_state((shared.clone(), published.clone()));
    let mesh = TcpListener::bind(bind).await?;
    let http = rpc::shared_router(shared.clone(), status.clone());
    let run = async {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(450))
            .build()?;
        loop {
            let height = shared.lock().expect("replica").node.state.sequence + 1;
            let mut calls = JoinSet::new();
            for url in &peers {
                calls.spawn(fetch(client.clone(), url.clone(), height));
            }
            let mut inputs = Vec::new();
            while let Some(reply) = calls.join_next().await {
                if let Ok(Ok(o)) = reply {
                    inputs.push(o);
                }
            }
            {
                let mut r = shared.lock().expect("replica");
                let reason = driver.tick(&mut r, inputs)?;
                *published.lock().expect("snapshot") =
                    if driver.journal.height() == r.node.state.sequence + 1 {
                        driver.journal.snapshot.clone()
                    } else {
                        None
                    };
                *status.lock().expect("status") = driver.journal.status(&r.node, reason)?;
            }
            tokio::time::sleep(Duration::from_millis(160)).await;
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    tokio::select! {
       result=axum::serve(mesh,routes)=>result?,
       result=axum::serve(listener,http)=>result?,
       result=run=>result?,
    }
    Ok(())
}
