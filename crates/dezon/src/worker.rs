//! Staked ingestion node. Journals H-signed headers and submits one Colony batch.
use crate::{
    ledger::{Op, Tx},
    peers::call,
};
use anyhow::{ensure, Context, Result};
use axum::{
    extract::{DefaultBodyLimit, State},
    routing::post,
    Json, Router,
};
use dezon_protocol::{
    hash,
    packet::{Commitment, Lease},
    policy::Policy,
    pos,
    transaction::{MAX_BATCH_BYTES, MAX_BATCH_PACKETS},
    Secret, Signed,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
    Connection, SqliteConnection,
};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::sync::Mutex;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Ingest {
    header: Commitment,
    lease: Option<Lease>,
}

struct Worker {
    db: SqliteConnection,
    key: Secret,
    core: String,
}

impl Worker {
    async fn open(path: &Path, key: Secret, core: String) -> Result<Self> {
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full);
        let mut db = SqliteConnection::connect_with(&opts).await?;
        sqlx::raw_sql(
            "CREATE TABLE IF NOT EXISTS inbox (
                id TEXT PRIMARY KEY,
                colony TEXT NOT NULL,
                hive TEXT NOT NULL,
                header BLOB NOT NULL,
                lease BLOB,
                receipt BLOB NOT NULL,
                batch TEXT
            );
            CREATE TABLE IF NOT EXISTS pending (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                tx BLOB NOT NULL
            );",
        )
        .execute(&mut db)
        .await?;
        Ok(Self { db, key, core })
    }

    fn public(&self) -> Result<String> {
        pos::public_key(&self.key)
    }

    async fn ingest(&mut self, req: Ingest) -> Result<Signed<String>> {
        let h = &req.header;
        h.verify("packet/v1")?;
        let id = hash(h)?;
        if let Some(raw) = sqlx::query_scalar::<_, Vec<u8>>("SELECT receipt FROM inbox WHERE id=?")
            .bind(&id)
            .fetch_optional(&mut self.db)
            .await?
        {
            return Ok(bincode::deserialize(&raw)?);
        }
        let policy: Policy = serde_json::from_value(
            call(
                &self.core,
                "colony_getHive",
                &json!({"colony_id":h.message.meta.colony,"hive_id":h.message.meta.hive}),
            )
            .await?,
        )?;
        h.message.check(&policy)?;
        ensure!(h.key == policy.operator, "unauthorized operator");
        if let Some(lease) = &req.lease {
            lease.verify("stored/v1")?;
            ensure!(
                lease.message.packet == id && lease.message.bytes == h.message.size,
                "wrong storage terms"
            );
        }
        let receipt = Signed::new(&self.key, "ingest/v1", id.clone())?;
        sqlx::query("INSERT INTO inbox(id,colony,hive,header,lease,receipt) VALUES(?,?,?,?,?,?)")
            .bind(&id)
            .bind(&h.message.meta.colony)
            .bind(&h.message.meta.hive)
            .bind(bincode::serialize(h)?)
            .bind(req.lease.as_ref().map(bincode::serialize).transpose()?)
            .bind(bincode::serialize(&receipt)?)
            .execute(&mut self.db)
            .await?;
        Ok(receipt)
    }

    async fn drop_finalized(&mut self) -> Result<()> {
        let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM inbox")
            .fetch_all(&mut self.db)
            .await?;
        for id in ids {
            let status = call(&self.core, "core_getDelivery", &json!({"packet":id})).await?;
            if !status["header"].is_null() {
                sqlx::query("DELETE FROM inbox WHERE id=?")
                    .bind(&id)
                    .execute(&mut self.db)
                    .await?;
            }
        }
        Ok(())
    }

    async fn status(&mut self) -> Result<Value> {
        let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM inbox")
            .fetch_one(&mut self.db)
            .await?;
        let pending: Option<Vec<u8>> = sqlx::query_scalar("SELECT tx FROM pending WHERE id=1")
            .fetch_optional(&mut self.db)
            .await?;
        Ok(json!({
            "worker": self.public()?,
            "queued": queued,
            "pending": pending.is_some()
        }))
    }

    async fn flush(&mut self) -> Result<()> {
        self.drop_finalized().await?;
        if let Some(raw) = sqlx::query_scalar::<_, Vec<u8>>("SELECT tx FROM pending WHERE id=1")
            .fetch_optional(&mut self.db)
            .await?
        {
            let tx: Tx = bincode::deserialize(&raw)?;
            self.submit(&tx).await?;
            return Ok(());
        }
        let row: Option<(String, String)> = sqlx::query_as(
            "SELECT colony, hive FROM inbox WHERE batch IS NULL ORDER BY rowid LIMIT 1",
        )
        .fetch_optional(&mut self.db)
        .await?;
        let Some((colony, hive)) = row else {
            return Ok(());
        };
        let rows: Vec<(String, Vec<u8>, Option<Vec<u8>>)> = sqlx::query_as(
            "SELECT id, header, lease FROM inbox WHERE batch IS NULL AND colony=? AND hive=? ORDER BY rowid LIMIT ?",
        )
        .bind(&colony)
        .bind(&hive)
        .bind(MAX_BATCH_PACKETS as i64)
        .fetch_all(&mut self.db)
        .await?;
        let mut packets = Vec::new();
        let mut leases = Vec::new();
        let mut ids = Vec::new();
        for (id, header, lease) in rows {
            packets.push(bincode::deserialize(&header)?);
            leases.push(match lease {
                Some(raw) => Some(bincode::deserialize(&raw)?),
                None => None,
            });
            ids.push(id);
            let net = call(&self.core, "core_getNetwork", &json!({})).await?;
            let balance = call(
                &self.core,
                "core_getBalance",
                &json!({"key": self.public()?}),
            )
            .await?;
            let domain = serde_json::from_value(json!({
                "version": net["version"],
                "network": net["network"],
                "genesis": net["genesis"]
            }))?;
            let op = Op::SubmitBatch {
                colony: colony.clone(),
                packets: packets.clone(),
                leases: leases.clone(),
            };
            let tx = Tx::at(
                &domain,
                net["sequence"].as_u64().context("height")?,
                balance["nonce"].as_u64().context("nonce")?,
                &self.key,
                op,
                None,
            )?;
            if serde_json::to_vec(&tx)?.len() > MAX_BATCH_BYTES {
                packets.pop();
                leases.pop();
                ids.pop();
                break;
            }
        }
        ensure!(!packets.is_empty(), "batch exceeds size cap");
        let net = call(&self.core, "core_getNetwork", &json!({})).await?;
        let balance = call(
            &self.core,
            "core_getBalance",
            &json!({"key": self.public()?}),
        )
        .await?;
        let domain = serde_json::from_value(json!({
            "version": net["version"],
            "network": net["network"],
            "genesis": net["genesis"]
        }))?;
        let tx = Tx::at(
            &domain,
            net["sequence"].as_u64().context("height")?,
            balance["nonce"].as_u64().context("nonce")?,
            &self.key,
            Op::SubmitBatch {
                colony,
                packets,
                leases,
            },
            serde_json::from_value::<Option<dezon_protocol::transaction::Pricing>>(
                call(&self.core, "core_getPricing", &json!({})).await?["pricing"].clone(),
            )?
            .as_ref(),
        )?;
        sqlx::query("INSERT OR REPLACE INTO pending(id,tx) VALUES(1,?)")
            .bind(bincode::serialize(&tx)?)
            .execute(&mut self.db)
            .await?;
        for id in ids {
            sqlx::query("UPDATE inbox SET batch=? WHERE id=?")
                .bind(tx.id()?)
                .bind(id)
                .execute(&mut self.db)
                .await?;
        }
        self.submit(&tx).await
    }

    async fn submit(&mut self, tx: &Tx) -> Result<()> {
        let result = call(&self.core, "core_sendTransaction", &json!(tx)).await?;
        ensure!(result["id"] == tx.id()?, "unexpected transaction response");
        if result["receipt"]["accepted"] == true {
            sqlx::query("DELETE FROM pending WHERE id=1")
                .execute(&mut self.db)
                .await?;
            sqlx::query("DELETE FROM inbox WHERE batch=?")
                .bind(tx.id()?)
                .execute(&mut self.db)
                .await?;
        } else if result["receipt"]["accepted"] == false {
            sqlx::query("DELETE FROM pending WHERE id=1")
                .execute(&mut self.db)
                .await?;
            sqlx::query("UPDATE inbox SET batch=NULL WHERE batch=?")
                .bind(tx.id()?)
                .execute(&mut self.db)
                .await?;
            self.drop_finalized().await?;
        }
        Ok(())
    }
}

type Shared = Arc<Mutex<Worker>>;

async fn dispatch(State(worker): State<Shared>, Json(v): Json<Value>) -> Json<Value> {
    let id = &v["id"];
    let method = v["method"].as_str().unwrap_or_default();
    let result = async {
        ensure!(
            v["jsonrpc"] == "2.0" && !id.is_null() && !method.is_empty(),
            "invalid request"
        );
        let mut w = worker.lock().await;
        match method {
            "worker_submitPacket" => {
                let req = if v["params"].get("header").is_some() {
                    serde_json::from_value(v["params"].clone())?
                } else {
                    Ingest {
                        header: serde_json::from_value(v["params"].clone())?,
                        lease: None,
                    }
                };
                Ok(json!(w.ingest(req).await?))
            }
            "worker_getStatus" => w.status().await,
            _ => anyhow::bail!("method not found"),
        }
    }
    .await;
    Json(match result {
        Ok(value) => json!({"jsonrpc":"2.0","id":id,"result":value}),
        Err(e) => json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":e.to_string()}}),
    })
}

pub async fn serve(key: Secret, db: &Path, core: String, port: u16) -> Result<()> {
    ensure!(
        core.starts_with("http://127.0.0.1:"),
        "loopback Core required"
    );
    let worker = Arc::new(Mutex::new(Worker::open(db, key, core).await?));
    let flusher = worker.clone();
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_millis(250));
        loop {
            timer.tick().await;
            if let Err(e) = flusher.lock().await.flush().await {
                eprintln!("worker batch: {e}");
            }
        }
    });
    let api = Router::new()
        .route("/rpc", post(dispatch))
        .layer(DefaultBodyLimit::max(128 * 1024))
        .with_state(worker);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    axum::serve(listener, api).await?;
    Ok(())
}
