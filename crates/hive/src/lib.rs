//! Single active gateway. SQLite commits precede local acknowledgements.
use anyhow::{ensure, Context, Result};
use dezon_protocol::transaction::{Op, Tx};
use dezon_protocol::{bytes, codec, hash, packet::*, policy::*, pos, Secret, Signed};
use rand::RngCore;
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
    Connection, SqliteConnection,
};
use std::path::Path;

pub struct Edge {
    db: SqliteConnection,
    policy: Policy,
    operator: Secret,
    key: Option<Secret>,
}
impl Edge {
    pub async fn open(
        path: &Path,
        policy: Policy,
        operator: Secret,
        key: Option<Secret>,
    ) -> Result<Self> {
        ensure!(
            pos::public_key(&operator)? == policy.operator
                && (policy.mode == AccessMode::Private) == key.is_some(),
            "wrong operator or missing key"
        );
        ensure!(
            key != Some(operator),
            "separate data and operator keys required"
        );
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full);
        let mut db = SqliteConnection::connect_with(&opts).await?;
        sqlx::raw_sql("PRAGMA cache_size=-4096; PRAGMA max_page_count=126000;
 CREATE TABLE IF NOT EXISTS metadata (id INTEGER PRIMARY KEY, scope TEXT NOT NULL, prefix BLOB, counter INTEGER);
 CREATE TABLE IF NOT EXISTS readings (id INTEGER PRIMARY KEY, identity TEXT UNIQUE, receipt TEXT UNIQUE, topic TEXT, created INTEGER, payload BLOB, packet TEXT);
 CREATE INDEX IF NOT EXISTS pending ON readings(packet, topic, id);
 CREATE TABLE IF NOT EXISTS verified_policy (id INTEGER PRIMARY KEY, checked INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS delivery (digest TEXT PRIMARY KEY, signed BLOB NOT NULL, proposed INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS settled (digest TEXT PRIMARY KEY, confirmed INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS packets (digest TEXT PRIMARY KEY, body BLOB NOT NULL,created INTEGER);").execute(&mut db).await?;
        let scope = hash(&(&policy, &key))?;
        let mut prefix = [0; 4];
        rand::rngs::OsRng.fill_bytes(&mut prefix);
        sqlx::query("INSERT OR IGNORE INTO metadata VALUES(1,?,?,0)")
            .bind(&scope)
            .bind(prefix.as_slice())
            .execute(&mut db)
            .await?;
        let stored: String = sqlx::query_scalar("SELECT scope FROM metadata WHERE id=1")
            .fetch_one(&mut db)
            .await?;
        ensure!(
            scope == stored,
            "store binding changed, rotate keys and use a fresh journal"
        );
        Ok(Self {
            db,
            policy,
            operator,
            key,
        })
    }
    /// Limit database pages. The WAL and shared memory are budgeted separately.
    pub async fn limit_database(&mut self, mib: u32) -> Result<()> {
        ensure!(
            (1..=8192).contains(&mib),
            "database limit outside 1..8192 MiB"
        );
        let page: i64 = sqlx::query_scalar("PRAGMA page_size")
            .fetch_one(&mut self.db)
            .await?;
        let pages = i64::from(mib) * 1024 * 1024 / page;
        let actual: i64 = sqlx::query_scalar(&format!("PRAGMA max_page_count={pages}"))
            .fetch_one(&mut self.db)
            .await?;
        ensure!(
            actual == pages,
            "existing journal exceeds configured page budget"
        );
        Ok(())
    }

    /// Local recovery only. Never resume sealing with the nonce counter in a backup.
    pub async fn recover(
        path: &Path,
        p: &Policy,
        operator: &Secret,
        key: Option<Secret>,
        digest: &str,
    ) -> Result<Vec<Signed<Reading>>> {
        ensure!(
            pos::public_key(operator)? == p.operator
                && (p.mode == AccessMode::Private) == key.is_some(),
            "wrong recovery credentials"
        );
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .read_only(true)
            .immutable(true);
        let mut db = SqliteConnection::connect_with(&opts).await?;
        let scope: String = sqlx::query_scalar("SELECT scope FROM metadata WHERE id=1")
            .fetch_one(&mut db)
            .await?;
        ensure!(scope == hash(&(p, &key))?, "archive scope mismatch");
        let body: Vec<u8> = sqlx::query_scalar("SELECT body FROM packets WHERE digest=?")
            .bind(digest)
            .fetch_one(&mut db)
            .await?;
        let packet: Packet = bincode::deserialize(&body)?;
        packet.header.message.check(p)?;
        ensure!(
            packet.header.key == p.operator && packet.header.message.digest == digest,
            "wrong archive packet"
        );
        packet.decode(key.as_ref())
    }

    /// The journal is bound to the entire pinned policy and key in open().
    pub async fn record_policy(&mut self, live: Option<&Policy>, now: u64) -> Result<()> {
        if live == Some(&self.policy) && self.policy.active {
            sqlx::query("INSERT INTO verified_policy VALUES(1,?) ON CONFLICT(id) DO UPDATE SET checked=excluded.checked WHERE checked<>excluded.checked")
                .bind(i64::try_from(now)?).execute(&mut self.db).await?;
        } else {
            sqlx::query("DELETE FROM verified_policy")
                .execute(&mut self.db)
                .await?;
        }
        Ok(())
    }
    pub async fn offline_admission(&mut self, now: u64) -> Result<()> {
        let checked: i64 = sqlx::query_scalar("SELECT checked FROM verified_policy WHERE id=1")
            .fetch_optional(&mut self.db)
            .await?
            .context("no verified offline policy")?;
        let age = now
            .checked_sub(u64::try_from(checked)?)
            .context("clock moved backwards")?;
        ensure!(
            self.policy.active && (self.policy.mode == AccessMode::Public || age < 60),
            "offline policy expired"
        );
        Ok(())
    }

    /// Keep a signed attempt across restarts and lost replies. No keys are stored here.
    pub async fn prepare_delivery(
        &mut self,
        h: &Commitment,
        worker: Signed<String>,
        lease: Option<Lease>,
        height: u64,
    ) -> Result<Tx> {
        h.verify("packet/v1")?;
        h.message.check(&self.policy)?;
        ensure!(h.key == self.policy.operator, "operator mismatch");
        worker.verify("worker/v1")?;
        let id = hash(h)?;
        ensure!(worker.message == id, "wrong packet from worker");
        if let Some(l) = &lease {
            l.verify("stored/v1")?;
            ensure!(
                l.message.packet == id
                    && l.message.bytes == h.message.size
                    && l.message.deadline > height,
                "wrong storage terms"
            );
        }
        let tx = Tx::at(
            &self.policy.domain,
            height,
            0,
            &self.operator,
            Op::SubmitPacket {
                packet: h.clone(),
                worker,
                lease,
            },
        )?;
        sqlx::query("INSERT OR REPLACE INTO delivery(digest,signed) VALUES(?,?)")
            .bind(&h.message.digest)
            .bind(bytes(&tx)?)
            .execute(&mut self.db)
            .await?;
        Ok(tx)
    }
    pub async fn delivery(&mut self, h: &Commitment) -> Result<Option<Tx>> {
        let raw: Option<Vec<u8>> = sqlx::query_scalar("SELECT signed FROM delivery WHERE digest=?")
            .bind(&h.message.digest)
            .fetch_optional(&mut self.db)
            .await?;
        let Some(raw) = raw else { return Ok(None) };
        let tx: Tx = bincode::deserialize(&raw)?;
        tx.authenticate(&self.policy.domain)?;
        let Op::SubmitPacket { packet, .. } = &tx.body.op else {
            anyhow::bail!("unexpected operation")
        };
        ensure!(
            tx.body.signer == self.policy.operator && hash(packet)? == hash(h)?,
            "wrong delivery"
        );
        Ok(Some(tx))
    }
    pub async fn rejected(&mut self, digest: &str) -> Result<()> {
        sqlx::query("DELETE FROM delivery WHERE digest=?")
            .bind(digest)
            .execute(&mut self.db)
            .await?;
        Ok(())
    }
    pub async fn proposed(&mut self, digest: &str) -> Result<()> {
        sqlx::query("UPDATE delivery SET proposed=1 WHERE digest=? AND proposed=0")
            .bind(digest)
            .execute(&mut self.db)
            .await?;
        Ok(())
    }
    pub async fn stage(&mut self, digest: &str) -> Result<String> {
        Ok(sqlx::query_scalar("SELECT CASE WHEN EXISTS(SELECT 1 FROM settled WHERE digest=?) THEN 'finalized' WHEN EXISTS(SELECT 1 FROM delivery WHERE digest=? AND proposed=1) THEN 'proposed' ELSE 'sealed' END")
            .bind(digest).bind(digest).fetch_one(&mut self.db).await?)
    }

    /// Reserve a nonce in its own durable transaction. Skips are allowed, reuse is forbidden.
    async fn reserve(&mut self) -> Result<(u64, [u8; 12])> {
        let (prefix,n):(Vec<u8>,i64)=sqlx::query_as("UPDATE metadata SET counter=counter+1 WHERE id=1 AND counter<9223372036854775807 RETURNING prefix,counter").fetch_one(&mut self.db).await?;
        ensure!(prefix.len() == 4, "bad nonce prefix");
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&prefix);
        nonce[4..].copy_from_slice(&n.to_be_bytes());
        Ok((n as u64, nonce))
    }
    pub async fn ingest(&mut self, req: &Submission, now: u64) -> Result<String> {
        req.check(&self.policy, now)?;
        let r = &req.reading;
        let identity = hash(&(&self.key, &r.key, r.message.sequence))?;
        let receipt = hash(&(&self.key, r))?;
        if let Some(old) =
            sqlx::query_scalar::<_, String>("SELECT receipt FROM readings WHERE identity=?")
                .bind(&identity)
                .fetch_optional(&mut self.db)
                .await?
        {
            ensure!(old == receipt, "conflicting sequence");
            return Ok(old);
        }
        let topic = hash(&(&self.key, &r.message.topic))?;
        let mut payload = bytes(r)?;
        if let Some(k) = self.key {
            let (_, nonce) = self.reserve().await?;
            payload = codec::seal(&k, &nonce, receipt.as_bytes(), &payload)?;
        }
        sqlx::query(
            "INSERT INTO readings(identity,receipt,topic,created,payload) VALUES(?,?,?,?,?)",
        )
        .bind(identity)
        .bind(&receipt)
        .bind(topic)
        .bind(i64::try_from(now)?)
        .bind(payload)
        .execute(&mut self.db)
        .await?;
        Ok(receipt)
    }
    pub async fn status(&mut self, receipt: &str) -> Result<Option<String>> {
        Ok(
            sqlx::query_scalar("SELECT packet FROM readings WHERE receipt=?")
                .bind(receipt)
                .fetch_one(&mut self.db)
                .await?,
        )
    }
    pub async fn seal(&mut self, now: u64, force: bool) -> Result<Option<Packet>> {
        self.seal_due(now, if force { 0 } else { 120 }).await
    }
    pub async fn seal_due(&mut self, now: u64, max_age: u64) -> Result<Option<Packet>> {
        let Some((topic, start)) = sqlx::query_as::<_, (String, i64)>(
            "SELECT topic,created FROM readings WHERE packet IS NULL ORDER BY id LIMIT 1",
        )
        .fetch_optional(&mut self.db)
        .await?
        else {
            return Ok(None);
        };
        let stats:(i64,i64)=sqlx::query_as("SELECT count(*),sum(length(payload)) FROM (SELECT payload FROM readings WHERE packet IS NULL AND topic=? LIMIT 1000)").bind(&topic).fetch_one(&mut self.db).await?;
        if stats.0 < 1000
            && stats.1 < codec::MAX_PACKET as i64
            && now.saturating_sub(start as u64) < max_age
        {
            return Ok(None);
        }
        let rows:Vec<(i64,String,Vec<u8>)>=sqlx::query_as("SELECT id,receipt,payload FROM readings WHERE packet IS NULL AND topic=? ORDER BY id LIMIT 1000").bind(&topic).fetch_all(&mut self.db).await?;
        let mut records = Vec::new();
        let mut size = 0;
        for (_, id, data) in &rows {
            let raw = if let Some(k) = self.key {
                codec::open(&k, id.as_bytes(), data)?
            } else {
                data.clone()
            };
            if size + raw.len() > codec::MAX_PACKET - 64 {
                break;
            }
            let r: Signed<Reading> = bincode::deserialize(&raw)?;
            size += raw.len();
            records.push(r);
        }
        ensure!(!records.is_empty(), "oversize");
        let last = rows[records.len() - 1].0;
        let (seq, nonce) = self.reserve().await?;
        let packet = Packet::pack(
            &self.policy,
            &self.operator,
            seq,
            records,
            now / 5,
            self.key.as_ref().map(|k| (k, nonce)),
        )?;
        let digest = &packet.header.message.digest;
        let mut tx = self.db.begin().await?;
        sqlx::query("INSERT INTO packets VALUES(?,?,?)")
            .bind(digest)
            .bind(bytes(&packet)?)
            .bind(i64::try_from(now)?)
            .execute(&mut *tx)
            .await?;
        let updated = sqlx::query(
            "UPDATE readings SET packet=?,payload=NULL WHERE topic=? AND id<=? AND packet IS NULL",
        )
        .bind(digest)
        .bind(topic)
        .bind(last)
        .execute(&mut *tx)
        .await?;
        ensure!(updated.rows_affected() > 0, "concurrent seal");
        tx.commit().await?;
        Ok(Some(packet))
    }
    /// Return the oldest unconfirmed packet for retry after a crash or a lost response.
    pub async fn outbox(&mut self) -> Result<Option<Packet>> {
        let raw:Option<Vec<u8>>=sqlx::query_scalar("SELECT body FROM packets LEFT JOIN settled USING(digest) WHERE confirmed IS NULL ORDER BY created,packets.rowid LIMIT 1").fetch_optional(&mut self.db).await?;
        let Some(data) = raw else { return Ok(None) };
        let p: Packet = bincode::deserialize(&data)?;
        p.verify()?;
        Ok(Some(p))
    }
    pub async fn oldest(&mut self) -> Result<Option<(String, String)>> {
        self.outbox()
            .await?
            .map(|p| Ok((p.header.message.digest.clone(), hash(&p.header)?)))
            .transpose()
    }
    pub async fn finalized(&mut self, digest: &str, now: u64) -> Result<()> {
        let mut tx = self.db.begin().await?;
        sqlx::query("INSERT OR IGNORE INTO settled VALUES (?,?)")
            .bind(digest)
            .bind(i64::try_from(now)?)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM delivery WHERE digest=?")
            .bind(digest)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.prune(now).await
    }
    pub async fn prune(&mut self, now: u64) -> Result<()> {
        let cutoff = i64::try_from(now.saturating_sub(3 * 86400))?;
        sqlx::query(
            "DELETE FROM packets WHERE digest IN (SELECT digest FROM settled WHERE confirmed<?)",
        )
        .bind(cutoff)
        .execute(&mut self.db)
        .await?;
        Ok(())
    }
    pub async fn fetch(
        &mut self,
        id: &str,
        request: Option<&ReadRequest>,
        now: u64,
    ) -> Result<Packet> {
        authorize_read(&self.policy, id, request, now)?;
        let data: Vec<u8> = sqlx::query_scalar("SELECT body FROM packets WHERE digest=?")
            .bind(id)
            .fetch_optional(&mut self.db)
            .await?
            .context("data unavailable")?;
        let packet: Packet = bincode::deserialize(&data)?;
        packet.verify()?;
        ensure!(
            packet.header.key == self.policy.operator && packet.header.message.digest == id,
            "unexpected packet"
        );
        Ok(packet)
    }
}
pub mod store;
