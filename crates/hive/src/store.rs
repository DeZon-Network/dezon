//! Paid provider. Staging is durable but unreadable until certified payment.
use anyhow::{ensure, Context, Result};
use dezon_protocol::{bytes, hash, packet::*, policy::Policy, pos, Secret, Signed};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
    Connection, SqliteConnection,
};
use std::path::Path;
pub struct Store {
    db: SqliteConnection,
    key: Secret,
}
impl Store {
    pub async fn open(path: &Path, key: Secret) -> Result<Self> {
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full);
        let mut db = SqliteConnection::connect_with(&opts).await?;
        sqlx::raw_sql("PRAGMA max_page_count=126000; CREATE TABLE IF NOT EXISTS copies (digest TEXT PRIMARY KEY,packet BLOB NOT NULL,deadline INTEGER)").execute(&mut db).await?;
        Ok(Self { db, key })
    }
    pub fn provider(&self) -> Result<String> {
        pos::public_key(&self.key)
    }
    pub fn quote(
        &self,
        p: &Policy,
        h: &Commitment,
        days: u64,
        deadline: u64,
        serial: u64,
    ) -> Result<Signed<Terms>> {
        h.verify("packet/v1")?;
        h.message.check(p)?;
        ensure!(h.key == p.operator, "operator mismatch");
        Signed::new(
            &self.key,
            "quote/v1",
            Terms::new(h, days, deadline, serial)?,
        )
    }
    pub async fn put(
        &mut self,
        p: &Policy,
        packet: &Packet,
        offer: &Signed<Terms>,
        sequence: u64,
    ) -> Result<Lease> {
        offer.verify("quote/v1")?;
        packet.verify()?;
        let t = &offer.message;
        ensure!(
            offer.key == self.provider()?
                && sequence <= t.deadline
                && t.packet == hash(&packet.header)?,
            "wrong or expired quote"
        );
        ensure!(packet.header.key == p.operator, "wrong operator");
        packet.header.message.check(p)?;
        sqlx::query("INSERT INTO copies VALUES(?,?,?) ON CONFLICT(digest) DO UPDATE SET deadline=max(deadline,excluded.deadline)").bind(&packet.header.message.digest).bind(bytes(packet)?).bind(i64::try_from(t.deadline)?).execute(&mut self.db).await?;
        Signed::new(&self.key, "stored/v1", t.clone())
    }
    pub async fn load(
        &mut self,
        p: &Policy,
        id: &str,
        request: Option<&ReadRequest>,
        now: u64,
    ) -> Result<Packet> {
        authorize_read(p, id, request, now)?;
        let raw: Vec<u8> = sqlx::query_scalar("SELECT packet FROM copies WHERE digest=?")
            .bind(id)
            .fetch_optional(&mut self.db)
            .await?
            .context("missing packet")?;
        let pack: Packet = bincode::deserialize(&raw)?;
        pack.verify()?;
        let h = &pack.header.message;
        ensure!(
            h.digest == id
                && h.meta.colony == p.colony
                && h.meta.hive == p.hive
                && h.meta.domain == p.domain,
            "scope mismatch"
        );
        Ok(pack)
    }
}
