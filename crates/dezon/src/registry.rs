//! Registry transitions are applied only in an uncommitted checkpoint overlay.
use anyhow::{bail, ensure, Context, Result};
use dezon_protocol::{
    dag::Dag,
    hash,
    policy::{AccessMode, Policy},
    pos, Domain,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use dezon_protocol::transaction::{HiveSpec, Limits, Registration};
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Colony {
    pub id: String,
    pub registration_tx_hash: String,
    pub owner: String,
    pub payer: String,
    pub cap: String,
    pub mode: AccessMode,
    pub active: bool,
    pub version: u64,
    pub hives: BTreeMap<String, Policy>,
    pub limits: BTreeMap<String, Limits>,
    pub graph: Dag,
}
#[derive(Default, Clone, Debug, Serialize, Deserialize)]
pub struct Registry {
    pub entries: BTreeMap<String, Colony>,
    genesis: BTreeMap<String, String>,
    registration: BTreeMap<String, String>,
}
impl Registry {
    pub fn register(
        &mut self,
        domain: &Domain,
        owner: &str,
        r: &Registration,
        tx: &str,
    ) -> Result<String> {
        pos::parse_key(owner)?;
        pos::parse_key(&r.payer)?;
        ensure!(
            crate::ledger::amount(&r.cap)? > 0
                && r.salt.len() == 64
                && hex::encode(hex::decode(&r.salt)?) == r.salt,
            "invalid cap or salt"
        );
        let id = hash(&("dezon/colony/v1", domain, owner, &r.salt))?;
        ensure!(
            !self.entries.contains_key(&id)
                && !self.registration.contains_key(tx)
                && id != "0".repeat(64),
            "duplicate Colony"
        );
        let graph = Dag::new(&hash(&(domain, &id))?, &hash(&(owner, r))?);
        let mut c = Colony {
            id: id.clone(),
            registration_tx_hash: tx.into(),
            owner: owner.into(),
            payer: r.payer.clone(),
            cap: r.cap.clone(),
            mode: r.mode,
            active: true,
            version: 1,
            hives: BTreeMap::new(),
            limits: BTreeMap::new(),
            graph,
        };
        c.add(domain, owner, &r.first)?;
        self.genesis.insert(c.graph.genesis.clone(), id.clone());
        self.registration.insert(tx.into(), id.clone());
        self.entries.insert(id.clone(), c);
        Ok(id)
    }
    pub fn lookup(&self, by: &str, value: &str) -> Result<&Colony> {
        let id = match by {
            "colony_id" => value,
            "genesis_hash" => self.genesis.get(value).context("unknown genesis")?,
            "registration_tx_hash" => self
                .registration
                .get(value)
                .context("unknown registration")?,
            _ => bail!("unsupported lookup"),
        };
        self.entries.get(id).context("unknown Colony")
    }
    pub fn owned(&self, owner: &str) -> Vec<&str> {
        self.entries
            .values()
            .filter(|c| c.owner == owner)
            .map(|c| c.id.as_str())
            .collect()
    }
}
impl Colony {
    pub fn add(&mut self, domain: &Domain, owner: &str, h: &HiveSpec) -> Result<()> {
        ensure!(
            self.owner == owner && self.active && !self.hives.contains_key(&h.id),
            "unauthorized or duplicate Hive"
        );
        ensure!(
            (1..=64).contains(&h.id.len())
                && h.id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "invalid Hive ID"
        );
        pos::parse_key(&h.owner)?;
        pos::parse_key(&h.operator)?;
        if let Some(limits) = &h.limits {
            let per_day = crate::ledger::amount(&limits.per_day)?;
            ensure!(
                crate::ledger::amount(&limits.per_packet)? <= per_day
                    && per_day <= crate::ledger::amount(&self.cap)?,
                "invalid Hive limits"
            );
            self.limits.insert(h.id.clone(), limits.clone());
        }
        self.hives.insert(
            h.id.clone(),
            Policy {
                owner: h.owner.clone(),
                domain: domain.clone(),
                colony: self.id.clone(),
                hive: h.id.clone(),
                operator: h.operator.clone(),
                version: 1,
                active: true,
                mode: self.mode,
            },
        );
        Ok(())
    }
    pub fn update(
        &mut self,
        owner: &str,
        id: &str,
        version: u64,
        key: &str,
        active: bool,
    ) -> Result<()> {
        let h = self.hives.get_mut(id).context("unknown Hive")?;
        ensure!(
            owner == h.owner && h.version == version && self.active,
            "stale or unauthorized"
        );
        pos::parse_key(key)?;
        h.version = h.version.checked_add(1).context("version overflow")?;
        h.operator = key.into();
        h.active = active;
        Ok(())
    }
    pub fn policy(&self, id: &str) -> Result<Policy> {
        let mut h = self.hives.get(id).context("unknown Hive")?.clone();
        h.active &= self.active;
        Ok(h)
    }
}
