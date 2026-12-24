//! Accepted packet vertices are independent siblings. Merge within a Colony and time window.
use crate::{consensus::reduce_tips, ledger::*, storage::DAY};
use anyhow::{ensure, Context, Result};
use dezon_protocol::{dag::Vertex, hash, packet::Commitment};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredPacket {
    pub checkpoint: u64,
    pub header: Commitment,
    pub vertex: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Frame {
    pub colony: String,
    pub window: u64,
    pub packets: Vec<String>,
    pub vertex: String,
    pub index_root: String,
    pub correction: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Charge {
    pub period: u64,
    pub spent: u128,
}

impl State {
    fn charge(&mut self, colony: &str, hive: Option<&str>, fee: u128, cost: u128) -> Result<()> {
        let c = self
            .registry
            .entries
            .get(colony)
            .context("unknown Colony")?;
        let cap = amount(&c.cap)?;
        let limits = hive.and_then(|id| c.limits.get(id).cloned());
        let period = self.sequence / DAY;
        let mut budgets = vec![(colony.to_owned(), cap)];
        if let (Some(id), Some(limit)) = (hive, limits) {
            ensure!(fee <= amount(&limit.per_packet)?, "packet budget");
            budgets.push((format!("{colony}/{id}"), amount(&limit.per_day)?));
        }
        for (scope, maximum) in budgets {
            let budget = self
                .spending
                .entry(scope)
                .or_insert(Charge { period, spent: 0 });
            if budget.period != period {
                *budget = Charge { period, spent: 0 };
            }
            budget.spent = budget
                .spent
                .checked_add(cost)
                .context("spending overflow")?;
            ensure!(budget.spent <= maximum, "spending budget");
        }
        Ok(())
    }

    fn admit(&mut self, colony: &str, h: &Commitment) -> Result<String> {
        let m = &h.message.meta;
        ensure!(m.colony == colony, "mixed Colony batch");
        let policy = self.registry.lookup("colony_id", colony)?.policy(&m.hive)?;
        ensure!(policy.active, "unauthorized H node");
        h.message.check(&policy)?;
        h.verify("packet/v1")?;
        let pk = hash(&(&m.colony, &m.hive, m.version, m.sequence))?;
        let id = hash(h)?;
        ensure!(
            h.key == policy.operator && !self.packet_ids.contains(&pk),
            "duplicate or unsigned packet"
        );
        self.packet_ids.insert(pk);
        self.packets.insert(
            id.clone(),
            StoredPacket {
                checkpoint: self.sequence,
                header: h.clone(),
                vertex: String::new(),
            },
        );
        Ok(id)
    }

    pub(crate) fn paid_batch(
        &mut self,
        tx: &Tx,
        colony: &str,
        packets: &[Commitment],
        leases: &[Option<dezon_protocol::packet::Lease>],
    ) -> Result<String> {
        ensure!(
            !packets.is_empty()
                && packets.len() <= dezon_protocol::transaction::MAX_BATCH_PACKETS
                && (leases.is_empty() || leases.len() == packets.len()),
            "invalid batch"
        );
        let hive = packets[0].message.meta.hive.clone();
        ensure!(
            packets.iter().all(|h| h.message.meta.hive == hive),
            "mixed Hive batch"
        );
        let payer = self
            .registry
            .entries
            .get(colony)
            .context("unknown Colony")?
            .payer
            .clone();
        let mut ids = Vec::new();
        let mut storage = 0u128;
        for (i, h) in packets.iter().enumerate() {
            let id = self.admit(colony, h)?;
            if let Some(Some(lease)) = leases.get(i) {
                storage = storage
                    .checked_add(self.pay_storage(tx, h, lease, &payer)?)
                    .context("storage overflow")?;
            }
            ids.push(id);
        }
        let cost = tx
            .body
            .op
            .fee()
            .checked_add(storage)
            .context("cost overflow")?;
        self.charge(colony, Some(&hive), tx.body.op.fee(), cost)?;
        hash(&ids)
    }

    pub(crate) fn paid_packet(
        &mut self,
        tx: &Tx,
        h: &Commitment,
        lease: Option<&dezon_protocol::packet::Lease>,
    ) -> Result<String> {
        let m = &h.message.meta;
        let policy = self
            .registry
            .lookup("colony_id", &m.colony)?
            .policy(&m.hive)?;
        ensure!(
            policy.active && tx.body.signer == policy.operator,
            "unauthorized H node"
        );
        let id = hash(h)?;
        ensure!(
            self.packets.contains_key(&id) && lease.is_some(),
            "unknown packet"
        );
        let payer = self
            .registry
            .entries
            .get(&m.colony)
            .context("unknown Colony")?
            .payer
            .clone();
        let storage = self.pay_storage(tx, h, lease.context("missing lease")?, &payer)?;
        let cost = tx
            .body
            .op
            .fee()
            .checked_add(storage)
            .context("cost overflow")?;
        self.charge(&m.colony, Some(&m.hive), tx.body.op.fee(), cost)?;
        Ok(id)
    }

    pub fn frame_packets(&mut self, author: &str) -> Result<()> {
        let mut groups = BTreeMap::<(String, u64), Vec<String>>::new();
        for (id, item) in &self.packets {
            if item.checkpoint == self.sequence {
                let m = &item.header.message.meta;
                groups
                    .entry((m.colony.clone(), m.window))
                    .or_default()
                    .push(id.clone());
            }
        }
        for ((cid, window), mut group) in groups {
            group.sort_by_key(|id| {
                let h = &self.packets[id].header.message;
                (&h.meta.hive, &h.meta.index, h.meta.sequence, &h.digest)
            });
            let prior = self
                .frames
                .values()
                .filter(|f| f.colony == cid)
                .map(|f| f.window)
                .max();
            let correction = prior.is_some_and(|w| window <= w);
            let graph = &mut self
                .registry
                .entries
                .get_mut(&cid)
                .context("unknown graph")?
                .graph;
            for batch in group.chunks(10) {
                reduce_tips(graph, author)?;
                let parents: Vec<_> = graph.tips.iter().cloned().collect();
                let mut vertices = Vec::new();
                for id in batch {
                    let item = self.packets.get_mut(id).context("packet")?;
                    let v = Vertex::new(
                        &graph.scope,
                        "packet",
                        parents.clone(),
                        id,
                        &item.header.key,
                        item.header.message.meta.version,
                    )?;
                    item.vertex = v.id();
                    vertices.push(v);
                }
                let ids = graph.apply(vertices)?;
                let index_root = hash(&("frame-index/v1", &cid, window, batch))?;
                let frame = Vertex::new(
                    &graph.scope,
                    if correction { "correction" } else { "frame" },
                    ids,
                    &index_root,
                    author,
                    1,
                )?;
                let vertex = frame.id();
                graph.apply(vec![frame])?;
                self.frames.insert(
                    vertex.clone(),
                    Frame {
                        colony: cid.clone(),
                        window,
                        packets: batch.to_vec(),
                        vertex,
                        index_root,
                        correction,
                    },
                );
            }
        }
        Ok(())
    }
}

use dezon_protocol::dag::{set_proof, set_root, Proof};
impl State {
    fn registry_leaves(&self) -> Result<Vec<String>> {
        self.registry
            .entries
            .iter()
            .map(|(id, c)| hash(&("colony-root/v1", id, c.graph.root())))
            .collect()
    }
    pub fn registry_root(&self) -> Result<String> {
        Ok(set_root(self.registry_leaves()?.iter().map(String::as_str)))
    }
}
/// The verifier obtains registry_root from a separately verified certified header.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FrameProof {
    pub packet: Vertex,
    pub frame: Vertex,
    pub packet_path: Proof,
    pub frame_path: Proof,
    pub colony_root: String,
    pub colony_path: Proof,
}
impl FrameProof {
    pub fn build(s: &State, id: &str) -> Result<Self> {
        let packet = s.packets.get(id).context("unknown packet")?;
        let cid = &packet.header.message.meta.colony;
        let graph = &s.registry.lookup("colony_id", cid)?.graph;
        let frame = s
            .frames
            .values()
            .find(|f| f.colony == *cid && f.packets.iter().any(|k| k == id))
            .context("missing frame")?;
        let colony_root = graph.root();
        let leaf = hash(&("colony-root/v1", cid, &colony_root))?;
        Ok(Self {
            packet: graph.vertices[&packet.vertex].clone(),
            frame: graph.vertices[&frame.vertex].clone(),
            packet_path: graph.proof(&packet.vertex)?,
            frame_path: graph.proof(&frame.vertex)?,
            colony_root,
            colony_path: set_proof(s.registry_leaves()?.iter().map(String::as_str), &leaf)?,
        })
    }
    pub fn verify(&self, id: &str, colony: &str, registry_root: &str) -> Result<()> {
        let pid = self.packet.id();
        ensure!(
            self.packet.kind == "packet"
                && self.packet.payload == id
                && self.packet.scope == self.frame.scope
                && self.frame.parents.contains(&pid)
                && matches!(self.frame.kind.as_str(), "frame" | "correction"),
            "invalid frame membership"
        );
        ensure!(
            self.packet_path.verify(&pid, &self.colony_root)
                && self.frame_path.verify(&self.frame.id(), &self.colony_root),
            "invalid packet proof"
        );
        ensure!(
            self.colony_path.verify(
                &hash(&("colony-root/v1", colony, &self.colony_root))?,
                registry_root
            ),
            "wrong registry root"
        );
        Ok(())
    }
}
