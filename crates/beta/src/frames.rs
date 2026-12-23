//! Accepted packet vertices are independent siblings. Merge within a Colony and time window.
use crate::{
    consensus::reduce_tips,
    ledger::*,
    storage::{Lease, DAY},
};
use anyhow::{ensure, Context, Result};
use dezon_protocol::{dag::Vertex, hash, packet::Commitment, Signed};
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
    pub(crate) fn paid_packet(
        &mut self,
        tx: &Tx,
        h: &Commitment,
        worker: Option<&Signed<String>>,
        lease: Option<&Lease>,
    ) -> Result<String> {
        let m = &h.message.meta;
        let c = self
            .registry
            .entries
            .get(&m.colony)
            .context("unknown Colony")?;
        let policy = c.policy(&m.hive)?;
        ensure!(
            policy.active && tx.body.signer == policy.operator,
            "unauthorized H node"
        );
        let payer = c.payer.clone();
        let cap = amount(&c.cap)?;
        let limits = c.limits.get(&m.hive).cloned();
        let pk = hash(&(&m.colony, &m.hive, m.version, m.sequence))?;
        let id = hash(h)?;
        if let Some(w) = worker {
            h.message.check(&policy)?;
            h.verify("packet/v1")?;
            ensure!(
                h.key == policy.operator && !self.packet_ids.contains(&pk),
                "duplicate or unsigned packet"
            );
            w.verify("worker/v1")?;
            ensure!(w.message == id, "wrong W packet");
            self.packet_ids.insert(pk);
            self.packets.insert(
                id.clone(),
                StoredPacket {
                    checkpoint: self.sequence,
                    header: h.clone(),
                    vertex: String::new(),
                },
            );
        } else {
            ensure!(
                self.packets.contains_key(&id) && lease.is_some(),
                "unknown packet"
            );
        }
        let storage = match lease {
            Some(l) => self.pay_storage(tx, h, l, &payer)?,
            None => 0,
        };
        let cost = tx
            .body
            .op
            .fee()
            .checked_add(storage)
            .context("cost overflow")?;
        let period = self.sequence / DAY;
        let mut budgets = vec![(m.colony.clone(), cap)];
        if let Some(limit) = limits {
            ensure!(cost <= amount(&limit.per_packet)?, "packet budget");
            budgets.push((format!("{}/{}", m.colony, m.hive), amount(&limit.per_day)?));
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
