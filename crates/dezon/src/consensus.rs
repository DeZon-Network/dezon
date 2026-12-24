//! Recompute every transition before signing or applying a checkpoint.
use crate::ledger::*;
use anyhow::{ensure, Context, Result};
use dezon_protocol::{
    bytes,
    dag::{Dag, Vertex, MAX_VERTICES},
    hash,
    pos::{self, Committee},
    Domain, Secret,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Write,
    path::Path,
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Header {
    pub domain: Domain,
    pub sequence: u64,
    pub round: u64,
    pub previous: String,
    pub proposer: String,
    pub committee_root: String,
    pub graph_root: String,
    pub registry_root: String,
    pub state_root: String,
    pub payload_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_committee: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub header: Header,
    pub transactions: Vec<Tx>,
    pub proposal: String,
    pub prevotes: Map<String>,
    pub precommits: Map<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finality: Option<crate::hotstuff::Ballot>,
}
impl Checkpoint {
    /// Local harness only. A proposer cannot derive votes from the header alone.
    pub fn certify(&mut self, keys: &[Secret]) -> Result<()> {
        let body = bytes(&self.header)?;
        for sk in keys {
            let pk = pos::public_key(sk)?;
            if pk == self.header.proposer {
                self.proposal = pos::sign(sk, "proposal/v1", &body)?;
            }
            self.prevotes
                .insert(pk.clone(), pos::sign(sk, pos::PREVOTE, &body)?);
            self.precommits
                .insert(pk, pos::sign(sk, pos::PRECOMMIT, &body)?);
        }
        Ok(())
    }
    pub fn verify_proposal(&self) -> Result<()> {
        pos::verify(
            &self.header.proposer,
            "proposal/v1",
            &bytes(&self.header)?,
            &self.proposal,
        )
    }
    pub fn verify_prevotes(&self, committee: &Committee) -> Result<()> {
        ensure!(
            self.prevotes.len() > 2 * committee.len() / 3 && self.prevotes.len() <= committee.len(),
            "prevote quorum"
        );
        let subject = bytes(&self.header)?;
        for (k, v) in &self.prevotes {
            ensure!(committee.contains_key(k), "not a validator");
            pos::verify(k, pos::PREVOTE, &subject, v)?;
        }
        Ok(())
    }
}
/// Keep an explicit merge layer when an earlier checkpoint leaves many sibling tips.
pub fn reduce_tips(graph: &mut Dag, author: &str) -> Result<()> {
    while graph.tips.len() > 16 {
        let mut layer = Vec::new();
        for group in graph.tips.iter().cloned().collect::<Vec<_>>().chunks(16) {
            if group.len() > 1 {
                layer.push(Vertex::new(
                    &graph.scope,
                    "merge",
                    group.to_vec(),
                    &hash(&group)?,
                    author,
                    1,
                )?);
            }
        }
        graph.apply(layer)?;
    }
    Ok(())
}
pub struct Node {
    pub genesis: Genesis,
    pub state: State,
    pub history: Vec<Checkpoint>,
}
impl Node {
    pub fn new(genesis: Genesis) -> Result<Self> {
        let state = State::new(&genesis)?;
        Ok(Self {
            genesis,
            state,
            history: vec![],
        })
    }
    pub fn committee(&self) -> Result<Committee> {
        self.state.committee(self.genesis.seats)
    }
    pub fn previous(&self) -> Result<String> {
        match self.history.last() {
            Some(c) => hash(&c.header),
            None => Ok(self.state.domain.genesis.clone()),
        }
    }
    pub fn prepare(&self, txs: Vec<Tx>, round: u64) -> Result<Checkpoint> {
        let (header, _, transactions) = self.compute(txs, round)?;
        Ok(Checkpoint {
            header,
            transactions,
            proposal: String::new(),
            prevotes: Map::new(),
            precommits: Map::new(),
            finality: None,
        })
    }
    /// Admission checks only. Consensus always computes and verifies the complete DAG.
    pub(crate) fn preview(&self, tx: &Tx) -> Result<()> {
        let (mut staged, _, proposer) = self.overlay(0)?;
        staged.execute(&self.genesis, tx, &proposer)?;
        Ok(())
    }
    fn overlay(&self, round: u64) -> Result<(State, String, String)> {
        let sequence = self
            .state
            .sequence
            .checked_add(1)
            .context("checkpoint overflow")?;
        let previous = self.previous()?;
        let committee = self.committee()?;
        let proposer = if self.genesis.hotstuff {
            crate::hotstuff::leader(&committee, &previous, sequence, round)?
        } else {
            pos::proposer(&committee, &bytes(&(&previous, sequence, round))?)?
        };
        let mut s = self.state.clone();
        s.advance(sequence, &proposer)?;
        if sequence.is_multiple_of(EPOCH) {
            s.seed = hash(&("epoch/v1", &previous, sequence))?;
        }
        Ok((s, previous, proposer))
    }
    fn compute(&self, txs: Vec<Tx>, round: u64) -> Result<(Header, State, Vec<Tx>)> {
        ensure!(txs.len() <= MAX_VERTICES, "too many transactions");
        let (mut s, previous, proposer) = self.overlay(round)?;
        let sequence = s.sequence;
        let committee = self.committee()?;
        let mut entries = BTreeMap::new();
        reduce_tips(&mut s.core, &proposer)?;
        let parents: Vec<_> = s.core.tips.iter().cloned().collect();
        for tx in txs {
            tx.authenticate(&s.domain)?;
            let id = tx.id()?;
            ensure!(!s.receipts.contains_key(&id), "already recorded");
            let v = Vertex::new(
                &s.core.scope,
                "transaction",
                parents.clone(),
                &id,
                &tx.body.signer,
                1,
            )?;
            ensure!(
                entries.insert(v.id(), (v, tx)).is_none(),
                "duplicate transaction"
            );
        }
        if entries.is_empty() {
            let v = Vertex::new(
                &s.core.scope,
                "checkpoint",
                parents,
                &previous,
                &proposer,
                1,
            )?;
            s.core.apply(vec![v])?;
        }
        let order = s
            .core
            .apply(entries.values().map(|(v, _)| v.clone()).collect())?;
        let mut ordered = Vec::new();
        let mut vertices = BTreeMap::new();
        for vertex in order {
            let (_, tx) = entries.remove(&vertex).context("missing transaction")?;
            vertices.insert(tx.id()?, vertex);
            ordered.push(tx);
        }
        // Same-signer wallet nonces must execute in order even if the DAG
        // places a later nonce first. Other signers keep their DAG slots.
        let mut slots = BTreeMap::<String, Vec<usize>>::new();
        for (i, tx) in ordered.iter().enumerate() {
            slots.entry(tx.body.signer.clone()).or_default().push(i);
        }
        for indexes in slots.values() {
            let mut group: Vec<_> = indexes.iter().map(|&i| ordered[i].clone()).collect();
            group.sort_by_key(|tx| tx.body.nonce);
            for (slot, tx) in indexes.iter().zip(group) {
                ordered[*slot] = tx;
            }
        }
        for tx in &ordered {
            let mut staged = s.clone();
            let outcome = staged.execute(&self.genesis, tx, &proposer);
            let accepted = outcome.is_ok();
            if accepted {
                s = staged;
            }
            let fee = if accepted && !matches!(tx.body.op, Op::Withdraw) {
                tx.body.op.fee()
            } else {
                0
            };
            let id = tx.id()?;
            s.receipts.insert(
                id.clone(),
                Receipt {
                    sequence,
                    accepted,
                    result: outcome.unwrap_or_else(|e| e.to_string()),
                    fee: fee.to_string(),
                    vertex: vertices.remove(&id).context("missing vertex")?,
                },
            );
        }
        s.frame_packets(&proposer)?;
        ensure!(
            s.supply()? == self.genesis.supply()?,
            "unbalanced checkpoint"
        );
        let header = Header {
            domain: s.domain.clone(),
            sequence,
            round,
            previous,
            proposer,
            committee_root: hash(&committee)?,
            graph_root: s.core.root(),
            registry_root: s.registry_root()?,
            state_root: s.root()?,
            payload_root: hash(&ordered)?,
            next_committee: if self.genesis.hotstuff {
                Some(hash(&s.committee(5)?)?)
            } else {
                None
            },
        };
        Ok((header, s, ordered))
    }
    pub fn evaluate(&self, c: &Checkpoint) -> Result<State> {
        let (expected, state, _) = self.compute(c.transactions.clone(), c.header.round)?;
        ensure!(
            c.header == expected && hash(&c.transactions)? == c.header.payload_root,
            "invalid checkpoint"
        );
        Ok(state)
    }
    pub fn commit(&mut self, c: Checkpoint, path: Option<&Path>) -> Result<()> {
        let committee = self.committee()?;
        if self.genesis.hotstuff {
            crate::hotstuff::verify_decision(&c, &committee)?;
        } else {
            ensure!(c.finality.is_none(), "unexpected HotStuff proof");
            c.verify_proposal()?;
            c.verify_prevotes(&committee)?;
            pos::verify_certificate(&committee, &bytes(&c.header)?, &c.precommits)?;
        }
        let next = self.evaluate(&c)?;
        if let Some(p) = path {
            let mut history: Vec<_> = self.history.iter().collect();
            history.push(&c);
            atomic_write(p, &(&self.state.domain, history))?;
        }
        self.history.push(c);
        self.state = next;
        Ok(())
    }
    pub fn open(g: Genesis, path: &Path) -> Result<Self> {
        let mut node = Self::new(g)?;
        if path.try_exists()? {
            let (domain, history): (Domain, Vec<Checkpoint>) =
                serde_json::from_slice(&fs::read(path)?)?;
            ensure!(domain == node.state.domain, "genesis mismatch");
            for c in history {
                node.commit(c, None)?;
            }
        } else {
            atomic_write(path, &(&node.state.domain, &node.history))?;
        }
        Ok(node)
    }
    pub fn local_step(&mut self, keys: &[Secret], transactions: Vec<Tx>) -> Result<()> {
        ensure!(
            self.state.domain.network != "dezon-mainnet-1",
            "live signing disabled"
        );
        let mut c = self.prepare(transactions, 0)?;
        let committee = self.committee()?;
        let mut voters = Vec::new();
        for sk in keys {
            if committee.contains_key(&pos::public_key(sk)?) {
                voters.push(*sk);
            }
        }
        c.certify(&voters)?;
        self.commit(c, None)
    }
}
pub fn atomic_write(path: &Path, data: &impl Serialize) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut f = File::options().create_new(true).write(true).open(&tmp)?;
    let res = (|| -> Result<()> {
        f.write_all(&serde_json::to_vec(data)?)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(tmp);
    }
    res
}
