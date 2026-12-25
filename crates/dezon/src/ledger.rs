//! Deterministic state transitions. Tentative writes are private to the checkpoint overlay.
use crate::{frames::*, registry::*, storage::Retention};
use anyhow::{ensure, Context, Result};
use dezon_protocol::{
    dag::Dag,
    generate, hash,
    pos::{self, Committee},
    Domain, Secret,
};

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub use dezon_protocol::transaction::{Body, EvidenceHeader, Op, Tx, MICRO, UNIT};
/// Minimum validator and worker bond.
pub const MIN_BOND: u128 = 10 * UNIT;
/// Unbonding delay: 7 days of 5-second checkpoints.
pub const UNBONDING: u64 = 120_960;
pub const EPOCH: u64 = 10;
pub type Map<T> = BTreeMap<String, T>;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Genesis {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hotstuff: bool,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub transport: Map<String>,
    pub network: String,
    pub balances: Map<String>,
    pub validators: Map<String>,
    pub treasury: BTreeSet<String>,
    pub threshold: usize,
    pub seats: usize,
}
pub fn amount(v: &str) -> Result<u128> {
    let n = v.parse::<u128>()?;
    ensure!(
        n > 0 && n.to_string() == v,
        "expected positive canonical decimal"
    );
    Ok(n)
}
fn sum(it: impl Iterator<Item = u128>) -> Result<u128> {
    it.into_iter()
        .try_fold(0u128, |a, b| a.checked_add(b).context("sum overflow"))
}
impl Genesis {
    pub fn supply(&self) -> Result<u128> {
        sum(self
            .balances
            .values()
            .chain(self.validators.values())
            .map(|x| amount(x))
            .collect::<Result<Vec<_>>>()?
            .into_iter())
    }
    pub fn domain(&self) -> Result<Domain> {
        Domain::new(&self.network, &("fees-2-rules", self))
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.seats >= 3
                && self.seats <= self.validators.len()
                && self.threshold > 0
                && self.threshold <= self.treasury.len(),
            "invalid genesis"
        );
        ensure!(self.hotstuff, "HotStuff required");
        ensure!(
            self.seats == 5 && self.network != "dezon-mainnet-1",
            "HotStuff pilot only"
        );
        ensure!(
            self.transport.len() <= 16
                && self
                    .validators
                    .keys()
                    .all(|k| self.transport.contains_key(k)),
            "QUIC registration missing"
        );
        let mut ids = BTreeSet::new();
        for (pk, id) in &self.transport {
            pos::parse_key(pk)?;
            let peer = id.parse::<libp2p::PeerId>()?;
            ensure!(
                peer.to_string() == *id && ids.insert(peer),
                "duplicate or invalid peer"
            );
        }
        if self.network != "local" {
            ensure!(
                self.seats == 5 && self.threshold == 5 && self.treasury.len() == 7,
                "require five seats and 5/7 treasury"
            );
        }
        for k in self
            .balances
            .keys()
            .chain(self.validators.keys())
            .chain(&self.treasury)
        {
            pos::parse_key(k)?;
        }
        for v in self.validators.values() {
            ensure!(amount(v)? >= MIN_BOND, "insufficient bond");
        }
        self.supply()?;
        self.domain()?;
        Ok(())
    }
}
/// Fresh, valueless fixtures. Production identity cannot be generated here.
pub fn local_fixture(network: &str) -> Result<(Genesis, Vec<Secret>)> {
    ensure!(
        matches!(network, "local" | "dezon-testnet-1" | "dezon-rehearsal-1"),
        "live genesis disabled"
    );
    let keys: Vec<_> = (0..8).map(|_| generate()).collect();
    let p = keys
        .iter()
        .map(pos::public_key)
        .collect::<Result<Vec<_>>>()?;
    let mut g = Genesis {
        hotstuff: true,
        transport: Map::new(),
        network: network.into(),
        balances: p
            .iter()
            .map(|k| (k.clone(), (100 * UNIT).to_string()))
            .collect(),
        validators: p[..5]
            .iter()
            .map(|k| (k.clone(), (20 * UNIT).to_string()))
            .collect(),
        treasury: p[..7].iter().cloned().collect(),
        threshold: 5,
        seats: 5,
    };
    for k in &p {
        g.transport
            .insert(k.clone(), libp2p::PeerId::random().to_string());
    }
    Ok((g, keys))
}

impl dezon_protocol::transaction::AccountView for State {
    fn signing_context(&self, payer: &str) -> (&Domain, u64, u64) {
        (&self.domain, self.sequence, self.nonce(payer))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Stake {
    pub value: u128,
    pub start: u64,
    pub exit: Option<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub sequence: u64,
    pub accepted: bool,
    pub result: String,
    pub fee: String,
    pub vertex: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct State {
    pub frames: Map<Frame>,
    pub packets: Map<StoredPacket>,
    pub leases: Map<Retention>,
    pub spending: Map<Charge>,
    pub packet_ids: BTreeSet<String>,
    pub workers: Map<Stake>,
    pub domain: Domain,
    pub sequence: u64,
    pub balances: Map<u128>,
    pub nonces: Map<u64>,
    pub stakes: Map<Stake>,
    pub receipts: Map<Receipt>,
    pub registry: Registry,
    pub core: Dag,
    pub seed: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub burned: u128,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub released: Map<Released>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub evidence: BTreeSet<String>,
}
fn is_zero(v: &u128) -> bool {
    *v == 0
}
/// A bond that has been paid out and stays slashable for one more unbonding delay.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Released {
    pub value: u128,
    pub until: u64,
}
impl State {
    pub fn new(g: &Genesis) -> Result<Self> {
        g.validate()?;
        let domain = g.domain()?;
        let core = Dag::new(&hash(&(&domain, "core"))?, &domain.genesis);
        let mut s = Self {
            frames: Map::new(),
            packets: Map::new(),
            leases: Map::new(),
            spending: Map::new(),
            packet_ids: BTreeSet::new(),
            workers: Map::new(),
            seed: domain.genesis.clone(),
            domain,
            core,
            sequence: 0,
            balances: Map::new(),
            nonces: Map::new(),
            stakes: Map::new(),
            receipts: Map::new(),
            registry: Registry::default(),
            burned: 0,
            released: Map::new(),
            evidence: BTreeSet::new(),
        };
        for (k, v) in &g.balances {
            s.balances.insert(k.clone(), amount(v)?);
        }
        for (k, v) in &g.validators {
            s.stakes.insert(
                k.clone(),
                Stake {
                    value: amount(v)?,
                    start: 0,
                    exit: None,
                },
            );
        }
        Ok(s)
    }
    pub fn root(&self) -> Result<String> {
        hash(&("state/v1", self))
    }
    pub fn balance(&self, k: &str) -> u128 {
        self.balances.get(k).copied().unwrap_or_default()
    }
    pub fn nonce(&self, k: &str) -> u64 {
        self.nonces.get(k).copied().unwrap_or_default()
    }
    pub fn supply(&self) -> Result<u128> {
        let held = sum(self
            .balances
            .values()
            .copied()
            .chain(self.stakes.values().map(|b| b.value))
            .chain(self.workers.values().map(|b| b.value)))?;
        held.checked_sub(self.burned)
            .context("burn exceeds holdings")
    }
    pub fn active_workers(&self) -> Vec<String> {
        self.workers
            .iter()
            .filter(|(_, b)| b.start <= self.sequence && b.exit.is_none_or(|e| e > self.sequence))
            .map(|(k, _)| k.clone())
            .collect()
    }
    fn worker_active(&self, key: &str) -> bool {
        self.workers
            .get(key)
            .is_some_and(|b| b.start <= self.sequence && b.exit.is_none_or(|e| e > self.sequence))
    }
    pub fn committee(&self, seats: usize) -> Result<Committee> {
        let active = self
            .stakes
            .iter()
            .filter(|(_, b)| b.start <= self.sequence && b.exit.is_none_or(|e| e > self.sequence))
            .map(|(k, b)| (k.clone(), b.value))
            .collect();
        pos::select(&active, self.seed.as_bytes(), seats)
    }
    pub(crate) fn debit(&mut self, k: &str, n: u128) -> Result<()> {
        self.balances.insert(
            k.into(),
            self.balance(k)
                .checked_sub(n)
                .context("insufficient funds")?,
        );
        Ok(())
    }
    pub(crate) fn credit(&mut self, k: &str, n: u128) -> Result<()> {
        self.balances.insert(
            k.into(),
            self.balance(k).checked_add(n).context("credit overflow")?,
        );
        Ok(())
    }
    pub(crate) fn fees(&mut self, n: u128, proposer: &str, worker: Option<&str>) -> Result<()> {
        let share = n / 5;
        // Half of the treasury share, 10% of the fee, is burned.
        let burned = share / 2;
        self.burned = self.burned.checked_add(burned).context("burn overflow")?;
        self.credit("treasury", share - burned)?;
        if burned > 0 {
            self.credit("burned", burned)?;
        }
        let mut rest = n - share;
        if let Some(w) = worker {
            self.credit(w, share)?;
            rest -= share;
        }
        self.credit(proposer, rest)
    }
    pub fn advance(&mut self, sequence: u64, proposer: &str) -> Result<()> {
        ensure!(sequence > self.sequence, "stale height");
        self.sequence = sequence;
        let matured: Vec<_> = self
            .stakes
            .iter()
            .filter(|(_, b)| {
                b.exit
                    .is_some_and(|e| sequence.saturating_sub(e) >= UNBONDING)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in matured {
            let b = self.stakes.remove(&k).context("unknown stake")?;
            let paid = b
                .value
                .checked_sub(Op::Withdraw.fee())
                .context("exit fee")?;
            self.credit(&k, paid)?;
            self.fees(Op::Withdraw.fee(), proposer, None)?;
            self.released.insert(
                k,
                Released {
                    value: paid,
                    until: sequence
                        .checked_add(UNBONDING)
                        .context("release overflow")?,
                },
            );
        }
        let released: Vec<_> = self
            .workers
            .iter()
            .filter(|(_, b)| {
                b.exit
                    .is_some_and(|e| sequence.saturating_sub(e) >= UNBONDING)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in released {
            let bond = self.workers.remove(&k).context("unknown worker")?;
            let paid = bond
                .value
                .checked_sub(Op::ExitWorker.fee())
                .context("exit fee")?;
            self.credit(&k, paid)?;
            self.fees(Op::ExitWorker.fee(), proposer, None)?;
        }
        self.released.retain(|_, bond| bond.until > sequence);
        Ok(())
    }
    pub(crate) fn execute(&mut self, g: &Genesis, tx: &Tx, proposer: &str) -> Result<String> {
        let b = &tx.body;
        let k = &b.signer;
        ensure!(
            b.expiry >= self.sequence && amount(&b.max_fee)? >= b.op.fee(),
            "expired or insufficient fee cap"
        );
        let mut payer = k.as_str();
        if matches!(b.op, Op::MultisigTransfer { .. }) {
            ensure!(
                g.treasury.contains(k)
                    && tx
                        .signatures
                        .keys()
                        .filter(|x| g.treasury.contains(*x))
                        .count()
                        >= g.threshold,
                "treasury threshold"
            );
            payer = "treasury";
        }
        let mut nonce_owner = payer.to_owned();
        let mut w = None;
        if let Op::SubmitBatch { colony, .. } = &b.op {
            ensure!(self.worker_active(k), "inactive W node");
            ensure!(
                serde_json::to_vec(tx)?.len() <= dezon_protocol::transaction::MAX_BATCH_BYTES,
                "batch too large"
            );
            w = Some(k.as_str());
            nonce_owner = k.clone();
            payer = &self
                .registry
                .entries
                .get(colony)
                .context("unknown Colony")?
                .payer;
        } else if let Op::LeasePacket { packet, .. } = &b.op {
            payer = &self
                .registry
                .entries
                .get(&packet.message.meta.colony)
                .context("unknown Colony")?
                .payer;
        }
        let fee_payer = payer.to_owned();
        ensure!(
            b.op.nonce(self.nonce(&nonce_owner)) == b.nonce,
            "incorrect nonce"
        );
        let fee = b.op.fee();
        if !matches!(b.op, Op::Withdraw | Op::ExitWorker) {
            self.debit(&fee_payer, fee)?;
        }
        let next = (self.sequence / EPOCH + 1)
            .checked_mul(EPOCH)
            .context("height overflow")?;
        let mut result = String::from("ok");
        let cosigned = |key: &str| -> Result<()> {
            ensure!(tx.signatures.contains_key(key), "missing consent");
            Ok(())
        };
        match &b.op {
            Op::SubmitBatch {
                colony,
                packets,
                leases,
            } => result = self.paid_batch(tx, colony, packets, leases)?,
            Op::LeasePacket { packet, lease } => {
                result = self.paid_packet(tx, packet, Some(lease))?
            }
            Op::RegisterWorker { amount: v } => {
                let value = amount(v)?;
                ensure!(
                    value >= MIN_BOND && !self.workers.contains_key(k),
                    "invalid worker stake"
                );
                self.debit(k, value)?;
                self.workers.insert(
                    k.clone(),
                    Stake {
                        value,
                        start: next,
                        exit: None,
                    },
                );
            }
            Op::ExitWorker => {
                let bond = self.workers.get_mut(k).context("no worker stake")?;
                ensure!(
                    bond.start <= self.sequence && bond.exit.is_none(),
                    "inactive worker"
                );
                bond.exit = Some(next);
                result = next
                    .checked_add(UNBONDING)
                    .context("unlock overflow")?
                    .to_string();
            }
            Op::Transfer { to, amount: v } | Op::MultisigTransfer { to, amount: v } => {
                if to != "treasury" {
                    pos::parse_key(to)?;
                }
                let n = amount(v)?;
                self.debit(&fee_payer, n)?;
                self.credit(to, n)?;
            }
            Op::Deposit { amount: v } => {
                ensure!(
                    g.transport.is_empty() || g.transport.contains_key(k),
                    "unregistered validator"
                );
                let value = amount(v)?;
                ensure!(
                    value >= MIN_BOND && !self.stakes.contains_key(k),
                    "invalid stake"
                );
                self.debit(k, value)?;
                self.stakes.insert(
                    k.clone(),
                    Stake {
                        value,
                        start: next,
                        exit: None,
                    },
                );
            }
            Op::Withdraw => {
                ensure!(
                    self.stakes
                        .values()
                        .filter(|v| v.exit.is_none() && v.start <= next)
                        .count()
                        > g.seats,
                    "committee floor"
                );
                let stake = self.stakes.get_mut(k).context("no stake")?;
                ensure!(
                    stake.start <= self.sequence && stake.exit.is_none(),
                    "inactive stake"
                );
                stake.exit = Some(next);
                result = next
                    .checked_add(UNBONDING)
                    .context("unlock overflow")?
                    .to_string();
            }
            Op::ReportMisbehavior { .. } => {
                result = self.slash(g, k, &b.op)?;
            }
            Op::RegisterColony(r) => {
                for key in [&r.payer, &r.first.operator, &r.first.owner] {
                    cosigned(key)?;
                }
                result = self.registry.register(&self.domain, k, r, &tx.id()?)?;
            }
            Op::UpdateColony {
                colony,
                version,
                active,
                payer,
                cap,
            } => {
                let c = self
                    .registry
                    .entries
                    .get_mut(colony)
                    .context("unknown Colony")?;
                ensure!(
                    c.owner == *k && c.version == *version,
                    "stale or unauthorized"
                );
                if *payer != c.payer {
                    cosigned(payer)?;
                }
                amount(cap)?;
                c.cap = cap.clone();
                c.payer = payer.clone();
                c.active = *active;
                c.version = c.version.checked_add(1).context("version overflow")?;
            }
            Op::AddHive { colony, hive } => {
                cosigned(&hive.owner)?;
                cosigned(&hive.operator)?;
                self.registry
                    .entries
                    .get_mut(colony)
                    .context("unknown Colony")?
                    .add(&self.domain, k, hive)?;
            }
            Op::UpdateHive {
                colony,
                hive,
                version,
                operator,
                active,
            } => {
                let c = self
                    .registry
                    .entries
                    .get_mut(colony)
                    .context("unknown Colony")?;
                if c.policy(hive)?.operator != *operator {
                    cosigned(operator)?;
                }
                c.update(k, hive, *version, operator, *active)?;
            }
        }
        if !matches!(b.op, Op::Withdraw | Op::ExitWorker) {
            self.fees(fee, proposer, w)?;
        }
        self.nonces.insert(
            nonce_owner,
            b.nonce.checked_add(1).context("nonce overflow")?,
        );
        Ok(result)
    }

    fn slash(&mut self, g: &Genesis, reporter: &str, op: &Op) -> Result<String> {
        let Op::ReportMisbehavior {
            validator,
            phase,
            view,
            first,
            first_signature,
            second,
            second_signature,
        } = op
        else {
            anyhow::bail!("not a misbehavior report");
        };
        let view = *view;
        ensure!(
            first.domain == self.domain && second.domain == self.domain,
            "foreign evidence"
        );
        let left = header_from_evidence(first);
        let right = header_from_evidence(second);
        crate::hotstuff::verify_equivocation(
            validator,
            phase,
            view,
            &left,
            first_signature,
            &right,
            second_signature,
        )?;
        let (a, b) = if (&left.sequence, &left.state_root, &left.payload_root)
            <= (&right.sequence, &right.state_root, &right.payload_root)
        {
            (&left, &right)
        } else {
            (&right, &left)
        };
        let id = dezon_protocol::hash(&(validator, phase, view, a, b))?;
        ensure!(self.evidence.insert(id), "evidence already used");

        let penalty = if let Some(stake) = self.stakes.get_mut(validator) {
            let penalty = stake.value / 20;
            ensure!(penalty > 0, "bond too small to slash");
            stake.value -= penalty;
            penalty
        } else if let Some(claim) = self.released.get(validator).map(|b| b.value) {
            let penalty = claim / 20;
            ensure!(penalty > 0, "bond too small to slash");
            ensure!(
                self.balance(validator) >= penalty,
                "released bond already spent"
            );
            self.debit(validator, penalty)?;
            if let Some(released) = self.released.get_mut(validator) {
                released.value = released.value.saturating_sub(penalty);
            }
            penalty
        } else {
            anyhow::bail!("no slashable bond");
        };

        let reward = penalty / 10;
        let burned = penalty - reward;
        self.credit(reporter, reward)?;
        if burned > 0 {
            self.credit("burned", burned)?;
        }
        self.burned = self.burned.checked_add(burned).context("burn overflow")?;

        if let Some(stake) = self.stakes.get(validator) {
            if stake.value < MIN_BOND && stake.exit.is_none() {
                let next = (self.sequence / EPOCH + 1)
                    .checked_mul(EPOCH)
                    .context("height overflow")?;
                let active = self
                    .stakes
                    .values()
                    .filter(|v| v.exit.is_none() && v.start <= next)
                    .count();
                if active > g.seats {
                    self.stakes.get_mut(validator).context("no stake")?.exit = Some(next);
                }
            }
        }
        if self.released.get(validator).is_some_and(|b| b.value == 0) {
            self.released.remove(validator);
        }
        Ok(penalty.to_string())
    }
}

fn header_from_evidence(h: &EvidenceHeader) -> crate::consensus::Header {
    crate::consensus::Header {
        domain: h.domain.clone(),
        sequence: h.sequence,
        round: h.round,
        previous: h.previous.clone(),
        proposer: h.proposer.clone(),
        committee_root: h.committee_root.clone(),
        graph_root: h.graph_root.clone(),
        registry_root: h.registry_root.clone(),
        state_root: h.state_root.clone(),
        payload_root: h.payload_root.clone(),
        next_committee: h.next_committee.clone(),
    }
}
