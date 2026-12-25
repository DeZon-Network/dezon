//! One Basic HotStuff decision per height. A view change preserves the original
//! header, including the author used by ledger execution and the graph.
use crate::{consensus::*, ledger::*};
use anyhow::{ensure, Context, Result};
use dezon_protocol::{
    bytes, hash,
    pos::{self, Committee},
    Secret,
};
use serde::{Deserialize, Serialize};

pub const PROPOSE: &str = "hotstuff/proposal/v1";
pub const PHASES: [&str; 3] = [
    "hotstuff/prepare/v1",
    "hotstuff/precommit/v1",
    "hotstuff/commit/v1",
];
const QUORUM: usize = 4;
type Votes = Map<String>;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ballot {
    pub view: u64,
    pub votes: [Votes; 3],
}

pub fn leader(c: &Committee, previous: &str, height: u64, view: u64) -> Result<String> {
    ensure!(c.len() == 5, "five seats required");
    let mut pool = c.clone();
    for slot in 0..=view % 5 {
        let id = pos::proposer(
            &pool,
            &bytes(&("hotstuff/rotation/v1", previous, height, view / 5, slot))?,
        )?;
        if slot == view % 5 {
            return Ok(id);
        }
        pool.remove(&id);
    }
    anyhow::bail!("empty rotation")
}

pub(crate) fn subject(h: &Header, view: u64) -> Result<Vec<u8>> {
    ensure!(
        h.sequence > 0 && h.round <= view && h.next_committee.is_some(),
        "invalid HotStuff subject"
    );
    bytes(&((h.sequence - 1) / EPOCH, view, h))
}
pub fn endorse(key: &Secret, h: &Header, view: u64, purpose: &str) -> Result<String> {
    pos::sign(key, purpose, &subject(h, view)?)
}

/// Two different headers, same phase, epoch, height and view, both signed by `validator`.
pub fn verify_equivocation(
    validator: &str,
    phase: &str,
    view: u64,
    first: &Header,
    first_signature: &str,
    second: &Header,
    second_signature: &str,
) -> Result<()> {
    ensure!(PHASES.contains(&phase), "unknown vote phase");
    ensure!(first != second, "headers are identical");
    ensure!(
        first.sequence == second.sequence
            && (first.sequence.saturating_sub(1)) / EPOCH
                == (second.sequence.saturating_sub(1)) / EPOCH,
        "evidence height or epoch mismatch"
    );
    pos::verify(validator, phase, &subject(first, view)?, first_signature)?;
    pos::verify(validator, phase, &subject(second, view)?, second_signature)?;
    Ok(())
}

/// True when a report names `validator`.
pub fn names_validator(tx: &Tx, validator: &str) -> bool {
    matches!(
        &tx.body.op,
        Op::ReportMisbehavior { validator: accused, .. } if accused == validator
    )
}

fn quorum(c: &Committee, v: &Votes, phase: &str, msg: &[u8]) -> Result<()> {
    ensure!((QUORUM..=5).contains(&v.len()), "missing quorum");
    for (id, sig) in v {
        ensure!(c.contains_key(id), "ineligible seat");
        pos::verify(id, phase, msg, sig)?;
    }
    Ok(())
}

pub fn verify_decision(cp: &Checkpoint, c: &Committee) -> Result<()> {
    ensure!(
        cp.prevotes.is_empty() && cp.precommits.is_empty(),
        "mixed protocols"
    );
    let b = cp.finality.as_ref().context("missing commit certificate")?;
    verify_header(&cp.header, &cp.proposal, b, c)
}
fn verify_header(h: &Header, sig: &str, b: &Ballot, c: &Committee) -> Result<()> {
    ensure!(
        hash(c)? == h.committee_root && h.proposer == leader(c, &h.previous, h.sequence, h.round)?,
        "wrong committee or author"
    );
    let msg = subject(h, b.view)?;
    pos::verify(
        &leader(c, &h.previous, h.sequence, b.view)?,
        PROPOSE,
        &msg,
        sig,
    )?;
    for (votes, phase) in b.votes.iter().zip(PHASES) {
        quorum(c, votes, phase, &msg)?;
    }
    Ok(())
}

const NEW_VIEW: &str = "hotstuff/new-view/v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Prepared {
    header: Header,
    view: u64,
    votes: Votes,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Report {
    key: String,
    view: u64,
    high: Option<Prepared>,
    signature: String,
}
impl Report {
    fn message(&self, n: &Node) -> Result<Vec<u8>> {
        bytes(&(
            &n.state.domain,
            n.state.sequence / EPOCH,
            n.state.sequence + 1,
            n.previous()?,
            hash(&n.committee()?)?,
            self.view,
            &self.high,
        ))
    }
    fn check(&self, n: &Node, c: &Committee) -> Result<()> {
        ensure!(c.contains_key(&self.key), "invalid reporter");
        pos::verify(&self.key, NEW_VIEW, &self.message(n)?, &self.signature)?;
        if let Some(q) = &self.high {
            let h = &q.header;
            ensure!(
                q.view < self.view
                    && h.domain == n.state.domain
                    && h.sequence == n.state.sequence + 1
                    && h.previous == n.previous()?
                    && h.committee_root == hash(c)?,
                "invalid high certificate"
            );
            quorum(c, &q.votes, PHASES[0], &subject(h, q.view)?)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Proposal {
    value: Checkpoint,
    reports: Vec<Report>,
    ballot: Ballot,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    report: Report,
    carried: Option<Checkpoint>,
    proposal: Option<Proposal>,
}

impl Snapshot {
    pub(crate) fn verify_sender(&self, n: &Node, pk: &str) -> Result<()> {
        ensure!(self.report.key == pk, "identity mismatch");
        self.report.check(n, &n.committee()?)
    }
    pub(crate) fn progress(&self) -> (u64, usize) {
        (
            self.report.view,
            self.proposal.as_ref().map_or(0, |p| {
                1 + p.ballot.votes.iter().map(|v| v.len()).sum::<usize>()
            }),
        )
    }
}
fn strongest(reports: &[Report]) -> Option<&Prepared> {
    reports
        .iter()
        .filter_map(|r| r.high.as_ref())
        .max_by_key(|q| q.view)
}
fn bare(value: &Checkpoint) -> bool {
    value.prevotes.is_empty() && value.precommits.is_empty() && value.finality.is_none()
}
impl Proposal {
    fn check(&self, n: &Node, c: &Committee, view: u64, lock: &Option<Prepared>) -> Result<()> {
        let h = &self.value.header;
        ensure!(
            self.ballot.view == view
                && bare(&self.value)
                && (QUORUM..=5).contains(&self.reports.len()),
            "invalid proposal"
        );
        let mut seen = std::collections::BTreeSet::new();
        for r in &self.reports {
            ensure!(r.view == view && seen.insert(&r.key), "wrong report quorum");
            r.check(n, c)?;
        }
        let high = strongest(&self.reports);
        if let Some(q) = high {
            ensure!(&q.header == h, "lost high value");
        } else {
            ensure!(h.round == view, "unjustified old value");
        }
        if let Some(l) = lock {
            ensure!(
                &l.header == h || high.is_some_and(|q| q.view > l.view),
                "locked on a different value"
            );
        }
        pos::verify(
            &leader(c, &h.previous, h.sequence, view)?,
            PROPOSE,
            &subject(h, view)?,
            &self.value.proposal,
        )?;
        n.evaluate(&self.value)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Journal {
    key: String,
    domain: dezon_protocol::Domain,
    height: u64,
    previous: String,
    high: Option<Prepared>,
    lock: Option<Prepared>,
    pub snapshot: Option<Snapshot>,
}
impl Journal {
    pub fn new(n: &Node, sk: &Secret) -> Result<Self> {
        ensure!(n.genesis.hotstuff, "wrong engine");
        let mut j = Self {
            key: pos::public_key(sk)?,
            domain: n.state.domain.clone(),
            height: n.state.sequence + 1,
            previous: n.previous()?,
            high: None,
            lock: None,
            snapshot: None,
        };
        if n.committee()?.contains_key(&j.key) {
            j.timeout(n, sk, 0)?;
        }
        Ok(j)
    }
    pub fn view(&self) -> u64 {
        self.snapshot.as_ref().map_or(0, |s| s.report.view)
    }
    pub fn locked(&self) -> bool {
        self.lock.is_some()
    }
    fn matches(&self, n: &Node, sk: &Secret) -> Result<()> {
        ensure!(
            self.domain == n.state.domain
                && self.key == pos::public_key(sk)?
                && self.height == n.state.sequence + 1
                && self.previous == n.previous()?,
            "stale signing state"
        );
        Ok(())
    }
    pub fn timeout(&mut self, n: &Node, sk: &Secret, view: u64) -> Result<()> {
        self.matches(n, sk)?;
        ensure!(
            self.snapshot.is_none() || view > self.view(),
            "view regression"
        );
        let mut report = Report {
            key: self.key.clone(),
            view,
            high: self.high.clone(),
            signature: String::new(),
        };
        report.signature = pos::sign(sk, NEW_VIEW, &report.message(n)?)?;
        let carried = if let Some(q) = &self.high {
            let s = self.snapshot.as_ref().context("missing previous report")?;
            let cp = s
                .proposal
                .as_ref()
                .map(|p| &p.value)
                .filter(|v| v.header == q.header)
                .or(s.carried.as_ref().filter(|v| v.header == q.header))
                .context("missing prepared data")?;
            Some(cp.clone())
        } else {
            None
        };
        self.snapshot = Some(Snapshot {
            report,
            carried,
            proposal: None,
        });
        Ok(())
    }

    // All messages are candidates. A single remote cannot choose our view, lock or votes.
    pub fn advance(
        &mut self,
        n: &Node,
        sk: &Secret,
        peers: &[Snapshot],
        txs: Vec<Tx>,
        ready: bool,
    ) -> Result<Option<Checkpoint>> {
        self.matches(n, sk)?;
        let c = n.committee()?;
        if !c.contains_key(&self.key) {
            return Ok(None);
        }
        let view = self.view();
        let mut future = Map::new();
        for r in peers.iter().map(|s| &s.report) {
            if r.view > view && r.check(n, &c).is_ok() {
                future.insert(r.key.clone(), r.view);
            }
        }
        if future.len() >= 2 {
            let mut views = future.into_values().collect::<Vec<_>>();
            views.sort_unstable();
            self.timeout(n, sk, views[views.len() - 2])?;
            return Ok(None);
        }
        let local = self.snapshot.as_mut().context("no signing journal")?;
        let elected = leader(&c, &self.previous, self.height, view)?;
        if local.proposal.is_none() && elected == self.key && ready {
            let mut reports = Map::from([(self.key.clone(), local.report.clone())]);
            let mut values = Vec::new();
            for s in std::iter::once(&*local).chain(peers) {
                let r = &s.report;
                if r.view != view || r.check(n, &c).is_err() {
                    continue;
                }
                if let Some(q) = &r.high {
                    let Some(value) = s.carried.as_ref() else {
                        continue;
                    };
                    if !bare(value) || value.header != q.header || n.evaluate(value).is_err() {
                        continue;
                    }
                    values.push(value);
                }
                reports.insert(r.key.clone(), r.clone());
            }
            if reports.len() >= QUORUM {
                let reports = reports.into_values().collect::<Vec<_>>();
                let mut value = if let Some(q) = strongest(&reports) {
                    (*values
                        .into_iter()
                        .find(|v| v.header == q.header)
                        .context("unavailable high value")?)
                    .clone()
                } else {
                    n.prepare(
                        txs.into_iter()
                            .filter(|tx| !names_validator(tx, &self.key))
                            .collect(),
                        view,
                    )?
                };
                value.proposal = endorse(sk, &value.header, view, PROPOSE)?;
                let p = Proposal {
                    value,
                    reports,
                    ballot: Ballot {
                        view,
                        ..Default::default()
                    },
                };
                p.check(n, &c, view, &self.lock)?;
                local.proposal = Some(p);
            }
        }
        if local.proposal.is_none() && elected != self.key {
            for p in peers.iter().filter_map(|s| s.proposal.as_ref()) {
                if p.check(n, &c, view, &self.lock).is_ok() {
                    let mut verified = p.clone();
                    verified.ballot.votes = Default::default();
                    local.proposal = Some(verified);
                    break;
                }
            }
        }
        let Some(p) = local.proposal.as_mut() else {
            return Ok(None);
        };
        // The new leader may have taught us a stronger prepare certificate.
        // Retain it even if this view times out before a fresh quorum forms.
        if let Some(q) = strongest(&p.reports) {
            if self.high.as_ref().is_none_or(|old| old.view < q.view) {
                self.high = Some(q.clone());
            }
        }
        ensure!(
            !p.value
                .transactions
                .iter()
                .any(|tx| names_validator(tx, &self.key)),
            "evidence names this validator"
        );
        let h = &p.value.header;
        let msg = subject(h, view)?;
        for (i, phase) in PHASES.iter().enumerate() {
            let votes = &mut p.ballot.votes[i];
            if !votes.contains_key(&self.key) {
                votes.insert(self.key.clone(), pos::sign(sk, phase, &msg)?);
            }
            for other in peers.iter().filter_map(|s| s.proposal.as_ref()) {
                if other.ballot.view != view || other.value.header != *h {
                    continue;
                }
                for (key, sig) in &other.ballot.votes[i] {
                    if !votes.contains_key(key)
                        && c.contains_key(key)
                        && pos::verify(key, phase, &msg, sig).is_ok()
                    {
                        votes.insert(key.clone(), sig.clone());
                    }
                }
            }
            if votes.len() < QUORUM {
                return Ok(None);
            }
            let qc = Prepared {
                header: h.clone(),
                view,
                votes: votes.clone(),
            };
            match i {
                0 => self.high = Some(qc),
                1 => self.lock = Some(qc),
                _ => {}
            }
        }
        let mut cp = p.value.clone();
        cp.finality = Some(p.ballot.clone());
        Ok(Some(cp))
    }
}

use dezon_protocol::Signed;
use std::{fs, path::Path};

const SEAL: &str = "hotstuff/journal/v1";
type Sealed = Signed<(String, Journal)>;

impl Journal {
    pub fn install(&self, path: &Path, sk: &Secret) -> Result<()> {
        ensure!(
            !path.with_extension("fence").try_exists()?
                && !path.with_extension("hs").try_exists()?
                && !path.try_exists()?,
            "refuse to overwrite signer history"
        );
        atomic_write(&path.with_extension("fence"), &"initial")?;
        self.save(path, sk)
    }

    // The fence names the last state permitted on the wire. A crash between
    // writes may leave exactly one sealed successor whose parent is that fence.
    pub fn save(&self, path: &Path, sk: &Secret) -> Result<()> {
        let fence = path.with_extension("fence");
        let parent: String = serde_json::from_slice(&fs::read(&fence)?)?;
        let sealed = Signed::new(sk, SEAL, (parent, self.clone()))?;
        atomic_write(&path.with_extension("hs"), &sealed)?;
        atomic_write(&fence, &hash(&sealed)?)
    }
    pub fn load(path: &Path, n: &Node, sk: &Secret) -> Result<Self> {
        let sealed: Sealed = serde_json::from_slice(
            &fs::read(path.with_extension("hs")).context("missing signing history")?,
        )?;
        sealed.verify(SEAL)?;
        let fence = path.with_extension("fence");
        let anchor: String = serde_json::from_slice(&fs::read(&fence)?)?;
        let digest = hash(&sealed)?;
        let (parent, j) = sealed.message;
        ensure!(
            sealed.key == pos::public_key(sk)? && sealed.key == j.key && j.domain == n.state.domain,
            "wrong journal"
        );
        if anchor != digest {
            ensure!(anchor == parent, "signing state rollback");
            atomic_write(&fence, &digest)?;
        }
        Ok(j)
    }
    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn status(&self, n: &Node, reason: &str) -> Result<serde_json::Value> {
        let committee = n.committee()?;
        let (phase, votes) =
            if let Some(p) = self.snapshot.as_ref().and_then(|s| s.proposal.as_ref()) {
                let i = p
                    .ballot
                    .votes
                    .iter()
                    .position(|v| v.len() < QUORUM)
                    .unwrap_or(2);
                (PHASES[i], p.ballot.votes[i].len())
            } else {
                ("new-view", 0)
            };
        Ok(
            serde_json::json!({"protocol":"hotstuff/v1","sequence":n.state.sequence,"previous":n.previous()?,
        "committee":committee.keys().collect::<Vec<_>>(),"replica":self.key,"view":self.view(),
        "leader":leader(&committee,&n.previous()?,n.state.sequence+1,self.view())?,
        "next_leader":leader(&committee,&n.previous()?,n.state.sequence+1,self.view().saturating_add(1))?,
        "phase":phase,"votes":votes,"reason":reason,"locked":self.locked()}),
        )
    }
}

/// Starting point must be trusted independently. No transaction payload or DAG
/// replica is needed for subsequent committee and registry transitions.
pub struct Anchor {
    pub domain: dezon_protocol::Domain,
    pub sequence: u64,
    pub previous: String,
    pub registry_root: String,
    pub committee: Committee,
}
impl Anchor {
    pub fn from_node(n: &Node) -> Result<Self> {
        ensure!(n.genesis.hotstuff, "wrong protocol");
        Ok(Self {
            domain: n.state.domain.clone(),
            sequence: n.state.sequence,
            previous: n.previous()?,
            registry_root: n.state.registry_root()?,
            committee: n.committee()?,
        })
    }
    pub fn advance(&mut self, h: &Header, sig: &str, b: &Ballot, next: Committee) -> Result<()> {
        ensure!(
            h.domain == self.domain
                && h.sequence == self.sequence.checked_add(1).context("height overflow")?
                && h.previous == self.previous,
            "untrusted predecessor"
        );
        verify_header(h, sig, b, &self.committee)?;
        ensure!(
            h.next_committee.as_ref() == Some(&hash(&next)?) && next.len() == 5,
            "incorrect next committee"
        );
        ensure!(
            h.sequence.is_multiple_of(EPOCH) || next == self.committee,
            "early handoff"
        );
        self.previous = hash(h)?;
        self.sequence = h.sequence;
        self.registry_root = h.registry_root.clone();
        self.committee = next;
        Ok(())
    }
}
