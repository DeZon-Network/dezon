//! Versioned, content-addressed DAG metadata. Authentication and finality belong to the caller.
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_PARENTS: usize = 16;
pub const MAX_VERTICES: usize = 256;

/// The caller supplies one canonical scope binding network, genesis and chain.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Vertex {
    pub version: u8,
    pub scope: String,
    pub kind: String,
    pub parents: Vec<String>,
    /// Payload commitment, never raw sensor data.
    pub payload: String,
    pub author: String,
    pub policy_version: u64,
}

fn field(buf: &mut Vec<u8>, value: &str) {
    buf.extend_from_slice(&(value.len() as u64).to_be_bytes());
    buf.extend_from_slice(value.as_bytes());
}

impl Vertex {
    /// Build a non-genesis vertex, canonicalizing only the local parent's order.
    pub fn new(
        scope: &str,
        kind: &str,
        mut parents: Vec<String>,
        payload: &str,
        author: &str,
        policy_version: u64,
    ) -> Result<Self> {
        parents.sort_unstable();
        let v = Self {
            version: 1,
            scope: scope.into(),
            kind: kind.into(),
            parents,
            payload: payload.into(),
            author: author.into(),
            policy_version,
        };
        v.check(scope)?;
        Ok(v)
    }

    fn check(&self, scope: &str) -> Result<()> {
        ensure!(
            self.version == 1 && !scope.is_empty() && self.scope == scope,
            "foreign scope or version"
        );
        ensure!(
            !self.kind.is_empty() && self.kind != "genesis",
            "invalid vertex kind"
        );
        ensure!(
            !self.payload.is_empty() && !self.author.is_empty(),
            "missing commitment or author"
        );
        ensure!(
            (1..=MAX_PARENTS).contains(&self.parents.len()),
            "invalid parent count"
        );
        ensure!(
            self.parents.windows(2).all(|p| p[0] < p[1]),
            "noncanonical parents"
        );
        Ok(())
    }

    /// Canonical encoding with big-endian byte lengths and fixed-width integers.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut b = b"dezon/dag/vertex".to_vec();
        b.push(self.version);
        field(&mut b, &self.scope);
        field(&mut b, &self.kind);
        b.extend_from_slice(&(self.parents.len() as u64).to_be_bytes());
        for p in &self.parents {
            field(&mut b, p);
        }
        field(&mut b, &self.payload);
        field(&mut b, &self.author);
        b.extend_from_slice(&self.policy_version.to_be_bytes());
        b
    }

    pub fn id(&self) -> String {
        hex::encode(Sha256::digest(self.signing_bytes()))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Dag {
    pub scope: String,
    pub genesis: String,
    pub vertices: BTreeMap<String, Vertex>,
    pub tips: BTreeSet<String>,
    pub depth: BTreeMap<String, u64>,
}

impl Dag {
    /// The genesis payload binds the initial public manifest.
    pub fn new(scope: &str, genesis_payload: &str) -> Self {
        let v = Vertex {
            version: 1,
            scope: scope.into(),
            kind: "genesis".into(),
            parents: vec![],
            payload: genesis_payload.into(),
            author: "genesis".into(),
            policy_version: 1,
        };
        let id = v.id();
        Self {
            scope: scope.into(),
            genesis: id.clone(),
            vertices: BTreeMap::from([(id.clone(), v)]),
            tips: BTreeSet::from([id.clone()]),
            depth: BTreeMap::from([(id, 0)]),
        }
    }

    /// Validate the complete batch before changing any graph state. Existing IDs are idempotent.
    /// The returned IDs give canonical execution order for the caller's checkpoint overlay.
    pub fn apply(&mut self, batch: Vec<Vertex>) -> Result<Vec<String>> {
        ensure!(batch.len() <= MAX_VERTICES, "oversized batch");
        let mut pending = BTreeMap::new();
        for v in batch {
            v.check(&self.scope)?;
            let id = v.id();
            if !self.vertices.contains_key(&id) {
                pending.insert(id, v);
            }
        }
        let order = schedule(&pending, &self.depth)?;
        for (id, d) in &order {
            let v = pending.remove(id).expect("scheduled vertex");
            for parent in &v.parents {
                self.tips.remove(parent);
            }
            self.tips.insert(id.clone());
            self.depth.insert(id.clone(), *d);
            self.vertices.insert(id.clone(), v);
        }
        Ok(order.into_iter().map(|(id, _)| id).collect())
    }

    /// Validate persisted metadata by replaying the complete graph against a trusted genesis.
    pub fn validate(&self, scope: &str, genesis: &str) -> Result<()> {
        ensure!(
            self.scope == scope && self.genesis == genesis,
            "wrong ledger"
        );
        let root = self
            .vertices
            .get(genesis)
            .ok_or_else(|| anyhow::anyhow!("missing genesis"))?;
        let mut replay = Self::new(scope, &root.payload);
        ensure!(replay.genesis == genesis, "wrong genesis");
        let mut batch = self.vertices.clone();
        batch.remove(genesis);
        for (id, v) in &batch {
            v.check(scope)?;
            ensure!(*id == v.id(), "invalid vertex digest");
        }
        let order = schedule(&batch, &replay.depth)?;
        for chunk in order.chunks(MAX_VERTICES) {
            replay.apply(chunk.iter().map(|(id, _)| batch[id].clone()).collect())?;
        }
        ensure!(replay == *self, "invalid graph indexes");
        Ok(())
    }

    pub fn root(&self) -> String {
        set_root(self.vertices.keys().map(String::as_str))
    }
    pub fn proof(&self, id: &str) -> Result<Proof> {
        set_proof(self.vertices.keys().map(String::as_str), id)
    }
}

/// Caller provides an ordered, duplicate-free set.
pub fn set_root<'a>(ids: impl Iterator<Item = &'a str>) -> String {
    let mut layer = ids.map(leaf).collect::<Vec<_>>();
    let n = layer.len() as u64;
    while layer.len() > 1 {
        layer = next(&layer);
    }
    commitment(n, layer.first().copied().unwrap_or_default())
}
pub fn set_proof<'a>(ids: impl Iterator<Item = &'a str>, id: &str) -> Result<Proof> {
    let all: Vec<_> = ids.collect();
    let mut i = all
        .iter()
        .position(|k| *k == id)
        .ok_or_else(|| anyhow::anyhow!("unknown member"))?;
    let mut proof = Proof {
        version: 1,
        index: i as u64,
        count: all.len() as u64,
        siblings: vec![],
    };
    let mut layer = all.into_iter().map(leaf).collect::<Vec<_>>();
    while layer.len() > 1 {
        proof.siblings.push(*layer.get(i ^ 1).unwrap_or(&layer[i]));
        layer = next(&layer);
        i /= 2;
    }
    Ok(proof)
}

/// Kahn's algorithm. Greedily choose the smallest digest among *currently* ready vertices.
fn schedule(
    pending: &BTreeMap<String, Vertex>,
    done: &BTreeMap<String, u64>,
) -> Result<Vec<(String, u64)>> {
    let mut waiting = BTreeMap::new();
    let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut ready = BTreeSet::new();
    for (id, v) in pending {
        let mut n = 0usize;
        for parent in &v.parents {
            ensure!(id != parent, "self link");
            if !done.contains_key(parent) {
                ensure!(pending.contains_key(parent), "unknown ancestor {parent}");
                children.entry(parent).or_default().push(id);
                n += 1;
            }
        }
        if n == 0 {
            ready.insert(id.as_str());
        }
        waiting.insert(id.as_str(), n);
    }
    let mut depths = BTreeMap::new();
    let mut order = Vec::new();
    while let Some(id) = ready.pop_first() {
        let depth = pending[id]
            .parents
            .iter()
            .map(|p| done.get(p).copied().unwrap_or_else(|| depths[p.as_str()]))
            .max()
            .ok_or_else(|| anyhow::anyhow!("unrooted vertex"))?
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("depth overflow"))?;
        depths.insert(id, depth);
        order.push((id.to_owned(), depth));
        for &child in children.get(id).into_iter().flatten() {
            let n = waiting.get_mut(child).expect("pending child");
            *n -= 1;
            if *n == 0 {
                ready.insert(child);
            }
        }
    }
    ensure!(order.len() == pending.len(), "cycle");
    Ok(order)
}

type Hash = [u8; 32];
fn leaf(id: &str) -> Hash {
    Sha256::new()
        .chain_update(b"dezon/dag/leaf/v1")
        .chain_update(id.as_bytes())
        .finalize()
        .into()
}
fn branch(left: Hash, right: Hash) -> Hash {
    Sha256::new()
        .chain_update(b"dezon/dag/branch/v1")
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}
fn next(layer: &[Hash]) -> Vec<Hash> {
    layer
        .chunks(2)
        .map(|p| branch(p[0], *p.get(1).unwrap_or(&p[0])))
        .collect()
}
fn commitment(count: u64, root: Hash) -> String {
    hex::encode(
        Sha256::new()
            .chain_update(b"dezon/dag/set/v1")
            .chain_update(count.to_be_bytes())
            .chain_update(root)
            .finalize(),
    )
}

/// Proof over ascending vertex IDs. Duplicate the final node for odd layers and bind set size.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proof {
    pub version: u8,
    pub index: u64,
    pub count: u64,
    pub siblings: Vec<Hash>,
}
impl Proof {
    /// The root must come from an independently verified checkpoint.
    pub fn verify(&self, id: &str, root: &str) -> bool {
        if self.version != 1 || self.index >= self.count || self.siblings.len() > 64 {
            return false;
        }
        let (mut h, mut i, mut n) = (leaf(id), self.index, self.count);
        for &s in &self.siblings {
            if n == 1 || (i ^ 1 >= n && s != h) {
                return false;
            }
            h = if i % 2 == 0 {
                branch(h, s)
            } else {
                branch(s, h)
            };
            i /= 2;
            n = n.div_ceil(2);
        }
        n == 1 && commitment(self.count, h) == root
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn packet(id: &str, parents: Vec<String>) -> Vertex {
        Vertex::new("network/genesis/a", "packet", parents, id, "producer", 1).unwrap()
    }
    fn init() -> Dag {
        Dag::new("network/genesis/a", "manifest")
    }
    #[test]
    fn siblings_replay_merge() {
        let mut d = init();
        let a = packet("a", vec![d.genesis.clone()]);
        let b = packet("b", vec![d.genesis.clone()]);
        let c = packet("c", vec![b.id(), a.id()]);
        assert_eq!(c, packet("c", vec![a.id(), b.id()]));
        let mut alt = d.clone();
        let ids = d.apply(vec![c.clone(), a.clone(), b.clone()]).unwrap();
        assert_eq!(
            ids,
            alt.apply(vec![b.clone(), c.clone(), a.clone(), b.clone()])
                .unwrap()
        );
        assert_eq!(alt, d);
        assert!(ids[0] < ids[1]);
        assert_eq!(d.depth[&a.id()], 1);
        assert_eq!(d.depth[&b.id()], 1);
        assert_eq!(d.depth[&c.id()], 2);
        assert_eq!(d.tips, BTreeSet::from([c.id()]));
        assert!(d.apply(vec![a]).unwrap().is_empty());
        d.validate(&d.scope, &d.genesis).unwrap();
        d.tips.clear();
        assert!(d.validate(&d.scope, &d.genesis).is_err());
    }
    #[test]
    fn reject_invalid_atomically() {
        let mut d = init();
        let v = packet("good", vec![d.genesis.clone()]);
        let other = Dag::new("other", "manifest");
        let mut foreign = v.clone();
        foreign.scope = other.scope;
        let mut duplicate = v.clone();
        duplicate.parents.push(d.genesis.clone());
        let mut extra = v.clone();
        extra.parents.clear();
        for bad in [
            packet("bad", vec![other.genesis]),
            foreign,
            duplicate,
            extra,
        ] {
            assert!(d.apply(vec![v.clone(), bad]).is_err());
            assert_eq!(d, init());
        }
        let cycle = BTreeMap::from([
            ("a".into(), packet("x", vec!["b".into()])),
            ("b".into(), packet("y", vec!["a".into()])),
        ]);
        assert!(schedule(&cycle, &d.depth).is_err());
        assert!(d.apply(vec![v; 257]).is_err());
    }
    #[test]
    fn membership() {
        let mut d = init();
        for n in 0..10 {
            let root = d.root();
            for id in d.vertices.keys() {
                let mut p = d.proof(id).unwrap();
                assert!(p.verify(id, &root));
                assert!(!p.verify("other", &root));
                p.count += 1;
                assert!(!p.verify(id, &root));
                p.count -= 1;
                p.siblings.push([0; 32]);
                assert!(!p.verify(id, &root));
            }
            d.apply(vec![packet(&n.to_string(), vec![d.genesis.clone()])])
                .unwrap();
        }
    }
}
