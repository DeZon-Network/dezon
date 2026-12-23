//! Signed readings and minimal on-chain commitments. Grants stay out of public packets.
use crate::{
    bytes,
    codec::{self, Body, MAX_PACKET},
    digest, hash,
    policy::*,
    Domain, Secret, Signed,
};
use anyhow::{ensure, Context, Result};
use bincode::Options;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Sample {
    Number(f64),
    Opaque(Vec<u8>),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reading {
    pub domain: Domain,
    pub colony: String,
    pub hive: String,
    pub version: u64,
    pub topic: String,
    pub sequence: u64,
    pub timestamp: u64,
    pub sample: Sample,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Submission {
    pub reading: Signed<Reading>,
    pub grant: Option<Grant>,
}
impl Submission {
    pub fn check(&self, p: &Policy, now: u64) -> Result<()> {
        let r = &self.reading.message;
        ensure!(
            r.domain == p.domain
                && r.colony == p.colony
                && r.hive == p.hive
                && r.version == p.version,
            "stale reading"
        );
        ensure!((1..=64).contains(&r.topic.len()), "invalid topic");
        match &r.sample {
            Sample::Number(n) => ensure!(n.is_finite(), "non-finite"),
            Sample::Opaque(b) => ensure!((1..=1024).contains(&b.len()), "payload limit"),
        }
        self.reading.verify("reading/v1")?;
        p.authorize(Action::Publish, &self.reading.key, self.grant.as_ref(), now)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReadRequest {
    pub proof: Signed<(String, u64)>,
    pub grant: Grant,
}
pub fn authorize_read(
    policy: &Policy,
    id: &str,
    request: Option<&ReadRequest>,
    now: u64,
) -> Result<()> {
    if policy.mode != AccessMode::Private {
        return Ok(());
    }
    let r = request.context("ACCESS_REQUIRED")?;
    ensure!(
        r.proof.message.0 == id && now.abs_diff(r.proof.message.1) <= 30,
        "stale read proof"
    );
    r.proof.verify("read/v1")?;
    policy.authorize(Action::Read, &r.proof.key, Some(&r.grant), now)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Metadata {
    pub domain: Domain,
    pub colony: String,
    pub hive: String,
    pub version: u64,
    pub sequence: u64,
    pub encrypted: bool,
    pub window: u64,
    pub index: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    pub meta: Metadata,
    pub digest: String,
    pub size: u64,
}
pub type Commitment = Signed<Header>;
impl Header {
    pub fn check(&self, p: &Policy) -> Result<()> {
        let m = &self.meta;
        ensure!(
            p.active
                && m.domain == p.domain
                && m.colony == p.colony
                && m.hive == p.hive
                && m.version == p.version
                && m.encrypted == (p.mode == AccessMode::Private),
            "wrong scope or mode"
        );
        ensure!(
            self.size > 0
                && self.size <= MAX_PACKET as u64
                && self.digest.len() == 64
                && hex::decode(&self.digest).is_ok(),
            "invalid size or digest"
        );
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Packet {
    pub header: Commitment,
    pub data: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
struct Entry {
    key: String,
    signature: String,
    sequence: u64,
    topic: String,
}
#[derive(Serialize, Deserialize)]
enum Inner {
    Series(Vec<Entry>, Vec<u8>),
    Raw(Vec<Signed<Reading>>),
}
impl Packet {
    pub fn pack(
        p: &Policy,
        sk: &Secret,
        seq: u64,
        readings: Vec<Signed<Reading>>,
        window: u64,
        protection: Option<(&Secret, [u8; 12])>,
    ) -> Result<Self> {
        ensure!((1..=1000).contains(&readings.len()), "invalid count");
        ensure!(
            p.operator == crate::pos::public_key(sk)?
                && protection.is_some() == (p.mode == AccessMode::Private),
            "operator or key mismatch"
        );
        let mut readings = readings;
        readings.sort_by_key(|r| (r.message.timestamp, r.message.sequence));
        let points: Option<Vec<_>> = readings
            .iter()
            .map(|r| match r.message.sample {
                Sample::Number(n) => Some((r.message.timestamp, n)),
                _ => None,
            })
            .collect();
        let index = if protection.is_some() {
            String::new()
        } else {
            hash(
                &readings
                    .iter()
                    .map(|r| (&r.message.topic, &r.key, r.message.timestamp))
                    .collect::<Vec<_>>(),
            )?
        };
        let meta = Metadata {
            domain: p.domain.clone(),
            colony: p.colony.clone(),
            hive: p.hive.clone(),
            version: p.version,
            sequence: seq,
            window,
            index,
            encrypted: protection.is_some(),
        };
        let inner = if let Some(v) = points {
            Inner::Series(
                readings
                    .into_iter()
                    .map(|r| Entry {
                        topic: r.message.topic,
                        key: r.key,
                        sequence: r.message.sequence,
                        signature: r.signature,
                    })
                    .collect(),
                codec::encode_numeric(&v)?,
            )
        } else {
            Inner::Raw(readings)
        };
        let mut data = bytes(&inner)?;
        if let Some((key, nonce)) = protection {
            data = codec::seal(key, &nonce, &bytes(&meta)?, &data)?;
        }
        ensure!(data.len() <= MAX_PACKET, "packet too large");
        let header = Signed::new(
            sk,
            "packet/v1",
            Header {
                meta,
                digest: digest(&data),
                size: data.len() as u64,
            },
        )?;
        Ok(Self { header, data })
    }
    pub fn verify(&self) -> Result<()> {
        let h = &self.header.message;
        ensure!(
            self.data.len() <= MAX_PACKET
                && self.data.len() as u64 == h.size
                && digest(&self.data) == h.digest,
            "payload mismatch"
        );
        self.header.verify("packet/v1")
    }
    pub fn decode(&self, key: Option<&Secret>) -> Result<Vec<Signed<Reading>>> {
        self.verify()?;
        let m = &self.header.message.meta;
        let raw = if m.encrypted {
            codec::open(key.context("private key required")?, &bytes(m)?, &self.data)?
        } else {
            self.data.clone()
        };
        let inner: Inner = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(1 << 20)
            .reject_trailing_bytes()
            .deserialize(&raw)?;
        let records = match inner {
            Inner::Raw(v) => v,
            Inner::Series(entries, series) => {
                let Body::Numeric(points) = codec::decode(&series)? else {
                    anyhow::bail!("expected numeric values")
                };
                ensure!(entries.len() == points.len(), "bad lengths");
                entries
                    .into_iter()
                    .zip(points)
                    .map(|(e, (timestamp, v))| Signed {
                        key: e.key,
                        signature: e.signature,
                        message: Reading {
                            domain: m.domain.clone(),
                            colony: m.colony.clone(),
                            hive: m.hive.clone(),
                            version: m.version,
                            sequence: e.sequence,
                            topic: e.topic,
                            timestamp,
                            sample: Sample::Number(v),
                        },
                    })
                    .collect()
            }
        };
        ensure!((1..=1000).contains(&records.len()), "count");
        for r in &records {
            r.verify("reading/v1")?;
            ensure!(
                r.message.domain == m.domain
                    && r.message.colony == m.colony
                    && r.message.hive == m.hive
                    && r.message.version == m.version,
                "scope mismatch"
            );
        }
        Ok(records)
    }
}

/// Only a durable provider receipt, signed over these exact terms, can settle.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Terms {
    pub packet: String,
    pub bytes: u64,
    pub days: u64,
    pub deadline: u64,
    pub serial: u64,
}
impl Terms {
    pub fn new(packet: &Commitment, days: u64, deadline: u64, serial: u64) -> Result<Self> {
        ensure!((1..=90).contains(&days) && serial > 0, "invalid term");
        Ok(Self {
            packet: hash(packet)?,
            bytes: packet.message.size,
            days,
            deadline,
            serial,
        })
    }
}
pub type Lease = Signed<Terms>;
