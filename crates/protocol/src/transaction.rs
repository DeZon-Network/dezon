//! Shared wallet and gateway wire format. Keep the v1 variant order stable.
use crate::{
    bytes, hash,
    packet::{Commitment, Lease},
    policy::AccessMode,
    pos, Domain, Secret,
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
pub const UNIT: u128 = 1_000_000_000_000_000_000;
pub const MICRO: u128 = UNIT / 1_000_000;
/// One Core transaction carries at most this many H-signed headers.
pub const MAX_BATCH_PACKETS: usize = 16;
/// Serialized `SubmitBatch` transactions must stay under the 64 KiB gossip cap.
pub const MAX_BATCH_BYTES: usize = 48 * 1024;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub per_packet: String,
    pub per_day: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HiveSpec {
    #[serde(default)]
    pub limits: Option<Limits>,
    pub id: String,
    pub owner: String,
    pub operator: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub salt: String,
    pub mode: AccessMode,
    pub first: HiveSpec,
    pub payer: String,
    pub cap: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Op {
    SubmitBatch {
        colony: String,
        packets: Vec<Commitment>,
        leases: Vec<Option<Lease>>,
    },
    RegisterWorker {
        amount: String,
    },
    ExitWorker,
    LeasePacket {
        packet: Commitment,
        lease: Lease,
    },
    Transfer {
        to: String,
        amount: String,
    },
    MultisigTransfer {
        to: String,
        amount: String,
    },
    Deposit {
        amount: String,
    },
    Withdraw,
    RegisterColony(Registration),
    UpdateColony {
        colony: String,
        version: u64,
        active: bool,
        cap: String,
        payer: String,
    },
    AddHive {
        colony: String,
        hive: HiveSpec,
    },
    UpdateHive {
        colony: String,
        hive: String,
        version: u64,
        operator: String,
        active: bool,
    },
    /// Two conflicting HotStuff votes from one validator. Appended last so the
    /// v1 variant order stays stable.
    ReportMisbehavior {
        validator: String,
        phase: String,
        view: u64,
        first: Box<EvidenceHeader>,
        first_signature: String,
        second: Box<EvidenceHeader>,
        second_signature: String,
    },
}

/// Checkpoint header fields covered by a HotStuff vote. Field order matches the
/// consensus header so the signed bytes are identical.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceHeader {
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
impl Op {
    pub fn nonce(&self, wallet: u64) -> u64 {
        wallet
    }
    pub fn fee(&self) -> u128 {
        (match self {
            Self::SubmitBatch { .. } | Self::LeasePacket { .. } => 100,
            Self::Transfer { .. } => 1000,
            Self::MultisigTransfer { .. } => 2000,
            Self::Deposit { .. }
            | Self::Withdraw
            | Self::RegisterWorker { .. }
            | Self::ExitWorker => 5000,
            Self::RegisterColony(_) => 1_000_000,
            Self::AddHive { .. } | Self::UpdateColony { .. } | Self::UpdateHive { .. } => 10000,
            Self::ReportMisbehavior { .. } => 5000,
        }) * MICRO
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    pub domain: Domain,
    pub signer: String,
    pub nonce: u64,
    pub expiry: u64,
    pub max_fee: String,
    pub op: Op,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tx {
    pub body: Body,
    pub signatures: BTreeMap<String, String>,
}
pub trait AccountView {
    fn signing_context(&self, payer: &str) -> (&Domain, u64, u64);
}
impl Tx {
    pub fn signed(s: &impl AccountView, key: &Secret, op: Op) -> Result<Self> {
        let signer = pos::public_key(key)?;
        let payer = if matches!(op, Op::MultisigTransfer { .. }) {
            "treasury"
        } else {
            &signer
        };
        let (domain, height, nonce) = s.signing_context(payer);
        Self::at(domain, height, nonce, key, op)
    }
    pub fn at(domain: &Domain, height: u64, nonce: u64, key: &Secret, op: Op) -> Result<Self> {
        let signer = pos::public_key(key)?;
        let mut tx = Self {
            body: Body {
                domain: domain.clone(),
                nonce: op.nonce(nonce),
                signer,
                expiry: height.checked_add(100).context("expiry")?,
                max_fee: op.fee().to_string(),
                op,
            },
            signatures: BTreeMap::new(),
        };
        tx.cosign(key)?;
        Ok(tx)
    }
    pub fn cosign(&mut self, key: &Secret) -> Result<()> {
        self.signatures.insert(
            pos::public_key(key)?,
            pos::sign(key, "tx/v1", &bytes(&self.body)?)?,
        );
        Ok(())
    }
    pub fn id(&self) -> Result<String> {
        hash(&("tx/v1", &self.body))
    }
    pub fn authenticate(&self, d: &Domain) -> Result<()> {
        ensure!(
            &self.body.domain == d
                && self.signatures.contains_key(&self.body.signer)
                && self.signatures.len() <= 16,
            "invalid network or signer"
        );
        let data = bytes(&self.body)?;
        for (k, sig) in &self.signatures {
            pos::verify(k, "tx/v1", &data, sig)?;
        }
        Ok(())
    }
}
