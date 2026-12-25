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
/// USD price of 1 DZN, in billionths of a dollar. The fee table is priced at 1 USD.
pub const USD_NANOS: u128 = 1_000_000_000;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PriceChange {
    pub checkpoint: u64,
    pub usd_nanos_per_dzn: u128,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Pricing {
    pub usd_nanos_per_dzn: u128,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub schedule: Vec<PriceChange>,
}
impl Pricing {
    pub fn price_at(&self, checkpoint: u64) -> Result<u128> {
        let mut price = self.usd_nanos_per_dzn;
        for change in &self.schedule {
            if change.checkpoint <= checkpoint {
                price = change.usd_nanos_per_dzn;
            }
        }
        ensure!(price > 0, "price must be positive");
        Ok(price)
    }
}
/// Scale a 1 USD fee into DZN. Absent pricing keeps the base fee.
pub fn scale_fee(base: u128, pricing: Option<&Pricing>, checkpoint: u64) -> Result<u128> {
    let Some(pricing) = pricing else {
        return Ok(base);
    };
    let price = pricing.price_at(checkpoint)?;
    let scaled = base
        .checked_mul(USD_NANOS)
        .context("fee overflow")?
        .div_ceil(price);
    Ok(scaled.max(MICRO))
}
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
}
impl Op {
    pub fn nonce(&self, wallet: u64) -> u64 {
        wallet
    }
    pub fn base_fee(&self) -> u128 {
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
        }) * MICRO
    }
    pub fn fee(&self, pricing: Option<&Pricing>, checkpoint: u64) -> Result<u128> {
        scale_fee(self.base_fee(), pricing, checkpoint)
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
    fn pricing(&self) -> Option<&Pricing> {
        None
    }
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
        Self::at(domain, height, nonce, key, op, s.pricing())
    }
    pub fn at(
        domain: &Domain,
        height: u64,
        nonce: u64,
        key: &Secret,
        op: Op,
        pricing: Option<&Pricing>,
    ) -> Result<Self> {
        let signer = pos::public_key(key)?;
        let mut tx = Self {
            body: Body {
                domain: domain.clone(),
                nonce: op.nonce(nonce),
                signer,
                expiry: height.checked_add(100).context("expiry")?,
                max_fee: op.fee(pricing, height)?.to_string(),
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
