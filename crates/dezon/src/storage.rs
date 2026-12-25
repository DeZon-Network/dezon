//! Provider settlement is part of the same state overlay as the packet fee.
use crate::ledger::*;
use anyhow::{ensure, Context, Result};
pub use dezon_protocol::packet::{Lease, Terms};
use dezon_protocol::{hash, packet::Commitment};
use serde::{Deserialize, Serialize};
pub const DAY: u64 = 17280;
pub fn quote(size: u64, days: u64) -> Result<u128> {
    ensure!(
        (1..=128 * 1024).contains(&size) && (1..=90).contains(&days),
        "bad size or term"
    );
    Ok((100 + u128::from(size.div_ceil(16384) * days)) * MICRO)
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Retention {
    pub expiry: u64,
    pub serial: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub payer: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unpaid: u128,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub paid_through: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub rate: u128,
}
fn is_zero(v: &u128) -> bool {
    *v == 0
}
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}
impl Retention {
    fn refresh_rate(&mut self, sequence: u64) {
        let remaining = self.expiry.saturating_sub(sequence).max(1);
        self.rate = self.unpaid / u128::from(remaining);
    }
}
impl State {
    pub(crate) fn pay_storage(
        &mut self,
        tx: &Tx,
        h: &Commitment,
        receipt: &Lease,
        payer: &str,
    ) -> Result<u128> {
        receipt.verify("stored/v1")?;
        let t = &receipt.message;
        // A W-signed batch cannot carry the Colony payer key. The registered
        // payer and daily cap still bound the charge. Direct leases stay signed.
        if !matches!(tx.body.op, Op::SubmitBatch { .. }) {
            ensure!(
                tx.signatures.contains_key(payer),
                "storage payer must approve receipt"
            );
        }
        ensure!(
            t.deadline >= self.sequence && t.packet == hash(h)? && t.bytes == h.message.size,
            "stale or foreign receipt"
        );
        let cost = quote(t.bytes, t.days)?;
        let id = hash(&(&receipt.key, &t.packet))?;
        let (start, last) = self.leases.get(&id).map_or((self.sequence, 0), |l| {
            (l.expiry.max(self.sequence), l.serial)
        });
        ensure!(t.serial > last, "duplicate storage receipt");
        let expiry = start.checked_add(t.days * DAY).context("expiry overflow")?;
        self.debit(payer, cost)?;
        self.escrow = self.escrow.checked_add(cost).context("escrow overflow")?;
        let mut lease = self.leases.get(&id).cloned().unwrap_or(Retention {
            expiry,
            serial: t.serial,
            provider: receipt.key.clone(),
            payer: payer.to_owned(),
            unpaid: 0,
            paid_through: self.sequence,
            rate: 0,
        });
        lease.expiry = expiry;
        lease.serial = t.serial;
        lease.provider = receipt.key.clone();
        lease.payer = payer.to_owned();
        lease.unpaid = lease.unpaid.checked_add(cost).context("unpaid overflow")?;
        lease.refresh_rate(self.sequence);
        self.leases.insert(id, lease);
        Ok(cost)
    }

    /// Pay every active lease for the checkpoints since `paid_through`.
    /// The payment that reaches expiry includes the rounding remainder.
    pub(crate) fn pay_leases(&mut self) -> Result<()> {
        let sequence = self.sequence;
        let ids: Vec<_> = self.leases.keys().cloned().collect();
        for id in ids {
            let Some(lease) = self.leases.get(&id).cloned() else {
                continue;
            };
            if lease.provider.is_empty() || lease.unpaid == 0 {
                continue;
            }
            let target = sequence.min(lease.expiry);
            if target <= lease.paid_through {
                continue;
            }
            let steps = target - lease.paid_through;
            let mut pay = if target == lease.expiry {
                lease.unpaid
            } else {
                lease.rate.saturating_mul(u128::from(steps))
            };
            pay = pay.min(lease.unpaid);
            self.escrow = self.escrow.checked_sub(pay).context("escrow underflow")?;
            if pay > 0 {
                self.credit(&lease.provider, pay)?;
            }
            let slot = self.leases.get_mut(&id).context("missing lease")?;
            slot.unpaid -= pay;
            slot.paid_through = target;
        }
        Ok(())
    }

    pub(crate) fn cancel_lease(
        &mut self,
        signer: &str,
        provider: &str,
        packet: &str,
    ) -> Result<String> {
        let id = hash(&(provider, packet))?;
        let lease = self.leases.get(&id).context("unknown lease")?.clone();
        ensure!(lease.payer == signer, "only the Colony payer can cancel");
        ensure!(
            lease.unpaid > 0 || lease.expiry > self.sequence,
            "lease already ended"
        );
        self.escrow = self
            .escrow
            .checked_sub(lease.unpaid)
            .context("escrow underflow")?;
        self.credit(&lease.payer, lease.unpaid)?;
        self.leases.remove(&id);
        Ok(lease.unpaid.to_string())
    }
}
