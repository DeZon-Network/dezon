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
        let cost = dezon_protocol::transaction::scale_fee(
            quote(t.bytes, t.days)?,
            self.pricing.as_ref(),
            self.sequence,
        )?;
        let id = hash(&(&receipt.key, &t.packet))?;
        let (start, last) = self.leases.get(&id).map_or((self.sequence, 0), |l| {
            (l.expiry.max(self.sequence), l.serial)
        });
        ensure!(t.serial > last, "duplicate storage receipt");
        let expiry = start.checked_add(t.days * DAY).context("expiry overflow")?;
        self.debit(payer, cost)?;
        self.credit(&receipt.key, cost)?;
        self.leases.insert(
            id,
            Retention {
                expiry,
                serial: t.serial,
            },
        );
        Ok(cost)
    }
}
