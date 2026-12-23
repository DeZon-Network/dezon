//! Reproducible weighted selection, BLS signatures and individual vote verification.
//! Caller supplies the expected committee and canonical checkpoint bytes from local state.

use anyhow::{anyhow, ensure, Context, Result};
use blst::{
    min_pk::{PublicKey, SecretKey, Signature},
    BLST_ERROR,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Canonical lower-case compressed public key hex mapped to stake in base units.
pub type Committee = BTreeMap<String, u128>;
pub const PRECOMMIT: &str = "dezon/checkpoint/precommit/v1";
pub const PREVOTE: &str = "dezon/checkpoint/prevote/v1";
const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";

fn secret(bytes: &[u8; 32]) -> Result<SecretKey> {
    SecretKey::from_bytes(bytes).map_err(|_| anyhow!("invalid BLS secret key"))
}

/// Recover compressed public key from secret-key bytes (not seed material).
pub fn public_key(sk: &[u8; 32]) -> Result<String> {
    Ok(hex::encode(secret(sk)?.sk_to_pk().compress()))
}

fn fixed<const N: usize>(s: &str) -> Result<[u8; N]> {
    ensure!(
        s.len() == 2 * N && !s.bytes().any(|b| b.is_ascii_uppercase()),
        "invalid hex encoding"
    );
    let mut buf = [0; N];
    hex::decode_to_slice(s, &mut buf)?;
    Ok(buf)
}

pub fn parse_key(key: &str) -> Result<PublicKey> {
    PublicKey::key_validate(&fixed::<48>(key)?).map_err(|_| anyhow!("invalid BLS public key"))
}

fn digest(domain: &str, message: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"dezon/signature/v1")
        .chain_update((domain.len() as u64).to_be_bytes())
        .chain_update(domain.as_bytes())
        .chain_update((message.len() as u64).to_be_bytes())
        .chain_update(message)
        .finalize()
        .into()
}

/// Sign the canonical application bytes prefixed by a distinct purpose.
pub fn sign(sk: &[u8; 32], domain: &str, message: &[u8]) -> Result<String> {
    ensure!(!domain.is_empty(), "empty signing domain");
    Ok(hex::encode(
        secret(sk)?
            .sign(&digest(domain, message), DST, &[])
            .compress(),
    ))
}

/// Reject non-canonical representations, invalid points and signature mismatches.
pub fn verify(key: &str, domain: &str, message: &[u8], sig: &str) -> Result<()> {
    ensure!(!domain.is_empty(), "empty signing domain");
    let pk = parse_key(key)?;
    let signature = Signature::sig_validate(&fixed::<96>(sig)?, true)
        .map_err(|_| anyhow!("invalid BLS signature"))?;
    ensure!(
        signature.verify(false, &digest(domain, message), DST, &[], &pk, false)
            == BLST_ERROR::BLST_SUCCESS,
        "signature mismatch"
    );
    Ok(())
}

fn total(validators: &Committee) -> Result<u128> {
    ensure!(!validators.is_empty(), "empty validator set");
    let mut sum = 0u128;
    for (key, &weight) in validators {
        ensure!(weight > 0, "zero stake");
        parse_key(key)?;
        sum = sum.checked_add(weight).context("stake overflow")?;
    }
    Ok(sum)
}

// Rejection sampling over the entire 128-bit interval. The seed must come from
// certified prior state, never from an unauthenticated proposal.
fn draw(domain: &[u8], seed: &[u8], seat: usize, total: u128) -> Result<u128> {
    let lower = total.wrapping_neg() % total;
    for attempt in 0u32..256 {
        let bytes = Sha256::new()
            .chain_update(domain)
            .chain_update((seed.len() as u64).to_be_bytes())
            .chain_update(seed)
            .chain_update((seat as u64).to_be_bytes())
            .chain_update(attempt.to_be_bytes())
            .finalize();
        let mut buf = [0; 16];
        buf.copy_from_slice(&bytes[..16]);
        let ticket = u128::from_be_bytes(buf);
        if ticket >= lower {
            return Ok(ticket % total);
        }
    }
    Err(anyhow!("weight draw exhausted"))
}

fn sample(validators: &Committee, seed: &[u8], seats: usize, domain: &[u8]) -> Result<Committee> {
    ensure!(
        !seed.is_empty() && seats > 0 && seats <= validators.len(),
        "invalid selection parameters"
    );
    let mut remaining = total(validators)?;
    let mut pool = validators.clone();
    let mut elected = Committee::new();
    for seat in 0..seats {
        let mut ticket = draw(domain, seed, seat, remaining)?;
        let key = pool
            .iter()
            .find_map(|(key, &weight)| {
                if ticket < weight {
                    Some(key.clone())
                } else {
                    ticket -= weight;
                    None
                }
            })
            .context("stake selection failed")?;
        let amount = pool.remove(&key).context("missing stake")?;
        remaining -= amount;
        elected.insert(key, amount);
    }
    Ok(elected)
}

/// Select distinct members without replacement. Never shrink a configured quorum.
pub fn select(validators: &Committee, seed: &[u8], seats: usize) -> Result<Committee> {
    sample(validators, seed, seats, b"dezon/committee/v1")
}

/// Choose a weighted proposer from a committee using a height- and round-specific seed.
pub fn proposer(committee: &Committee, seed: &[u8]) -> Result<String> {
    sample(committee, seed, 1, b"dezon/proposer/v1")?
        .into_keys()
        .next()
        .context("missing proposer")
}

/// Verify distinct signed precommits on a locally recomputed checkpoint. The expected
/// committee comes from the previous finalized state and votes count per seat.
pub fn verify_certificate(
    committee: &Committee,
    checkpoint: &[u8],
    votes: &BTreeMap<String, String>,
) -> Result<()> {
    total(committee)?;
    ensure!(!checkpoint.is_empty(), "empty checkpoint");
    let required = (committee.len() * 2) / 3 + 1;
    ensure!(
        votes.len() >= required && votes.len() <= committee.len(),
        "invalid vote count"
    );
    for (key, sig) in votes {
        ensure!(committee.contains_key(key), "non-member vote");
        verify(key, PRECOMMIT, checkpoint, sig)?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn keys() -> BTreeMap<String, [u8; 32]> {
        (1..=7)
            .map(|i| {
                let key = SecretKey::key_gen(&[i; 32], &[]).unwrap().to_bytes();
                (public_key(&key).unwrap(), key)
            })
            .collect()
    }
    const CHECKPOINT: &[u8] =
        b"testnet/genesis-a/7/2/predecessor/committee/proposer/dag/state/receipts";
    #[test]
    fn four_distinct_committee_precommits_required() {
        let keys = keys();
        let committee: Committee = keys.keys().take(5).map(|pk| (pk.clone(), 1)).collect();
        let mut votes: BTreeMap<_, _> = committee
            .keys()
            .take(3)
            .map(|pk| (pk.clone(), sign(&keys[pk], PRECOMMIT, CHECKPOINT).unwrap()))
            .collect();
        assert!(verify_certificate(&committee, CHECKPOINT, &votes).is_err());
        let signer = keys.keys().nth(3).unwrap();
        votes.insert(
            signer.clone(),
            sign(&keys[signer], PRECOMMIT, CHECKPOINT).unwrap(),
        );
        verify_certificate(&committee, CHECKPOINT, &votes).unwrap();
        let duplicate = keys.keys().next().unwrap();
        votes.insert(signer.clone(), votes[duplicate].clone());
        assert!(verify_certificate(&committee, CHECKPOINT, &votes).is_err());
        votes.insert(
            signer.clone(),
            sign(&keys[signer], PREVOTE, CHECKPOINT).unwrap(),
        );
        assert!(verify_certificate(&committee, CHECKPOINT, &votes).is_err());
        votes.remove(signer);
        let outsider = keys.keys().last().unwrap();
        votes.insert(
            outsider.clone(),
            sign(&keys[outsider], PRECOMMIT, CHECKPOINT).unwrap(),
        );
        assert!(verify_certificate(&committee, CHECKPOINT, &votes).is_err());
    }
    #[test]
    fn canonical_domains_and_bytes() {
        let (key, sk) = keys().pop_first().unwrap();
        let sig = sign(&sk, PRECOMMIT, CHECKPOINT).unwrap();
        verify(&key, PRECOMMIT, CHECKPOINT, &sig).unwrap();
        assert!(verify(&key, PREVOTE, CHECKPOINT, &sig).is_err());
        assert!(verify(
            &key,
            PRECOMMIT,
            b"mainnet/genesis-a/7/2/predecessor/committee/proposer/dag/state/receipts",
            &sig
        )
        .is_err());
        assert!(verify(&key.to_uppercase(), PRECOMMIT, CHECKPOINT, &sig).is_err());
        assert!(verify(&key, PRECOMMIT, CHECKPOINT, "00").is_err());
        assert!(verify(&"00".repeat(48), PRECOMMIT, CHECKPOINT, &sig).is_err());
        assert!(verify(&key, PRECOMMIT, CHECKPOINT, &"00".repeat(96)).is_err());
        assert!(sign(&[0; 32], PRECOMMIT, CHECKPOINT).is_err());
    }
    #[test]
    fn selection_is_order_independent_and_uses_full_range() {
        let keys = keys();
        let validators: Committee = keys.keys().map(|k| (k.clone(), 1u128 << 100)).collect();
        let reverse: Committee = validators.clone().into_iter().rev().collect();
        let elected = select(&validators, b"epoch 4", 5).unwrap();
        assert_eq!(elected.len(), 5);
        assert_eq!(elected, select(&reverse, b"epoch 4", 5).unwrap());
        assert!(elected.contains_key(&proposer(&elected, b"round 1").unwrap()));
        assert!(select(&validators, b"epoch", 8).is_err());
        assert!(select(&validators, b"", 5).is_err());
        let mut skewed: Committee = keys.keys().map(|k| (k.clone(), 1)).collect();
        let last = keys.keys().last().unwrap();
        skewed.insert(last.clone(), 1u128 << 124);
        assert_eq!(proposer(&skewed, b"height=100 round=2").unwrap(), *last);
        skewed.insert(last.clone(), u128::MAX);
        assert!(select(&skewed, b"epoch", 1).is_err());
        skewed.insert(last.clone(), 0);
        assert!(select(&skewed, b"epoch", 1).is_err());
    }
}
