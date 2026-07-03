//! Verifiable Random Function (VRF) for committee selection.
//!
//! Uses a deterministic pseudo-VRF based on SHA-256 hash of
//! (seed || validator_pubkey || stake). This provides:
//! - Deterministic committee selection (all nodes compute the same committee)
//! - Bias-resistance via hash-based selection
//! - Reproducibility for verification
//!
//! For production, this can be replaced with a true VRF (e.g. ECVRF on BLS12-381).
//! The current scheme is sufficient for Dezon's randomized-committee PoS because
//! committee selection is deterministic and publicly verifiable given the seed.

use crate::types::{Address, Hash};
use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};

/// Generate a VRF seed for the next epoch.
///
/// Derives from the parent block's VRF seed plus the proposer's signature,
/// ensuring that each epoch has a different, unpredictable seed.
pub fn derive_vrf_seed(parent_seed: &[u8], proposer_signature: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(parent_seed);
    hasher.update(b"_vrf_seed_");
    hasher.update(proposer_signature);
    let mut result = [0u8; 32];
    result.copy_from_slice(&hasher.finalize());
    result
}

/// Create a deterministic RNG from a VRF seed.
pub fn seed_rng(seed: &[u8]) -> ChaCha20Rng {
    // Hash the seed to 32 bytes for ChaCha20
    let mut hasher = Sha256::new();
    hasher.update(seed);
    hasher.update(b"_rng_seed_expansion");
    let mut seed_bytes = [0u8; 32];
    seed_bytes.copy_from_slice(&hasher.finalize());
    ChaCha20Rng::from_seed(seed_bytes)
}

/// Select committee members from a validator set using VRF-seeded randomness.
///
/// Uses a stake-weighted sampling-without-replacement algorithm:
/// 1. Create a deterministic RNG from the seed
/// 2. Select `committee_size` validators using stake-weighted sampling
/// 3. All nodes running this with the same inputs get the same committee
pub fn select_committee(
    seed: &[u8],
    validators: &[(Address, u128)],
    committee_size: usize,
) -> Vec<Address> {
    if validators.is_empty() || committee_size == 0 {
        return Vec::new();
    }

    let actual_size = committee_size.min(validators.len());
    let total_stake: u128 = validators.iter().map(|(_, w)| *w).sum();

    if total_stake == 0 {
        // If no stake, just take first N
        return validators
            .iter()
            .take(actual_size)
            .map(|(addr, _)| *addr)
            .collect();
    }

    let mut rng = seed_rng(seed);
    let mut selected = Vec::with_capacity(actual_size);
    let mut available: Vec<(Address, u128)> = validators.to_vec();

    for _ in 0..actual_size {
        if available.is_empty() {
            break;
        }

        let avail_stake: u128 = available.iter().map(|(_, w)| *w).sum();
        if avail_stake == 0 {
            // All remaining have zero stake, pick uniformly at random
            let idx = rng.gen_range(0..available.len());
            selected.push(available[idx].0);
            available.remove(idx);
            continue;
        }

        // Stake-weighted random selection.
        // For u128 weights, use u128 arithmetic for the weighted pick.
        let pick = (rng.next_u64() as u128 % avail_stake.saturating_add(1)) + 1;
        let mut selected_idx = 0;
        let mut cumulative: u128 = 0;
        for (i, (_, weight)) in available.iter().enumerate() {
            cumulative = cumulative.saturating_add(*weight);
            if pick <= cumulative {
                selected_idx = i;
                break;
            }
        }

        selected.push(available[selected_idx].0);
        available.remove(selected_idx);
    }

    // Sort by address for deterministic ordering (independent of selection order)
    selected.sort();
    selected
}

/// Compute a VRF output for a specific validator (for verification).
///
/// Returns a hash that can be independently computed by any node
/// to verify that the selection was correct.
pub fn compute_vrf_output(seed: &[u8], validator_address: &Address) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(seed);
    hasher.update(b"_vrf_output_");
    hasher.update(validator_address.as_bytes());
    let mut result = [0u8; 32];
    result.copy_from_slice(&hasher.finalize());
    result
}

/// Select the block proposer from the committee using the highest VRF output.
///
/// The proposer is the member with the highest `compute_vrf_output` — deterministic
/// and publicly verifiable.
pub fn select_proposer(seed: &[u8], committee: &[(Address, u128)]) -> Option<Address> {
    if committee.is_empty() {
        return None;
    }

    let mut best_addr = None;
    let mut best_hash = [0u8; 32];

    for (addr, _) in committee {
        let vrf_out = compute_vrf_output(seed, addr);
        if vrf_out > best_hash {
            best_hash = vrf_out;
            best_addr = Some(*addr);
        }
    }

    best_addr
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_validators(count: usize) -> Vec<(Address, u128)> {
        (0..count)
            .map(|i| {
                let mut addr_bytes = [0u8; 20];
                addr_bytes[0] = i as u8;
                (Address::new(addr_bytes), (i as u128 + 1) * 100)
            })
            .collect()
    }

    #[test]
    fn test_committee_selection_deterministic() {
        let validators = make_validators(10);
        let seed = b"test_seed_epoch_1";

        let committee1 = select_committee(seed, &validators, 5);
        let committee2 = select_committee(seed, &validators, 5);

        assert_eq!(
            committee1, committee2,
            "Committee selection must be deterministic"
        );
        assert_eq!(committee1.len(), 5);
    }

    #[test]
    fn test_committee_different_seeds() {
        let validators = make_validators(10);
        let seed1 = b"seed_epoch_1";
        let seed2 = b"seed_epoch_2";

        let committee1 = select_committee(seed1, &validators, 5);
        let committee2 = select_committee(seed2, &validators, 5);

        assert_ne!(committee1, committee2);
    }

    #[test]
    fn test_vrf_seed_derivation() {
        let seed1 = derive_vrf_seed(b"parent_seed", b"signature1");
        let seed2 = derive_vrf_seed(b"parent_seed", b"signature2");
        assert_ne!(seed1, seed2);
    }

    #[test]
    fn test_proposer_selection_deterministic() {
        let validators = make_validators(5);
        let seed = b"proposer_test_seed";

        let proposer1 = select_proposer(seed, &validators);
        let proposer2 = select_proposer(seed, &validators);
        assert_eq!(proposer1, proposer2);
        assert!(proposer1.is_some());
    }

    #[test]
    fn test_empty_validators() {
        let committee = select_committee(b"seed", &[], 5);
        assert!(committee.is_empty());
    }

    #[test]
    fn test_large_stake_weights() {
        let validators: Vec<(Address, u128)> = vec![
            (
                Address::new([1u8; 20]),
                1_000_000_000_000_000_000_000_000u128,
            ), // 1M tokens
            (Address::new([2u8; 20]), 500_000_000_000_000_000_000_000u128), // 500K tokens
            (Address::new([3u8; 20]), 100_000_000_000_000_000_000_000u128), // 100K tokens
        ];
        let committee = select_committee(b"large_stake_seed", &validators, 2);
        assert_eq!(committee.len(), 2);
    }
}
