/// Consensus-specific tests.
///
/// Tests for:
/// - PoS stake management
/// - Committee formation and rotation
/// - VRF-based selection
/// - Vote collection and finalization
/// - Slashing mechanics
#[cfg(test)]
mod pos_tests {
    use dezon_core::consensus::pos::PosManager;
    use dezon_core::types::{Address, StakeInfo};

    #[test]
    fn test_stake_weighted_selection() {
        let mut pos = PosManager::new();

        // Validator A: 1000 stake
        pos.add_validator(StakeInfo::new(Address::new([1u8; 20]), 1000, 0, 100));
        // Validator B: 3000 stake (3x more likely to be selected)
        pos.add_validator(StakeInfo::new(Address::new([2u8; 20]), 3000, 0, 100));
        // Validator C: 6000 stake (6x more likely)
        pos.add_validator(StakeInfo::new(Address::new([3u8; 20]), 6000, 0, 100));

        assert_eq!(pos.total_stake(), 10_000);
        assert_eq!(pos.validator_count(), 3);

        // Run selection many times and check distribution
        let mut counts = std::collections::HashMap::new();
        for seed in 0..100 {
            let seed_bytes = format!("test_seed_{}", seed);
            let proposer = pos.select_proposer(seed_bytes.as_bytes());
            if let Some(addr) = proposer {
                *counts.entry(addr.to_hex()).or_insert(0) += 1;
            }
        }

        // Validator C should be selected most often (highest stake)
        let c_count = *counts.get(&Address::new([3u8; 20]).to_hex()).unwrap_or(&0);
        let a_count = *counts.get(&Address::new([1u8; 20]).to_hex()).unwrap_or(&0);
        assert!(
            c_count > a_count,
            "Higher stake should be selected more often"
        );
    }
}

#[cfg(test)]
mod committee_tests {
    use dezon_core::consensus::committee::CommitteeManager;
    use dezon_core::types::{Address, ValidatorVote};

    #[test]
    fn test_committee_rotation() {
        let mut cm = CommitteeManager::new(3, 10);
        let validators: Vec<(Address, u128)> = (0..10)
            .map(|i| (Address::new([i; 20]), (i as u128 + 1) * 100))
            .collect();

        // Epoch 1
        let c1 = cm.form_committee(b"seed1", &validators, 0);
        assert_eq!(c1.formation_height, 0);
        assert_eq!(c1.expiration_height, 10);
        assert!(!cm.needs_rotation(5));
        assert!(cm.needs_rotation(10));

        // Epoch 2
        let c2 = cm.form_committee(b"seed2", &validators, 10);
        assert_eq!(c2.formation_height, 10);
        assert_eq!(c2.expiration_height, 20);
        assert!(!cm.needs_rotation(15));
        assert!(cm.needs_rotation(20));
    }

    #[test]
    fn test_vote_quorum_requires_all_three_for_small_committee() {
        // With 3 members, ceil(3 * 0.67) = 3 approving votes needed
        let mut cm = CommitteeManager::new(3, 10);
        let validators = vec![
            (Address::new([1u8; 20]), 1000),
            (Address::new([2u8; 20]), 1000),
            (Address::new([3u8; 20]), 1000),
        ];
        cm.form_committee(b"seed", &validators, 0);

        let subject_hash = [42u8; 32];
        let members = cm.current_committee().unwrap().members.clone();

        // 2 approve, 1 reject -> below quorum
        for (i, &member) in members.iter().take(2).enumerate() {
            let vote = ValidatorVote::new(member, true, vec![i as u8; 48]);
            cm.submit_vote(subject_hash, vote).unwrap();
        }
        let reject_vote = ValidatorVote::new(members[2], false, vec![2u8; 48]);
        cm.submit_vote(subject_hash, reject_vote).unwrap();
        assert!(!cm.has_enough_votes(&subject_hash));
        assert_eq!(cm.approval_count(&subject_hash), 2);

        // Retrying with all 3 approving reaches the quorum
        cm.clear_votes(&subject_hash);
        for (i, member) in members.iter().enumerate() {
            let vote = ValidatorVote::new(*member, true, vec![i as u8; 48]);
            cm.submit_vote(subject_hash, vote).unwrap();
        }
        assert!(cm.has_enough_votes(&subject_hash));
    }

    #[test]
    fn test_vote_fails_when_1_of_3_approves() {
        let mut cm = CommitteeManager::new(3, 10);
        let validators = vec![
            (Address::new([1u8; 20]), 1000),
            (Address::new([2u8; 20]), 1000),
            (Address::new([3u8; 20]), 1000),
        ];
        cm.form_committee(b"seed", &validators, 0);

        let subject_hash = [42u8; 32];
        let members = cm.current_committee().unwrap().members.clone();

        // Only 1 approves
        let vote = ValidatorVote::new(members[0], true, vec![0u8; 48]);
        cm.submit_vote(subject_hash, vote).unwrap();

        let reject1 = ValidatorVote::new(members[1], false, vec![1u8; 48]);
        cm.submit_vote(subject_hash, reject1).unwrap();

        let reject2 = ValidatorVote::new(members[2], false, vec![2u8; 48]);
        cm.submit_vote(subject_hash, reject2).unwrap();

        assert!(
            !cm.has_enough_votes(&subject_hash),
            "1/3 is not supermajority"
        );
        assert_eq!(cm.approval_count(&subject_hash), 1);
    }
}
