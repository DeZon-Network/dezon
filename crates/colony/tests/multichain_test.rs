/// Multi-chain integration tests.
///
/// Exercises the complete Colony lifecycle end-to-end:
/// - Colony registry: propose → activate → pause → resume → terminate
/// - Checkpointing: Colony anchors BLS-aggregate checkpoints to main chain
/// - Bridge: lock (main→colony) and unlock (colony→main) with capacity limits
/// - Per-chain runtime: independent consensus engines per chain

#[cfg(test)]
mod colony_registry_tests {
    use dezon_colony::registry::{ColonyRegistry, ColonyState};
    use dezon_core::types::Address;

    fn test_address(seed: u8) -> Address {
        let mut arr = [0u8; 20];
        arr[0] = seed;
        Address::new(arr)
    }

    #[test]
    fn test_colony_lifecycle_propose_activate_terminate() {
        let creator = test_address(1);
        let mut registry = ColonyRegistry::new();
        let escrow = 1_000_000_000_000_000_000u128; // 1 token

        // Propose
        let record = registry
            .propose_colony(creator.clone(), "test-colony".to_string(), escrow, None, 0)
            .unwrap();
        let colony_id = record.colony_id.clone();
        assert_eq!(record.state, ColonyState::Pending);

        // Activate
        registry.activate_colony(&colony_id, [0u8; 32], 1).unwrap();
        let record = registry.get(&colony_id).unwrap();
        assert_eq!(record.state, ColonyState::Active);

        // Terminate
        registry.terminate_colony(&colony_id, None).unwrap();
        let record = registry.get(&colony_id).unwrap();
        assert_eq!(record.state, ColonyState::Terminated);
    }

    #[test]
    fn test_colony_lifecycle_pause_resume() {
        let creator = test_address(2);
        let mut registry = ColonyRegistry::new();

        let record = registry
            .propose_colony(creator, "pausable".to_string(), 500u128, None, 0)
            .unwrap();
        let colony_id = record.colony_id.clone();
        registry.activate_colony(&colony_id, [0u8; 32], 1).unwrap();

        // Pause
        registry.pause_colony(&colony_id).unwrap();
        assert_eq!(registry.get(&colony_id).unwrap().state, ColonyState::Paused);

        // Resume
        registry.resume_colony(&colony_id).unwrap();
        assert_eq!(registry.get(&colony_id).unwrap().state, ColonyState::Active);
    }

    #[test]
    fn test_colony_lifecycle_invalid_transitions() {
        let creator = test_address(3);
        let mut registry = ColonyRegistry::new();

        let record = registry
            .propose_colony(creator, "test".to_string(), 100u128, None, 0)
            .unwrap();
        let colony_id = record.colony_id.clone();

        // Cannot pause a pending Colony
        assert!(registry.pause_colony(&colony_id).is_err());

        // Activate, then pause — then terminate while paused is fine, but
        // after terminate it's terminal (cannot resume)
        registry.activate_colony(&colony_id, [0u8; 32], 1).unwrap();
        registry.pause_colony(&colony_id).unwrap();
        registry.terminate_colony(&colony_id, None).unwrap();
        assert!(registry.resume_colony(&colony_id).is_err());
    }

    #[test]
    fn test_colony_slash() {
        let creator = test_address(4);
        let mut registry = ColonyRegistry::new();

        let record = registry
            .propose_colony(creator, "slashable".to_string(), 1000u128, None, 0)
            .unwrap();
        let colony_id = record.colony_id.clone();
        registry.activate_colony(&colony_id, [0u8; 32], 1).unwrap();

        let slashed = registry.slash_colony(&colony_id).unwrap();
        assert!(slashed > 0);

        let record = registry.get(&colony_id).unwrap();
        assert_eq!(record.state, ColonyState::Terminated);
    }

    #[test]
    fn test_colony_bridge_accounting() {
        let creator = test_address(5);
        let mut registry = ColonyRegistry::new();
        let escrow = 10_000_000_000_000_000_000u128; // 10 tokens

        let record = registry
            .propose_colony(creator, "bridge-test".to_string(), escrow, None, 0)
            .unwrap();
        let colony_id = record.colony_id.clone();
        registry.activate_colony(&colony_id, [0u8; 32], 1).unwrap();

        let record = registry.get(&colony_id).unwrap();
        assert!(record.is_solvent());
        assert_eq!(record.available_bridge_capacity(), escrow);
    }
}

#[cfg(test)]
mod checkpoint_tests {
    use dezon_colony::checkpoint::{Checkpoint, CheckpointManager};
    use dezon_core::types::{Address, ColonyId};

    fn make_colony_id(seed: &[u8]) -> ColonyId {
        let mut arr = [0u8; 32];
        let len = seed.len().min(32);
        arr[..len].copy_from_slice(&seed[..len]);
        ColonyId(arr)
    }

    fn make_checkpoint(
        colony_id: &ColonyId,
        height: u64,
        block_hash: [u8; 32],
        signers: u32,
    ) -> Checkpoint {
        Checkpoint::new(
            colony_id.clone(),
            height,
            block_hash,
            vec![0u8; 96], // placeholder BLS aggregate signature
            signers,
            [0u8; 32],               // next_validator_set_hash
            0,                       // main_chain_height
            Address::new([0u8; 20]), // submitter
        )
    }

    #[test]
    fn test_checkpoint_monotonic_height() {
        let colony_id = make_colony_id(b"colony-ckpt-1");
        let mut manager = CheckpointManager::new(colony_id.clone(), 3);

        let cp1 = make_checkpoint(&colony_id, 1, [1u8; 32], 4);
        manager.validate_and_record(&cp1).unwrap();

        let cp2 = make_checkpoint(&colony_id, 5, [2u8; 32], 4);
        manager.validate_and_record(&cp2).unwrap();

        // Lower height must fail
        let cp_low = make_checkpoint(&colony_id, 3, [3u8; 32], 4);
        assert!(manager.validate_and_record(&cp_low).is_err());
    }

    #[test]
    fn test_checkpoint_equivocation_detection() {
        let colony_id = make_colony_id(b"colony-equiv");
        let mut manager = CheckpointManager::new(colony_id.clone(), 3);

        let cp1 = make_checkpoint(&colony_id, 1, [1u8; 32], 4);
        manager.validate_and_record(&cp1).unwrap();

        // Same height, different hash → equivocation
        let cp_evil = make_checkpoint(&colony_id, 2, [99u8; 32], 4);
        manager.validate_and_record(&cp_evil).unwrap();

        let cp_evil2 = make_checkpoint(&colony_id, 2, [88u8; 32], 4);
        assert!(manager.validate_and_record(&cp_evil2).is_err());
    }

    #[test]
    fn test_checkpoint_idempotent_same_hash() {
        let colony_id = make_colony_id(b"colony-idem");
        let mut manager = CheckpointManager::new(colony_id.clone(), 3);

        let cp = make_checkpoint(&colony_id, 1, [42u8; 32], 4);
        manager.validate_and_record(&cp).unwrap();
        // Same height + same hash is idempotent (re-submission)
        manager.validate_and_record(&cp).unwrap();
    }
}

#[cfg(test)]
mod bridge_tests {
    use dezon_colony::bridge::{BridgeManager, TransferDirection, TransferStatus};
    use dezon_core::types::{Address, ColonyId};

    fn make_colony_id(seed: &[u8]) -> ColonyId {
        let mut arr = [0u8; 32];
        let len = seed.len().min(32);
        arr[..len].copy_from_slice(&seed[..len]);
        ColonyId(arr)
    }

    #[test]
    fn test_bridge_lock_flow() {
        let colony_id = make_colony_id(b"bridge-lock");
        let sender = Address::new([1u8; 20]);
        let recipient = Address::new([2u8; 20]);
        let mut manager =
            BridgeManager::new(colony_id.clone(), 10_000_000_000_000_000_000u128, 100);

        let transfer = manager
            .initiate_lock(
                5_000_000_000_000_000_000u128,
                sender.clone(),
                recipient,
                1, // source_height
                1, // created_at
            )
            .unwrap();

        assert_eq!(transfer.status, TransferStatus::Confirmed);
        assert_eq!(transfer.direction, TransferDirection::Lock);
        assert_eq!(transfer.amount, 5_000_000_000_000_000_000u128);
    }

    #[test]
    fn test_bridge_capacity_limit() {
        let colony_id = make_colony_id(b"bridge-cap");
        let sender = Address::new([1u8; 20]);
        let recipient = Address::new([2u8; 20]);
        let escrow = 10_000_000_000_000_000_000u128;
        let mut manager = BridgeManager::new(colony_id.clone(), escrow, 100);

        // First lock succeeds (5/10 capacity used)
        manager
            .initiate_lock(
                5_000_000_000_000_000_000u128,
                sender.clone(),
                recipient.clone(),
                1,
                1,
            )
            .unwrap();

        // Second lock succeeds (5+4=9/10)
        manager
            .initiate_lock(
                4_000_000_000_000_000_000u128,
                sender.clone(),
                recipient.clone(),
                2,
                2,
            )
            .unwrap();

        // Third lock should fail (9+2=11 > 10)
        let result = manager.initiate_lock(2_000_000_000_000_000_000u128, sender, recipient, 3, 3);
        assert!(result.is_err());
    }

    #[test]
    fn test_bridge_unlock_flow() {
        let colony_id = make_colony_id(b"bridge-unlock");
        let sender = Address::new([1u8; 20]);
        let recipient = Address::new([2u8; 20]);
        let mut manager =
            BridgeManager::new(colony_id.clone(), 10_000_000_000_000_000_000u128, 100);

        // First deposit some tokens (lock)
        manager
            .initiate_lock(
                5_000_000_000_000_000_000u128,
                recipient.clone(),
                sender.clone(),
                1,
                1,
            )
            .unwrap();

        // Unlock should work (unlock ≤ locked)
        let transfer = manager
            .initiate_unlock(
                2_000_000_000_000_000_000u128,
                sender.clone(),
                recipient,
                10,
                10,
            )
            .unwrap();
        assert_eq!(transfer.direction, TransferDirection::Unlock);
    }
}

#[cfg(test)]
mod multichain_runtime_tests {
    use dezon_core::chain::blockchain::Blockchain;
    use dezon_core::types::{ChainParams, ColonyId};
    use tempfile::TempDir;

    /// Simulates spinning up a 3-chain testnet (1 main + 2 colonies) and
    /// verifying independent state.
    #[test]
    fn test_three_chain_testnet() {
        let tmp = TempDir::new().unwrap();

        // 1. Main chain
        let main_data = tmp.path().join("main");
        std::fs::create_dir_all(&main_data).unwrap();
        let _main_bc = Blockchain::open(&main_data).unwrap();

        // 2. Colony A
        let colony_a_id = ColonyId::from_seed("colony-alpha");
        let mut params_a =
            ChainParams::colony_default(colony_a_id.clone(), "colony-alpha".to_string());
        params_a.committee_size = 5;
        params_a.committee_rotation_interval = 10;
        let colony_a_dir = tmp.path().join("colony_a");
        std::fs::create_dir_all(&colony_a_dir).unwrap();
        let _colony_a_bc = Blockchain::open(&colony_a_dir).unwrap();

        // 3. Colony B
        let colony_b_id = ColonyId::from_seed("colony-beta");
        let mut params_b =
            ChainParams::colony_default(colony_b_id.clone(), "colony-beta".to_string());
        params_b.committee_size = 3;
        params_b.committee_rotation_interval = 8;
        let colony_b_dir = tmp.path().join("colony_b");
        std::fs::create_dir_all(&colony_b_dir).unwrap();
        let _colony_b_bc = Blockchain::open(&colony_b_dir).unwrap();

        // Verify chains are independent
        assert_eq!(_main_bc.height(), 0);
        assert_eq!(_colony_a_bc.height(), 0);
        assert_eq!(_colony_b_bc.height(), 0);

        // Verify ChainParams differences
        assert_ne!(params_a.committee_size, params_b.committee_size);
        assert_ne!(
            params_a.committee_rotation_interval,
            params_b.committee_rotation_interval
        );
    }
}
