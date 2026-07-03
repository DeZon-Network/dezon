/// Integration tests – verifying the complete system works end-to-end.
///
/// These tests exercise the full stack:
/// - BLS key generation and signing
/// - Blockchain creation and block addition
/// - Committee formation and vote collection
/// - RAG proof validation
/// - Merkle tree construction and verification

#[cfg(test)]
mod chain_integration_tests {
    use dezon_core::chain::blockchain::Blockchain;
    use dezon_core::chain::genesis::genesis_address;
    use dezon_core::chain::store::ChainStore;
    use dezon_core::crypto::bls::BlsKeyPair;
    use dezon_core::crypto::merkle::MerkleTree;
    use dezon_core::types::*;
    use tempfile::TempDir;

    #[test]
    fn test_full_blockchain_lifecycle() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path();

        // Open blockchain (creates genesis)
        let mut bc = Blockchain::open(path).unwrap();
        assert_eq!(bc.height(), 0);

        // Verify genesis
        let genesis = bc.genesis().unwrap();
        assert!(genesis.is_genesis());
        assert!(genesis.transactions.is_empty());

        // Use a genesis faucet address that has funds for gas
        let proposer = genesis_address("faucet_account_1");

        // Create a transaction with a valid-length signature.
        // (Signature verification is tested separately in crypto tests.)
        let mut tx = Transaction::new(b"proposal data".to_vec(), proposer.clone(), 0, 100);
        tx.signature = vec![0u8; 48]; // Valid-length BLS signature placeholder

        let parent_hash = bc.latest_block().unwrap().hash;
        let header = BlockHeader::new(parent_hash, 1, proposer);
        let block = Block::new(header, vec![tx]);

        bc.add_block(&block).unwrap();
        assert_eq!(bc.height(), 1);

        // Verify block retrieval
        let retrieved = bc.get_block(1).unwrap().unwrap();
        assert_eq!(retrieved.hash, block.hash);
        assert_eq!(retrieved.transactions.len(), 1);
    }

    #[test]
    fn test_blockchain_persistence() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path();

        // Create and populate
        {
            let mut bc = Blockchain::open(path).unwrap();
            let header =
                BlockHeader::new(bc.latest_block().unwrap().hash, 1, Address::new([2u8; 20]));
            let block = Block::new(header, vec![]);
            bc.add_block(&block).unwrap();
            assert_eq!(bc.height(), 1);
        }

        // Reopen and verify
        let bc = Blockchain::open(path).unwrap();
        assert_eq!(bc.height(), 1);
        let block = bc.get_block(1).unwrap().unwrap();
        assert_eq!(block.height(), 1);
    }

    #[test]
    fn test_transfer_transaction() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path();

        let mut bc = Blockchain::open(path).unwrap();

        // Set up two accounts with funds
        let sender = Address::new([10u8; 20]);
        let recipient = Address::new([20u8; 20]);
        let faucet = Address::new([99u8; 20]);

        // Mint tokens to sender (enough for transfer + gas)
        let mint_amount: u128 = 10_000 * 1_000_000_000_000_000_000u128; // 10,000 tokens
        bc.state().mint(&sender, mint_amount).unwrap();

        // Mint some to recipient to verify only their balance changes
        bc.state()
            .mint(&recipient, 5_000 * 1_000_000_000_000_000_000u128)
            .unwrap();

        let sender_before = bc.state().get_balance(&sender).unwrap();
        let recipient_before = bc.state().get_balance(&recipient).unwrap();

        // Create a transfer transaction: 1,000 tokens from sender to recipient
        let mut tx = Transaction::new_transfer(
            1_000 * 1_000_000_000_000_000_000u128, // 1,000 tokens
            recipient.clone(),
            sender.clone(),
            0,
            1, // gas_price = 1
        );
        tx.signature = vec![0u8; 48]; // placeholder

        // Wrap in a block
        let parent_hash = bc.latest_block().unwrap().hash;
        let header = BlockHeader::new(parent_hash, 1, faucet.clone());
        let block = Block::new(header, vec![tx]);

        bc.add_block(&block).unwrap();

        // Verify balances changed correctly
        let sender_after = bc.state().get_balance(&sender).unwrap();
        let recipient_after = bc.state().get_balance(&recipient).unwrap();

        // Sender should have lost: 1,000 tokens (transfer) + gas (1 * 1000 = 1000)
        // Block reward goes to the block proposer (faucet), NOT the transaction sender.
        let gas_cost: u128 = 1 * 1000;
        let transfer_amount: u128 = 1_000 * 1_000_000_000_000_000_000u128;

        assert_eq!(sender_after, sender_before - transfer_amount - gas_cost);
        assert_eq!(recipient_after, recipient_before + transfer_amount);

        // Verify block was stored
        let stored = bc.get_block(1).unwrap().unwrap();
        assert_eq!(stored.transactions.len(), 1);
        assert!(stored.transactions[0].is_transfer());
        assert_eq!(stored.transactions[0].amount, transfer_amount);
        assert_eq!(stored.transactions[0].recipient, recipient);
    }

    #[test]
    fn test_transfer_insufficient_balance() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path();

        let mut bc = Blockchain::open(path).unwrap();

        let sender = Address::new([10u8; 20]);
        let recipient = Address::new([20u8; 20]);

        // Mint only 500 tokens to sender but try to send 1,000
        bc.state()
            .mint(&sender, 500 * 1_000_000_000_000_000_000u128)
            .unwrap();

        let mut tx = Transaction::new_transfer(
            1_000 * 1_000_000_000_000_000_000u128,
            recipient,
            sender,
            0,
            1,
        );
        tx.signature = vec![0u8; 48];

        let parent_hash = bc.latest_block().unwrap().hash;
        let header = BlockHeader::new(parent_hash, 1, Address::new([99u8; 20]));
        let block = Block::new(header, vec![tx]);

        let result = bc.add_block(&block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("Insufficient balance"));
    }
}

#[cfg(test)]
mod consensus_integration_tests {
    use dezon_core::consensus::committee::CommitteeManager;
    use dezon_core::consensus::proposer::BlockProposer;
    use dezon_core::consensus::validator::{self, ValidationResult};
    use dezon_core::crypto::bls::BlsKeyPair;
    use dezon_core::crypto::merkle::MerkleTree;
    use dezon_core::types::*;

    #[test]
    fn test_end_to_end_consensus_flow() {
        // Setup: 10 validators
        let validators: Vec<(Address, u128)> = (0..10)
            .map(|i| {
                let mut addr = [0u8; 20];
                addr[0] = i as u8;
                (Address::new(addr), 100 * (i as u128 + 1))
            })
            .collect();

        let seed = b"integration_test_seed_epoch_1";

        // Form committee
        let mut cm = CommitteeManager::new(5, 10);
        let committee = cm.form_committee(seed, &validators, 0);
        assert_eq!(committee.size(), 5);

        // Create a proposal
        let pubkey = BlsPublicKey::new(vec![1u8; 48]).unwrap();
        let proposal = RAGProposal::new(
            "What is the maximum voltage?".to_string(),
            vec![b"240V".to_vec()],
            "The maximum voltage is 240V.".to_string(),
            vec![0.9, 0.1, 0.2],
            vec![0.8, 0.3, 0.1],
            MerkleTree::from_chunks(&[b"240V".to_vec()]).root(),
            pubkey,
            0,
        );

        let proposal_hash = proposal.compute_hash();

        // Each committee member validates and votes
        let mut votes = Vec::new();
        for member in &committee.members {
            // Simulate validator's own RAG execution (similar embeddings)
            let validator_query = vec![0.91, 0.12, 0.18];
            let validator_output = vec![0.79, 0.28, 0.12];

            let result = validator::validate_rag_proposal(
                &proposal,
                &validator_query,
                &validator_output,
                MerkleTree::from_chunks(&[b"240V".to_vec()]).root(),
                0.85,
            );

            let vote = ValidatorVote::new(
                member.clone(),
                result.approved,
                result.query_similarity,
                result.output_similarity,
                result.chunk_merkle_root,
            );
            votes.push(vote);
        }

        // Submit votes to committee manager
        for vote in votes {
            cm.submit_vote(proposal_hash, vote).unwrap();
        }

        // Try to finalize proof
        let aggregate_sig = vec![0u8; 48]; // Placeholder
        let proof = cm.try_finalize_proof(&proposal_hash, aggregate_sig);
        assert!(
            proof.is_some(),
            "RAG proof should be finalized with >2/3 agreement"
        );

        let proof = proof.unwrap();
        assert!(proof.is_valid());
        assert!(proof.approval_count() >= 4); // >2/3 of 5 = at least 4
    }
}

#[cfg(test)]
mod crypto_integration_tests {
    use dezon_core::crypto::bls::{self, BlsKeyPair};
    use dezon_core::crypto::merkle::MerkleTree;
    use dezon_core::types::Hash;

    #[test]
    fn test_blslifecycle() {
        // Generate 3 keypairs (simulating 3 validators)
        let kp1 = BlsKeyPair::generate_from_seed(b"validator1").unwrap();
        let kp2 = BlsKeyPair::generate_from_seed(b"validator2").unwrap();
        let kp3 = BlsKeyPair::generate_from_seed(b"validator3").unwrap();

        let message = b"Dezon blockchain consensus message";

        // All three sign
        let sig1 = kp1.sign(message).unwrap();
        let sig2 = kp2.sign(message).unwrap();
        let sig3 = kp3.sign(message).unwrap();

        // Verify individually
        assert!(bls::verify_signature(message, &sig1, kp1.public_key_bytes()).unwrap());
        assert!(bls::verify_signature(message, &sig2, kp2.public_key_bytes()).unwrap());
        assert!(bls::verify_signature(message, &sig3, kp3.public_key_bytes()).unwrap());

        // Aggregate signatures
        let agg_sig = bls::aggregate_signatures(&[sig1, sig2, sig3]).unwrap();

        // Aggregate public keys
        let agg_pk = bls::aggregate_public_keys(&[
            kp1.public_key_bytes().to_vec(),
            kp2.public_key_bytes().to_vec(),
            kp3.public_key_bytes().to_vec(),
        ])
        .unwrap();

        // Verify aggregate
        assert!(bls::verify_aggregate_signature(message, &agg_sig, &agg_pk).unwrap());
    }

    #[test]
    fn test_merkle_proof_with_chunks() {
        let chunks: Vec<Vec<u8>> = (0..10)
            .map(|i| format!("Document chunk number {}", i).into_bytes())
            .collect();

        let tree = MerkleTree::from_chunks(&chunks);
        let root = tree.root();

        // Verify all chunks have valid proofs
        for i in 0..chunks.len() {
            let proof = tree.proof(i);
            let leaf = dezon_core::crypto::merkle::hash_leaf(&chunks[i]);
            assert!(
                MerkleTree::verify_proof_at_index(leaf, &proof, root, i),
                "Merkle proof failed for chunk {}",
                i
            );
        }
    }
}

#[cfg(test)]
mod multisig_integration_tests {
    use dezon_core::chain::blockchain::Blockchain;
    use dezon_core::chain::genesis::{
        treasury_address, treasury_signer_keypair, TREASURY_AMOUNT, TREASURY_SIGNER_COUNT,
        TREASURY_THRESHOLD,
    };
    use dezon_core::crypto::bls::BlsKeyPair;
    use dezon_core::types::*;
    use tempfile::TempDir;

    /// Verify the genesis treasury is correctly set up with 1B tokens and a 5-of-7 config.
    #[test]
    fn test_genesis_treasury_balance() {
        let tmp = TempDir::new().unwrap();
        let bc = Blockchain::open(tmp.path()).unwrap();

        let treasury_addr = treasury_address();

        // Treasury should have 1B tokens
        let balance = bc.state().get_balance(&treasury_addr).unwrap();
        assert_eq!(balance, TREASURY_AMOUNT);

        // Multisig config should exist with 7 signers, threshold 5
        let config = bc.state().get_multisig(&treasury_addr).unwrap();
        assert!(config.is_some());
        let config = config.unwrap();
        assert_eq!(config.signers.len(), TREASURY_SIGNER_COUNT);
        assert_eq!(config.threshold, TREASURY_THRESHOLD);
        assert_eq!(config.nonce, 0);
        assert_eq!(config.address, treasury_addr);
    }

    /// Execute a valid multisig transfer from the treasury — 5-of-7 signatures.
    #[test]
    fn test_multisig_transfer_execution() {
        let tmp = TempDir::new().unwrap();
        let mut bc = Blockchain::open(tmp.path()).unwrap();

        let treasury_addr = treasury_address();
        let recipient = Address::new([77u8; 20]);
        let transfer_amount: u128 = 100 * 1_000_000_000_000_000_000u128; // 100 tokens

        let treasury_before = bc.state().get_balance(&treasury_addr).unwrap();
        let recipient_before = bc.state().get_balance(&recipient).unwrap();

        // Get the current nonce from the config
        let config = bc.state().get_multisig(&treasury_addr).unwrap().unwrap();
        let nonce = config.nonce;

        // Build the payload
        let payload = MultisigPayload {
            inner_recipient: recipient.clone(),
            inner_amount: transfer_amount,
            inner_nonce: nonce,
            signatures: vec![],
        };
        let signing_bytes = payload.signing_bytes();

        // Collect 5-of-7 signatures
        let mut sigs = Vec::new();
        for i in 0..TREASURY_THRESHOLD {
            let kp = treasury_signer_keypair(i + 1); // signers are 1-indexed
            let sig = kp.sign(&signing_bytes).unwrap();
            sigs.push(MultisigSig {
                signer_index: i,
                signature: sig,
            });
        }

        let payload = MultisigPayload {
            inner_recipient: recipient.clone(),
            inner_amount: transfer_amount,
            inner_nonce: nonce,
            signatures: sigs,
        };

        // Build the multisig transaction
        let tx = Transaction::new_multisig_transfer(payload, treasury_addr.clone(), 0, 1);

        // Wrap in a block and apply — use a separate proposer to avoid block reward
        // being minted to the treasury address (which would complicate balance checks)
        let block_proposer = Address::new([88u8; 20]);
        let parent_hash = bc.latest_block().unwrap().hash;
        let header = BlockHeader::new(parent_hash, 1, block_proposer);
        let block = Block::new(header, vec![tx]);

        bc.add_block(&block).unwrap();

        // Verify balances
        let treasury_after = bc.state().get_balance(&treasury_addr).unwrap();
        let recipient_after = bc.state().get_balance(&recipient).unwrap();

        // Treasury should have lost: transfer_amount + gas (1 * 1000)
        let gas_cost: u128 = 1 * 1000;
        assert_eq!(treasury_after, treasury_before - transfer_amount - gas_cost);
        assert_eq!(recipient_after, recipient_before + transfer_amount);

        // Multisig nonce should have incremented
        let config_after = bc.state().get_multisig(&treasury_addr).unwrap().unwrap();
        assert_eq!(config_after.nonce, nonce + 1);

        // Verify block was stored
        let stored = bc.get_block(1).unwrap().unwrap();
        assert_eq!(stored.transactions.len(), 1);
        assert!(stored.transactions[0].is_multisig());
    }

    /// Attempt a multisig transfer with only 4 signatures (below 5-of-7 threshold).
    #[test]
    fn test_multisig_insufficient_signatures() {
        let tmp = TempDir::new().unwrap();
        let mut bc = Blockchain::open(tmp.path()).unwrap();

        let treasury_addr = treasury_address();
        let recipient = Address::new([77u8; 20]);
        let transfer_amount: u128 = 100 * 1_000_000_000_000_000_000u128;

        let config = bc.state().get_multisig(&treasury_addr).unwrap().unwrap();
        let nonce = config.nonce;

        let payload = MultisigPayload {
            inner_recipient: recipient,
            inner_amount: transfer_amount,
            inner_nonce: nonce,
            signatures: vec![],
        };
        let signing_bytes = payload.signing_bytes();

        // Collect only 4 signatures (below threshold of 5)
        let mut sigs = Vec::new();
        for i in 0..4 {
            let kp = treasury_signer_keypair(i + 1);
            let sig = kp.sign(&signing_bytes).unwrap();
            sigs.push(MultisigSig {
                signer_index: i,
                signature: sig,
            });
        }

        let payload = MultisigPayload {
            inner_recipient: payload.inner_recipient,
            inner_amount: payload.inner_amount,
            inner_nonce: nonce,
            signatures: sigs,
        };

        let tx = Transaction::new_multisig_transfer(payload, treasury_addr.clone(), 0, 1);

        let parent_hash = bc.latest_block().unwrap().hash;
        let header = BlockHeader::new(parent_hash, 1, treasury_addr.clone());
        let block = Block::new(header, vec![tx]);

        let result = bc.add_block(&block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("Insufficient signatures"),
            "Expected 'Insufficient signatures' error, got: {}",
            err_msg
        );
    }

    /// Attempt a multisig transfer with a signature from an unauthorized signer.
    #[test]
    fn test_multisig_unauthorized_signer() {
        let tmp = TempDir::new().unwrap();
        let mut bc = Blockchain::open(tmp.path()).unwrap();

        let treasury_addr = treasury_address();
        let recipient = Address::new([77u8; 20]);
        let transfer_amount: u128 = 100 * 1_000_000_000_000_000_000u128;

        let config = bc.state().get_multisig(&treasury_addr).unwrap().unwrap();
        let nonce = config.nonce;

        let payload = MultisigPayload {
            inner_recipient: recipient,
            inner_amount: transfer_amount,
            inner_nonce: nonce,
            signatures: vec![],
        };
        let signing_bytes = payload.signing_bytes();

        // Create an unauthorized keypair
        let rogue_kp = BlsKeyPair::generate_from_seed(b"rogue_signer_not_in_config").unwrap();
        let rogue_sig = rogue_kp.sign(&signing_bytes).unwrap();

        let sigs = vec![MultisigSig {
            signer_index: 99, // out-of-range index
            signature: rogue_sig,
        }];

        let payload = MultisigPayload {
            inner_recipient: payload.inner_recipient,
            inner_amount: payload.inner_amount,
            inner_nonce: nonce,
            signatures: sigs,
        };

        let tx = Transaction::new_multisig_transfer(payload, treasury_addr.clone(), 0, 1);

        let parent_hash = bc.latest_block().unwrap().hash;
        let header = BlockHeader::new(parent_hash, 1, treasury_addr.clone());
        let block = Block::new(header, vec![tx]);

        let result = bc.add_block(&block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("out of range"),
            "Expected 'out of range' error, got: {}",
            err_msg
        );
    }

    /// Verify replay protection: reusing the same nonce should fail.
    #[test]
    fn test_multisig_replay_protection() {
        let tmp = TempDir::new().unwrap();
        let mut bc = Blockchain::open(tmp.path()).unwrap();

        let treasury_addr = treasury_address();
        let recipient = Address::new([77u8; 20]);
        let transfer_amount: u128 = 100 * 1_000_000_000_000_000_000u128;

        let config = bc.state().get_multisig(&treasury_addr).unwrap().unwrap();
        let nonce = config.nonce;

        let payload = MultisigPayload {
            inner_recipient: recipient.clone(),
            inner_amount: transfer_amount,
            inner_nonce: nonce,
            signatures: vec![],
        };
        let signing_bytes = payload.signing_bytes();

        // Collect 5 signatures
        let mut sigs = Vec::new();
        for i in 0..TREASURY_THRESHOLD {
            let kp = treasury_signer_keypair(i + 1);
            let sig = kp.sign(&signing_bytes).unwrap();
            sigs.push(MultisigSig {
                signer_index: i,
                signature: sig,
            });
        }

        let payload = MultisigPayload {
            inner_recipient: recipient.clone(),
            inner_amount: transfer_amount,
            inner_nonce: nonce,
            signatures: sigs.clone(),
        };

        let tx = Transaction::new_multisig_transfer(payload, treasury_addr.clone(), 0, 1);
        let block_proposer = Address::new([88u8; 20]);
        let parent_hash = bc.latest_block().unwrap().hash;
        let mut header = BlockHeader::new(parent_hash, 1, block_proposer);
        header.timestamp = bc.latest_block().unwrap().header.timestamp + 1;
        let block = Block::new(header, vec![tx]);
        bc.add_block(&block).unwrap();

        // Now try to replay with the same nonce (should fail)
        let payload2 = MultisigPayload {
            inner_recipient: recipient,
            inner_amount: transfer_amount,
            inner_nonce: nonce, // same nonce as before (should be nonce+1 now)
            signatures: sigs,
        };

        let tx2 = Transaction::new_multisig_transfer(payload2, treasury_addr.clone(), 0, 1);
        let parent_hash2 = bc.latest_block().unwrap().hash;
        let mut header2 = BlockHeader::new(parent_hash2, 2, Address::new([89u8; 20]));
        header2.timestamp = bc.latest_block().unwrap().header.timestamp + 2;
        let block2 = Block::new(header2, vec![tx2]);

        let result = bc.add_block(&block2);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("nonce mismatch") || err_msg.contains("Nonce"),
            "Expected nonce error, got: {}",
            err_msg
        );
    }
}
