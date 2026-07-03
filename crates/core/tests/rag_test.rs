/// RAG-specific tests.
///
/// Tests for:
/// - Cosine similarity computation
/// - Embedding serialization
/// - RAG proposal creation and hashing
/// - Merkle tree chunk commitment
/// - RAG proof validation

#[cfg(test)]
mod similarity_tests {
    use dezon_core::rag::similarity::{
        avg_similarity, cosine_similarity, euclidean_distance, meets_threshold,
    };

    #[test]
    fn test_high_similarity() {
        let a = vec![1.0, 0.0, 0.0, 0.0];
        let b = vec![0.99, 0.14, 0.0, 0.0]; // Very close to a
        let sim = cosine_similarity(&a, &b);
        assert!(sim > 0.95);
        assert!(meets_threshold(&a, &b, 0.85));
    }

    #[test]
    fn test_threshold_boundary() {
        let a = vec![1.0, 0.0, 0.0];
        let b = vec![0.86, 0.5, 0.0];
        let sim = cosine_similarity(&a, &b);
        // ~0.86, right at threshold
        assert!(meets_threshold(&a, &b, 0.85));
        assert!(!meets_threshold(&a, &b, 0.87));
    }

    #[test]
    fn test_avg_similarity_across_results() {
        let query = vec![1.0, 0.0, 0.0];
        let results = vec![
            vec![0.98, 0.1, 0.0], // High similarity
            vec![0.95, 0.3, 0.0], // High similarity
            vec![0.3, 0.9, 0.0],  // Low similarity
        ];
        let avg = avg_similarity(&query, &results);
        // Should be somewhere in the middle
        assert!(avg > 0.5 && avg < 0.95);
    }
}

#[cfg(test)]
mod proposal_tests {
    use dezon_core::crypto::merkle::MerkleTree;
    use dezon_core::types::{BlsPublicKey, BlsSignature, RAGProposal};

    fn make_test_proposal() -> RAGProposal {
        let chunks = vec![
            b"The maximum voltage is 240V".to_vec(),
            b"Residential circuits use 120V".to_vec(),
        ];
        let pubkey = BlsPublicKey::new(vec![1u8; 48]).unwrap();

        RAGProposal::new(
            "What is the maximum voltage?".to_string(),
            chunks.clone(),
            "The maximum voltage for residential buildings is 240V.".to_string(),
            vec![0.1, 0.2, 0.3],
            vec![0.4, 0.5, 0.6],
            MerkleTree::from_chunks(&chunks).root(),
            pubkey,
            42,
        )
    }

    #[test]
    fn test_proposal_hash_deterministic() {
        let p1 = make_test_proposal();
        let p2 = make_test_proposal();
        assert_eq!(p1.compute_hash(), p2.compute_hash());
    }

    #[test]
    fn test_proposal_chunk_hashes() {
        let proposal = make_test_proposal();
        assert_eq!(proposal.chunks.len(), 2);
        assert_eq!(proposal.chunk_hashes.len(), 2);

        // Verify chunk hashes match individual SHA-256
        for (i, chunk) in proposal.chunks.iter().enumerate() {
            let expected = RAGProposal::hash_chunk(chunk);
            assert_eq!(proposal.chunk_hashes[i], expected);
        }
    }

    #[test]
    fn test_proposal_serialization() {
        let proposal = make_test_proposal();

        // JSON roundtrip
        let json = proposal.to_json().unwrap();
        let from_json: RAGProposal = RAGProposal::from_json(&json).unwrap();
        assert_eq!(proposal.query, from_json.query);
        assert_eq!(proposal.nonce, from_json.nonce);

        // Bincode roundtrip
        let bincode_data = proposal.to_bincode().unwrap();
        let from_bincode: RAGProposal = RAGProposal::from_bincode(&bincode_data).unwrap();
        assert_eq!(proposal.compute_hash(), from_bincode.compute_hash());
    }
}

#[cfg(test)]
mod rag_proof_tests {
    use dezon_core::types::{Address, RAGProof, ValidatorVote};

    fn make_proof(approvals: usize, total: usize) -> RAGProof {
        let votes: Vec<ValidatorVote> = (0..total)
            .map(|i| {
                ValidatorVote::new(
                    Address::new([i as u8; 20]),
                    i < approvals,
                    if i < approvals { 0.92 } else { 0.70 },
                    if i < approvals { 0.90 } else { 0.75 },
                    [i as u8; 32],
                )
            })
            .collect();

        RAGProof::new(
            vec![0u8; 48],
            approvals as u32,
            votes,
            0.67,
            0.85,
            (total as f32 * 0.67).ceil() as u32,
        )
    }

    #[test]
    fn test_5_of_7_approves() {
        let proof = make_proof(5, 7);
        assert!(proof.is_valid());
        assert_eq!(proof.approval_count(), 5);
    }

    #[test]
    fn test_3_of_5_approves() {
        // 3/5 = 0.6 < 0.67 threshold
        let proof = make_proof(3, 5);
        assert!(!proof.is_valid());
        assert!(!proof.has_supermajority());
    }

    #[test]
    fn test_4_of_5_approves() {
        // 4/5 = 0.8 > 0.67 threshold
        let proof = make_proof(4, 5);
        assert!(proof.is_valid());
        assert!(proof.has_supermajority());
    }

    #[test]
    fn test_approved_but_low_similarity() {
        let votes: Vec<ValidatorVote> = (0..5)
            .map(|i| {
                ValidatorVote::new(
                    Address::new([i as u8; 20]),
                    true, // All approve
                    0.80, // Below 0.85 threshold!
                    0.82, // Below 0.85 threshold!
                    [i as u8; 32],
                )
            })
            .collect();

        let proof = RAGProof::new(vec![0u8; 48], 5, votes, 0.67, 0.85, 4);
        assert!(proof.has_supermajority()); // 5/5
        assert!(!proof.all_above_threshold());
        assert!(!proof.is_valid());
    }
}

#[cfg(test)]
mod merkle_tests {
    use dezon_core::crypto::merkle::{hash_leaf, hash_pair, MerkleTree};

    #[test]
    fn test_large_merkle_tree() {
        let chunks: Vec<Vec<u8>> = (0..100)
            .map(|i| format!("Chunk content number {} for merkle testing", i).into_bytes())
            .collect();

        let tree = MerkleTree::from_chunks(&chunks);
        let root = tree.root();
        assert_ne!(root, [0u8; 32]);

        // Verify all proofs using the index-aware verifier
        for i in 0..100 {
            let proof = tree.proof(i);
            let leaf = hash_leaf(&chunks[i]);
            assert!(
                MerkleTree::verify_proof_at_index(leaf, &proof, root, i),
                "Proof failed for index {}",
                i
            );
        }
    }

    #[test]
    fn test_merkle_root_changes_with_data() {
        let tree1 = MerkleTree::from_chunks(&[b"data1".to_vec(), b"data2".to_vec()]);
        let tree2 = MerkleTree::from_chunks(&[b"data1".to_vec(), b"data3".to_vec()]);
        assert_ne!(tree1.root(), tree2.root());
    }
}
