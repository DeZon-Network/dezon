/// Merkle tree implementation for commitment proofs.
///
/// Creates a cryptographic commitment to an ordered list of items; the
/// Merkle root binds the full set and individual leaves can be proven
/// with inclusion proofs.
use crate::types::Hash;
use sha2::{Digest, Sha256};

/// A Merkle tree built from a list of leaf hashes.
#[derive(Clone, Debug)]
pub struct MerkleTree {
    /// The number of leaves in the tree.
    pub leaves: usize,
    /// The tree layers (bottom to top). layers[0] = leaves, layers[last] = root.
    layers: Vec<Vec<Hash>>,
}

impl MerkleTree {
    /// Build a Merkle tree from raw data chunks.
    ///
    /// Each chunk is hashed with SHA-256 to produce the leaf hash.
    pub fn from_chunks(chunks: &[Vec<u8>]) -> Self {
        let leaf_hashes: Vec<Hash> = chunks.iter().map(|c| hash_leaf(c)).collect();
        Self::from_hashes(&leaf_hashes)
    }

    /// Build a Merkle tree from pre-computed leaf hashes.
    pub fn from_hashes(hashes: &[Hash]) -> Self {
        if hashes.is_empty() {
            return Self {
                leaves: 0,
                layers: vec![vec![[0u8; 32]]],
            };
        }

        let mut layers = vec![hashes.to_vec()];

        // Build each level by hashing pairs
        let mut current = hashes.to_vec();
        while current.len() > 1 {
            let next = hash_pairs(&current);
            layers.push(next.clone());
            current = next;
        }

        Self {
            leaves: hashes.len(),
            layers,
        }
    }

    /// Get the Merkle root hash.
    pub fn root(&self) -> Hash {
        self.layers
            .last()
            .and_then(|layer| layer.first().copied())
            .unwrap_or([0u8; 32])
    }

    /// Generate a Merkle proof for a specific leaf index.
    ///
    /// Returns a list of sibling hashes from the leaf to the root.
    /// The proof does NOT include the leaf hash itself.
    /// For odd-length layers where the last element is duplicated,
    /// the sibling is the element itself.
    pub fn proof(&self, index: usize) -> Vec<Hash> {
        if self.leaves == 0 || index >= self.leaves {
            return Vec::new();
        }

        let mut proof = Vec::new();
        let mut idx = index;

        for layer in &self.layers {
            if layer.len() <= 1 {
                break;
            }
            let sibling_idx = if idx.is_multiple_of(2) {
                idx + 1
            } else {
                idx - 1
            };
            if sibling_idx < layer.len() {
                proof.push(layer[sibling_idx]);
            } else {
                // Odd-length layer: the last element is paired with itself.
                proof.push(layer[idx]);
            }
            idx /= 2;
        }

        proof
    }

    /// Verify a Merkle proof for a given leaf.
    ///
    /// # Arguments
    /// * `leaf_hash` - The hash of the leaf being verified
    /// * `proof` - The Merkle proof (sibling hashes from leaf to root)
    /// * `root` - The expected Merkle root
    ///
    /// The proof must include position bits: the i-th bit indicates whether
    /// the current node is a right child (1) or left child (0) at level i.
    /// We encode this by storing the original leaf index alongside the proof.
    pub fn verify_proof(leaf_hash: Hash, proof: &[Hash], root: Hash) -> bool {
        // Without position info, try both orderings at each level.
        // This is O(2^n) but n is small (log2 of leaf count).
        verify_proof_recursive(leaf_hash, proof, root, 0)
    }

    /// Verify a Merkle proof for a given leaf, knowing its index.
    ///
    /// This is the efficient version: the index bits tell us left/right at each level.
    pub fn verify_proof_at_index(
        leaf_hash: Hash,
        proof: &[Hash],
        root: Hash,
        index: usize,
    ) -> bool {
        let mut current = leaf_hash;
        let mut idx = index;

        for &sibling in proof {
            if idx.is_multiple_of(2) {
                // Current is left child
                current = hash_pair(current, sibling);
            } else {
                // Current is right child
                current = hash_pair(sibling, current);
            }
            idx /= 2;
        }

        current == root
    }

    /// Verify that a set of chunk hashes produces the given root.
    pub fn verify_chunks(chunks: &[Vec<u8>], expected_root: Hash) -> bool {
        let tree = Self::from_chunks(chunks);
        tree.root() == expected_root
    }

    /// Verify that a set of pre-computed hashes produces the given root.
    pub fn verify_hashes(hashes: &[Hash], expected_root: Hash) -> bool {
        let tree = Self::from_hashes(hashes);
        tree.root() == expected_root
    }
}

/// Hash a single data chunk (leaf node).
pub fn hash_leaf(data: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(b"leaf:");
    hasher.update(data);
    let hash = hasher.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&hash);
    result
}

/// Recursively try both left/right orderings to verify a proof without index info.
fn verify_proof_recursive(current: Hash, proof: &[Hash], root: Hash, depth: usize) -> bool {
    if depth >= proof.len() {
        return current == root;
    }

    let sibling = proof[depth];
    // Try current as left child
    let left = hash_pair(current, sibling);
    if verify_proof_recursive(left, proof, root, depth + 1) {
        return true;
    }
    // Try current as right child
    let right = hash_pair(sibling, current);
    verify_proof_recursive(right, proof, root, depth + 1)
}

/// Hash a single data chunk without prefix (same as SHA-256 directly).
pub fn hash_data(data: &[u8]) -> Hash {
    let hash = Sha256::digest(data);
    let mut result = [0u8; 32];
    result.copy_from_slice(&hash);
    result
}

/// Hash two sibling nodes together (internal node).
pub fn hash_pair(left: Hash, right: Hash) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(b"node:");
    hasher.update(left);
    hasher.update(right);
    let hash = hasher.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&hash);
    result
}

/// Hash a list of hashes pairwise to produce the next level.
/// If odd number, the last element is duplicated.
fn hash_pairs(hashes: &[Hash]) -> Vec<Hash> {
    if hashes.len() == 1 {
        return hashes.to_vec();
    }

    let mut result = Vec::with_capacity(hashes.len().div_ceil(2));
    let mut i = 0;

    while i < hashes.len() {
        if i + 1 < hashes.len() {
            result.push(hash_pair(hashes[i], hashes[i + 1]));
        } else {
            // Odd number: duplicate last element
            result.push(hash_pair(hashes[i], hashes[i]));
        }
        i += 2;
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merkle_tree_single_leaf() {
        let tree = MerkleTree::from_chunks(&[b"single chunk".to_vec()]);
        let root = tree.root();
        assert_ne!(root, [0u8; 32]);
        assert_eq!(root, hash_leaf(b"single chunk"));
    }

    #[test]
    fn test_merkle_tree_two_leaves() {
        let tree = MerkleTree::from_chunks(&[b"chunk1".to_vec(), b"chunk2".to_vec()]);
        let root = tree.root();
        let expected = hash_pair(hash_leaf(b"chunk1"), hash_leaf(b"chunk2"));
        assert_eq!(root, expected);
    }

    #[test]
    fn test_merkle_tree_deterministic() {
        let chunks: Vec<Vec<u8>> = (0..5)
            .map(|i| format!("chunk {}", i).into_bytes())
            .collect();
        let tree1 = MerkleTree::from_chunks(&chunks);
        let tree2 = MerkleTree::from_chunks(&chunks);
        assert_eq!(tree1.root(), tree2.root());
    }

    #[test]
    fn test_merkle_proof_verification() {
        let chunks: Vec<Vec<u8>> = (0..8)
            .map(|i| format!("chunk {}", i).into_bytes())
            .collect();
        let tree = MerkleTree::from_chunks(&chunks);
        let root = tree.root();

        // Verify proof for each leaf using the index-aware verifier
        for (i, chunk) in chunks.iter().enumerate() {
            let leaf_hash = hash_leaf(chunk);
            let proof = tree.proof(i);
            assert!(
                MerkleTree::verify_proof_at_index(leaf_hash, &proof, root, i),
                "Proof verification failed for leaf {}",
                i
            );
        }

        // Also verify the index-free recursive verifier works
        for (i, chunk) in chunks.iter().enumerate() {
            let leaf_hash = hash_leaf(chunk);
            let proof = tree.proof(i);
            assert!(
                MerkleTree::verify_proof(leaf_hash, &proof, root),
                "Recursive proof verification failed for leaf {}",
                i
            );
        }
    }

    #[test]
    fn test_merkle_proof_invalid_leaf() {
        let chunks: Vec<Vec<u8>> = (0..4)
            .map(|i| format!("chunk {}", i).into_bytes())
            .collect();
        let tree = MerkleTree::from_chunks(&chunks);
        let root = tree.root();

        let wrong_leaf = hash_leaf(b"wrong chunk");
        let proof = tree.proof(0);
        assert!(!MerkleTree::verify_proof(wrong_leaf, &proof, root));
    }

    #[test]
    fn test_empty_tree() {
        let tree = MerkleTree::from_hashes(&[]);
        assert_eq!(tree.root(), [0u8; 32]);
        assert_eq!(tree.leaves, 0);
    }

    #[test]
    fn test_verify_chunks() {
        let chunks: Vec<Vec<u8>> = (0..3).map(|i| format!("data {}", i).into_bytes()).collect();
        let tree = MerkleTree::from_chunks(&chunks);
        let root = tree.root();
        assert!(MerkleTree::verify_chunks(&chunks, root));
        assert!(!MerkleTree::verify_chunks(&chunks, [0u8; 32]));
    }
}
