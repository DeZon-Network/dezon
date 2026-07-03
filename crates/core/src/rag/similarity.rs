/// Cosine similarity computation for embedding vectors.
///
/// Used by validators to compare their RAG results with the proposer's
/// embeddings. A high cosine similarity (>0.85 by default) indicates
/// semantic agreement between independent RAG executions.
///
/// Compute cosine similarity between two f32 vectors.
///
/// Returns a value in [-1.0, 1.0] where:
/// - 1.0 = identical direction (maximum similarity)
/// - 0.0 = orthogonal (no similarity)
/// - -1.0 = opposite direction
///
/// For RAG validation, we expect high positive similarity (>0.85).
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }

    let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    let norm_a: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let norm_b: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();

    if norm_a == 0.0 || norm_b == 0.0 {
        return 0.0;
    }

    dot / (norm_a * norm_b)
}

/// Check if two embeddings meet a minimum similarity threshold.
pub fn meets_threshold(a: &[f32], b: &[f32], threshold: f32) -> bool {
    cosine_similarity(a, b) >= threshold
}

/// Compute the average cosine similarity of a vector against a list of vectors.
pub fn avg_similarity(target: &[f32], others: &[Vec<f32>]) -> f32 {
    if others.is_empty() {
        return 0.0;
    }
    let sum: f32 = others.iter().map(|v| cosine_similarity(target, v)).sum();
    sum / others.len() as f32
}

/// Compute Euclidean distance between two vectors (alternative similarity metric).
pub fn euclidean_distance(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() {
        return f32::MAX;
    }
    a.iter()
        .zip(b.iter())
        .map(|(x, y)| (x - y).powi(2))
        .sum::<f32>()
        .sqrt()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identical_vectors() {
        let v = vec![1.0, 2.0, 3.0, 4.0];
        let sim = cosine_similarity(&v, &v);
        assert!((sim - 1.0).abs() < 0.0001);
    }

    #[test]
    fn test_orthogonal_vectors() {
        let a = vec![1.0, 0.0];
        let b = vec![0.0, 1.0];
        let sim = cosine_similarity(&a, &b);
        assert!(sim.abs() < 0.0001);
    }

    #[test]
    fn test_opposite_vectors() {
        let a = vec![1.0, 2.0];
        let b = vec![-1.0, -2.0];
        let sim = cosine_similarity(&a, &b);
        assert!((sim + 1.0).abs() < 0.0001);
    }

    #[test]
    fn test_similar_vectors() {
        let a = vec![1.0, 0.0, 0.0];
        let b = vec![0.99, 0.1, 0.0];
        let sim = cosine_similarity(&a, &b);
        assert!(sim > 0.95); // Very similar
    }

    #[test]
    fn test_empty_vectors() {
        let sim = cosine_similarity(&[], &[]);
        assert_eq!(sim, 0.0);
    }

    #[test]
    fn test_mismatched_lengths() {
        let a = vec![1.0, 2.0];
        let b = vec![1.0, 2.0, 3.0];
        let sim = cosine_similarity(&a, &b);
        assert_eq!(sim, 0.0);
    }

    #[test]
    fn test_threshold_check() {
        let a = vec![1.0, 0.0, 0.0];
        let b = vec![0.9, 0.3, 0.0];
        // cos(a,b) = 0.9 / sqrt(0.81 + 0.09) = 0.9 / 0.949 ≈ 0.948
        assert!(meets_threshold(&a, &b, 0.85));
        assert!(!meets_threshold(&a, &b, 0.99));
    }

    #[test]
    fn test_avg_similarity() {
        let target = vec![1.0, 0.0, 0.0];
        let others = vec![
            vec![0.9, 0.1, 0.0],
            vec![1.0, 0.0, 0.0],
            vec![0.8, 0.2, 0.0],
        ];
        let avg = avg_similarity(&target, &others);
        assert!(avg > 0.9); // All similar
    }

    #[test]
    fn test_euclidean_distance() {
        let a = vec![1.0, 0.0];
        let b = vec![0.0, 1.0];
        let dist = euclidean_distance(&a, &b);
        assert!((dist - std::f32::consts::SQRT_2).abs() < 0.0001);
    }
}
