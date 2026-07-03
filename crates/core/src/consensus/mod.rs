/// Consensus module – Proof-of-Stake with randomized committees.
///
/// Implements:
/// - Stake-based validator management
/// - Committee formation via VRF-seeded randomness
/// - RAG proposal validation by committee
/// - Block proposal and assembly
/// - Committee rotation every 10 blocks
pub mod committee;
pub mod pos;
pub mod proposer;
pub mod validator;
