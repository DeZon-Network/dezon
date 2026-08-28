/// Validator vote – a BLS-signed decision on a subject hash.
///
/// A committee member signs the hash of the object under consideration
/// (e.g., a block) together with its decision. Votes are collected by
/// [`crate::consensus::committee::CommitteeManager`] and a subject is
/// finalized once the approving votes reach the required quorum.
use crate::types::Address;
use serde::{Deserialize, Serialize};

/// A validator's signed vote.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ValidatorVote {
    /// Address of the voting validator.
    pub voter: Address,

    /// The vote decision.
    pub approved: bool,

    /// Serialized BLS signature by the voter over the subject hash
    /// and decision (48 or 96 bytes).
    pub signature: Vec<u8>,
}

impl ValidatorVote {
    /// Create a new vote record.
    pub fn new(voter: Address, approved: bool, signature: Vec<u8>) -> Self {
        Self {
            voter,
            approved,
            signature,
        }
    }

    /// Check if the vote carries a plausibly-sized BLS signature.
    pub fn is_signed(&self) -> bool {
        self.signature.len() == 48 || self.signature.len() == 96
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vote_creation() {
        let vote = ValidatorVote::new(Address::new([1u8; 20]), true, vec![7u8; 48]);
        assert!(vote.approved);
        assert!(vote.is_signed());
        assert_eq!(vote.voter, Address::new([1u8; 20]));
    }

    #[test]
    fn test_unsigned_vote() {
        let vote = ValidatorVote::new(Address::new([2u8; 20]), false, Vec::new());
        assert!(!vote.approved);
        assert!(!vote.is_signed());
    }
}
