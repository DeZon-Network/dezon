/// Transaction type – distinguishes the kind of operation a transaction performs.
///
/// Every transaction in Dezon carries a `TxType` that determines how the
/// transaction payload and extra fields are interpreted during validation
/// and state execution.
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

/// Discriminant byte for a RAG-proposal transaction.
pub const TX_TYPE_PROPOSAL: u8 = 0u8;

/// Discriminant byte for a coin-transfer transaction.
pub const TX_TYPE_TRANSFER: u8 = 1u8;

/// Discriminant byte for a multisig transfer transaction.
pub const TX_TYPE_MULTISIG: u8 = 2u8;

/// The kind of transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TxType {
    /// A RAG proposal — carries `proposal_data` and an optional `rag_proof`.
    Proposal,

    /// A native coin transfer — carries `amount` and `recipient`.
    Transfer,

    /// A multisig transfer — carries `multisig_payload` with M-of-N signatures.
    Multisig,
}

impl TxType {
    /// Returns the discriminant byte used for serialization.
    pub fn as_u8(&self) -> u8 {
        match self {
            Self::Proposal => TX_TYPE_PROPOSAL,
            Self::Transfer => TX_TYPE_TRANSFER,
            Self::Multisig => TX_TYPE_MULTISIG,
        }
    }

    /// Reconstruct a `TxType` from its discriminant byte.
    ///
    /// Returns an error for unknown discriminant values.
    pub fn from_u8(val: u8) -> Result<Self> {
        match val {
            TX_TYPE_PROPOSAL => Ok(Self::Proposal),
            TX_TYPE_TRANSFER => Ok(Self::Transfer),
            TX_TYPE_MULTISIG => Ok(Self::Multisig),
            _ => bail!("Unknown transaction type discriminant: {val}"),
        }
    }
}

impl std::fmt::Display for TxType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Proposal => write!(f, "proposal"),
            Self::Transfer => write!(f, "transfer"),
            Self::Multisig => write!(f, "multisig"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip_u8() {
        for (ty, byte) in [
            (TxType::Proposal, TX_TYPE_PROPOSAL),
            (TxType::Transfer, TX_TYPE_TRANSFER),
            (TxType::Multisig, TX_TYPE_MULTISIG),
        ] {
            assert_eq!(ty.as_u8(), byte);
            assert_eq!(TxType::from_u8(byte).unwrap(), ty);
        }
    }

    #[test]
    fn test_unknown_discriminant_fails() {
        assert!(TxType::from_u8(99).is_err());
    }

    #[test]
    fn test_display() {
        assert_eq!(TxType::Proposal.to_string(), "proposal");
        assert_eq!(TxType::Transfer.to_string(), "transfer");
        assert_eq!(TxType::Multisig.to_string(), "multisig");
    }
}
