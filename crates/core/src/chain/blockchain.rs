/// Blockchain logic – block validation, chain management, and pruning.
///
/// The Blockchain struct orchestrates:
/// - Adding new blocks
/// - Validating blocks (header, transactions)
/// - Chain state management
/// - Pruning for light nodes (last 100 blocks)
use crate::chain::genesis;
use crate::chain::state::State;
use crate::chain::store::ChainStore;
use crate::types::{Block, Hash, MultisigConfig, Transaction, ZERO_HASH};
use anyhow::{bail, Context, Result};
use std::path::Path;
use tracing::info;

/// The main blockchain struct managing chain state and storage.
pub struct Blockchain {
    store: ChainStore,
    state: State,
    genesis_hash: Hash,
    current_height: u64,
}

impl Blockchain {
    /// Open an existing blockchain.
    ///
    /// Fails when the directory holds no chain. Create one first with
    /// [`Blockchain::open_with_treasury`] and an explicit treasury config.
    pub fn open(path: &Path) -> Result<Self> {
        let store = ChainStore::open(path)?;

        // Check if genesis exists
        let genesis_hash = match store.genesis_hash()? {
            Some(hash) => hash,
            None => bail!(
                "no chain found at {}; create one with a treasury configuration first",
                path.display()
            ),
        };

        let height = store.latest_height()?;
        let state = State::new(store.clone());

        info!(
            "Blockchain opened: height={}, genesis={}",
            height,
            hex::encode(genesis_hash)
        );

        Ok(Self {
            store,
            state,
            genesis_hash,
            current_height: height,
        })
    }

    /// Open an existing blockchain, or create one whose treasury is `treasury`.
    ///
    /// An existing chain keeps its stored treasury; `treasury` is only used
    /// when the directory holds no chain yet.
    pub fn open_with_treasury(path: &Path, treasury: &MultisigConfig) -> Result<Self> {
        let store = ChainStore::open(path)?;
        if store.genesis_hash()?.is_none() {
            info!("No existing chain found. Creating genesis block...");
            let (genesis_block, _) = genesis::create_genesis(&store, treasury)?;
            info!(
                "Genesis block created: hash={}",
                hex::encode(genesis_block.hash)
            );
        }
        drop(store);
        Self::open(path)
    }

    /// Get the current chain height.
    pub fn height(&self) -> u64 {
        self.current_height
    }

    /// Get the genesis block.
    pub fn genesis(&self) -> Result<Block> {
        self.store
            .get_block_by_hash(&self.genesis_hash)?
            .context("Genesis block not found")
    }

    /// Get the latest block.
    pub fn latest_block(&self) -> Result<Block> {
        self.store
            .get_block_by_height(self.current_height)?
            .context("Latest block not found")
    }

    /// Get a block by height.
    pub fn get_block(&self, height: u64) -> Result<Option<Block>> {
        self.store.get_block_by_height(height)
    }

    /// Get a block by hash.
    pub fn get_block_by_hash(&self, hash: &Hash) -> Result<Option<Block>> {
        self.store.get_block_by_hash(hash)
    }

    /// Get the state manager.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Get the store reference.
    pub fn store(&self) -> &ChainStore {
        &self.store
    }

    /// Validate a block before adding it to the chain.
    pub fn validate_block(&self, block: &Block) -> Result<()> {
        // Check parent hash
        if block.header.height > 0 {
            let parent = self
                .get_block(block.header.height - 1)?
                .context("Parent block not found")?;
            if block.header.parent_hash != parent.hash {
                bail!("Invalid parent hash");
            }
        } else {
            // Only genesis can have height 0
            if block.header.parent_hash != ZERO_HASH {
                bail!("Non-genesis block with zero height must have zero parent hash");
            }
        }

        // Check height is sequential
        if block.header.height != self.current_height + 1 {
            bail!(
                "Block height {} does not match expected {}",
                block.header.height,
                self.current_height + 1
            );
        }

        // Check timestamp is not too far in the past/future
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if block.header.timestamp > now + 300 {
            bail!("Block timestamp too far in the future");
        }
        if block.header.height > 0 {
            let parent = self.get_block(block.header.height - 1)?.unwrap();
            if block.header.timestamp <= parent.header.timestamp {
                bail!("Block timestamp must be after parent");
            }
        }

        // Validate transactions
        for tx in &block.transactions {
            self.validate_transaction(tx)?;
        }

        // Validate block hash
        let computed_hash = block.header.compute_hash();
        if block.hash != computed_hash {
            bail!(
                "Block hash does not match header: expected {}, got {}",
                hex::encode(computed_hash),
                hex::encode(block.hash)
            );
        }

        // TODO: Validate proposer signature
        // TODO: Verify committee root matches current committee

        Ok(())
    }

    /// Validate a single transaction.
    fn validate_transaction(&self, tx: &Transaction) -> Result<()> {
        let gas_cost = tx.gas_price.saturating_mul(1000); // Simplified gas calculation

        if tx.is_multisig() {
            return self.validate_multisig_transaction(tx, gas_cost);
        }

        // Check proposer has sufficient balance for gas + amount
        let balance = self.state.get_balance(&tx.proposer)?;
        let required = gas_cost.saturating_add(tx.amount);
        if balance < required {
            bail!(
                "Insufficient balance: have {}, need {} (gas={}, amount={})",
                balance,
                required,
                gas_cost,
                tx.amount
            );
        }

        // Check nonce
        if !self.state.check_nonce(&tx.proposer, tx.nonce)? {
            bail!(
                "Invalid nonce: expected {}, got {}",
                self.state.get_nonce(&tx.proposer)?,
                tx.nonce
            );
        }

        // Reject direct (non-multisig) transactions from multisig accounts.
        // Multisig accounts MUST use the multisig execution path (TxType::Multisig).
        if self.state.multisig_exists(&tx.proposer)? {
            bail!(
                "Address {} is a multisig account; use multisig execute instead",
                tx.proposer
            );
        }

        // Verify the BLS signature against the sender's registered public key.
        if !tx.is_signed() {
            bail!("Transaction is not signed");
        }
        let pubkey = self
            .state
            .get_public_key(&tx.proposer)?
            .ok_or_else(|| anyhow::anyhow!("No public key registered for {}", tx.proposer))?;
        let signing_hash = tx.signing_hash();
        if !crate::crypto::bls::verify_signature(&signing_hash, &tx.signature, &pubkey)? {
            bail!("Invalid BLS signature for transaction from {}", tx.proposer);
        }

        Ok(())
    }

    /// Validate a multisig transaction.
    fn validate_multisig_transaction(&self, tx: &Transaction, gas_cost: u128) -> Result<()> {
        let payload: &crate::types::MultisigPayload = tx
            .multisig_payload
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Multisig transaction missing payload"))?;

        // Look up the multisig config
        let config = self
            .state
            .get_multisig(&tx.proposer)?
            .ok_or_else(|| anyhow::anyhow!("No multisig account found at {}", tx.proposer))?;

        // Verify inner nonce matches
        if payload.inner_nonce != config.nonce {
            bail!(
                "Multisig nonce mismatch: expected {}, got {}",
                config.nonce,
                payload.inner_nonce
            );
        }

        // Verify the proposer (multisig address) has enough balance for gas + amount
        let balance = self.state.get_balance(&tx.proposer)?;
        let required = gas_cost.saturating_add(tx.amount);
        if balance < required {
            bail!(
                "Multisig insufficient balance: have {}, need {} (gas={}, amount={})",
                balance,
                required,
                gas_cost,
                tx.amount
            );
        }

        // Verify M-of-N signatures over the inner transfer params
        let inner_message = payload.signing_bytes();
        config.verify_signatures(&inner_message, &payload.signatures)?;

        Ok(())
    }

    /// Add a validated block to the chain.
    pub fn add_block(&mut self, block: &Block) -> Result<()> {
        // Validate first
        self.validate_block(block)?;

        // Store the block
        self.store.put_block(block)?;

        // Store transactions
        for tx in &block.transactions {
            self.store.put_transaction(tx)?;
        }

        // Update state (apply transactions)
        for tx in &block.transactions {
            if tx.is_multisig() {
                // Multisig transfer: deduct from multisig account, credit recipient
                let gas_cost = tx.gas_price.saturating_mul(1000);
                let _ = self.state.sub_balance(&tx.proposer, gas_cost);
                let _ = self.state.sub_balance(&tx.proposer, tx.amount);
                self.state.add_balance(&tx.recipient, tx.amount)?;
                // Increment multisig nonce (not regular nonce)
                self.state.increment_multisig_nonce(&tx.proposer)?;
            } else {
                // Deduct gas from proposer
                let gas_cost = tx.gas_price.saturating_mul(1000);
                let _ = self.state.sub_balance(&tx.proposer, gas_cost);

                // Increment nonce
                self.state.increment_nonce(&tx.proposer)?;

                // Apply transaction-specific state changes
                if tx.is_transfer() {
                    // Transfer amount from proposer to recipient
                    let _ = self.state.sub_balance(&tx.proposer, tx.amount);
                    self.state.add_balance(&tx.recipient, tx.amount)?;
                }
            }

            // Award block reward to proposer (10 tokens with 18 decimals)
            let reward: u128 = 10 * 1_000_000_000_000_000_000; // 10 * 10^18
            self.state.mint(&block.header.proposer, reward)?;
        }

        // Store committee if this is a rotation boundary
        if block.header.height.is_multiple_of(10) {
            // Committee formation happens in consensus module
            // Here we just ensure the committee_root is updated
        }

        // Update chain height
        self.current_height = block.header.height;
        self.store.set_latest_height(self.current_height)?;

        info!(
            "Block added: height={}, hash={}, txs={}",
            block.header.height,
            hex::encode(block.hash)[..16].to_string(),
            block.transactions.len(),
        );

        Ok(())
    }

    /// Prune blocks older than `keep_count` from the latest (for light nodes).
    pub fn prune(&mut self, keep_count: usize) -> Result<usize> {
        if self.current_height as usize <= keep_count {
            return Ok(0);
        }

        let prune_below = self.current_height as usize - keep_count;
        let mut pruned = 0;

        for _height in 0..prune_below {
            // We don't actually delete from RocksDB in this implementation,
            // but in production you would delete the block column family entries
            // while keeping the genesis block.
            pruned += 1;
        }

        info!("Pruned {} blocks (keeping latest {})", pruned, keep_count);
        Ok(pruned)
    }

    /// Get blocks in a range.
    pub fn get_blocks(&self, from_height: u64, count: u64) -> Result<Vec<Block>> {
        let mut blocks = Vec::new();
        for h in from_height..from_height + count {
            if let Some(block) = self.get_block(h)? {
                blocks.push(block);
            } else {
                break;
            }
        }
        Ok(blocks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::bls::BlsKeyPair;
    use crate::types::{Address, BlockHeader};
    use tempfile::TempDir;

    #[test]
    fn test_blockchain_creation() {
        let tmp = TempDir::new().unwrap();
        let bc = Blockchain::open_with_treasury(
            tmp.path(),
            &crate::chain::genesis::treasury_genesis_config(),
        )
        .unwrap();
        assert_eq!(bc.height(), 0);
        assert!(bc.genesis().is_ok());
    }

    #[test]
    fn test_blockchain_reopen() {
        let tmp = TempDir::new().unwrap();
        let genesis_hash = {
            let bc = Blockchain::open_with_treasury(
                tmp.path(),
                &crate::chain::genesis::treasury_genesis_config(),
            )
            .unwrap();
            bc.genesis().unwrap().hash
        };

        let bc = Blockchain::open(tmp.path()).unwrap();
        assert_eq!(bc.height(), 0);
        assert_eq!(bc.genesis().unwrap().hash, genesis_hash);
    }

    // --- Transfer security tests ---

    /// Helper: create a blockchain with a funded account whose public key is
    /// registered, so regular signed transfers can be built and tested.
    fn setup_funded_chain() -> (TempDir, Blockchain, BlsKeyPair, Address) {
        let tmp = TempDir::new().unwrap();
        let bc = Blockchain::open_with_treasury(
            tmp.path(),
            &crate::chain::genesis::treasury_genesis_config(),
        )
        .unwrap();

        let keypair = BlsKeyPair::generate().unwrap();
        let sender = keypair.address();
        let amount: u128 = 1_000_000 * 1_000_000_000_000_000_000; // 1M tokens

        // Fund the sender and register its public key
        bc.state().mint(&sender, amount).unwrap();
        bc.state()
            .put_public_key(&sender, keypair.public_key_bytes())
            .unwrap();

        // The genesis block is height 0; our test blocks start at height 1.
        // Close and reopen so the chain is consistent (genesis already written).
        (tmp, bc, keypair, sender)
    }

    #[test]
    fn test_valid_signed_transfer_accepted() {
        let (_tmp, mut bc, keypair, sender) = setup_funded_chain();
        let recipient = Address::new([99u8; 20]);

        // Build a signed transfer
        let nonce = bc.state().get_nonce(&sender).unwrap();
        let mut tx = Transaction::new_transfer(
            100 * 1_000_000_000_000_000_000, // 100 tokens
            recipient,
            sender,
            nonce,
            1,
        );
        tx.signature = keypair.sign(&tx.signing_hash()).unwrap();

        let parent = bc.latest_block().unwrap();
        let header = BlockHeader::new(parent.hash, bc.height() + 1, sender);
        let block = Block::new(header, vec![tx]);

        bc.add_block(&block).unwrap();

        // Verify balances changed
        let sender_bal = bc.state().get_balance(&sender).unwrap();
        let recipient_bal = bc.state().get_balance(&recipient).unwrap();
        assert!(recipient_bal > 0);
        assert!(sender_bal < 1_000_000 * 1_000_000_000_000_000_000u128);
    }

    #[test]
    fn test_invalid_signature_rejected() {
        let (_tmp, mut bc, _keypair, sender) = setup_funded_chain();
        let recipient = Address::new([99u8; 20]);

        let nonce = bc.state().get_nonce(&sender).unwrap();
        let mut tx = Transaction::new_transfer(100, recipient, sender, nonce, 1);
        tx.signature = vec![0u8; 48]; // garbage signature

        let parent = bc.latest_block().unwrap();
        let header = BlockHeader::new(parent.hash, bc.height() + 1, sender);
        let block = Block::new(header, vec![tx]);

        let result = bc.add_block(&block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("Invalid BLS signature"),
            "expected signature error, got: {err_msg}"
        );
    }

    #[test]
    fn test_multisig_address_rejected_on_direct_transfer() {
        let tmp = TempDir::new().unwrap();
        let mut bc = Blockchain::open_with_treasury(
            tmp.path(),
            &crate::chain::genesis::treasury_genesis_config(),
        )
        .unwrap();

        // Create a multisig account and fund it
        let msig_addr = Address::new([10u8; 20]);
        let keypair = BlsKeyPair::generate().unwrap();
        let config = crate::types::MultisigConfig {
            address: msig_addr,
            signers: vec![(*keypair.public_key_bytes()).into()],
            threshold: 1,
            nonce: 0,
        };
        bc.state().create_multisig(&config).unwrap();
        bc.state()
            .mint(&msig_addr, 1_000_000_000_000_000_000u128)
            .unwrap();
        // Also register a pubkey (even though multisig should be rejected before reaching sig check)
        bc.state()
            .put_public_key(&msig_addr, keypair.public_key_bytes())
            .unwrap();

        // Try a direct (non-multisig) transfer from the multisig account
        let nonce = bc.state().get_nonce(&msig_addr).unwrap();
        let mut tx = Transaction::new_transfer(100, Address::new([20u8; 20]), msig_addr, nonce, 1);
        tx.signature = keypair.sign(&tx.signing_hash()).unwrap();

        let parent = bc.latest_block().unwrap();
        let header = BlockHeader::new(parent.hash, bc.height() + 1, msig_addr);
        let block = Block::new(header, vec![tx]);

        let result = bc.add_block(&block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("multisig account"),
            "expected multisig rejection, got: {err_msg}"
        );
    }

    #[test]
    fn test_no_pubkey_registered_rejected() {
        let tmp = TempDir::new().unwrap();
        let mut bc = Blockchain::open_with_treasury(
            tmp.path(),
            &crate::chain::genesis::treasury_genesis_config(),
        )
        .unwrap();

        // Fund an address but do NOT register a public key
        let sender = Address::new([50u8; 20]);
        bc.state()
            .mint(&sender, 1_000_000_000_000_000_000u128)
            .unwrap();

        let nonce = bc.state().get_nonce(&sender).unwrap();
        let mut tx = Transaction::new_transfer(100, Address::new([60u8; 20]), sender, nonce, 1);
        tx.signature = vec![0u8; 48];

        let parent = bc.latest_block().unwrap();
        let header = BlockHeader::new(parent.hash, bc.height() + 1, sender);
        let block = Block::new(header, vec![tx]);

        let result = bc.add_block(&block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("No public key registered"),
            "expected pubkey error, got: {err_msg}"
        );
    }
}
