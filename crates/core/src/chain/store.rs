/// RocksDB-backed persistent storage for blockchain state.
///
/// Uses column families for efficient data organization:
/// - `blocks`: height → serialized Block
/// - `block_hashes`: block_hash → height (for lookup by hash)
/// - `transactions`: tx_hash → serialized Transaction
/// - `state`: key → value (account state, nonce, etc.)
/// - `stakes`: validator_address → serialized StakeInfo
/// - `committees`: height → serialized CommitteeInfo
/// - `metadata`: chain-level metadata (height, total_stake, etc.)
use crate::types::{Block, CommitteeInfo, Hash, StakeInfo, Transaction};
use anyhow::{Context, Result};
use rocksdb::{ColumnFamilyDescriptor, IteratorMode, Options, WriteBatch, DB};
use std::path::Path;

/// Column family names.
const CF_BLOCKS: &str = "blocks";
const CF_BLOCK_HASHES: &str = "block_hashes";
const CF_TRANSACTIONS: &str = "transactions";
const CF_STATE: &str = "state";
const CF_STAKES: &str = "stakes";
const CF_COMMITTEES: &str = "committees";
const CF_METADATA: &str = "metadata";

/// Persistent blockchain storage backed by RocksDB.
///
/// Wraps the RocksDB handle behind an `Arc` so the store can be cheaply
/// cloned and shared across tasks (the underlying DB is thread-safe).
#[derive(Clone)]
pub struct ChainStore {
    db: std::sync::Arc<DB>,
}

impl ChainStore {
    /// Open (or create) a ChainStore at the given path.
    pub fn open(path: &Path) -> Result<Self> {
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        opts.set_max_open_files(-1); // Use OS default
        opts.set_keep_log_file_num(10);

        let cfs = vec![
            ColumnFamilyDescriptor::new(CF_BLOCKS, Options::default()),
            ColumnFamilyDescriptor::new(CF_BLOCK_HASHES, Options::default()),
            ColumnFamilyDescriptor::new(CF_TRANSACTIONS, Options::default()),
            ColumnFamilyDescriptor::new(CF_STATE, Options::default()),
            ColumnFamilyDescriptor::new(CF_STAKES, Options::default()),
            ColumnFamilyDescriptor::new(CF_COMMITTEES, Options::default()),
            ColumnFamilyDescriptor::new(CF_METADATA, Options::default()),
        ];

        let db = DB::open_cf_descriptors(&opts, path, cfs)
            .with_context(|| format!("Failed to open RocksDB at {:?}", path))?;

        Ok(Self {
            db: std::sync::Arc::new(db),
        })
    }

    // --- Block Operations ---

    /// Store a block at its height.
    pub fn put_block(&self, block: &Block) -> Result<()> {
        let height = block.height().to_le_bytes();
        let data = bincode::serialize(block)?;

        let cf_blocks = self.cf(CF_BLOCKS)?;
        let cf_hashes = self.cf(CF_BLOCK_HASHES)?;

        let mut batch = WriteBatch::default();
        batch.put_cf(&cf_blocks, height, &data);
        batch.put_cf(&cf_hashes, block.hash, height);

        self.db.write(batch)?;
        Ok(())
    }

    /// Get a block by height.
    pub fn get_block_by_height(&self, height: u64) -> Result<Option<Block>> {
        let cf = self.cf(CF_BLOCKS)?;
        let key = height.to_le_bytes();
        match self.db.get_cf(&cf, key)? {
            Some(data) => Ok(Some(bincode::deserialize(&data)?)),
            None => Ok(None),
        }
    }

    /// Get a block by its hash.
    pub fn get_block_by_hash(&self, hash: &Hash) -> Result<Option<Block>> {
        let cf_hashes = self.cf(CF_BLOCK_HASHES)?;
        match self.db.get_cf(&cf_hashes, hash)? {
            Some(height_bytes) => {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&height_bytes);
                self.get_block_by_height(u64::from_le_bytes(arr))
            }
            None => Ok(None),
        }
    }

    /// Get the latest block height.
    pub fn latest_height(&self) -> Result<u64> {
        let cf = self.cf(CF_METADATA)?;
        match self.db.get_cf(&cf, b"chain_height")? {
            Some(bytes) => {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&bytes);
                Ok(u64::from_le_bytes(arr))
            }
            None => Ok(0), // No blocks yet
        }
    }

    /// Set the latest block height.
    pub fn set_latest_height(&self, height: u64) -> Result<()> {
        let cf = self.cf(CF_METADATA)?;
        self.db.put_cf(&cf, b"chain_height", height.to_le_bytes())?;
        Ok(())
    }

    /// Get the genesis block hash.
    pub fn genesis_hash(&self) -> Result<Option<Hash>> {
        let cf = self.cf(CF_METADATA)?;
        match self.db.get_cf(&cf, b"genesis_hash")? {
            Some(bytes) => {
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&bytes);
                Ok(Some(hash))
            }
            None => Ok(None),
        }
    }

    /// Set the genesis block hash.
    pub fn set_genesis_hash(&self, hash: &Hash) -> Result<()> {
        let cf = self.cf(CF_METADATA)?;
        self.db.put_cf(&cf, b"genesis_hash", hash)?;
        Ok(())
    }

    // --- Transaction Operations ---

    /// Store a transaction by its hash.
    pub fn put_transaction(&self, tx: &Transaction) -> Result<()> {
        let cf = self.cf(CF_TRANSACTIONS)?;
        let hash = tx.tx_hash();
        let data = bincode::serialize(tx)?;
        self.db.put_cf(&cf, hash, data)?;
        Ok(())
    }

    /// Get a transaction by its hash.
    pub fn get_transaction(&self, hash: &Hash) -> Result<Option<Transaction>> {
        let cf = self.cf(CF_TRANSACTIONS)?;
        match self.db.get_cf(&cf, hash)? {
            Some(data) => Ok(Some(bincode::deserialize(&data)?)),
            None => Ok(None),
        }
    }

    // --- State Operations ---

    /// Get a raw state value by key.
    pub fn get_state(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let cf = self.cf(CF_STATE)?;
        Ok(self.db.get_cf(&cf, key)?)
    }

    /// Put a raw state value.
    pub fn put_state(&self, key: &[u8], value: &[u8]) -> Result<()> {
        let cf = self.cf(CF_STATE)?;
        self.db.put_cf(&cf, key, value)?;
        Ok(())
    }

    /// Delete a state key.
    pub fn delete_state(&self, key: &[u8]) -> Result<()> {
        let cf = self.cf(CF_STATE)?;
        self.db.delete_cf(&cf, key)?;
        Ok(())
    }

    // --- Stake Operations ---

    /// Store stake info for a validator.
    pub fn put_stake(&self, stake: &StakeInfo) -> Result<()> {
        let cf = self.cf(CF_STAKES)?;
        let key = stake.validator.as_bytes().to_vec();
        let data = bincode::serialize(stake)?;
        self.db.put_cf(&cf, key, data)?;
        Ok(())
    }

    /// Get stake info for a validator.
    pub fn get_stake(&self, address: &crate::types::Address) -> Result<Option<StakeInfo>> {
        let cf = self.cf(CF_STAKES)?;
        match self.db.get_cf(&cf, address.as_bytes())? {
            Some(data) => Ok(Some(bincode::deserialize(&data)?)),
            None => Ok(None),
        }
    }

    /// Delete a stake record.
    pub fn delete_stake(&self, address: &crate::types::Address) -> Result<()> {
        let cf = self.cf(CF_STAKES)?;
        self.db.delete_cf(&cf, address.as_bytes())?;
        Ok(())
    }

    /// Get all active stakes.
    pub fn get_all_stakes(&self) -> Result<Vec<StakeInfo>> {
        let cf = self.cf(CF_STAKES)?;
        let iter = self.db.iterator_cf(&cf, IteratorMode::Start);
        let mut stakes = Vec::new();
        for item in iter {
            let (_, value) = item?;
            if let Ok(stake) = bincode::deserialize::<StakeInfo>(&value) {
                if stake.active {
                    stakes.push(stake);
                }
            }
        }
        Ok(stakes)
    }

    /// Get the total active stake (u128 for 18-decimal support).
    pub fn total_stake(&self) -> Result<u128> {
        let stakes = self.get_all_stakes()?;
        Ok(stakes.iter().map(|s| s.amount).sum())
    }

    // --- Committee Operations ---

    /// Store committee info at its formation height.
    pub fn put_committee(&self, height: u64, committee: &CommitteeInfo) -> Result<()> {
        let cf = self.cf(CF_COMMITTEES)?;
        let data = bincode::serialize(committee)?;
        self.db.put_cf(&cf, height.to_le_bytes(), data)?;
        Ok(())
    }

    /// Get committee info by height.
    pub fn get_committee(&self, height: u64) -> Result<Option<CommitteeInfo>> {
        let cf = self.cf(CF_COMMITTEES)?;
        match self.db.get_cf(&cf, height.to_le_bytes())? {
            Some(data) => Ok(Some(bincode::deserialize(&data)?)),
            None => Ok(None),
        }
    }

    // --- Utility ---

    /// Get a column family handle (borrows from the underlying DB).
    fn cf(&self, name: &str) -> Result<&rocksdb::ColumnFamily> {
        self.db
            .cf_handle(name)
            .ok_or_else(|| anyhow::anyhow!("Column family '{}' not found", name))
    }

    /// Flush all writes to disk.
    pub fn flush(&self) -> Result<()> {
        self.db.flush()?;
        Ok(())
    }

    /// Destroy the database (for testing cleanup).
    pub fn destroy(path: &Path) -> Result<()> {
        let opts = Options::default();
        DB::destroy(&opts, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_store_create_and_open() {
        let tmp = TempDir::new().unwrap();
        let store = ChainStore::open(tmp.path()).unwrap();
        assert_eq!(store.latest_height().unwrap(), 0);
    }

    #[test]
    fn test_block_storage() {
        let tmp = TempDir::new().unwrap();
        let store = ChainStore::open(tmp.path()).unwrap();

        let block = Block::genesis();
        let hash = block.hash;

        store.put_block(&block).unwrap();
        store.set_latest_height(0).unwrap();

        let retrieved = store.get_block_by_height(0).unwrap().unwrap();
        assert_eq!(retrieved.hash, hash);

        let by_hash = store.get_block_by_hash(&hash).unwrap().unwrap();
        assert_eq!(by_hash.height(), 0);
    }

    #[test]
    fn test_stake_operations() {
        let tmp = TempDir::new().unwrap();
        let store = ChainStore::open(tmp.path()).unwrap();

        let addr = crate::types::Address::new([42u8; 20]);
        let stake = StakeInfo::new(addr.clone(), 1000, 0, 100);
        store.put_stake(&stake).unwrap();

        let retrieved = store.get_stake(&addr).unwrap().unwrap();
        assert_eq!(retrieved.amount, 1000);
        assert!(retrieved.active);

        let all = store.get_all_stakes().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(store.total_stake().unwrap(), 1000);
    }
}
