/// World state management.
///
/// Tracks account balances, nonces, stake information, and global state
/// (total stake, total supply). State is persisted via the ChainStore.
///
/// All monetary amounts (balances, stakes, supply, rewards, gas costs)
/// use `u128` to support 18-decimal token math without overflow.
use crate::chain::store::ChainStore;
use crate::types::{Address, MultisigConfig, StakeInfo};
use anyhow::Result;

/// Key prefixes for state storage to avoid collisions.
const BALANCE_PREFIX: &[u8] = b"balance:";
const NONCE_PREFIX: &[u8] = b"nonce:";
const MULTISIG_PREFIX: &[u8] = b"multisig:";
const PUBKEY_PREFIX: &[u8] = b"pubkey:";
const TOTAL_SUPPLY_KEY: &[u8] = b"total_supply";
const TOTAL_STAKE_KEY: &[u8] = b"total_stake";

/// Byte prefix for u128-encoded values (vs legacy u64).
const U128_PREFIX: u8 = 0x02;

/// The world state of the blockchain.
///
/// Manages all account state (balances, nonces, stakes) and
/// global state (total supply, total staked).
pub struct State {
    store: ChainStore,
}

impl State {
    /// Create a new state backed by the given store.
    pub fn new(store: ChainStore) -> Self {
        Self { store }
    }

    // --- Balance Operations ---

    /// Get the balance of an account.
    pub fn get_balance(&self, address: &Address) -> Result<u128> {
        let key = Self::balance_key(address);
        match self.store.get_state(&key)? {
            Some(bytes) if bytes.first() == Some(&U128_PREFIX) && bytes.len() == 17 => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&bytes[1..17]);
                Ok(u128::from_le_bytes(arr))
            }
            _ => Ok(0),
        }
    }

    /// Set the balance of an account.
    pub fn set_balance(&self, address: &Address, amount: u128) -> Result<()> {
        let key = Self::balance_key(address);
        let mut buf = [0u8; 17];
        buf[0] = U128_PREFIX;
        buf[1..17].copy_from_slice(&amount.to_le_bytes());
        self.store.put_state(&key, &buf)?;
        Ok(())
    }

    /// Add to an account's balance (for rewards, token minting).
    pub fn add_balance(&self, address: &Address, amount: u128) -> Result<()> {
        let current = self.get_balance(address)?;
        self.set_balance(address, current + amount)
    }

    /// Subtract from an account's balance (for gas, staking).
    /// Fails if the balance would go below zero.
    pub fn sub_balance(&self, address: &Address, amount: u128) -> Result<()> {
        let current = self.get_balance(address)?;
        if current < amount {
            anyhow::bail!("Insufficient balance: have {}, need {}", current, amount);
        }
        self.set_balance(address, current - amount)
    }

    // --- Nonce Operations ---

    /// Get the next expected nonce for an account.
    pub fn get_nonce(&self, address: &Address) -> Result<u64> {
        let key = Self::nonce_key(address);
        match self.store.get_state(&key)? {
            Some(bytes) if bytes.len() == 8 => {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&bytes);
                Ok(u64::from_le_bytes(arr))
            }
            _ => Ok(0),
        }
    }

    /// Increment the nonce for an account (after a valid transaction).
    pub fn increment_nonce(&self, address: &Address) -> Result<u64> {
        let current = self.get_nonce(address)?;
        let new = current + 1;
        let key = Self::nonce_key(address);
        self.store.put_state(&key, &new.to_le_bytes())?;
        Ok(new)
    }

    /// Check if a nonce is valid (matches expected).
    pub fn check_nonce(&self, address: &Address, nonce: u64) -> Result<bool> {
        Ok(self.get_nonce(address)? == nonce)
    }

    // --- Public Key Operations ---

    /// Register a BLS public key for an address.
    ///
    /// The public key is immutable once set — subsequent calls with a different
    /// key for the same address are rejected. This ensures that an address is
    /// permanently bound to exactly one BLS key.
    pub fn put_public_key(&self, address: &Address, pubkey: &[u8; 48]) -> Result<()> {
        let key = Self::pubkey_key(address);
        if let Some(existing) = self.store.get_state(&key)? {
            if existing != *pubkey {
                anyhow::bail!(
                    "Public key already registered for {}; cannot rebind to a different key",
                    address
                );
            }
            // Same key — idempotent no-op
            return Ok(());
        }
        self.store.put_state(&key, pubkey)?;
        Ok(())
    }

    /// Get the registered BLS public key for an address.
    pub fn get_public_key(&self, address: &Address) -> Result<Option<[u8; 48]>> {
        let key = Self::pubkey_key(address);
        match self.store.get_state(&key)? {
            Some(bytes) if bytes.len() == 48 => {
                let mut arr = [0u8; 48];
                arr.copy_from_slice(&bytes);
                Ok(Some(arr))
            }
            _ => Ok(None),
        }
    }

    // --- Stake Operations ---

    /// Stake tokens for a validator.
    /// Deducts from balance and creates a stake record.
    pub fn stake(
        &self,
        validator: &Address,
        amount: u128,
        lock_height: u64,
        unlock_height: u64,
    ) -> Result<()> {
        self.sub_balance(validator, amount)?;
        let stake = StakeInfo::new(*validator, amount, lock_height, unlock_height);
        self.store.put_stake(&stake)?;
        self.update_total_stake()?;
        Ok(())
    }

    /// Unstake tokens for a validator.
    /// Adds back to balance and removes the stake record.
    pub fn unstake(&self, validator: &Address, current_height: u64) -> Result<u128> {
        let stake = self
            .store
            .get_stake(validator)?
            .ok_or_else(|| anyhow::anyhow!("No stake found for {}", validator))?;

        if !stake.is_unlockable_at(current_height) {
            anyhow::bail!(
                "Stake not unlockable until height {}, current height: {}",
                stake.unlock_height,
                current_height
            );
        }

        let amount = stake.amount;
        self.add_balance(validator, amount)?;
        self.store.delete_stake(validator)?;
        self.update_total_stake()?;
        Ok(amount)
    }

    /// Get all active stakes (for committee selection).
    pub fn get_active_stakes(&self) -> Result<Vec<StakeInfo>> {
        self.store.get_all_stakes()
    }

    /// Slash a validator's stake (penalty for invalid validation).
    pub fn slash(&self, validator: &Address, penalty_ratio: f64) -> Result<u128> {
        let mut stake = self
            .store
            .get_stake(validator)?
            .ok_or_else(|| anyhow::anyhow!("No stake found for {}", validator))?;

        let penalty = stake.slash(penalty_ratio);
        self.store.put_stake(&stake)?;
        self.update_total_stake()?;

        // Add slashed amount to a burn address (effectively destroys tokens)
        Ok(penalty)
    }

    // --- Global State ---

    /// Get the total token supply.
    pub fn total_supply(&self) -> Result<u128> {
        match self.store.get_state(TOTAL_SUPPLY_KEY)? {
            Some(bytes) if bytes.first() == Some(&U128_PREFIX) && bytes.len() == 17 => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&bytes[1..17]);
                Ok(u128::from_le_bytes(arr))
            }
            _ => Ok(0),
        }
    }

    /// Set the total token supply.
    pub fn set_total_supply(&self, amount: u128) -> Result<()> {
        let mut buf = [0u8; 17];
        buf[0] = U128_PREFIX;
        buf[1..17].copy_from_slice(&amount.to_le_bytes());
        self.store.put_state(TOTAL_SUPPLY_KEY, &buf)?;
        Ok(())
    }

    /// Mint new tokens (for genesis block or block rewards).
    pub fn mint(&self, address: &Address, amount: u128) -> Result<()> {
        self.add_balance(address, amount)?;
        let supply = self.total_supply()?;
        self.set_total_supply(supply + amount)?;
        Ok(())
    }

    // --- Multisig Operations ---

    /// Create a new multisig account in state.
    /// Fails if a multisig config already exists at this address.
    pub fn create_multisig(&self, config: &MultisigConfig) -> Result<()> {
        if self.multisig_exists(&config.address)? {
            anyhow::bail!("Multisig account already exists at {}", config.address);
        }
        let key = Self::multisig_key(&config.address);
        let bytes = bincode::serialize(config)?;
        self.store.put_state(&key, &bytes)?;
        Ok(())
    }

    /// Treasury multisig recorded at genesis, if this chain was created with one.
    pub fn treasury_config(&self) -> Result<Option<MultisigConfig>> {
        let Some(bytes) = self.store.get_state(b"treasury_address")? else {
            return Ok(None);
        };
        if bytes.len() != 20 {
            anyhow::bail!("stored treasury address is not 20 bytes");
        }
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&bytes);
        self.get_multisig(&Address::new(addr))
    }

    /// Get the multisig config for an address, if it exists.
    pub fn get_multisig(&self, address: &Address) -> Result<Option<MultisigConfig>> {
        let key = Self::multisig_key(address);
        match self.store.get_state(&key)? {
            Some(bytes) => Ok(Some(bincode::deserialize(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Check whether a multisig account exists at the given address.
    pub fn multisig_exists(&self, address: &Address) -> Result<bool> {
        let key = Self::multisig_key(address);
        Ok(self.store.get_state(&key)?.is_some())
    }

    /// Increment the nonce of a multisig account.
    pub fn increment_multisig_nonce(&self, address: &Address) -> Result<u64> {
        let mut config = self
            .get_multisig(address)?
            .ok_or_else(|| anyhow::anyhow!("Multisig account not found: {}", address))?;
        config.nonce += 1;
        let key = Self::multisig_key(address);
        let bytes = bincode::serialize(&config)?;
        self.store.put_state(&key, &bytes)?;
        Ok(config.nonce)
    }

    // --- Key Helpers ---

    fn balance_key(address: &Address) -> Vec<u8> {
        let mut key = Vec::with_capacity(BALANCE_PREFIX.len() + 20);
        key.extend_from_slice(BALANCE_PREFIX);
        key.extend_from_slice(address.as_bytes());
        key
    }

    fn nonce_key(address: &Address) -> Vec<u8> {
        let mut key = Vec::with_capacity(NONCE_PREFIX.len() + 20);
        key.extend_from_slice(NONCE_PREFIX);
        key.extend_from_slice(address.as_bytes());
        key
    }

    fn multisig_key(address: &Address) -> Vec<u8> {
        let mut key = Vec::with_capacity(MULTISIG_PREFIX.len() + 20);
        key.extend_from_slice(MULTISIG_PREFIX);
        key.extend_from_slice(address.as_bytes());
        key
    }

    fn pubkey_key(address: &Address) -> Vec<u8> {
        let mut key = Vec::with_capacity(PUBKEY_PREFIX.len() + 20);
        key.extend_from_slice(PUBKEY_PREFIX);
        key.extend_from_slice(address.as_bytes());
        key
    }

    /// Update the total stake counter.
    fn update_total_stake(&self) -> Result<()> {
        let total = self.store.total_stake()?;
        self.store
            .put_state(TOTAL_STAKE_KEY, &total.to_le_bytes())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn setup_state() -> (TempDir, State) {
        let tmp = TempDir::new().unwrap();
        let store = ChainStore::open(tmp.path()).unwrap();
        let state = State::new(store);
        (tmp, state)
    }

    #[test]
    fn test_balance_operations() {
        let (_tmp, state) = setup_state();
        let addr = Address::new([1u8; 20]);

        assert_eq!(state.get_balance(&addr).unwrap(), 0);
        state.add_balance(&addr, 1000).unwrap();
        assert_eq!(state.get_balance(&addr).unwrap(), 1000);
        state.sub_balance(&addr, 300).unwrap();
        assert_eq!(state.get_balance(&addr).unwrap(), 700);
    }

    #[test]
    fn test_insufficient_balance() {
        let (_tmp, state) = setup_state();
        let addr = Address::new([1u8; 20]);
        state.add_balance(&addr, 100).unwrap();
        assert!(state.sub_balance(&addr, 200).is_err());
    }

    #[test]
    fn test_nonce_operations() {
        let (_tmp, state) = setup_state();
        let addr = Address::new([2u8; 20]);

        assert_eq!(state.get_nonce(&addr).unwrap(), 0);
        assert!(state.check_nonce(&addr, 0).unwrap());
        assert!(!state.check_nonce(&addr, 1).unwrap());

        state.increment_nonce(&addr).unwrap();
        assert_eq!(state.get_nonce(&addr).unwrap(), 1);
        assert!(state.check_nonce(&addr, 1).unwrap());
    }

    #[test]
    fn test_staking() {
        let (_tmp, state) = setup_state();
        let addr = Address::new([3u8; 20]);

        // Fund the account first
        state.mint(&addr, 10000).unwrap();
        assert_eq!(state.get_balance(&addr).unwrap(), 10000);

        // Stake
        state.stake(&addr, 5000, 0, 100).unwrap();
        assert_eq!(state.get_balance(&addr).unwrap(), 5000);

        let stakes = state.get_active_stakes().unwrap();
        assert_eq!(stakes.len(), 1);
        assert_eq!(stakes[0].amount, 5000);
    }

    #[test]
    fn test_unstaking() {
        let (_tmp, state) = setup_state();
        let addr = Address::new([4u8; 20]);

        state.mint(&addr, 10000).unwrap();
        state.stake(&addr, 5000, 0, 100).unwrap();

        // Try to unstake before unlock height
        assert!(state.unstake(&addr, 50).is_err());

        // Unstake after unlock height
        let amount = state.unstake(&addr, 100).unwrap();
        assert_eq!(amount, 5000);
        assert_eq!(state.get_balance(&addr).unwrap(), 10000);
    }

    #[test]
    fn test_minting() {
        let (_tmp, state) = setup_state();
        let addr = Address::new([5u8; 20]);

        state.mint(&addr, 1000).unwrap();
        assert_eq!(state.get_balance(&addr).unwrap(), 1000);
        assert_eq!(state.total_supply().unwrap(), 1000);

        state.mint(&addr, 500).unwrap();
        assert_eq!(state.get_balance(&addr).unwrap(), 1500);
        assert_eq!(state.total_supply().unwrap(), 1500);
    }

    #[test]
    fn test_u128_large_balance() {
        let (_tmp, state) = setup_state();
        let addr = Address::new([6u8; 20]);

        // 1M tokens with 18 decimals = 10^24 — exceeds u64::MAX
        let one_million_tokens: u128 = 1_000_000_000_000_000_000_000_000u128;
        state.mint(&addr, one_million_tokens).unwrap();
        assert_eq!(state.get_balance(&addr).unwrap(), one_million_tokens);
        assert_eq!(state.total_supply().unwrap(), one_million_tokens);
    }
}
