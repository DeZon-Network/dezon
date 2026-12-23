//! DeZon protocol v1.
pub mod dag;
pub mod pos;

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub type Secret = [u8; 32];

pub fn generate() -> Secret {
    use rand::RngCore;
    let mut ikm = [0; 32];
    rand::rngs::OsRng.fill_bytes(&mut ikm);
    blst::min_pk::SecretKey::key_gen(&ikm, &[])
        .expect("32 byte IKM")
        .to_bytes()
}

/// Use fixed field order, explicit versions and ordered maps in all signed types.
pub fn bytes<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    Ok(bincode::serialize(v)?)
}
pub fn hash<T: Serialize>(v: &T) -> Result<String> {
    Ok(hex::encode(Sha256::digest(bytes(v)?)))
}
pub fn digest(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Domain {
    pub version: u8,
    pub network: String,
    pub genesis: String,
}
impl Domain {
    pub fn new<T: Serialize>(network: &str, manifest: &T) -> Result<Self> {
        ensure!(
            matches!(
                network,
                "dezon-testnet-1" | "dezon-rehearsal-1" | "dezon-mainnet-1" | "local"
            ),
            "unsupported network"
        );
        Ok(Self {
            version: 1,
            network: network.into(),
            genesis: hash(&("dezon/genesis/v1", network, manifest))?,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Signed<T> {
    pub key: String,
    pub message: T,
    pub signature: String,
}
impl<T: Serialize> Signed<T> {
    pub fn new(sk: &Secret, purpose: &str, message: T) -> Result<Self> {
        Ok(Self {
            key: pos::public_key(sk)?,
            signature: pos::sign(sk, purpose, &bytes(&message)?)?,
            message,
        })
    }
    pub fn verify(&self, purpose: &str) -> Result<()> {
        pos::verify(&self.key, purpose, &bytes(&self.message)?, &self.signature)
    }
}
pub mod codec;
pub mod packet;
pub mod policy;
pub mod transaction;
