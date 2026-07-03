//! Cap'n Proto wire format conversion.
//!
//! This module provides conversion functions between the Rust domain types in
//! `dezon-core` and the Cap'n Proto wire types used for P2P messaging.
//!
//! Wire encoding is used for P2P message payloads. Gossip messages carry a
//! thin wrapper (`GossipEnvelope`) with a type tag and the Cap'n Proto serialized
//! payload. Request-response messages carry typed `DirectRequest` / `DirectResponse`
//! Cap'n Proto structs.
//!
//! Conversion strategy: domain types → Cap'n Proto builders → serialized bytes
//! for sending; received bytes → Cap'n Proto readers → domain types for processing.

use anyhow::{bail, Result};
use dezon_core::types::{
    Address, Block, BlockHeader, CommitteeInfo, MultisigPayload, MultisigSig, RAGProposal,
    Transaction, TxType,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Convert a 20-byte `Address` to a Cap'n Proto `types::Address` builder.
fn address_to_capnp(builder: &mut crate::types_capnp::address::Builder<'_>, addr: &Address) {
    builder.set_bytes(addr.as_bytes());
}

/// Read a Cap'n Proto `types::Address` reader into an `Address`.
fn address_from_capnp(reader: &crate::types_capnp::address::Reader<'_>) -> Result<Address> {
    let bytes = reader.get_bytes()?;
    if bytes.len() != 20 {
        bail!("Address must be 20 bytes, got {}", bytes.len());
    }
    let mut arr = [0u8; 20];
    arr.copy_from_slice(bytes);
    Ok(Address::new(arr))
}

/// Convert a 32-byte hash to a Cap'n Proto `types::Hash` builder.
fn hash_to_capnp(builder: &mut crate::types_capnp::hash::Builder<'_>, hash: &[u8; 32]) {
    builder.set_bytes(hash);
}

/// Read a Cap'n Proto `types::Hash` reader into a `[u8; 32]`.
fn hash_from_capnp(reader: &crate::types_capnp::hash::Reader<'_>) -> Result<[u8; 32]> {
    let bytes = reader.get_bytes()?;
    if bytes.len() != 32 {
        bail!("Hash must be 32 bytes, got {}", bytes.len());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(bytes);
    Ok(arr)
}

/// Encode a u128 as 16-byte little-endian data.
fn u128_to_le_bytes(val: u128) -> [u8; 16] {
    val.to_le_bytes()
}

/// Decode 16-byte little-endian data as u128.
fn le_bytes_to_u128(bytes: &[u8]) -> Result<u128> {
    if bytes.len() != 16 {
        bail!("u128 must be 16 bytes, got {}", bytes.len());
    }
    let arr: [u8; 16] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("slice length mismatch"))?;
    Ok(u128::from_le_bytes(arr))
}

// ---------------------------------------------------------------------------
// Block ↔ Cap'n Proto
// ---------------------------------------------------------------------------

/// Serialize a `Block` to Cap'n Proto bytes.
pub fn serialize_block(block: &Block) -> Result<Vec<u8>> {
    let mut message = capnp::message::Builder::new_default();
    let mut block_builder = message.init_root::<crate::blocks_capnp::block::Builder>();

    // Header
    let mut header_builder = block_builder.reborrow().init_header();
    serialize_block_header_into(&mut header_builder, &block.header)?;

    // Transactions
    let tx_count = block.transactions.len() as u32;
    let mut tx_list = block_builder.reborrow().init_transactions(tx_count);
    for (i, tx) in block.transactions.iter().enumerate() {
        let mut tx_builder = tx_list.reborrow().get(i as u32);
        serialize_transaction_into(&mut tx_builder, tx)?;
    }

    // Hash
    hash_to_capnp(&mut block_builder.reborrow().init_hash(), &block.hash);

    Ok(capnp::serialize::write_message_to_words(&message))
}

/// Deserialize a `Block` from Cap'n Proto bytes.
pub fn deserialize_block(data: &[u8]) -> Result<Block> {
    let mut slice = data;
    let message_reader = capnp::serialize::read_message_from_flat_slice(
        &mut slice,
        capnp::message::ReaderOptions::new(),
    )?;
    let block_reader = message_reader.get_root::<crate::blocks_capnp::block::Reader>()?;

    let header = deserialize_block_header(&block_reader.get_header()?)?;
    let hash = hash_from_capnp(&block_reader.get_hash()?)?;

    let tx_readers = block_reader.get_transactions()?;
    let mut transactions = Vec::with_capacity(tx_readers.len() as usize);
    for tx_reader in tx_readers.iter() {
        transactions.push(deserialize_transaction(&tx_reader)?);
    }

    Ok(Block {
        header,
        transactions,
        hash,
    })
}

/// Serialize a `BlockHeader` into a Cap'n Proto builder.
fn serialize_block_header_into(
    builder: &mut crate::blocks_capnp::block_header::Builder<'_>,
    header: &BlockHeader,
) -> Result<()> {
    builder.set_chain_id(&header.chain_id.as_bytes());
    hash_to_capnp(
        &mut builder.reborrow().init_parent_hash(),
        &header.parent_hash,
    );
    builder.set_height(header.height);
    builder.set_timestamp(header.timestamp);
    // proposer is a struct pointer — init then set bytes
    address_to_capnp(&mut builder.reborrow().init_proposer(), &header.proposer);
    hash_to_capnp(
        &mut builder.reborrow().init_transactions_root(),
        &header.transactions_root,
    );
    hash_to_capnp(
        &mut builder.reborrow().init_state_root(),
        &header.state_root,
    );
    hash_to_capnp(
        &mut builder.reborrow().init_committee_root(),
        &header.committee_root,
    );
    builder.set_vrf_seed(&header.vrf_seed);
    builder.set_proposer_signature(&header.proposer_signature);
    Ok(())
}

/// Deserialize a `BlockHeader` from a Cap'n Proto reader.
fn deserialize_block_header(
    reader: &crate::blocks_capnp::block_header::Reader<'_>,
) -> Result<BlockHeader> {
    let chain_id_bytes = reader.get_chain_id()?;
    // If chain_id_bytes is all zeros, use Main
    let chain_id = if chain_id_bytes == [0u8; 32] {
        dezon_core::types::ChainId::Main
    } else {
        let mut cid_arr = [0u8; 32];
        if chain_id_bytes.len() >= 32 {
            cid_arr.copy_from_slice(&chain_id_bytes[..32]);
        } else {
            cid_arr[..chain_id_bytes.len()].copy_from_slice(chain_id_bytes);
        }
        dezon_core::types::ChainId::colony(cid_arr)
    };

    Ok(BlockHeader {
        chain_id,
        parent_hash: hash_from_capnp(&reader.get_parent_hash()?)?,
        height: reader.get_height(),
        timestamp: reader.get_timestamp(),
        proposer: address_from_capnp(&reader.get_proposer()?)?,
        transactions_root: hash_from_capnp(&reader.get_transactions_root()?)?,
        state_root: hash_from_capnp(&reader.get_state_root()?)?,
        committee_root: hash_from_capnp(&reader.get_committee_root()?)?,
        vrf_seed: {
            let seed = reader.get_vrf_seed()?;
            let mut arr = [0u8; 32];
            let len = seed.len().min(32);
            arr[..len].copy_from_slice(&seed[..len]);
            arr
        },
        proposer_signature: reader.get_proposer_signature()?.to_vec(),
    })
}

// ---------------------------------------------------------------------------
// Transaction ↔ Cap'n Proto
// ---------------------------------------------------------------------------

fn serialize_transaction_into(
    builder: &mut crate::blocks_capnp::transaction::Builder<'_>,
    tx: &Transaction,
) -> Result<()> {
    builder.set_tx_type(tx.tx_type.as_u8());
    hash_to_capnp(
        &mut builder.reborrow().init_proposal_hash(),
        &tx.proposal_hash,
    );
    builder.set_proposal_data(&tx.proposal_data);
    // proposer is a struct pointer — init then set bytes
    address_to_capnp(&mut builder.reborrow().init_proposer(), &tx.proposer);
    // recipient is a struct pointer — init then set bytes
    address_to_capnp(&mut builder.reborrow().init_recipient(), &tx.recipient);
    builder.set_amount(&u128_to_le_bytes(tx.amount));

    // TODO: rag_proof serialization when Cap'n Proto optional structs are supported
    builder.set_nonce(tx.nonce);
    builder.set_gas_price(&u128_to_le_bytes(tx.gas_price));
    builder.set_signature(&tx.signature);

    // Multisig payload (only for TxType::Multisig)
    if let Some(ref payload) = tx.multisig_payload {
        let mut mp_builder = builder.reborrow().init_multisig_payload();
        address_to_capnp(
            &mut mp_builder.reborrow().init_inner_recipient(),
            &payload.inner_recipient,
        );
        mp_builder.set_inner_amount(&u128_to_le_bytes(payload.inner_amount));
        mp_builder.set_inner_nonce(payload.inner_nonce);
        let sig_count = payload.signatures.len() as u32;
        let mut sig_list = mp_builder.reborrow().init_signatures(sig_count);
        for (i, sig) in payload.signatures.iter().enumerate() {
            let mut sig_builder = sig_list.reborrow().get(i as u32);
            sig_builder.set_signer_index(sig.signer_index as u32);
            sig_builder.set_signature(&sig.signature);
        }
    }

    Ok(())
}

fn deserialize_transaction(
    reader: &crate::blocks_capnp::transaction::Reader<'_>,
) -> Result<Transaction> {
    let tx_type = TxType::from_u8(reader.get_tx_type())?;
    let gas_price_bytes = reader.get_gas_price()?;
    let gas_price = le_bytes_to_u128(gas_price_bytes)?;
    let amount_bytes = reader.get_amount()?;
    let amount = le_bytes_to_u128(amount_bytes)?;

    Ok(Transaction {
        tx_type,
        proposal_hash: hash_from_capnp(&reader.get_proposal_hash()?)?,
        proposal_data: reader.get_proposal_data()?.to_vec(),
        rag_proof: None, // TODO: optional struct handling
        proposer: address_from_capnp(&reader.get_proposer()?)?,
        recipient: address_from_capnp(&reader.get_recipient()?)?,
        amount,
        nonce: reader.get_nonce(),
        gas_price,
        signature: reader.get_signature()?.to_vec(),
        multisig_payload: deserialize_multisig_payload(reader)?,
    })
}

// ---------------------------------------------------------------------------
// Multisig Payload deserialization helper
// ---------------------------------------------------------------------------

/// Deserialize an optional `MultisigPayload` from a Cap'n Proto Transaction reader.
/// Returns `None` if the multisigPayload field has its default (zero) value.
fn deserialize_multisig_payload(
    tx_reader: &crate::blocks_capnp::transaction::Reader<'_>,
) -> Result<Option<MultisigPayload>> {
    // `which()` returns `Ok(Which::MultisigPayload(...))` if the field was set,
    // or `Ok(Which::MultisigPayload(Default))` if unset (default).
    // We check `has_multisig_payload()` instead, which is `true` only when set.
    if !tx_reader.has_multisig_payload() {
        return Ok(None);
    }

    let mp_reader = tx_reader.get_multisig_payload()?;
    let inner_recipient = address_from_capnp(&mp_reader.get_inner_recipient()?)?;
    let inner_amount = le_bytes_to_u128(mp_reader.get_inner_amount()?)?;
    let inner_nonce = mp_reader.get_inner_nonce();

    let sig_readers = mp_reader.get_signatures()?;
    let mut signatures = Vec::with_capacity(sig_readers.len() as usize);
    for sig_reader in sig_readers.iter() {
        signatures.push(MultisigSig {
            signer_index: sig_reader.get_signer_index() as usize,
            signature: sig_reader.get_signature()?.to_vec(),
        });
    }

    Ok(Some(MultisigPayload {
        inner_recipient,
        inner_amount,
        inner_nonce,
        signatures,
    }))
}

// ---------------------------------------------------------------------------
// Proposal ↔ Cap'n Proto
// ---------------------------------------------------------------------------

/// Serialize a `RAGProposal` to Cap'n Proto bytes.
pub fn serialize_proposal(proposal: &RAGProposal) -> Result<Vec<u8>> {
    let mut message = capnp::message::Builder::new_default();
    let mut prop_builder = message.init_root::<crate::proposals_capnp::r_a_g_proposal::Builder>();

    prop_builder.set_query(&proposal.query);
    prop_builder.set_output_text(&proposal.output_text);
    prop_builder.set_query_embedding(&RAGProposal::serialize_embedding(&proposal.query_embedding));
    prop_builder.set_output_embedding(&RAGProposal::serialize_embedding(
        &proposal.output_embedding,
    ));
    // chunks_merkle_root is a struct pointer (Hash) — init then set bytes
    hash_to_capnp(
        &mut prop_builder.reborrow().init_chunks_merkle_root(),
        &proposal.chunks_merkle_root,
    );
    // proposer_pubkey is a struct pointer (PublicKey) — init then set bytes
    prop_builder
        .reborrow()
        .init_proposer_pubkey()
        .set_bytes(proposal.proposer_pubkey.as_bytes());
    prop_builder.set_nonce(proposal.nonce);
    prop_builder.set_gas_limit(&u128_to_le_bytes(proposal.gas_limit));
    prop_builder.set_gas_price(&u128_to_le_bytes(proposal.gas_price));
    prop_builder.set_timestamp(proposal.timestamp);
    // signature is a struct pointer (Signature) — init_data then copy
    let sig_bytes = proposal.signature.as_bytes();
    let sig_builder = prop_builder
        .reborrow()
        .init_signature(sig_bytes.len() as u32);
    sig_builder.copy_from_slice(sig_bytes);

    // Chunks (List(Data))
    let chunk_count = proposal.chunks.len() as u32;
    let mut chunks = prop_builder.reborrow().init_chunks(chunk_count);
    for (i, chunk) in proposal.chunks.iter().enumerate() {
        chunks.set(i as u32, chunk.as_slice());
    }

    // Chunk hashes (List(Data))
    let hash_count = proposal.chunk_hashes.len() as u32;
    let mut chunk_hashes = prop_builder.reborrow().init_chunk_hashes(hash_count);
    for (i, hash) in proposal.chunk_hashes.iter().enumerate() {
        chunk_hashes.set(i as u32, hash.as_slice());
    }

    Ok(capnp::serialize::write_message_to_words(&message))
}

/// Deserialize a `RAGProposal` from Cap'n Proto bytes.
pub fn deserialize_proposal(data: &[u8]) -> Result<RAGProposal> {
    let mut slice = data;
    let message_reader = capnp::serialize::read_message_from_flat_slice(
        &mut slice,
        capnp::message::ReaderOptions::new(),
    )?;
    let reader = message_reader.get_root::<crate::proposals_capnp::r_a_g_proposal::Reader>()?;

    // Chunks (List(Data)) — iter yields Result<&[u8], Error>
    let chunks: Vec<Vec<u8>> = reader
        .get_chunks()?
        .iter()
        .map(|c| c.map(|b| b.to_vec()))
        .collect::<Result<Vec<_>, _>>()?;

    // Chunk hashes (List(Data))
    let chunk_hashes: Vec<[u8; 32]> = reader
        .get_chunk_hashes()?
        .iter()
        .map(|h| {
            let data = h.map_err(|e| anyhow::anyhow!("chunk hash read: {e}"))?;
            let mut arr = [0u8; 32];
            let len = data.len().min(32);
            arr[..len].copy_from_slice(&data[..len]);
            Ok::<[u8; 32], anyhow::Error>(arr)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let merkle_root = hash_from_capnp(&reader.get_chunks_merkle_root()?)?;

    let pubkey_bytes = reader.get_proposer_pubkey()?.get_bytes()?;
    let pubkey = dezon_core::types::BlsPublicKey::new(pubkey_bytes.to_vec())
        .unwrap_or_else(|_| dezon_core::types::BlsPublicKey::new(vec![0u8; 48]).unwrap());

    let sig_bytes = reader.get_signature()?;
    let signature = dezon_core::types::BlsSignature::new(sig_bytes.to_vec())
        .unwrap_or_else(|_| dezon_core::types::BlsSignature::new(vec![0u8; 96]).unwrap());

    let gas_limit_bytes = reader.get_gas_limit()?;
    let gas_price_bytes = reader.get_gas_price()?;

    Ok(RAGProposal {
        query: reader.get_query()?.to_string()?,
        chunks,
        chunk_hashes,
        output_text: reader.get_output_text()?.to_string()?,
        query_embedding: RAGProposal::deserialize_embedding(reader.get_query_embedding()?),
        output_embedding: RAGProposal::deserialize_embedding(reader.get_output_embedding()?),
        chunks_merkle_root: merkle_root,
        proposer_pubkey: pubkey,
        nonce: reader.get_nonce(),
        gas_limit: le_bytes_to_u128(gas_limit_bytes)?,
        gas_price: le_bytes_to_u128(gas_price_bytes)?,
        timestamp: reader.get_timestamp(),
        signature,
    })
}

// ---------------------------------------------------------------------------
// CommitteeInfo ↔ Cap'n Proto
// ---------------------------------------------------------------------------

/// Serialize a `CommitteeInfo` to Cap'n Proto bytes.
pub fn serialize_committee(committee: &CommitteeInfo) -> Result<Vec<u8>> {
    let mut message = capnp::message::Builder::new_default();
    let mut builder = message.init_root::<crate::consensus_capnp::committee_info::Builder>();

    let member_count = committee.members.len() as u32;
    let mut members = builder.reborrow().init_members(member_count);
    for (i, member) in committee.members.iter().enumerate() {
        // struct_list::Builder::get() returns a Builder for each element
        members
            .reborrow()
            .get(i as u32)
            .set_bytes(member.as_bytes());
    }
    builder.set_seed(&committee.seed);
    builder.set_formation_height(committee.formation_height);
    builder.set_expiration_height(committee.expiration_height);
    builder.set_threshold(committee.threshold);

    Ok(capnp::serialize::write_message_to_words(&message))
}

/// Deserialize a `CommitteeInfo` from Cap'n Proto bytes.
pub fn deserialize_committee(data: &[u8]) -> Result<CommitteeInfo> {
    let mut slice = data;
    let message_reader = capnp::serialize::read_message_from_flat_slice(
        &mut slice,
        capnp::message::ReaderOptions::new(),
    )?;
    let reader = message_reader.get_root::<crate::consensus_capnp::committee_info::Reader>()?;

    // struct_list iter yields Reader items directly (no Result wrapper)
    let members: Vec<Address> = reader
        .get_members()?
        .iter()
        .filter_map(|m| {
            let bytes = m.get_bytes().ok()?;
            if bytes.len() == 20 {
                let mut arr = [0u8; 20];
                arr.copy_from_slice(bytes);
                Some(Address::new(arr))
            } else {
                None
            }
        })
        .collect();

    let seed = reader.get_seed()?.to_vec();

    let mut info = CommitteeInfo::new(members, seed, reader.get_formation_height());
    info.expiration_height = reader.get_expiration_height();
    info.threshold = reader.get_threshold();
    Ok(info)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_address() -> Address {
        Address::new([42u8; 20])
    }

    #[test]
    fn test_block_roundtrip() {
        let header = BlockHeader::with_chain_id(
            dezon_core::types::ChainId::Main,
            [1u8; 32],
            5,
            test_address(),
        );
        let block = Block::new(header, Vec::new());

        let bytes = serialize_block(&block).unwrap();
        let restored = deserialize_block(&bytes).unwrap();

        assert_eq!(restored.height(), block.height());
        assert_eq!(restored.hash, block.hash);
        assert_eq!(restored.transactions.len(), 0);
    }

    #[test]
    fn test_block_roundtrip_with_chain_id() {
        let header = BlockHeader::with_chain_id(
            dezon_core::types::ChainId::from_seed("colony-x"),
            [1u8; 32],
            3,
            test_address(),
        );
        let block = Block::new(header, Vec::new());

        let bytes = serialize_block(&block).unwrap();
        let restored = deserialize_block(&bytes).unwrap();

        assert!(restored.chain_id().is_colony());
    }

    #[test]
    fn test_proposal_roundtrip() {
        let proposal = RAGProposal::new(
            "test query".to_string(),
            vec![b"chunk1".to_vec()],
            "test output".to_string(),
            vec![0.1f32, 0.2],
            vec![0.3f32, 0.4],
            [1u8; 32],
            dezon_core::types::BlsPublicKey::new(vec![1u8; 48]).unwrap(),
            42,
        );

        let bytes = serialize_proposal(&proposal).unwrap();
        let restored = deserialize_proposal(&bytes).unwrap();

        assert_eq!(restored.query, proposal.query);
        assert_eq!(restored.nonce, proposal.nonce);
        assert_eq!(restored.chunks.len(), 1);
    }

    #[test]
    fn test_u128_le_bytes_roundtrip() {
        let val: u128 = 1_000_000_000_000_000_000_000_000u128;
        let bytes = u128_to_le_bytes(val);
        assert_eq!(bytes.len(), 16);
        let restored = le_bytes_to_u128(&bytes).unwrap();
        assert_eq!(restored, val);
    }

    #[test]
    fn test_hash_helpers() {
        let hash = [42u8; 32];
        let mut message = capnp::message::Builder::new_default();
        let mut builder = message.init_root::<crate::types_capnp::hash::Builder>();
        hash_to_capnp(&mut builder, &hash);
        let bytes = capnp::serialize::write_message_to_words(&message);

        let mut slice = bytes.as_slice();
        let reader = capnp::serialize::read_message_from_flat_slice(
            &mut slice,
            capnp::message::ReaderOptions::new(),
        )
        .unwrap();
        let hash_reader = reader
            .get_root::<crate::types_capnp::hash::Reader>()
            .unwrap();
        let restored = hash_from_capnp(&hash_reader).unwrap();
        assert_eq!(restored, hash);
    }

    #[test]
    fn test_committee_roundtrip() {
        let members = vec![
            Address::new([1u8; 20]),
            Address::new([2u8; 20]),
            Address::new([3u8; 20]),
        ];
        let seed = vec![7u8; 32];
        let committee = CommitteeInfo::new(members, seed, 10);
        let committee = CommitteeInfo {
            expiration_height: 20,
            threshold: 0.67,
            ..committee
        };

        let bytes = serialize_committee(&committee).unwrap();
        let restored = deserialize_committee(&bytes).unwrap();

        assert_eq!(restored.members.len(), 3);
        assert_eq!(restored.formation_height, 10);
        assert_eq!(restored.expiration_height, 20);
    }

    #[test]
    fn test_transfer_roundtrip() {
        let sender = Address::new([10u8; 20]);
        let recipient = Address::new([20u8; 20]);
        let header = BlockHeader::with_chain_id(
            dezon_core::types::ChainId::Main,
            [1u8; 32],
            1,
            sender.clone(),
        );

        let mut tx = Transaction::new_transfer(
            5_000_000_000_000_000_000u128, // 5 tokens
            recipient.clone(),
            sender.clone(),
            0,
            10,
        );
        tx.signature = vec![0u8; 48]; // placeholder BLS sig

        let block = Block::new(header, vec![tx]);

        let bytes = serialize_block(&block).unwrap();
        let restored = deserialize_block(&bytes).unwrap();

        assert_eq!(restored.transactions.len(), 1);
        let rtx = &restored.transactions[0];
        assert!(rtx.is_transfer());
        assert_eq!(rtx.amount, 5_000_000_000_000_000_000u128);
        assert_eq!(rtx.recipient, recipient);
        assert_eq!(rtx.proposer, sender);
        assert_eq!(rtx.nonce, 0);
        assert_eq!(rtx.gas_price, 10);
    }

    #[test]
    fn test_multisig_roundtrip() {
        let sender = Address::new([10u8; 20]);
        let recipient = Address::new([30u8; 20]);
        let header = BlockHeader::with_chain_id(
            dezon_core::types::ChainId::Main,
            [1u8; 32],
            1,
            sender.clone(),
        );

        let payload = MultisigPayload {
            inner_recipient: recipient.clone(),
            inner_amount: 100_000_000_000_000_000_000u128, // 100 tokens
            inner_nonce: 0,
            signatures: vec![
                MultisigSig {
                    signer_index: 0,
                    signature: vec![1u8; 48],
                },
                MultisigSig {
                    signer_index: 2,
                    signature: vec![2u8; 48],
                },
                MultisigSig {
                    signer_index: 4,
                    signature: vec![3u8; 48],
                },
            ],
        };

        let tx = Transaction::new_multisig_transfer(payload, sender.clone(), 0, 10);

        let block = Block::new(header, vec![tx]);

        let bytes = serialize_block(&block).unwrap();
        let restored = deserialize_block(&bytes).unwrap();

        assert_eq!(restored.transactions.len(), 1);
        let rtx = &restored.transactions[0];
        assert!(rtx.is_multisig());
        assert!(rtx.multisig_payload.is_some());
        let mp = rtx.multisig_payload.as_ref().unwrap();
        assert_eq!(mp.inner_recipient, recipient);
        assert_eq!(mp.inner_amount, 100_000_000_000_000_000_000u128);
        assert_eq!(mp.inner_nonce, 0);
        assert_eq!(mp.signatures.len(), 3);
        assert_eq!(mp.signatures[0].signer_index, 0);
        assert_eq!(mp.signatures[1].signer_index, 2);
        assert_eq!(mp.signatures[2].signer_index, 4);
    }
}
