use dezon::{consensus::Node, ledger::*, registry::*, storage::*};
use dezon_protocol::{hash, packet::*, policy::AccessMode, pos, Signed};

fn activate_worker(n: &mut Node, keys: &[dezon_protocol::Secret]) -> anyhow::Result<()> {
    n.local_step(
        keys,
        vec![Tx::signed(
            &n.state,
            &keys[7],
            Op::RegisterWorker {
                amount: UNIT.to_string(),
            },
        )?],
    )?;
    while n.state.sequence < 10 {
        n.local_step(keys, vec![])?;
    }
    Ok(())
}
#[test]
fn fee_vectors() -> anyhow::Result<()> {
    let lease = quote(96 * 1024, 30)?;
    assert_eq!(lease, 280 * MICRO);
    let base = 100 * MICRO;
    let days = 864 * 30;
    assert_eq!(UNIT + base * days, 3_592_000 * MICRO);
    assert_eq!(UNIT + (base + lease) * days, 10_849_600 * MICRO);
    assert_eq!(
        UNIT + 10_000 * MICRO + (2 * base + lease) * days,
        13_451_600 * MICRO
    );
    assert!(quote(0, 30).is_err());
    assert!(quote(1, 91).is_err());
    Ok(())
}
#[test]
fn paid_copy_and_unique_commitment() -> anyhow::Result<()> {
    let (g, keys) = local_fixture("local")?;
    let mut n = Node::new(g)?;
    activate_worker(&mut n, &keys)?;
    let op = pos::public_key(&keys[0])?;
    let provider = pos::public_key(&keys[6])?;
    let tx = Tx::signed(
        &n.state,
        &keys[0],
        Op::RegisterColony(Registration {
            salt: "aa".repeat(32),
            mode: AccessMode::Published,
            first: HiveSpec {
                limits: Some(Limits {
                    per_packet: (250 * MICRO).to_string(),
                    per_day: (480 * MICRO).to_string(),
                }),
                id: "a".into(),
                operator: op.clone(),
                owner: op.clone(),
            },
            payer: op.clone(),
            cap: UNIT.to_string(),
        }),
    )?;
    let id = tx.id()?;
    n.local_step(&keys, vec![tx])?;
    let cid = n.state.receipts[&id].result.clone();
    let p = n.state.registry.entries[&cid].policy("a")?;
    let reading = Signed::new(
        &keys[0],
        "reading/v1",
        Reading {
            domain: p.domain.clone(),
            colony: cid.clone(),
            hive: "a".into(),
            version: 1,
            sequence: 1,
            timestamp: 2000,
            topic: "x".into(),
            sample: Sample::Number(12.0),
        },
    )?;
    let packet = Packet::pack(&p, &keys[0], 1, vec![reading], 1, None)?;
    let h = packet.header.clone();
    let terms = Terms::new(&h, 30, 100, 1)?;
    let lease = Signed::new(&keys[6], "stored/v1", terms)?;
    let before = n.state.balance(&provider);
    let action = Op::SubmitBatch {
        colony: cid.clone(),
        packets: vec![h.clone()],
        leases: vec![Some(lease.clone())],
    };
    let t = Tx::signed(&n.state, &keys[7], action.clone())?;
    let tid = t.id()?;
    n.local_step(&keys, vec![t])?;
    assert!(
        n.state.receipts[&tid].accepted,
        "{:?}",
        n.state.receipts[&tid]
    );
    assert_eq!(n.state.balance(&provider), before);
    assert_eq!(n.state.escrow, 130 * MICRO);
    assert_eq!(n.state.spending[&cid].spent, 230 * MICRO);
    assert_eq!(n.state.registry.entries[&cid].graph.vertices.len(), 3);
    assert_eq!(n.state.frames.len(), 1);
    let t = Tx::signed(
        &n.state,
        &keys[0],
        Op::LeasePacket {
            packet: h.clone(),
            lease,
        },
    )?;
    let tid = t.id()?;
    n.local_step(&keys, vec![t])?;
    assert!(!n.state.receipts[&tid].accepted);
    assert!(n.state.balance(&provider) > before);
    assert!(n.state.escrow < 130 * MICRO);
    let lease_id = hash(&(&provider, hash(&h)?))?;
    let first_expiry = n.state.leases[&lease_id].expiry;
    for serial in [2, 3] {
        let lease = Signed::new(&keys[6], "stored/v1", Terms::new(&h, 30, 100, serial)?)?;
        let tx = Tx::signed(
            &n.state,
            &keys[0],
            Op::LeasePacket {
                packet: h.clone(),
                lease,
            },
        )?;
        let id = tx.id()?;
        n.local_step(&keys, vec![tx])?;
        assert_eq!(n.state.receipts[&id].accepted, serial == 2);
    }
    assert_eq!(n.state.leases[&lease_id].expiry, first_expiry + 30 * DAY);
    assert!(n.state.balance(&provider) > before);
    assert!(n.state.escrow > 0);
    assert_eq!(n.state.supply()?, n.genesis.supply()?);
    let expiry = n.state.leases[&lease_id].expiry;
    let mut settled = n.state.clone();
    settled.advance(expiry, &provider)?;
    assert_eq!(settled.leases[&lease_id].unpaid, 0);
    assert_eq!(settled.balance(&provider) - before, 260 * MICRO);
    assert_eq!(settled.escrow, 0);
    assert_eq!(settled.supply()?, n.genesis.supply()?);
    Ok(())
}

#[test]
fn lease_pays_over_time_and_cancel_refunds() -> anyhow::Result<()> {
    let (g, keys) = local_fixture("local")?;
    let mut n = Node::new(g)?;
    activate_worker(&mut n, &keys)?;
    let op = pos::public_key(&keys[0])?;
    let provider = pos::public_key(&keys[6])?;
    let tx = Tx::signed(
        &n.state,
        &keys[0],
        Op::RegisterColony(Registration {
            salt: "bb".repeat(32),
            mode: AccessMode::Published,
            first: HiveSpec {
                limits: Some(Limits {
                    per_packet: (250 * MICRO).to_string(),
                    per_day: (480 * MICRO).to_string(),
                }),
                id: "a".into(),
                operator: op.clone(),
                owner: op.clone(),
            },
            payer: op.clone(),
            cap: UNIT.to_string(),
        }),
    )?;
    let id = tx.id()?;
    n.local_step(&keys, vec![tx])?;
    let cid = n.state.receipts[&id].result.clone();
    let p = n.state.registry.entries[&cid].policy("a")?;
    let reading = Signed::new(
        &keys[0],
        "reading/v1",
        Reading {
            domain: p.domain.clone(),
            colony: cid.clone(),
            hive: "a".into(),
            version: 1,
            sequence: 1,
            timestamp: 2000,
            topic: "x".into(),
            sample: Sample::Number(12.0),
        },
    )?;
    let packet = Packet::pack(&p, &keys[0], 1, vec![reading], 1, None)?;
    let h = packet.header.clone();
    let lease = Signed::new(&keys[6], "stored/v1", Terms::new(&h, 1, 100, 1)?)?;
    let before = n.state.balance(&provider);
    let payer_before_lease = n.state.balance(&op);
    n.local_step(
        &keys,
        vec![Tx::signed(
            &n.state,
            &keys[7],
            Op::SubmitBatch {
                colony: cid,
                packets: vec![h.clone()],
                leases: vec![Some(lease)],
            },
        )?],
    )?;
    let cost = quote(h.message.size, 1)?;
    assert_eq!(n.state.escrow, cost);
    assert_eq!(n.state.balance(&provider), before);
    let lease_id = hash(&(&provider, hash(&h)?))?;
    let rate = n.state.leases[&lease_id].rate;
    n.local_step(&keys, vec![])?;
    assert_eq!(n.state.balance(&provider) - before, rate);
    assert_eq!(n.state.escrow, cost - rate);
    assert_eq!(n.state.supply()?, n.genesis.supply()?);

    let payer_before_cancel = n.state.balance(&op);
    let cancel = Tx::signed(
        &n.state,
        &keys[0],
        Op::CancelLease {
            provider: provider.clone(),
            packet: hash(&h)?,
        },
    )?;
    let cancel_id = cancel.id()?;
    n.local_step(&keys, vec![cancel])?;
    assert!(
        n.state.receipts[&cancel_id].accepted,
        "{}",
        n.state.receipts[&cancel_id].result
    );
    assert!(!n.state.leases.contains_key(&lease_id));
    assert_eq!(n.state.escrow, 0);
    assert!(n.state.balance(&op) > payer_before_cancel);
    let _ = payer_before_lease;
    assert_eq!(n.state.supply()?, n.genesis.supply()?);
    Ok(())
}

#[test]
fn two_hives_merge_and_late_correction() -> anyhow::Result<()> {
    use dezon::frames::FrameProof;
    let (g, keys) = local_fixture("local")?;
    let mut node = Node::new(g)?;
    activate_worker(&mut node, &keys)?;
    let owner = pos::public_key(&keys[0])?;
    let hive = |i: usize| HiveSpec {
        limits: None,
        id: format!("site{i}"),
        operator: pos::public_key(&keys[i]).unwrap(),
        owner: owner.clone(),
    };
    let reg = Tx::signed(
        &node.state,
        &keys[0],
        Op::RegisterColony(Registration {
            salt: "aa".repeat(32),
            mode: AccessMode::Public,
            first: hive(0),
            payer: owner.clone(),
            cap: UNIT.to_string(),
        }),
    )?;
    let rid = reg.id()?;
    node.local_step(&keys, vec![reg])?;
    let colony = node.state.receipts[&rid].result.clone();
    let mut add = Tx::signed(
        &node.state,
        &keys[0],
        Op::AddHive {
            colony: colony.clone(),
            hive: hive(1),
        },
    )?;
    add.cosign(&keys[1])?;
    node.local_step(&keys, vec![add])?;
    let submit = |s: &State, i: usize, window: u64| -> anyhow::Result<Tx> {
        let p = s.registry.entries[&colony].policy(&hive(i).id)?;
        let r = Signed::new(
            &keys[i],
            "reading/v1",
            Reading {
                domain: p.domain.clone(),
                colony: colony.clone(),
                hive: p.hive.clone(),
                version: 1,
                sequence: window,
                timestamp: window * 5000,
                topic: "outside".into(),
                sample: Sample::Number(12.0),
            },
        )?;
        let packet = Packet::pack(&p, &keys[i], window, vec![r], window, None)?.header;
        Tx::signed(
            s,
            &keys[7],
            Op::SubmitBatch {
                colony: colony.clone(),
                packets: vec![packet],
                leases: vec![None],
            },
        )
    };
    let a = submit(&node.state, 0, 9)?;
    let mut b = submit(&node.state, 1, 9)?;
    b.body.nonce = a.body.nonce + 1;
    b.signatures.clear();
    b.cosign(&keys[7])?;
    node.local_step(&keys, vec![a, b])?;
    let pid = node
        .state
        .packets
        .iter()
        .find(|(_, p)| p.header.message.meta.hive == "site0")
        .map(|(id, _)| id.clone())
        .unwrap();
    let proof = FrameProof::build(&node.state, &pid)?;
    let h = node.history.last().unwrap().header.clone();
    proof.verify(&pid, &colony, &h.registry_root)?;
    assert_eq!(proof.frame.parents.len(), 2);
    node.local_step(&keys, vec![submit(&node.state, 0, 3)?])?;
    assert!(node.state.frames.values().any(|f| f.correction));
    proof.verify(&pid, &colony, &h.registry_root)?;
    let mut altered = proof;
    altered.packet.payload = "altered".into();
    assert!(altered.verify(&pid, &colony, &h.registry_root).is_err());
    Ok(())
}
