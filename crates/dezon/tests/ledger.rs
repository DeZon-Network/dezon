use dezon::{consensus::*, ledger::*, registry::*};
use dezon_protocol::{generate, pos::public_key};
#[test]
fn quorum_replay_restart_and_atomic_conflicts() -> anyhow::Result<()> {
    let (genesis, keys) = local_fixture("local")?;
    let mut n = Node::new(genesis.clone())?;
    let to = public_key(&generate())?;
    let spend = |v: &str| {
        Tx::signed(
            &n.state,
            &keys[0],
            Op::Transfer {
                to: to.clone(),
                amount: v.into(),
            },
        )
    };
    let a = spend("12")?;
    let b = spend("13")?;
    let mut c = n.prepare(vec![a.clone(), b.clone()], 0)?;
    let other = n.prepare(vec![b, a.clone()], 0)?;
    assert_eq!(other.header, c.header);
    let mut foreign = Node::new(local_fixture("dezon-rehearsal-1")?.0)?;
    assert!(foreign.prepare(vec![a.clone()], 0).is_err());
    c.certify(&keys[..3])?;
    assert!(n.commit(c.clone(), None).is_err());
    assert_eq!(n.state.sequence, 0);
    c.certify(&keys[..5])?;
    assert!(foreign.commit(c.clone(), None).is_err());
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("node.json");
    n.commit(c.clone(), Some(&path))?;
    assert!(n.commit(c, None).is_err());
    assert!(matches!(n.state.balance(&to), 12 | 13));
    assert_eq!(n.state.receipts.values().filter(|r| r.accepted).count(), 1);
    assert_eq!(n.state.core.vertices.len(), 3);
    assert_eq!(n.state.supply()? + n.state.burned, n.genesis.supply()?);
    assert_eq!(Node::open(genesis, &path)?.state.root()?, n.state.root()?);
    let next = n.prepare(vec![], 0)?;
    assert_eq!(next.header.sequence, 2);
    Ok(())
}
#[test]
fn stake_activation_and_release() -> anyhow::Result<()> {
    let (g, keys) = local_fixture("local")?;
    let mut n = Node::new(g)?;
    let holder = public_key(&keys[5])?;
    n.local_step(
        &keys,
        vec![Tx::signed(
            &n.state,
            &keys[5],
            Op::Deposit {
                amount: (10 * UNIT).to_string(),
            },
        )?],
    )?;
    assert_eq!(n.state.stakes[&holder].start, 10);
    while n.state.sequence < 10 {
        n.local_step(&keys, vec![])?;
    }
    n.local_step(&keys, vec![Tx::signed(&n.state, &keys[5], Op::Withdraw)?])?;
    assert_eq!(n.state.stakes[&holder].exit, Some(20));
    let mut s = n.state.clone();
    s.advance(120979, &holder)?;
    assert!(s.stakes.contains_key(&holder));
    s.advance(120980, &holder)?;
    assert!(!s.stakes.contains_key(&holder));
    assert_eq!(s.supply()? + s.burned, n.genesis.supply()?);
    Ok(())
}

#[test]
fn failed_debit_and_multisig_threshold() -> anyhow::Result<()> {
    let (g, keys) = local_fixture("local")?;
    let mut node = Node::new(g)?;
    let owner = public_key(&keys[0])?;
    let transfer = |value: u128| Op::Transfer {
        to: "treasury".into(),
        amount: value.to_string(),
    };
    let before = node.state.balance(&owner);
    let overspend = Tx::signed(&node.state, &keys[0], transfer(before))?;
    let id = overspend.id()?;
    node.local_step(&keys, vec![overspend])?;
    assert!(!node.state.receipts[&id].accepted);
    assert_eq!(node.state.balance(&owner), before);
    assert_eq!(node.state.nonce(&owner), 0);
    node.local_step(
        &keys,
        vec![Tx::signed(&node.state, &keys[0], transfer(UNIT))?],
    )?;
    let recipient = public_key(&generate())?;
    for count in [4, 5] {
        let mut tx = Tx::signed(
            &node.state,
            &keys[0],
            Op::MultisigTransfer {
                to: recipient.clone(),
                amount: "42".into(),
            },
        )?;
        for key in &keys[1..count] {
            tx.cosign(key)?;
        }
        let id = tx.id()?;
        node.local_step(&keys, vec![tx])?;
        assert_eq!(node.state.receipts[&id].accepted, count == 5);
    }
    assert_eq!(node.state.balance(&recipient), 42);
    assert_eq!(
        node.state.supply()? + node.state.burned,
        node.genesis.supply()?
    );
    Ok(())
}

#[test]
fn incompatible_database_and_wrong_domain_are_rejected() -> anyhow::Result<()> {
    let (g, _) = local_fixture("local")?;
    let d = tempfile::tempdir()?;
    let path = d.path().join("legacy");
    std::fs::write(&path, b"legacy")?;
    assert!(Node::open(g.clone(), &path).is_err());
    assert_eq!(std::fs::read(&path)?, b"legacy");
    let path = d.path().join("fresh");
    Node::open(g, &path)?;
    assert!(Node::open(local_fixture("local")?.0, &path).is_err());
    Ok(())
}

#[test]
fn worker_registration_batch_fee_and_exit() -> anyhow::Result<()> {
    use dezon_protocol::{
        hash,
        packet::{Packet, Reading, Sample},
        pos, Signed,
    };
    let (g, keys) = local_fixture("local")?;
    let mut n = Node::new(g)?;
    let worker = pos::public_key(&keys[7])?;
    let reg = Tx::signed(
        &n.state,
        &keys[7],
        Op::RegisterWorker {
            amount: (10 * UNIT).to_string(),
        },
    )?;
    let id = reg.id()?;
    n.local_step(&keys, vec![reg])?;
    assert!(n.state.receipts[&id].accepted);
    assert_eq!(n.state.workers[&worker].start, 10);
    assert!(n.state.active_workers().is_empty());
    while n.state.sequence < 10 {
        n.local_step(&keys, vec![])?;
    }
    assert_eq!(n.state.active_workers(), vec![worker.clone()]);
    let owner = pos::public_key(&keys[0])?;
    let colony = Tx::signed(
        &n.state,
        &keys[0],
        Op::RegisterColony(Registration {
            salt: "aa".repeat(32),
            mode: dezon_protocol::policy::AccessMode::Public,
            first: HiveSpec {
                limits: None,
                id: "north".into(),
                owner: owner.clone(),
                operator: owner.clone(),
            },
            payer: owner.clone(),
            cap: UNIT.to_string(),
        }),
    )?;
    let cid_tx = colony.id()?;
    n.local_step(&keys, vec![colony])?;
    let cid = n.state.receipts[&cid_tx].result.clone();
    let policy = n.state.registry.entries[&cid].policy("north")?;
    let reading = Signed::new(
        &keys[0],
        "reading/v1",
        Reading {
            domain: policy.domain.clone(),
            colony: cid.clone(),
            hive: "north".into(),
            version: 1,
            sequence: 1,
            timestamp: 1,
            topic: "t".into(),
            sample: Sample::Number(1.0),
        },
    )?;
    let packet = Packet::pack(&policy, &keys[0], 1, vec![reading], 1, None)?.header;
    let before = n.state.balance(&owner);
    let batch = Tx::signed(
        &n.state,
        &keys[7],
        Op::SubmitBatch {
            colony: cid.clone(),
            packets: vec![packet.clone(), packet.clone()],
            leases: vec![None, None],
        },
    )?;
    let bad = batch.id()?;
    n.local_step(&keys, vec![batch])?;
    assert!(!n.state.receipts[&bad].accepted);
    let batch = Tx::signed(
        &n.state,
        &keys[7],
        Op::SubmitBatch {
            colony: cid.clone(),
            packets: vec![packet.clone()],
            leases: vec![None],
        },
    )?;
    let ok = batch.id()?;
    n.local_step(&keys, vec![batch])?;
    assert!(
        n.state.receipts[&ok].accepted,
        "{}",
        n.state.receipts[&ok].result
    );
    assert_eq!(n.state.spending[&cid].spent, 100 * MICRO);
    assert!(before > n.state.balance(&owner));
    assert!(n.state.packets.contains_key(&hash(&packet)?));
    let dup = Tx::signed(
        &n.state,
        &keys[7],
        Op::SubmitBatch {
            colony: cid.clone(),
            packets: vec![packet.clone()],
            leases: vec![None],
        },
    )?;
    let dup_id = dup.id()?;
    n.local_step(&keys, vec![dup])?;
    assert!(!n.state.receipts[&dup_id].accepted);
    let mut huge = Vec::new();
    for sequence in 2..=18 {
        let reading = Signed::new(
            &keys[0],
            "reading/v1",
            Reading {
                domain: policy.domain.clone(),
                colony: cid.clone(),
                hive: "north".into(),
                version: 1,
                sequence,
                timestamp: sequence,
                topic: "t".into(),
                sample: Sample::Number(1.0),
            },
        )?;
        huge.push(Packet::pack(&policy, &keys[0], sequence, vec![reading], 1, None)?.header);
    }
    let over = Tx::signed(
        &n.state,
        &keys[7],
        Op::SubmitBatch {
            colony: cid,
            packets: huge,
            leases: vec![],
        },
    )?;
    let over_id = over.id()?;
    n.local_step(&keys, vec![over])?;
    assert!(!n.state.receipts[&over_id].accepted);
    n.local_step(&keys, vec![Tx::signed(&n.state, &keys[7], Op::ExitWorker)?])?;
    assert!(n.state.workers[&worker].exit.is_some());
    assert_eq!(n.state.supply()? + n.state.burned, n.genesis.supply()?);
    Ok(())
}

fn evidence_header(h: &dezon::consensus::Header) -> EvidenceHeader {
    EvidenceHeader {
        domain: h.domain.clone(),
        sequence: h.sequence,
        round: h.round,
        previous: h.previous.clone(),
        proposer: h.proposer.clone(),
        committee_root: h.committee_root.clone(),
        graph_root: h.graph_root.clone(),
        registry_root: h.registry_root.clone(),
        state_root: h.state_root.clone(),
        payload_root: h.payload_root.clone(),
        next_committee: h.next_committee.clone(),
    }
}

#[test]
fn fee_burn_bond_minimum_and_supply() -> anyhow::Result<()> {
    let (g, keys) = local_fixture("local")?;
    let mut n = Node::new(g)?;
    let owner = public_key(&keys[0])?;
    let treasury_before = n.state.balance("treasury");
    let fee = Op::Transfer {
        to: "treasury".into(),
        amount: "1".into(),
    }
    .fee();
    n.local_step(
        &keys,
        vec![Tx::signed(
            &n.state,
            &keys[0],
            Op::Transfer {
                to: public_key(&keys[1])?,
                amount: "1".into(),
            },
        )?],
    )?;
    let share = fee / 5;
    let burned = share / 2;
    assert_eq!(n.state.burned, burned);
    assert_eq!(
        n.state.balance("treasury"),
        treasury_before + share - burned
    );
    assert_eq!(n.state.balance("burned"), burned);
    assert_eq!(n.state.supply()? + n.state.burned, n.genesis.supply()?);
    assert!(n.state.supply()? < n.genesis.supply()?);

    let small = Tx::signed(
        &n.state,
        &keys[5],
        Op::Deposit {
            amount: UNIT.to_string(),
        },
    )?;
    let id = small.id()?;
    n.local_step(&keys, vec![small])?;
    assert!(!n.state.receipts[&id].accepted);
    let worker = Tx::signed(
        &n.state,
        &keys[7],
        Op::RegisterWorker {
            amount: UNIT.to_string(),
        },
    )?;
    let wid = worker.id()?;
    n.local_step(&keys, vec![worker])?;
    assert!(!n.state.receipts[&wid].accepted);
    let _ = owner;
    Ok(())
}

#[test]
fn double_vote_slash_replay_and_bad_evidence() -> anyhow::Result<()> {
    use dezon::hotstuff::{endorse, PHASES};
    let (g, keys) = local_fixture("local")?;
    let mut n = Node::new(g)?;
    let accused = public_key(&keys[0])?;
    let reporter = &keys[6];
    let left = n.prepare(vec![], 0)?;
    let right = n.prepare(
        vec![Tx::signed(
            &n.state,
            &keys[1],
            Op::Transfer {
                to: public_key(&keys[2])?,
                amount: "1".into(),
            },
        )?],
        0,
    )?;
    assert_ne!(left.header, right.header);
    let report =
        |phase: &str, view: u64, first_sig: String, second_sig: String| Op::ReportMisbehavior {
            validator: accused.clone(),
            phase: phase.into(),
            view,
            first: Box::new(evidence_header(&left.header)),
            first_signature: first_sig,
            second: Box::new(evidence_header(&right.header)),
            second_signature: second_sig,
        };
    let good_first = endorse(&keys[0], &left.header, 0, PHASES[0])?;
    let good_second = endorse(&keys[0], &right.header, 0, PHASES[0])?;

    let wrong_phase = Tx::signed(
        &n.state,
        reporter,
        report(PHASES[1], 0, good_first.clone(), good_second.clone()),
    )?;
    let wrong_phase_id = wrong_phase.id()?;
    n.local_step(&keys, vec![wrong_phase])?;
    assert!(!n.state.receipts[&wrong_phase_id].accepted);

    let wrong_view = Tx::signed(
        &n.state,
        reporter,
        report(PHASES[0], 1, good_first.clone(), good_second.clone()),
    )?;
    let wrong_view_id = wrong_view.id()?;
    n.local_step(&keys, vec![wrong_view])?;
    assert!(!n.state.receipts[&wrong_view_id].accepted);

    let before = n.state.stakes[&accused].value;
    let ok = Tx::signed(
        &n.state,
        reporter,
        report(PHASES[0], 0, good_first.clone(), good_second.clone()),
    )?;
    let ok_id = ok.id()?;
    n.local_step(&keys, vec![ok])?;
    assert!(
        n.state.receipts[&ok_id].accepted,
        "{}",
        n.state.receipts[&ok_id].result
    );
    let penalty = before / 20;
    assert_eq!(n.state.stakes[&accused].value, before - penalty);
    assert_eq!(n.state.supply()? + n.state.burned, n.genesis.supply()?);

    let again = Tx::signed(
        &n.state,
        reporter,
        report(PHASES[0], 0, good_first, good_second),
    )?;
    let again_id = again.id()?;
    n.local_step(&keys, vec![again])?;
    assert!(!n.state.receipts[&again_id].accepted);
    Ok(())
}

#[test]
fn slash_during_unbonding() -> anyhow::Result<()> {
    use dezon::hotstuff::{endorse, PHASES};
    let (g, keys) = local_fixture("local")?;
    let mut n = Node::new(g)?;
    let accused = public_key(&keys[0])?;
    n.local_step(
        &keys,
        vec![Tx::signed(
            &n.state,
            &keys[5],
            Op::Deposit {
                amount: (10 * UNIT).to_string(),
            },
        )?],
    )?;
    while n.state.sequence < 10 {
        n.local_step(&keys, vec![])?;
    }
    n.local_step(&keys, vec![Tx::signed(&n.state, &keys[0], Op::Withdraw)?])?;
    assert!(n.state.stakes[&accused].exit.is_some());
    let left = n.prepare(vec![], 0)?;
    let right = n.prepare(
        vec![Tx::signed(
            &n.state,
            &keys[1],
            Op::Transfer {
                to: public_key(&keys[2])?,
                amount: "1".into(),
            },
        )?],
        0,
    )?;
    let before = n.state.stakes[&accused].value;
    let tx = Tx::signed(
        &n.state,
        &keys[6],
        Op::ReportMisbehavior {
            validator: accused.clone(),
            phase: PHASES[0].into(),
            view: 0,
            first: Box::new(evidence_header(&left.header)),
            first_signature: endorse(&keys[0], &left.header, 0, PHASES[0])?,
            second: Box::new(evidence_header(&right.header)),
            second_signature: endorse(&keys[0], &right.header, 0, PHASES[0])?,
        },
    )?;
    let id = tx.id()?;
    n.local_step(&keys, vec![tx])?;
    assert!(
        n.state.receipts[&id].accepted,
        "{}",
        n.state.receipts[&id].result
    );
    assert_eq!(n.state.stakes[&accused].value, before - before / 20);
    assert_eq!(n.state.supply()? + n.state.burned, n.genesis.supply()?);
    Ok(())
}
