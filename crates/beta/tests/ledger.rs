use dezon_beta::{consensus::*, ledger::*};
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
    assert_eq!(n.state.supply()?, n.genesis.supply()?);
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
                amount: UNIT.to_string(),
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
    s.advance(1019, &holder)?;
    assert!(s.stakes.contains_key(&holder));
    s.advance(1020, &holder)?;
    assert!(!s.stakes.contains_key(&holder));
    assert_eq!(s.supply()?, n.genesis.supply()?);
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
    assert_eq!(node.state.supply()?, node.genesis.supply()?);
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
