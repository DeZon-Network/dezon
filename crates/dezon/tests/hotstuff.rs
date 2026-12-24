use anyhow::Result;
use dezon::{consensus::*, hotstuff::*, ledger::*};
use dezon_protocol::{pos, Secret};
fn fixture() -> Result<(Node, Vec<Secret>)> {
    let (mut g, keys) = local_fixture("dezon-testnet-1")?;
    g.hotstuff = true;
    Ok((Node::new(g)?, keys))
}
fn certified(n: &Node, keys: &[Secret], txs: Vec<Tx>) -> Result<Checkpoint> {
    let mut cp = n.prepare(txs, 0)?;
    let committee = n.committee()?;
    for sk in keys {
        if !committee.contains_key(&pos::public_key(sk)?) {
            continue;
        }
        if pos::public_key(sk)? == cp.header.proposer {
            cp.proposal = endorse(sk, &cp.header, 0, PROPOSE)?;
        }
        let qc = cp.finality.get_or_insert_with(Ballot::default);
        for (i, p) in PHASES.iter().enumerate() {
            qc.votes[i].insert(pos::public_key(sk)?, endorse(sk, &cp.header, 0, p)?);
        }
    }
    Ok(cp)
}
#[test]
fn only_complete_bound_decisions_apply_once() -> Result<()> {
    let (mut n, k) = fixture()?;
    let tx = Tx::signed(
        &n.state,
        &k[0],
        Op::Transfer {
            to: pos::public_key(&k[1])?,
            amount: UNIT.to_string(),
        },
    )?;
    let id = tx.id()?;
    let conflict = Tx::signed(
        &n.state,
        &k[0],
        Op::Transfer {
            to: pos::public_key(&k[1])?,
            amount: "1".into(),
        },
    )?;
    let cp = certified(&n, &k, vec![tx, conflict])?;
    for i in 0..12 {
        let mut c = cp.clone();
        let q = c.finality.as_mut().unwrap();
        match i {
            0 => q.votes[2].clear(),
            1 => q.votes[1] = q.votes[0].clone(),
            2 => q.view += 1,
            3 => c.header.domain.genesis.clear(),
            4 => c.header.sequence += 1,
            5 => c.header.committee_root.clear(),
            6 => {
                q.votes[2].pop_first();
                q.votes[2].pop_first();
            }
            7 => c.header.domain.network.clear(),
            8 => q.votes[0].values_mut().next().unwrap().clear(),
            9 => {
                let (_, signature) = q.votes[2].pop_first().unwrap();
                q.votes[2].insert(pos::public_key(&k[6])?, signature);
            }
            10 => c.header.domain.version += 1,
            _ => c.transactions.clear(),
        }
        assert!(n.commit(c, None).is_err());
    }
    n.commit(cp.clone(), None)?;
    assert!(n.commit(cp, None).is_err());
    assert!(n.state.receipts.contains_key(&id));
    assert_eq!(n.state.receipts.len(), 2);
    assert_eq!(n.state.receipts.values().filter(|r| r.accepted).count(), 1);
    assert_eq!(
        n.state.receipts.values().find(|r| !r.accepted).unwrap().fee,
        "0"
    );
    assert_eq!(n.state.supply()?, n.genesis.supply()?);
    Ok(())
}

fn cycle(n: &Node, keys: &[Secret], js: &mut [Journal], live: &[usize]) -> Result<Vec<Checkpoint>> {
    let states = live
        .iter()
        .filter_map(|&i| js[i].snapshot.clone())
        .collect::<Vec<_>>();
    let mut out = vec![];
    for &i in live {
        if let Some(cp) = js[i].advance(n, &keys[i], &states, vec![], true)? {
            out.push(cp);
        }
    }
    Ok(out)
}

#[test]
fn rotating_leader_preserves_locked_value() -> Result<()> {
    let (n, k) = fixture()?;
    let mut js = k[..5]
        .iter()
        .map(|sk| Journal::new(&n, sk))
        .collect::<Result<Vec<_>>>()?;
    let all = [0, 1, 2, 3, 4];
    let schedule = (0..5)
        .map(|v| leader(&n.committee()?, &n.previous()?, 1, v))
        .collect::<Result<std::collections::BTreeSet<_>>>()?;
    assert_eq!(schedule.len(), 5);
    let first = n.prepare(vec![], 0)?.header;
    let survivors = all
        .into_iter()
        .filter(|&i| pos::public_key(&k[i]).unwrap() != first.proposer)
        .collect::<Vec<_>>();
    for _ in 0..5 {
        assert!(cycle(&n, &k, &mut js, &survivors[..3])?.is_empty());
    }
    for _ in 0..12 {
        cycle(&n, &k, &mut js, &all)?;
        if js.iter().all(Journal::locked) {
            break;
        }
    }
    assert!(js.iter().all(Journal::locked));
    for &i in &survivors {
        js[i].timeout(&n, &k[i], 1)?;
    }
    for _ in 0..12 {
        let decisions = cycle(&n, &k, &mut js, &survivors)?;
        if let Some(cp) = decisions.first() {
            assert_eq!(cp.header, first);
            assert_eq!(cp.finality.as_ref().unwrap().view, 1);
            verify_decision(cp, &n.committee()?)?;
            return Ok(());
        }
    }
    anyhow::bail!("no decision")
}

#[test]
fn crash_replay_and_missing_journal() -> Result<()> {
    let (mut n, k) = fixture()?;
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("0.chain");
    let mut js = k[..5]
        .iter()
        .map(|sk| Journal::new(&n, sk))
        .collect::<Result<Vec<_>>>()?;
    js[0].install(&path, &k[0])?;
    let old = std::fs::read(path.with_extension("hs"))?;
    let mut phases = std::collections::BTreeSet::new();
    let mut delivered = None;
    for _ in 0..6 {
        let decisions = cycle(&n, &k, &mut js, &[0, 1, 2, 3, 4])?;
        js[0].save(&path, &k[0])?;
        let expected = dezon_protocol::hash(&js[0])?;
        js[0] = Journal::load(&path, &n, &k[0])?;
        assert_eq!(expected, dezon_protocol::hash(&js[0])?);
        phases.insert(js[0].status(&n, "")?["phase"].as_str().unwrap().to_string());
        if let Some(cp) = decisions.first() {
            delivered = Some(cp.clone());
            break;
        }
    }
    assert!(PHASES.iter().all(|phase| phases.contains(*phase)));
    assert!(js[0].locked());
    js[0].timeout(&n, &k[0], 1)?;
    js[0].save(&path, &k[0])?;
    let mut recovered = Journal::load(&path, &n, &k[0])?;
    assert!(recovered.timeout(&n, &k[0], 0).is_err());
    // Only the first peer sees the decision. Deliver its proof after timeout.
    let mut peer = Node::new(n.genesis.clone())?;
    peer.commit(delivered.expect("missing decision"), None)?;
    let cp = peer.history[0].clone();
    n.commit(cp.clone(), Some(&path))?;
    assert!(n.commit(cp, Some(&path)).is_err());
    assert_eq!(peer.previous()?, n.previous()?);
    assert_eq!(
        Node::open(n.genesis.clone(), &path)?.previous()?,
        n.previous()?
    );
    std::fs::write(path.with_extension("hs"), old)?;
    assert!(Journal::load(&path, &n, &k[0]).is_err());
    std::fs::remove_file(path.with_extension("hs"))?;
    assert!(Journal::load(&path, &n, &k[0]).is_err());
    Ok(())
}

#[test]
fn committee_handoffs_and_scoped_proofs() -> Result<()> {
    use dezon::frames::FrameProof;
    use dezon_protocol::{
        hash,
        packet::{Packet, Reading, Sample},
        Signed,
    };
    use serde_json::json;
    let (mut n, k) = fixture()?;
    let mut anchor = Anchor::from_node(&n)?;
    let mut packets = vec![];
    let mut colonies = vec![];
    let private_key = dezon_protocol::generate();
    for height in 1..=21 {
        let mut txs = vec![];
        if height == 1 || height == 11 {
            let j = if height == 1 { 5 } else { 6 };
            txs.push(Tx::signed(
                &n.state,
                &k[j],
                Op::Deposit {
                    amount: UNIT.to_string(),
                },
            )?);
        }
        if height == 2 || height == 12 {
            txs.push(Tx::signed(
                &n.state,
                &k[if height == 2 { 0 } else { 1 }],
                Op::Withdraw,
            )?);
        }
        if height == 3 {
            txs.push(Tx::signed(
                &n.state,
                &k[7],
                Op::RegisterWorker {
                    amount: UNIT.to_string(),
                },
            )?);
            for (i, mode) in ["private", "public", "published"].iter().enumerate() {
                let pk = pos::public_key(&k[i])?;
                let op = serde_json::from_value(
                    json!({"RegisterColony":{"mode":mode,"salt":format!("{i:064x}"),"payer":pk,"cap":UNIT.to_string(),
          "first":{"id":"north","owner":pk,"operator":pk}}}),
                )?;
                let tx = Tx::signed(&n.state, &k[i], op)?;
                colonies.push(tx.id()?);
                txs.push(tx);
            }
        }
        if height == 11 || height == 21 {
            for (i, id) in colonies.iter().enumerate() {
                let cid = n.state.receipts[id].result.clone();
                let policy = n.state.registry.entries[&cid].policy("north")?;
                let reading = Signed::new(
                    &k[i],
                    "reading/v1",
                    Reading {
                        domain: n.state.domain.clone(),
                        colony: cid.clone(),
                        hive: "north".into(),
                        version: 1,
                        sequence: height,
                        timestamp: 2000 + height,
                        topic: "humidity".into(),
                        sample: Sample::Number(42.),
                    },
                )?;
                let packet = Packet::pack(
                    &policy,
                    &k[i],
                    height,
                    vec![reading],
                    1,
                    (i == 0).then_some((&private_key, [height as u8; 12])),
                )?
                .header;
                packets.push((cid.clone(), hash(&packet)?));
                let mut tx = Tx::signed(
                    &n.state,
                    &k[7],
                    Op::SubmitBatch {
                        colony: cid,
                        packets: vec![packet],
                        leases: vec![None],
                    },
                )?;
                tx.body.nonce = n.state.nonce(&pos::public_key(&k[7])?) + i as u64;
                tx.signatures.clear();
                tx.cosign(&k[7])?;
                txs.push(tx);
            }
        }
        let cp = certified(&n, &k, txs)?;
        let old = n.committee()?;
        n.commit(cp.clone(), None)?;
        if height % 10 == 0 {
            assert_ne!(old, n.committee()?);
            assert!(anchor
                .advance(&cp.header, &cp.proposal, cp.finality.as_ref().unwrap(), old)
                .is_err());
        }
        anchor.advance(
            &cp.header,
            &cp.proposal,
            cp.finality.as_ref().unwrap(),
            n.committee()?,
        )?;
    }
    assert_eq!(anchor.previous, n.previous()?);
    for (cid, id) in packets {
        let proof = FrameProof::build(&n.state, &id)?;
        proof.verify(&id, &cid, &anchor.registry_root)?;
        assert!(proof.verify(&id, "wrong", &anchor.registry_root).is_err());
    }
    Ok(())
}

// Deterministic message delivery harness. Timings here are not network benchmarks.
#[test]
fn each_seat_can_fail_during_each_phase() -> Result<()> {
    let (n, k) = fixture()?;
    let c = n.committee()?;
    let all = [0, 1, 2, 3, 4];
    let base = k[..5]
        .iter()
        .map(|sk| Journal::new(&n, sk))
        .collect::<Result<Vec<_>>>()?;
    for v in 0..5 {
        let id = leader(&c, &n.previous()?, 1, v)?;
        let live = all
            .into_iter()
            .filter(|&i| pos::public_key(&k[i]).unwrap() != id)
            .collect::<Vec<_>>();
        let mut initial = base.clone();
        if v != 0 {
            for i in all {
                initial[i].timeout(&n, &k[i], v)?;
            }
        }
        // Losing the leader after prepare, pre-commit or commit votes have
        // appeared must never let a stale view certify a competing proposal.
        for phase in PHASES {
            let mut js = initial.clone();
            for _ in 0..8 {
                cycle(&n, &k, &mut js, &all)?;
                if js
                    .iter()
                    .all(|j| j.status(&n, "").unwrap()["phase"] == phase)
                {
                    break;
                }
            }
            assert!(js
                .iter()
                .all(|j| j.status(&n, "").unwrap()["phase"] == phase));
            // A new weighted permutation can start with the previous cycle's last seat.
            let mut target = v + 1;
            if leader(&c, &n.previous()?, 1, target)? == id {
                for &i in &live {
                    js[i].timeout(&n, &k[i], target)?;
                }
                assert!(cycle(&n, &k, &mut js, &live)?.is_empty());
                target += 1;
            }
            for &i in &live[..2] {
                js[i].timeout(&n, &k[i], target)?;
            }
            let mut ok = false;
            for _ in 0..12 {
                let ds = cycle(&n, &k, &mut js, &live)?;
                if let Some(cp) = ds.first() {
                    verify_decision(cp, &c)?;
                    assert_eq!(cp.finality.as_ref().unwrap().view, target);
                    if phase != PHASES[0] {
                        assert_eq!(cp.header.round, v);
                    }
                    ok = true;
                    break;
                }
            }
            assert!(ok, "stalled view {v} in {phase}");
        }
        let missing = (0..5)
            .find(|&i| pos::public_key(&k[i]).unwrap() == id)
            .unwrap();
        let mut js = base.clone();
        let view = (v + 1) % 5;
        if view > 0 {
            for &i in &live {
                js[i].timeout(&n, &k[i], view)?;
            }
        }
        let mut ok = false;
        for _ in 0..10 {
            if let Some(cp) = cycle(&n, &k, &mut js, &live)?.first() {
                verify_decision(cp, &c)?;
                assert!(!cp.finality.as_ref().unwrap().votes[2]
                    .contains_key(&pos::public_key(&k[missing])?));
                ok = true;
                break;
            }
        }
        assert!(ok);
    }
    Ok(())
}

#[test]
fn hundred_heights_per_profile() -> Result<()> {
    for network in ["dezon-testnet-1", "dezon-rehearsal-1"] {
        let (mut g, k) = local_fixture(network)?;
        g.hotstuff = true;
        let mut nodes = (0..5)
            .map(|_| Node::new(g.clone()))
            .collect::<Result<Vec<_>>>()?;
        for h in 1..=100 {
            let mut js = (0..5)
                .map(|i| Journal::new(&nodes[i], &k[i]))
                .collect::<Result<Vec<_>>>()?;
            let txs = if h % 10 == 0 {
                Vec::new()
            } else {
                let origin = (h % 5) as usize;
                vec![Tx::signed(
                    &nodes[origin].state,
                    &k[origin],
                    Op::Transfer {
                        to: pos::public_key(&k[6])?,
                        amount: "1".into(),
                    },
                )?]
            };
            let mut final_cp = None;
            for _ in 0..10 {
                let snapshots = js
                    .iter()
                    .filter_map(|j| j.snapshot.clone())
                    .collect::<Vec<_>>();
                for i in 0..5 {
                    let d = js[i].advance(&nodes[i], &k[i], &snapshots, txs.clone(), true)?;
                    if d.is_some() {
                        final_cp = d;
                        break;
                    }
                }
                if final_cp.is_some() {
                    break;
                }
            }
            let cp = final_cp.expect("missing decision");
            for n in &mut nodes {
                n.commit(cp.clone(), None)?;
                assert_eq!(n.state.sequence, h);
                assert_eq!(n.state.root()?, cp.header.state_root);
                assert_eq!(n.state.supply()?, g.supply()?);
            }
        }
        assert_eq!(
            nodes[0].state.balance(&pos::public_key(&k[6])?),
            100 * UNIT + 90
        );
    }
    Ok(())
}

#[test]
fn equivocating_leader_cannot_collect_two_quorums() -> Result<()> {
    let (n, k) = fixture()?;
    let mut js = k[..5]
        .iter()
        .map(|sk| Journal::new(&n, sk))
        .collect::<Result<Vec<_>>>()?;
    let author = n.prepare(vec![], 0)?.header.proposer;
    let bad = (0..5)
        .find(|&i| pos::public_key(&k[i]).unwrap() == author)
        .unwrap();
    let honest = (0..5).filter(|&i| i != bad).collect::<Vec<_>>();
    let reports = js
        .iter()
        .filter_map(|j| j.snapshot.clone())
        .collect::<Vec<_>>();
    let tx = Tx::signed(
        &n.state,
        &k[5],
        Op::Transfer {
            to: pos::public_key(&k[6])?,
            amount: "1".into(),
        },
    )?;
    let mut fork = js[bad].clone();
    fork.advance(&n, &k[bad], &reports, vec![tx], true)?;
    js[bad].advance(&n, &k[bad], &reports, vec![], true)?;
    let left = js[bad].snapshot.clone().unwrap();
    let right = fork.snapshot.unwrap();
    for (i, &seat) in honest.iter().enumerate() {
        let msg = if i < 2 { &left } else { &right };
        js[seat].advance(&n, &k[seat], std::slice::from_ref(msg), vec![], true)?;
    }
    for _ in 0..3 {
        let mut states = js
            .iter()
            .filter_map(|j| j.snapshot.clone())
            .collect::<Vec<_>>();
        states.extend([right.clone(), right.clone(), left.clone()]);
        for &seat in &honest {
            assert!(js[seat]
                .advance(&n, &k[seat], &states, vec![], true)?
                .is_none());
            assert_eq!(js[seat].status(&n, "")?["votes"], 3);
        }
    }
    for &seat in &honest {
        js[seat].timeout(&n, &k[seat], 1)?;
    }
    for _ in 0..10 {
        if let Some(cp) = cycle(&n, &k, &mut js, &honest)?.first() {
            verify_decision(cp, &n.committee()?)?;
            return Ok(());
        }
    }
    anyhow::bail!("honest quorum failed to recover")
}

#[test]
fn protocol_is_pinned_before_voting_or_replay() -> Result<()> {
    let (n, k) = fixture()?;
    let mut old = n.genesis.clone();
    old.hotstuff = false;
    let mut legacy = Node::new(old)?;
    let mut hs = Node::new(n.genesis.clone())?;
    assert_ne!(legacy.state.domain, hs.state.domain);
    let mut cp = legacy.prepare(vec![], 0)?;
    cp.certify(&k[..5])?;
    legacy.commit(cp.clone(), None)?;
    assert!(hs.commit(cp, None).is_err());
    let mut cp = certified(&hs, &k, vec![])?;
    let mut other = Node::new(hs.genesis.clone())?;
    hs.commit(cp.clone(), None)?;
    for phase in &mut cp.finality.as_mut().unwrap().votes {
        phase.pop_first();
    }
    other.commit(cp, None)?;
    assert_eq!(hs.previous()?, other.previous()?);
    let tmp = tempfile::tempdir()?;
    let mut r = dezon::peers::Replica {
        node: other,
        path: tmp.path().join("0.chain"),
        key: k[0],
        pending: Map::new(),
    };
    for method in [
        "peer_propose",
        "peer_prevote",
        "peer_precommit",
        "peer_commit",
    ] {
        assert!(r
            .handle(method, &serde_json::json!({}))
            .unwrap_err()
            .to_string()
            .contains("disabled"));
    }
    Ok(())
}

#[test]
fn second_timeout_keeps_highest_learned_certificate() -> Result<()> {
    let (n, k) = fixture()?;
    let mut js = k[..5]
        .iter()
        .map(|sk| Journal::new(&n, sk))
        .collect::<Result<Vec<_>>>()?;
    let next = leader(&n.committee()?, &n.previous()?, 1, 1)?;
    let late = (0..5)
        .find(|&i| pos::public_key(&k[i]).unwrap() != next)
        .unwrap();
    let mut laggard = js[late].clone();
    for _ in 0..3 {
        cycle(&n, &k, &mut js, &[0, 1, 2, 3, 4])?;
    }
    js[late] = laggard.clone();
    for i in 0..5 {
        js[i].timeout(&n, &k[i], 1)?;
    }
    cycle(&n, &k, &mut js, &[0, 1, 2, 3, 4])?;
    let snapshots = js
        .iter()
        .filter_map(|j| j.snapshot.clone())
        .collect::<Vec<_>>();
    laggard.timeout(&n, &k[late], 1)?;
    laggard.advance(&n, &k[late], &snapshots, vec![], true)?;
    assert_eq!(laggard.status(&n, "")?["phase"], PHASES[0]);
    laggard.timeout(&n, &k[late], 2)?;
    let state = serde_json::to_value(&laggard.snapshot)?;
    assert_eq!(state["report"]["high"]["view"], 0);
    assert_eq!(state["carried"]["header"]["sequence"], 1);
    Ok(())
}
