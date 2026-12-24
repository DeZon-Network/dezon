use dezon::{consensus::Node, ledger::local_fixture, rpc};
use serde_json::json;
#[test]
fn rpc_contract() -> anyhow::Result<()> {
    let n = Node::new(local_fixture("local")?.0)?;
    let q = |m: &str| rpc::query(&n, m, &json!({}));
    assert_eq!(q("core_getNetwork")?["network"], "local");
    assert!(q("core_getBalance").is_err());
    assert!(q("mystery").is_err());
    Ok(())
}

#[test]
fn persisted_lock_survives_timeout_and_restart() -> anyhow::Result<()> {
    use dezon::{ledger::Map, peers::Replica};
    let (genesis, keys) = local_fixture("local")?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("1.chain");
    let start = || -> anyhow::Result<Replica> {
        Ok(Replica {
            node: Node::open(genesis.clone(), &path)?,
            path: path.clone(),
            key: keys[1],
            pending: Map::new(),
        })
    };
    let mut r = start()?;
    let mut proposal = r.node.prepare(vec![], 0)?;
    proposal.certify(&keys[..5])?;
    proposal.prevotes.clear();
    proposal.precommits.clear();
    r.handle("peer_prevote", &json!(proposal))?;
    drop(r);
    let mut r = start()?;
    assert_eq!(r.handle("peer_locked", &json!({}))?, json!(proposal));
    let mut conflict = r.node.prepare(vec![], 1)?;
    conflict.certify(&keys[..5])?;
    assert!(r.handle("peer_prevote", &json!(conflict)).is_err());
    proposal.certify(&keys[..5])?;
    r.handle("peer_commit", &json!(proposal))?;
    assert!(r.handle("peer_locked", &json!({}))?.is_null());
    Ok(())
}

#[test]
fn reject_legacy_and_incompatible_peers() -> anyhow::Result<()> {
    use dezon::peers::peer_domain;
    let (genesis, _) = local_fixture("local")?;
    let n = Node::new(genesis.clone())?;
    let mut net = rpc::query(&n, "core_getNetwork", &json!({}))?;
    assert_eq!(peer_domain(&net)?, genesis.domain()?);
    net["version"] = json!(2);
    assert!(peer_domain(&net).is_err());
    assert!(peer_domain(&json!({"height":50})).is_err());
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("legacy.chain");
    std::fs::write(&file, b"legacy data")?;
    assert!(Node::open(genesis, &file).is_err());
    assert_eq!(std::fs::read(file)?, b"legacy data");
    Ok(())
}

#[test]
fn registration_and_packet_replay_through_replica_handlers() -> anyhow::Result<()> {
    use dezon::{
        ledger::{Map, Tx, UNIT},
        peers::Replica,
    };
    use dezon_protocol::{
        packet::{Packet, Reading, Sample},
        pos, Signed,
    };
    for profile in ["dezon-testnet-1", "dezon-rehearsal-1"] {
        let (g, keys) = local_fixture(profile)?;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("worker.chain");
        let mut r = Replica {
            node: Node::open(g.clone(), &path)?,
            path: path.clone(),
            key: keys[4],
            pending: Map::new(),
        };
        let owner = pos::public_key(&keys[0])?;
        let op = serde_json::from_value(json!({"RegisterColony":{
            "mode":"published","salt":"ab".repeat(32),"payer":owner,"cap":UNIT.to_string(),
            "first":{"id":"north","owner":owner,"operator":owner}
        }}))?;
        let settle = |r: &mut Replica, tx: Tx| -> anyhow::Result<String> {
            let v = json!(tx);
            let id = r.handle("core_sendTransaction", &v)?["id"].clone();
            let pending = r.handle("peer_pending", &json!({}))?;
            let mut c = r.node.prepare(serde_json::from_value(pending)?, 0)?;
            c.certify(&keys[..5])?;
            r.handle("peer_commit", &json!(c))?;
            let receipt = r.handle("core_getReceipt", &json!({"id":id}))?;
            assert_eq!(receipt["accepted"], true);
            assert_eq!(r.handle("core_sendTransaction", &v)?["receipt"], receipt);
            Ok(receipt["result"].as_str().unwrap().into())
        };
        let tx = Tx::signed(&r.node.state, &keys[0], op)?;
        let cid = settle(&mut r, tx)?;
        let worker = Tx::signed(
            &r.node.state,
            &keys[7],
            dezon::ledger::Op::RegisterWorker {
                amount: UNIT.to_string(),
            },
        )?;
        settle(&mut r, worker)?;
        while r.node.state.sequence < 10 {
            let mut c = r.node.prepare(vec![], 0)?;
            c.certify(&keys[..5])?;
            r.handle("peer_commit", &json!(c))?;
        }
        let policy = serde_json::from_value(r.handle(
            "colony_getHive",
            &json!({"colony_id":cid,"hive_id":"north"}),
        )?)?;
        for sequence in 1..=2 {
            let reading = Signed::new(
                &keys[0],
                "reading/v1",
                Reading {
                    domain: g.domain()?,
                    colony: cid.clone(),
                    hive: "north".into(),
                    version: 1,
                    sequence,
                    timestamp: 2000 + sequence,
                    topic: "humidity".into(),
                    sample: Sample::Number(42.),
                },
            )?;
            let packet = Packet::pack(&policy, &keys[0], sequence, vec![reading], 1, None)?.header;
            let id = dezon_protocol::hash(&packet)?;
            let op = serde_json::from_value(json!({"SubmitBatch":{
                "colony":cid,"packets":[packet],"leases":[null]
            }}))?;
            let t = Tx::signed(&r.node.state, &keys[7], op)?;
            settle(&mut r, t)?;
            assert_eq!(
                r.handle("colony_getProof", &json!({"packet":id}))?["proof"]["packet"]["payload"],
                id
            );
        }
        let restored = Node::open(g, &path)?;
        assert_eq!(restored.state.root()?, r.node.state.root()?);
        assert_eq!(
            restored.state.registry.entries[&cid].graph.root(),
            r.node.state.registry.entries[&cid].graph.root()
        );
    }
    Ok(())
}
