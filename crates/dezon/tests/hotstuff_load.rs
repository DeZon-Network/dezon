//! Opt-in wall-clock trial using five real loopback RPC and peer listeners.
use anyhow::{ensure, Context, Result};
use dezon::{
    consensus::Node,
    hotstuff::Journal,
    ledger::*,
    mesh,
    peers::{call, Replica},
};
use dezon_protocol::{
    packet::{Packet, Reading, Sample},
    pos, Signed,
};
use serde_json::json;
use std::time::{Duration, Instant};
use tokio::{net::TcpListener, task::JoinSet, time::sleep};

async fn collect(node: &mut Node, url: &str) -> Result<()> {
    let head = call(url, "core_getNetwork", &json!({})).await?["sequence"]
        .as_u64()
        .context("missing head")?;
    while node.state.sequence < head {
        let v = call(
            url,
            "core_getCheckpoint",
            &json!({"sequence":node.state.sequence+1}),
        )
        .await?;
        node.commit(serde_json::from_value(v)?, None)?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "runs over 100 seconds and binds ten loopback ports"]
async fn sealed_packet_latency() -> Result<()> {
    packet_trial(false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "timed local QUIC workload"]
async fn quic_packet_latency() -> Result<()> {
    packet_trial(true).await
}

async fn packet_trial(use_quic: bool) -> Result<()> {
    use dezon::quic;
    let (mut g, keys) = local_fixture("dezon-testnet-1")?;
    g.hotstuff = true;
    let dir = tempfile::tempdir()?;
    let mut peers = Vec::new();
    let mut udp = vec![];
    if use_quic {
        for (i, sk) in keys.iter().take(5).enumerate() {
            let id = quic::create_identity(&dir.path().join(format!("{i}.p2p")))?;
            g.transport.insert(pos::public_key(sk)?, id.to_string());
            let sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
            peers.push(format!("{id}@{}", sock.local_addr()?));
            udp.push(sock);
        }
    }
    let mut observer = Node::new(g.clone())?;
    let mut ports = Vec::new();
    for _ in 0..10 {
        ports.push(TcpListener::bind("127.0.0.1:0").await?);
    }
    let endpoints = ports
        .iter()
        .map(|p| p.local_addr())
        .collect::<std::io::Result<Vec<_>>>()?;
    let urls = endpoints
        .iter()
        .map(|addr| format!("http://{addr}"))
        .collect::<Vec<_>>();
    ports.truncate(5);
    let addresses = udp
        .iter()
        .map(|s| s.local_addr())
        .collect::<std::io::Result<Vec<_>>>()?;
    drop(udp);
    let mut handles = JoinSet::new();
    for (i, socket) in ports.into_iter().enumerate() {
        let path = dir.path().join(format!("{i}.chain"));
        Journal::new(&observer, &keys[i])?.install(&path, &keys[i])?;
        let r = Replica {
            node: Node::open(g.clone(), &path)?,
            path,
            key: keys[i],
            pending: Map::new(),
        };
        if use_quic {
            let seeds = (0..5)
                .filter(|j| *j != i)
                .map(|j| peers[j].clone())
                .collect();
            let key = quic::identity(&dir.path().join(format!("{i}.p2p")))?;
            handles.spawn(quic::serve(r, key, socket, addresses[i], seeds));
            continue;
        }
        let peers = (0..5)
            .filter(|j| *j != i)
            .map(|j| urls[j + 5].clone())
            .collect();
        handles.spawn(mesh::serve(r, socket, endpoints[i + 5], peers));
    }
    sleep(Duration::from_millis(300)).await;
    let modes = ["private", "public", "published"];
    let mut registrations = vec![];
    for (i, mode) in modes.iter().enumerate() {
        let pk = pos::public_key(&keys[i])?;
        let op = serde_json::from_value(
            json!({"RegisterColony":{"mode":mode,"salt":format!("{i:064x}"),
            "payer":pk,"cap":UNIT.to_string(),"first":{"id":"north","owner":pk,"operator":pk}}}),
        )?;
        let tx = Tx::signed(&observer.state, &keys[i], op)?;
        call(&urls[i], "core_sendTransaction", &json!(tx)).await?;
        registrations.push(tx.id()?);
    }
    let setup = Instant::now();
    while observer.state.receipts.len() < 3 {
        ensure!(setup.elapsed().as_secs() < 30, "registration stalled");
        sleep(Duration::from_millis(250)).await;
        collect(&mut observer, &urls[0]).await?;
    }
    // The W signer and each submission endpoint must have installed the
    // registration decision before the timed workload can begin.
    for url in &urls[..5] {
        for registration in &registrations {
            let receipt = &observer.state.receipts[registration];
            ensure!(receipt.accepted, "registration rejected");
            let lookup = json!({"by":"colony_id","value":receipt.result});
            loop {
                if let Ok(doc) = call(url, "core_getColony", &lookup).await {
                    ensure!(doc["colony_id"] == receipt.result, "wrong Colony");
                    break;
                }
                ensure!(
                    setup.elapsed().as_secs() < 30,
                    "registration not synchronized"
                );
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
    let worker = Tx::signed(
        &observer.state,
        &keys[7],
        Op::RegisterWorker {
            amount: UNIT.to_string(),
        },
    )?;
    call(&urls[0], "core_sendTransaction", &json!(worker)).await?;
    while observer.state.sequence < 10
        || !observer
            .state
            .active_workers()
            .contains(&pos::public_key(&keys[7])?)
    {
        ensure!(setup.elapsed().as_secs() < 90, "worker activation stalled");
        sleep(Duration::from_millis(250)).await;
        collect(&mut observer, &urls[0]).await?;
    }
    let secret = dezon_protocol::generate();
    let mut pending = Vec::new();
    let mut samples = [vec![], vec![], vec![]];
    let start = Instant::now();
    for seq in 1..=140_u64 {
        if seq <= 100 {
            while !pending.is_empty() {
                collect(&mut observer, &urls[0]).await?;
                pending.retain(|(i, id, t): &(usize, String, Instant)| {
                    if let Some(r) = observer.state.receipts.get(id) {
                        assert!(r.accepted, "{}", r.result);
                        samples[*i].push(t.elapsed().as_millis());
                        false
                    } else {
                        true
                    }
                });
                if !pending.is_empty() {
                    sleep(Duration::from_millis(100)).await;
                }
            }
            collect(&mut observer, &urls[0]).await?;
            for i in 0..3 {
                let cid = observer.state.receipts[&registrations[i]].result.clone();
                let policy = observer.state.registry.entries[&cid].policy("north")?;
                let readings = (0..10)
                    .map(|j| {
                        Signed::new(
                            &keys[i],
                            "reading/v1",
                            Reading {
                                domain: g.domain()?,
                                colony: cid.clone(),
                                hive: "north".into(),
                                version: 1,
                                sequence: seq * 10 + j,
                                timestamp: seq * 1000 + j * 100,
                                topic: "humidity".into(),
                                sample: Sample::Number(42.),
                            },
                        )
                    })
                    .collect::<Result<Vec<_>>>()?;
                let packet = Packet::pack(
                    &policy,
                    &keys[i],
                    seq,
                    readings,
                    seq / 5,
                    (i == 0).then_some((&secret, [seq as u8; 12])),
                )?
                .header;
                let sealed = Instant::now();
                collect(&mut observer, &urls[0]).await?;
                let tx = Tx::signed(
                    &observer.state,
                    &keys[7],
                    Op::SubmitBatch {
                        colony: cid.clone(),
                        packets: vec![packet],
                        leases: vec![None],
                    },
                )?;
                call(&urls[0], "core_sendTransaction", &json!(tx)).await?;
                pending.push((i, tx.id()?, sealed));
                let wait = Instant::now();
                while !pending.is_empty() {
                    ensure!(wait.elapsed().as_secs() < 20, "batch finality stalled");
                    collect(&mut observer, &urls[0]).await?;
                    pending.retain(|(mode, id, t): &(usize, String, Instant)| {
                        if let Some(r) = observer.state.receipts.get(id) {
                            assert!(r.accepted, "{}", r.result);
                            samples[*mode].push(t.elapsed().as_millis());
                            false
                        } else {
                            true
                        }
                    });
                    if !pending.is_empty() {
                        sleep(Duration::from_millis(100)).await;
                    }
                }
                collect(&mut observer, &urls[0]).await?;
            }
        }
        ensure!(
            start.elapsed().as_secs() < 180,
            "packet workload exceeded 180s"
        );
        collect(&mut observer, &urls[0]).await?;
        pending.retain(|(i, id, t)| {
            if let Some(r) = observer.state.receipts.get(id) {
                assert!(r.accepted, "{}", r.result);
                samples[*i].push(t.elapsed().as_millis());
                false
            } else {
                true
            }
        });
        if pending.is_empty() && seq >= 100 {
            break;
        }
        if seq < 100 {
            sleep(Duration::from_secs(seq).saturating_sub(start.elapsed())).await;
        } else {
            if seq == 100 {
                println!(
                    "all_sealed_ms={} pending={}",
                    start.elapsed().as_millis(),
                    pending.len()
                );
            }
            sleep(Duration::from_secs(1)).await;
        }
    }
    handles.shutdown().await;
    ensure!(
        pending.is_empty(),
        "{} packets remain pending",
        pending.len()
    );
    for (i, s) in samples.iter_mut().enumerate() {
        s.sort_unstable();
        ensure!(s.len() == 100, "incomplete workload");
        println!(
            "{} sealed={} p95_ms={} max_ms={}",
            modes[i],
            s.len(),
            s[94],
            s[99]
        );
        ensure!(s[94] <= 30000, "packet finality too slow");
    }
    println!(
        "certified_height={} elapsed_ms={}",
        observer.state.sequence,
        start.elapsed().as_millis()
    );
    Ok(())
}
