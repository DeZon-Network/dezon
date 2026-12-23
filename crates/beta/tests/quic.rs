//! Exercise real UDP transports and loopback RPC with fresh, disposable identities.
use anyhow::{ensure, Context, Result};
use dezon_beta::peers::call;
use serde_json::{json, Value};
use std::{
    fs,
    net::{TcpListener, UdpSocket},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use tokio::time::sleep;
const BIN: &str = env!("CARGO_BIN_EXE_dezon-beta");

struct Lab {
    dir: tempfile::TempDir,
    tcp: Vec<u16>,
    udp: Vec<u16>,
    keys: Vec<String>,
    peers: Vec<String>,
    nodes: Vec<Option<Child>>,
}
impl Drop for Lab {
    fn drop(&mut self) {
        for i in 0..self.nodes.len() {
            self.stop(i);
        }
    }
}
impl Lab {
    fn new() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("core");
        ensure!(
            Command::new(BIN)
                .arg("init")
                .arg(&path)
                .args(["--quic", "--network", "dezon-testnet-1"])
                .stdout(Stdio::null())
                .status()?
                .success(),
            "init"
        );
        let g: Value = serde_json::from_slice(&fs::read(path.join("genesis.json"))?)?;
        let keys: Vec<String> = serde_json::from_slice(&fs::read(path.join("public.json"))?)?;
        let peers = keys
            .iter()
            .map(|pk| g["transport"][pk].as_str().unwrap().to_string())
            .collect();
        let tcp = (0..7)
            .map(|_| TcpListener::bind("127.0.0.1:0"))
            .collect::<std::io::Result<Vec<_>>>()?;
        let udp = (0..7)
            .map(|_| UdpSocket::bind("127.0.0.1:0"))
            .collect::<std::io::Result<Vec<_>>>()?;
        Ok(Self {
            dir,
            keys,
            peers,
            tcp: tcp.iter().map(|s| s.local_addr().unwrap().port()).collect(),
            udp: udp.iter().map(|s| s.local_addr().unwrap().port()).collect(),
            nodes: (0..7).map(|_| None).collect(),
        })
    }
    fn path(&self) -> PathBuf {
        self.dir.path().join("core")
    }
    fn stop(&mut self, i: usize) {
        if let Some(mut c) = self.nodes[i].take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
    fn start(&mut self, i: usize, seed: usize) -> Result<()> {
        let mut cmd = Command::new(BIN);
        if i == 6 {
            let path = self.dir.path().join("observer");
            if !path.exists() {
                fs::create_dir(&path)?;
                fs::copy(self.path().join("genesis.json"), path.join("genesis.json"))?;
            }
            cmd.arg("observe").arg(path);
        } else {
            cmd.arg("serve").arg(self.path()).arg(i.to_string());
        }
        cmd.arg(self.tcp[i].to_string())
            .arg("--quic-bind")
            .arg(format!("127.0.0.1:{}", self.udp[i]))
            .arg("--seed")
            .arg(format!("{}@127.0.0.1:{}", self.peers[seed], self.udp[seed]));
        self.nodes[i] = Some(cmd.spawn()?);
        Ok(())
    }
    fn url(&self, i: usize) -> String {
        format!("http://127.0.0.1:{}", self.tcp[i])
    }
    async fn wait(&self, i: usize, height: u64, connections: u64) -> Result<Value> {
        let start = Instant::now();
        loop {
            let v = call(&self.url(i), "core_getConsensus", &json!({}))
                .await
                .unwrap_or_default();
            if v["sequence"].as_u64().is_some_and(|s| s >= height)
                && v["connected"].as_u64().is_some_and(|s| s >= connections)
            {
                return Ok(v);
            }
            ensure!(start.elapsed().as_secs() < 60, "peer {i} stalled at {v}");
            sleep(Duration::from_millis(200)).await;
        }
    }
    fn send(&self, via: usize, signer: usize, op: Value) -> Result<String> {
        let r = Command::new(BIN)
            .arg("wallet")
            .arg(self.path())
            .arg(self.url(via))
            .arg(signer.to_string())
            .arg(op.to_string())
            .output()?;
        ensure!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
        Ok(serde_json::from_slice::<Value>(&r.stdout)?["id"]
            .as_str()
            .context("missing admission")?
            .into())
    }
}
#[tokio::test]
async fn bootstrap_loss_and_observer_recovery() -> Result<()> {
    let mut lab = Lab::new()?;
    for i in 0..5 {
        lab.start(i, usize::from(i == 0))?;
    }
    for i in 0..5 {
        lab.wait(i, 1, 4).await?;
    }
    lab.stop(0);
    let transfer = lab.send(1, 6, json!({"Transfer":{"to":lab.keys[5],"amount":"1"}}))?;
    let live = lab.wait(2, 3, 3).await?;
    assert_eq!(live["transport"], "quic-v1");
    assert_eq!(
        call(&lab.url(2), "core_getReceipt", &json!({"id":transfer})).await?["accepted"],
        true
    );
    lab.start(0, 1)?;
    lab.wait(0, 3, 4).await?;
    lab.start(6, 1)?;
    let reader = lab.wait(6, 3, 2).await?;
    assert_eq!(reader["role"], "observer");
    assert!(call(&lab.url(6), "core_sendTransaction", &json!({}))
        .await
        .is_err());
    lab.stop(6);
    lab.wait(2, 10, 4).await?;
    lab.start(6, 2)?;
    let after = lab.wait(6, 10, 2).await?;
    assert_eq!(reader["peer_id"], after["peer_id"]);
    let get = |i| lab.url(i);
    let args = json!({"sequence":10});
    assert_eq!(
        call(&get(6), "core_getCheckpoint", &args).await?["header"],
        call(&get(1), "core_getCheckpoint", &args).await?["header"]
    );
    Ok(())
}

#[tokio::test]
async fn standby_joins_only_after_finalized_boundary() -> Result<()> {
    let mut lab = Lab::new()?;
    for i in 0..6 {
        lab.start(i, usize::from(i == 0))?;
    }
    let standby = lab.wait(5, 1, 5).await?;
    assert_eq!(standby["role"], "standby");
    let deposit = lab.send(2, 5, json!({"Deposit":{"amount":"1000000000000000000"}}))?;
    lab.wait(0, 3, 5).await?;
    assert_eq!(
        call(&lab.url(0), "core_getReceipt", &json!({"id":deposit})).await?["accepted"],
        true
    );
    let exit = lab.send(3, 0, json!("Withdraw"))?;
    lab.wait(5, 6, 5).await?;
    assert_eq!(
        call(&lab.url(5), "core_getReceipt", &json!({"id":exit})).await?["accepted"],
        true
    );
    let active = lab.wait(5, 11, 5).await?;
    assert_eq!(active["role"], "validator");
    let retired = lab.wait(0, 11, 5).await?;
    assert_eq!(retired["role"], "standby");
    for (height, excluded) in [(10, 5), (11, 0)] {
        let cp = call(
            &lab.url(5),
            "core_getCheckpoint",
            &json!({"sequence":height}),
        )
        .await?;
        for phase in cp["finality"]["votes"].as_array().unwrap() {
            assert!(phase.get(&lab.keys[excluded]).is_none());
        }
    }
    // With another member down the new seat is required to form a quorum.
    lab.stop(1);
    let seq = active["sequence"].as_u64().unwrap() + 2;
    lab.wait(5, seq, 3).await?;
    let cp = call(&lab.url(5), "core_getCheckpoint", &json!({"sequence":seq})).await?;
    assert!(cp["finality"]["votes"][2].get(&lab.keys[5]).is_some());
    Ok(())
}

#[test]
fn managed_genesis_rejects_unregistered_deposit() -> Result<()> {
    use dezon_beta::{
        consensus::Node,
        ledger::{Genesis, Op, Tx, UNIT},
    };
    let lab = Lab::new()?;
    let mut g: Genesis = serde_json::from_slice(&fs::read(lab.path().join("genesis.json"))?)?;
    g.transport.remove(&lab.keys[6]);
    let n = Node::new(g)?;
    let mut sk = [0; 32];
    hex::decode_to_slice(fs::read_to_string(lab.path().join("6.key"))?, &mut sk)?;
    let tx = Tx::signed(
        &n.state,
        &sk,
        Op::Deposit {
            amount: UNIT.to_string(),
        },
    )?;
    let id = tx.id()?;
    let staged = n.evaluate(&n.prepare(vec![tx], 0)?)?;
    assert!(!staged.receipts[&id].accepted);
    assert_eq!(staged.receipts[&id].fee, "0");
    assert_eq!(staged.supply()?, n.genesis.supply()?);
    Ok(())
}

#[tokio::test]
async fn wrong_peer_pin_and_foreign_observer_cannot_sync() -> Result<()> {
    let mut lab = Lab::new()?;
    for i in 0..5 {
        lab.start(i, usize::from(i == 0))?;
    }
    lab.wait(0, 1, 4).await?;
    let observer = lab.dir.path().join("observer");
    fs::create_dir(&observer)?;
    let mut genesis: Value = serde_json::from_slice(&fs::read(lab.path().join("genesis.json"))?)?;
    genesis["network"] = "dezon-rehearsal-1".into();
    fs::write(observer.join("genesis.json"), serde_json::to_vec(&genesis)?)?;
    lab.start(6, 0)?;
    lab.wait(6, 0, 0).await?;
    sleep(Duration::from_secs(4)).await;
    assert_eq!(
        call(&lab.url(6), "core_getNetwork", &json!({})).await?["sequence"],
        0
    );
    lab.stop(6);
    // Pin v1's identity while dialing v0's endpoint. Use a fresh observer store.
    fs::rename(&observer, lab.dir.path().join("foreign"))?;
    lab.udp[1] = lab.udp[0];
    lab.start(6, 1)?;
    lab.wait(6, 0, 0).await?;
    sleep(Duration::from_secs(4)).await;
    let status = call(&lab.url(6), "core_getConsensus", &json!({})).await?;
    assert_eq!(status["sequence"], 0);
    assert_eq!(status["connected"], 0);
    Ok(())
}
