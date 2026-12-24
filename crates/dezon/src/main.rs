//! Local operator. All listener sockets are intentionally loopback-only.
use anyhow::{ensure, Context, Result};
use clap::{Parser, Subcommand};
use dezon::{
    consensus::Node,
    ledger::*,
    peers::{call, peer_domain, step, sync, Replica},
    registry::*,
    rpc,
};
use dezon_protocol::{
    policy::{AccessMode, Action, Policy},
    pos, Secret,
};
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Generate isolated disposable identities and a manifest in a NEW directory.
    Init {
        dir: PathBuf,
        #[arg(long, default_value = "local")]
        network: String,
        #[arg(long)]
        hotstuff: bool,
        /// New managed HotStuff network with QUIC only.
        #[arg(long)]
        quic: bool,
    },
    /// Run a staked ingestion worker on the loopback interface.
    Worker {
        key: PathBuf,
        db: PathBuf,
        core: String,
        port: u16,
    },
    /// Run a validator on the loopback interface.
    Serve {
        dir: PathBuf,
        index: usize,
        port: u16,
        #[arg(long)]
        mesh_bind: Option<std::net::SocketAddr>,
        #[arg(long)]
        quic_bind: Option<std::net::SocketAddr>,
        #[arg(long = "seed")]
        seeds: Vec<String>,
        #[arg(long = "peer")]
        peers: Vec<String>,
    },
    /// Replay and serve certified history with a transport identity only.
    Observe {
        dir: PathBuf,
        port: u16,
        #[arg(long)]
        quic_bind: std::net::SocketAddr,
        #[arg(long = "seed", required = true)]
        seeds: Vec<String>,
    },
    /// Gather signed votes and submit the certificate to each replica.
    Step {
        #[arg(long, default_value_t = 0)]
        round: u64,
        #[arg(required = true)]
        peers: Vec<String>,
    },
    /// Repeatedly drive the local committee and retry interrupted rounds.
    Drive {
        #[arg(long, default_value_t = 5)]
        interval: u64,
        #[arg(required = true)]
        peers: Vec<String>,
    },
    Sync {
        from: String,
        to: String,
    },
    Call {
        url: String,
        method: String,
        #[arg(default_value = "{}")]
        params: String,
    },
    /// Register a Colony with a single initial Hive. The local signer owns, operates and pays.
    #[command(visible_alias = "submit-chain")]
    RegisterColony {
        dir: PathBuf,
        url: String,
        index: usize,
        #[arg(long, default_value="private", value_parser=["private","public","published"])]
        access: String,
        #[arg(long)]
        hive: String,
        /// Unique 32-byte hexadecimal salt. Reuse the same salt for retries.
        #[arg(long)]
        salt: String,
        /// Daily spending cap in base units.
        #[arg(long)]
        cap: String,
    },
    /// Sign a typed operation locally after checking the peer domain against the local manifest.
    Wallet {
        dir: PathBuf,
        url: String,
        index: usize,
        operation: String,
        #[arg(long, value_delimiter = ',')]
        cosign: Vec<usize>,
    },
    /// Issue a scoped off-chain grant using an owner key. Expiry is Unix seconds.
    Grant {
        key: PathBuf,
        policy: PathBuf,
        holder: String,
        action: String,
        expires: u64,
    },
    Demo,
}
fn secret(file: &Path) -> Result<Secret> {
    let mut k = [0; 32];
    hex::decode_to_slice(fs::read_to_string(file)?.trim(), &mut k)?;
    Ok(k)
}
fn key(dir: &Path, index: usize) -> Result<Secret> {
    secret(&dir.join(format!("{index}.key")))
}
fn genesis(dir: &Path) -> Result<Genesis> {
    let g: Genesis = serde_json::from_slice(&fs::read(dir.join("genesis.json"))?)?;
    ensure!(g.network != "dezon-mainnet-1", "no live launch");
    g.validate()?;
    Ok(g)
}
fn init(dir: &Path, network: &str, hotstuff: bool, quic: bool) -> Result<Value> {
    let (mut g, keys) = local_fixture(network)?;
    let hotstuff = hotstuff || quic;
    g.hotstuff = hotstuff;
    fs::create_dir(dir)?;
    if quic {
        for (i, k) in keys.iter().enumerate() {
            let peer = dezon::quic::create_identity(&dir.join(format!("{i}.p2p")))?;
            g.transport.insert(pos::public_key(k)?, peer.to_string());
        }
    }
    let node = Node::new(g.clone())?;
    let mut pubkeys = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        let mut opts = File::options();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(dir.join(format!("{i}.key")))?
            .write_all(hex::encode(k).as_bytes())?;
        if hotstuff {
            dezon::hotstuff::Journal::new(&node, k)?.install(&dir.join(format!("{i}.chain")), k)?;
        }
        pubkeys.push(pos::public_key(k)?);
    }
    fs::write(dir.join("genesis.json"), serde_json::to_vec_pretty(&g)?)?;
    fs::write(
        dir.join("public.json"),
        serde_json::to_vec_pretty(&pubkeys)?,
    )?;
    Ok(json!({"domain":g.domain()?,"keys":pubkeys}))
}
fn demo() -> Result<Value> {
    let (g, keys) = local_fixture("local")?;
    let mut n = Node::new(g)?;
    let k = pos::public_key(&keys[0])?;
    let mut txs = Vec::new();
    for (i, mode) in [
        AccessMode::Private,
        AccessMode::Public,
        AccessMode::Published,
    ]
    .into_iter()
    .enumerate()
    {
        let a = pos::public_key(&keys[i])?;
        let r = Registration {
            salt: format!("{i:064x}"),
            mode,
            payer: a.clone(),
            cap: UNIT.to_string(),
            first: HiveSpec {
                limits: None,
                id: "north".into(),
                owner: a.clone(),
                operator: a,
            },
        };
        txs.push(Tx::signed(&n.state, &keys[i], Op::RegisterColony(r))?);
    }
    n.local_step(&keys, txs)?;
    ensure!(n.state.registry.entries.len() == 3, "registration failed");
    let transfer = Tx::signed(
        &n.state,
        &keys[1],
        Op::Transfer {
            to: k,
            amount: UNIT.to_string(),
        },
    )?;
    n.local_step(&keys, vec![transfer])?;
    Ok(
        json!({"profile":"local","sequence":n.state.sequence,"root":n.state.root()?,"vertices":n.state.core.vertices.len(),"colonies":n.state.registry.entries.values().map(|c|(&c.id,c.mode)).collect::<Vec<_>>(),"supply":n.state.supply()?.to_string()}),
    )
}
async fn wallet(dir: &Path, url: &str, index: usize, op: Op, cosign: Vec<usize>) -> Result<Value> {
    let domain = genesis(dir)?.domain()?;
    let net = call(url, "core_getNetwork", &json!({})).await?;
    ensure!(peer_domain(&net)? == domain, "wrong network");
    let sk = key(dir, index)?;
    let signer = pos::public_key(&sk)?;
    if let Op::RegisterColony(reg) = &op {
        eprintln!(
            "{}",
            match reg.mode {
                AccessMode::Private => "PRIVATE: restricted reading and publishing",
                AccessMode::Public => "PUBLIC: open reading and signed publishing by anyone",
                AccessMode::Published => "PUBLISHED: open reading and restricted publishing",
            }
        );
    }
    let account = if matches!(op, Op::MultisigTransfer { .. }) {
        "treasury"
    } else {
        &signer
    };
    let info = call(url, "core_getBalance", &json!({"key":account})).await?;
    let body = Body {
        domain,
        signer,
        nonce: op.nonce(info["nonce"].as_u64().context("invalid nonce")?),
        expiry: net["sequence"]
            .as_u64()
            .context("height")?
            .checked_add(100)
            .context("expiry overflow")?,
        max_fee: op.fee().to_string(),
        op,
    };
    let mut tx = Tx {
        body,
        signatures: Map::new(),
    };
    tx.cosign(&sk)?;
    for i in cosign {
        tx.cosign(&key(dir, i)?)?;
    }
    call(url, "core_sendTransaction", &serde_json::to_value(tx)?).await
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let out = match Cli::parse().command {
        Command::Demo => demo()?,
        Command::Init {
            dir,
            network,
            hotstuff,
            quic,
        } => init(&dir, &network, hotstuff, quic)?,
        Command::Worker {
            key,
            db,
            core,
            port,
        } => {
            dezon::worker::serve(secret(&key)?, &db, core, port).await?;
            return Ok(());
        }
        Command::Observe {
            dir,
            port,
            quic_bind,
            seeds,
        } => {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
            dezon::quic::observe(genesis(&dir)?, &dir, listener, quic_bind, seeds).await?;
            return Ok(());
        }
        Command::Serve {
            dir,
            index,
            port,
            mesh_bind,
            quic_bind,
            mut seeds,
            peers,
        } => {
            let sk = key(&dir, index)?;
            let guard = File::options()
                .create(true)
                .truncate(false)
                .write(true)
                .open(dir.join(format!("{index}.lock")))?;
            guard.try_lock().context("validator already running")?;
            let path = dir.join(format!("{index}.chain"));
            let node = Node::open(genesis(&dir)?, &path)?;
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
            let replica = Replica {
                node,
                key: sk,
                path,
                pending: Map::new(),
            };
            if let Some(bind) = quic_bind {
                ensure!(mesh_bind.is_none() && peers.is_empty(), "mixed transports");
                if seeds.is_empty() {
                    seeds = serde_json::from_slice(&fs::read(dir.join("seeds.json"))?)?;
                }
                let transport = dezon::quic::identity(&dir.join(format!("{index}.p2p")))?;
                dezon::quic::serve(replica, transport, listener, bind, seeds).await?;
                return Ok(());
            }
            ensure!(
                replica.node.genesis.transport.is_empty() && seeds.is_empty(),
                "QUIC listener required"
            );
            if replica.node.genesis.hotstuff {
                dezon::mesh::serve(
                    replica,
                    listener,
                    mesh_bind.context("missing mesh bind")?,
                    peers,
                )
                .await?;
            } else {
                ensure!(
                    mesh_bind.is_none() && peers.is_empty(),
                    "mesh requires HotStuff genesis"
                );
                axum::serve(listener, rpc::router(replica)).await?;
            }
            return Ok(());
        }
        Command::Step { peers, round } => step(&peers, round).await?,
        Command::Drive { peers, interval } => {
            ensure!((1..=3600).contains(&interval), "invalid interval");
            let mut round = 0;
            let mut timer = tokio::time::interval(std::time::Duration::from_secs(interval));
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                timer.tick().await;
                match step(&peers, round).await {
                    Ok(r) => {
                        println!("{r}");
                        round = 0;
                    }
                    Err(e) => {
                        eprintln!("round {round}: {e}");
                        round = round.checked_add(1).context("round overflow")?;
                    }
                }
            }
        }
        Command::Sync { from, to } => {
            sync(&from, &to).await?;
            json!("synced")
        }
        Command::Call {
            url,
            method,
            params,
        } => call(&url, &method, &serde_json::from_str(&params)?).await?,
        Command::Grant {
            key,
            policy,
            holder,
            action,
            expires,
        } => {
            let p: Policy = serde_json::from_slice(&fs::read(policy)?)?;
            let a: Action = serde_json::from_value(json!(action))?;
            json!(p.grant(&secret(&key)?, holder, a, expires)?)
        }
        Command::Wallet {
            dir,
            url,
            index,
            operation,
            cosign,
        } => wallet(&dir, &url, index, serde_json::from_str(&operation)?, cosign).await?,
        Command::RegisterColony {
            dir,
            url,
            index,
            access,
            hive,
            salt,
            cap,
        } => {
            let owner = pos::public_key(&key(&dir, index)?)?;
            let reg = Registration {
                salt,
                mode: serde_json::from_value(json!(access))?,
                cap,
                payer: owner.clone(),
                first: HiveSpec {
                    id: hive,
                    owner: owner.clone(),
                    operator: owner,
                    limits: None,
                },
            };
            wallet(&dir, &url, index, Op::RegisterColony(reg), vec![]).await?
        }
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
