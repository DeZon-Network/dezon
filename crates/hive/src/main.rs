//! Local gateway and storage roles. The configured Core is a trusted loopback full node.
mod forward;
use anyhow::{bail, ensure, Context, Result};
use axum::{
    extract::{DefaultBodyLimit, State},
    routing::post,
    Json, Router,
};
use clap::{Parser, Subcommand};
use dezon_hive::{store::Store, Edge};
use dezon_protocol::{hash, packet::*, policy::*, Secret, Signed};
use forward::{rpc, Forward};
use serde_json::{from_value, json, Value};
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Sign a short-lived request for a digest, seal or outbox.
    Request {
        key: PathBuf,
        resource: String,
    },
    /// Read archived observations offline with the original operator credentials.
    Recover {
        policy: PathBuf,
        key: PathBuf,
        archive: PathBuf,
        digest: String,
        #[arg(long)]
        data_key: Option<PathBuf>,
    },
    /// Verify a local copy against its signed digest and recover the original readings.
    Decode {
        packet: PathBuf,
        #[arg(long)]
        data_key: Option<PathBuf>,
    },
    Sign {
        key: PathBuf,
        reading: String,
    },
    Serve {
        #[command(flatten)]
        forward: Forward,
        /// SQLite database limit in MiB. Allow additional room for the write-ahead log.
        #[arg(long, value_parser=clap::value_parser!(u32).range(1..=8192))]
        journal_mib: Option<u32>,
        policy: PathBuf,
        key: PathBuf,
        db: PathBuf,
        core: String,
        port: u16,
        #[arg(long)]
        data_key: Option<PathBuf>,
    },
    Store {
        policy: PathBuf,
        key: PathBuf,
        db: PathBuf,
        core: String,
        port: u16,
    },
}
fn keyfile(file: PathBuf) -> Result<Secret> {
    let mut k = [0; 32];
    hex::decode_to_slice(std::fs::read_to_string(file)?.trim(), &mut k)?;
    Ok(k)
}
enum Role {
    Gateway(Box<Edge>),
    Provider(Store),
}
fn clock() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
struct Server {
    retry_after: Option<std::time::Instant>,
    role: Role,
    pinned: Policy,
    core: String,
    client: reqwest::Client,
}
impl Server {
    async fn query(&self, method: &str, params: Value) -> Result<Value> {
        rpc(&self.client, &self.core, method, params).await
    }
    fn edge(&mut self) -> Result<&mut Edge> {
        match &mut self.role {
            Role::Gateway(edge) => Ok(edge),
            Role::Provider(_) => bail!("gateway required"),
        }
    }
    async fn current(&self) -> Result<Policy> {
        let p = &self.pinned;
        let live: Policy = from_value(
            self.query(
                "colony_getHive",
                json!({"colony_id":p.colony,"hive_id":p.hive}),
            )
            .await?,
        )?;
        ensure!(
            live.domain == p.domain
                && live.mode == p.mode
                && live.hive == p.hive
                && live.colony == p.colony,
            "scope mismatch"
        );
        Ok(live)
    }
    // Only transport loss permits offline admission. A policy denial, bad response
    // or changed identity invalidates the cached check, even for public Hives.
    async fn refresh(&mut self, ingest: bool) -> Result<(Policy, bool)> {
        let start = clock()?;
        if ingest
            && self
                .retry_after
                .is_some_and(|t| std::time::Instant::now() < t)
        {
            self.edge()?.offline_admission(start).await?;
            return Ok((self.pinned.clone(), true));
        }
        let result = tokio::time::timeout(Duration::from_millis(400), self.current()).await;
        let unavailable = match &result {
            Err(_) => true,
            Ok(Err(err)) => err
                .downcast_ref::<reqwest::Error>()
                .is_some_and(|e| e.is_connect() || e.is_timeout()),
            _ => false,
        };
        if unavailable {
            self.retry_after = Some(std::time::Instant::now() + Duration::from_secs(1));
            if ingest {
                self.edge()?.offline_admission(clock()?).await?;
                return Ok((self.pinned.clone(), true));
            }
            bail!("Core unavailable");
        }
        self.retry_after = None;
        let live = result?;
        if let Role::Gateway(edge) = &mut self.role {
            edge.record_policy(live.as_ref().ok(), start).await?;
        }
        Ok((live?, false))
    }

    async fn handle(&mut self, m: &str, v: Value) -> Result<Value> {
        if m == "hive_getReadingStatus" {
            let edge = self.edge()?;
            let packet = edge
                .status(v["receipt"].as_str().context("receipt")?)
                .await?;
            let stage = match &packet {
                Some(id) => edge.stage(id).await?,
                None => "accepted_local".into(),
            };
            return Ok(json!({"packet":packet,"status":stage}));
        }
        let ingest = m == "hive_submitReading" && matches!(self.role, Role::Gateway(_));
        let (policy, offline) = self.refresh(ingest).await?;
        let now = clock()?;
        let request: Option<ReadRequest> = from_value(v["request"].clone())?;
        let num = |k: &str| v[k].as_u64().context("expected integer");
        let id = || v["digest"].as_str().context("missing digest");
        if m == "store_put" {
            let net = self.query("core_getNetwork", json!({})).await?;
            let Role::Provider(s) = &mut self.role else {
                bail!("provider required")
            };
            return Ok(json!(
                s.put(
                    &policy,
                    &from_value(v["packet"].clone())?,
                    &from_value(v["quote"].clone())?,
                    net["sequence"].as_u64().context("height")?
                )
                .await?
            ));
        }
        let packet = match &mut self.role {
            Role::Gateway(edge) => {
                ensure!(
                    (m == "hive_getPacket" && policy.mode != AccessMode::Private)
                        || (self.pinned == policy && policy.active),
                    "stale gateway policy"
                );
                match m {
                    "hive_submitReading" => {
                        return Ok(
                            json!({"receipt":edge.ingest(&from_value(v)?,now).await?,"status":"accepted_local","offline":offline}),
                        )
                    }
                    "hive_seal" | "hive_outbox" => {
                        let proof: Signed<(String, u64)> = from_value(v["operator_proof"].clone())?;
                        proof.verify("read/v1")?;
                        ensure!(
                            proof.key == policy.operator
                                && proof.message.0 == m
                                && proof.message.1.abs_diff(now) <= 30,
                            "operator only"
                        );
                        if m == "hive_outbox" {
                            return Ok(json!(edge.outbox().await?));
                        }
                        return Ok(json!(edge.seal(now, true).await?));
                    }
                    "hive_getPacket" => edge.fetch(id()?, request.as_ref(), now).await?,
                    "hive_getStatus" => {
                        return Ok(
                            json!({"active":policy.active,"mode":policy.mode,"version":policy.version}),
                        )
                    }
                    _ => bail!("method not found"),
                }
            }
            Role::Provider(s) => match m {
                "store_quote" => {
                    return Ok(json!(s.quote(
                        &policy,
                        &from_value(v["header"].clone())?,
                        num("days")?,
                        num("deadline")?,
                        num("serial")?
                    )?))
                }
                "store_get" | "store_status" => {
                    s.load(&policy, id()?, request.as_ref(), now).await?
                }
                _ => bail!("method not found"),
            },
        };
        let packet_id = hash(&packet.header)?;
        if let Role::Provider(s) = &self.role {
            let status = self
                .query(
                    "core_getLease",
                    json!({"provider":s.provider()?,"packet":packet_id}),
                )
                .await?;
            if m == "store_status" {
                return Ok(status);
            }
            ensure!(
                status["lease"]["expiry"].as_u64().context("unsettled")?
                    > status["sequence"].as_u64().context("height")?,
                "expired"
            );
        } else {
            self.query("core_getPacket", json!({"packet":packet_id}))
                .await?;
        }
        Ok(json!(packet))
    }
}
async fn dispatch(State(server): State<Arc<Mutex<Server>>>, Json(v): Json<Value>) -> Json<Value> {
    let id = &v["id"];
    if v["jsonrpc"] != "2.0" || id.is_null() {
        return Json(
            json!({"jsonrpc":"2.0","id":id,"error":{"code":-32600,"message":"invalid request"}}),
        );
    }
    let result = server
        .lock()
        .await
        .handle(
            v["method"].as_str().unwrap_or_default(),
            v["params"].clone(),
        )
        .await;
    Json(match result {
        Ok(r) => json!({"jsonrpc":"2.0","id":id,"result":r}),
        Err(e) => json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":e.to_string()}}),
    })
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let (policy, core, role, port, forward) = match Cli::parse().command {
        Command::Request { key, resource } => {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            println!(
                "{}",
                serde_json::to_string(&Signed::new(&keyfile(key)?, "read/v1", (resource, now))?)?
            );
            return Ok(());
        }
        Command::Recover {
            policy,
            key,
            archive,
            digest,
            data_key,
        } => {
            let p: Policy = serde_json::from_slice(&std::fs::read(policy)?)?;
            let records = Edge::recover(
                &archive,
                &p,
                &keyfile(key)?,
                data_key.map(keyfile).transpose()?,
                &digest,
            )
            .await?;
            println!("{}", serde_json::to_string(&records)?);
            return Ok(());
        }
        Command::Decode { packet, data_key } => {
            let packet: Packet = serde_json::from_slice(&std::fs::read(packet)?)?;
            let key = data_key.map(keyfile).transpose()?;
            println!("{}", serde_json::to_string(&packet.decode(key.as_ref())?)?);
            return Ok(());
        }
        Command::Sign { key, reading } => {
            let r: Reading = serde_json::from_str(&reading)?;
            println!(
                "{}",
                serde_json::to_string(&Signed::new(&keyfile(key)?, "reading/v1", r)?)?
            );
            return Ok(());
        }
        Command::Serve {
            forward,
            journal_mib,
            policy,
            key,
            db,
            core,
            port,
            data_key,
        } => {
            let p: Policy = serde_json::from_slice(&std::fs::read(policy)?)?;
            let mut e = Edge::open(
                &db,
                p.clone(),
                keyfile(key)?,
                data_key.map(keyfile).transpose()?,
            )
            .await?;
            if let Some(limit) = journal_mib {
                e.limit_database(limit).await?;
            }
            (p, core, Role::Gateway(Box::new(e)), port, forward)
        }
        Command::Store {
            policy,
            key,
            db,
            core,
            port,
        } => {
            let p: Policy = serde_json::from_slice(&std::fs::read(policy)?)?;
            (
                p,
                core,
                Role::Provider(Store::open(&db, keyfile(key)?).await?),
                port,
                Forward::default(),
            )
        }
    };
    forward.validate()?;
    ensure!(
        forward::loopback(&core)
            && policy.domain.version == 1
            && matches!(
                policy.domain.network.as_str(),
                "local" | "dezon-testnet-1" | "dezon-rehearsal-1"
            ),
        "local profiles only"
    );
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let server = Server {
        retry_after: None,
        role,
        pinned: policy,
        core,
        client,
    };
    let gateway = matches!(server.role, Role::Gateway(_));
    let state = Arc::new(Mutex::new(server));
    if gateway {
        let timer = state.clone();
        tokio::spawn(async move {
            let mut delay = 1;
            loop {
                tokio::time::sleep(Duration::from_secs(delay)).await;
                match forward::tick(&timer, &forward).await {
                    Ok(()) => delay = 2,
                    Err(e) => {
                        eprintln!("gateway maintenance: {e}");
                        delay = (delay * 2).min(30);
                    }
                }
            }
        });
    }
    let api = Router::new()
        .route("/rpc", post(dispatch))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    axum::serve(listener, api).await?;
    Ok(())
}
