//! Authenticated DeZon testnet peer protocol.
use crate::{
    consensus::{Checkpoint, Node},
    hotstuff::Snapshot,
    ledger::{Genesis, Tx},
    mesh::{Driver, Observation},
    peers::Replica,
    rpc,
};
use anyhow::{ensure, Context, Result};
use dezon_protocol::{hash, pos};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, StreamExt};
use libp2p::{
    connection_limits as limits, gossipsub as gossip, identify,
    identity::Keypair,
    kad,
    multiaddr::Protocol,
    ping, request_response as rr,
    swarm::{NetworkBehaviour, SwarmEvent},
    Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::future::IntoFuture;
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{self, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::net::TcpListener;

const FRAME: usize = 2 * 1024 * 1024;
const TX: usize = 65536;
const SECOND: Duration = Duration::from_secs(1);

pub fn create_identity(path: &Path) -> Result<PeerId> {
    let key = Keypair::generate_ed25519();
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(&key.to_protobuf_encoding()?)?;
    file.sync_all()?;
    Ok(key.public().to_peer_id())
}
pub fn identity(path: &Path) -> Result<Keypair> {
    Ok(Keypair::from_protobuf_encoding(&fs::read(path)?)?)
}
fn binding(g: &Genesis, pk: &str, id: PeerId) -> Result<()> {
    ensure!(
        g.transport.get(pk) == Some(&id.to_string()),
        "wrong transport identity"
    );
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum Request {
    Update {
        height: u64,
        snapshot: Option<Box<Snapshot>>,
    },
    Fetch(u64),
    Introduce(Vec<(String, String)>),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
enum Reply {
    Ack,
    Decision(Box<Checkpoint>),
    Unavailable,
}

#[derive(Default, Clone)]
struct Wire;
async fn read_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(io: &mut R) -> io::Result<T> {
    let mut prefix = [0; 4];
    io.read_exact(&mut prefix).await?;
    let len = u32::from_be_bytes(prefix) as usize;
    if !(1..=FRAME).contains(&len) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad frame size"));
    }
    let mut body = vec![0; len];
    io.read_exact(&mut body).await?;
    serde_json::from_slice(&body).map_err(io::Error::other)
}
async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(io: &mut W, value: T) -> io::Result<()> {
    let bytes = serde_json::to_vec(&value).map_err(io::Error::other)?;
    if bytes.len() > FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "large frame"));
    }
    io.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    io.write_all(&bytes).await?;
    io.close().await
}
#[async_trait::async_trait]
impl rr::Codec for Wire {
    type Protocol = StreamProtocol;
    type Request = Request;
    type Response = Reply;
    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<Request> {
        read_frame(io).await
    }
    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<Reply> {
        read_frame(io).await
    }
    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        req: Request,
    ) -> io::Result<()> {
        write_frame(io, req).await
    }
    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        res: Reply,
    ) -> io::Result<()> {
        write_frame(io, res).await
    }
}

#[derive(NetworkBehaviour)]
struct Network {
    limits: limits::Behaviour,
    direct: rr::Behaviour<Wire>,
    transactions: gossip::Behaviour,
    routing: kad::Behaviour<kad::store::MemoryStore>,
    identify: identify::Behaviour,
    ping: ping::Behaviour,
}
fn swarm(key: Keypair, scope: &str, topic: &gossip::IdentTopic) -> Result<Swarm<Network>> {
    let id = key.public().to_peer_id();
    let proto = |kind: &str| StreamProtocol::try_from_owned(format!("/dezon/{kind}/1/{scope}"));
    let direct = rr::Behaviour::new(
        [(proto("core")?, rr::ProtocolSupport::Full)],
        rr::Config::default()
            .with_request_timeout(SECOND * 4)
            .with_max_concurrent_streams(8),
    );
    let cfg = gossip::ConfigBuilder::default()
        .validation_mode(gossip::ValidationMode::Strict)
        .validate_messages()
        .max_transmit_size(TX + 2048)
        .max_messages_per_rpc(Some(16))
        .build()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut transactions =
        gossip::Behaviour::new(gossip::MessageAuthenticity::Signed(key.clone()), cfg)
            .map_err(anyhow::Error::msg)?;
    transactions.subscribe(topic)?;
    let mut cfg = kad::Config::new(proto("routes")?);
    cfg.set_kbucket_inserts(kad::BucketInserts::Manual)
        .set_record_filtering(kad::StoreInserts::FilterBoth)
        .set_max_packet_size(16384)
        .set_query_timeout(SECOND * 5)
        .set_periodic_bootstrap_interval(None);
    let mut routing = kad::Behaviour::with_config(id, kad::store::MemoryStore::new(id), cfg);
    routing.set_mode(Some(kad::Mode::Server));
    let behaviour = Network {
        limits: limits::Behaviour::new(
            limits::ConnectionLimits::default()
                .with_max_established(Some(24))
                .with_max_established_per_peer(Some(1))
                .with_max_established_incoming(Some(16))
                .with_max_pending_incoming(Some(8))
                .with_max_pending_outgoing(Some(8)),
        ),
        direct,
        transactions,
        routing,
        identify: identify::Behaviour::new(
            identify::Config::new(format!("/dezon/1/{scope}"), key.public()).with_cache_size(32),
        ),
        ping: ping::Behaviour::new(
            ping::Config::new()
                .with_interval(SECOND * 3)
                .with_timeout(SECOND * 3),
        ),
    };
    Ok(SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_quic_config(|mut q| {
            q.max_concurrent_stream_limit = 16;
            q.max_idle_timeout = 10000;
            q.keep_alive_interval = SECOND * 2;
            q
        })
        .with_behaviour(|_| behaviour)?
        .with_swarm_config(|c| c.with_idle_connection_timeout(SECOND * 15))
        .build())
}

/// The observer variant cannot enter a signing path.
enum Role {
    Validator {
        replica: Box<Replica>,
        driver: Box<Driver>,
    },
    Observer {
        node: Box<Node>,
        path: PathBuf,
    },
}
impl Role {
    fn node(&self) -> &Node {
        match self {
            Self::Validator { replica, .. } => &replica.node,
            Self::Observer { node, .. } => node,
        }
    }
    fn receive(&mut self, cp: Checkpoint) -> Result<()> {
        match self {
            Self::Validator { replica, .. } => {
                replica.node.commit(cp, Some(&replica.path))?;
                replica
                    .pending
                    .retain(|id, _| !replica.node.state.receipts.contains_key(id));
                Ok(())
            }
            Self::Observer { node, path } => node.commit(cp, Some(path)),
        }
    }
    fn admission(&mut self, body: &[u8]) -> Result<Option<String>> {
        ensure!(body.len() <= TX, "oversized transaction");
        let tx: Tx = serde_json::from_slice(body)?;
        if let Self::Validator { replica, .. } = self {
            let id = tx.id()?;
            if replica.pending.contains_key(&id) || replica.node.state.receipts.contains_key(&id) {
                return Ok(None);
            }
            // Authenticate once. Local state-dependent rejections are not peer faults.
            tx.authenticate(&replica.node.state.domain)?;
            if crate::hotstuff::names_validator(&tx, &pos::public_key(&replica.key)?) {
                return Ok(None);
            }
            if replica.pending.len() >= 256 || replica.node.preview(&tx).is_err() {
                return Ok(None);
            }
            replica.pending.insert(id.clone(), tx);
            return Ok(Some(id));
        }
        Ok(None)
    }
    fn step(
        &mut self,
        updates: &HashMap<PeerId, Snapshot>,
    ) -> Result<(Option<Snapshot>, serde_json::Value)> {
        match self {
            Self::Validator { replica, driver } => {
                let observations = updates
                    .values()
                    .map(|s| Observation {
                        domain: replica.node.state.domain.clone(),
                        decision: None,
                        snapshot: Some(s.clone()),
                        pending: vec![],
                    })
                    .collect();
                let reason = driver.tick(replica, observations)?;
                let mut status = driver.journal.status(&replica.node, reason)?;
                status["role"] = if driver.journal.snapshot.is_some() {
                    "validator"
                } else {
                    "standby"
                }
                .into();
                let current = driver.journal.height() == replica.node.state.sequence + 1;
                Ok((
                    if current {
                        driver.journal.snapshot.clone()
                    } else {
                        None
                    },
                    status,
                ))
            }
            Self::Observer { node, .. } => Ok((
                None,
                serde_json::json!({"role":"observer","sequence":node.state.sequence,"previous":node.previous()?,"votes":0}),
            )),
        }
    }
}

type SharedRole = Arc<Mutex<Role>>;
async fn dispatch(
    axum::extract::State((shared, status)): axum::extract::State<(SharedRole, rpc::Status)>,
    axum::Json(v): axum::Json<serde_json::Value>,
) -> axum::Json<serde_json::Value> {
    use serde_json::json;
    let id = &v["id"];
    let method = v["method"].as_str().unwrap_or_default();
    let result = if v["jsonrpc"] != "2.0" || id.is_null() || method.is_empty() {
        Err(anyhow::anyhow!("invalid request"))
    } else if method == "core_getConsensus" {
        Ok(status.lock().expect("status").clone())
    } else {
        match &mut *shared.lock().expect("replica") {
            Role::Validator { replica, .. } => replica.handle(method, &v["params"]),
            Role::Observer { node, .. } => rpc::query(node, method, &v["params"]),
        }
    };
    axum::Json(match result {
        Ok(value) => json!({"jsonrpc":"2.0","id":id,"result":value}),
        Err(e) => json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":e.to_string()}}),
    })
}

struct Session {
    swarm: Swarm<Network>,
    topic: gossip::IdentTopic,
    role: SharedRole,
    status: rpc::Status,
    registered: HashMap<PeerId, String>,
    heights: HashMap<PeerId, u64>,
    snapshots: HashMap<PeerId, Snapshot>,
    sent: HashMap<PeerId, String>,
    published: HashSet<String>,
    directory: HashMap<PeerId, Multiaddr>,
    pinned: HashSet<PeerId>,
    next_dial: Instant,
    fetch: Option<(rr::OutboundRequestId, PeerId, u64)>,
    last_height: u64,
    guard: Guard,
}
impl Session {
    fn pump(&mut self) -> Result<()> {
        let mut role = self.role.lock().expect("replica");
        if role.node().state.sequence != self.last_height {
            self.snapshots.clear();
        }
        let (snapshot, mut status) = role.step(&self.snapshots)?;
        let height = role.node().state.sequence;
        if self.last_height != height {
            self.last_height = height;
            self.snapshots.clear();
        }
        let peers = self.swarm.connected_peers().copied().collect::<Vec<_>>();
        let digest = hash(&(height, &snapshot))?;
        let b = self.swarm.behaviour_mut();
        for peer in &peers {
            if self.sent.get(peer) != Some(&digest) {
                let offered = if self.registered.contains_key(peer) {
                    snapshot.clone().map(Box::new)
                } else {
                    None
                };
                b.direct.send_request(
                    peer,
                    Request::Update {
                        height,
                        snapshot: offered,
                    },
                );
                self.sent.insert(*peer, digest.clone());
            }
        }
        if self.fetch.is_none() {
            if let Some(peer) = peers
                .iter()
                .find(|p| self.heights.get(p).is_some_and(|h| *h > height))
            {
                let seq = height.checked_add(1).context("checkpoint overflow")?;
                self.fetch = Some((b.direct.send_request(peer, Request::Fetch(seq)), *peer, seq));
            }
        }
        if let Role::Validator { replica, .. } = &*role {
            self.published.retain(|k| replica.pending.contains_key(k));
            for (id, tx) in replica
                .pending
                .iter()
                .filter(|(id, _)| !self.published.contains(*id))
                .take(2)
                .collect::<Vec<_>>()
            {
                let body = serde_json::to_vec(tx)?;
                if b.transactions.publish(self.topic.clone(), body).is_ok() {
                    self.published.insert(id.clone());
                }
            }
        }
        status["transport"] = "quic-v1".into();
        status["connected"] = peers.len().into();
        status["peer_id"] = self.swarm.local_peer_id().to_string().into();
        status["discovered"] = self.directory.len().into();
        status["rejected"] = self.guard.rejected.into();
        *self.status.lock().expect("status") = status;
        Ok(())
    }
    fn request(&mut self, peer: PeerId, req: Request) -> Result<Reply> {
        match req {
            Request::Fetch(seq) => {
                let role = self.role.lock().expect("replica");
                let cp = seq
                    .checked_sub(1)
                    .and_then(|i| role.node().history.get(i as usize));
                Ok(cp.map_or(Reply::Unavailable, |c| Reply::Decision(Box::new(c.clone()))))
            }
            Request::Update { height, snapshot } => {
                let mut changed = false;
                if self.registered.contains_key(&peer) {
                    changed = self.heights.insert(peer, height) != Some(height);
                }
                if changed && height == self.last_height {
                    self.sent.remove(&peer);
                }
                if let Some(s) = snapshot {
                    let role = self.role.lock().expect("replica");
                    let n = role.node();
                    if n.state.sequence == height {
                        let pk = self.registered.get(&peer).context("unregistered sender")?;
                        s.verify_sender(n, pk)?;
                        if self
                            .snapshots
                            .get(&peer)
                            .is_none_or(|old| s.progress() >= old.progress())
                        {
                            self.snapshots.insert(peer, *s);
                        }
                    }
                }
                Ok(Reply::Ack)
            }
            Request::Introduce(entries) => {
                ensure!(
                    entries.len() <= 16 && self.registered.contains_key(&peer),
                    "invalid contacts"
                );
                for (id, addr) in entries {
                    self.learn(id.parse()?, addr.parse()?, false);
                }
                Ok(Reply::Ack)
            }
        }
    }
    fn response(&mut self, peer: PeerId, id: rr::OutboundRequestId, reply: Reply) -> Result<()> {
        let Some((wanted, source, seq)) = self.fetch else {
            return Ok(());
        };
        if wanted != id || source != peer {
            return Ok(());
        }
        self.fetch = None;
        let mut role = self.role.lock().expect("replica");
        if role.node().state.sequence >= seq {
            return Ok(());
        }
        let advertised = self.heights.remove(&peer);
        let Reply::Decision(cp) = reply else {
            anyhow::bail!("missing history")
        };
        ensure!(cp.header.sequence == seq, "wrong replay height");
        role.receive(*cp)?;
        if let Some(h) = advertised {
            self.heights.insert(peer, h);
        }
        self.snapshots.clear();
        Ok(())
    }
}

fn address(socket: SocketAddr) -> Multiaddr {
    Multiaddr::from(socket.ip())
        .with(Protocol::Udp(socket.port()))
        .with(Protocol::QuicV1)
}
fn normalize(mut addr: Multiaddr, peer: PeerId) -> Option<Multiaddr> {
    if let Some(Protocol::P2p(id)) = addr.iter().last() {
        if id != peer {
            return None;
        }
        addr.pop();
    }
    let mut it = addr.iter();
    let ok = match it.next() {
        Some(Protocol::Ip4(ip)) => {
            !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() && !ip.is_link_local()
        }
        Some(Protocol::Ip6(ip)) => {
            !ip.is_unspecified() && !ip.is_multicast() && !ip.is_unicast_link_local()
        }
        _ => false,
    };
    if ok
        && matches!(it.next(), Some(Protocol::Udp(1024..)))
        && matches!(it.next(), Some(Protocol::QuicV1))
        && it.next().is_none()
    {
        Some(addr)
    } else {
        None
    }
}

impl Session {
    fn learn(&mut self, peer: PeerId, addr: Multiaddr, direct: bool) {
        if peer == *self.swarm.local_peer_id()
            || !self.registered.contains_key(&peer)
            || self.pinned.contains(&peer)
        {
            return;
        }
        if !direct && self.directory.contains_key(&peer) {
            return;
        }
        if let Some(addr) = normalize(addr, peer) {
            self.directory.insert(peer, addr.clone());
            self.swarm.behaviour_mut().routing.add_address(&peer, addr);
        }
    }
    fn introduce(&mut self) {
        if !self.registered.contains_key(self.swarm.local_peer_id()) {
            return;
        }
        let list = self
            .directory
            .iter()
            .map(|(id, addr)| (id.to_string(), addr.to_string()))
            .collect::<Vec<_>>();
        for peer in self.swarm.connected_peers().copied().collect::<Vec<_>>() {
            self.swarm
                .behaviour_mut()
                .direct
                .send_request(&peer, Request::Introduce(list.clone()));
        }
    }
    fn redial(&mut self) {
        if self.next_dial > Instant::now() {
            return;
        }
        self.next_dial = Instant::now()
            + Duration::from_millis(
                1800 + u64::from(*self.swarm.local_peer_id().to_bytes().last().unwrap_or(&0)),
            );
        for (peer, addr) in &self.directory {
            if !self.swarm.is_connected(peer) && !self.guard.banned(peer, Instant::now()) {
                let _ = self.swarm.dial(addr.clone().with(Protocol::P2p(*peer)));
            }
        }
    }
    fn strike(&mut self, peer: PeerId) {
        if self.guard.strike(peer, Instant::now()) {
            let _ = self.swarm.disconnect_peer_id(peer);
        }
    }
    fn event(&mut self, event: SwarmEvent<NetworkEvent>) -> Result<()> {
        use SwarmEvent::*;
        match event {
            ConnectionEstablished { peer_id, .. } => {
                if self.guard.banned(&peer_id, Instant::now()) {
                    let _ = self.swarm.disconnect_peer_id(peer_id);
                    return Ok(());
                }
                self.sent.remove(&peer_id);
                if self.registered.contains_key(&peer_id) {
                    self.swarm
                        .behaviour_mut()
                        .transactions
                        .add_explicit_peer(&peer_id);
                    self.published.clear();
                }
            }
            ConnectionClosed {
                peer_id,
                num_established: 0,
                ..
            } => {
                self.swarm
                    .behaviour_mut()
                    .transactions
                    .remove_explicit_peer(&peer_id);
                self.heights.remove(&peer_id);
                self.sent.remove(&peer_id);
                self.snapshots.remove(&peer_id);
                if self.fetch.is_some_and(|(_, id, _)| id == peer_id) {
                    self.fetch = None;
                }
            }
            Behaviour(NetworkEvent::Identify(identify::Event::Received {
                peer_id, info, ..
            })) => {
                let scope = &self
                    .role
                    .lock()
                    .expect("replica")
                    .node()
                    .state
                    .domain
                    .genesis
                    .clone();
                if info.protocol_version != format!("/dezon/1/{scope}")
                    || info.public_key.to_peer_id() != peer_id
                {
                    let _ = self.swarm.disconnect_peer_id(peer_id);
                    return Ok(());
                }
                if self.registered.contains_key(&peer_id) {
                    if self.pinned.contains(&peer_id) {
                        if let Some(a) = self.directory.get(&peer_id) {
                            self.swarm
                                .behaviour_mut()
                                .routing
                                .add_address(&peer_id, a.clone());
                        }
                    } else {
                        for addr in info.listen_addrs.into_iter().take(4) {
                            if let Some(a) = normalize(addr, peer_id) {
                                self.learn(peer_id, a, true);
                                break;
                            }
                        }
                    }
                }
                self.introduce();
            }
            Behaviour(NetworkEvent::Routing(kad::Event::OutboundQueryProgressed {
                result: kad::QueryResult::GetClosestPeers(Ok(found)),
                ..
            })) => {
                for p in found.peers.into_iter().take(16) {
                    for addr in p.addrs.into_iter().take(2) {
                        self.learn(p.peer_id, addr, false);
                    }
                }
            }
            Behaviour(NetworkEvent::Ping(ping::Event {
                peer,
                result: Err(_),
                ..
            })) => {
                let _ = self.swarm.disconnect_peer_id(peer);
            }
            Behaviour(NetworkEvent::Direct(rr::Event::Message { peer, message, .. })) => {
                match message {
                    rr::Message::Request {
                        request, channel, ..
                    } => {
                        let reply = if self.guard.permit(peer, Instant::now()) {
                            self.request(peer, request).unwrap_or_else(|_| {
                                self.strike(peer);
                                Reply::Unavailable
                            })
                        } else {
                            self.strike(peer);
                            Reply::Unavailable
                        };
                        let _ = self
                            .swarm
                            .behaviour_mut()
                            .direct
                            .send_response(channel, reply);
                    }
                    rr::Message::Response {
                        request_id,
                        response,
                    } => {
                        if self.response(peer, request_id, response).is_err() {
                            self.strike(peer);
                        }
                    }
                }
            }
            Behaviour(NetworkEvent::Direct(rr::Event::OutboundFailure {
                peer,
                request_id,
                ..
            })) => {
                self.sent.remove(&peer);
                if self.fetch.is_some_and(|(id, _, _)| id == request_id) {
                    self.fetch = None;
                    self.heights.remove(&peer);
                }
            }
            Behaviour(NetworkEvent::Direct(rr::Event::InboundFailure { peer, .. })) => {
                self.strike(peer)
            }
            Behaviour(NetworkEvent::Transactions(gossip::Event::Message {
                propagation_source: peer,
                message_id,
                message,
            })) => {
                use gossip::MessageAcceptance::*;
                let acceptance = if message.topic != self.topic.hash()
                    || !self.guard.permit(peer, Instant::now())
                {
                    Reject
                } else {
                    let accepted = self.role.lock().expect("replica").admission(&message.data);
                    match accepted {
                        Ok(Some(id)) => {
                            // GossipSub relays accepted messages. Do not originate a
                            // second signed copy on every receiving validator.
                            self.published.insert(id);
                            Accept
                        }
                        Ok(None) => Ignore,
                        Err(_) => Reject,
                    }
                };
                if matches!(acceptance, Reject) {
                    self.strike(peer);
                }
                self.swarm
                    .behaviour_mut()
                    .transactions
                    .report_message_validation_result(&message_id, &peer, acceptance);
            }
            ListenerError { error, .. } => return Err(error.into()),
            ListenerClosed { reason, .. } => {
                reason?;
                anyhow::bail!("QUIC listener closed")
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Default)]
struct Guard {
    peers: HashMap<PeerId, Budget>,
    rejected: u64,
}
struct Budget {
    start: Instant,
    count: u32,
    strikes: u8,
    until: Option<Instant>,
}
impl Guard {
    fn slot(&mut self, peer: PeerId, now: Instant) -> Option<&mut Budget> {
        if self.peers.len() >= 128 {
            self.peers
                .retain(|_, b| now.duration_since(b.start) < SECOND * 60);
            if self.peers.len() >= 128 && !self.peers.contains_key(&peer) {
                return None;
            }
        }
        let b = self.peers.entry(peer).or_insert(Budget {
            start: now,
            count: 0,
            strikes: 0,
            until: None,
        });
        if b.until.is_some_and(|time| time <= now) || now.duration_since(b.start) >= SECOND * 60 {
            b.strikes = 0;
            b.until = None;
        }
        if now.duration_since(b.start) >= SECOND {
            b.start = now;
            b.count = 0;
        }
        Some(b)
    }
    fn banned(&self, peer: &PeerId, now: Instant) -> bool {
        self.peers
            .get(peer)
            .is_some_and(|b| b.until.is_some_and(|until| until > now))
    }
    fn permit(&mut self, peer: PeerId, now: Instant) -> bool {
        let Some(b) = self.slot(peer, now) else {
            return false;
        };
        b.count = b.count.saturating_add(1);
        b.until.is_none() && b.count <= 32
    }
    fn strike(&mut self, peer: PeerId, now: Instant) -> bool {
        self.rejected = self.rejected.saturating_add(1);
        let Some(b) = self.slot(peer, now) else {
            return true;
        };
        b.strikes = b.strikes.saturating_add(1);
        if b.strikes >= 3 {
            b.until = Some(now + SECOND * 30);
        }
        b.until.is_some()
    }
}

async fn run(
    role: Role,
    key: Keypair,
    listener: TcpListener,
    bind: SocketAddr,
    seeds: Vec<String>,
) -> Result<()> {
    let genesis = &role.node().genesis;
    ensure!(
        !genesis.transport.is_empty() && (1..=16).contains(&seeds.len()),
        "require QUIC genesis and 1-16 seeds"
    );
    let registered = genesis
        .transport
        .iter()
        .map(|(k, id)| Ok((id.parse::<PeerId>()?, k.clone())))
        .collect::<Result<HashMap<_, _>>>()?;
    let scope = &role.node().state.domain.genesis;
    let topic = gossip::IdentTopic::new(format!("/dezon/transactions/1/{scope}"));
    let mut swarm = swarm(key, scope, &topic)?;
    swarm.listen_on(address(bind))?;
    let mut pinned = HashSet::new();
    let mut contacts = Vec::new();
    for seed in seeds {
        let (id, addr) = seed.split_once('@').context("expected PEER@HOST:PORT")?;
        let peer = id.parse::<PeerId>()?;
        ensure!(
            registered.contains_key(&peer) && &peer != swarm.local_peer_id() && pinned.insert(peer),
            "unregistered, duplicate or self seed"
        );
        contacts.push((peer, addr.to_owned()));
    }
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let resolve = async move {
        loop {
            for (id, host) in &contacts {
                if let Ok(Ok(addrs)) =
                    tokio::time::timeout(SECOND, tokio::net::lookup_host(host.as_str())).await
                {
                    if let Some(addr) = addrs
                        .filter(|a| a.is_ipv4() == bind.is_ipv4())
                        .find_map(|s| normalize(address(s), *id))
                    {
                        if tx.send((*id, addr)).await.is_err() {
                            return;
                        }
                    }
                }
            }
            tokio::time::sleep(SECOND * 5).await;
        }
    };
    let last_height = role.node().state.sequence;
    let role = Arc::new(Mutex::new(role));
    let status = Arc::new(Mutex::new(serde_json::Value::Null));
    let api = axum::Router::new()
        .route("/rpc", axum::routing::post(dispatch))
        .layer(axum::extract::DefaultBodyLimit::max(128 * 1024))
        .with_state((role.clone(), status.clone()));
    let mut session = Session {
        swarm,
        topic,
        role,
        status,
        registered,
        heights: HashMap::new(),
        snapshots: HashMap::new(),
        sent: HashMap::new(),
        published: HashSet::new(),
        directory: HashMap::new(),
        pinned,
        next_dial: Instant::now(),
        fetch: None,
        last_height,
        guard: Guard::default(),
    };
    let mut timer = tokio::time::interval(Duration::from_millis(150));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let http = axum::serve(listener, api).into_future();
    tokio::pin!(http, resolve);
    loop {
        tokio::select! {
           result=&mut http=>return Ok(result?),
           _=&mut resolve=>anyhow::bail!("seed resolver stopped"),
           Some((id,addr))=rx.recv()=>{
              if session.directory.insert(id,addr.clone()).as_ref()!=Some(&addr){
                 session.swarm.behaviour_mut().routing.add_address(&id,addr);
                 session.next_dial=Instant::now();
              }
           }
           event=session.swarm.select_next_some()=>session.event(event)?,
           _=timer.tick()=>{session.redial();session.pump()?;}
        }
    }
}

pub async fn serve(
    replica: Replica,
    key: Keypair,
    listener: TcpListener,
    bind: SocketAddr,
    seeds: Vec<String>,
) -> Result<()> {
    binding(
        &replica.node.genesis,
        &pos::public_key(&replica.key)?,
        key.public().to_peer_id(),
    )?;
    let driver = Box::new(Driver::load(&replica)?);
    run(
        Role::Validator {
            replica: Box::new(replica),
            driver,
        },
        key,
        listener,
        bind,
        seeds,
    )
    .await
}
pub async fn observe(
    g: Genesis,
    dir: &Path,
    listener: TcpListener,
    bind: SocketAddr,
    seeds: Vec<String>,
) -> Result<()> {
    let path = dir.join("observer.chain");
    let key = dir.join("observer.p2p");
    let guard = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("observer.lock"))?;
    guard.try_lock()?;
    if !key.try_exists()? {
        create_identity(&key)?;
    }
    let node = Box::new(Node::open(g, &path)?);
    run(
        Role::Observer { node, path },
        identity(&key)?,
        listener,
        bind,
        seeds,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn persistent_keys_and_domain_isolation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("0.p2p");
        let id = create_identity(&path)?;
        assert_eq!(identity(&path)?.public().to_peer_id(), id);
        assert!(create_identity(&path).is_err());
        let (mut g, keys) = crate::ledger::local_fixture("local")?;
        let old = g.domain()?;
        g.transport.clear();
        for (i, key) in keys.iter().enumerate() {
            g.transport.insert(
                dezon_protocol::pos::public_key(key)?,
                create_identity(&dir.path().join(format!("v{i}.p2p")))?.to_string(),
            );
        }
        g.validate()?;
        assert_ne!(g.domain()?, old);
        let pk = dezon_protocol::pos::public_key(&keys[0])?;
        assert!(binding(&g, &pk, id).is_err());
        assert!(binding(&g, &pk, g.transport[&pk].parse()?).is_ok());
        let duplicate = g
            .transport
            .iter()
            .find(|(k, _)| **k != pk)
            .unwrap()
            .1
            .clone();
        g.transport.insert(pk, duplicate);
        assert!(g.validate().is_err());
        Ok(())
    }
    #[tokio::test]
    async fn reject_large_frame_before_allocating() {
        let mut buf = futures::io::Cursor::new(u32::MAX.to_be_bytes());
        assert!(read_frame::<_, Request>(&mut buf).await.is_err());
    }

    #[test]
    fn budget_cools_down() {
        let id = PeerId::random();
        let mut g = Guard::default();
        let now = Instant::now();
        for _ in 0..32 {
            assert!(g.permit(id, now));
        }
        assert!(!g.permit(id, now));
        for _ in 0..3 {
            g.strike(id, now);
        }
        assert!(g.banned(&id, now));
        assert!(!g.permit(id, now + SECOND));
        assert!(g.permit(id, now + SECOND * 31));
    }
}
