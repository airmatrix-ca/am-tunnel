//! Serves TCP backends over iroh to any number of tunnel clients.

mod config;

use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError, RwLock, Weak},
    time::Duration,
};

use am_proto::{
    ALPN, AdvertisedForward, CLOSE_BUSY, CLOSE_UNAUTHORISED, PathKind, PathWatch, RESET_BUSY, RESET_FORBIDDEN,
    RESET_PROTOCOL, RESET_UNKNOWN_FORWARD, RESET_UNREACHABLE, STREAM_OPEN, STREAM_QUERY, STREAMS_PER_CONNECTION,
    encode_forwards, forward_bidi, transport_config, watch_connection_path,
};
use bytes::Bytes;
use clap::{Parser, Subcommand};
use iroh::{
    Endpoint, EndpointId, SecretKey,
    endpoint::{AfterHandshakeOutcome, Connection, EndpointHooks, Incoming, RecvStream, SendStream, VarInt, presets},
    protocol::{AcceptError, IncomingFilterOutcome, ProtocolHandler, Router},
};
use n0_error::{Result, StdResultExt, bail_any};
use tokio::{
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const ONLINE_TIMEOUT: Duration = Duration::from_secs(5);
const STREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECTION_LIMIT: usize = 128;
const STREAM_LIMIT: usize = 512;
const CLIENT_CONNECTION_LIMIT: usize = 16;
const CLIENT_STREAM_LIMIT: usize = 128;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Signal receivers are created before startup work so service-manager signals are queued rather
/// than taking their default action while the endpoint is still binding or coming online.
#[cfg(unix)]
struct ShutdownSignals {
    hangup: tokio::signal::unix::Signal,
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl ShutdownSignals {
    fn new() -> Result<ShutdownSignals> {
        use tokio::signal::unix::{SignalKind, signal};

        Ok(ShutdownSignals {
            hangup: signal(SignalKind::hangup()).anyerr()?,
            interrupt: signal(SignalKind::interrupt()).anyerr()?,
            terminate: signal(SignalKind::terminate()).anyerr()?,
        })
    }
}

#[derive(Parser)]
#[command(about = "Serve TCP backends over iroh")]
struct Args {
    #[clap(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the forwards described by a configuration file.
    Serve {
        /// Path of the configuration file.
        config: PathBuf,
    },
    /// Print a fresh secret key and the public key clients connect to.
    Keygen,
}

#[tokio::main]
async fn main() {
    let logger = kvlog::spawn_collector_from_env(Some("am-server"), true);
    let args = Args::parse();
    let result = match args.command {
        Command::Serve { config } => serve(&config).await,
        Command::Keygen => {
            keygen();
            Ok(())
        }
    };
    let code = match result {
        Ok(()) => 0,
        Err(err) => {
            kvlog::error!("fatal error", error = %format!("{err:#}"));
            1
        }
    };
    drop(logger);
    std::process::exit(code);
}

fn keygen() {
    let key = SecretKey::generate();
    println!("key = \"{}\"", data_encoding::HEXLOWER.encode(&key.to_bytes()));
    println!("# public key: {}", key.public());
}

async fn serve(path: &Path) -> Result<()> {
    #[cfg(unix)]
    let signals = ShutdownSignals::new()?;
    let config = config::load(path)?;
    for warning in &config.warnings {
        kvlog::warn!("configuration warning", detail = %warning);
    }
    let key = config.key.clone();
    let server = Arc::new(Server::new(config)?);
    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(key)
        .transport_config(transport_config(STREAMS_PER_CONNECTION))
        .hooks(Admission { server: server.clone() })
        .bind()
        .await?;

    if timeout(ONLINE_TIMEOUT, endpoint.online()).await.is_err() {
        kvlog::warn!("no home relay yet, continuing anyway");
    }
    let snapshot = server.snapshot();
    kvlog::info!(
        "serving",
        key = %endpoint.id(),
        clients = snapshot.clients.len(),
        connection_limit = CONNECTION_LIMIT,
        stream_limit = STREAM_LIMIT,
        streams_per_connection = STREAMS_PER_CONNECTION,
        client_connection_limit = CLIENT_CONNECTION_LIMIT,
        client_stream_limit = CLIENT_STREAM_LIMIT,
    );
    for forward in snapshot.forwards.iter().flatten() {
        kvlog::info!("forward", name = forward.name.as_str(), target = %forward.target, info = forward.info.as_str());
    }
    drop(snapshot);

    let filtering = server.clone();
    let router = Router::builder(endpoint)
        .accept(ALPN, Handler(server.clone()))
        .incoming_filter(Arc::new(move |incoming: &Incoming| {
            if filtering.connection_slots.available_permits() > 0 {
                return IncomingFilterOutcome::Accept;
            }
            // A retry costs the peer a round trip and, on a direct path, proves it can receive
            // at the address it claims. Refusing outright costs an attacker nothing and lets a
            // spoofed source occupy a slot for the length of a handshake.
            if incoming.remote_addr_validated() { IncomingFilterOutcome::Reject } else { IncomingFilterOutcome::Retry }
        }))
        .spawn();
    #[cfg(unix)]
    until_shutdown(&server, path, signals).await?;
    #[cfg(not(unix))]
    until_shutdown(&server, path).await?;
    kvlog::info!("shutting down, draining active forwards");
    router.shutdown().await.anyerr()?;
    Ok(())
}

/// Reloads on every `SIGHUP` and returns once the process is asked to stop.
///
/// A failed reload is reported and the running configuration is left in place, so a config file
/// saved mid-edit cannot take a serving process down.
#[cfg(unix)]
async fn until_shutdown(server: &Server, path: &Path, mut signals: ShutdownSignals) -> Result<()> {
    loop {
        tokio::select! {
            _ = signals.interrupt.recv() => return Ok(()),
            _ = signals.terminate.recv() => return Ok(()),
            _ = signals.hangup.recv() => match server.reload(path) {
                Ok(changes) => report(server, &changes),
                Err(err) => {
                    kvlog::error!("reload failed, keeping the running configuration", error = %format!("{err:#}"));
                }
            },
        }
    }
}

#[cfg(not(unix))]
async fn until_shutdown(_server: &Server, _path: &Path) -> Result<()> {
    tokio::signal::ctrl_c().await.anyerr()
}

/// Logs what a reload changed, one line for the totals and one per non-empty change list.
fn report(server: &Server, changes: &Changes) {
    let snapshot = server.snapshot();
    kvlog::info!(
        "reloaded configuration",
        forwards = snapshot.advertised.len(),
        clients = snapshot.clients.len(),
        changed = !changes.is_empty(),
    );
    for (change, names) in changes.listed() {
        kvlog::info!("configuration change", change = change, names = %format!("{names:?}"));
    }
}

/// The server-wide budgets and trackers, and the configuration currently in force.
///
/// Everything a reload may change lives in [`Snapshot`], which is replaced wholesale. Everything
/// that must outlive one generation of the configuration file stays here or in [`Registry`].
#[derive(Debug)]
struct Server {
    /// The endpoint's public key. A reload cannot change it, since the endpoint is already bound.
    identity: EndpointId,
    config: RwLock<Arc<Snapshot>>,
    registry: Mutex<Registry>,
    connection_slots: Arc<Semaphore>,
    stream_slots: Arc<Semaphore>,
    /// Signals every established connection to stop accepting new streams.
    stop_accepting_streams: CancellationToken,
    /// Connection handlers currently able to admit streams.
    stream_acceptors: TaskTracker,
    /// Forwards currently copying bytes, so shutdown can wait for them.
    forwards_running: TaskTracker,
}

/// One generation of the configuration file, replaced atomically by a reload.
#[derive(Debug)]
struct Snapshot {
    /// Indexed by wire ID. [`None`] is an ID whose forward is no longer configured.
    forwards: Vec<Option<Forward>>,
    /// The configured forwards sorted by name, the source every catalog is built from.
    advertised: Vec<AdvertisedForward>,
    clients: HashMap<EndpointId, Arc<Client>>,
}

/// State keyed by identity rather than by configuration generation.
///
/// A forward name that is deleted keeps its ID reserved so that re-adding it later cannot make a
/// stale client reach a different backend. Client budgets are held weakly: active configuration,
/// connections, and streams keep them alive, while later reloads prune identities no longer in
/// use. A reload that fails partway may reserve forward IDs for names it went on to reject, which
/// costs nothing but the reservation.
#[derive(Debug, Default)]
struct Registry {
    forward_ids: HashMap<String, u16>,
    client_slots: HashMap<EndpointId, Weak<ClientSlots>>,
}

impl Registry {
    /// Returns the wire ID this forward name owns for the life of the process.
    fn forward_id(&mut self, name: &str) -> Result<u16> {
        if let Some(id) = self.forward_ids.get(name) {
            return Ok(*id);
        }
        // IDs are handed out densely and never reclaimed, so the count is the next free one.
        let Ok(id) = u16::try_from(self.forward_ids.len()) else {
            bail_any!("at most {} distinct forward names may be configured before a restart", u16::MAX as u32 + 1);
        };
        self.forward_ids.insert(name.to_string(), id);
        Ok(id)
    }

    /// Returns the live budget belonging to this client public key, or creates its first one.
    fn slots_for(&mut self, id: EndpointId) -> Arc<ClientSlots> {
        if let Some(slots) = self.client_slots.get(&id).and_then(Weak::upgrade) {
            return slots;
        }
        let slots = Arc::new(ClientSlots::new());
        self.client_slots.insert(id, Arc::downgrade(&slots));
        slots
    }

    /// Drops identities whose configuration, connections, and streams no longer hold a budget.
    fn prune_client_slots(&mut self) {
        self.client_slots.retain(|_, slots| slots.strong_count() > 0);
    }
}

/// One configured forward and its private backend.
#[derive(Debug, PartialEq, Eq)]
struct Forward {
    name: String,
    target: SocketAddr,
    info: String,
}

/// One authorised client and what it may ask for.
#[derive(Debug)]
struct Client {
    name: String,
    id: EndpointId,
    profile: Arc<AccessProfile>,
    slots: Arc<ClientSlots>,
}

/// The share of the server one client identity may hold at once.
///
/// These are what stop one client denying service to the others, either by reconnecting in a loop
/// or simply by opening every forward it is allowed. They belong to the public key rather than to
/// a configuration generation, so a reload never resets or duplicates a budget.
#[derive(Debug)]
struct ClientSlots {
    connection_slots: Arc<Semaphore>,
    stream_slots: Arc<Semaphore>,
}

impl ClientSlots {
    fn new() -> ClientSlots {
        ClientSlots {
            connection_slots: Arc::new(Semaphore::new(CLIENT_CONNECTION_LIMIT)),
            stream_slots: Arc::new(Semaphore::new(CLIENT_STREAM_LIMIT)),
        }
    }

    fn take(self: &Arc<Self>, kind: Slot) -> Result<ClientPermit, ()> {
        let slots = match kind {
            Slot::Connection => &self.connection_slots,
            Slot::Stream => &self.stream_slots,
        };
        let permit = slots.clone().try_acquire_owned().map_err(|_| ())?;
        Ok(ClientPermit { _permit: permit, _slots: self.clone() })
    }
}

/// A held quota slot keeps its parent budget alive across client removal and re-addition.
#[derive(Debug)]
struct ClientPermit {
    _permit: OwnedSemaphorePermit,
    _slots: Arc<ClientSlots>,
}

/// Immutable authorization and wire catalog shared by every client with the same grants.
#[derive(Debug)]
struct AccessProfile {
    /// Sorted compact IDs, or [`None`] when every configured forward is allowed.
    allowed: Option<Arc<[u16]>>,
    /// Encoded once and handed to QUIC as shared storage for every query response.
    catalog: Bytes,
}

impl AccessProfile {
    fn permits(&self, id: u16) -> bool {
        self.allowed.as_ref().is_none_or(|allowed| allowed.binary_search(&id).is_ok())
    }
}

impl Client {
    fn permits(&self, id: u16) -> bool {
        self.profile.permits(id)
    }

    fn catalog(&self) -> &Bytes {
        &self.profile.catalog
    }
}

/// Which of a client's two budgets to draw from.
#[derive(Clone, Copy)]
enum Slot {
    Connection,
    Stream,
}

/// Turns one parsed configuration file into the snapshot the server serves from.
///
/// Wire IDs come from `registry` rather than from the order forwards appear in, so a name keeps
/// its ID across a reload. Reassigning them would silently reroute the clients that are already
/// connected, since each caches the catalog it was given for the life of its connection.
fn build_snapshot(registry: &mut Registry, config: config::Config) -> Result<Snapshot> {
    registry.prune_client_slots();
    let mut forwards: Vec<Option<Forward>> = Vec::new();
    let mut advertised = Vec::with_capacity(config.forwards.len());
    let mut ids = HashMap::with_capacity(config.forwards.len());
    // `config.forwards` is ordered by name, so the catalog is too.
    for (name, forward) in config.forwards {
        let id = registry.forward_id(&name)?;
        let index = id as usize;
        if forwards.len() <= index {
            forwards.resize_with(index + 1, || None);
        }
        advertised.push(AdvertisedForward { id, name: name.clone(), info: forward.info.clone() });
        ids.insert(name.clone(), id);
        forwards[index] = Some(Forward { name, target: forward.target, info: forward.info });
    }
    let all = Arc::new(AccessProfile { allowed: None, catalog: Bytes::from(encode_forwards(&advertised).anyerr()?) });

    // Profiles are keyed by their normalized ID set so repeated or reordered allow-lists
    // share both the authorization index and the encoded catalog.
    let mut profiles: HashMap<Arc<[u16]>, Arc<AccessProfile>> = HashMap::new();
    let mut clients = HashMap::with_capacity(config.clients.len());
    for client in config.clients {
        let profile = match client.allow {
            None => all.clone(),
            Some(names) => {
                // Resolved against the forwards configured now, not against every name the
                // registry has seen, so an `allow` entry naming a deleted forward grants nothing.
                let mut allowed = Vec::with_capacity(names.len());
                for name in names {
                    if let Some(id) = ids.get(&name) {
                        allowed.push(*id);
                    }
                }
                allowed.sort_unstable();
                allowed.dedup();
                if allowed.len() == advertised.len() {
                    all.clone()
                } else {
                    let allowed: Arc<[u16]> = allowed.into();
                    if let Some(profile) = profiles.get(&allowed) {
                        profile.clone()
                    } else {
                        let catalog: Vec<_> = advertised
                            .iter()
                            .filter(|forward| allowed.binary_search(&forward.id).is_ok())
                            .cloned()
                            .collect();
                        let profile = Arc::new(AccessProfile {
                            allowed: Some(allowed.clone()),
                            catalog: Bytes::from(encode_forwards(&catalog).anyerr()?),
                        });
                        profiles.insert(allowed, profile.clone());
                        profile
                    }
                }
            }
        };
        let slots = registry.slots_for(client.id);
        clients.insert(client.id, Arc::new(Client { name: client.name, id: client.id, profile, slots }));
    }

    Ok(Snapshot { forwards, advertised, clients })
}

impl Server {
    fn new(config: config::Config) -> Result<Server> {
        let identity = config.key.public();
        let mut registry = Registry::default();
        let snapshot = build_snapshot(&mut registry, config)?;
        Ok(Server {
            identity,
            config: RwLock::new(Arc::new(snapshot)),
            registry: Mutex::new(registry),
            connection_slots: Arc::new(Semaphore::new(CONNECTION_LIMIT)),
            stream_slots: Arc::new(Semaphore::new(STREAM_LIMIT)),
            stop_accepting_streams: CancellationToken::new(),
            stream_acceptors: TaskTracker::new(),
            forwards_running: TaskTracker::new(),
        })
    }

    /// The configuration in force right now.
    fn snapshot(&self) -> Arc<Snapshot> {
        self.config.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn access(&self, id: EndpointId) -> Option<Arc<Client>> {
        self.snapshot().access(id)
    }

    /// Re-reads the configuration file and swaps it in, returning what changed.
    ///
    /// Connections and the streams already copying bytes over them are left alone. New streams
    /// are authorised against the new configuration, so narrowing an `allow` list or deleting a
    /// client takes effect without cutting off a transfer in progress.
    ///
    /// # Errors
    ///
    /// Returns the parse or validation failure without disturbing the running configuration. The
    /// server's `key` cannot change, since its endpoint is already bound to that identity.
    fn reload(&self, path: &Path) -> Result<Changes> {
        let config = config::load(path)?;
        for warning in &config.warnings {
            kvlog::warn!("configuration warning", detail = %warning);
        }
        if config.key.public() != self.identity {
            bail_any!("the server identity cannot change while it is running, restart to change `key`");
        }
        // The registry lock serializes reloads but is never taken on the serving path. Build and
        // compare while holding it, then keep the configuration write lock to one pointer swap.
        let mut registry = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
        let before = self.snapshot();
        let snapshot = Arc::new(build_snapshot(&mut registry, config)?);
        let changes = Changes::between(&before, &snapshot);
        *self.config.write().unwrap_or_else(PoisonError::into_inner) = snapshot;
        Ok(changes)
    }
}

impl Snapshot {
    fn access(&self, id: EndpointId) -> Option<Arc<Client>> {
        self.clients.get(&id).cloned()
    }

    fn forward(&self, id: u16) -> Option<&Forward> {
        self.forwards.get(id as usize)?.as_ref()
    }

    fn forwards_by_name(&self) -> BTreeMap<&str, &Forward> {
        self.forwards.iter().flatten().map(|forward| (forward.name.as_str(), forward)).collect()
    }

    fn clients_by_name(&self) -> BTreeMap<&str, &Client> {
        self.clients.values().map(|client| (client.name.as_str(), client.as_ref())).collect()
    }
}

/// What one reload changed, for the log lines that report it.
#[derive(Debug, Default, PartialEq, Eq)]
struct Changes {
    forwards_added: Vec<String>,
    forwards_removed: Vec<String>,
    forwards_changed: Vec<String>,
    clients_added: Vec<String>,
    clients_removed: Vec<String>,
    clients_changed: Vec<String>,
}

impl Changes {
    fn between(before: &Snapshot, after: &Snapshot) -> Changes {
        let (old, new) = (before.forwards_by_name(), after.forwards_by_name());
        let mut changes = Changes {
            forwards_added: missing_from(&old, &new),
            forwards_removed: missing_from(&new, &old),
            forwards_changed: differing(&old, &new, |old, new| old != new),
            ..Changes::default()
        };
        let (old, new) = (before.clients_by_name(), after.clients_by_name());
        changes.clients_added = missing_from(&old, &new);
        changes.clients_removed = missing_from(&new, &old);
        // Profiles are rebuilt by every reload, so they are compared by the grants they carry.
        changes.clients_changed = differing(&old, &new, |old, new| {
            old.id != new.id || old.profile.allowed.as_deref() != new.profile.allowed.as_deref()
        });
        changes
    }

    /// The non-empty change lists, each with the name it is logged under.
    fn listed(&self) -> impl Iterator<Item = (&'static str, &[String])> {
        [
            ("forwards added", &self.forwards_added),
            ("forwards removed", &self.forwards_removed),
            ("forwards changed", &self.forwards_changed),
            ("clients added", &self.clients_added),
            ("clients removed", &self.clients_removed),
            ("clients changed", &self.clients_changed),
        ]
        .into_iter()
        .filter(|(_, names)| !names.is_empty())
        .map(|(change, names)| (change, names.as_slice()))
    }

    fn is_empty(&self) -> bool {
        self.listed().next().is_none()
    }
}

/// The keys of `new` that `old` does not have.
fn missing_from<T>(old: &BTreeMap<&str, T>, new: &BTreeMap<&str, T>) -> Vec<String> {
    new.keys().filter(|name| !old.contains_key(*name)).map(|name| name.to_string()).collect()
}

/// The keys of both maps whose values `differs` reports as no longer equivalent.
fn differing<T: Copy>(old: &BTreeMap<&str, T>, new: &BTreeMap<&str, T>, differs: impl Fn(T, T) -> bool) -> Vec<String> {
    let mut names = Vec::new();
    for (name, new) in new {
        let Some(old) = old.get(name) else {
            continue;
        };
        if differs(*old, *new) {
            names.push(name.to_string());
        }
    }
    names
}

/// Rejects clients that are not in the configuration before a connection is established.
#[derive(Debug)]
struct Admission {
    server: Arc<Server>,
}

impl EndpointHooks for Admission {
    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        let id = conn.remote_id();
        if self.server.access(id).is_some() {
            return AfterHandshakeOutcome::Accept;
        }
        kvlog::warn!("rejected unknown client", client = %id);
        AfterHandshakeOutcome::Reject {
            error_code: VarInt::from_u32(CLOSE_UNAUTHORISED),
            reason: b"not authorised".to_vec(),
        }
    }
}

/// Hands connections for [`ALPN`] to the [`Server`].
#[derive(Debug, Clone)]
struct Handler(Arc<Server>);

impl ProtocolHandler for Handler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let server = &self.0;
        let _acceptor = server.stream_acceptors.token();
        if server.stop_accepting_streams.is_cancelled() {
            return Ok(());
        }
        let id = connection.remote_id();
        let Ok(_connection_permit) = server.connection_slots.clone().try_acquire_owned() else {
            kvlog::warn!("connection refused, server connection limit reached", client = %id);
            connection.close(VarInt::from_u32(CLOSE_BUSY), b"connection limit reached");
            return Ok(());
        };
        // `Admission` rejects unknown clients during the handshake, so this normally cannot fail.
        // A reload landing between that and here can still withdraw what it accepted on.
        let Some(access) = server.access(id) else {
            kvlog::warn!("connection refused, client is no longer authorised", client = %id);
            connection.close(VarInt::from_u32(CLOSE_UNAUTHORISED), b"not authorised");
            return Ok(());
        };
        let Ok(_client_permit) = access.slots.take(Slot::Connection) else {
            kvlog::warn!(
                "connection refused, client connection limit reached",
                client = %id,
                name = access.name.as_str(),
            );
            connection.close(VarInt::from_u32(CLOSE_BUSY), b"client connection limit reached");
            return Ok(());
        };
        kvlog::info!("client connected", client = %id, name = access.name.as_str());
        let path = watch_path(&connection, id);
        // Everything below re-reads authorization per stream. This one only settled the budget.
        drop(access);

        loop {
            let accepted = tokio::select! {
                biased;
                _ = server.stop_accepting_streams.cancelled() => return Ok(()),
                accepted = connection.accept_bi() => accepted,
            };
            let (send, recv) = match accepted {
                Ok(streams) => streams,
                Err(err) => {
                    kvlog::info!("client disconnected", client = %id, reason = %err);
                    return Ok(());
                }
            };
            let Ok(stream_permit) = server.stream_slots.clone().try_acquire_owned() else {
                kvlog::warn!("stream refused, server forwarding limit reached", client = %id);
                reject(send, recv, RESET_BUSY);
                continue;
            };
            // Settle the client's resource budget when the stream is accepted, but do not carry
            // this access decision into the request. `stream` authorises again after reading the
            // complete header so a reload can still revoke a pre-opened stream.
            let Some(budget) = server.access(id) else {
                kvlog::warn!("stream refused, client is no longer authorised", client = %id);
                reject(send, recv, RESET_FORBIDDEN);
                continue;
            };
            let Ok(client_stream_permit) = budget.slots.take(Slot::Stream) else {
                kvlog::warn!(
                    "stream refused, client forwarding limit reached",
                    client = %id,
                    name = budget.name.as_str(),
                );
                reject(send, recv, RESET_BUSY);
                continue;
            };
            let forwarding = {
                let server = server.clone();
                let path = path.clone();
                async move {
                    let _stream_permit = stream_permit;
                    let _client_stream_permit = client_stream_permit;
                    if let Err(err) = stream(server, id, path, send, recv).await {
                        kvlog::warn!("stream failed", client = %id, error = %err);
                    }
                }
            };
            server.forwards_running.spawn(forwarding);
        }
    }

    /// Lets forwards that are mid-copy finish before the endpoint tears their streams down.
    async fn shutdown(&self) {
        let server = &self.0;
        server.stop_accepting_streams.cancel();
        server.stream_acceptors.close();
        server.stream_acceptors.wait().await;
        let running = &server.forwards_running;
        running.close();
        if timeout(SHUTDOWN_DRAIN_TIMEOUT, running.wait()).await.is_err() {
            kvlog::warn!("forwards still running at shutdown, cutting them off", forwards = running.len(),);
        }
    }
}

async fn stream(
    server: Arc<Server>,
    client: EndpointId,
    path: PathWatch,
    mut send: SendStream,
    mut recv: RecvStream,
) -> Result<()> {
    let mut kind = [0u8; 1];
    match timeout(STREAM_HEADER_TIMEOUT, recv.read_exact(&mut kind)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            kvlog::warn!("malformed stream header", client = %client, error = %err);
            reject(send, recv, RESET_PROTOCOL);
            return Ok(());
        }
        Err(_) => {
            kvlog::warn!("stream header timed out", client = %client);
            reject(send, recv, RESET_PROTOCOL);
            return Ok(());
        }
    }
    let forward_id = match kind[0] {
        STREAM_QUERY => None,
        STREAM_OPEN => {
            let mut id = [0u8; 2];
            match timeout(STREAM_HEADER_TIMEOUT, recv.read_exact(&mut id)).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    kvlog::warn!("malformed open header", client = %client, error = %err);
                    reject(send, recv, RESET_PROTOCOL);
                    return Ok(());
                }
                Err(_) => {
                    kvlog::warn!("open header timed out", client = %client);
                    reject(send, recv, RESET_PROTOCOL);
                    return Ok(());
                }
            }
            Some(u16::from_be_bytes(id))
        }
        _ => {
            reject(send, recv, RESET_PROTOCOL);
            return Ok(());
        }
    };

    // Authorization is deliberately read only after the complete request is available. A peer
    // cannot pre-open an idle stream and retain permissions across a reload.
    let snapshot = server.snapshot();
    let Some(access) = snapshot.access(client) else {
        kvlog::warn!("stream refused, client is no longer authorised", client = %client);
        reject(send, recv, RESET_FORBIDDEN);
        return Ok(());
    };
    if let Some(id) = forward_id {
        open(&snapshot, &access, client, &path, id, send, recv).await
    } else {
        send.write_chunk(access.catalog().clone()).await.anyerr()?;
        send.finish().anyerr()?;
        Ok(())
    }
}

async fn open(
    snapshot: &Snapshot,
    access: &Client,
    client: EndpointId,
    path: &PathWatch,
    id: u16,
    send: SendStream,
    recv: RecvStream,
) -> Result<()> {
    let Some(forward) = snapshot.forward(id) else {
        kvlog::warn!(
            "refused forward, no such ID",
            client = %client,
            name = access.name.as_str(),
            forward_id = id,
        );
        reject(send, recv, RESET_UNKNOWN_FORWARD);
        return Ok(());
    };
    if !access.permits(id) {
        kvlog::warn!(
            "refused forward, not allowed",
            client = %client,
            name = access.name.as_str(),
            forward = forward.name.as_str(),
            forward_id = id,
        );
        reject(send, recv, RESET_FORBIDDEN);
        return Ok(());
    }
    let backend = forward.target;

    let tcp = match timeout(BACKEND_CONNECT_TIMEOUT, TcpStream::connect(backend)).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(err)) => {
            kvlog::warn!(
                "backend unreachable",
                client = %client,
                name = access.name.as_str(),
                forward = forward.name.as_str(),
                backend = %backend,
                error = %err,
            );
            reject(send, recv, RESET_UNREACHABLE);
            return Ok(());
        }
        Err(_) => {
            kvlog::warn!(
                "backend connection timed out",
                client = %client,
                name = access.name.as_str(),
                forward = forward.name.as_str(),
                backend = %backend,
            );
            reject(send, recv, RESET_UNREACHABLE);
            return Ok(());
        }
    };
    tcp.set_nodelay(true).ok();
    kvlog::info!(
        "proxying TCP connection",
        client = %client,
        name = access.name.as_str(),
        forward = forward.name.as_str(),
        forward_id = id,
        backend = %backend,
        path = path.kind().as_str(),
    );
    forward_bidi(tcp, recv, send).await.anyerr()?;
    Ok(())
}

fn watch_path(connection: &Connection, client: EndpointId) -> PathWatch {
    watch_connection_path(connection, move |kind, path| match kind {
        PathKind::P2p => kvlog::info!("P2P connection active", client = %client, path = %path),
        PathKind::Relay => kvlog::info!("relay proxy active", client = %client, path = %path),
        PathKind::Custom | PathKind::Unknown => {
            kvlog::info!("custom transport active", client = %client, path = %path)
        }
    })
}

fn reject(mut send: SendStream, mut recv: RecvStream, code: u32) {
    send.reset(VarInt::from_u32(code)).ok();
    recv.stop(VarInt::from_u32(code)).ok();
}

#[cfg(test)]
mod tests {
    use super::*;
    use am_proto::decode_forwards;

    fn forward(target: &str, info: &str) -> config::Forward {
        config::Forward { target: target.parse().unwrap(), info: info.to_string() }
    }

    fn server(clients: Vec<config::Client>) -> Server {
        Server::new(config::Config {
            key: SecretKey::generate(),
            forwards: BTreeMap::from([
                ("admin-http".to_string(), forward("127.0.0.1:8080", "Admin")),
                ("ssh".to_string(), forward("127.0.0.1:8081", "")),
            ]),
            clients,
            warnings: Vec::new(),
        })
        .unwrap()
    }

    fn client(allow: Option<Vec<&str>>) -> (EndpointId, config::Client) {
        let id = SecretKey::generate().public();
        let allow = allow.map(|allow| allow.into_iter().map(str::to_string).collect());
        (id, config::Client { name: "alice".to_string(), id, allow })
    }

    fn catalog(access: &Client) -> Vec<AdvertisedForward> {
        decode_forwards(access.catalog()).unwrap()
    }

    /// The two forwards the reload tests start from, written the way an operator would.
    const FORWARDS: &str = "[forward.admin-http]\ntarget = \"127.0.0.1:8080\"\ninfo = \"Admin\"\n\
                            [forward.ssh]\ntarget = \"127.0.0.1:8081\"\n";

    /// A configuration file on disk that a test can rewrite and ask the server to reload.
    ///
    /// Reload reads the file itself, so going through one is what exercises the whole path:
    /// parsing, the identity check, and leaving the running configuration alone on failure.
    struct ConfigFile {
        path: PathBuf,
        key: SecretKey,
    }

    impl ConfigFile {
        fn new(body: &str) -> ConfigFile {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let unique = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let file = ConfigFile {
                path: std::env::temp_dir().join(format!("am-server-{}-{unique}.toml", std::process::id())),
                key: SecretKey::generate(),
            };
            file.write_with_key(&file.key, body);
            file
        }

        fn write(&self, body: &str) {
            self.write_with_key(&self.key, body);
        }

        fn write_with_key(&self, key: &SecretKey, body: &str) {
            let key = data_encoding::HEXLOWER.encode(&key.to_bytes());
            std::fs::write(&self.path, format!("key = \"{key}\"\n{body}")).unwrap();
        }

        fn serve(&self) -> Server {
            Server::new(config::load(&self.path).unwrap()).unwrap()
        }

        /// Rewrites the file and reloads it, asserting the reload succeeded.
        fn reload(&self, server: &Server, body: &str) -> Changes {
            self.write(body);
            server.reload(&self.path).unwrap()
        }
    }

    impl Drop for ConfigFile {
        fn drop(&mut self) {
            std::fs::remove_file(&self.path).ok();
        }
    }

    /// The wire ID a forward name currently holds, or [`None`] when it is not configured.
    fn id_of(snapshot: &Snapshot, name: &str) -> Option<u16> {
        snapshot.advertised.iter().find(|forward| forward.name == name).map(|forward| forward.id)
    }

    fn client_section(name: &str, key: EndpointId, allow: Option<&str>) -> String {
        let allow = allow.map(|allow| format!("allow = [{allow}]\n")).unwrap_or_default();
        format!("[client.{name}]\nkey = \"{key}\"\n{allow}")
    }

    #[test]
    fn denies_unlisted_clients_by_default() {
        let server = server(Vec::new());
        assert!(server.access(SecretKey::generate().public()).is_none());
    }

    #[test]
    fn enforces_per_client_forwards() {
        let (key, alice) = client(Some(vec!["admin-http"]));
        let server = server(vec![alice]);
        let access = server.access(key).unwrap();
        assert!(access.permits(0));
        assert!(!access.permits(1));
        assert!(server.access(SecretKey::generate().public()).is_none());
    }

    /// The query reply drives the client's start-up check, so it has to list exactly the
    /// forwards this client can actually open, and each of those has to resolve to a backend.
    #[test]
    fn the_query_reply_lists_exactly_the_openable_forwards() {
        let (key, alice) = client(Some(vec!["ssh"]));
        let server = server(vec![alice]);
        let access = server.access(key).unwrap();

        assert_eq!(catalog(&access), vec![AdvertisedForward { id: 1, name: "ssh".into(), info: String::new() }]);
        let snapshot = server.snapshot();
        assert_eq!(snapshot.forward(1).map(|forward| forward.target), "127.0.0.1:8081".parse().ok());
        assert!(snapshot.forward(2).is_none());
        assert_eq!(access.name.as_str(), "alice");
    }

    /// An `allow` entry naming a missing forward is accepted by the configuration parser.
    /// It has to stay harmless: the name is never advertised and opening it is still refused.
    #[test]
    fn an_allow_entry_without_a_forward_grants_nothing() {
        let (key, alice) = client(Some(vec!["admin-http", "missing"]));
        let server = server(vec![alice]);
        let access = server.access(key).unwrap();

        assert_eq!(catalog(&access)[0].name, "admin-http");
        assert!(access.permits(0));
        assert!(!access.permits(1));
        assert!(id_of(&server.snapshot(), "missing").is_none());
    }

    /// An empty `allow` list authorises the client but grants no forward, which is different
    /// from omitting `allow` entirely.
    #[test]
    fn an_empty_allow_list_authorises_a_client_with_no_forwards() {
        let (key, alice) = client(Some(Vec::new()));
        let restricted = server(vec![alice]);
        let access = restricted.access(key).unwrap();
        assert!(catalog(&access).is_empty());
        assert!(!access.permits(0));

        let (key, alice) = client(None);
        let unrestricted = server(vec![alice]);
        let access = unrestricted.access(key).unwrap();
        assert_eq!(
            catalog(&access).iter().map(|forward| forward.name.as_str()).collect::<Vec<_>>(),
            vec!["admin-http", "ssh"]
        );
    }

    #[test]
    fn normalized_access_profiles_share_their_authorization_and_catalog_storage() {
        let (first_key, first) = client(Some(vec!["ssh", "ssh", "missing"]));
        let (second_key, mut second) = client(Some(vec!["missing", "ssh"]));
        second.name = "bob".into();
        let server = server(vec![first, second]);
        let first = server.access(first_key).unwrap();
        let second = server.access(second_key).unwrap();

        assert!(Arc::ptr_eq(&first.profile, &second.profile));
        let first_catalog = first.catalog().clone();
        let second_catalog = second.catalog().clone();
        assert_eq!(first_catalog.as_ptr(), second_catalog.as_ptr());
        assert_eq!(catalog(&first), vec![AdvertisedForward { id: 1, name: "ssh".into(), info: String::new() }]);
    }

    /// A listed client must run out of its own slots before it can exhaust the server wide
    /// ones, otherwise one client reconnecting in a loop denies service to every other.
    #[test]
    fn a_listed_client_cannot_take_more_than_its_own_share() {
        let (key, alice) = client(None);
        let server = server(vec![alice]);
        let slots = server.access(key).unwrap().slots.clone();

        let mut held = Vec::new();
        for _ in 0..CLIENT_CONNECTION_LIMIT {
            held.push(slots.take(Slot::Connection).expect("within the client's own limit"));
        }
        assert!(slots.take(Slot::Connection).is_err(), "a client took more connections than its own limit");
        assert_eq!(
            server.connection_slots.available_permits(),
            CONNECTION_LIMIT,
            "the per-client limit bit only after the server wide slots were spent"
        );

        drop(held);
        assert!(slots.take(Slot::Connection).is_ok(), "slots were not returned");
    }

    /// Wire IDs are what a connected client sends, and it caches the catalog it was given for the
    /// life of its connection. A reload that renumbered them would silently route that client to
    /// somebody else's backend, so a name has to keep its ID however the file is reordered.
    #[test]
    fn a_forward_keeps_its_wire_id_when_another_is_added_before_it() {
        let file = ConfigFile::new("[forward.ssh]\ntarget = \"127.0.0.1:8081\"\n");
        let server = file.serve();
        let ssh = id_of(&server.snapshot(), "ssh").unwrap();

        file.reload(&server, FORWARDS);

        let snapshot = server.snapshot();
        assert_eq!(id_of(&snapshot, "ssh"), Some(ssh), "`ssh` was renumbered by a reload");
        assert_eq!(snapshot.forward(ssh).map(|forward| forward.name.as_str()), Some("ssh"));
        // `admin-http` sorts first, which is exactly the position that used to define the ID.
        let admin = id_of(&snapshot, "admin-http").unwrap();
        assert_ne!(admin, ssh, "a new forward took an ID that was already in use");
        assert_eq!(snapshot.forward(admin).map(|forward| forward.name.as_str()), Some("admin-http"));
    }

    /// A deleted forward's ID must not be handed to some other name, or a client that still has
    /// the old catalog would reach the wrong backend. Giving it back to its own name is safe,
    /// since that is the forward the client asked for in the first place.
    #[test]
    fn a_deleted_forward_retires_its_id_and_takes_it_back_when_readded() {
        let file = ConfigFile::new(FORWARDS);
        let server = file.serve();
        let ssh = id_of(&server.snapshot(), "ssh").unwrap();

        file.reload(&server, "[forward.admin-http]\ntarget = \"127.0.0.1:8080\"\ninfo = \"Admin\"\n");
        assert!(server.snapshot().forward(ssh).is_none(), "a deleted forward still resolves");

        file.reload(
            &server,
            "[forward.admin-http]\ntarget = \"127.0.0.1:8080\"\ninfo = \"Admin\"\n\
                              [forward.web]\ntarget = \"127.0.0.1:8082\"\n",
        );
        let snapshot = server.snapshot();
        assert_ne!(id_of(&snapshot, "web"), Some(ssh), "a retired ID was reused by a different forward");
        assert!(snapshot.forward(ssh).is_none());

        file.reload(&server, FORWARDS);
        assert_eq!(id_of(&server.snapshot(), "ssh"), Some(ssh), "`ssh` did not regain its own ID");
    }

    /// Slots belong to a client identity, not to a generation of the configuration file. Even a
    /// removal and re-addition must reuse the live budget while old work still holds permits.
    #[test]
    fn a_reload_does_not_hand_a_client_a_second_budget() {
        let alice = SecretKey::generate().public();
        let file = ConfigFile::new(&format!("{FORWARDS}{}", client_section("alice", alice, None)));
        let server = file.serve();
        let Some(before) = server.access(alice) else {
            panic!("alice was not authorised");
        };

        let mut held = Vec::new();
        for _ in 0..CLIENT_CONNECTION_LIMIT {
            held.push(before.slots.take(Slot::Connection).expect("within the client's own limit"));
        }

        file.reload(&server, FORWARDS);
        assert!(server.access(alice).is_none(), "alice remained authorised after removal");
        drop(before);
        file.reload(&server, &format!("{FORWARDS}{}", client_section("alice", alice, Some("\"ssh\""))));

        let Some(after) = server.access(alice) else {
            panic!("alice lost her authorisation");
        };
        assert!(after.slots.take(Slot::Connection).is_err(), "the reload gave alice a second budget");
        drop(held);
        assert!(after.slots.take(Slot::Connection).is_ok(), "slots were not returned");
    }

    #[test]
    fn reload_prunes_a_deleted_clients_unused_budget() {
        let alice = SecretKey::generate().public();
        let file = ConfigFile::new(&format!("{FORWARDS}{}", client_section("alice", alice, None)));
        let server = file.serve();

        file.reload(&server, FORWARDS);
        // Pruning runs while building the next generation, after the removed snapshot is gone.
        file.reload(&server, FORWARDS);

        let registry = server.registry.lock().unwrap();
        assert!(!registry.client_slots.contains_key(&alice), "alice's dead budget was retained");
    }

    /// A config file saved mid-edit must not take a serving process down with it.
    #[test]
    fn a_failed_reload_keeps_the_running_configuration() {
        let file = ConfigFile::new(FORWARDS);
        let server = file.serve();
        let before = id_of(&server.snapshot(), "ssh");

        file.write("this is not toml = = =");
        let err = server.reload(&file.path).unwrap_err();
        assert!(err.to_string().contains(&file.path.display().to_string()), "{err:#}");
        assert_eq!(id_of(&server.snapshot(), "ssh"), before, "a failed reload disturbed the configuration");

        file.reload(&server, FORWARDS);
        assert_eq!(id_of(&server.snapshot(), "ssh"), before);
    }

    /// The endpoint is already bound to the key in the file, so a reload cannot adopt a new one.
    /// Accepting it silently would leave the server serving an identity no client is dialling.
    #[test]
    fn a_reload_refuses_a_new_server_identity() {
        let file = ConfigFile::new(FORWARDS);
        let server = file.serve();

        file.write_with_key(&SecretKey::generate(), FORWARDS);
        let err = server.reload(&file.path).unwrap_err();
        assert!(err.to_string().contains("identity cannot change"), "{err:#}");
        assert_eq!(server.snapshot().advertised.len(), 2, "a refused reload disturbed the configuration");
    }

    /// Adding a client is the case that most wants a reload, and narrowing one is what makes the
    /// per-stream authorization check worth doing.
    #[test]
    fn a_reload_adds_a_client_and_narrows_another() {
        let alice = SecretKey::generate().public();
        let bob = SecretKey::generate().public();
        let file = ConfigFile::new(&format!("{FORWARDS}{}", client_section("alice", alice, None)));
        let server = file.serve();
        assert!(server.access(bob).is_none(), "bob was authorised before he was configured");

        let changes = file.reload(
            &server,
            &format!(
                "{FORWARDS}{}{}",
                client_section("alice", alice, Some("\"ssh\"")),
                client_section("bob", bob, None)
            ),
        );

        let snapshot = server.snapshot();
        let admin = id_of(&snapshot, "admin-http").unwrap();
        let ssh = id_of(&snapshot, "ssh").unwrap();
        let access = server.access(alice).unwrap();
        assert!(!access.permits(admin), "alice kept a grant the reload took away");
        assert!(access.permits(ssh));
        assert_eq!(catalog(&access).iter().map(|forward| forward.name.as_str()).collect::<Vec<_>>(), vec!["ssh"]);
        assert!(server.access(bob).is_some(), "bob was not authorised by the reload");
        assert_eq!(changes.clients_added, vec!["bob".to_string()]);
        assert_eq!(changes.clients_changed, vec!["alice".to_string()]);
        assert!(changes.clients_removed.is_empty(), "{changes:?}");
    }

    /// A removed client keeps whatever it is already doing, but `access` is what every new stream
    /// consults, so it has to stop recognising the key at once.
    #[test]
    fn a_removed_client_stops_being_recognised() {
        let alice = SecretKey::generate().public();
        let file = ConfigFile::new(&format!("{FORWARDS}{}", client_section("alice", alice, None)));
        let server = file.serve();
        assert!(server.access(alice).is_some());

        let changes = file.reload(&server, FORWARDS);

        assert!(server.access(alice).is_none(), "a removed client is still authorised");
        assert_eq!(changes.clients_removed, vec!["alice".to_string()]);
    }

    /// Receiving the QUIC stream is not enough to preserve access: a client can open one and
    /// withhold its forward ID until after an operator revokes it.
    #[tokio::test]
    async fn a_preopened_stream_is_authorised_after_its_complete_request_arrives() {
        timeout(ONLINE_TIMEOUT, async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let forward = format!("[forward.web]\ntarget = \"{}\"\n", backend.local_addr().unwrap());
            let alice = SecretKey::generate();
            let file = ConfigFile::new(&format!("{forward}{}", client_section("alice", alice.public(), None)));
            let server = Arc::new(file.serve());

            let endpoint = Endpoint::builder(presets::N0DisableRelay)
                .clear_address_lookup()
                .secret_key(file.key.clone())
                .alpns(vec![ALPN.to_vec()])
                .transport_config(transport_config(STREAMS_PER_CONNECTION))
                .bind()
                .await
                .unwrap();
            let peer = Endpoint::builder(presets::N0DisableRelay)
                .clear_address_lookup()
                .secret_key(alice)
                .transport_config(transport_config(0))
                .bind()
                .await
                .unwrap();
            let accepting = async { endpoint.accept().await.unwrap().await.unwrap() };
            let (from_peer, from_server) = tokio::join!(peer.connect(endpoint.addr(), ALPN), accepting);
            let from_peer = from_peer.unwrap();
            let serving = tokio::spawn({
                let server = server.clone();
                async move { Handler(server).accept(from_server).await }
            });

            let (mut send, mut recv) = from_peer.open_bi().await.unwrap();
            send.write_all(&[STREAM_OPEN]).await.unwrap();
            for _ in 0..100 {
                if server.stream_slots.available_permits() == STREAM_LIMIT - 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(
                server.stream_slots.available_permits(),
                STREAM_LIMIT - 1,
                "the server did not begin reading the partial request"
            );

            let id = id_of(&server.snapshot(), "web").unwrap();
            file.reload(&server, &forward);
            send.write_all(&id.to_be_bytes()).await.unwrap();
            send.finish().unwrap();

            assert!(recv.read_to_end(1).await.is_err(), "the revoked request was not reset");
            assert!(
                timeout(Duration::from_millis(50), backend.accept()).await.is_err(),
                "a stream opened before the reload reached the backend after its client was revoked"
            );

            from_peer.close(VarInt::from_u32(0), b"test complete");
            serving.await.unwrap().unwrap();
            peer.close().await;
            endpoint.close().await;
        })
        .await
        .expect("pre-opened stream scenario timed out");
    }

    /// The reload log is the only place an operator sees what a `systemctl reload` actually did.
    #[test]
    fn a_reload_reports_what_it_changed() {
        let file = ConfigFile::new(FORWARDS);
        let server = file.serve();

        assert!(file.reload(&server, FORWARDS).is_empty(), "an unchanged file reported changes");

        let changes = file.reload(
            &server,
            "[forward.admin-http]\ntarget = \"192.168.0.2:3249\"\ninfo = \"Admin\"\n\
             [forward.web]\ntarget = \"127.0.0.1:8082\"\n",
        );
        assert_eq!(changes.forwards_added, vec!["web".to_string()]);
        assert_eq!(changes.forwards_removed, vec!["ssh".to_string()]);
        assert_eq!(changes.forwards_changed, vec!["admin-http".to_string()]);
        assert_eq!(
            changes.listed().map(|(change, _)| change).collect::<Vec<_>>(),
            vec!["forwards added", "forwards removed", "forwards changed"]
        );
    }

    /// A forward retargeted by a reload has to be dialled at its new backend by the next stream,
    /// which is the point of reloading at all.
    #[test]
    fn a_retargeted_forward_resolves_to_its_new_backend() {
        let file = ConfigFile::new(FORWARDS);
        let server = file.serve();
        let ssh = id_of(&server.snapshot(), "ssh").unwrap();
        assert_eq!(server.snapshot().forward(ssh).map(|forward| forward.target), "127.0.0.1:8081".parse().ok());

        file.reload(
            &server,
            "[forward.admin-http]\ntarget = \"127.0.0.1:8080\"\ninfo = \"Admin\"\n\
             [forward.ssh]\ntarget = \"192.168.0.2:22\"\n",
        );

        assert_eq!(server.snapshot().forward(ssh).map(|forward| forward.target), "192.168.0.2:22".parse().ok());
    }

    /// [`Admission`] runs during `incoming.await`, so a rejected client never reaches `accept`.
    /// The identity check inside `accept` covers only the reload that lands between the two,
    /// which is why it closes the connection rather than assuming it cannot happen.
    #[tokio::test]
    async fn admission_rejects_before_the_connection_is_handed_over() {
        let listed = SecretKey::generate();
        let server =
            Arc::new(server(vec![config::Client { name: "alice".to_string(), id: listed.public(), allow: None }]));
        let endpoint = Endpoint::builder(presets::N0DisableRelay)
            .clear_address_lookup()
            .alpns(vec![ALPN.to_vec()])
            .hooks(Admission { server: server.clone() })
            .bind()
            .await
            .unwrap();

        let accepting = tokio::spawn({
            let endpoint = endpoint.clone();
            async move { endpoint.accept().await.unwrap().await.map(|_| ()) }
        });

        let stranger = Endpoint::builder(presets::N0DisableRelay).clear_address_lookup().bind().await.unwrap();
        let refused = stranger.connect(endpoint.addr(), ALPN).await.unwrap();

        assert!(accepting.await.unwrap().is_err(), "`accept` was handed a rejected connection");

        // The close races the handshake, so the client learns about it from its first query
        // rather than from `connect`. This is the signal `am-client` reports to the user.
        let query = async {
            let (mut send, mut recv) = refused.open_bi().await.anyerr()?;
            send.write_all(&[STREAM_QUERY]).await.anyerr()?;
            send.finish().anyerr()?;
            recv.read_to_end(2).await.anyerr()
        };
        let query: Result<Vec<u8>> = timeout(ONLINE_TIMEOUT, query).await.unwrap();
        assert!(query.is_err(), "an unlisted client got a query reply");
        let Some(iroh::endpoint::ConnectionError::ApplicationClosed(close)) = refused.close_reason() else {
            panic!("an unlisted client was not closed out");
        };
        assert_eq!(close.error_code.into_inner(), u64::from(CLOSE_UNAUTHORISED));

        stranger.close().await;
        endpoint.close().await;
    }

    #[tokio::test]
    async fn handler_shutdown_stops_established_stream_acceptors_before_draining() {
        timeout(ONLINE_TIMEOUT, async {
            let peer = Endpoint::builder(presets::N0DisableRelay).clear_address_lookup().bind().await.unwrap();
            let server =
                Arc::new(server(vec![config::Client { name: "peer".to_string(), id: peer.id(), allow: None }]));
            let endpoint = Endpoint::builder(presets::N0DisableRelay)
                .clear_address_lookup()
                .alpns(vec![ALPN.to_vec()])
                .bind()
                .await
                .unwrap();
            let accepting = async { endpoint.accept().await.unwrap().await.unwrap() };
            let (from_peer, from_server) = tokio::join!(peer.connect(endpoint.addr(), ALPN), accepting);
            let from_peer = from_peer.unwrap();

            let handler = Handler(server.clone());
            let serving = tokio::spawn(async move { handler.accept(from_server).await.unwrap() });
            for _ in 0..100 {
                if server.stream_acceptors.len() == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(server.stream_acceptors.len(), 1, "the connection never began accepting streams");

            Handler(server.clone()).shutdown().await;
            serving.await.unwrap();
            assert!(server.stream_acceptors.is_closed());
            assert_eq!(server.stream_acceptors.len(), 0);
            assert!(server.forwards_running.is_closed());
            assert_eq!(server.forwards_running.len(), 0);

            drop(from_peer);
            peer.close().await;
            endpoint.close().await;
        })
        .await
        .expect("handler shutdown scenario timed out");
    }

    #[tokio::test]
    async fn handler_shutdown_waits_for_an_active_forward() {
        timeout(ONLINE_TIMEOUT, async {
            let server = Arc::new(server(Vec::new()));
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            server.forwards_running.spawn(async move {
                started_tx.send(()).ok();
                release_rx.await.ok();
            });
            started_rx.await.unwrap();

            let mut shutting_down = tokio::spawn({
                let server = server.clone();
                async move { Handler(server).shutdown().await }
            });
            assert!(
                timeout(Duration::from_millis(50), &mut shutting_down).await.is_err(),
                "shutdown returned while a forward was still active"
            );
            release_tx.send(()).unwrap();
            timeout(ONLINE_TIMEOUT, shutting_down).await.unwrap().unwrap();

            assert!(server.forwards_running.is_closed());
            assert_eq!(server.forwards_running.len(), 0);
        })
        .await
        .expect("forward drain scenario timed out");
    }
}
