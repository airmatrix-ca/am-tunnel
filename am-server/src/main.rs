//! Serves TCP backends over iroh to any number of tunnel clients.

mod config;
mod config_diagnostics;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError, RwLock, Weak},
    time::Duration,
};

use am_proto::private_key;
use am_proto::{
    ALPN, AUTH_FRAME_LEN, AdvertisedForward, AuthFrame, CLOSE_BUSY, CLOSE_PROTOCOL, CLOSE_UNAUTHORISED, OPEN_DENIED,
    OPEN_OK, OPEN_UNREACHABLE, PathKind, PathWatch, RESET_BUSY, RESET_PROTOCOL, STREAMS_PER_CONNECTION, auth_binding,
    decode_open, encode_forwards, forward_bidi, transport_config, watch_connection_path,
};
use bytes::Bytes;
use clap::{Parser, Subcommand};
use iroh::{
    Endpoint, EndpointId, SecretKey,
    endpoint::{Connection, Incoming, RecvStream, SendStream, VarInt, presets},
    protocol::{AcceptError, IncomingFilterOutcome, ProtocolHandler, Router},
};
use n0_error::{Result, StdResultExt, bail_any};
use tokio::{
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, timeout},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const ONLINE_TIMEOUT: Duration = Duration::from_secs(5);
const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const STREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECTION_LIMIT: usize = 64;
const STREAM_LIMIT: usize = 256;
const CLIENT_CONNECTION_LIMIT: usize = 8;
const CLIENT_STREAM_LIMIT: usize = 64;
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
        /// Private identity created by `keygen` and loaded only at startup.
        #[clap(long)]
        identity: PathBuf,
        /// Path of the configuration file.
        config: PathBuf,
    },
    /// Create a private server identity and print its public endpoint ID.
    Keygen { identity: PathBuf },
}

#[tokio::main]
async fn main() {
    let logger = kvlog::spawn_collector_from_env(Some("am-server"), true);
    let args = Args::parse();
    let result = match args.command {
        Command::Serve { identity, config } => serve(&identity, &config).await,
        Command::Keygen { identity } => keygen(&identity),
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

fn keygen(path: &Path) -> Result<()> {
    let key = SecretKey::generate();
    private_key::create(path, &key).with_std_context(|_| format!("creating identity {}", path.display()))?;
    let parent = path.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or(Path::new("."));
    private_key::sync_directory(parent)
        .with_std_context(|_| format!("saving identity directory {}", parent.display()))?;
    println!("{}", key.public());
    Ok(())
}

fn load_identity(path: &Path) -> Result<SecretKey> {
    private_key::load(path).with_std_context(|_| format!("loading identity {}", path.display()))
}

async fn serve(identity_path: &Path, path: &Path) -> Result<()> {
    #[cfg(unix)]
    let signals = ShutdownSignals::new()?;
    let config = config::load(path)?;
    for warning in &config.warnings {
        kvlog::warn!("configuration warning", detail = %warning);
    }
    let key = load_identity(identity_path)?;
    let server = Arc::new(Server::new(key.public(), config)?);
    // One inbound stream is all an unauthenticated peer gets. `Handler::accept` raises the grant
    // to `STREAMS_PER_CONNECTION` once a connection has proved a configured pairing key.
    let endpoint = Endpoint::builder(presets::N0).secret_key(key).transport_config(transport_config(1)).bind().await?;

    if timeout(ONLINE_TIMEOUT, endpoint.online()).await.is_err() {
        kvlog::warn!("no home relay yet, continuing anyway", connectivity = "degraded");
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
    for forward in snapshot.forwards.values() {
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
    until_shutdown(&server, path, router.endpoint(), signals).await?;
    #[cfg(not(unix))]
    until_shutdown(&server, path, router.endpoint()).await?;
    kvlog::info!("shutting down, draining active forwards");
    router.shutdown().await.anyerr()?;
    Ok(())
}

/// Reloads on every `SIGHUP` and returns once the process is asked to stop.
///
/// A failed reload is reported and the running configuration is left in place, so a config file
/// saved mid-edit cannot take a serving process down.
#[cfg(unix)]
async fn until_shutdown(server: &Server, path: &Path, endpoint: &Endpoint, mut signals: ShutdownSignals) -> Result<()> {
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
            _ = endpoint.closed() => bail_any!("endpoint/router terminated unexpectedly"),
        }
    }
}

#[cfg(not(unix))]
async fn until_shutdown(_server: &Server, _path: &Path, endpoint: &Endpoint) -> Result<()> {
    tokio::select! {
        result = tokio::signal::ctrl_c() => result.anyerr(),
        _ = endpoint.closed() => bail_any!("endpoint/router terminated unexpectedly"),
    }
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
    /// Configured forwards resolved directly by their validated wire names.
    forwards: HashMap<String, Forward>,
    /// The configured forwards sorted by name, the source every catalog is built from.
    advertised: Vec<AdvertisedForward>,
    clients: HashMap<EndpointId, Arc<Client>>,
}

/// State keyed by pairing key rather than by configuration generation.
///
/// Client budgets are held weakly so reload cannot create a second quota for a pairing key.
#[derive(Debug, Default)]
struct Registry {
    client_slots: HashMap<EndpointId, Weak<ClientSlots>>,
}

impl Registry {
    /// Returns the live budget belonging to this pairing key, or creates its first one.
    fn slots_for(&mut self, pairing_key: EndpointId) -> Arc<ClientSlots> {
        if let Some(slots) = self.client_slots.get(&pairing_key).and_then(Weak::upgrade) {
            return slots;
        }
        let slots = Arc::new(ClientSlots::new());
        self.client_slots.insert(pairing_key, Arc::downgrade(&slots));
        slots
    }

    /// Drops pairing keys whose configuration, connections, and streams no longer hold a budget.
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
    /// The key this client signs its connection proofs with, never a transport endpoint ID.
    pairing_key: EndpointId,
    policy: Policy,
    catalog: Bytes,
    slots: Arc<ClientSlots>,
}

/// The share of the server one pairing key may hold at once.
///
/// These are what stop one client denying service to the others, either by reconnecting in a loop
/// or simply by opening every forward it is allowed. They belong to the pairing key rather than to
/// a configuration generation, so a reload never resets or duplicates a budget, and two processes
/// sharing one pairing key draw on one budget however many transport endpoints they bind.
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

impl Client {
    fn permits(&self, name: &str) -> bool {
        match &self.policy {
            Policy::All => true,
            Policy::Names(names) => names.binary_search_by(|allowed| allowed.as_str().cmp(name)).is_ok(),
        }
    }

    fn catalog(&self) -> &Bytes {
        &self.catalog
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
enum Policy {
    All,
    Names(Arc<[String]>),
}

/// Which of a client's two budgets to draw from.
#[derive(Clone, Copy)]
enum Slot {
    Connection,
    Stream,
}

/// Turns one parsed configuration file into the snapshot the server serves from.
fn build_snapshot(registry: &mut Registry, config: config::Config) -> Result<Snapshot> {
    registry.prune_client_slots();
    let mut forwards = HashMap::with_capacity(config.forwards.len());
    let mut advertised = Vec::with_capacity(config.forwards.len());
    for (name, forward) in config.forwards {
        advertised.push(AdvertisedForward { name: name.clone(), info: forward.info.clone() });
        forwards.insert(name.clone(), Forward { name, target: forward.target, info: forward.info });
    }
    let all_catalog = Bytes::from(encode_forwards(&advertised).anyerr()?);
    let mut clients = HashMap::with_capacity(config.clients.len());
    for client in config.clients {
        let (policy, catalog) =
            match client.allow {
                config::Allow::All => (Policy::All, all_catalog.clone()),
                config::Allow::Names(names) => {
                    let policy = Policy::Names(names.into());
                    let catalog: Vec<_> = advertised.iter().filter(|forward| {
                    matches!(&policy, Policy::Names(names) if names.binary_search(&forward.name).is_ok())
                }).cloned().collect();
                    (policy, Bytes::from(encode_forwards(&catalog).anyerr()?))
                }
            };
        let pairing_key = client.pairing_key;
        let slots = registry.slots_for(pairing_key);
        clients.insert(pairing_key, Arc::new(Client { name: client.name, pairing_key, policy, catalog, slots }));
    }

    Ok(Snapshot { forwards, advertised, clients })
}

impl Server {
    fn new(identity: EndpointId, config: config::Config) -> Result<Server> {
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

    fn access(&self, pairing_key: EndpointId) -> Option<Arc<Client>> {
        self.snapshot().access(pairing_key)
    }

    /// Re-reads the configuration file and swaps it in, returning what changed.
    ///
    /// Connections and the streams already copying bytes over them are left alone. New streams
    /// are authorised against the new configuration, so narrowing an `allow` list or deleting a
    /// client takes effect without cutting off a transfer in progress.
    ///
    /// # Errors
    ///
    /// Returns the parse or validation failure without disturbing the running configuration.
    fn reload(&self, path: &Path) -> Result<Changes> {
        let config = config::load(path)?;
        for warning in &config.warnings {
            kvlog::warn!("configuration warning", detail = %warning);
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
    fn access(&self, pairing_key: EndpointId) -> Option<Arc<Client>> {
        self.clients.get(&pairing_key).cloned()
    }

    fn forward(&self, name: &str) -> Option<&Forward> {
        self.forwards.get(name)
    }

    fn forwards_by_name(&self) -> BTreeMap<&str, &Forward> {
        self.forwards.values().map(|forward| (forward.name.as_str(), forward)).collect()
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
        changes.clients_changed =
            differing(&old, &new, |old, new| old.pairing_key != new.pairing_key || old.policy != new.policy);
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

/// What a connection earned by proving it holds a configured pairing key.
struct Authenticated {
    /// The identity every later authorization decision and every log line names.
    pairing_key: EndpointId,
    /// Captured here rather than looked up per stream so that removing and re-adding a client
    /// mid-connection cannot move the permits this connection already holds onto a fresh
    /// semaphore, which would let it hold two budgets' worth of the server at once.
    budget: Arc<ClientSlots>,
    _connection_permit: ClientPermit,
}

/// Runs the first stream of a connection, which carries the client's proof of a pairing key.
///
/// Returns [`None`] having already closed the connection when the peer does not authenticate, so
/// a caller holding an [`Authenticated`] knows the connection has earned everything it needs to
/// be served. `transport` names the connection's ephemeral endpoint for diagnostics only; it is
/// consulted once more, to build the exporter context, and never for an authorization decision.
async fn authenticate(server: &Server, connection: &Connection, transport: EndpointId) -> Option<Authenticated> {
    // One timeout covers accepting the stream and reading the whole frame, so a peer cannot
    // stretch the exchange out by dribbling the frame in a byte at a time.
    let exchange = async {
        let (send, mut recv) = connection.accept_bi().await.anyerr()?;
        let frame = recv.read_to_end(AUTH_FRAME_LEN).await.anyerr()?;
        Ok::<_, n0_error::AnyError>((send, frame))
    };
    let exchanged = tokio::select! {
        biased;
        _ = server.stop_accepting_streams.cancelled() => return None,
        exchanged = timeout(AUTH_TIMEOUT, exchange) => exchanged,
    };
    let (mut send, frame) = match exchanged {
        Ok(Ok(exchanged)) => exchanged,
        Ok(Err(err)) => {
            kvlog::warn!("connection refused, unreadable authentication", transport = %transport, error = %err);
            connection.close(VarInt::from_u32(CLOSE_PROTOCOL), b"malformed authentication");
            return None;
        }
        Err(_) => {
            kvlog::warn!("connection refused, authentication timed out", transport = %transport);
            connection.close(VarInt::from_u32(CLOSE_PROTOCOL), b"authentication timed out");
            return None;
        }
    };
    let frame = match AuthFrame::parse(&frame) {
        Ok(frame) => frame,
        Err(err) => {
            kvlog::warn!("connection refused, malformed authentication", transport = %transport, error = %err);
            connection.close(VarInt::from_u32(CLOSE_PROTOCOL), b"malformed authentication");
            return None;
        }
    };
    let binding = match auth_binding(connection, server.identity, transport) {
        Ok(binding) => binding,
        Err(err) => {
            kvlog::error!("connection refused, no connection binding", transport = %transport, error = %err);
            connection.close(VarInt::from_u32(CLOSE_PROTOCOL), b"no connection binding");
            return None;
        }
    };

    // Verified before the configuration is consulted, and both failures close with the same
    // public reason, so the wire does not tell a peer which of the two checks it failed.
    let Ok(pairing_key) = frame.verify(&binding) else {
        kvlog::warn!(
            "connection refused, invalid authentication proof",
            transport = %transport,
            client = %frame.claimed_key(),
        );
        connection.close(VarInt::from_u32(CLOSE_UNAUTHORISED), b"not authorised");
        return None;
    };
    let Some(access) = server.access(pairing_key) else {
        kvlog::warn!("connection refused, unknown client", transport = %transport, client = %pairing_key);
        connection.close(VarInt::from_u32(CLOSE_UNAUTHORISED), b"not authorised");
        return None;
    };
    let budget = access.slots.clone();
    let Ok(connection_permit) = budget.take(Slot::Connection) else {
        kvlog::warn!(
                "connection refused, client connection limit reached",
                transport = %transport,
                client = %pairing_key,
                name = access.name.as_str(),
                current = CLIENT_CONNECTION_LIMIT,
                maximum = CLIENT_CONNECTION_LIMIT,
        );
        connection.close(VarInt::from_u32(CLOSE_BUSY), b"client connection limit reached");
        return None;
    };
    kvlog::info!("client connected", client = %pairing_key, name = access.name.as_str(), transport = %transport);

    // A complete catalog body is itself the success signal, so there is no separate status byte
    // to keep in step with it. An authorised client with no forwards receives an empty one.
    let replied = async {
        send.write_chunk(access.catalog().clone()).await.anyerr()?;
        send.finish().anyerr()
    };
    if let Err(err) = replied.await {
        kvlog::warn!("authentication reply failed", client = %pairing_key, transport = %transport, error = %err);
        return None;
    }
    drop(send);
    connection.set_max_concurrent_bi_streams(VarInt::from_u32(STREAMS_PER_CONNECTION));
    Some(Authenticated { pairing_key, budget, _connection_permit: connection_permit })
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
        let transport = connection.remote_id();
        // Taken before authentication rather than after it, so the number of peers that can sit
        // in the authentication exchange at once is bounded by the same server-wide limit.
        let Ok(_connection_permit) = server.connection_slots.clone().try_acquire_owned() else {
            kvlog::warn!(
                "connection refused, server connection limit reached",
                transport = %transport,
                current = CONNECTION_LIMIT,
                maximum = CONNECTION_LIMIT,
            );
            connection.close(VarInt::from_u32(CLOSE_BUSY), b"connection limit reached");
            return Ok(());
        };
        let Some(authenticated) = authenticate(server, &connection, transport).await else {
            return Ok(());
        };
        let id = authenticated.pairing_key;
        let path = watch_path(&connection, transport);

        loop {
            let accepted = tokio::select! {
                biased;
                _ = server.stop_accepting_streams.cancelled() => return Ok(()),
                accepted = connection.accept_bi() => accepted,
            };
            let (send, recv) = match accepted {
                Ok(streams) => streams,
                Err(err) => {
                    kvlog::info!("client disconnected", client = %id, transport = %transport, reason = %err);
                    return Ok(());
                }
            };
            let Ok(stream_permit) = server.stream_slots.clone().try_acquire_owned() else {
                kvlog::warn!(
                    "stream refused, server forwarding limit reached",
                    client = %id,
                    current = STREAM_LIMIT,
                    maximum = STREAM_LIMIT,
                );
                reject(send, recv, RESET_BUSY);
                continue;
            };
            // Settle the client's resource budget when the stream is accepted, but do not carry
            // this access decision into the request. `stream` authorises again after reading the
            // complete header so a reload can still revoke a pre-opened stream.
            let Some(access) = server.access(id) else {
                kvlog::warn!("connection closed, client is no longer authorised", client = %id);
                connection.close(VarInt::from_u32(CLOSE_UNAUTHORISED), b"not authorised");
                return Ok(());
            };
            let Ok(client_stream_permit) = authenticated.budget.take(Slot::Stream) else {
                kvlog::warn!(
                    "stream refused, client forwarding limit reached",
                    client = %id,
                    name = access.name.as_str(),
                    current = CLIENT_STREAM_LIMIT,
                    maximum = CLIENT_STREAM_LIMIT,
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
    send: SendStream,
    mut recv: RecvStream,
) -> Result<()> {
    let started = Instant::now();
    let request = async {
        let mut prefix = [0u8; 2];
        recv.read_exact(&mut prefix).await.anyerr()?;
        let header_len = 2 + prefix[1] as usize;
        let mut header = Vec::with_capacity(header_len);
        header.extend_from_slice(&prefix);
        header.resize(header_len, 0);
        recv.read_exact(&mut header[2..]).await.anyerr()?;
        decode_open(&header).map(str::to_string).anyerr()
    };
    let name = match timeout(STREAM_HEADER_TIMEOUT, request).await {
        Ok(Ok(name)) => name,
        Ok(Err(err)) => {
            kvlog::warn!("malformed OPEN request", client = %client, error = %err);
            reject(send, recv, RESET_PROTOCOL);
            return Ok(());
        }
        Err(_) => {
            kvlog::warn!("OPEN request timed out", client = %client);
            reject(send, recv, RESET_PROTOCOL);
            return Ok(());
        }
    };
    let Some(resolved) = server.snapshot().resolve(client, &name) else {
        respond(send, OPEN_DENIED).await?;
        completion("denied", started, 0, 0, client, "", &name, path.kind());
        return Ok(());
    };
    let Resolved { backend, forward, client_name } = resolved;
    let mut send = send;
    let tcp = match timeout(BACKEND_CONNECT_TIMEOUT, TcpStream::connect(backend)).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(err)) => {
            kvlog::warn!(
                "backend unreachable",
                client = %client,
                name = client_name.as_str(),
                forward = forward.as_str(),
                backend = %backend,
                error = %err,
            );
            respond(send, OPEN_UNREACHABLE).await?;
            completion("unreachable", started, 0, 0, client, &client_name, &forward, path.kind());
            return Ok(());
        }
        Err(_) => {
            kvlog::warn!(
                "backend connection timed out",
                client = %client,
                name = client_name.as_str(),
                forward = forward.as_str(),
                backend = %backend,
            );
            respond(send, OPEN_UNREACHABLE).await?;
            completion("unreachable", started, 0, 0, client, &client_name, &forward, path.kind());
            return Ok(());
        }
    };
    tcp.set_nodelay(true).ok();
    send.write_all(&[OPEN_OK]).await.anyerr()?;
    let result = forward_bidi(tcp, recv, send).await;
    let (outcome, uploaded, downloaded) = match &result {
        Ok((uploaded, downloaded)) => ("complete", *uploaded, *downloaded),
        Err(err) => ("post-open abort", err.uploaded(), err.downloaded()),
    };
    completion(outcome, started, uploaded, downloaded, client, &client_name, &forward, path.kind());
    result.anyerr().map(|_| ())
}

struct Resolved {
    backend: SocketAddr,
    forward: String,
    client_name: String,
}

impl Snapshot {
    fn resolve(&self, pairing_key: EndpointId, name: &str) -> Option<Resolved> {
        let access = self.clients.get(&pairing_key)?;
        if !access.permits(name) {
            return None;
        }
        let forward = self.forward(name)?;
        Some(Resolved { backend: forward.target, forward: forward.name.clone(), client_name: access.name.clone() })
    }
}

async fn respond(mut send: SendStream, status: u8) -> Result<()> {
    send.write_all(&[status]).await.anyerr()?;
    send.finish().anyerr()
}

#[allow(clippy::too_many_arguments)]
fn completion(
    outcome: &str,
    started: Instant,
    uploaded: u64,
    downloaded: u64,
    client: EndpointId,
    name: &str,
    forward: &str,
    path: PathKind,
) {
    kvlog::info!(
        "forward complete",
        outcome = outcome,
        duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        uploaded = uploaded,
        downloaded = downloaded,
        client = %client,
        name = name,
        forward = forward,
        path = path.as_str(),
    );
}

/// Reports the path a connection selects, named by the endpoint the transport actually uses.
///
/// This is the one place where the ephemeral ID is the useful one: it identifies the connection
/// in packet captures and in iroh's own logs, which know nothing of pairing keys.
fn watch_path(connection: &Connection, transport: EndpointId) -> PathWatch {
    watch_connection_path(connection, move |kind, path| match kind {
        PathKind::P2p => kvlog::info!("P2P connection active", transport = %transport, path = %path),
        PathKind::Relay => kvlog::info!("relay proxy active", transport = %transport, path = %path),
        PathKind::Custom | PathKind::Unknown => {
            kvlog::info!("custom transport active", transport = %transport, path = %path)
        }
    })
}

fn reject(mut send: SendStream, mut recv: RecvStream, code: u32) {
    send.reset(VarInt::from_u32(code)).ok();
    recv.stop(VarInt::from_u32(code)).ok();
}
