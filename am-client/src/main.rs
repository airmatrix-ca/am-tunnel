//! Maps named forwards served by an `am-server` onto local TCP listeners.

mod config;
mod dirs;
mod identity;

use std::{cell::Cell, fmt::Write as _, io, net::SocketAddr, rc::Rc, str::FromStr, time::Duration};

use am_proto::{
    ALPN, AdvertisedForward, CLOSE_UNAUTHORISED, MAX_CATALOG_SIZE, OPEN_DENIED, OPEN_OK, OPEN_UNREACHABLE, PathKind,
    PathWatch, STREAMS_PER_CONNECTION, decode_forwards, encode_open, forward_bidi, reset_code, reset_reason,
    sign_auth_frame, transport_config, valid_forward_name, watch_connection_path,
};
use clap::{Parser, Subcommand};
use identity::IdentityStore;
use iroh::{
    Endpoint, EndpointId, SecretKey,
    address_lookup::{DnsAddressLookup, PkarrResolver},
    endpoint::{Connection, ConnectionError, ReadExactError, RecvStream, SendStream, VarInt, presets},
};
use n0_error::{Result, StdResultExt, bail_any};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Mutex,
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use tokio_util::task::TaskTracker;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const FORWARD_LIMIT: usize = STREAMS_PER_CONNECTION as usize;
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(250);
const OPEN_STREAM_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);
const DIAL_RETRY_BACKOFF: Duration = Duration::from_secs(2);
/// Code the client closes a connection with. Nothing has gone wrong, so the reason carries the
/// detail and the server logs it as an ordinary disconnect.
const CLIENT_CLOSE_CODE: u32 = 0;

#[derive(Parser)]
#[command(about = "Map named forwards served by an am-server onto local TCP listeners")]
struct Args {
    /// Directory holding one private pairing key per server.
    #[clap(long, global = true, value_name = "PATH")]
    identity_dir: Option<std::path::PathBuf>,

    #[clap(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Join a server and serve the requested forward mappings.
    ///
    /// A private pairing key is created on first use and reused for this server.
    Join(JoinArgs),
    /// Create or show the pairing token to authorise on one server.
    Pair(ServerArgs),
    /// List server public keys and the pairing token used for each.
    Pairings,
    /// List the named forwards this client may open on one server.
    Forwards(ServerArgs),
}

#[derive(Parser)]
struct JoinArgs {
    /// Name of a server configured in $XDG_CONFIG_HOME/am-client/config.toml.
    #[clap(value_name = "NAME", conflicts_with_all = ["server", "forwards"])]
    profile: Option<String>,

    /// Public key of the server to join.
    #[clap(long, required_unless_present = "profile")]
    server: Option<EndpointId>,

    /// Forward mapping to serve, binding 127.0.0.1 by default. Repeat for more than one.
    #[clap(long = "forward", short = 'd', value_name = "[BIND:]LOCAL:NAME", requires = "server")]
    forwards: Vec<Mapping>,
}

struct ResolvedJoinArgs {
    server: EndpointId,
    forwards: Vec<Mapping>,
}

#[derive(Parser)]
struct ServerArgs {
    /// Public key of the server this pairing key is for.
    #[clap(long)]
    server: EndpointId,
}

/// A local listener and the named server forward its connections reach.
#[derive(Clone)]
struct Mapping {
    bind: SocketAddr,
    remote: String,
}

/// Tracks client-side forwards for local admission control and connection idling.
///
/// Each accepted local TCP connection becomes a forwarding task. The server cannot limit that
/// work before the client spends resources to dial it, so the client applies its limit at the
/// local accept boundary. The client also owns the reusable server connection, so it tracks when
/// no forward can still be using that connection and its idle timeout may begin.
#[derive(Clone)]
struct ForwardActivity {
    state: Rc<ForwardActivityState>,
}

/// Mutable state shared by the activity handles and their [`ActiveForward`] guards.
struct ForwardActivityState {
    limit: usize,
    active: Cell<usize>,
}

impl ForwardActivity {
    fn new(limit: usize) -> Self {
        let state = ForwardActivityState { limit, active: Cell::new(0) };
        Self { state: Rc::new(state) }
    }

    /// Records a new forward, unless this client is already running its configured maximum.
    fn try_start(&self) -> Option<ActiveForward> {
        let active = self.state.active.get();
        if active == self.state.limit {
            return None;
        }
        self.state.active.set(active + 1);
        Some(ActiveForward { state: self.state.clone() })
    }

    fn active(&self) -> usize {
        self.state.active.get()
    }
}

/// Marks one client-side forward active until its task completes, is cancelled, or panics.
struct ActiveForward {
    state: Rc<ForwardActivityState>,
}

impl Drop for ActiveForward {
    fn drop(&mut self) {
        let active = self.state.active.get() - 1;
        self.state.active.set(active);
    }
}

impl FromStr for Mapping {
    type Err = String;

    fn from_str(text: &str) -> Result<Mapping, String> {
        let Some((local, remote)) = text.rsplit_once(':') else {
            return Err("expected [BIND:]LOCAL:NAME".to_string());
        };
        Mapping::from_parts(local, remote.to_string())
    }
}

impl Mapping {
    fn from_parts(local: &str, remote: String) -> Result<Mapping, String> {
        if !valid_forward_name(&remote) {
            return Err(format!("`{remote}` is not a lowercase forward name"));
        }
        let bind = match local.parse::<u16>() {
            Ok(port) => SocketAddr::from(([127, 0, 0, 1], port)),
            Err(_) => match local.parse::<SocketAddr>() {
                Ok(bind) => bind,
                Err(_) => return Err(format!("`{local}` is not a port or a socket address")),
            },
        };
        Ok(Mapping { bind, remote })
    }
}

impl JoinArgs {
    fn resolve(self) -> Result<ResolvedJoinArgs> {
        if let Some(profile) = self.profile {
            return config::load_server(&profile);
        }
        let Some(server) = self.server else {
            bail_any!("a server profile or --server is required");
        };
        Ok(ResolvedJoinArgs { server, forwards: self.forwards })
    }
}

fn join_entry(args: ResolvedJoinArgs, identities: IdentityStore) -> Result<()> {
    let runtime = tokio::runtime::LocalRuntime::new().expect("Runtime is supported on OS");
    // Note: we use spawn_local and then block on the task primarly as an optimization here.
    let task = runtime.spawn_local(join(args, identities));
    runtime.block_on(task).expect("Join Paniced")
}

fn forwards_entry(args: ServerArgs, identities: IdentityStore) -> Result<()> {
    let runtime = tokio::runtime::LocalRuntime::new().expect("Runtime is supported on OS");
    let task = runtime.spawn_local(list_forwards(args, identities));
    runtime.block_on(task).expect("Forward discovery panicked")
}

/// Binds a client endpoint under a transport key generated for this bind alone.
///
/// The key is never persisted and never leaves this process: it identifies the transport to iroh
/// and nothing more. Authorization travels in the authentication frame instead, so two processes
/// sharing one pairing key still present distinct transport endpoints to the server.
async fn client_endpoint() -> Result<Endpoint> {
    // `presets::N0` also installs a `PkarrPublisher`. A client sets no ALPNs and is never
    // dialled, so publishing would expose a key-to-address record unnecessarily.
    Ok(Endpoint::builder(presets::N0)
        .clear_address_lookup()
        .address_lookup(PkarrResolver::n0_dns())
        .address_lookup(DnsAddressLookup::n0_dns())
        .secret_key(SecretKey::generate())
        .transport_config(transport_config(0))
        .bind()
        .await?)
}

async fn list_forwards(args: ServerArgs, identities: IdentityStore) -> Result<()> {
    let pairing = identities.get(args.server)?;
    let endpoint = client_endpoint().await?;
    let mut catalog = timeout(DIAL_TIMEOUT, async {
        let connection = endpoint.connect(args.server, ALPN).await?;
        let catalog = authenticate_and_query(&connection, &pairing, endpoint.id()).await;
        connection.close(VarInt::from_u32(CLIENT_CLOSE_CODE), b"catalog listed");
        catalog
    })
    .await
    .map_err(|_| n0_error::anyerr!("the server did not answer within {DIAL_TIMEOUT:?}"))??;
    endpoint.close().await;
    catalog.sort_by(|left, right| left.name.cmp(&right.name));
    print!("{}", catalog_table(&catalog));
    Ok(())
}

fn catalog_table(catalog: &[AdvertisedForward]) -> String {
    if catalog.is_empty() {
        return "No forwards available.\n".to_string();
    }
    let width = catalog.iter().map(|forward| forward.name.len()).max().unwrap_or(4).max(4);
    let mut table = String::new();
    writeln!(table, "{:<width$}  INFO", "NAME").unwrap();
    for forward in catalog {
        write!(table, "{:<width$}  ", forward.name).unwrap();
        write_normalized_info(&mut table, &forward.info);
        table.push('\n');
    }
    table
}

/// Writes an untrusted description without terminal-active controls or multi-line whitespace.
///
/// Runs of controls and whitespace become one ordinary space between visible characters. Leading
/// and trailing runs disappear, which keeps both tables and inline diagnostics compact.
fn write_normalized_info(output: &mut String, info: &str) -> bool {
    let start = output.len();
    let mut separated = false;
    for character in info.chars() {
        if character.is_control() || character.is_whitespace() {
            separated = output.len() != start;
            continue;
        }
        if separated {
            output.push(' ');
            separated = false;
        }
        output.push(character);
    }
    output.len() != start
}

fn format_catalog(catalog: &[AdvertisedForward]) -> String {
    let mut text = format!("{} forward(s) [", catalog.len());
    for (index, forward) in catalog.iter().take(8).enumerate() {
        if index != 0 {
            text.push_str(", ");
        }
        write!(text, "`{}`", forward.name).unwrap();
    }
    if catalog.len() > 8 {
        if !catalog.is_empty() {
            text.push_str(", ");
        }
        text.push('…');
    }
    text.push(']');
    text
}

fn main() {
    let logger = kvlog::spawn_collector_from_env(Some("am-client"), true);
    let args = Args::parse();
    let result = IdentityStore::discover(args.identity_dir).and_then(|identities| match args.command {
        Command::Join(args) => join_entry(args.resolve()?, identities),
        Command::Pair(args) => {
            let pairing = identities.get(args.server)?;
            println!("{}", pairing.public());
            Ok(())
        }
        Command::Pairings => {
            for (server, token) in identities.list()? {
                println!("{server} -> {token}");
            }
            Ok(())
        }
        Command::Forwards(args) => forwards_entry(args, identities),
    });
    let code = match result {
        Ok(()) => 0,
        Err(err) => {
            kvlog::error!("fatal error", error = %format_args!("{err:#}"));
            1
        }
    };
    drop(logger);
    std::process::exit(code);
}

async fn join(args: ResolvedJoinArgs, identities: IdentityStore) -> Result<()> {
    if args.forwards.is_empty() {
        bail_any!("no forward mappings configured or passed; add one to the profile or pass -d LOCAL:NAME");
    }
    #[cfg(unix)]
    let (mut interrupt, mut terminate) = {
        use tokio::signal::unix::{SignalKind, signal};
        (signal(SignalKind::interrupt()).anyerr()?, signal(SignalKind::terminate()).anyerr()?)
    };
    let pairing = identities.get(args.server)?;
    // One endpoint serves the whole process: reconnects reuse it, and a forwarded TCP connection
    // is a stream on its connection rather than an endpoint of its own.
    let endpoint = client_endpoint().await?;
    let mut wanted = Vec::with_capacity(args.forwards.len());
    for mapping in &args.forwards {
        wanted.push(mapping.remote.clone());
    }
    wanted.sort();
    wanted.dedup();
    let tunnel = Rc::new(Tunnel {
        endpoint,
        pairing,
        server: args.server,
        wanted,
        session: Mutex::new(None),
        failed_at: Cell::new(None),
        forwards_running: TaskTracker::new(),
    });
    let forward_activity = ForwardActivity::new(FORWARD_LIMIT);
    let mut background = JoinSet::new();
    kvlog::info!("joining", server = %args.server);

    for mapping in args.forwards {
        let listener =
            TcpListener::bind(mapping.bind).await.with_std_context(|_| format!("binding {}", mapping.bind))?;
        let local = listener.local_addr().unwrap_or(mapping.bind);
        let remote: Rc<str> = mapping.remote.into();
        kvlog::info!(
            "listening",
            local = %local,
            remote = remote.as_ref(),
            forward_limit = FORWARD_LIMIT,
        );
        background.spawn_local(listen(tunnel.clone(), listener, remote, forward_activity.clone()));
    }

    #[cfg(unix)]
    let outcome = tokio::select! {
        _ = interrupt.recv() => Ok(()),
        _ = terminate.recv() => Ok(()),
        _ = tunnel.endpoint.closed() => Err(n0_error::anyerr!("endpoint terminated unexpectedly")),
        task = background.join_next() => Err(n0_error::anyerr!("a listener/background task terminated unexpectedly: {task:?}")),
    };
    #[cfg(not(unix))]
    let outcome = tokio::select! {
        result = tokio::signal::ctrl_c() => result.anyerr(),
        _ = tunnel.endpoint.closed() => Err(n0_error::anyerr!("endpoint terminated unexpectedly")),
        task = background.join_next() => Err(n0_error::anyerr!("a listener/background task terminated unexpectedly: {task:?}")),
    };
    kvlog::info!("shutting down, draining active forwards");
    background.abort_all();
    while background.join_next().await.is_some() {}
    tunnel.forwards_running.close();
    if timeout(SHUTDOWN_DRAIN_TIMEOUT, tunnel.forwards_running.wait()).await.is_err() {
        kvlog::warn!("forwards still running at shutdown, cutting them off", forwards = tunnel.forwards_running.len(),);
    }
    tunnel.endpoint.close().await;
    outcome
}

/// A live connection to the server and its current path.
#[derive(Clone)]
struct Session {
    connection: Connection,
    path: PathWatch,
}

/// Holds the connection to the server, dialling it on demand and replacing it once it closes.
struct Tunnel {
    endpoint: Endpoint,
    /// Signs a fresh proof for every connection this endpoint makes, and is never the key the
    /// endpoint itself is bound to.
    pairing: SecretKey,
    server: EndpointId,
    /// Remote names the listeners map, checked against what each dial reports.
    wanted: Vec<String>,
    session: Mutex<Option<Session>>,
    /// When the last dial failed, so a burst of local connections does not each wait a dial out.
    failed_at: Cell<Option<Instant>>,
    /// Forwards currently copying bytes, so shutdown can wait for them.
    forwards_running: TaskTracker,
}

impl Tunnel {
    /// Returns the live connection to the server, dialling if there is none or it has closed.
    async fn session(&self) -> Result<Session> {
        let mut held = self.session.lock().await;
        if let Some(session) = &*held
            && session.connection.close_reason().is_none()
        {
            return Ok(session.clone());
        }
        if let Some(failed_at) = self.failed_at.get()
            && failed_at.elapsed() < DIAL_RETRY_BACKOFF
        {
            bail_any!("the last dial to the server failed less than {DIAL_RETRY_BACKOFF:?} ago");
        }
        let session = match timeout(DIAL_TIMEOUT, self.dial()).await {
            Ok(Ok(session)) => session,
            Ok(Err(err)) => {
                self.failed_at.set(Some(Instant::now()));
                return Err(err);
            }
            Err(_) => {
                self.failed_at.set(Some(Instant::now()));
                bail_any!("the server did not answer within {DIAL_TIMEOUT:?}");
            }
        };
        self.failed_at.set(None);
        *held = Some(session.clone());
        Ok(session)
    }

    /// Dials the server, proves the pairing key, and asks which named forwards it may open.
    ///
    /// The catalog is what the client uses to check its mappings. Asking on
    /// every dial keeps that check, and means a client that reconnects picks up a server whose
    /// forwards have changed since. The proof is bound to the connection that carries it, so
    /// each reconnect signs a new one rather than presenting the previous connection's.
    async fn dial(&self) -> Result<Session> {
        let connection = self.endpoint.connect(self.server, ALPN).await?;
        let path = watch_path(&connection, self.server);
        let mut catalog = match authenticate_and_query(&connection, &self.pairing, self.endpoint.id()).await {
            Ok(catalog) => catalog,
            Err(err) => {
                connection.close(VarInt::from_u32(CLIENT_CLOSE_CODE), b"authentication failed");
                return Err(err);
            }
        };
        kvlog::info!("connected", server = %self.server, transport = %self.endpoint.id());
        // The wire format does not promise an order. Normalising once makes name resolution
        // logarithmic and keeps diagnostics deterministic.
        catalog.sort_by(|left, right| left.name.cmp(&right.name));
        let mut missing = Vec::new();
        for name in &self.wanted {
            if catalog.binary_search_by(|forward| forward.name.cmp(name)).is_err() {
                missing.push(name.as_str());
            }
        }
        if !missing.is_empty() {
            kvlog::warn!(
                "the server does not serve every mapped forward",
                missing = %format!("{missing:?}"),
                available = %format_catalog(&catalog),
            );
        }
        Ok(Session { connection, path })
    }

    /// Hands the connection back, so the next forward dials a fresh one.
    #[cfg(test)]
    async fn disconnect(&self) {
        let mut held = self.session.lock().await;
        let Some(session) = held.take() else {
            return;
        };
        session.connection.close(VarInt::from_u32(CLIENT_CLOSE_CODE), b"idle");
        kvlog::info!("closed idle connection", server = %self.server);
    }
}

/// Proves the pairing key on the connection's first stream and reads back the catalog.
///
/// A complete catalog body is the server's only success signal, so an empty one means an
/// authorised client that may open nothing rather than a failure.
async fn authenticate_and_query(
    connection: &Connection,
    pairing: &SecretKey,
    transport: EndpointId,
) -> Result<Vec<AdvertisedForward>> {
    let frame = sign_auth_frame(connection, pairing, connection.remote_id(), transport).anyerr()?;
    let (mut send, mut recv) = connection.open_bi().await.anyerr()?;
    send.write_all(&frame).await.anyerr()?;
    send.finish().anyerr()?;
    let body = match recv.read_to_end(MAX_CATALOG_SIZE).await {
        Ok(body) => body,
        Err(err) => {
            if unauthorised(connection) {
                bail_any!(
                    "the server has not authorised pairing token {}; \
                     add it as `token` in one of its [client.<name>] sections",
                    pairing.public()
                );
            }
            return Err(err).anyerr();
        }
    };
    decode_forwards(&body).map_err(|err| n0_error::anyerr!(err, "the server sent a malformed forward catalog"))
}

fn unauthorised(connection: &Connection) -> bool {
    let Some(ConnectionError::ApplicationClosed(close)) = connection.close_reason() else {
        return false;
    };
    close.error_code.into_inner() == u64::from(CLOSE_UNAUTHORISED)
}

async fn listen(tunnel: Rc<Tunnel>, listener: TcpListener, remote: Rc<str>, forward_activity: ForwardActivity) {
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) => {
                kvlog::warn!("accept failed", remote = remote.as_ref(), error = %err);
                sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        tcp.set_nodelay(true).ok();
        let Some(active_forward) = forward_activity.try_start() else {
            kvlog::warn!(
                "local connection refused, forwarding limit reached",
                peer = %peer,
                remote = remote.as_ref(),
                current = forward_activity.active(),
                maximum = FORWARD_LIMIT,
            );
            drop(tcp);
            continue;
        };
        let forwarding = {
            let tunnel = tunnel.clone();
            let remote = remote.clone();
            async move {
                let _active_forward = active_forward;
                let started = Instant::now();
                if let Err(err) = open(tunnel, tcp, peer, remote.as_ref()).await {
                    kvlog::warn!(
                        "forward complete",
                        outcome = "pre-open failure",
                        duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                        uploaded = 0,
                        downloaded = 0,
                        peer = %peer,
                        forward = remote.as_ref(),
                        path = "unknown",
                        error = %err,
                    );
                }
            }
        };
        tunnel.forwards_running.spawn_local(forwarding);
    }
}

async fn open(tunnel: Rc<Tunnel>, tcp: TcpStream, peer: SocketAddr, remote: &str) -> Result<()> {
    let started = Instant::now();
    let (path, (mut send, recv)) = open_forward_stream(&tunnel).await?;
    send.write_all(&encode_open(remote).anyerr()?).await.anyerr()?;
    proxy_open(tcp, peer, remote, path, send, recv, started).await
}

async fn proxy_open(
    tcp: TcpStream,
    peer: SocketAddr,
    remote: &str,
    path: PathWatch,
    mut send: SendStream,
    mut recv: RecvStream,
    started: Instant,
) -> Result<()> {
    let mut status = [0u8; 1];
    match timeout(OPEN_STREAM_TIMEOUT, recv.read_exact(&mut status)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            let err = match err {
                ReadExactError::ReadError(err) => io::Error::from(err),
                ReadExactError::FinishedEarly(_) => io::Error::new(io::ErrorKind::UnexpectedEof, err),
            };
            if let Some(code) = reset_code(&err) {
                bail_any!("the server reset the OPEN request before replying: {}", reset_reason(code));
            }
            return Err(err).anyerr();
        }
        Err(_) => bail_any!("the server did not answer OPEN within {OPEN_STREAM_TIMEOUT:?}"),
    }
    if status[0] != OPEN_OK {
        send.finish().ok();
        let outcome = match status[0] {
            OPEN_DENIED => "denied",
            OPEN_UNREACHABLE => "unreachable",
            status => bail_any!("the server sent unknown OPEN status {status}"),
        };
        recv.read_to_end(0).await.anyerr()?;
        completion(outcome, started, 0, 0, peer, remote, path.kind());
        return Ok(());
    }
    let result = forward_bidi(tcp, recv, send).await;
    let (outcome, uploaded, downloaded) = match &result {
        Ok((uploaded, downloaded)) => ("complete", *uploaded, *downloaded),
        Err(err) => ("post-open abort", err.uploaded(), err.downloaded()),
    };
    completion(outcome, started, uploaded, downloaded, peer, remote, path.kind());
    if let Err(err) = result {
        kvlog::warn!("forward transport aborted after OPEN_OK", peer = %peer, forward = remote, error = %err);
    }
    Ok(())
}

fn completion(
    outcome: &str,
    started: Instant,
    uploaded: u64,
    downloaded: u64,
    peer: SocketAddr,
    forward: &str,
    path: PathKind,
) {
    kvlog::info!(
        "forward complete",
        outcome = outcome,
        duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        uploaded = uploaded,
        downloaded = downloaded,
        peer = %peer,
        forward = forward,
        path = path.as_str(),
    );
}

/// Opens a stream on the current session, redialling once if the connection dies.
async fn open_forward_stream(tunnel: &Tunnel) -> Result<(PathWatch, (SendStream, RecvStream))> {
    let mut retried = false;
    loop {
        let session = tunnel.session().await?;
        if let Some(streams) = open_stream(&session.connection).await? {
            return Ok((session.path, streams));
        }
        if retried {
            bail_any!("the connection to the server closed while opening a stream");
        }
        retried = true;
    }
}

/// Opens a stream, distinguishing a dead connection from a server that will not grant one.
///
/// Returns [`None`] when the connection closed underneath us, which is worth one redial. A
/// server holding [`STREAMS_PER_CONNECTION`] streams open does not fail `open_bi`, it simply
/// never sends `MAX_STREAMS`, so the timeout is what stops a forward parking forever while it
/// holds an accepted socket and a permit.
async fn open_stream(connection: &Connection) -> Result<Option<(SendStream, RecvStream)>> {
    let Ok(opened) = timeout(OPEN_STREAM_TIMEOUT, connection.open_bi()).await else {
        bail_any!(
            "the server granted no stream within {OPEN_STREAM_TIMEOUT:?}, \
             it is at its limit of {STREAMS_PER_CONNECTION} streams for this connection"
        );
    };
    match opened {
        Ok(streams) => Ok(Some(streams)),
        Err(
            ConnectionError::ApplicationClosed(_)
            | ConnectionError::ConnectionClosed(_)
            | ConnectionError::LocallyClosed
            | ConnectionError::Reset
            | ConnectionError::TimedOut,
        ) => Ok(None),
        Err(err) => Err(err).anyerr(),
    }
}

fn watch_path(connection: &Connection, server: EndpointId) -> PathWatch {
    watch_connection_path(connection, move |kind, path| match kind {
        PathKind::P2p => kvlog::info!("P2P connection active", server = %server, path = %path),
        PathKind::Relay => kvlog::info!("relay proxy active", server = %server, path = %path),
        PathKind::Custom | PathKind::Unknown => {
            kvlog::info!("custom transport active", server = %server, path = %path)
        }
    })
}

#[cfg(test)]
mod tests;
