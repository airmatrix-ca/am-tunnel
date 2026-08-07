//! Maps named forwards served by an `am-server` onto local TCP listeners.

mod identity;

use std::{cell::Cell, fmt::Write as _, io, net::SocketAddr, rc::Rc, str::FromStr, time::Duration};

use am_proto::{
    ALPN, AdvertisedForward, CLOSE_UNAUTHORISED, MAX_CATALOG_SIZE, PathKind, PathWatch, STREAM_OPEN,
    STREAMS_PER_CONNECTION, decode_forwards, forward_bidi, reset_code, reset_reason, sign_auth_frame, transport_config,
    valid_forward_name, watch_connection_path,
};
use clap::{Parser, Subcommand};
use identity::IdentityStore;
use iroh::{
    Endpoint, EndpointId, SecretKey,
    address_lookup::{DnsAddressLookup, PkarrResolver},
    endpoint::{Connection, ConnectionError, RecvStream, SendStream, VarInt, presets},
};
use n0_error::{Result, StdResultExt, bail_any};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Mutex,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const FORWARD_LIMIT: usize = STREAMS_PER_CONNECTION as usize;
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(250);
const OPEN_STREAM_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_IDLE_TIMEOUT: &str = "5m";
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
    /// Public key of the server to join.
    #[clap(long)]
    server: EndpointId,

    /// Forward mapping to serve, binding 127.0.0.1 by default. Repeat for more than one.
    #[clap(long = "forward", short = 'd', value_name = "[BIND:]LOCAL:NAME")]
    forwards: Vec<Mapping>,

    /// Close the connection to the server after this long with no forward running.
    ///
    /// Takes `30s`, `5m`, `1h` or a plain number of seconds. `0` holds the connection open.
    #[clap(long, value_name = "DURATION", default_value = DEFAULT_IDLE_TIMEOUT)]
    idle_timeout: IdleTimeout,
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

/// How long the connection to the server outlives the last forward that used it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum IdleTimeout {
    /// Hold the connection for the life of the process.
    Never,
    After(Duration),
}

impl FromStr for IdleTimeout {
    type Err = String;

    fn from_str(text: &str) -> Result<IdleTimeout, String> {
        if text == "off" || text == "never" {
            return Ok(IdleTimeout::Never);
        }
        let mut count = text;
        let mut scale = 1;
        for (suffix, seconds) in [('s', 1), ('m', 60), ('h', 60 * 60)] {
            let Some(rest) = text.strip_suffix(suffix) else {
                continue;
            };
            count = rest;
            scale = seconds;
            break;
        }
        let Ok(count) = count.parse::<u64>() else {
            return Err(format!("`{text}` is not a duration like 30s, 5m, 1h or a number of seconds"));
        };
        let Some(seconds) = count.checked_mul(scale) else {
            return Err(format!("`{text}` is longer than this program can wait"));
        };
        match seconds {
            0 => Ok(IdleTimeout::Never),
            seconds => Ok(IdleTimeout::After(Duration::from_secs(seconds))),
        }
    }
}

impl std::fmt::Display for IdleTimeout {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdleTimeout::Never => formatter.write_str("never"),
            IdleTimeout::After(after) => write!(formatter, "{}s", after.as_secs()),
        }
    }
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
    idle_since: Cell<Instant>,
}

impl ForwardActivity {
    fn new(limit: usize) -> Self {
        let state = ForwardActivityState { limit, active: Cell::new(0), idle_since: Cell::new(Instant::now()) };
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

    /// How long no forward has been running, or [`None`] while at least one is.
    ///
    /// An [`ActiveForward`] is created before a forward dials and lives until that forward is done,
    /// so this covers the whole forward rather than just the part that copies bytes.
    fn idle_for(&self) -> Option<Duration> {
        if self.state.active.get() != 0 {
            return None;
        }
        Some(self.state.idle_since.get().elapsed())
    }

    /// Restarts the idle clock, so a connection just closed is not judged idle again immediately.
    fn restart_idle_clock(&self) {
        self.state.idle_since.set(Instant::now());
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
        if active == 0 {
            self.state.idle_since.set(Instant::now());
        }
    }
}

impl FromStr for Mapping {
    type Err = String;

    fn from_str(text: &str) -> Result<Mapping, String> {
        let Some((local, remote)) = text.rsplit_once(':') else {
            return Err("expected [BIND:]LOCAL:NAME".to_string());
        };
        if !valid_forward_name(remote) {
            return Err(format!("`{remote}` is not a lowercase forward name"));
        }
        let bind = match local.parse::<u16>() {
            Ok(port) => SocketAddr::from(([127, 0, 0, 1], port)),
            Err(_) => match local.parse::<SocketAddr>() {
                Ok(bind) => bind,
                Err(_) => return Err(format!("`{local}` is not a port or a socket address")),
            },
        };
        Ok(Mapping { bind, remote: remote.to_string() })
    }
}

fn join_entry(args: JoinArgs, identities: IdentityStore) -> Result<()> {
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
    let mut text = String::from("[");
    for (index, forward) in catalog.iter().enumerate() {
        if index != 0 {
            text.push_str(", ");
        }
        write!(text, "`{}`", forward.name).unwrap();
        if !forward.info.is_empty() {
            let before_info = text.len();
            text.push_str(" (");
            if write_normalized_info(&mut text, &forward.info) {
                text.push(')');
            } else {
                text.truncate(before_info);
            }
        }
    }
    text.push(']');
    text
}

fn main() {
    let logger = kvlog::spawn_collector_from_env(Some("am-client"), true);
    let args = Args::parse();
    let result = IdentityStore::discover(args.identity_dir).and_then(|identities| match args.command {
        Command::Join(args) => join_entry(args, identities),
        Command::Pair(args) => {
            let pairing = identities.get(args.server)?;
            println!("server public key: {}", args.server);
            println!("pairing token: {}", pairing.public());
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
            kvlog::error!("fatal error", error = %format!("{err:#}"));
            1
        }
    };
    drop(logger);
    std::process::exit(code);
}

async fn join(args: JoinArgs, identities: IdentityStore) -> Result<()> {
    if args.forwards.is_empty() {
        bail_any!("no forward mappings given, pass at least one -d LOCAL:NAME");
    }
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
    let stop_listening = CancellationToken::new();
    let listeners_running = TaskTracker::new();
    kvlog::info!("joining", server = %args.server, idle_timeout = %args.idle_timeout);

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
        let tunnel = tunnel.clone();
        let forward_activity = forward_activity.clone();
        let stop_listening = stop_listening.clone();
        listeners_running
            .spawn_local(async move { listen(tunnel, listener, remote, forward_activity, stop_listening).await });
    }

    if let IdleTimeout::After(after) = args.idle_timeout {
        let tunnel = tunnel.clone();
        let forward_activity = forward_activity.clone();
        let stop_listening = stop_listening.clone();
        listeners_running.spawn_local(close_when_idle(tunnel, forward_activity, after, stop_listening));
    }

    tokio::signal::ctrl_c().await.anyerr()?;
    kvlog::info!("shutting down, draining active forwards");
    stop_listening.cancel();
    listeners_running.close();
    listeners_running.wait().await;
    tunnel.forwards_running.close();
    if timeout(SHUTDOWN_DRAIN_TIMEOUT, tunnel.forwards_running.wait()).await.is_err() {
        kvlog::warn!("forwards still running at shutdown, cutting them off", forwards = tunnel.forwards_running.len(),);
    }
    tunnel.endpoint.close().await;
    Ok(())
}

/// A live connection to the server, and what it offered over it.
#[derive(Clone)]
struct Session {
    connection: Connection,
    path: PathWatch,
    /// Named forwards the server offered when this connection was made, sorted by name.
    catalog: Rc<[AdvertisedForward]>,
}

impl Session {
    fn forward_id(&self, remote: &str) -> Result<u16> {
        let found = self.catalog.binary_search_by(|forward| forward.name.as_str().cmp(remote));
        let Ok(index) = found else {
            bail_any!(
                "the server does not serve `{remote}`, its available forwards are {}",
                format_catalog(&self.catalog)
            );
        };
        Ok(self.catalog[index].id)
    }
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
    async fn connection(&self) -> Result<Session> {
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
        Ok(Session { connection, path, catalog: catalog.into() })
    }

    /// Hands the connection back, so the next forward dials a fresh one.
    async fn disconnect(&self) {
        let mut held = self.session.lock().await;
        let Some(session) = held.take() else {
            return;
        };
        session.connection.close(VarInt::from_u32(CLIENT_CLOSE_CODE), b"idle");
        kvlog::info!("closed idle connection", server = %self.server);
    }
}

/// Closes the connection once no forward has run for `after`.
///
/// An [`ActiveForward`] covers dialing through completion, so `idle_for` reports nothing while a
/// forward could use the connection and the connection in use is never the one closed. Closing
/// takes the lock that dialing holds, so the two cannot interleave; a forward that loses the race
/// simply finds no connection and dials, which is the path a server-side close already takes.
async fn close_when_idle(tunnel: Rc<Tunnel>, activity: ForwardActivity, after: Duration, stop: CancellationToken) {
    loop {
        let wait = match activity.idle_for() {
            Some(idle) => after.saturating_sub(idle),
            None => after,
        };
        tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            _ = sleep(wait) => {}
        }
        if activity.idle_for().is_some_and(|idle| idle >= after) {
            tunnel.disconnect().await;
            activity.restart_idle_clock();
        }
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

async fn listen(
    tunnel: Rc<Tunnel>,
    listener: TcpListener,
    remote: Rc<str>,
    forward_activity: ForwardActivity,
    stop: CancellationToken,
) {
    loop {
        let Some(accepted) = accept_until_cancelled(&listener, &stop).await else {
            return;
        };
        let (tcp, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(err) => {
                kvlog::warn!("accept failed", remote = remote.as_ref(), error = %err);
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => return,
                    _ = sleep(ACCEPT_ERROR_BACKOFF) => {}
                }
                continue;
            }
        };
        tcp.set_nodelay(true).ok();
        let Some(active_forward) = forward_activity.try_start() else {
            kvlog::warn!(
                "local connection refused, forwarding limit reached",
                peer = %peer,
                remote = remote.as_ref(),
            );
            drop(tcp);
            continue;
        };
        let forwarding = {
            let tunnel = tunnel.clone();
            let remote = remote.clone();
            async move {
                let _active_forward = active_forward;
                if let Err(err) = open(tunnel, tcp, peer, remote.as_ref()).await {
                    kvlog::warn!("forward failed", peer = %peer, remote = remote.as_ref(), error = %err);
                }
            }
        };
        tunnel.forwards_running.spawn_local(forwarding);
    }
}

/// Accepts one local TCP connection, giving shutdown priority when both events are ready.
async fn accept_until_cancelled(
    listener: &TcpListener,
    stop: &CancellationToken,
) -> Option<io::Result<(TcpStream, SocketAddr)>> {
    tokio::select! {
        biased;
        _ = stop.cancelled() => None,
        accepted = listener.accept() => Some(accepted),
    }
}

async fn open(tunnel: Rc<Tunnel>, tcp: TcpStream, peer: SocketAddr, remote: &str) -> Result<()> {
    let (id, path, (mut send, recv)) = open_forward_stream(&tunnel, remote).await?;
    let mut header = [STREAM_OPEN, 0, 0];
    header[1..].copy_from_slice(&id.to_be_bytes());

    send.write_all(&header).await.anyerr()?;
    kvlog::info!(
        "proxying TCP connection",
        peer = %peer,
        remote = remote,
        forward_id = id,
        path = path.kind().as_str(),
    );
    let Err(err) = forward_bidi(tcp, recv, send).await else {
        return Ok(());
    };
    let Some(code) = reset_code(&err) else {
        return Err(err).anyerr();
    };
    kvlog::warn!("server refused the forward", remote = remote, forward_id = id, reason = reset_reason(code));
    Ok(())
}

/// Opens a stream on a session that advertises `remote`, redialling once if the connection dies.
///
/// Validation lives inside the retry loop because a replacement session may advertise a
/// different catalog or assign a different ID after the server restarts.
async fn open_forward_stream(tunnel: &Tunnel, remote: &str) -> Result<(u16, PathWatch, (SendStream, RecvStream))> {
    let mut retried = false;
    loop {
        let session = tunnel.connection().await?;
        let id = session.forward_id(remote)?;
        if let Some(streams) = open_stream(&session.connection).await? {
            return Ok((id, session.path, streams));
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
mod tests {
    use super::*;
    use am_proto::{AUTH_FRAME_LEN, AuthFrame, auth_binding, encode_forwards};
    use iroh::address_lookup::memory::MemoryLookup;
    use tokio::sync::oneshot;

    #[test]
    fn parses_default_and_explicit_bind_addresses() {
        let default: Mapping = "8080:admin-http".parse().unwrap();
        assert_eq!(default.bind, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(default.remote, "admin-http");

        let explicit: Mapping = "[::1]:8080:admin-http".parse().unwrap();
        assert_eq!(explicit.bind, "[::1]:8080".parse().unwrap());
        assert_eq!(explicit.remote, "admin-http");
    }

    #[test]
    fn formats_forward_catalogs_for_people() {
        let catalog = vec![advertised(0, "admin-http", "System controller"), advertised(1, "ssh", "")];
        assert_eq!(catalog_table(&catalog), "NAME        INFO\nadmin-http  System controller\nssh         \n");
        assert_eq!(catalog_table(&[]), "No forwards available.\n");
    }

    #[test]
    fn normalizes_untrusted_catalog_descriptions_for_terminal_output() {
        let catalog = vec![
            advertised(0, "unsafe", "\u{1b}]0;owned\u{7}  alpha\u{8}beta\n\t\u{9b}gamma\u{7f}"),
            advertised(1, "empty", "\u{1b}\u{8}\n"),
        ];

        let table = catalog_table(&catalog);
        assert_eq!(table, "NAME    INFO\nunsafe  ]0;owned alpha beta gamma\nempty   \n");
        let diagnostic = format_catalog(&catalog);
        assert_eq!(diagnostic, "[`unsafe` (]0;owned alpha beta gamma), `empty`]");
        assert!(table.chars().all(|character| character == '\n' || !character.is_control()));
        assert!(diagnostic.chars().all(|character| !character.is_control()));
    }

    /// A mapping that cannot be honoured has to be rejected by `clap`, before any listener is
    /// bound, rather than binding something the user did not ask for.
    #[test]
    fn rejects_mappings_that_are_not_bind_local_name() {
        for text in ["", "9304", "9304:", ":admin", "9304:Admin", "9304:-admin", "host:80:admin"] {
            assert!(text.parse::<Mapping>().is_err(), "`{text}` was accepted as a forward mapping");
        }
    }

    /// A zero local port asks the operating system to choose one, which is why the bound
    /// address is read back from the listener rather than trusted from the mapping.
    #[test]
    fn accepts_an_ephemeral_local_port() {
        let mapping: Mapping = "0:admin-http".parse().unwrap();
        assert_eq!(mapping.bind, "127.0.0.1:0".parse().unwrap());
        assert_eq!(mapping.remote, "admin-http");
    }

    #[tokio::test]
    async fn listener_cancellation_interrupts_a_pending_accept() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stop = CancellationToken::new();
        let cancel = {
            let stop = stop.clone();
            async move {
                tokio::task::yield_now().await;
                stop.cancel();
            }
        };

        let ((), accepted) = tokio::join!(cancel, accept_until_cancelled(&listener, &stop));
        assert!(accepted.is_none(), "the listener accepted work after shutdown");
    }

    #[test]
    fn parses_idle_timeouts() {
        assert_eq!("30s".parse(), Ok(IdleTimeout::After(Duration::from_secs(30))));
        assert_eq!("5m".parse(), Ok(IdleTimeout::After(Duration::from_secs(300))));
        assert_eq!("1h".parse(), Ok(IdleTimeout::After(Duration::from_secs(3600))));
        assert_eq!("300".parse(), Ok(IdleTimeout::After(Duration::from_secs(300))));
        assert_eq!(DEFAULT_IDLE_TIMEOUT.parse(), Ok(IdleTimeout::After(Duration::from_secs(300))));

        for text in ["0", "0s", "0m", "off", "never"] {
            assert_eq!(text.parse(), Ok(IdleTimeout::Never), "`{text}` did not disable the idle timeout");
        }
        for text in ["", "s", "-1", "5 m", "5min", "1d", "1e3", "18446744073709551615h"] {
            assert!(text.parse::<IdleTimeout>().is_err(), "`{text}` was accepted as a duration");
        }
    }

    /// The idle timeout is read from client-side forward activity, so the clock has to start when
    /// the last forward ends rather than when any one of them does.
    #[tokio::test(start_paused = true)]
    async fn the_idle_clock_starts_with_the_last_forward() {
        let activity = ForwardActivity::new(2);
        assert_eq!(activity.idle_for(), Some(Duration::ZERO));

        let first = activity.try_start().expect("within the limit");
        let second = activity.try_start().expect("within the limit");
        assert!(activity.try_start().is_none(), "the client went past its forwarding limit");
        assert_eq!(activity.idle_for(), None);

        drop(first);
        assert_eq!(activity.idle_for(), None, "a forward that was still running counted as idle");
        tokio::time::advance(Duration::from_secs(10)).await;
        drop(second);
        assert_eq!(activity.idle_for(), Some(Duration::ZERO), "the idle clock did not start with the last forward");

        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(activity.idle_for(), Some(Duration::from_secs(5)));
        activity.restart_idle_clock();
        assert_eq!(activity.idle_for(), Some(Duration::ZERO), "the idle clock was not restarted");
    }

    fn advertised(id: u16, name: &str, info: &str) -> AdvertisedForward {
        AdvertisedForward { id, name: name.to_string(), info: info.to_string() }
    }

    /// Runs the server half of the v1 authentication exchange, replying with `catalog`.
    ///
    /// The stub verifies the proof rather than trusting it, so a client that stopped binding its
    /// frame to the connection would fail these tests instead of quietly skipping the step.
    /// Returns the pairing key the client proved and the transport it proved it over.
    async fn answer_authentication(
        connection: &Connection,
        server: EndpointId,
        catalog: &[AdvertisedForward],
    ) -> (EndpointId, EndpointId) {
        let transport = connection.remote_id();
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let frame = recv.read_to_end(AUTH_FRAME_LEN).await.unwrap();
        let frame = AuthFrame::parse(&frame).expect("the client sent a malformed authentication frame");
        let binding = auth_binding(connection, server, transport).unwrap();
        let pairing = frame.verify(&binding).expect("the client sent an invalid authentication proof");
        send.write_all(&encode_forwards(catalog).unwrap()).await.unwrap();
        send.finish().unwrap();
        (pairing, transport)
    }

    /// A server that authenticates a client and answers with a fixed catalog, which is all a
    /// client needs to dial, and nothing more.
    async fn stub_server(catalog: Vec<AdvertisedForward>) -> Endpoint {
        let (endpoint, _) = reporting_stub_server(catalog).await;
        endpoint
    }

    /// A [`stub_server`] that also reports the pairing key and transport of every connection.
    async fn reporting_stub_server(
        catalog: Vec<AdvertisedForward>,
    ) -> (Endpoint, std::sync::mpsc::Receiver<(EndpointId, EndpointId)>) {
        let endpoint = Endpoint::builder(presets::N0DisableRelay)
            .clear_address_lookup()
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let (report, joined) = std::sync::mpsc::channel();
        let serving = endpoint.clone();
        let server = endpoint.id();
        tokio::spawn(async move {
            while let Some(incoming) = serving.accept().await {
                let Ok(connection) = incoming.await else {
                    continue;
                };
                let catalog = catalog.clone();
                let report = report.clone();
                tokio::spawn(async move {
                    report.send(answer_authentication(&connection, server, &catalog).await).ok();
                    // The connection handle has to outlive authentication or dropping it would
                    // close the very session the client is about to use.
                    while connection.accept_bi().await.is_ok() {}
                });
            }
        });
        (endpoint, joined)
    }

    /// Advertises one catalog on the first connection and another after that connection is
    /// closed. Its one-stream transport budget lets the test hold the first connection at
    /// `open_bi`, making the retry deterministic.
    async fn changing_stub_server(
        first_catalog: Vec<AdvertisedForward>,
        later_catalog: Vec<AdvertisedForward>,
    ) -> (Endpoint, CancellationToken, oneshot::Receiver<()>) {
        let endpoint = Endpoint::builder(presets::N0DisableRelay)
            .clear_address_lookup()
            .alpns(vec![ALPN.to_vec()])
            .transport_config(transport_config(1))
            .bind()
            .await
            .unwrap();
        let close_first = CancellationToken::new();
        let closing = close_first.clone();
        let (blocker_ready, blocked) = oneshot::channel();
        let serving = endpoint.clone();
        let server = endpoint.id();
        tokio::spawn(async move {
            let mut first = true;
            let mut blocker_ready = Some(blocker_ready);
            while let Some(incoming) = serving.accept().await {
                let Ok(connection) = incoming.await else {
                    continue;
                };
                if first {
                    first = false;
                    answer_authentication(&connection, server, &first_catalog).await;

                    // Authentication returned the connection's only stream credit, so this
                    // second stream takes it again and parks the client's next `open_bi`.
                    let held = connection.accept_bi().await.unwrap();
                    blocker_ready.take().unwrap().send(()).unwrap();
                    closing.cancelled().await;
                    connection.close(VarInt::from_u32(CLIENT_CLOSE_CODE), b"replace session");
                    drop(held);
                    continue;
                }

                let catalog = later_catalog.clone();
                tokio::spawn(async move {
                    answer_authentication(&connection, server, &catalog).await;
                    while connection.accept_bi().await.is_ok() {}
                });
            }
        });
        (endpoint, close_first, blocked)
    }

    async fn stub_tunnel(server: &Endpoint, wanted: Vec<&str>) -> Rc<Tunnel> {
        stub_tunnel_with_pairing(server, wanted, SecretKey::generate()).await
    }

    async fn stub_tunnel_with_pairing(server: &Endpoint, wanted: Vec<&str>, pairing: SecretKey) -> Rc<Tunnel> {
        let lookup = MemoryLookup::new();
        lookup.add_endpoint_info(server.addr());
        let endpoint = Endpoint::builder(presets::N0DisableRelay)
            .clear_address_lookup()
            .address_lookup(lookup)
            .secret_key(SecretKey::generate())
            .transport_config(transport_config(0))
            .bind()
            .await
            .unwrap();
        Rc::new(Tunnel {
            endpoint,
            pairing,
            server: server.id(),
            wanted: wanted.into_iter().map(str::to_string).collect(),
            session: Mutex::new(None),
            failed_at: Cell::new(None),
            forwards_running: TaskTracker::new(),
        })
    }

    /// The whole point of the lazy connection: nothing is dialled until a forward needs it, the
    /// connection is handed back once none does, and the next forward gets a fresh one.
    #[tokio::test]
    async fn dials_on_demand_and_closes_when_idle() {
        const IDLE: Duration = Duration::from_millis(200);

        timeout(Duration::from_secs(30), async {
            let server = stub_server(vec![advertised(7, "admin-http", "System controller")]).await;
            let tunnel = stub_tunnel(&server, vec!["admin-http"]).await;
            let activity = ForwardActivity::new(1);
            let stop = CancellationToken::new();
            assert!(tunnel.session.lock().await.is_none(), "the tunnel dialled before a forward asked it to");

            let watching = close_when_idle(tunnel.clone(), activity.clone(), IDLE, stop.clone());
            let forwarding = async {
                // Activity covers the dial, exactly as `listen` tracks it across `open`.
                let active_forward = activity.try_start().expect("within the limit");
                let session = tunnel.connection().await.unwrap();
                assert_eq!(session.forward_id("admin-http").unwrap(), 7, "the catalog did not come back from the dial");

                sleep(IDLE * 5).await;
                assert!(
                    tunnel.session.lock().await.is_some(),
                    "the connection was closed while a forward was still running"
                );

                drop(active_forward);
                sleep(IDLE * 5).await;
                assert!(tunnel.session.lock().await.is_none(), "the idle connection was not closed");
                assert!(session.connection.close_reason().is_some(), "the idle connection was dropped, not closed");

                let active_forward = activity.try_start().expect("within the limit");
                let session = tunnel.connection().await.unwrap();
                assert!(session.connection.close_reason().is_none(), "the redial did not produce a live connection");
                drop(active_forward);
                stop.cancel();
            };
            tokio::join!(watching, forwarding);

            tunnel.endpoint.close().await;
            server.close().await;
        })
        .await
        .expect("lazy connection scenario timed out");
    }

    /// A mapping the server will not serve used to be caught at start-up. It now has to fail its
    /// own forward, and only its own, with the same explanation.
    #[tokio::test]
    async fn an_unserved_name_fails_only_its_own_forward() {
        timeout(Duration::from_secs(30), async {
            let server = stub_server(vec![advertised(7, "admin-http", "System controller")]).await;
            let tunnel = stub_tunnel(&server, vec!["admin-http", "missing"]).await;
            let (tcp, _peer) = tcp_pair().await;
            let peer = tcp.local_addr().unwrap();

            let err = open(tunnel.clone(), tcp, peer, "missing").await.expect_err("an unserved name was forwarded");
            assert!(format!("{err:#}").contains("the server does not serve `missing`"), "unhelpful error: {err:#}");

            let session = tunnel.connection().await.unwrap();
            assert_eq!(session.forward_id("admin-http").unwrap(), 7, "the served catalog was lost with the failure");

            tunnel.endpoint.close().await;
            server.close().await;
        })
        .await
        .expect("unserved port scenario timed out");
    }

    /// A retry gets a fresh catalog. The name resolved on the old connection must therefore be
    /// validated again before a stream is opened on its replacement.
    #[tokio::test]
    async fn a_retried_forward_obeys_the_replacement_sessions_catalog() {
        timeout(Duration::from_secs(30), async {
            let (server, close_first, blocker_ready) = changing_stub_server(
                vec![advertised(7, "admin-http", "Old")],
                vec![advertised(1, "admin-http", "New")],
            )
            .await;
            let tunnel = stub_tunnel(&server, vec!["admin-http"]).await;
            let first = tunnel.connection().await.unwrap();
            assert_eq!(first.forward_id("admin-http").unwrap(), 7);

            let (mut blocker_send, _blocker_recv) = first.connection.open_bi().await.unwrap();
            blocker_send.write_all(&[0xff]).await.unwrap();
            blocker_ready.await.unwrap();

            let close = async {
                // `biased` polls the opening future first, and this yield lets it park on the
                // exhausted stream budget before the server closes the old connection.
                tokio::task::yield_now().await;
                close_first.cancel();
            };
            let (opened, ()) = tokio::join!(biased; open_forward_stream(&tunnel, "admin-http"), close);
            let (id, _, _) = opened.expect("the replacement session lost the named forward");
            assert_eq!(id, 1, "the replacement session reused the stale forward ID");

            tunnel.endpoint.close().await;
            server.close().await;
        })
        .await
        .expect("session replacement scenario timed out");
    }

    /// The whole point of the split: a stored pairing key authorises the client, while every
    /// endpoint it binds is a throwaway transport identity that the server never authorises.
    #[tokio::test]
    async fn each_bind_gets_a_fresh_transport_key_under_one_pairing_key() {
        timeout(Duration::from_secs(30), async {
            let server = stub_server(Vec::new()).await;
            let pairing = SecretKey::generate();

            let first = stub_tunnel_with_pairing(&server, Vec::new(), pairing.clone()).await;
            let second = stub_tunnel_with_pairing(&server, Vec::new(), pairing.clone()).await;

            assert_ne!(first.endpoint.id(), second.endpoint.id(), "two binds shared a transport key");
            assert_ne!(first.endpoint.id(), pairing.public(), "the pairing key was used as a transport key");
            assert_ne!(second.endpoint.id(), pairing.public(), "the pairing key was used as a transport key");
            assert_eq!(first.pairing.public(), second.pairing.public(), "the pairing key was not shared");

            first.endpoint.close().await;
            second.endpoint.close().await;
            server.close().await;
        })
        .await
        .expect("transport key scenario timed out");
    }

    /// A proof is bound to one connection, so reconnecting has to produce a new one. The
    /// endpoint is not rebound for it, which is what keeps a reconnect cheap.
    #[tokio::test]
    async fn a_reconnect_reuses_the_endpoint_and_proves_the_pairing_key_again() {
        timeout(Duration::from_secs(30), async {
            let (server, joined) = reporting_stub_server(vec![advertised(7, "admin-http", "")]).await;
            let pairing = SecretKey::generate();
            let tunnel = stub_tunnel_with_pairing(&server, vec!["admin-http"], pairing.clone()).await;

            let first = tunnel.connection().await.unwrap();
            tunnel.disconnect().await;
            let second = tunnel.connection().await.unwrap();
            assert!(first.connection.close_reason().is_some(), "the first connection was not replaced");
            assert!(second.connection.close_reason().is_none());

            // Each connection had to carry its own valid proof, since the stub verifies one per
            // connection and panics on a proof that does not bind to it.
            let joined: Vec<_> = std::iter::from_fn(|| joined.try_recv().ok()).collect();
            assert_eq!(joined.len(), 2, "the reconnect did not authenticate again");
            assert_eq!(joined[0], (pairing.public(), tunnel.endpoint.id()));
            assert_eq!(joined[1], (pairing.public(), tunnel.endpoint.id()), "the reconnect rebound the endpoint");

            tunnel.endpoint.close().await;
            server.close().await;
        })
        .await
        .expect("reconnect scenario timed out");
    }

    /// The diagnostic for a refused client is the one thing that tells an operator what to put
    /// in the configuration, so it has to name the pairing token and the field it belongs in,
    /// never the ephemeral transport ID the server does not authorise.
    #[tokio::test]
    async fn an_unauthorised_client_is_told_its_pairing_token() {
        timeout(Duration::from_secs(30), async {
            let endpoint = Endpoint::builder(presets::N0DisableRelay)
                .clear_address_lookup()
                .alpns(vec![ALPN.to_vec()])
                .bind()
                .await
                .unwrap();
            let refusing = endpoint.clone();
            tokio::spawn(async move {
                while let Some(incoming) = refusing.accept().await {
                    let Ok(connection) = incoming.await else {
                        continue;
                    };
                    connection.close(VarInt::from_u32(CLOSE_UNAUTHORISED), b"not authorised");
                }
            });

            let pairing = SecretKey::generate();
            let tunnel = stub_tunnel_with_pairing(&endpoint, Vec::new(), pairing.clone()).await;
            let Err(err) = tunnel.connection().await else {
                panic!("a refused client dialled successfully");
            };
            let err = format!("{err:#}");

            assert!(err.contains(&pairing.public().to_string()), "the pairing token was not reported: {err}");
            assert!(err.contains("token"), "the config field was not named: {err}");
            assert!(!err.contains(&tunnel.endpoint.id().to_string()), "the transport ID was offered as the credential");

            tunnel.endpoint.close().await;
            endpoint.close().await;
        })
        .await
        .expect("unauthorised diagnostic scenario timed out");
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connect = TcpStream::connect(listener.local_addr().unwrap());
        let accept = listener.accept();
        let (near, far) = tokio::join!(connect, accept);
        (near.unwrap(), far.unwrap().0)
    }
}
