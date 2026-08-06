//! Maps ports served by an `am-server` onto local TCP listeners.

mod identity;

use std::{cell::Cell, io, net::SocketAddr, rc::Rc, str::FromStr, time::Duration};

use am_proto::{
    ALPN, CLOSE_UNAUTHORISED, PathKind, PathWatch, STREAM_OPEN, STREAM_QUERY, STREAMS_PER_CONNECTION, decode_ports,
    forward_bidi, reset_code, reset_reason, transport_config, watch_connection_path,
};
use clap::{Parser, Subcommand};
use identity::IdentityStore;
use iroh::{
    Endpoint, EndpointId,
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

const QUERY_LIMIT: usize = (u16::MAX as usize + 1) * 2;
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
#[command(about = "Map ports served by an am-server onto local TCP listeners")]
struct Args {
    /// Directory holding one private client identity per server.
    #[clap(long, global = true, value_name = "PATH")]
    identity_dir: Option<std::path::PathBuf>,

    #[clap(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Join a server and serve the requested port mappings.
    ///
    /// A private client identity is created on first use and reused for this server.
    Join(JoinArgs),
    /// Create or show the client identity to authorise on one server.
    Identity(ServerArgs),
    /// List server public keys and the client public key used for each.
    Identities,
}

#[derive(Parser)]
struct JoinArgs {
    /// Public key of the server to join.
    #[clap(long)]
    server: EndpointId,

    /// Port mapping to serve, binding 127.0.0.1 by default. Repeat for more than one.
    #[clap(long = "forward", short = 'd', value_name = "[BIND:]LOCAL:REMOTE")]
    forwards: Vec<Mapping>,

    /// Close the connection to the server after this long with no forward running.
    ///
    /// Takes `30s`, `5m`, `1h` or a plain number of seconds. `0` holds the connection open.
    #[clap(long, value_name = "DURATION", default_value = DEFAULT_IDLE_TIMEOUT)]
    idle_timeout: IdleTimeout,
}

#[derive(Parser)]
struct ServerArgs {
    /// Public key of the server this identity is for.
    #[clap(long)]
    server: EndpointId,
}

/// A local listener and the server port its connections reach.
#[derive(Clone, Copy)]
struct Mapping {
    bind: SocketAddr,
    remote: u16,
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

/// Single-threaded admission control for active forwards, and the clock the idle timeout reads.
#[derive(Clone)]
struct ForwardSlots {
    slots: Rc<Slots>,
}

/// Free forwarding slots, and when the last forward handed one back leaving none in use.
struct Slots {
    limit: usize,
    available: Cell<usize>,
    idle_since: Cell<Instant>,
}

impl ForwardSlots {
    fn new(limit: usize) -> Self {
        let slots = Slots { limit, available: Cell::new(limit), idle_since: Cell::new(Instant::now()) };
        Self { slots: Rc::new(slots) }
    }

    fn try_acquire(&self) -> Option<ForwardSlot> {
        let available = self.slots.available.get();
        if available == 0 {
            return None;
        }
        self.slots.available.set(available - 1);
        Some(ForwardSlot { slots: self.slots.clone() })
    }

    /// How long no forward has been running, or [`None`] while at least one is.
    ///
    /// A slot is taken before a forward dials and returned only once it is done, so this covers
    /// the whole life of a forward rather than just the part that copies bytes.
    fn idle_for(&self) -> Option<Duration> {
        if self.slots.available.get() != self.slots.limit {
            return None;
        }
        Some(self.slots.idle_since.get().elapsed())
    }

    /// Restarts the idle clock, so a connection just closed is not judged idle again immediately.
    fn touch(&self) {
        self.slots.idle_since.set(Instant::now());
    }
}

/// Returns one forwarding slot even when its task is cancelled or panics.
struct ForwardSlot {
    slots: Rc<Slots>,
}

impl Drop for ForwardSlot {
    fn drop(&mut self) {
        let available = self.slots.available.get() + 1;
        self.slots.available.set(available);
        if available == self.slots.limit {
            self.slots.idle_since.set(Instant::now());
        }
    }
}

impl FromStr for Mapping {
    type Err = String;

    fn from_str(text: &str) -> Result<Mapping, String> {
        let Some((local, remote)) = text.rsplit_once(':') else {
            return Err("expected [BIND:]LOCAL:REMOTE".to_string());
        };
        let Ok(remote) = remote.parse::<u16>() else {
            return Err(format!("`{remote}` is not a port number"));
        };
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

fn join_entry(args: JoinArgs, identities: IdentityStore) -> Result<()> {
    let runtime = tokio::runtime::LocalRuntime::new().expect("Runtime is supported on OS");
    // Note: we use spawn_local and then block on the task primarly as an optimization here.
    let task = runtime.spawn_local(join(args, identities));
    runtime.block_on(task).expect("Join Paniced")
}

fn main() {
    let logger = kvlog::spawn_collector_from_env(Some("am-client"), true);
    let args = Args::parse();
    let result = IdentityStore::discover(args.identity_dir).and_then(|identities| match args.command {
        Command::Join(args) => join_entry(args, identities),
        Command::Identity(args) => {
            let key = identities.get(args.server)?;
            println!("server public key: {}", args.server);
            println!("client public key: {}", key.public());
            Ok(())
        }
        Command::Identities => {
            for (server, client) in identities.list()? {
                println!("{server} -> {client}");
            }
            Ok(())
        }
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
        bail_any!("no port mappings given, pass at least one -d LOCAL:REMOTE");
    }
    let identity = identities.get(args.server)?;
    // `presets::N0` also installs a `PkarrPublisher`. A client sets no ALPNs and is never
    // dialled, so publishing would only put a permanent, world readable record mapping this
    // client's key to its relay and direct addresses on the n0 DNS server. The resolvers stay,
    // since the client still has to look the server up.
    let endpoint = Endpoint::builder(presets::N0)
        .clear_address_lookup()
        .address_lookup(PkarrResolver::n0_dns())
        .address_lookup(DnsAddressLookup::n0_dns())
        .secret_key(identity)
        .transport_config(transport_config(0))
        .bind()
        .await?;
    let mut wanted = Vec::with_capacity(args.forwards.len());
    for mapping in &args.forwards {
        wanted.push(mapping.remote);
    }
    wanted.sort_unstable();
    wanted.dedup();
    let tunnel = Rc::new(Tunnel {
        endpoint,
        server: args.server,
        wanted,
        session: Mutex::new(None),
        failed_at: Cell::new(None),
        forwards_running: TaskTracker::new(),
    });
    let forward_slots = ForwardSlots::new(FORWARD_LIMIT);
    let stop_listening = CancellationToken::new();
    let listeners_running = TaskTracker::new();
    kvlog::info!("joining", server = %args.server, idle_timeout = %args.idle_timeout);

    for mapping in args.forwards {
        let listener =
            TcpListener::bind(mapping.bind).await.with_std_context(|_| format!("binding {}", mapping.bind))?;
        let local = listener.local_addr().unwrap_or(mapping.bind);
        kvlog::info!(
            "listening",
            local = %local,
            remote = mapping.remote,
            forward_limit = FORWARD_LIMIT,
        );
        let tunnel = tunnel.clone();
        let forward_slots = forward_slots.clone();
        let stop_listening = stop_listening.clone();
        listeners_running
            .spawn_local(async move { listen(tunnel, listener, mapping.remote, forward_slots, stop_listening).await });
    }

    if let IdleTimeout::After(after) = args.idle_timeout {
        let tunnel = tunnel.clone();
        let forward_slots = forward_slots.clone();
        let stop_listening = stop_listening.clone();
        listeners_running.spawn_local(close_when_idle(tunnel, forward_slots, after, stop_listening));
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
    /// Ports the server offered when this connection was made.
    ports: Rc<[u16]>,
}

impl Session {
    fn ensure_serves(&self, remote: u16) -> Result<()> {
        if self.ports.binary_search(&remote).is_err() {
            bail_any!("the server does not serve {remote}, it serves {:?}", self.ports);
        }
        Ok(())
    }
}

/// Holds the connection to the server, dialling it on demand and replacing it once it closes.
struct Tunnel {
    endpoint: Endpoint,
    server: EndpointId,
    /// Remote ports the listeners map, checked against what each dial reports.
    wanted: Vec<u16>,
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

    /// Dials the server and asks it which ports this client may open.
    ///
    /// The port list is what the client used to check its mappings against at start-up. Asking on
    /// every dial keeps that check, and means a client that reconnects picks up a server whose
    /// forwards have changed since.
    async fn dial(&self) -> Result<Session> {
        let connection = self.endpoint.connect(self.server, ALPN).await?;
        let path = watch_path(&connection, self.server);
        kvlog::info!("connected", server = %self.server);
        let mut ports = match query(&connection, self.endpoint.id()).await {
            Ok(ports) => ports,
            Err(err) => {
                connection.close(VarInt::from_u32(CLIENT_CLOSE_CODE), b"query failed");
                return Err(err);
            }
        };
        // The wire format does not promise an order. Normalising once makes every forward's
        // membership check logarithmic and keeps diagnostics deterministic.
        ports.sort_unstable();
        ports.dedup();
        let mut missing = Vec::new();
        for port in &self.wanted {
            if ports.binary_search(port).is_err() {
                missing.push(*port);
            }
        }
        if !missing.is_empty() {
            kvlog::warn!(
                "the server does not serve every mapped port",
                missing = %format!("{missing:?}"),
                served = %format!("{ports:?}"),
            );
        }
        Ok(Session { connection, path, ports: ports.into() })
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
/// A forward holds its slot from before it dials until it is done, so `idle_for` reports nothing
/// while one is alive and the connection in use is never the one closed. Closing takes the lock
/// that dialling holds, so the two cannot interleave; a forward that loses the race simply finds
/// no connection and dials, which is the path a server-side close already takes.
async fn close_when_idle(tunnel: Rc<Tunnel>, slots: ForwardSlots, after: Duration, stop: CancellationToken) {
    loop {
        let wait = match slots.idle_for() {
            Some(idle) => after.saturating_sub(idle),
            None => after,
        };
        tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            _ = sleep(wait) => {}
        }
        if slots.idle_for().is_some_and(|idle| idle >= after) {
            tunnel.disconnect().await;
            slots.touch();
        }
    }
}

async fn query(connection: &Connection, client: EndpointId) -> Result<Vec<u16>> {
    let (mut send, mut recv) = connection.open_bi().await.anyerr()?;
    send.write_all(&[STREAM_QUERY]).await.anyerr()?;
    send.finish().anyerr()?;
    let body = match recv.read_to_end(QUERY_LIMIT).await {
        Ok(body) => body,
        Err(err) => {
            if unauthorised(connection) {
                bail_any!(
                    "the server has not authorised client public key {client}; add it to a [client.<name>] section"
                );
            }
            return Err(err).anyerr();
        }
    };
    let Some(ports) = decode_ports(&body) else {
        bail_any!("the server sent a malformed port list");
    };
    Ok(ports)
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
    remote: u16,
    forward_slots: ForwardSlots,
    stop: CancellationToken,
) {
    loop {
        let Some(accepted) = accept_until_cancelled(&listener, &stop).await else {
            return;
        };
        let (tcp, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(err) => {
                kvlog::warn!("accept failed", remote = remote, error = %err);
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => return,
                    _ = sleep(ACCEPT_ERROR_BACKOFF) => {}
                }
                continue;
            }
        };
        tcp.set_nodelay(true).ok();
        let Some(forward_slot) = forward_slots.try_acquire() else {
            kvlog::warn!(
                "local connection refused, forwarding limit reached",
                peer = %peer,
                remote = remote,
            );
            drop(tcp);
            continue;
        };
        let forwarding = {
            let tunnel = tunnel.clone();
            async move {
                let _forward_slot = forward_slot;
                if let Err(err) = open(tunnel, tcp, peer, remote).await {
                    kvlog::warn!("forward failed", peer = %peer, remote = remote, error = %err);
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

async fn open(tunnel: Rc<Tunnel>, tcp: TcpStream, peer: SocketAddr, remote: u16) -> Result<()> {
    let mut header = [STREAM_OPEN, 0, 0];
    header[1..].copy_from_slice(&remote.to_be_bytes());

    let (path, (mut send, recv)) = open_forward_stream(&tunnel, remote).await?;

    send.write_all(&header).await.anyerr()?;
    kvlog::info!(
        "proxying TCP connection",
        peer = %peer,
        remote = remote,
        path = path.kind().as_str(),
    );
    let Err(err) = forward_bidi(tcp, recv, send).await else {
        return Ok(());
    };
    let Some(code) = reset_code(&err) else {
        return Err(err).anyerr();
    };
    kvlog::warn!("server refused the forward", remote = remote, reason = reset_reason(code));
    Ok(())
}

/// Opens a stream on a session that advertises `remote`, redialling once if the connection dies.
///
/// Validation lives inside the retry loop because a replacement session may advertise a
/// different port list after the server restarts.
async fn open_forward_stream(tunnel: &Tunnel, remote: u16) -> Result<(PathWatch, (SendStream, RecvStream))> {
    let mut retried = false;
    loop {
        let session = tunnel.connection().await?;
        session.ensure_serves(remote)?;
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
mod tests {
    use super::*;
    use am_proto::write_ports;
    use iroh::address_lookup::memory::MemoryLookup;
    use tokio::sync::oneshot;

    #[test]
    fn parses_default_and_explicit_bind_addresses() {
        let default: Mapping = "8080:9304".parse().unwrap();
        assert_eq!(default.bind, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(default.remote, 9304);

        let explicit: Mapping = "[::1]:8080:9304".parse().unwrap();
        assert_eq!(explicit.bind, "[::1]:8080".parse().unwrap());
        assert_eq!(explicit.remote, 9304);
    }

    #[test]
    fn query_limit_covers_every_possible_port() {
        assert_eq!(QUERY_LIMIT, 131_072);
    }

    /// A mapping that cannot be honoured has to be rejected by `clap`, before any listener is
    /// bound, rather than binding something the user did not ask for.
    #[test]
    fn rejects_mappings_that_are_not_bind_local_remote() {
        for text in ["", "9304", "9304:", ":9304", "9304:70000", "host:80:9304"] {
            assert!(text.parse::<Mapping>().is_err(), "`{text}` was accepted as a port mapping");
        }
    }

    /// A zero local port asks the operating system to choose one, which is why the bound
    /// address is read back from the listener rather than trusted from the mapping.
    #[test]
    fn accepts_an_ephemeral_local_port() {
        let mapping: Mapping = "0:9304".parse().unwrap();
        assert_eq!(mapping.bind, "127.0.0.1:0".parse().unwrap());
        assert_eq!(mapping.remote, 9304);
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

    /// The idle timeout is read from the forwarding slots, so the clock has to start when the
    /// last forward ends rather than when any one of them does.
    #[tokio::test(start_paused = true)]
    async fn the_idle_clock_starts_with_the_last_forward() {
        let slots = ForwardSlots::new(2);
        assert_eq!(slots.idle_for(), Some(Duration::ZERO));

        let first = slots.try_acquire().expect("within the limit");
        let second = slots.try_acquire().expect("within the limit");
        assert!(slots.try_acquire().is_none(), "the slots went past their limit");
        assert_eq!(slots.idle_for(), None);

        drop(first);
        assert_eq!(slots.idle_for(), None, "a forward that was still running counted as idle");
        tokio::time::advance(Duration::from_secs(10)).await;
        drop(second);
        assert_eq!(slots.idle_for(), Some(Duration::ZERO), "the idle clock did not start with the last forward");

        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(slots.idle_for(), Some(Duration::from_secs(5)));
        slots.touch();
        assert_eq!(slots.idle_for(), Some(Duration::ZERO), "the idle clock was not restarted");
    }

    /// A server that answers [`STREAM_QUERY`] with a fixed port list, which is all a client
    /// needs to dial, and nothing more.
    async fn stub_server(ports: Vec<u16>) -> Endpoint {
        let endpoint = Endpoint::builder(presets::N0DisableRelay)
            .clear_address_lookup()
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let serving = endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = serving.accept().await {
                let Ok(connection) = incoming.await else {
                    continue;
                };
                let ports = ports.clone();
                tokio::spawn(async move {
                    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                        let mut kind = [0u8; 1];
                        if recv.read_exact(&mut kind).await.is_err() || kind[0] != STREAM_QUERY {
                            continue;
                        }
                        write_ports(&mut send, &ports).await.ok();
                        send.finish().ok();
                    }
                });
            }
        });
        endpoint
    }

    /// Advertises one port list on the first connection and another after that connection is
    /// closed. Its one-stream transport budget lets the test hold the first connection at
    /// `open_bi`, making the retry deterministic.
    async fn changing_stub_server(
        first_ports: Vec<u16>,
        later_ports: Vec<u16>,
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
        tokio::spawn(async move {
            let mut first = true;
            let mut blocker_ready = Some(blocker_ready);
            while let Some(incoming) = serving.accept().await {
                let Ok(connection) = incoming.await else {
                    continue;
                };
                if first {
                    first = false;
                    let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                    let mut kind = [0u8; 1];
                    recv.read_exact(&mut kind).await.unwrap();
                    assert_eq!(kind[0], STREAM_QUERY);
                    write_ports(&mut send, &first_ports).await.unwrap();
                    send.finish().unwrap();
                    drop(send);
                    drop(recv);

                    // This stream consumes the connection's only bidirectional stream credit.
                    // Keeping it alive parks the client's next `open_bi` until we close.
                    let held = connection.accept_bi().await.unwrap();
                    blocker_ready.take().unwrap().send(()).unwrap();
                    closing.cancelled().await;
                    connection.close(VarInt::from_u32(CLIENT_CLOSE_CODE), b"replace session");
                    drop(held);
                    continue;
                }

                let ports = later_ports.clone();
                tokio::spawn(async move {
                    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                        let mut kind = [0u8; 1];
                        if recv.read_exact(&mut kind).await.is_err() || kind[0] != STREAM_QUERY {
                            continue;
                        }
                        write_ports(&mut send, &ports).await.ok();
                        send.finish().ok();
                    }
                });
            }
        });
        (endpoint, close_first, blocked)
    }

    async fn stub_tunnel(server: &Endpoint, wanted: Vec<u16>) -> Rc<Tunnel> {
        let lookup = MemoryLookup::new();
        lookup.add_endpoint_info(server.addr());
        let endpoint = Endpoint::builder(presets::N0DisableRelay)
            .clear_address_lookup()
            .address_lookup(lookup)
            .transport_config(transport_config(0))
            .bind()
            .await
            .unwrap();
        Rc::new(Tunnel {
            endpoint,
            server: server.id(),
            wanted,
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
            let server = stub_server(vec![9304]).await;
            let tunnel = stub_tunnel(&server, vec![9304]).await;
            let slots = ForwardSlots::new(1);
            let stop = CancellationToken::new();
            assert!(tunnel.session.lock().await.is_none(), "the tunnel dialled before a forward asked it to");

            let watching = close_when_idle(tunnel.clone(), slots.clone(), IDLE, stop.clone());
            let forwarding = async {
                // A slot is held across the dial, exactly as `listen` holds one across `open`.
                let slot = slots.try_acquire().expect("within the limit");
                let session = tunnel.connection().await.unwrap();
                assert_eq!(&session.ports[..], &[9304], "the port list did not come back from the dial");

                sleep(IDLE * 5).await;
                assert!(
                    tunnel.session.lock().await.is_some(),
                    "the connection was closed while a forward was still running"
                );

                drop(slot);
                sleep(IDLE * 5).await;
                assert!(tunnel.session.lock().await.is_none(), "the idle connection was not closed");
                assert!(session.connection.close_reason().is_some(), "the idle connection was dropped, not closed");

                let slot = slots.try_acquire().expect("within the limit");
                let session = tunnel.connection().await.unwrap();
                assert!(session.connection.close_reason().is_none(), "the redial did not produce a live connection");
                drop(slot);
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
    async fn an_unserved_port_fails_only_its_own_forward() {
        timeout(Duration::from_secs(30), async {
            let server = stub_server(vec![9304]).await;
            let tunnel = stub_tunnel(&server, vec![9304, 9999]).await;
            let (tcp, _peer) = tcp_pair().await;
            let peer = tcp.local_addr().unwrap();

            let err = open(tunnel.clone(), tcp, peer, 9999).await.expect_err("an unserved port was forwarded");
            assert!(format!("{err:#}").contains("the server does not serve 9999"), "unhelpful error: {err:#}");

            let session = tunnel.connection().await.unwrap();
            assert_eq!(&session.ports[..], &[9304], "the served port list was lost with the failed forward");

            tunnel.endpoint.close().await;
            server.close().await;
        })
        .await
        .expect("unserved port scenario timed out");
    }

    /// A retry gets a fresh port list. The port validated on the old connection must therefore be
    /// validated again before a stream is opened on its replacement.
    #[tokio::test]
    async fn a_retried_forward_obeys_the_replacement_sessions_ports() {
        timeout(Duration::from_secs(30), async {
            let (server, close_first, blocker_ready) =
                changing_stub_server(vec![9304], vec![9999, 8888, 9999]).await;
            let tunnel = stub_tunnel(&server, vec![9304]).await;
            let first = tunnel.connection().await.unwrap();
            first.ensure_serves(9304).unwrap();

            let (mut blocker_send, _blocker_recv) = first.connection.open_bi().await.unwrap();
            blocker_send.write_all(&[0xff]).await.unwrap();
            blocker_ready.await.unwrap();

            let close = async {
                // `biased` polls the opening future first, and this yield lets it park on the
                // exhausted stream budget before the server closes the old connection.
                tokio::task::yield_now().await;
                close_first.cancel();
            };
            let (opened, ()) = tokio::join!(biased; open_forward_stream(&tunnel, 9304), close);
            let err = opened.expect_err("the replacement session accepted an unadvertised port");
            assert_eq!(
                format!("{err:#}"),
                "the server does not serve 9304, it serves [8888, 9999]",
                "the replacement port index was not normalised or checked",
            );

            tunnel.endpoint.close().await;
            server.close().await;
        })
        .await
        .expect("session replacement scenario timed out");
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connect = TcpStream::connect(listener.local_addr().unwrap());
        let accept = listener.accept();
        let (near, far) = tokio::join!(connect, accept);
        (near.unwrap(), far.unwrap().0)
    }
}
