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
    endpoint::{Connection, ConnectionError, RecvStream, SendStream, presets},
};
use n0_error::{Result, StdResultExt, bail_any};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Mutex,
    time::{sleep, timeout},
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

/// Single-threaded admission control for active forwards.
#[derive(Clone)]
struct ForwardSlots {
    available: Rc<Cell<usize>>,
}

impl ForwardSlots {
    fn new(limit: usize) -> Self {
        Self { available: Rc::new(Cell::new(limit)) }
    }

    fn try_acquire(&self) -> Option<ForwardSlot> {
        let available = self.available.get();
        if available == 0 {
            return None;
        }
        self.available.set(available - 1);
        Some(ForwardSlot { available: self.available.clone() })
    }
}

/// Returns one forwarding slot even when its task is cancelled or panics.
struct ForwardSlot {
    available: Rc<Cell<usize>>,
}

impl Drop for ForwardSlot {
    fn drop(&mut self) {
        self.available.set(self.available.get() + 1);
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
    let tunnel = Rc::new(Tunnel {
        endpoint,
        server: args.server,
        connection: Mutex::new(None),
        forwards_running: TaskTracker::new(),
    });
    let forward_slots = ForwardSlots::new(FORWARD_LIMIT);
    let stop_listening = CancellationToken::new();
    let listeners_running = TaskTracker::new();

    let available = query(&tunnel).await?;
    let mut missing = Vec::new();
    for mapping in &args.forwards {
        if !available.contains(&mapping.remote) {
            missing.push(mapping.remote);
        }
    }
    if !missing.is_empty() {
        bail_any!("the server does not serve {missing:?}, it serves {available:?}");
    }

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

/// Holds the connection to the server, replacing it once it closes.
struct Tunnel {
    endpoint: Endpoint,
    server: EndpointId,
    connection: Mutex<Option<(Connection, PathWatch)>>,
    /// Forwards currently copying bytes, so shutdown can wait for them.
    forwards_running: TaskTracker,
}

impl Tunnel {
    /// Returns the live connection to the server, dialling again if the last one has closed.
    async fn connection(&self) -> Result<(Connection, PathWatch)> {
        let mut held = self.connection.lock().await;
        if let Some((connection, path)) = &*held
            && connection.close_reason().is_none()
        {
            return Ok((connection.clone(), path.clone()));
        }
        let connection = self.endpoint.connect(self.server, ALPN).await?;
        let path = watch_path(&connection, self.server);
        *held = Some((connection.clone(), path.clone()));
        kvlog::info!("connected", server = %self.server);
        Ok((connection, path))
    }
}

async fn query(tunnel: &Tunnel) -> Result<Vec<u16>> {
    let (connection, _) = tunnel.connection().await?;
    let (mut send, mut recv) = connection.open_bi().await.anyerr()?;
    send.write_all(&[STREAM_QUERY]).await.anyerr()?;
    send.finish().anyerr()?;
    let body = match recv.read_to_end(QUERY_LIMIT).await {
        Ok(body) => body,
        Err(err) => {
            if unauthorised(&connection) {
                bail_any!(
                    "the server has not authorised client public key {}; add it to a [client.<name>] section",
                    tunnel.endpoint.id()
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

    let (connection, path) = tunnel.connection().await?;
    let (path, (mut send, recv)) = match open_stream(&connection).await? {
        Some(streams) => (path, streams),
        // The connection died between `close_reason()` reporting it live and `open_bi()` being
        // called. Dialling again is the whole retry; anything else has already been reported.
        None => {
            let (connection, path) = tunnel.connection().await?;
            let Some(streams) = open_stream(&connection).await? else {
                bail_any!("the connection to the server closed while opening a stream");
            };
            (path, streams)
        }
    };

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
}
