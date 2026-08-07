//! Serves TCP backends over iroh to any number of tunnel clients.

mod config;

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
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
use n0_error::{Result, StdResultExt};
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
    let config = config::load(path)?;
    for warning in &config.warnings {
        kvlog::warn!("configuration warning", detail = %warning);
    }
    let key = config.key;
    let allow_anonymous = config.allow_anonymous;
    let clients = config.clients;
    let forwards = config
        .forwards
        .into_iter()
        .map(|(name, forward)| Forward { name, target: forward.target, info: forward.info })
        .collect();
    let server = Arc::new(Server::new(forwards, clients, allow_anonymous)?);
    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(key)
        .transport_config(transport_config(STREAMS_PER_CONNECTION))
        .hooks(Admission { server: server.clone() })
        .bind()
        .await?;

    if timeout(ONLINE_TIMEOUT, endpoint.online()).await.is_err() {
        kvlog::warn!("no home relay yet, continuing anyway");
    }
    kvlog::info!(
        "serving",
        key = %endpoint.id(),
        clients = server.clients.len(),
        allow_anonymous = server.anonymous.is_some(),
        connection_limit = CONNECTION_LIMIT,
        stream_limit = STREAM_LIMIT,
        streams_per_connection = STREAMS_PER_CONNECTION,
        client_connection_limit = CLIENT_CONNECTION_LIMIT,
        client_stream_limit = CLIENT_STREAM_LIMIT,
    );
    for forward in &server.forwards {
        kvlog::info!("forward", name = forward.name.as_str(), target = %forward.target, info = forward.info.as_str());
    }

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
    tokio::signal::ctrl_c().await.anyerr()?;
    kvlog::info!("shutting down, draining active forwards");
    router.shutdown().await.anyerr()?;
    Ok(())
}

/// The forwards on offer and who may ask for them.
#[derive(Debug)]
struct Server {
    /// Sorted by name, with each position serving as the compact wire ID.
    forwards: Vec<Forward>,
    clients: Vec<Arc<Client>>,
    /// The all-forwards profile used for clients not listed in the configuration.
    anonymous: Option<Arc<AccessProfile>>,
    connection_slots: Arc<Semaphore>,
    stream_slots: Arc<Semaphore>,
    /// Signals every established connection to stop accepting new streams.
    stop_accepting_streams: CancellationToken,
    /// Connection handlers currently able to admit streams.
    stream_acceptors: TaskTracker,
    /// Forwards currently copying bytes, so shutdown can wait for them.
    forwards_running: TaskTracker,
}

/// One configured forward and its private backend.
#[derive(Debug)]
struct Forward {
    name: String,
    target: SocketAddr,
    info: String,
}

/// One authorised client, and the share of the server it may hold at once.
///
/// The per-client slots are what stop one client denying service to the others, either by
/// reconnecting in a loop or simply by opening every forward it is allowed.
#[derive(Debug)]
struct Client {
    name: String,
    id: EndpointId,
    profile: Arc<AccessProfile>,
    connection_slots: Arc<Semaphore>,
    stream_slots: Arc<Semaphore>,
}

impl Client {
    fn new(name: String, id: EndpointId, profile: Arc<AccessProfile>) -> Client {
        Client {
            name,
            id,
            profile,
            connection_slots: Arc::new(Semaphore::new(CLIENT_CONNECTION_LIMIT)),
            stream_slots: Arc::new(Semaphore::new(CLIENT_STREAM_LIMIT)),
        }
    }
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

/// What one connected client may ask for.
#[derive(Clone)]
enum Access {
    Anonymous(Arc<AccessProfile>),
    Client(Arc<Client>),
}

impl Access {
    fn name(&self) -> &str {
        match self {
            Access::Anonymous(_) => "anonymous",
            Access::Client(client) => &client.name,
        }
    }

    fn profile(&self) -> &AccessProfile {
        match self {
            Access::Anonymous(profile) => profile,
            Access::Client(client) => &client.profile,
        }
    }

    fn permits(&self, id: u16) -> bool {
        self.profile().permits(id)
    }

    fn catalog(&self) -> &Bytes {
        &self.profile().catalog
    }

    /// Takes one of this client's own slots, if it has any of that kind left.
    ///
    /// Anonymous access is not tracked per identity, since a fresh key costs an attacker
    /// nothing, so it is bounded only by the server wide slots.
    fn take_slot(&self, kind: Slot) -> Result<Option<OwnedSemaphorePermit>, ()> {
        let Access::Client(client) = self else {
            return Ok(None);
        };
        let slots = match kind {
            Slot::Connection => &client.connection_slots,
            Slot::Stream => &client.stream_slots,
        };
        match slots.clone().try_acquire_owned() {
            Ok(permit) => Ok(Some(permit)),
            Err(_) => Err(()),
        }
    }
}

/// Which of a client's two budgets to draw from.
#[derive(Clone, Copy)]
enum Slot {
    Connection,
    Stream,
}

impl Server {
    fn new(forwards: Vec<Forward>, configured_clients: Vec<config::Client>, allow_anonymous: bool) -> Result<Server> {
        let advertised: Vec<_> = forwards
            .iter()
            .enumerate()
            .map(|(id, forward)| AdvertisedForward {
                id: id as u16,
                name: forward.name.clone(),
                info: forward.info.clone(),
            })
            .collect();
        let all =
            Arc::new(AccessProfile { allowed: None, catalog: Bytes::from(encode_forwards(&advertised).anyerr()?) });

        // Profiles are keyed by their normalized ID set so repeated or reordered allow-lists
        // share both the authorization index and the encoded catalog.
        let mut profiles: HashMap<Arc<[u16]>, Arc<AccessProfile>> = HashMap::new();
        let mut clients = Vec::with_capacity(configured_clients.len());
        for client in configured_clients {
            let profile = match client.allow {
                None => all.clone(),
                Some(names) => {
                    let mut ids = Vec::with_capacity(names.len());
                    for name in names {
                        if let Ok(id) = forwards.binary_search_by(|forward| forward.name.as_str().cmp(&name)) {
                            ids.push(id as u16);
                        }
                    }
                    ids.sort_unstable();
                    ids.dedup();
                    if ids.len() == forwards.len() {
                        all.clone()
                    } else {
                        let ids: Arc<[u16]> = ids.into();
                        if let Some(profile) = profiles.get(&ids) {
                            profile.clone()
                        } else {
                            let catalog: Vec<_> = ids.iter().map(|id| advertised[*id as usize].clone()).collect();
                            let profile = Arc::new(AccessProfile {
                                allowed: Some(ids.clone()),
                                catalog: Bytes::from(encode_forwards(&catalog).anyerr()?),
                            });
                            profiles.insert(ids, profile.clone());
                            profile
                        }
                    }
                }
            };
            clients.push(Arc::new(Client::new(client.name, client.id, profile)));
        }

        Ok(Server {
            forwards,
            clients,
            anonymous: allow_anonymous.then(|| all.clone()),
            connection_slots: Arc::new(Semaphore::new(CONNECTION_LIMIT)),
            stream_slots: Arc::new(Semaphore::new(STREAM_LIMIT)),
            stop_accepting_streams: CancellationToken::new(),
            stream_acceptors: TaskTracker::new(),
            forwards_running: TaskTracker::new(),
        })
    }

    fn access(&self, id: EndpointId) -> Option<Access> {
        for client in &self.clients {
            if client.id == id {
                return Some(Access::Client(client.clone()));
            }
        }
        self.anonymous.clone().map(Access::Anonymous)
    }

    fn forward(&self, id: u16) -> Option<&Forward> {
        self.forwards.get(id as usize)
    }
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
        // `Admission` runs during the handshake and rejects anyone unknown, so this cannot fail.
        let access = server.access(id).expect("Admission accepted this client");
        let Ok(_client_permit) = access.take_slot(Slot::Connection) else {
            kvlog::warn!(
                "connection refused, client connection limit reached",
                client = %id,
                name = access.name(),
            );
            connection.close(VarInt::from_u32(CLOSE_BUSY), b"client connection limit reached");
            return Ok(());
        };
        kvlog::info!("client connected", client = %id, name = access.name());
        let path = watch_path(&connection, id);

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
                kvlog::warn!(
                    "stream refused, server forwarding limit reached",
                    client = %id,
                    name = access.name(),
                );
                reject(send, recv, RESET_BUSY);
                continue;
            };
            let Ok(client_stream_permit) = access.take_slot(Slot::Stream) else {
                kvlog::warn!(
                    "stream refused, client forwarding limit reached",
                    client = %id,
                    name = access.name(),
                );
                reject(send, recv, RESET_BUSY);
                continue;
            };
            let forwarding = {
                let server = server.clone();
                let access = access.clone();
                let path = path.clone();
                async move {
                    let _stream_permit = stream_permit;
                    let _client_stream_permit = client_stream_permit;
                    if let Err(err) = stream(server, access, id, path, send, recv).await {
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
    access: Access,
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
    match kind[0] {
        STREAM_QUERY => {
            send.write_chunk(access.catalog().clone()).await.anyerr()?;
            send.finish().anyerr()?;
            Ok(())
        }
        STREAM_OPEN => open(&server, &access, client, &path, send, recv).await,
        _ => {
            reject(send, recv, RESET_PROTOCOL);
            Ok(())
        }
    }
}

async fn open(
    server: &Server,
    access: &Access,
    client: EndpointId,
    path: &PathWatch,
    send: SendStream,
    mut recv: RecvStream,
) -> Result<()> {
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
    let id = u16::from_be_bytes(id);

    let Some(forward) = server.forward(id) else {
        kvlog::warn!(
            "refused forward, no such ID",
            client = %client,
            name = access.name(),
            forward_id = id,
        );
        reject(send, recv, RESET_UNKNOWN_FORWARD);
        return Ok(());
    };
    if !access.permits(id) {
        kvlog::warn!(
            "refused forward, not allowed",
            client = %client,
            name = access.name(),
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
                name = access.name(),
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
                name = access.name(),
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
        name = access.name(),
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

    fn server(allow_anonymous: bool, clients: Vec<config::Client>) -> Server {
        Server::new(
            vec![
                Forward { name: "admin-http".into(), target: "127.0.0.1:8080".parse().unwrap(), info: "Admin".into() },
                Forward { name: "ssh".into(), target: "127.0.0.1:8081".parse().unwrap(), info: String::new() },
            ],
            clients,
            allow_anonymous,
        )
        .unwrap()
    }

    fn client(allow: Option<Vec<&str>>) -> (EndpointId, config::Client) {
        let id = SecretKey::generate().public();
        let allow = allow.map(|allow| allow.into_iter().map(str::to_string).collect());
        (id, config::Client { name: "alice".to_string(), id, allow })
    }

    fn catalog(access: &Access) -> Vec<AdvertisedForward> {
        decode_forwards(access.catalog()).unwrap()
    }

    #[test]
    fn denies_unlisted_clients_by_default() {
        let server = server(false, Vec::new());
        assert!(server.access(SecretKey::generate().public()).is_none());
    }

    #[test]
    fn enforces_per_client_forwards() {
        let (key, alice) = client(Some(vec!["admin-http"]));
        let server = server(false, vec![alice]);
        let access = server.access(key).unwrap();
        assert!(access.permits(0));
        assert!(!access.permits(1));
        assert!(server.access(SecretKey::generate().public()).is_none());
    }

    #[test]
    fn explicit_anonymous_mode_permits_all_forwards() {
        let server = server(true, Vec::new());
        let access = server.access(SecretKey::generate().public()).unwrap();
        assert!(access.permits(0));
        assert!(access.permits(1));
    }

    /// The query reply drives the client's start-up check, so it has to list exactly the
    /// forwards this client can actually open, and each of those has to resolve to a backend.
    #[test]
    fn the_query_reply_lists_exactly_the_openable_forwards() {
        let (key, alice) = client(Some(vec!["ssh"]));
        let server = server(false, vec![alice]);
        let access = server.access(key).unwrap();

        assert_eq!(catalog(&access), vec![AdvertisedForward { id: 1, name: "ssh".into(), info: String::new() }]);
        assert_eq!(server.forward(1).map(|forward| forward.target), "127.0.0.1:8081".parse().ok());
        assert!(server.forward(2).is_none());
        assert_eq!(access.name(), "alice");
    }

    /// An `allow` entry naming a missing forward is accepted by the configuration parser.
    /// It has to stay harmless: the name is never advertised and opening it is still refused.
    #[test]
    fn an_allow_entry_without_a_forward_grants_nothing() {
        let (key, alice) = client(Some(vec!["admin-http", "missing"]));
        let server = server(false, vec![alice]);
        let access = server.access(key).unwrap();

        assert_eq!(catalog(&access)[0].name, "admin-http");
        assert!(access.permits(0));
        assert!(!access.permits(1));
        assert!(server.forwards.iter().all(|forward| forward.name != "missing"));
    }

    /// An empty `allow` list authorises the client but grants no forward, which is different
    /// from omitting `allow` entirely.
    #[test]
    fn an_empty_allow_list_authorises_a_client_with_no_forwards() {
        let (key, alice) = client(Some(Vec::new()));
        let restricted = server(false, vec![alice]);
        let access = restricted.access(key).unwrap();
        assert!(catalog(&access).is_empty());
        assert!(!access.permits(0));

        let (key, alice) = client(None);
        let unrestricted = server(false, vec![alice]);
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
        let server = server(false, vec![first, second]);
        let first = server.access(first_key).unwrap();
        let second = server.access(second_key).unwrap();

        assert!(std::ptr::eq(first.profile(), second.profile()));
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
        let server = server(false, vec![alice]);
        let access = server.access(key).unwrap();

        let mut held = Vec::new();
        for _ in 0..CLIENT_CONNECTION_LIMIT {
            held.push(access.take_slot(Slot::Connection).expect("within the client's own limit"));
        }
        assert!(access.take_slot(Slot::Connection).is_err(), "a client took more connections than its own limit");
        assert_eq!(
            server.connection_slots.available_permits(),
            CONNECTION_LIMIT,
            "the per-client limit bit only after the server wide slots were spent"
        );

        drop(held);
        assert!(access.take_slot(Slot::Connection).is_ok(), "slots were not returned");
    }

    /// Anonymous clients are bounded only by the server wide slots. A per-identity budget would
    /// buy nothing there, since a fresh key costs an attacker a handshake and nothing else.
    #[test]
    fn anonymous_access_draws_only_on_the_server_wide_slots() {
        let server = server(true, Vec::new());
        let access = server.access(SecretKey::generate().public()).unwrap();
        for _ in 0..CLIENT_CONNECTION_LIMIT + 1 {
            assert!(matches!(access.take_slot(Slot::Connection), Ok(None)));
            assert!(matches!(access.take_slot(Slot::Stream), Ok(None)));
        }
    }

    /// [`Admission`] runs during `incoming.await`, so a rejected client never reaches `accept`.
    /// The identity check inside `accept` is therefore unreachable, and this test is what says
    /// so: if it ever fails, that check is load bearing again.
    #[tokio::test]
    async fn admission_rejects_before_the_connection_is_handed_over() {
        let listed = SecretKey::generate();
        let server = Arc::new(server(
            false,
            vec![config::Client { name: "alice".to_string(), id: listed.public(), allow: None }],
        ));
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
            let server = Arc::new(server(true, Vec::new()));
            let endpoint = Endpoint::builder(presets::N0DisableRelay)
                .clear_address_lookup()
                .alpns(vec![ALPN.to_vec()])
                .bind()
                .await
                .unwrap();
            let peer = Endpoint::builder(presets::N0DisableRelay).clear_address_lookup().bind().await.unwrap();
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
            let server = Arc::new(server(true, Vec::new()));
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
