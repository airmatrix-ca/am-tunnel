use super::*;
use am_proto::{MAX_CATALOG_SIZE, decode_forwards, sign_auth_frame};
use iroh::endpoint::{ConnectionError, ReadError, ReadToEndError};

fn forward(target: &str, info: &str) -> config::Forward {
    config::Forward { target: target.parse().unwrap(), info: info.to_string() }
}

fn server(clients: Vec<config::Client>) -> Server {
    keyed_server(SecretKey::generate(), clients)
}

fn keyed_server(key: SecretKey, clients: Vec<config::Client>) -> Server {
    Server::new(config::Config {
        key,
        forwards: BTreeMap::from([
            ("admin-http".to_string(), forward("127.0.0.1:8080", "Admin")),
            ("ssh".to_string(), forward("127.0.0.1:8081", "")),
        ]),
        clients,
        warnings: Vec::new(),
    })
    .unwrap()
}

/// A bound server endpoint that hands each accepted connection to a [`Handler`].
///
/// Every peer it dials from binds a freshly generated transport key, so no test here can
/// pass by mistaking a transport endpoint ID for a pairing key.
struct Harness {
    server: Arc<Server>,
    endpoint: Endpoint,
}

/// One dialling client: its endpoint, its connection, and the handler serving it.
struct Peer {
    endpoint: Endpoint,
    connection: Connection,
    serving: tokio::task::JoinHandle<std::result::Result<(), AcceptError>>,
}

impl Harness {
    async fn new(key: SecretKey, server: Server) -> Harness {
        let endpoint = Endpoint::builder(presets::N0DisableRelay)
            .clear_address_lookup()
            .secret_key(key)
            .alpns(vec![ALPN.to_vec()])
            .transport_config(transport_config(1))
            .bind()
            .await
            .unwrap();
        Harness { server: Arc::new(server), endpoint }
    }

    async fn serving(clients: Vec<config::Client>) -> Harness {
        let key = SecretKey::generate();
        Harness::new(key.clone(), keyed_server(key, clients)).await
    }

    /// Connects a peer and starts serving it, without authenticating.
    async fn dial(&self) -> Peer {
        let endpoint = Endpoint::builder(presets::N0DisableRelay)
            .clear_address_lookup()
            .transport_config(transport_config(0))
            .bind()
            .await
            .unwrap();
        let accepting = async { self.endpoint.accept().await.unwrap().await.unwrap() };
        let (connection, from_peer) = tokio::join!(endpoint.connect(self.endpoint.addr(), ALPN), accepting);
        let server = self.server.clone();
        let serving = tokio::spawn(async move { Handler(server).accept(from_peer).await });
        Peer { endpoint, connection: connection.unwrap(), serving }
    }

    /// Connects a peer and authenticates it, returning the catalog it was granted.
    async fn join(&self, pairing: &SecretKey) -> (Peer, Vec<AdvertisedForward>) {
        let peer = self.dial().await;
        let catalog = peer.authenticate(pairing).await.expect("authentication was refused");
        (peer, decode_forwards(&catalog).unwrap())
    }

    async fn close(self) {
        self.endpoint.close().await;
    }
}

impl Peer {
    /// Runs the client half of the v1 authentication exchange.
    async fn authenticate(&self, pairing: &SecretKey) -> Result<Vec<u8>> {
        let frame =
            sign_auth_frame(&self.connection, pairing, self.connection.remote_id(), self.endpoint.id()).anyerr()?;
        self.first_stream(&frame).await
    }

    /// Sends arbitrary bytes as the first stream, for the frames a real client never sends.
    async fn first_stream(&self, frame: &[u8]) -> Result<Vec<u8>> {
        let (mut send, mut recv) = self.connection.open_bi().await.anyerr()?;
        send.write_all(frame).await.anyerr()?;
        send.finish().anyerr()?;
        recv.read_to_end(MAX_CATALOG_SIZE).await.anyerr()
    }

    /// Opens a forward and returns the reset code the server refused it with, if it did.
    async fn open(&self, id: u16) -> Option<u32> {
        let (mut send, mut recv) = self.connection.open_bi().await.ok()?;
        let mut header = [STREAM_OPEN, 0, 0];
        header[1..].copy_from_slice(&id.to_be_bytes());
        send.write_all(&header).await.ok()?;
        let err = recv.read_to_end(MAX_CATALOG_SIZE).await.err()?;
        let ReadToEndError::Read(ReadError::Reset(code)) = err else {
            return None;
        };
        u32::try_from(code.into_inner()).ok()
    }

    /// The application code the server closed this connection with, once it has.
    async fn closed_with(&self) -> u32 {
        let ConnectionError::ApplicationClosed(close) = self.connection.closed().await else {
            panic!("the connection did not end in an application close");
        };
        u32::try_from(close.error_code.into_inner()).expect("close codes fit in a u32")
    }

    async fn close(self) {
        self.connection.close(VarInt::from_u32(0), b"test complete");
        self.serving.await.unwrap().unwrap();
        self.endpoint.close().await;
    }
}

fn client(allow: Option<Vec<&str>>) -> (EndpointId, config::Client) {
    let pairing_key = SecretKey::generate().public();
    let allow = allow.map(|allow| allow.into_iter().map(str::to_string).collect());
    (pairing_key, config::Client { name: "alice".to_string(), pairing_key, allow })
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

fn client_section(name: &str, token: EndpointId, allow: Option<&str>) -> String {
    let allow = allow.map(|allow| format!("allow = [{allow}]\n")).unwrap_or_default();
    format!("[client.{name}]\ntoken = \"{token}\"\n{allow}")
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
        &format!("{FORWARDS}{}{}", client_section("alice", alice, Some("\"ssh\"")), client_section("bob", bob, None)),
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
        let harness = Harness::new(file.key.clone(), file.serve()).await;
        let server = harness.server.clone();
        let (peer, _) = harness.join(&alice).await;

        let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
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

        peer.close().await;
        harness.close().await;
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

/// The catalog is the reply to a proof, so it must name exactly the forwards that pairing
/// key may open, and opening one of them has to work on the very same connection.
#[tokio::test]
async fn authentication_returns_the_authorised_catalog_and_unlocks_forwarding() {
    timeout(ONLINE_TIMEOUT, async {
        let alice = SecretKey::generate();
        let harness = Harness::serving(vec![config::Client {
            name: "alice".to_string(),
            pairing_key: alice.public(),
            allow: Some(vec!["ssh".to_string()]),
        }])
        .await;

        let (peer, catalog) = harness.join(&alice).await;
        assert_eq!(catalog, vec![AdvertisedForward { id: 1, name: "ssh".into(), info: String::new() }]);
        assert_ne!(peer.endpoint.id(), alice.public(), "the transport key was the pairing key");

        // `admin-http` is configured but not allowed, so it is refused rather than dialled.
        assert_eq!(peer.open(0).await, Some(RESET_FORBIDDEN));
        // A second authentication frame is an ordinary stream kind now, and an unknown one.
        let frame = sign_auth_frame(&peer.connection, &alice, peer.connection.remote_id(), peer.endpoint.id())
            .unwrap()
            .to_vec();
        let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
        send.write_all(&frame).await.unwrap();
        send.finish().unwrap();
        assert!(recv.read_to_end(MAX_CATALOG_SIZE).await.is_err(), "a second authentication was answered");

        peer.close().await;
        harness.close().await;
    })
    .await
    .expect("authenticated catalog scenario timed out");
}

/// An unconfigured pairing key and a forged proof have to be indistinguishable on the wire,
/// or the close code becomes an oracle for which tokens a server knows.
#[tokio::test]
async fn an_unknown_token_and_an_invalid_proof_are_refused_alike() {
    timeout(ONLINE_TIMEOUT, async {
        let alice = SecretKey::generate();
        let harness = Harness::serving(vec![config::Client {
            name: "alice".to_string(),
            pairing_key: alice.public(),
            allow: None,
        }])
        .await;

        let stranger = harness.dial().await;
        assert!(stranger.authenticate(&SecretKey::generate()).await.is_err(), "an unknown token was served");
        assert_eq!(stranger.closed_with().await, CLOSE_UNAUTHORISED);

        // Alice's real token with a signature over somebody else's binding: the key is
        // configured, so only the proof is wrong.
        let forger = harness.dial().await;
        let mut frame =
            sign_auth_frame(&forger.connection, &alice, forger.connection.remote_id(), SecretKey::generate().public())
                .unwrap();
        frame[1..33].copy_from_slice(alice.public().as_bytes());
        assert!(forger.first_stream(&frame).await.is_err(), "a forged proof was served");
        assert_eq!(forger.closed_with().await, CLOSE_UNAUTHORISED);

        stranger.serving.await.unwrap().unwrap();
        forger.serving.await.unwrap().unwrap();
        harness.close().await;
    })
    .await
    .expect("refusal scenario timed out");
}

/// A configuration with no clients is valid and serves nobody.
#[tokio::test]
async fn a_server_with_no_clients_refuses_every_connection() {
    timeout(ONLINE_TIMEOUT, async {
        let harness = Harness::serving(Vec::new()).await;
        let peer = harness.dial().await;

        assert!(peer.authenticate(&SecretKey::generate()).await.is_err(), "an unconfigured server served a peer");
        assert_eq!(peer.closed_with().await, CLOSE_UNAUTHORISED);

        peer.serving.await.unwrap().unwrap();
        harness.close().await;
    })
    .await
    .expect("empty configuration scenario timed out");
}

/// Every way of getting the first stream wrong closes the whole connection, not just that
/// stream. A peer that could keep trying would turn the proof into a guessing game.
#[tokio::test]
async fn a_malformed_first_stream_closes_the_connection() {
    timeout(ONLINE_TIMEOUT, async {
        let alice = SecretKey::generate();
        let harness = Harness::serving(vec![config::Client {
            name: "alice".to_string(),
            pairing_key: alice.public(),
            allow: None,
        }])
        .await;

        let valid = |peer: &Peer| {
            sign_auth_frame(&peer.connection, &alice, peer.connection.remote_id(), peer.endpoint.id()).unwrap()
        };
        for (name, corrupt) in [
            ("truncated", Box::new(|frame: Vec<u8>| frame[..AUTH_FRAME_LEN - 1].to_vec()) as Box<dyn Fn(_) -> _>),
            ("oversized", Box::new(|frame: Vec<u8>| [frame, vec![0]].concat())),
            ("empty", Box::new(|_| Vec::new())),
            ("wrong kind", Box::new(|frame: Vec<u8>| [vec![STREAM_OPEN], frame[1..].to_vec()].concat())),
        ] {
            let peer = harness.dial().await;
            let frame = corrupt(valid(&peer).to_vec());
            assert!(peer.first_stream(&frame).await.is_err(), "a {name} frame was served");
            assert_eq!(peer.closed_with().await, CLOSE_PROTOCOL, "a {name} frame closed with the wrong code");

            // The connection is gone, so a peer cannot follow a bad frame with a good one.
            assert!(peer.authenticate(&alice).await.is_err(), "a second stream ran after a {name} frame");
            peer.serving.await.unwrap().unwrap();
        }

        harness.close().await;
    })
    .await
    .expect("malformed authentication scenario timed out");
}

/// A peer that connects and says nothing must not hold its slot indefinitely.
#[tokio::test]
async fn authentication_times_out() {
    timeout(AUTH_TIMEOUT + ONLINE_TIMEOUT, async {
        let harness = Harness::serving(Vec::new()).await;
        let peer = harness.dial().await;

        assert_eq!(peer.closed_with().await, CLOSE_PROTOCOL);
        assert_eq!(
            harness.server.connection_slots.available_permits(),
            CONNECTION_LIMIT,
            "a silent peer kept its connection slot"
        );

        peer.serving.await.unwrap().unwrap();
        harness.close().await;
    })
    .await
    .expect("authentication timeout scenario timed out");
}

/// The transport budget is what stops an unauthenticated peer opening anything at all, so
/// the grant has to be exactly one before a proof and the full budget after it.
#[tokio::test]
async fn one_stream_is_granted_before_authentication_and_the_budget_after() {
    timeout(ONLINE_TIMEOUT, async {
        let alice = SecretKey::generate();
        let harness = Harness::serving(vec![config::Client {
            name: "alice".to_string(),
            pairing_key: alice.public(),
            allow: None,
        }])
        .await;
        let peer = harness.dial().await;

        // The authentication stream is itself the one stream on offer, so holding it open
        // is what proves there is no second one to be had before the proof lands.
        let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
        assert!(
            timeout(Duration::from_millis(500), peer.connection.open_bi()).await.is_err(),
            "an unauthenticated peer was granted a second stream"
        );

        let frame = sign_auth_frame(&peer.connection, &alice, peer.connection.remote_id(), peer.endpoint.id()).unwrap();
        send.write_all(&frame).await.unwrap();
        send.finish().unwrap();
        decode_forwards(&recv.read_to_end(MAX_CATALOG_SIZE).await.unwrap()).expect("no catalog was returned");

        let mut opened = Vec::new();
        for _ in 0..STREAMS_PER_CONNECTION - 1 {
            let opening = timeout(ONLINE_TIMEOUT, peer.connection.open_bi());
            opened.push(opening.await.expect("the stream budget was not raised").unwrap());
        }
        assert_eq!(opened.len(), STREAMS_PER_CONNECTION as usize - 1);

        drop(opened);
        peer.close().await;
        harness.close().await;
    })
    .await
    .expect("stream budget scenario timed out");
}

/// Two processes sharing an identity directory bind different transport keys but hold one
/// pairing key, which is the whole point of separating them. They must land in one budget.
#[tokio::test]
async fn two_transports_sharing_a_pairing_key_share_one_budget() {
    timeout(ONLINE_TIMEOUT, async {
        let alice = SecretKey::generate();
        let harness = Harness::serving(vec![config::Client {
            name: "alice".to_string(),
            pairing_key: alice.public(),
            allow: None,
        }])
        .await;

        let (first, _) = harness.join(&alice).await;
        let (second, _) = harness.join(&alice).await;
        assert_ne!(first.endpoint.id(), second.endpoint.id(), "the two peers shared a transport key");

        let slots = harness.server.access(alice.public()).unwrap().slots.clone();
        let mut held = Vec::new();
        for _ in 0..CLIENT_CONNECTION_LIMIT - 2 {
            held.push(slots.take(Slot::Connection).expect("within the client's own limit"));
        }
        assert!(slots.take(Slot::Connection).is_err(), "the two connections were not both charged to one pairing key");

        drop(held);
        first.close().await;
        second.close().await;
        harness.close().await;
    })
    .await
    .expect("shared budget scenario timed out");
}

#[tokio::test]
async fn handler_shutdown_stops_established_stream_acceptors_before_draining() {
    timeout(ONLINE_TIMEOUT, async {
        let alice = SecretKey::generate();
        let harness = Harness::serving(vec![config::Client {
            name: "alice".to_string(),
            pairing_key: alice.public(),
            allow: None,
        }])
        .await;
        let server = harness.server.clone();

        // Authenticating first is what puts the handler in its forwarding loop, which is
        // the state this test is about.
        let (peer, _) = harness.join(&alice).await;
        assert_eq!(server.stream_acceptors.len(), 1, "the connection never began accepting streams");

        Handler(server.clone()).shutdown().await;
        peer.serving.await.unwrap().unwrap();
        assert!(server.stream_acceptors.is_closed());
        assert_eq!(server.stream_acceptors.len(), 0);
        assert!(server.forwards_running.is_closed());
        assert_eq!(server.forwards_running.len(), 0);

        peer.endpoint.close().await;
        harness.close().await;
    })
    .await
    .expect("handler shutdown scenario timed out");
}

/// Shutdown must not have to wait out [`AUTH_TIMEOUT`] for peers that are mid-proof.
#[tokio::test]
async fn handler_shutdown_interrupts_a_pending_authentication() {
    timeout(ONLINE_TIMEOUT, async {
        let harness = Harness::serving(Vec::new()).await;
        let peer = harness.dial().await;
        for _ in 0..100 {
            if harness.server.stream_acceptors.len() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }

        Handler(harness.server.clone()).shutdown().await;
        peer.serving.await.unwrap().unwrap();

        peer.endpoint.close().await;
        harness.close().await;
    })
    .await
    .expect("shutdown during authentication timed out");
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
