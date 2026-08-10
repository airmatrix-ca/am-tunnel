
use super::*;
use am_proto::{AUTH_FRAME_LEN, AuthFrame, auth_binding, decode_open, encode_forwards};
use iroh::address_lookup::memory::MemoryLookup;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

#[test]
fn accepts_configured_and_direct_join_forms() {
    let configured = Args::try_parse_from(["am-client", "join", "xo"]).unwrap();
    let Command::Join(configured) = configured.command else {
        panic!("join parsed as another command");
    };
    assert_eq!(configured.profile.as_deref(), Some("xo"));

    let server = SecretKey::generate().public().to_string();
    let direct = Args::try_parse_from([
        "am-client",
        "join",
        "--server",
        &server,
        "--forward",
        "127.0.0.9:10080:ptz-http",
    ])
    .unwrap();
    let Command::Join(direct) = direct.command else {
        panic!("join parsed as another command");
    };
    assert_eq!(direct.server.unwrap().to_string(), server);
    assert_eq!(direct.forwards.len(), 1);
}

#[test]
fn configured_join_conflicts_with_direct_flags() {
    let server = SecretKey::generate().public().to_string();
    assert!(Args::try_parse_from(["am-client", "join", "xo", "--server", &server]).is_err());
    assert!(Args::try_parse_from(["am-client", "join", "xo", "--forward", "8080:web"]).is_err());
    assert!(Args::try_parse_from(["am-client", "join"]).is_err());
}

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
    assert_eq!(diagnostic, "2 forward(s) [`unsafe`, `empty`]");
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

fn advertised(_id: u16, name: &str, info: &str) -> AdvertisedForward {
    AdvertisedForward { name: name.to_string(), info: info.to_string() }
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

async fn denying_stub_server(catalog: Vec<AdvertisedForward>) -> Endpoint {
    let endpoint = Endpoint::builder(presets::N0DisableRelay)
        .clear_address_lookup()
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let serving = endpoint.clone();
    let server = endpoint.id();
    tokio::spawn(async move {
        while let Some(incoming) = serving.accept().await {
            let Ok(connection) = incoming.await else { continue };
            let catalog = catalog.clone();
            tokio::spawn(async move {
                answer_authentication(&connection, server, &catalog).await;
                while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    let mut prefix = [0u8; 2];
                    if recv.read_exact(&mut prefix).await.is_err() {
                        continue;
                    }
                    let mut name = vec![0; prefix[1] as usize];
                    if recv.read_exact(&mut name).await.is_err() {
                        continue;
                    }
                    assert_eq!(decode_open(&[prefix.as_slice(), &name].concat()).unwrap(), "missing");
                    send.write_all(&[OPEN_DENIED]).await.unwrap();
                    send.finish().unwrap();
                }
            });
        }
    });
    endpoint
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

/// Binding the endpoint and listeners must not dial the server.
#[tokio::test]
async fn dials_on_demand() {
    timeout(Duration::from_secs(30), async {
        let server = stub_server(vec![advertised(7, "admin-http", "System controller")]).await;
        let tunnel = stub_tunnel(&server, vec!["admin-http"]).await;
        assert!(tunnel.session.lock().await.is_none(), "the tunnel dialled before a forward asked it to");
        assert!(tunnel.session().await.unwrap().connection.close_reason().is_none());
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
        let server = denying_stub_server(vec![advertised(7, "admin-http", "System controller")]).await;
        let tunnel = stub_tunnel(&server, vec!["admin-http", "missing"]).await;
        let (tcp, _peer) = tcp_pair().await;
        let peer = tcp.local_addr().unwrap();

        open(tunnel.clone(), tcp, peer, "missing").await.unwrap();

        let session = tunnel.session().await.unwrap();
        assert!(session.connection.close_reason().is_none());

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
        let (server, close_first, blocker_ready) =
            changing_stub_server(vec![advertised(7, "admin-http", "Old")], vec![advertised(1, "admin-http", "New")])
                .await;
        let tunnel = stub_tunnel(&server, vec!["admin-http"]).await;
        let first = tunnel.session().await.unwrap();
        assert!(first.connection.close_reason().is_none());

        let (mut blocker_send, _blocker_recv) = first.connection.open_bi().await.unwrap();
        blocker_send.write_all(&[0xff]).await.unwrap();
        blocker_ready.await.unwrap();

        let close = async {
            // `biased` polls the opening future first, and this yield lets it park on the
            // exhausted stream budget before the server closes the old connection.
            tokio::task::yield_now().await;
            close_first.cancel();
        };
        let (opened, ()) = tokio::join!(biased; open_forward_stream(&tunnel), close);
        opened.expect("the replacement session did not grant a stream");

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

        let first = tunnel.session().await.unwrap();
        tunnel.disconnect().await;
        let second = tunnel.session().await.unwrap();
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
        let Err(err) = tunnel.session().await else {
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
