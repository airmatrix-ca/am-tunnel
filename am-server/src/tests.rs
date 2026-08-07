use super::*;
use am_proto::{
    MAX_CATALOG_SIZE, OPEN_DENIED, OPEN_OK, OPEN_UNREACHABLE, RECEIVE_WINDOW, SEND_WINDOW, STREAM_RECEIVE_WINDOW,
    TCP_READ_SLAB, encode_open, sign_auth_frame,
};
use std::{fs, sync::Arc};

fn forward(target: &str) -> config::Forward {
    config::Forward { target: target.parse().unwrap(), info: String::new() }
}

fn client(key: EndpointId, allow: config::Allow) -> config::Client {
    config::Client { name: "alice".into(), pairing_key: key, allow }
}

fn configuration(forwards: &[(&str, &str)], clients: Vec<config::Client>) -> config::Config {
    config::Config {
        forwards: forwards.iter().map(|(name, target)| ((*name).to_string(), forward(target))).collect(),
        clients,
        warnings: Vec::new(),
    }
}

fn make_server(config: config::Config) -> Server {
    Server::new(SecretKey::generate().public(), config).unwrap()
}

fn replace(server: &Server, config: config::Config) -> Arc<Snapshot> {
    let old = server.snapshot();
    let mut registry = server.registry.lock().unwrap();
    *server.config.write().unwrap() = Arc::new(build_snapshot(&mut registry, config).unwrap());
    old
}

#[test]
fn name_policies_are_fail_closed_and_preserve_all_vs_explicit() {
    let key = SecretKey::generate().public();
    let none = make_server(configuration(&[("ssh", "127.0.0.1:22")], vec![client(key, config::Allow::default())]));
    assert!(none.snapshot().resolve(key, "ssh").is_none());

    let all = make_server(configuration(&[("ssh", "127.0.0.1:22")], vec![client(key, config::Allow::All)]));
    assert_eq!(all.snapshot().resolve(key, "ssh").unwrap().forward, "ssh");

    let explicit = make_server(configuration(
        &[("ssh", "127.0.0.1:22")],
        vec![client(key, config::Allow::Names(vec!["ssh".into()]))],
    ));
    assert_ne!(all.snapshot().clients[&key].policy, explicit.snapshot().clients[&key].policy);
}

#[test]
fn reload_resolution_sees_add_remove_retarget_and_acl_changes() {
    let key = SecretKey::generate().public();
    let server = make_server(configuration(&[("ssh", "127.0.0.1:22")], vec![client(key, config::Allow::All)]));
    let before = server.snapshot();
    let after_config = configuration(
        &[("admin-http", "127.0.0.1:8081")],
        vec![client(key, config::Allow::Names(vec!["admin-http".into()]))],
    );
    replace(&server, after_config);
    let after = server.snapshot();
    assert!(after.resolve(key, "ssh").is_none());
    assert_eq!(after.resolve(key, "admin-http").unwrap().backend, "127.0.0.1:8081".parse().unwrap());
    let changes = Changes::between(&before, &after);
    assert_eq!(changes.forwards_added, ["admin-http"]);
    assert_eq!(changes.forwards_removed, ["ssh"]);
    assert_eq!(changes.clients_changed, ["alice"]);
}

#[test]
fn resolved_requests_do_not_keep_old_snapshots_alive() {
    let key = SecretKey::generate().public();
    let server = make_server(configuration(&[("ssh", "127.0.0.1:22")], vec![client(key, config::Allow::All)]));
    let old = server.snapshot();
    let weak = Arc::downgrade(&old);
    let resolved = old.resolve(key, "ssh").unwrap();
    drop(old);
    replace(&server, configuration(&[("ssh", "127.0.0.1:2222")], vec![client(key, config::Allow::All)]));
    assert!(weak.upgrade().is_none());
    assert_eq!(resolved.backend, "127.0.0.1:22".parse().unwrap());
}

#[test]
fn pairing_key_budgets_survive_reload() {
    let key = SecretKey::generate().public();
    let server = make_server(configuration(&[("ssh", "127.0.0.1:22")], vec![client(key, config::Allow::All)]));
    let slots = server.snapshot().clients[&key].slots.clone();
    replace(&server, configuration(&[("ssh", "127.0.0.1:22")], vec![client(key, config::Allow::All)]));
    assert!(Arc::ptr_eq(&slots, &server.snapshot().clients[&key].slots));
}

#[test]
fn fixed_limits_have_the_documented_relationships() {
    assert_eq!(STREAMS_PER_CONNECTION, 64);
    assert_eq!(CONNECTION_LIMIT, 64);
    assert_eq!(STREAM_LIMIT, 256);
    assert_eq!(CLIENT_CONNECTION_LIMIT, 8);
    assert_eq!(CLIENT_STREAM_LIMIT, 64);
    assert_eq!(TCP_READ_SLAB, 64 * 1024);
    assert_eq!(STREAM_RECEIVE_WINDOW, 1024 * 1024);
    assert_eq!(RECEIVE_WINDOW, 4 * 1024 * 1024);
    assert_eq!(SEND_WINDOW, 4 * 1024 * 1024);
    assert!(CLIENT_STREAM_LIMIT <= STREAMS_PER_CONNECTION as usize);
    const { assert!(CLIENT_CONNECTION_LIMIT <= CONNECTION_LIMIT) };
    const { assert!(CLIENT_STREAM_LIMIT <= STREAM_LIMIT) };
}

#[cfg(unix)]
#[test]
fn identity_files_are_private_regular_and_never_overwritten() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = std::env::temp_dir().join(format!("am-server-identity-{}", SecretKey::generate().public()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("identity");
    keygen(&path).unwrap();
    let first = load_identity(&path).unwrap().public();
    assert!(keygen(&path).is_err());
    assert_eq!(load_identity(&path).unwrap().public(), first);
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);

    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(load_identity(&path).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let link = dir.join("link");
    symlink(&path, &link).unwrap();
    assert!(load_identity(&link).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn open_status_values_do_not_overlap_success() {
    assert_eq!(OPEN_DENIED, 1);
    assert_eq!(OPEN_UNREACHABLE, 2);
    assert_ne!(OPEN_DENIED, OPEN_UNREACHABLE);
}

#[tokio::test]
async fn an_existing_connection_opens_a_name_added_by_reload_and_closes_when_revoked() {
    use iroh::{address_lookup::memory::MemoryLookup, endpoint::presets};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{Duration, timeout},
    };

    timeout(Duration::from_secs(20), async {
        let identity = SecretKey::generate();
        let pairing = SecretKey::generate();
        let server = Arc::new(
            Server::new(
                identity.public(),
                configuration(&[("ssh", "127.0.0.1:9")], vec![client(pairing.public(), config::Allow::All)]),
            )
            .unwrap(),
        );
        let endpoint = Endpoint::builder(presets::N0DisableRelay)
            .clear_address_lookup()
            .secret_key(identity)
            .transport_config(transport_config(1))
            .bind()
            .await
            .unwrap();
        let lookup = MemoryLookup::new();
        lookup.add_endpoint_info(endpoint.addr());
        let client_endpoint = Endpoint::builder(presets::N0DisableRelay)
            .clear_address_lookup()
            .address_lookup(lookup)
            .transport_config(transport_config(0))
            .bind()
            .await
            .unwrap();
        let router = Router::builder(endpoint).accept(ALPN, Handler(server.clone())).spawn();
        let connection = client_endpoint.connect(router.endpoint().id(), ALPN).await.unwrap();

        let frame = sign_auth_frame(&connection, &pairing, router.endpoint().id(), client_endpoint.id()).unwrap();
        let (mut auth_send, mut auth_recv) = connection.open_bi().await.unwrap();
        auth_send.write_all(&frame).await.unwrap();
        auth_send.finish().unwrap();
        auth_recv.read_to_end(MAX_CATALOG_SIZE).await.unwrap();

        let (mut denied_send, mut denied_recv) = connection.open_bi().await.unwrap();
        denied_send.write_all(&encode_open("later").unwrap()).await.unwrap();
        let mut status = [0];
        denied_recv.read_exact(&mut status).await.unwrap();
        assert_eq!(status[0], OPEN_DENIED);
        denied_send.finish().unwrap();
        denied_recv.read_to_end(0).await.unwrap();

        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old = server.snapshot();
        let weak = Arc::downgrade(&old);
        drop(old);
        replace(
            &server,
            configuration(
                &[("later", &backend.local_addr().unwrap().to_string())],
                vec![client(pairing.public(), config::Allow::All)],
            ),
        );
        assert!(weak.upgrade().is_none());

        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&encode_open("later").unwrap()).await.unwrap();
        recv.read_exact(&mut status).await.unwrap();
        assert_eq!(status[0], OPEN_OK);
        send.write_all(b"ping").await.unwrap();
        send.finish().unwrap();
        let (mut tcp, _) = backend.accept().await.unwrap();
        let mut request = [0; 4];
        tcp.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        tcp.write_all(b"pong").await.unwrap();
        tcp.shutdown().await.unwrap();
        assert_eq!(recv.read_to_end(4).await.unwrap(), b"pong");

        replace(&server, configuration(&[("later", &backend.local_addr().unwrap().to_string())], vec![]));
        let (mut revoked_send, mut revoked_recv) = connection.open_bi().await.unwrap();
        revoked_send.write_all(&encode_open("later").unwrap()).await.unwrap();
        assert!(revoked_recv.read_exact(&mut status).await.is_err());
        let closed = timeout(Duration::from_secs(5), async {
            loop {
                if let Some(reason) = connection.close_reason() {
                    break reason;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the revoked connection stayed open");
        let iroh::endpoint::ConnectionError::ApplicationClosed(closed) = closed else {
            panic!("revoked connection closed for the wrong reason: {closed}");
        };
        assert_eq!(closed.error_code.into_inner(), u64::from(CLOSE_UNAUTHORISED));

        client_endpoint.close().await;
        router.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
