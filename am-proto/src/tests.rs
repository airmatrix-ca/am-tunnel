
use super::*;
use bytes::Bytes;
use iroh::{Endpoint, endpoint::Connection};
use tokio::{
    io::AsyncReadExt,
    net::TcpListener,
    time::{Duration, timeout},
};

/// A connected pair of loopback-only endpoints, and their two ends of one connection.
struct Pair {
    client: Endpoint,
    server: Endpoint,
    from_client: Connection,
    from_server: Connection,
}

impl Pair {
    /// A pair inheriting QUIC's default transport configuration.
    async fn new() -> Pair {
        Pair::build(None).await
    }

    /// A pair configured the way the two binaries configure themselves.
    async fn configured() -> Pair {
        Pair::build(Some(STREAMS_PER_CONNECTION)).await
    }

    async fn build(accepted_streams: Option<u32>) -> Pair {
        let mut server = Endpoint::builder(iroh::endpoint::presets::N0DisableRelay)
            .clear_address_lookup()
            .alpns(vec![ALPN.to_vec()]);
        let mut client = Endpoint::builder(iroh::endpoint::presets::N0DisableRelay).clear_address_lookup();
        if let Some(accepted_streams) = accepted_streams {
            server = server.transport_config(transport_config(accepted_streams));
            client = client.transport_config(transport_config(0));
        }
        let server = server.bind().await.unwrap();
        let client = client.bind().await.unwrap();
        let accept = async { server.accept().await.unwrap().await.unwrap() };
        let (from_client, from_server) = tokio::join!(client.connect(server.addr(), ALPN), accept);
        Pair { client, server, from_client: from_client.unwrap(), from_server }
    }

    async fn close(self) {
        self.client.close().await;
        self.server.close().await;
    }
}

/// A connected pair of loopback TCP sockets.
async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let connect = TcpStream::connect(listener.local_addr().unwrap());
    let accept = listener.accept();
    let (near, far) = tokio::join!(connect, accept);
    (near.unwrap(), far.unwrap().0)
}

#[test]
fn forward_catalog_round_trips() {
    let forwards = vec![
        AdvertisedForward { name: "admin-http".into(), info: "System controller".into() },
        AdvertisedForward { name: "ssh".into(), info: String::new() },
    ];
    assert_eq!(decode_forwards(&encode_forwards(&forwards).unwrap()), Ok(forwards));
}

#[test]
fn rejects_malformed_catalogs_and_describes_busy_reset() {
    assert_eq!(decode_forwards(&[]), Ok(Vec::new()));
    assert!(decode_forwards(&[0]).is_err());
    let duplicate = vec![
        AdvertisedForward { name: "first".into(), info: String::new() },
        AdvertisedForward { name: "first".into(), info: String::new() },
    ];
    assert!(encode_forwards(&duplicate).is_err());

    let first = encode_forwards(&[AdvertisedForward { name: "first".into(), info: String::new() }]).unwrap();
    let second = encode_forwards(&[AdvertisedForward { name: "first".into(), info: String::new() }]).unwrap();
    assert!(decode_forwards(&[first, second].concat()).is_err());
    assert!(decode_forwards(&[1, 0, 0, 0xff]).is_err());
    assert!(decode_forwards(&vec![0; MAX_CATALOG_SIZE + 1]).is_err());
    assert_eq!(reset_reason(RESET_BUSY), "the server is at its forwarding limit");
}

#[test]
fn accepts_the_largest_individual_description() {
    let forward = AdvertisedForward { name: "maximum".into(), info: "x".repeat(MAX_FORWARD_INFO_LEN) };
    assert_eq!(decode_forwards(&encode_forwards(std::slice::from_ref(&forward)).unwrap()), Ok(vec![forward]));
}

#[test]
fn open_headers_have_stable_vectors_and_strict_validation() {
    assert_eq!(encode_open("ssh").unwrap(), [STREAM_OPEN, 3, b's', b's', b'h']);
    assert_eq!(decode_open(&[STREAM_OPEN, 3, b's', b's', b'h']), Ok("ssh"));
    let maximum = "a".repeat(MAX_FORWARD_NAME_LEN);
    assert_eq!(decode_open(&encode_open(&maximum).unwrap()), Ok(maximum.as_str()));
    for malformed in [&[][..], &[STREAM_OPEN][..], &[STREAM_OPEN, 3, b's'][..], &[9, 0][..], &[STREAM_OPEN, 0][..]] {
        assert!(decode_open(malformed).is_err(), "accepted {malformed:?}");
    }
    assert_eq!([OPEN_OK, OPEN_DENIED, OPEN_UNREACHABLE], [0, 1, 2]);
}

/// Around half of all 32-byte strings decompress to no curve point, so a short scan always
/// finds one. Searching beats hard-coding a value that depends on the curve implementation.
fn not_a_curve_point() -> [u8; AUTH_PUBLIC_KEY_LEN] {
    for seed in 0..=u8::MAX {
        let bytes = [seed; AUTH_PUBLIC_KEY_LEN];
        if EndpointId::from_bytes(&bytes).is_err() {
            return bytes;
        }
    }
    panic!("every scanned byte string was a valid public key");
}

#[test]
fn auth_frames_round_trip_at_exactly_ninety_seven_bytes() {
    let pairing = SecretKey::generate();
    let binding = [7u8; AUTH_BINDING_LEN];
    let frame = encode_auth_frame(&pairing, &binding);

    assert_eq!(frame.len(), 97);
    assert_eq!(frame[0], STREAM_AUTH_QUERY);
    assert_eq!(&frame[1..33], pairing.public().as_bytes());

    let parsed = AuthFrame::parse(&frame).unwrap();
    assert_eq!(parsed.claimed_key(), pairing.public());
    assert_eq!(parsed.verify(&binding), Ok(pairing.public()));
}

#[test]
fn rejects_malformed_auth_frames() {
    let pairing = SecretKey::generate();
    let frame = encode_auth_frame(&pairing, &[0u8; AUTH_BINDING_LEN]);

    assert!(AuthFrame::parse(&frame[..AUTH_FRAME_LEN - 1]).is_err(), "a truncated frame was accepted");
    assert!(AuthFrame::parse(&[frame.as_slice(), &[0]].concat()).is_err(), "a trailing byte was accepted");
    assert!(AuthFrame::parse(&[]).is_err(), "an empty frame was accepted");

    let mut wrong_kind = frame;
    wrong_kind[0] = STREAM_OPEN;
    assert!(AuthFrame::parse(&wrong_kind).is_err(), "a non-authentication kind was accepted");

    let mut bad_key = frame;
    bad_key[1..1 + AUTH_PUBLIC_KEY_LEN].copy_from_slice(&not_a_curve_point());
    assert!(AuthFrame::parse(&bad_key).is_err(), "an invalid public key was accepted");
}

/// A proof is worth nothing unless it is pinned to the connection that produced it, to the
/// server it was made for, and to the key that made it. Each of those is changed in turn.
#[test]
fn a_proof_verifies_only_against_its_own_binding() {
    let pairing = SecretKey::generate();
    let binding = [3u8; AUTH_BINDING_LEN];
    let frame = AuthFrame::parse(&encode_auth_frame(&pairing, &binding)).unwrap();
    assert_eq!(frame.verify(&binding), Ok(pairing.public()));

    let mut altered = binding;
    altered[0] ^= 1;
    assert_eq!(frame.verify(&altered), Err(ProofError), "a proof verified against a different binding");

    let mut impersonated = encode_auth_frame(&pairing, &binding);
    impersonated[1..1 + AUTH_PUBLIC_KEY_LEN].copy_from_slice(SecretKey::generate().public().as_bytes());
    let impersonated = AuthFrame::parse(&impersonated).unwrap();
    assert_eq!(impersonated.verify(&binding), Err(ProofError), "a signature verified under another key");

    let server = SecretKey::generate().public();
    let client = SecretKey::generate().public();
    assert_ne!(auth_context(server, client), auth_context(client, server), "the context is not ordered");
    assert_eq!(&auth_context(server, client)[..32], server.as_bytes(), "the server is not named first");
}

/// Both peers have to derive the same 32 bytes without exchanging them, and a proof made on
/// one connection has to be worthless on the next one between the very same two endpoints.
#[tokio::test]
async fn a_connection_binding_is_shared_by_both_peers_and_unique_to_the_connection() {
    timeout(Duration::from_secs(30), async {
        let pair = Pair::new().await;
        let (server, client) = (pair.server.id(), pair.client.id());

        let from_client = auth_binding(&pair.from_client, server, client).unwrap();
        let from_server = auth_binding(&pair.from_server, server, pair.from_server.remote_id()).unwrap();
        assert_eq!(from_client, from_server, "the two peers derived different bindings");

        let pairing = SecretKey::generate();
        let frame = AuthFrame::parse(&sign_auth_frame(&pair.from_client, &pairing, server, client).unwrap())
            .expect("the signed frame did not parse");
        assert_eq!(frame.verify(&from_server), Ok(pairing.public()));

        // The wrong server or the wrong client in the context yields unrelated bytes, which
        // is what stops a proof made for one server being presented to another.
        let stranger = SecretKey::generate().public();
        assert_ne!(auth_binding(&pair.from_client, stranger, client).unwrap(), from_client);
        assert_ne!(auth_binding(&pair.from_client, server, stranger).unwrap(), from_client);

        let accept = async { pair.server.accept().await.unwrap().await.unwrap() };
        let (second, from_server) = tokio::join!(pair.client.connect(pair.server.addr(), ALPN), accept);
        let second = auth_binding(&second.unwrap(), server, client).unwrap();
        assert_ne!(second, from_client, "two connections shared one binding");
        assert_eq!(
            frame.verify(&auth_binding(&from_server, server, from_server.remote_id()).unwrap()),
            Err(ProofError),
            "a captured proof replayed onto a second connection"
        );

        pair.close().await;
    })
    .await
    .expect("connection binding scenario timed out");
}

#[test]
fn validates_forward_names() {
    for name in ["a", "admin-http", "http2"] {
        assert!(valid_forward_name(name), "`{name}` was rejected");
    }
    for name in ["", "Admin", "admin_http", "-admin", "admin-", "two words"] {
        assert!(!valid_forward_name(name), "`{name}` was accepted");
    }
}

#[tokio::test]
async fn forwards_bytes_and_half_closes_in_both_directions() {
    timeout(Duration::from_secs(10), async {
        let pair = Pair::new().await;

        let (mut client_send, mut client_recv) = pair.from_client.open_bi().await.unwrap();
        client_send.write_all(b"from quic").await.unwrap();
        let (server_send, server_recv) = pair.from_server.accept_bi().await.unwrap();

        let (forward_tcp, mut peer_tcp) = tcp_pair().await;

        let forwarding = tokio::spawn(forward_bidi(forward_tcp, server_recv, server_send));
        client_send.finish().unwrap();

        let mut received = [0; 9];
        peer_tcp.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"from quic");

        peer_tcp.write_all(b"from tcp").await.unwrap();
        peer_tcp.shutdown().await.unwrap();
        let response = client_recv.read_to_end(32).await.unwrap();
        assert_eq!(response, b"from tcp");
        forwarding.await.unwrap().unwrap();

        pair.close().await;
    })
    .await
    .expect("forwarding scenario timed out");
}

/// The client relies on [`reset_code`] to turn a refusal into a readable message, so the
/// `RESET_` code has to survive the trip out of [`forward_bidi`] as an [`io::Error`] source.
#[tokio::test]
async fn a_refusal_reaches_the_forwarding_side_as_a_reset_code() {
    timeout(Duration::from_secs(10), async {
        let pair = Pair::new().await;

        let (mut client_send, client_recv) = pair.from_client.open_bi().await.unwrap();
        client_send.write_all(&[STREAM_OPEN, 0, 80]).await.unwrap();
        let (mut server_send, mut server_recv) = pair.from_server.accept_bi().await.unwrap();

        let (forward_tcp, _peer_tcp) = tcp_pair().await;
        let forwarding = tokio::spawn(forward_bidi(forward_tcp, client_recv, client_send));

        server_send.reset(VarInt::from_u32(RESET_BUSY)).ok();
        server_recv.stop(VarInt::from_u32(RESET_BUSY)).ok();

        let err = forwarding.await.unwrap().expect_err("the refusal was swallowed");
        assert_eq!(reset_code(&err), Some(RESET_BUSY));

        pair.close().await;
    })
    .await
    .expect("refusal scenario timed out");
}

/// Payloads far larger than the copy buffer must survive intact in both directions at once.
#[tokio::test]
async fn forwards_payloads_larger_than_the_copy_buffer() {
    const SIZE: usize = TCP_READ_SLAB * 2 + 123;

    timeout(Duration::from_secs(30), async {
        let pair = Pair::new().await;

        let (mut client_send, mut client_recv) = pair.from_client.open_bi().await.unwrap();
        client_send.write_all(b"go").await.unwrap();
        let (server_send, server_recv) = pair.from_server.accept_bi().await.unwrap();

        let (forward_tcp, peer_tcp) = tcp_pair().await;
        let forwarding = tokio::spawn(forward_bidi(forward_tcp, server_recv, server_send));

        let uploaded: Vec<u8> = (0..SIZE).map(|index| index as u8).collect();
        let downloaded: Vec<u8> = (0..SIZE).map(|index| (index >> 3) as u8).collect();

        let (mut peer_read, mut peer_write) = peer_tcp.into_split();
        let expected = uploaded.clone();
        let peer = tokio::spawn(async move {
            let mut received = vec![0; SIZE + 2];
            peer_read.read_exact(&mut received).await.unwrap();
            assert_eq!(&received[..2], b"go");
            assert!(received[2..] == expected[..]);
        });

        let sending = tokio::spawn(async move {
            client_send.write_all(&uploaded).await.unwrap();
            client_send.finish().unwrap();
        });
        peer_write.write_all(&downloaded).await.unwrap();
        peer_write.shutdown().await.unwrap();

        let received = client_recv.read_to_end(SIZE + 1).await.unwrap();
        assert!(received == downloaded);
        peer.await.unwrap();
        sending.await.unwrap();
        forwarding.await.unwrap().unwrap();

        pair.close().await;
    })
    .await
    .expect("bulk transfer timed out");
}

/// A backend that aborts its connection has to surface as a failure, not a clean close,
/// otherwise the far end cannot tell a truncated transfer from a finished one.
#[tokio::test]
async fn an_aborted_tcp_connection_surfaces_as_an_error() {
    timeout(Duration::from_secs(10), async {
        let pair = Pair::new().await;

        let (mut client_send, _client_recv) = pair.from_client.open_bi().await.unwrap();
        client_send.write_all(b"go").await.unwrap();
        let (server_send, server_recv) = pair.from_server.accept_bi().await.unwrap();

        let (forward_tcp, peer_tcp) = tcp_pair().await;
        let forwarding = tokio::spawn(forward_bidi(forward_tcp, server_recv, server_send));

        // A zero linger turns the close into a reset. The deprecation warns about blocking
        // on drop, which a zero linger is precisely the case that does not do.
        #[allow(deprecated)]
        peer_tcp.set_linger(Some(Duration::ZERO)).unwrap();
        drop(peer_tcp);

        let err = forwarding.await.unwrap().expect_err("the abort was reported as success");
        assert!(
            matches!(err.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe),
            "the abort produced an unexpected error: {err}"
        );

        pair.close().await;
    })
    .await
    .expect("abort scenario timed out");
}

/// The stream limits in `am-server` and `am-client` are only meaningful up to the number of
/// streams QUIC itself grants. Beyond that `open_bi` waits instead of failing, so a client
/// that allows more concurrent forwards than this stalls them rather than refusing them.
#[tokio::test]
async fn quic_grants_only_a_hundred_concurrent_streams_by_default() {
    timeout(Duration::from_secs(30), async {
        let pair = Pair::new().await;

        let mut opened = Vec::new();
        for index in 0..100 {
            let (mut send, recv) = pair.from_client.open_bi().await.unwrap();
            send.write_all(&[index as u8]).await.unwrap();
            opened.push((send, recv));
        }

        let blocked = timeout(Duration::from_millis(500), pair.from_client.open_bi()).await;
        assert!(blocked.is_err(), "a 101st stream was granted, revisit the stream limits");

        drop(opened);
        pair.close().await;
    })
    .await
    .expect("stream limit scenario timed out");
}

/// [`STREAMS_PER_CONNECTION`] is only meaningful if QUIC actually grants it, and the client
/// only refuses rather than stalls if QUIC grants no more than it. Both halves are pinned
/// here: the budget opens in full, and the stream after it blocks.
#[tokio::test]
async fn the_server_grants_the_configured_stream_budget() {
    timeout(Duration::from_secs(30), async {
        let pair = Pair::configured().await;

        let mut opened = Vec::new();
        for index in 0..STREAMS_PER_CONNECTION {
            let (mut send, recv) = pair.from_client.open_bi().await.unwrap();
            send.write_all(&[index as u8]).await.unwrap();
            opened.push((send, recv));
        }

        let blocked = timeout(Duration::from_millis(500), pair.from_client.open_bi()).await;
        assert!(blocked.is_err(), "the server granted more than its advertised budget");

        drop(opened);
        pair.close().await;
    })
    .await
    .expect("configured stream limit scenario timed out");
}

/// The tunnel protocol only uses streams. Leaving QUIC datagrams at their default would give
/// every connection a receive queue that neither binary reads, including before authentication.
#[tokio::test]
async fn the_configured_transport_does_not_advertise_datagrams() {
    timeout(Duration::from_secs(30), async {
        let pair = Pair::configured().await;

        assert_eq!(pair.from_client.max_datagram_size(), None, "the server advertised datagram support");
        assert_eq!(pair.from_server.max_datagram_size(), None, "the client advertised datagram support");
        assert!(
            pair.from_client.send_datagram(Bytes::from_static(b"unused")).is_err(),
            "the server accepted an application datagram"
        );
        assert!(
            pair.from_server.send_datagram(Bytes::from_static(b"unused")).is_err(),
            "the client accepted an application datagram"
        );

        pair.close().await;
    })
    .await
    .expect("datagram configuration scenario timed out");
}

/// The aggregate window must not leave an individual TCP forward stuck at noq's smaller
/// default stream window. Filling the configured credit succeeds without an application read;
/// the byte beyond it remains blocked until the receiver consumes something.
#[tokio::test]
async fn one_stream_can_use_its_configured_one_mebibyte_window() {
    timeout(Duration::from_secs(30), async {
        let pair = Pair::configured().await;

        let (mut send, recv) = pair.from_client.open_bi().await.unwrap();
        send.write_all(&[0]).await.unwrap();
        let (server_send, server_recv) = pair.from_server.accept_bi().await.unwrap();

        let remaining_credit = vec![0; STREAM_RECEIVE_WINDOW as usize - 1];
        timeout(Duration::from_secs(10), send.write_all(&remaining_credit))
            .await
            .expect("the configured stream window was not granted")
            .unwrap();
        assert!(
            timeout(Duration::from_millis(500), send.write_all(&[0])).await.is_err(),
            "the peer granted more than the configured stream window without reading"
        );

        drop((send, recv, server_send, server_recv));
        pair.close().await;
    })
    .await
    .expect("stream window scenario timed out");
}

/// [`PathWatch`] stores a [`PathKind`] as a raw `u8`, so every variant has to survive the
/// round trip and every variant has to log as something distinct. A discriminant added
/// without a matching `from_u8` arm would silently read back as `Unknown`.
#[test]
fn path_kind_round_trips_through_the_atomic() {
    let kinds = [PathKind::Unknown, PathKind::P2p, PathKind::Relay, PathKind::Custom];
    let watch = PathWatch(Arc::new(AtomicU8::new(PathKind::Unknown as u8)));
    for kind in kinds {
        watch.set(kind);
        assert_eq!(watch.kind(), kind);
    }
    let mut labels: Vec<&str> = kinds.iter().map(|kind| kind.as_str()).collect();
    labels.sort_unstable();
    labels.dedup();
    assert_eq!(labels.len(), kinds.len(), "two path kinds log as the same string");
}

/// The `path` field on every forwarded connection comes from the watch rather than from
/// `Connection::paths()`, so the watch has to actually track the selected path.
#[tokio::test]
async fn the_path_watch_reports_the_selected_path() {
    timeout(Duration::from_secs(10), async {
        let pair = Pair::new().await;
        let (report, selected) = std::sync::mpsc::channel();
        let watch = watch_connection_path(&pair.from_client, move |kind, _| {
            report.send(kind).ok();
        });

        // Both endpoints are loopback only, so the only path on offer is a direct one.
        let mut kind = watch.kind();
        for _ in 0..100 {
            if kind == PathKind::P2p {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            kind = watch.kind();
        }
        assert_eq!(kind, PathKind::P2p, "the watch never saw the direct path");
        assert_eq!(selected.try_recv(), Ok(PathKind::P2p), "the callback did not run");

        pair.close().await;
    })
    .await
    .expect("path watch scenario timed out");
}

/// The server never opens a stream toward a client, so the client grants none. A server
/// that tries anyway must not be able to make the client allocate.
#[tokio::test]
async fn a_client_grants_the_server_no_streams() {
    timeout(Duration::from_secs(10), async {
        let pair = Pair::configured().await;

        let blocked = timeout(Duration::from_millis(500), pair.from_server.open_bi()).await;
        assert!(blocked.is_err(), "the client granted the server a stream");

        pair.close().await;
    })
    .await
    .expect("reverse stream scenario timed out");
}
