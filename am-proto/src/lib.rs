//! Wire protocol shared by the `am-server` and `am-client` binaries.
//!
//! A client holds one iroh connection to a server and opens one bidirectional stream per TCP
//! connection. Every stream starts with a one byte kind:
//!
//! - [`STREAM_QUERY`] asks which ports the client may open. The server replies with those ports
//!   as big endian `u16` pairs and finishes the stream.
//! - [`STREAM_OPEN`] is followed by a big endian `u16` port. The server dials the backend mapped
//!   to that port, after which the stream carries raw TCP bytes in both directions.
//!
//! A server that will not serve a stream resets it with one of the `RESET_` codes.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
};

use futures_util::StreamExt;
use iroh::{
    TransportAddr,
    endpoint::{
        Connection, PathEvent, QuicTransportConfig, ReadError, RecvStream, SendStream, VarInt,
        WriteError,
    },
};
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::TcpStream,
};
use tokio_util::sync::CancellationToken;

/// ALPN identifying this protocol.
pub const ALPN: &[u8] = b"am-tunnel/0";

/// Bidirectional streams one connection may have open at once.
///
/// The server advertises this to QUIC as its `max_concurrent_bidi_streams`, and the client
/// refuses local connections beyond it. Both sides read the same constant so that the number
/// QUIC enforces and the number the client counts to cannot drift: were the client's limit the
/// larger of the two, `open_bi` would park waiting for a `MAX_STREAMS` that never comes instead
/// of refusing the connection.
pub const STREAMS_PER_CONNECTION: u32 = 128;

/// Connection level flow control window each side grants the other.
///
/// QUIC defaults this to `VarInt::MAX`, which leaves the memory a peer can make the other side
/// buffer bounded only by the stream count.
pub const RECEIVE_WINDOW: u32 = 16 * 1024 * 1024;

/// Stream kind asking which ports the client may open.
pub const STREAM_QUERY: u8 = 0;

/// Stream kind opening a forward to one of the server's backends.
pub const STREAM_OPEN: u8 = 1;

/// Reset code for a port with no forward configured.
pub const RESET_UNKNOWN_PORT: u32 = 1;

/// Reset code for a port this client may not open.
pub const RESET_FORBIDDEN: u32 = 2;

/// Reset code for a backend the server could not reach.
pub const RESET_UNREACHABLE: u32 = 3;

/// Reset code for a malformed stream header.
pub const RESET_PROTOCOL: u32 = 4;

/// Reset code for a server whose global stream limit has been reached.
pub const RESET_BUSY: u32 = 5;

/// Connection close code for a client the server does not know.
pub const CLOSE_UNAUTHORISED: u32 = 403;

/// Connection close code for a server already holding as many connections as it will.
pub const CLOSE_BUSY: u32 = 503;

/// Buffer one direction of [`forward_bidi`] reads TCP into before writing it to QUIC.
///
/// `tokio::io::copy` is hardcoded to 8 KiB, which is small against a stream window measured in
/// megabytes.
const TCP_READ_BUFFER: usize = 64 * 1024;

/// Why one direction of [`forward_bidi`] stopped early.
///
/// The distinction has to be in the type rather than in an [`io::ErrorKind`]: a sentinel of
/// `Interrupted` is indistinguishable from a genuine `EINTR` off the TCP socket, and swallowing
/// one of those would report a truncated forward as a clean close.
enum Stop {
    /// The other direction failed and cancelled this one.
    Aborted,
    /// This direction itself failed.
    Failed(io::Error),
}

/// Builds the QUIC transport configuration for an endpoint.
///
/// `accepted_streams` is how many bidirectional streams the peer may have open toward this
/// endpoint at once. The server passes [`STREAMS_PER_CONNECTION`]; the client passes zero,
/// since a server never opens a stream toward it.
pub fn transport_config(accepted_streams: u32) -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(accepted_streams))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .receive_window(VarInt::from_u32(RECEIVE_WINDOW))
        .build()
}

/// The sort of transport a connection's selected path runs over.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum PathKind {
    /// No path has been selected yet.
    Unknown = 0,
    /// A direct IP path to the peer.
    P2p = 1,
    /// An encrypted iroh relay standing between the two peers.
    Relay = 2,
    /// Some other transport iroh has been configured with.
    Custom = 3,
}

impl PathKind {
    /// Returns the value this kind is logged as.
    pub fn as_str(self) -> &'static str {
        match self {
            PathKind::Unknown => "unknown",
            PathKind::P2p => "p2p",
            PathKind::Relay => "relay",
            PathKind::Custom => "custom",
        }
    }

    fn from_u8(value: u8) -> PathKind {
        match value {
            1 => PathKind::P2p,
            2 => PathKind::Relay,
            3 => PathKind::Custom,
            _ => PathKind::Unknown,
        }
    }
}

impl From<&TransportAddr> for PathKind {
    fn from(addr: &TransportAddr) -> PathKind {
        if addr.is_ip() {
            PathKind::P2p
        } else if addr.is_relay() {
            PathKind::Relay
        } else {
            PathKind::Custom
        }
    }
}

/// The kind of path a connection is currently using.
///
/// Reading this is a relaxed atomic load, so tagging every forwarded connection with the path it
/// went over costs no lock and no allocation. [`watch_connection_path`] keeps it current.
#[derive(Clone, Debug)]
pub struct PathWatch(Arc<AtomicU8>);

impl PathWatch {
    /// Returns the kind of path the connection last selected.
    pub fn kind(&self) -> PathKind {
        PathKind::from_u8(self.0.load(Ordering::Relaxed))
    }

    fn set(&self, kind: PathKind) {
        self.0.store(kind as u8, Ordering::Relaxed);
    }
}

/// Tracks the path a connection selects, in the returned [`PathWatch`] and through `on_selected`.
///
/// `on_selected` runs for the path already in use, if there is one, and again on every migration.
/// Logging is a callback rather than part of this function because the two binaries name the peer
/// with different `kvlog` keys, and those keys are compile time literals.
pub fn watch_connection_path(
    connection: &Connection,
    mut on_selected: impl FnMut(PathKind, &TransportAddr) + Send + 'static,
) -> PathWatch {
    let watch = PathWatch(Arc::new(AtomicU8::new(PathKind::Unknown as u8)));
    let mut events = connection.path_events();
    let mut selected = connection
        .paths()
        .iter()
        .find(|path| path.is_selected())
        .map(|path| path.remote_addr().clone());
    if let Some(path) = &selected {
        let kind = PathKind::from(path);
        watch.set(kind);
        on_selected(kind, path);
    }
    let updates = watch.clone();
    tokio::spawn(async move {
        while let Some(event) = events.next().await {
            let PathEvent::Selected { remote_addr, .. } = event else {
                continue;
            };
            if selected.as_ref() == Some(&remote_addr) {
                continue;
            }
            let kind = PathKind::from(&remote_addr);
            updates.set(kind);
            on_selected(kind, &remote_addr);
            selected = Some(remote_addr);
        }
    });
    watch
}

/// Returns the code the remote reset the stream with, if that is why the copy failed.
pub fn reset_code(err: &io::Error) -> Option<u32> {
    let err = err.get_ref()?;
    if let Some(ReadError::Reset(code)) = err.downcast_ref::<ReadError>() {
        return u32::try_from(code.into_inner()).ok();
    }
    if let Some(WriteError::Stopped(code)) = err.downcast_ref::<WriteError>() {
        return u32::try_from(code.into_inner()).ok();
    }
    None
}

/// Describes a reset code in one phrase, for logging.
pub fn reset_reason(code: u32) -> &'static str {
    match code {
        RESET_UNKNOWN_PORT => "no forward configured for that port",
        RESET_FORBIDDEN => "this client may not open that port",
        RESET_UNREACHABLE => "the server could not reach the backend",
        RESET_PROTOCOL => "malformed stream header",
        RESET_BUSY => "the server is at its forwarding limit",
        _ => "unknown reason",
    }
}

/// Writes ports as the body of a query reply.
pub async fn write_ports(send: &mut SendStream, ports: &[u16]) -> Result<(), WriteError> {
    let mut bytes = Vec::with_capacity(ports.len() * 2);
    for port in ports {
        bytes.extend_from_slice(&port.to_be_bytes());
    }
    send.write_all(&bytes).await
}

/// Decodes the body of a query reply.
///
/// Returns [`None`] when the body has a trailing odd byte.
pub fn decode_ports(bytes: &[u8]) -> Option<Vec<u16>> {
    let chunks = bytes.chunks_exact(2);
    if !chunks.remainder().is_empty() {
        return None;
    }
    let mut ports = Vec::with_capacity(bytes.len() / 2);
    for chunk in chunks {
        ports.push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    Some(ports)
}

/// Copies bytes between a TCP connection and a bidirectional stream until both directions end.
///
/// Each direction is closed on its own, so a half closed TCP connection keeps receiving. An
/// error in either direction aborts the other.
pub async fn forward_bidi(
    tcp: TcpStream,
    mut recv: RecvStream,
    mut send: SendStream,
) -> io::Result<()> {
    let (read, mut write) = tcp.into_split();
    let mut read = BufReader::with_capacity(TCP_READ_BUFFER, read);
    let token = CancellationToken::new();

    let upload = async {
        let result = tokio::select! {
            result = tokio::io::copy_buf(&mut read, &mut send) => result,
            _ = token.cancelled() => return Err(Stop::Aborted),
        };
        match result {
            Ok(bytes) => {
                send.finish().ok();
                Ok(bytes)
            }
            Err(err) => {
                send.reset(VarInt::from_u32(0)).ok();
                token.cancel();
                Err(Stop::Failed(err))
            }
        }
    };

    // `read_chunk` hands over the bytes quinn already has reassembled, rather than copying them
    // into a buffer of ours first, and lets a whole run go out in one write.
    let download = async {
        let mut copied = 0u64;
        loop {
            let chunk = tokio::select! {
                chunk = recv.read_chunk(usize::MAX) => chunk,
                _ = token.cancelled() => return Err(Stop::Aborted),
            };
            let result = match chunk {
                // The write has to be cancellable too, otherwise a peer that stops reading
                // keeps this direction blocked long after the other one has failed.
                Ok(Some(chunk)) => tokio::select! {
                    written = write.write_all(&chunk) => written.map(|()| chunk.len()),
                    _ = token.cancelled() => return Err(Stop::Aborted),
                },
                Ok(None) => break,
                Err(err) => Err(io::Error::from(err)),
            };
            match result {
                Ok(bytes) => copied += bytes as u64,
                Err(err) => {
                    recv.stop(VarInt::from_u32(0)).ok();
                    token.cancel();
                    return Err(Stop::Failed(err));
                }
            }
        }
        write.shutdown().await.ok();
        Ok(copied)
    };

    let (upload, download) = tokio::join!(upload, download);
    outcome(upload, download)
}

/// Reports the first real failure of the two directions, if either had one.
///
/// A direction that stopped because the *other* one failed is not itself a failure: the failure
/// that caused it is already in the other result.
fn outcome(upload: Result<u64, Stop>, download: Result<u64, Stop>) -> io::Result<()> {
    for result in [upload, download] {
        let Err(Stop::Failed(err)) = result else {
            continue;
        };
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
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
            let mut client =
                Endpoint::builder(iroh::endpoint::presets::N0DisableRelay).clear_address_lookup();
            if let Some(accepted_streams) = accepted_streams {
                server = server.transport_config(transport_config(accepted_streams));
                client = client.transport_config(transport_config(0));
            }
            let server = server.bind().await.unwrap();
            let client = client.bind().await.unwrap();
            let accept = async { server.accept().await.unwrap().await.unwrap() };
            let (from_client, from_server) =
                tokio::join!(client.connect(server.addr(), ALPN), accept);
            Pair {
                client,
                server,
                from_client: from_client.unwrap(),
                from_server,
            }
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
    fn port_list_round_trips_entire_protocol_range() {
        let ports: Vec<u16> = (u16::MIN..=u16::MAX).collect();
        let encoded: Vec<u8> = ports.iter().flat_map(|port| port.to_be_bytes()).collect();
        assert_eq!(encoded.len(), 131_072);
        assert_eq!(decode_ports(&encoded), Some(ports));
    }

    #[test]
    fn rejects_odd_port_list_and_describes_busy_reset() {
        assert_eq!(decode_ports(&[0]), None);
        assert_eq!(
            reset_reason(RESET_BUSY),
            "the server is at its forwarding limit"
        );
        assert_eq!(decode_ports(&[]), Some(Vec::new()));
        assert_eq!(decode_ports(&[1, 2, 3]), None);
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

            server_send.reset(VarInt::from_u32(RESET_UNREACHABLE)).ok();
            server_recv.stop(VarInt::from_u32(RESET_UNREACHABLE)).ok();

            let err = forwarding
                .await
                .unwrap()
                .expect_err("the refusal was swallowed");
            assert_eq!(reset_code(&err), Some(RESET_UNREACHABLE));

            pair.close().await;
        })
        .await
        .expect("refusal scenario timed out");
    }

    /// Payloads far larger than the copy buffer must survive intact in both directions at once.
    #[tokio::test]
    async fn forwards_payloads_larger_than_the_copy_buffer() {
        const SIZE: usize = 1 << 20;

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

            let err = forwarding
                .await
                .unwrap()
                .expect_err("the abort was reported as success");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);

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
            assert!(
                blocked.is_err(),
                "a 101st stream was granted, revisit the stream limits"
            );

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
            assert!(
                blocked.is_err(),
                "the server granted more than its advertised budget"
            );

            drop(opened);
            pair.close().await;
        })
        .await
        .expect("configured stream limit scenario timed out");
    }

    /// A real `EINTR` off the TCP socket has the same kind the abort sentinel used to have.
    /// `tokio::net::TcpStream` does not retry `EINTR`, so treating the kind as the sentinel
    /// turned a cut connection into a reported success. Only [`Stop::Aborted`] may be silent.
    #[test]
    fn a_genuine_interrupted_error_is_not_swallowed() {
        let interrupted = io::Error::new(io::ErrorKind::Interrupted, "EINTR from the socket");
        let err = outcome(Err(Stop::Failed(interrupted)), Ok(0))
            .expect_err("a real EINTR was reported as a clean close");
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);

        assert!(
            outcome(Err(Stop::Aborted), Ok(0)).is_ok(),
            "an abort was reported as a failure"
        );
        assert!(
            outcome(Ok(0), Err(Stop::Aborted)).is_ok(),
            "an abort was reported as a failure"
        );
        assert!(outcome(Ok(0), Ok(0)).is_ok());
    }

    /// [`PathWatch`] stores a [`PathKind`] as a raw `u8`, so every variant has to survive the
    /// round trip and every variant has to log as something distinct. A discriminant added
    /// without a matching `from_u8` arm would silently read back as `Unknown`.
    #[test]
    fn path_kind_round_trips_through_the_atomic() {
        let kinds = [
            PathKind::Unknown,
            PathKind::P2p,
            PathKind::Relay,
            PathKind::Custom,
        ];
        let watch = PathWatch(Arc::new(AtomicU8::new(PathKind::Unknown as u8)));
        for kind in kinds {
            watch.set(kind);
            assert_eq!(watch.kind(), kind);
        }
        let mut labels: Vec<&str> = kinds.iter().map(|kind| kind.as_str()).collect();
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(
            labels.len(),
            kinds.len(),
            "two path kinds log as the same string"
        );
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
            assert_eq!(
                selected.try_recv(),
                Ok(PathKind::P2p),
                "the callback did not run"
            );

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
}
