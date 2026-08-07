//! Wire protocol shared by the `am-server` and `am-client` binaries.
//!
//! A client holds one iroh connection to a server. The first bidirectional stream of every
//! connection authenticates the client, and one further stream is opened per TCP connection.
//! Every stream starts with a one byte kind:
//!
//! - [`STREAM_AUTH_QUERY`] carries the client's proof that it holds a configured pairing key,
//!   in the fixed size frame described by [`AuthFrame`]. It is only valid as the first stream
//!   of a connection. The server replies with the names, descriptions, and compact IDs of the
//!   forwards that pairing key may open, then finishes the stream.
//! - [`STREAM_OPEN`] is followed by a big endian `u16` forward ID. The server dials the backend
//!   mapped to that ID, after which the stream carries raw TCP bytes in both directions.
//!
//! iroh authenticates the two *transport* endpoints, whose keys are ephemeral on the client
//! side. The authentication frame is what binds a connection to a client's persistent pairing
//! key, so authorization never depends on a transport identifier.
//!
//! A server that will not serve a stream resets it with one of the `RESET_` codes. A server that
//! will not serve a connection at all closes it with one of the `CLOSE_` codes.

use std::{
    collections::HashSet,
    fmt,
    io::{self, IoSlice},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
};

use bytes::{Buf, Bytes, BytesMut};
use futures_util::StreamExt;
use iroh::{
    EndpointId, SecretKey, Signature, TransportAddr,
    endpoint::{
        Connection, ExportKeyingMaterialError, PathEvent, QuicTransportConfig, ReadError, RecvStream, SendStream,
        VarInt, WriteError,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

/// ALPN identifying this protocol.
///
/// This, [`AUTH_EXPORTER_LABEL`], and [`AUTH_SIGNATURE_DOMAIN`] are one versioned set. Any
/// incompatible revision of client authentication has to change all three together, so that a
/// peer speaking the older version fails ALPN negotiation rather than having its proof
/// reinterpreted under different rules.
pub const ALPN: &[u8] = b"am-tunnel/1";

/// Maximum byte length of a forward's lowercase ASCII name.
pub const MAX_FORWARD_NAME_LEN: usize = 63;

/// Maximum byte length of one UTF-8 forward description.
pub const MAX_FORWARD_INFO_LEN: usize = u16::MAX as usize;

/// Maximum encoded size of a catalog returned by [`STREAM_AUTH_QUERY`].
pub const MAX_CATALOG_SIZE: usize = STREAM_RECEIVE_WINDOW as usize;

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

/// Flow control window granted to the peer on each individual stream.
///
/// The connection-wide window remains the hard memory bound, while this value lets one TCP
/// forward use enough of it to avoid stalling on higher-latency paths.
pub const STREAM_RECEIVE_WINDOW: u32 = 4 * 1024 * 1024;

/// Maximum amount of stream data retained locally while waiting for acknowledgement.
pub const SEND_WINDOW: u64 = RECEIVE_WINDOW as u64;

/// Stream kind proving a pairing key and asking which named forwards it may open.
///
/// Valid only as the first stream of a connection. Afterwards it is an unknown ordinary kind.
pub const STREAM_AUTH_QUERY: u8 = 0;

/// Stream kind opening a forward to one of the server's backends.
pub const STREAM_OPEN: u8 = 1;

/// TLS exporter label the connection binding is derived under.
pub const AUTH_EXPORTER_LABEL: &[u8] = b"am-tunnel-client-auth-v1";

/// Domain the connection binding is prefixed with before it is signed.
pub const AUTH_SIGNATURE_DOMAIN: &[u8] = b"am-tunnel-client-auth-signature-v1\0";

/// Byte length of the exporter output that binds a proof to one connection.
pub const AUTH_BINDING_LEN: usize = 32;

/// Byte length of the exporter context, the two endpoint IDs of the connection.
pub const AUTH_CONTEXT_LEN: usize = 64;

/// Byte length of a pairing public key.
pub const AUTH_PUBLIC_KEY_LEN: usize = 32;

/// Byte length of the signature over the domain-prefixed binding.
pub const AUTH_SIGNATURE_LEN: usize = 64;

/// Byte length of a complete authentication frame, which has no length prefix.
pub const AUTH_FRAME_LEN: usize = 1 + AUTH_PUBLIC_KEY_LEN + AUTH_SIGNATURE_LEN;

/// Reset code for an ID with no forward configured.
pub const RESET_UNKNOWN_FORWARD: u32 = 1;

/// Reset code for a port this client may not open.
pub const RESET_FORBIDDEN: u32 = 2;

/// Reset code for a backend the server could not reach.
pub const RESET_UNREACHABLE: u32 = 3;

/// Reset code for a malformed stream header.
pub const RESET_PROTOCOL: u32 = 4;

/// Reset code for a server whose global stream limit has been reached.
pub const RESET_BUSY: u32 = 5;

/// Connection close code for an authentication exchange the server could not make sense of.
pub const CLOSE_PROTOCOL: u32 = 400;

/// Connection close code for a client the server does not know.
pub const CLOSE_UNAUTHORISED: u32 = 403;

/// Connection close code for a server already holding as many connections as it will.
pub const CLOSE_BUSY: u32 = 503;

/// One named forward advertised to a client.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AdvertisedForward {
    /// Compact identifier used in [`STREAM_OPEN`] headers on this server.
    pub id: u16,
    /// User-facing name used in configuration and client mappings.
    pub name: String,
    /// Human-readable description, or an empty string when none was configured.
    pub info: String,
}

/// A malformed or unencodable forward catalog.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CatalogError(&'static str);

impl fmt::Display for CatalogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for CatalogError {}

/// Bytes signed by a pairing key: [`AUTH_SIGNATURE_DOMAIN`] followed by the connection binding.
const AUTH_SIGNATURE_INPUT_LEN: usize = AUTH_SIGNATURE_DOMAIN.len() + AUTH_BINDING_LEN;

/// A connection whose TLS session would not export binding material.
///
/// Kept apart from [`AuthFrameError`] and [`ProofError`] so that a server can tell a local
/// failure from a peer sending nonsense, and a rejected proof from either of them.
#[derive(PartialEq, Eq, Debug)]
pub struct BindingError(ExportKeyingMaterialError);

impl fmt::Display for BindingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the connection would not export the authentication binding")
    }
}

impl std::error::Error for BindingError {}

/// An authentication frame that is not [`AUTH_FRAME_LEN`] bytes of the expected shape.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AuthFrameError(&'static str);

impl fmt::Display for AuthFrameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for AuthFrameError {}

/// A well-formed frame whose signature does not verify against this connection's binding.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProofError;

impl fmt::Display for ProofError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the authentication proof does not verify on this connection")
    }
}

impl std::error::Error for ProofError {}

/// Assembles the exporter context, which is the connection's two endpoint IDs.
///
/// The server comes first whichever peer computes it, so that both derive the same bytes without
/// having to agree on who is dialling.
pub fn auth_context(server: EndpointId, client_transport: EndpointId) -> [u8; AUTH_CONTEXT_LEN] {
    let mut context = [0u8; AUTH_CONTEXT_LEN];
    context[..AUTH_PUBLIC_KEY_LEN].copy_from_slice(server.as_bytes());
    context[AUTH_PUBLIC_KEY_LEN..].copy_from_slice(client_transport.as_bytes());
    context
}

/// Derives the value binding an authentication proof to this one connection.
///
/// The bytes come from the established TLS session, so a proof captured from one connection
/// cannot be replayed on another even between the same two endpoints.
///
/// # Errors
///
/// Returns [`BindingError`] when the connection's TLS session will not export keying material.
pub fn auth_binding(
    connection: &Connection,
    server: EndpointId,
    client_transport: EndpointId,
) -> Result<[u8; AUTH_BINDING_LEN], BindingError> {
    let context = auth_context(server, client_transport);
    let mut binding = [0u8; AUTH_BINDING_LEN];
    match connection.export_keying_material(&mut binding, AUTH_EXPORTER_LABEL, &context) {
        Ok(()) => Ok(binding),
        Err(err) => Err(BindingError(err)),
    }
}

/// Assembles the exact bytes a pairing key signs.
pub fn auth_signature_input(binding: &[u8; AUTH_BINDING_LEN]) -> [u8; AUTH_SIGNATURE_INPUT_LEN] {
    let mut input = [0u8; AUTH_SIGNATURE_INPUT_LEN];
    input[..AUTH_SIGNATURE_DOMAIN.len()].copy_from_slice(AUTH_SIGNATURE_DOMAIN);
    input[AUTH_SIGNATURE_DOMAIN.len()..].copy_from_slice(binding);
    input
}

/// Encodes the frame proving `pairing` consented to this connection.
///
/// # Errors
///
/// Returns [`BindingError`] when the connection's TLS session will not export keying material.
pub fn sign_auth_frame(
    connection: &Connection,
    pairing: &SecretKey,
    server: EndpointId,
    client_transport: EndpointId,
) -> Result<[u8; AUTH_FRAME_LEN], BindingError> {
    let binding = auth_binding(connection, server, client_transport)?;
    Ok(encode_auth_frame(pairing, &binding))
}

/// Encodes an authentication frame for an already-derived binding.
pub fn encode_auth_frame(pairing: &SecretKey, binding: &[u8; AUTH_BINDING_LEN]) -> [u8; AUTH_FRAME_LEN] {
    let signature = pairing.sign(&auth_signature_input(binding));
    let mut frame = [0u8; AUTH_FRAME_LEN];
    frame[0] = STREAM_AUTH_QUERY;
    frame[1..1 + AUTH_PUBLIC_KEY_LEN].copy_from_slice(pairing.public().as_bytes());
    frame[1 + AUTH_PUBLIC_KEY_LEN..].copy_from_slice(&signature.to_bytes());
    frame
}

/// The claim a client makes on the first stream of a connection.
///
/// Parsing establishes only that the frame is well formed. [`AuthFrame::verify`] is what turns
/// the claimed key into an authenticated one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AuthFrame {
    pairing_key: EndpointId,
    signature: Signature,
}

impl AuthFrame {
    /// Parses an exactly [`AUTH_FRAME_LEN`] byte frame.
    ///
    /// # Errors
    ///
    /// Returns [`AuthFrameError`] for a frame of the wrong length, one that does not start with
    /// [`STREAM_AUTH_QUERY`], or one whose public key is not a valid curve point.
    pub fn parse(bytes: &[u8]) -> Result<AuthFrame, AuthFrameError> {
        let framing = AuthFrameError("an authentication frame is exactly 97 bytes");
        let Some((kind, rest)) = bytes.split_first() else {
            return Err(framing);
        };
        let Some((key, rest)) = rest.split_first_chunk::<AUTH_PUBLIC_KEY_LEN>() else {
            return Err(framing);
        };
        // The empty remainder is what rejects a frame with anything appended to it.
        let Some((signature, [])) = rest.split_first_chunk::<AUTH_SIGNATURE_LEN>() else {
            return Err(framing);
        };
        if *kind != STREAM_AUTH_QUERY {
            return Err(AuthFrameError("the first stream of a connection must be an authentication frame"));
        }
        let Ok(pairing_key) = EndpointId::from_bytes(key) else {
            return Err(AuthFrameError("the authentication frame carries an invalid public key"));
        };
        Ok(AuthFrame { pairing_key, signature: Signature::from_bytes(signature) })
    }

    /// The key this frame claims, which has proved nothing until [`AuthFrame::verify`] passes.
    pub fn claimed_key(&self) -> EndpointId {
        self.pairing_key
    }

    /// Returns the pairing key once its signature over `binding` verifies.
    ///
    /// # Errors
    ///
    /// Returns [`ProofError`] when the signature does not verify, which includes every frame
    /// replayed from a different connection.
    pub fn verify(&self, binding: &[u8; AUTH_BINDING_LEN]) -> Result<EndpointId, ProofError> {
        match self.pairing_key.verify(&auth_signature_input(binding), &self.signature) {
            Ok(()) => Ok(self.pairing_key),
            Err(_) => Err(ProofError),
        }
    }
}

/// Whether a name is a lowercase ASCII slug suitable for config and CLI use.
pub fn valid_forward_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_FORWARD_NAME_LEN {
        return false;
    }
    if !bytes.first().is_some_and(u8::is_ascii_alphanumeric) || !bytes.last().is_some_and(u8::is_ascii_alphanumeric) {
        return false;
    }
    bytes.iter().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

/// Allocation shared by a run of owned chunks read from TCP and handed directly to QUIC.
const TCP_READ_SLAB: usize = 1024 * 1024;

/// Allocate a new slab instead of issuing a TCP read into a very small tail of the old one.
const MIN_TCP_READ_CAPACITY: usize = 64 * 1024;

/// Number of already-reassembled QUIC chunks gathered for one vectored TCP write.
const QUIC_READ_BATCH: usize = 32;

/// Builds the QUIC transport configuration for an endpoint.
///
/// `accepted_streams` is how many bidirectional streams the peer may have open toward this
/// endpoint at once. The client passes zero, since a server never opens a stream toward it.
///
/// The server passes one, which is enough for authentication and nothing else, and raises the
/// grant to [`STREAMS_PER_CONNECTION`] with `Connection::set_max_concurrent_bi_streams` once a
/// connection has proved a configured pairing key. An unauthenticated peer therefore cannot get
/// a second stream accepted, whatever it does with its first.
///
/// The protocol never sends application datagrams. Disabling them keeps QUIC from advertising
/// and allocating receive queues that no application task would ever drain.
pub fn transport_config(accepted_streams: u32) -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(accepted_streams))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0)
        .stream_receive_window(VarInt::from_u32(STREAM_RECEIVE_WINDOW))
        .receive_window(VarInt::from_u32(RECEIVE_WINDOW))
        .send_window(SEND_WINDOW)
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
    let mut selected = connection.paths().iter().find(|path| path.is_selected()).map(|path| path.remote_addr().clone());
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
        RESET_UNKNOWN_FORWARD => "no forward configured for that ID",
        RESET_FORBIDDEN => "this client may not open that forward",
        RESET_UNREACHABLE => "the server could not reach the backend",
        RESET_PROTOCOL => "malformed stream header",
        RESET_BUSY => "the server is at its forwarding limit",
        _ => "unknown reason",
    }
}

/// Encodes a forward catalog as repeated ID, name length, info length, name, and info fields.
pub fn encode_forwards(forwards: &[AdvertisedForward]) -> Result<Vec<u8>, CatalogError> {
    let mut bytes = Vec::new();
    let mut ids = HashSet::with_capacity(forwards.len());
    let mut names = HashSet::with_capacity(forwards.len());
    for forward in forwards {
        if !ids.insert(forward.id) {
            return Err(CatalogError("the forward catalog contains a duplicate ID"));
        }
        if !names.insert(forward.name.as_str()) {
            return Err(CatalogError("the forward catalog contains a duplicate name"));
        }
        if !valid_forward_name(&forward.name) {
            return Err(CatalogError("the forward catalog contains an invalid name"));
        }
        if forward.info.len() > MAX_FORWARD_INFO_LEN {
            return Err(CatalogError("a forward description is too long"));
        }
        let entry_len = 5usize
            .checked_add(forward.name.len())
            .and_then(|len| len.checked_add(forward.info.len()))
            .ok_or(CatalogError("the forward catalog is too large"))?;
        if bytes.len().saturating_add(entry_len) > MAX_CATALOG_SIZE {
            return Err(CatalogError("the forward catalog is too large"));
        }
        bytes.extend_from_slice(&forward.id.to_be_bytes());
        bytes.push(forward.name.len() as u8);
        bytes.extend_from_slice(&(forward.info.len() as u16).to_be_bytes());
        bytes.extend_from_slice(forward.name.as_bytes());
        bytes.extend_from_slice(forward.info.as_bytes());
    }
    Ok(bytes)
}

/// Decodes and validates the body of a query reply.
pub fn decode_forwards(bytes: &[u8]) -> Result<Vec<AdvertisedForward>, CatalogError> {
    if bytes.len() > MAX_CATALOG_SIZE {
        return Err(CatalogError("the forward catalog is too large"));
    }
    let mut forwards = Vec::new();
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    let mut offset = 0;
    while offset < bytes.len() {
        let Some(header) = bytes.get(offset..offset + 5) else {
            return Err(CatalogError("the forward catalog has a truncated entry header"));
        };
        let id = u16::from_be_bytes([header[0], header[1]]);
        let name_len = header[2] as usize;
        let info_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        offset += 5;
        let Some(end) = offset.checked_add(name_len).and_then(|end| end.checked_add(info_len)) else {
            return Err(CatalogError("the forward catalog has an invalid entry length"));
        };
        let Some(payload) = bytes.get(offset..end) else {
            return Err(CatalogError("the forward catalog has a truncated entry"));
        };
        let name =
            std::str::from_utf8(&payload[..name_len]).map_err(|_| CatalogError("a forward name is not valid UTF-8"))?;
        let info = std::str::from_utf8(&payload[name_len..])
            .map_err(|_| CatalogError("a forward description is not valid UTF-8"))?;
        if !valid_forward_name(name) {
            return Err(CatalogError("the forward catalog contains an invalid name"));
        }
        if !ids.insert(id) {
            return Err(CatalogError("the forward catalog contains a duplicate ID"));
        }
        if !names.insert(name) {
            return Err(CatalogError("the forward catalog contains a duplicate name"));
        }
        forwards.push(AdvertisedForward { id, name: name.to_string(), info: info.to_string() });
        offset = end;
    }
    Ok(forwards)
}

/// A borrowed batch of owned byte chunks presented as one vectored [`Buf`].
///
/// Advancing mutates the underlying [`Bytes`] handles, so partial TCP writes retain only their
/// unwritten suffixes without copying.
struct ChunkBatch<'a> {
    chunks: &'a mut [Bytes],
    current: usize,
    remaining: usize,
}

impl<'a> ChunkBatch<'a> {
    fn new(chunks: &'a mut [Bytes]) -> Self {
        let remaining = chunks.iter().map(Bytes::len).sum();
        let mut batch = Self { chunks, current: 0, remaining };
        batch.skip_empty();
        batch
    }

    fn skip_empty(&mut self) {
        while self.current < self.chunks.len() && self.chunks[self.current].is_empty() {
            self.current += 1;
        }
    }
}

impl Buf for ChunkBatch<'_> {
    fn remaining(&self) -> usize {
        self.remaining
    }

    fn chunk(&self) -> &[u8] {
        if self.current == self.chunks.len() { &[] } else { &self.chunks[self.current] }
    }

    fn advance(&mut self, mut count: usize) {
        assert!(count <= self.remaining, "cannot advance beyond the chunk batch");
        self.remaining -= count;
        while count != 0 {
            let available = self.chunks[self.current].len();
            let advanced = count.min(available);
            Buf::advance(&mut self.chunks[self.current], advanced);
            count -= advanced;
            self.skip_empty();
        }
    }

    fn chunks_vectored<'a>(&'a self, dst: &mut [IoSlice<'a>]) -> usize {
        let mut written = 0;
        for chunk in &self.chunks[self.current..] {
            if chunk.is_empty() {
                continue;
            }
            let Some(slot) = dst.get_mut(written) else {
                break;
            };
            *slot = IoSlice::new(chunk);
            written += 1;
        }
        written
    }
}

/// Copies bytes between a TCP connection and a bidirectional stream until both directions end.
///
/// Each direction is closed on its own, so a half closed TCP connection keeps receiving. An
/// error in either direction aborts the other.
pub async fn forward_bidi(tcp: TcpStream, mut recv: RecvStream, mut send: SendStream) -> io::Result<()> {
    let (mut read, mut write) = tcp.into_split();

    let upload = async {
        let mut copied = 0u64;
        let mut buffer = BytesMut::with_capacity(TCP_READ_SLAB);
        loop {
            if buffer.capacity() < MIN_TCP_READ_CAPACITY {
                buffer = BytesMut::with_capacity(TCP_READ_SLAB);
            }
            let bytes = match read.read_buf(&mut buffer).await {
                Ok(0) => break,
                Ok(bytes) => bytes,
                Err(err) => {
                    send.reset(VarInt::from_u32(0)).ok();
                    return Err(err);
                }
            };
            copied += bytes as u64;
            if let Err(err) = send.write_chunk(buffer.split().freeze()).await {
                send.reset(VarInt::from_u32(0)).ok();
                return Err(io::Error::from(err));
            }
        }
        send.finish().ok();
        Ok(copied)
    };

    // `read_many_chunks` hands over the bytes QUIC already has reassembled without copying them,
    // and `ChunkBatch` exposes those allocations to TCP as one vectored write.
    let download = async {
        let mut copied = 0u64;
        let mut chunks: [Bytes; QUIC_READ_BATCH] = std::array::from_fn(|_| Bytes::new());
        loop {
            let result = match recv.read_many_chunks(&mut chunks).await {
                Ok(Some(count)) => {
                    let bytes = chunks[..count].iter().map(Bytes::len).sum::<usize>();
                    let mut batch = ChunkBatch::new(&mut chunks[..count]);
                    write.write_all_buf(&mut batch).await.map(|()| bytes)
                }
                Ok(None) => break,
                Err(err) => Err(io::Error::from(err)),
            };
            match result {
                Ok(bytes) => copied += bytes as u64,
                Err(err) => {
                    recv.stop(VarInt::from_u32(0)).ok();
                    return Err(err);
                }
            }
        }
        write.shutdown().await.ok();
        Ok(copied)
    };

    tokio::try_join!(upload, download)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::{Endpoint, endpoint::Connection};
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWrite},
        net::TcpListener,
        time::{Duration, timeout},
    };

    struct VectoredWriter {
        bytes: Vec<u8>,
        max_write: usize,
        scalar_writes: usize,
        vectored_writes: usize,
    }

    impl AsyncWrite for VectoredWriter {
        fn poll_write(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            self.scalar_writes += 1;
            let written = buf.len().min(self.max_write);
            self.bytes.extend_from_slice(&buf[..written]);
            Poll::Ready(Ok(written))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.vectored_writes += 1;
            let mut remaining = self.max_write;
            let mut written = 0;
            for buf in bufs {
                let take = buf.len().min(remaining);
                self.bytes.extend_from_slice(&buf[..take]);
                written += take;
                remaining -= take;
                if remaining == 0 {
                    break;
                }
            }
            Poll::Ready(Ok(written))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }
    }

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
            AdvertisedForward { id: 7, name: "admin-http".into(), info: "System controller".into() },
            AdvertisedForward { id: 19, name: "ssh".into(), info: String::new() },
        ];
        assert_eq!(decode_forwards(&encode_forwards(&forwards).unwrap()), Ok(forwards));
    }

    #[test]
    fn rejects_malformed_catalogs_and_describes_busy_reset() {
        assert_eq!(decode_forwards(&[]), Ok(Vec::new()));
        assert!(decode_forwards(&[0]).is_err());
        let duplicate = vec![
            AdvertisedForward { id: 7, name: "first".into(), info: String::new() },
            AdvertisedForward { id: 7, name: "second".into(), info: String::new() },
        ];
        assert!(encode_forwards(&duplicate).is_err());

        let first = encode_forwards(&[AdvertisedForward { id: 7, name: "first".into(), info: String::new() }]).unwrap();
        let second =
            encode_forwards(&[AdvertisedForward { id: 7, name: "second".into(), info: String::new() }]).unwrap();
        assert!(decode_forwards(&[first, second].concat()).is_err());
        assert!(decode_forwards(&[0, 0, 1, 0, 0, 0xff]).is_err());
        assert!(decode_forwards(&vec![0; MAX_CATALOG_SIZE + 1]).is_err());
        assert_eq!(reset_reason(RESET_BUSY), "the server is at its forwarding limit");
    }

    #[test]
    fn accepts_the_largest_individual_description() {
        let forward =
            AdvertisedForward { id: u16::MAX, name: "maximum".into(), info: "x".repeat(MAX_FORWARD_INFO_LEN) };
        assert_eq!(decode_forwards(&encode_forwards(std::slice::from_ref(&forward)).unwrap()), Ok(vec![forward]));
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
    async fn chunk_batches_use_vectored_writes_and_survive_partial_progress() {
        let mut chunks =
            [Bytes::from_static(b"ab"), Bytes::new(), Bytes::from_static(b"cdef"), Bytes::from_static(b"gh")];
        let mut batch = ChunkBatch::new(&mut chunks);
        let mut writer = VectoredWriter { bytes: Vec::new(), max_write: 3, scalar_writes: 0, vectored_writes: 0 };

        writer.write_all_buf(&mut batch).await.unwrap();

        assert_eq!(writer.bytes, b"abcdefgh");
        assert_eq!(writer.scalar_writes, 0);
        assert!(writer.vectored_writes >= 3, "partial writes did not exercise batch advancement");
        assert_eq!(batch.remaining(), 0);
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

            let err = forwarding.await.unwrap().expect_err("the refusal was swallowed");
            assert_eq!(reset_code(&err), Some(RESET_UNREACHABLE));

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
    async fn one_stream_can_use_its_configured_four_mebibyte_window() {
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
}
