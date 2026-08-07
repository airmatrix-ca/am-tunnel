//! Wire protocol shared by the `am-server` and `am-client` binaries.
//!
//! A client holds one iroh connection to a server. The first bidirectional stream of every
//! connection authenticates the client, and one further stream is opened per TCP connection.
//! Every stream starts with a one byte kind:
//!
//! - [`STREAM_AUTH_QUERY`] carries the client's proof that it holds a configured pairing key,
//!   in the fixed size frame described by [`AuthFrame`]. It is only valid as the first stream
//!   of a connection. The server replies with the names and descriptions of the forwards that
//!   pairing key may open, then finishes the stream.
//! - [`STREAM_OPEN`] is followed by a one-byte name length and the validated forward name. The
//!   server replies with an explicit [`OPEN_OK`], [`OPEN_DENIED`], or [`OPEN_UNREACHABLE`] byte.
//!   After [`OPEN_OK`], the stream carries raw TCP bytes in both directions.
//!
//! iroh authenticates the two *transport* endpoints, whose keys are ephemeral on the client
//! side. The authentication frame is what binds a connection to a client's persistent pairing
//! key, so authorization never depends on a transport identifier.
//!
//! Stream resets are reserved for malformed/unadmitted requests and post-open I/O aborts. A
//! server that will not serve a connection at all closes it with one of the `CLOSE_` codes.

pub mod private_key;

use std::{
    collections::HashSet,
    fmt, io,
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
};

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
pub const MAX_CATALOG_SIZE: usize = 1024 * 1024;

/// Bidirectional streams one connection may have open at once.
///
/// The server advertises this to QUIC as its `max_concurrent_bidi_streams`, and the client
/// refuses local connections beyond it. Both sides read the same constant so that the number
/// QUIC enforces and the number the client counts to cannot drift: were the client's limit the
/// larger of the two, `open_bi` would park waiting for a `MAX_STREAMS` that never comes instead
/// of refusing the connection.
pub const STREAMS_PER_CONNECTION: u32 = 64;

/// Connection level flow control window each side grants the other.
///
/// QUIC defaults this to `VarInt::MAX`, which leaves the memory a peer can make the other side
/// buffer bounded only by the stream count.
pub const RECEIVE_WINDOW: u32 = 4 * 1024 * 1024;

/// Flow control window granted to the peer on each individual stream.
///
/// The connection-wide window remains the hard memory bound, while this value lets one TCP
/// forward use enough of it to avoid stalling on higher-latency paths.
pub const STREAM_RECEIVE_WINDOW: u32 = 1024 * 1024;

/// Maximum amount of stream data retained locally while waiting for acknowledgement.
pub const SEND_WINDOW: u64 = RECEIVE_WINDOW as u64;

/// Stream kind proving a pairing key and asking which named forwards it may open.
///
/// Valid only as the first stream of a connection. Afterwards it is an unknown ordinary kind.
pub const STREAM_AUTH_QUERY: u8 = 0;

/// Stream kind opening a forward to one of the server's backends.
pub const STREAM_OPEN: u8 = 1;

/// The requested backend is connected and raw bytes may now follow.
pub const OPEN_OK: u8 = 0;

/// The named forward does not exist or is not authorised.
pub const OPEN_DENIED: u8 = 1;

/// The named forward is authorised but its backend could not be reached.
pub const OPEN_UNREACHABLE: u8 = 2;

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

/// Buffer used for each TCP-to-QUIC copy.
pub const TCP_READ_SLAB: usize = 64 * 1024;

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

/// Returns the code the remote reset the stream with, if that is why an operation failed.
pub fn reset_code(err: &(dyn std::error::Error + 'static)) -> Option<u32> {
    let mut source = Some(err);
    while let Some(err) = source {
        if let Some(err) = err.downcast_ref::<io::Error>()
            && let Some(inner) = err.get_ref()
            && let Some(code) = reset_code(inner)
        {
            return Some(code);
        }
        if let Some(ReadError::Reset(code)) = err.downcast_ref::<ReadError>() {
            return u32::try_from(code.into_inner()).ok();
        }
        if let Some(WriteError::Stopped(code)) = err.downcast_ref::<WriteError>() {
            return u32::try_from(code.into_inner()).ok();
        }
        source = err.source();
    }
    None
}

/// Describes a reset code in one phrase, for logging.
pub fn reset_reason(code: u32) -> &'static str {
    match code {
        RESET_PROTOCOL => "malformed stream header",
        RESET_BUSY => "the server is at its forwarding limit",
        _ => "unknown reason",
    }
}

/// Encodes a forward catalog as repeated name length, info length, name, and info fields.
pub fn encode_forwards(forwards: &[AdvertisedForward]) -> Result<Vec<u8>, CatalogError> {
    let mut bytes = Vec::new();
    let mut names = HashSet::with_capacity(forwards.len());
    for forward in forwards {
        if !names.insert(forward.name.as_str()) {
            return Err(CatalogError("the forward catalog contains a duplicate name"));
        }
        if !valid_forward_name(&forward.name) {
            return Err(CatalogError("the forward catalog contains an invalid name"));
        }
        if forward.info.len() > MAX_FORWARD_INFO_LEN {
            return Err(CatalogError("a forward description is too long"));
        }
        let entry_len = 3usize
            .checked_add(forward.name.len())
            .and_then(|len| len.checked_add(forward.info.len()))
            .ok_or(CatalogError("the forward catalog is too large"))?;
        if bytes.len().saturating_add(entry_len) > MAX_CATALOG_SIZE {
            return Err(CatalogError("the forward catalog is too large"));
        }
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
    let mut names = HashSet::new();
    let mut offset = 0;
    while offset < bytes.len() {
        let Some(header) = bytes.get(offset..offset + 3) else {
            return Err(CatalogError("the forward catalog has a truncated entry header"));
        };
        let name_len = header[0] as usize;
        let info_len = u16::from_be_bytes([header[1], header[2]]) as usize;
        offset += 3;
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
        if !names.insert(name) {
            return Err(CatalogError("the forward catalog contains a duplicate name"));
        }
        forwards.push(AdvertisedForward { name: name.to_string(), info: info.to_string() });
        offset = end;
    }
    Ok(forwards)
}

/// Encodes a complete OPEN request header for a validated forward name.
pub fn encode_open(name: &str) -> Result<Vec<u8>, CatalogError> {
    if !valid_forward_name(name) {
        return Err(CatalogError("the OPEN request contains an invalid forward name"));
    }
    let mut header = Vec::with_capacity(2 + name.len());
    header.extend_from_slice(&[STREAM_OPEN, name.len() as u8]);
    header.extend_from_slice(name.as_bytes());
    Ok(header)
}

/// Decodes one complete OPEN request header and rejects trailing data.
pub fn decode_open(header: &[u8]) -> Result<&str, CatalogError> {
    let Some((&kind, rest)) = header.split_first() else {
        return Err(CatalogError("the OPEN request is truncated"));
    };
    if kind != STREAM_OPEN {
        return Err(CatalogError("the OPEN request has an unknown stream kind"));
    }
    let Some((&name_len, name)) = rest.split_first() else {
        return Err(CatalogError("the OPEN request is truncated"));
    };
    if name.len() != name_len as usize {
        return Err(CatalogError("the OPEN request has an invalid length"));
    }
    let name = std::str::from_utf8(name).map_err(|_| CatalogError("the OPEN request name is not valid UTF-8"))?;
    if !valid_forward_name(name) {
        return Err(CatalogError("the OPEN request contains an invalid forward name"));
    }
    Ok(name)
}

/// A forwarding abort together with the payload counts completed before it.
#[derive(Debug)]
pub struct ForwardError {
    error: io::Error,
    uploaded: u64,
    downloaded: u64,
}

impl ForwardError {
    pub fn uploaded(&self) -> u64 {
        self.uploaded
    }

    pub fn downloaded(&self) -> u64 {
        self.downloaded
    }

    pub fn kind(&self) -> io::ErrorKind {
        self.error.kind()
    }
}

impl fmt::Display for ForwardError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(formatter)
    }
}

impl std::error::Error for ForwardError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// Copies bytes between a TCP connection and a bidirectional stream until both directions end.
///
/// Each direction is closed on its own, so a half closed TCP connection keeps receiving. An
/// error in either direction aborts the other.
pub async fn forward_bidi(
    tcp: TcpStream,
    mut recv: RecvStream,
    mut send: SendStream,
) -> Result<(u64, u64), ForwardError> {
    let (mut read, mut write) = tcp.into_split();
    let uploaded = Arc::new(AtomicU64::new(0));
    let downloaded = Arc::new(AtomicU64::new(0));
    let upload_count = uploaded.clone();
    let download_count = downloaded.clone();

    let upload = async {
        let mut buffer = vec![0; TCP_READ_SLAB];
        loop {
            let bytes = match read.read(&mut buffer).await {
                Ok(0) => break,
                Ok(bytes) => bytes,
                Err(err) => {
                    send.reset(VarInt::from_u32(0)).ok();
                    return Err(err);
                }
            };
            if let Err(err) = send.write_all(&buffer[..bytes]).await {
                send.reset(VarInt::from_u32(0)).ok();
                return Err(io::Error::from(err));
            }
            upload_count.fetch_add(bytes as u64, Ordering::Relaxed);
        }
        send.finish().ok();
        Ok(())
    };

    let download = async {
        let mut buffer = [0; 8192];
        loop {
            let bytes = match recv.read(&mut buffer).await {
                Ok(Some(bytes)) => bytes,
                Ok(None) => break,
                Err(err) => {
                    recv.stop(VarInt::from_u32(0)).ok();
                    return Err(io::Error::from(err));
                }
            };
            if let Err(err) = write.write_all(&buffer[..bytes]).await {
                recv.stop(VarInt::from_u32(0)).ok();
                return Err(err);
            }
            download_count.fetch_add(bytes as u64, Ordering::Relaxed);
        }
        write.shutdown().await.ok();
        Ok(())
    };

    match tokio::try_join!(upload, download) {
        Ok(((), ())) => Ok((uploaded.load(Ordering::Relaxed), downloaded.load(Ordering::Relaxed))),
        Err(error) => Err(ForwardError {
            error,
            uploaded: uploaded.load(Ordering::Relaxed),
            downloaded: downloaded.load(Ordering::Relaxed),
        }),
    }
}

#[cfg(test)]
mod tests;
