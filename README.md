# am-server / am-client

TCP tunnelling over [iroh](https://github.com/n0-computer/iroh). A server exposes a fixed set of
named TCP backends under a static cryptographic identity. Clients connect to that identity and map
the exposed forwards onto local listeners.

Clients reach the server by public key. Direct connections are made through NATs where possible,
falling back to a relay, so neither side needs a routable address or an open firewall port.

## Build

```
cargo build --release
```

Binaries land in `target/release/am-server` and `target/release/am-client`.

## Serving

Generate an identity for the server:

```
am-server keygen
```

```
key = "168747a0ac85e0009ab70b2693ad24f1b74e218904ba505b04e5d3bf858b6037"
# public key: 26a34fb973f2a1d98c3701ba3d3c7ee7696fec5fbcb26722e23fad00b1d91a0f
```

Put the `key` line in a config file and list the forwards to offer. Each forward has a short public
name, a private backend target, and an optional description clients can display:

```toml
key = "168747a0ac85e0009ab70b2693ad24f1b74e218904ba505b04e5d3bf858b6037"
allow_anonymous = true

[forward.admin-http]
target = "192.168.0.2:3249"
info = "HTTP endpoint of the Admin interface for the system controller."

[forward.ssh]
target = "127.0.0.1:44"
```

```
am-server serve ./am-server.toml
```

The `allow_anonymous` line explicitly opts this example into open access for anyone who learns the
server's public identity. Omit it and configure client keys for the safer default described below.

The public key is logged at startup. Give it to clients. Keep the config file readable only by the
account running the server, since it holds the secret key.

## Joining

First, see the forwards this client is authorised to use:

```
am-client forwards --server 26a34fb973f2a1d98c3701ba3d3c7ee7696fec5fbcb26722e23fad00b1d91a0f
```

```
NAME        INFO
admin-http  HTTP endpoint of the Admin interface for the system controller.
ssh
```

Map one or more of those names onto local listeners:

```
am-client join -d 9304:admin-http -d 3821:ssh --server 26a34fb973f2a1d98c3701ba3d3c7ee7696fec5fbcb26722e23fad00b1d91a0f
```

Each `-d` takes `[BIND:]LOCAL:NAME`. `LOCAL` is the port to listen on and `NAME` is the forward the
server offers. Connections to `127.0.0.1:9304` now reach `192.168.0.2:3249` through the server.

The bind address defaults to `127.0.0.1`. Prefix a different one to share the tunnel with the rest
of the network:

```
am-client join -d 0.0.0.0:8080:admin-http --server 26a34fb...
```

The listeners bind straight away, but nothing is dialled until a local connection arrives. That
first connection dials the server, asks which named forwards it may open, and reports one it will not serve
as a failure of that forward alone:

```
WARN the server does not serve every mapped forward  available=[`admin-http` (...)] missing=["missing"]
WARN forward failed  error=the server does not serve `missing` ...  remote=missing
```

With no forward running for five minutes the connection is closed and the next local connection
dials again. `--idle-timeout` changes how long that is, taking `30s`, `5m`, `1h` or a plain number
of seconds, and `0` holds the connection open for the life of the process:

```
am-client join -d 9304:admin-http --server 26a34fb... --idle-timeout 30s
```

## Access control

The server denies every client by default. Add client sections to authorize stable client
identities:

```toml
key = "168747a0ac85e0009ab70b2693ad24f1b74e218904ba505b04e5d3bf858b6037"

[forward.admin-http]
target = "192.168.0.2:3249"
info = "System controller"

[forward.ssh]
target = "127.0.0.1:44"

[client.alice]
key = "072797d5b7c76dacf8200e24037b993f1673ab0e24cd949e7d9f19f4423d3329"
allow = ["admin-http"]

[client.bob]
key = "abbd231a5221229b6805acac6fdbdb2e85c777ee14e01d43e001bac38df470c6"
```

`allow` limits a client to those named forwards. Leave it out and the client gets every forward, as bob does
above. Connections from any other key are refused during the handshake.

For a deliberately open server, set `allow_anonymous = true` and do not add any `[client]`
sections. Anyone who learns the server public key may then use every forward. The server key is a
public endpoint identity, not an access credential. The two modes cannot be combined, preventing
a client from bypassing its `allow` restrictions with a fresh identity.

The client keeps a separate persistent identity for each server. Before adding a client to the
server configuration, create that identity and print its public key:

```
am-client identity --server 26a34fb...
server public key: 26a34fb...
client public key: 072797d5...
```

Put the client public key in a `[client.<name>]` section, then join normally:

```
am-client join -d 9304:admin-http --server 26a34fb...
```

`join` creates the identity itself if necessary, so it is also safe to try joining first; an
authorization failure reports the exact client public key the server needs. Use `am-client
identities` to list the server-to-client mapping.

Identity secrets are stored as mode-0600 files under
`$XDG_CONFIG_HOME/am-client/identities`, or `~/.config/am-client/identities` when
`XDG_CONFIG_HOME` is unset. Use the global `--identity-dir PATH` option or set
`AM_CLIENT_IDENTITY_DIR` to select a different location. Back up this directory if the server
allowlists must survive moving the client to another machine; the secret keys are never printed.

## Configuration reference

| Key | Required | Meaning |
| --- | --- | --- |
| `key` | yes | Secret key of the server, 64 hex characters from `am-server keygen`. |
| `allow_anonymous` | no | Permit unlisted clients to use every forward. Defaults to `false` and cannot be combined with `[client]`. |
| `forward.<name>.target` | yes | Backend socket address reached through the named forward. |
| `forward.<name>.info` | no | Human-readable description shown to authorised clients. |
| `client.<name>.key` | with a `[client]` section | Public key of an authorised client. |
| `client.<name>.allow` | no | Forward names that client may ask for. Defaults to all of them. |

Every parse error is reported with its position, so one run surfaces the whole list.

Forward names are lowercase ASCII slugs of 1–63 characters. They may contain letters, digits, and
interior hyphens. This named configuration replaces the earlier port-keyed format; update clients
and servers together because the catalog wire shape changed without a protocol version change.

## Logging

Both binaries log through [kvlog](https://crates.io/crates/kvlog), writing to stdout by default.
Set `KVLOG_COLLECTOR_CONFIG` to send logs elsewhere, for example
`KVLOG_COLLECTOR_CONFIG=SingleFile:/var/log/am-server.log`.

Connection logs distinguish the selected iroh path:

- `P2P connection active` means application traffic is using a direct IP path.
- `relay proxy active` means application traffic is passing through an encrypted iroh relay.
- A later P2P message shows that a connection initially using a relay successfully migrated to a
  direct path.
- `proxying TCP connection` identifies each active TCP forwarding attempt. Its `path` field is
  `p2p`, `relay`, `custom`, or `unknown`. Server-side messages also include the client identity,
  configured client name, requested forward, and backend.

## Behaviour worth knowing

- The client holds one connection to the server and opens a stream per TCP connection. It dials on
  the first local connection rather than at start-up, and closes the connection once no forward has
  used it for `--idle-timeout`. If the server restarts, the requests in flight fail and the next one
  reconnects.
- A client with nothing to forward therefore costs the server no connection slot, and costs both
  sides no keep-alive traffic. It stays bound to its UDP socket and its home relay either way, so
  waking up is a dial rather than a fresh introduction, and the first connection after an idle
  period usually goes direct immediately.
- The client deliberately runs its connection and forwarding tasks on one thread. This keeps
  scheduling overhead and latency down for its intended modest-throughput workload; benchmarks for
  this implementation were better than with a multithreaded client runtime.
- The forward catalog is fetched on every dial, so a client that has been idle picks up a server whose
  forwards have changed. A client holding a live connection does not, and each connection to a port
  the server has since dropped fails with a logged warning until it reconnects.
- A dial that wins no connection within 30 seconds gives up rather than leaving the local socket
  waiting, and further local connections fail immediately for the next 2 seconds rather than each
  queueing behind a dial of their own.
- A backend the server cannot reach ends that one tunnelled connection. The client logs the reason
  and keeps serving its listeners.
- Traffic between client and server is encrypted and authenticated by the endpoint keys. Traffic
  between the server and its backends is whatever the backend speaks.
- Only the server publishes its address to the n0 DNS server. A client is never dialled, so it
  looks the server up without announcing itself. Its persistent server-scoped identity does not
  become a public record of where that client is.
- The server accepts at most 128 simultaneous client connections and 512 active streams overall,
  and grants each connection at most 128 concurrent streams. That per-connection number is also
  what each client process allows itself in active local forwards, so the two agree and excess
  work is refused rather than queued. Each stream has a 4 MiB receive window, while each side caps
  aggregate receive and unacknowledged send data at 16 MiB per connection.
- Each configured client also has its own budget, 16 connections and 128 streams, so one client
  cannot deny service to the others by reconnecting in a loop or opening every forward at once.
  Anonymous clients share only the server-wide limits, since a fresh identity costs an attacker
  nothing. At the connection limit the server asks new peers to retry with a token rather than
  refusing outright, which makes an unreachable source address stop being worth anything.
- Stream headers and backend connection attempts time out after 10 seconds. Listener accept errors
  back off briefly to avoid a tight error loop during file-descriptor exhaustion.
- On Ctrl-C both binaries stop accepting and give forwards already copying bytes up to 10 seconds
  to finish before the connection is torn down.
- The server warns at startup about an `allow` entry naming a port with no forward, and about a
  config file other accounts can read, but starts either way.
- Nagle's algorithm is disabled on both TCP hops, so interactive protocols are not delayed
  waiting for the peer's ACK.
- The forwarding paths avoid intermediate payload copies where the APIs permit it: TCP reads are
  handed to iroh as owned byte chunks, and already-reassembled QUIC chunks are written to TCP in
  vectored batches without waiting for a batch to fill.
