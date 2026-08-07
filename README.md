# am-server / am-client

TCP tunnelling over [iroh](https://github.com/n0-computer/iroh). A server exposes a fixed set of
named TCP backends under a static cryptographic identity. Clients connect to that identity, prove
a pairing key the server has authorized, and map the exposed forwards onto local listeners.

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
am-server keygen ./am-server.identity
```

```
26a34fb973f2a1d98c3701ba3d3c7ee7696fec5fbcb26722e23fad00b1d91a0f
```

The command creates a mode-0600 private-key file without overwriting an existing one, and prints
the public endpoint ID clients dial. Keep the identity file private and backed up.

In a config file, list the forwards to offer. Each forward has a short public name, a private
backend target, and an optional description clients can display:

```toml
[forward.admin-http]
target = "192.168.0.2:3249"
info = "HTTP endpoint of the Admin interface for the system controller."

[forward.ssh]
target = "127.0.0.1:44"

[client.alice]
token = "072797d5b7c76dacf8200e24037b993f1673ab0e24cd949e7d9f19f4423d3329"
allow = "*"
```

```
am-server serve --identity ./am-server.identity ./am-server.toml
```

Every client must have its pairing token listed in a `[client]` section. The access-control
section below explains how to create a pairing key and restrict it to selected forwards.

The public key is also logged at startup. Give it to clients; never distribute the identity file.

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
first connection dials the server and asks which named forwards it may open. A mapped name absent
from the catalog is warned about, but its listener remains available because a reload may add it:

```
WARN the server does not serve every mapped forward  available=[`admin-http` (...)] missing=["missing"]
INFO forward complete  outcome=denied ... forward=missing
```

Once dialled, the connection is reused for the life of the `join` process. If it closes, the next
local connection dials and authenticates a replacement.

## Access control

A client has two separate identities, and only one of them is a credential:

- Its **pairing key** is persistent, stored on disk, and scoped to one server. It signs the proof
  the client sends on the first stream of every connection. Its public half is the **pairing
  token** you put in the configuration file. This is what the server authorizes.
- Its **transport endpoint key** is generated afresh every time the client binds an endpoint and
  is never written to disk. iroh uses it to authenticate and encrypt the connection itself. The
  server never authorizes it, and two client processes sharing one pairing key present two
  different transport endpoints.

The server denies every client by default. Add client sections to authorize pairing tokens:

```toml
[forward.admin-http]
target = "192.168.0.2:3249"
info = "System controller"

[forward.ssh]
target = "127.0.0.1:44"

[client.alice]
token = "072797d5b7c76dacf8200e24037b993f1673ab0e24cd949e7d9f19f4423d3329"
allow = ["admin-http"]

[client.bob]
token = "abbd231a5221229b6805acac6fdbdb2e85c777ee14e01d43e001bac38df470c6"
allow = "*"
```

`allow` is fail-closed. A list grants exactly those forward names; an omitted or empty value grants
none. Use `allow = "*"` to grant every current and future forward. A connection whose proof names a
token that is not listed, or whose signature does not verify, is closed as unauthorised without
being told which of the two it got wrong. A configuration with no `[client]` sections is valid; it
just denies everyone, and says so at startup.

The client keeps a separate pairing key for each server. Before adding a client to the server
configuration, create that key and print its token:

```
am-client pair --server 26a34fb...
072797d5...
```

Put the pairing token in a `[client.<name>]` section, then join normally:

```
am-client join -d 9304:admin-http --server 26a34fb...
```

`join` creates the pairing key itself if necessary, so it is also safe to try joining first; an
authorization failure reports the exact token the server needs. Use `am-client pairings` to list
the server-to-token mapping.

Pairing secrets are stored as mode-0600 files under
`$XDG_CONFIG_HOME/am-client/identities`, or `~/.config/am-client/identities` when
`XDG_CONFIG_HOME` is unset. Use the global `--identity-dir PATH` option or set
`AM_CLIENT_IDENTITY_DIR` to select a different location. Back up this directory if the server
allowlists must survive moving the client to another machine; the secret keys are never printed.
Because authorization follows the pairing key rather than the transport, several machines or
processes may share one directory and all connect under the same configured client name.

## Reloading

The server re-reads its configuration file on `SIGHUP`, without restarting:

```
systemctl reload am-server
```

```
kill -HUP $(pidof am-server)
```

Clients stay connected and TCP connections already being forwarded are not interrupted. A reload
may add, remove, or retarget forwards, add or remove `[client]` sections, and change an `allow`
list. Authorisation is checked after each new stream supplies its complete request, so narrowing
an `allow` list or deleting a client stops it opening anything further while what it is already
forwarding runs to completion.

The server identity is loaded separately at startup and is not re-read on reload. A configuration
that fails to parse is reported with the position of the problem and leaves the running
configuration in place, so a config saved mid-edit cannot take a serving process down.

A client asks for the catalog once per dial, so its informational view can become stale. OPEN
requests carry the forward name itself and are authorised against the current configuration,
however, so an existing connection can use a newly added or retargeted name immediately.

Each reload is reported in the log:

```
INFO reloaded configuration  forwards=2 clients=1 changed=true
INFO configuration change  change=forwards added  names=["admin-http"]
INFO configuration change  change=clients added  names=["alice"]
```

## Configuration reference

| Key | Required | Meaning |
| --- | --- | --- |
| `forward.<name>.target` | yes | Backend socket address reached through the named forward. |
| `forward.<name>.info` | no | Human-readable description shown to authorised clients. |
| `client.<name>.token` | with a `[client]` section | Pairing token of an authorised client. |
| `client.<name>.allow` | no | A list of granted names, or `"*"`; omission grants none. |

Every parse error is reported with its position, so one run surfaces the whole list.

Forward names are lowercase ASCII slugs of 1–63 characters. They may contain letters, digits, and
interior hyphens.

The wire protocol is `am-tunnel/1`. The first stream authenticates the persistent client pairing
key and returns its forward catalog. Each later stream opens a forward by name and receives an
explicit accepted, denied, or backend-unreachable response before carrying TCP bytes.

## Running as a service

`contrib/am-server.service` is a systemd unit for the server. Install the binary, an account to
run it as, and a configuration file only that account can read:

```
useradd --system --no-create-home --shell /usr/sbin/nologin am-server
install -m 0755 target/release/am-server /usr/local/bin/am-server
install -d -o am-server -g am-server -m 0700 /etc/am-server
sudo -u am-server /usr/local/bin/am-server keygen /etc/am-server/identity
install -o am-server -g am-server -m 0640 am-server.toml /etc/am-server/am-server.toml
install -m 0644 contrib/am-server.service /etc/systemd/system/am-server.service
systemctl daemon-reload
systemctl enable --now am-server
```

The public key clients dial is in the startup log:

```
journalctl -u am-server | grep serving
```

`systemctl reload am-server` re-reads the configuration as described above; the unit's `ExecReload`
sends `SIGHUP`. Stopping sends `SIGTERM`, which the server treats like Ctrl-C: it stops accepting
and drains active forwards for up to 10 seconds, within the unit's 30-second stop timeout.

Three things in the unit are load bearing rather than decorative:

- `RestrictAddressFamilies=` has to keep `AF_NETLINK`. iroh enumerates local interfaces and watches
  for network changes to find direct paths, and the portmapper needs it as well. Drop it and the
  server still works, but relays everything.
- `CapabilityBoundingSet=` is empty because the server needs no capability: it dials its backends
  outbound and binds an ephemeral UDP port. It therefore cannot bind a port below 1024, which it
  never has cause to.
- `ProtectSystem=strict` leaves the whole filesystem read-only, so
  `KVLOG_COLLECTOR_CONFIG=SingleFile:/var/log/am-server.log` cannot work. The unit declares
  `LogsDirectory=am-server`, so write to `/var/log/am-server/` instead, or leave logs on the journal.

If the service ever fails to start on an unusual kernel or distribution, relax `ProcSubset=pid`
first, then `SystemCallFilter=`. Check the result with `systemd-analyze security am-server`.

## Logging

Both binaries log through [kvlog](https://crates.io/crates/kvlog), writing to stdout by default.
Set `KVLOG_COLLECTOR_CONFIG` to send logs elsewhere, for example
`KVLOG_COLLECTOR_CONFIG=SingleFile:/var/log/am-server.log`.

Connection logs distinguish the selected iroh path:

- `P2P connection active` means application traffic is using a direct IP path.
- `relay proxy active` means application traffic is passing through an encrypted iroh relay.
- A later P2P message shows that a connection initially using a relay successfully migrated to a
  direct path.
- `forward complete` records each attempt's outcome, duration, byte counts, and selected path.
  Server-side messages also include the client pairing token, configured client name when known,
  and requested forward.

Server logs name a client by two different fields, which are deliberately not interchangeable:

- `client` is the pairing token, the identity every authorization decision and every per-client
  limit is keyed on. This is the value that appears in the configuration file.
- `transport` is the connection's ephemeral endpoint ID. It changes every time a client process
  binds, means nothing to the configuration, and exists to tie a log line to a particular
  connection in packet captures and in iroh's own diagnostics. Connection-level messages such as
  `P2P connection active` carry only this one, because they concern the transport rather than the
  client.

## Behaviour worth knowing

- The client holds one connection to the server and opens a stream per TCP connection, after the
  first stream that authenticates it. It dials on the first local connection rather than at
  start-up and then keeps that connection for the life of the process. If the server restarts, the
  requests in flight fail and the next one reconnects. One endpoint is bound per `join` or
  `forwards` process and is reused across reconnects; each reconnect signs a new proof, because a
  proof is only valid on the connection it was made for.
- A client that has never forwarded anything costs the server no connection slot. After its first
  dial it keeps one slot so later local connections can reuse the established session immediately.
- The client deliberately runs its connection and forwarding tasks on one thread. This keeps
  scheduling overhead and latency down for its intended modest-throughput workload; benchmarks for
  this implementation were better than with a multithreaded client runtime.
- The forward catalog is fetched on every dial for diagnostics. Each OPEN request carries its name,
  so the server resolves it against the configuration currently in force; additions, removals, and
  retargeting therefore take effect on existing connections without numeric-ID bookkeeping.
- Reloading the server configuration never interrupts a transfer. Every new stream is authorised
  against the configuration in force at that moment, so a client that has been revoked or narrowed
  stops being able to open anything more while what it is already forwarding finishes.
- A dial that wins no connection within 30 seconds gives up rather than leaving the local socket
  waiting, and further local connections fail immediately for the next 2 seconds rather than each
  queueing behind a dial of their own.
- A backend the server cannot reach ends that one tunnelled connection. The client logs the reason
  and keeps serving its listeners.
- Traffic between client and server is encrypted and authenticated by the endpoint keys. Traffic
  between the server and its backends is whatever the backend speaks.
- iroh authenticates the two transport endpoints; the application proof on the first stream is
  what authenticates the persistent pairing key. The proof is signed over bytes exported from the
  established TLS session, so it is valid only on the connection that produced it and is worthless
  if captured and replayed onto another. Until that proof lands, the server grants the connection
  a single inbound stream and will serve nothing over it, so no catalog and no forward is reachable
  before authorization.
- Only the server publishes its address to the n0 DNS server. A client is never dialled, so it
  looks the server up without announcing itself. Its transport key is generated per bind and never
  persisted, so nothing a client puts on the wire becomes a lasting record of where it is; the
  persistent pairing key stays on disk and is only ever seen inside an encrypted connection.
- The server accepts at most 64 simultaneous client connections and 256 active streams overall,
  and grants each connection at most 64 concurrent streams. That per-connection number is also
  what each client process allows itself in active local forwards, so the two agree and excess
  work is refused rather than queued. Each stream has a 1 MiB receive window, while each side caps
  aggregate receive and unacknowledged send data at 4 MiB per connection.
- Each configured client also has its own budget, 8 connections and 64 streams, so one client
  cannot deny service to the others by reconnecting in a loop or opening every forward at once.
  That budget belongs to the pairing token, so several processes sharing one token draw on one
  budget rather than getting a fresh allowance each. At the connection limit the server asks new
  peers to retry with a token rather than refusing outright, which makes an unreachable source
  address stop being worth anything.
- Authentication must complete within 5 seconds of a connection being handed over, and takes a
  server-wide connection slot while it runs, so peers that connect and say nothing cannot
  accumulate. Stream headers and backend connection attempts time out after 10 seconds. Listener
  accept errors back off briefly to avoid a tight error loop during file-descriptor exhaustion.
- On Ctrl-C both binaries stop accepting and give forwards already copying bytes up to 10 seconds
  to finish before the connection is torn down. The server treats `SIGTERM` the same way, so it
  stops cleanly under a service manager without needing a `KillSignal` override.
- The server warns at startup and reload about an `allow` entry naming a forward that is not
  configured. Identity loading rejects symlinks, non-files, and Unix modes that expose the private
  key to group or other accounts.
- Nagle's algorithm is disabled on both TCP hops, so interactive protocols are not delayed
  waiting for the peer's ACK.
- Forward completion logs report bytes successfully copied in both directions, including partial
  counts when a transport aborts after OPEN was accepted.
