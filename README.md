# am-tunnel

AirMatrix's internal proxy service for arbitrary TCP streams.  

## Build

```
cargo build --release
```

Binaries land in `target/release/am-server` and `target/release/am-client`.

## Joining

Create this client's pairing token for the server:

```
am-client pair --server 26a34fb...
072797d5b7c76dacf8200e24037b993f1673ab0e24cd949e7d9f19f4423d3329
```

Once the server lists that token in a `[client]` section, see what it grants:

```
am-client forwards --server 26a34fb...
```

```
NAME        INFO
admin-http  HTTP endpoint of the Admin interface for the system controller.
ssh
```

Map those names onto local listeners:

```toml
# $XDG_CONFIG_HOME/am-client/config.toml, or ~/.config/am-client/config.toml
[server.xo]
public-key = "26a34fb..."

[server.xo.forward]
"127.0.0.1:9304" = "admin-http"
"127.0.0.1:3821" = "ssh"
```

```
am-client join xo
```

Alternatively, provide the server and mappings directly:

```
am-client join -d 9304:admin-http -d 3821:ssh --server 26a34fb...
```

Connections to `127.0.0.1:9304` now reach `192.168.0.2:3249` through the server.

Each `-d` takes `[BIND:]LOCAL:NAME`. The bind address defaults to `127.0.0.1`. Prefix a different
one to share the tunnel with the rest of the network:

```
am-client join -d 0.0.0.0:8080:admin-http --server 26a34fb...
```

`join` creates the pairing key itself when there is none, so joining before pairing works too and
reports the token the server needs. `am-client pairings` lists every server and the token used
for it.

Pairing keys are stored under `$XDG_CONFIG_HOME/am-client/identities`, or
`~/.config/am-client/identities` when `XDG_CONFIG_HOME` is unset. The global `--identity-dir PATH`
option or `AM_CLIENT_IDENTITY_DIR` selects a different directory. Back it up to keep the server's
authorization when moving to another machine. Copy it to let several machines connect under one
configured client name.

## Serving

Create the server identity. It prints the public key clients dial:

```
am-server keygen ./am-server.identity
26a34fb973f2a1d98c3701ba3d3c7ee7696fec5fbcb26722e23fad00b1d91a0f
```

List the forwards to offer and the clients allowed to use them:

```toml
[forward.admin-http]
target = "192.168.0.2:3249"
info = "HTTP endpoint of the Admin interface for the system controller."

[forward.ssh]
target = "127.0.0.1:44"

[client.alice]
token = "072797d5b7c76dacf8200e24037b993f1673ab0e24cd949e7d9f19f4423d3329"
allow = ["admin-http"]

[client.bob]
token = "abbd231a5221229b6805acac6fdbdb2e85c777ee14e01d43e001bac38df470c6"
allow = "*"
```

```
am-server serve --identity ./am-server.identity ./am-server.toml
```

Give clients the public key. Keep the identity file private.


## Access control

The server denies every client by default, and `allow` is fail-closed. A list grants exactly those
forward names. `"*"` grants every current and future forward. An omitted or empty value grants
none. A configuration with no `[client]` sections is valid and denies everyone.

## Configuration reference

| Key | Required | Meaning |
| --- | --- | --- |
| `forward.<name>.target` | yes | Backend socket address reached through the named forward. |
| `forward.<name>.info` | no | Human-readable description shown to authorized clients. |
| `client.<name>.token` | with a `[client]` section | Pairing token of an authorized client. |
| `client.<name>.allow` | no | A list of granted names, or `"*"`. Omission grants none. |

Forward names are lowercase ASCII slugs of 1–63 characters, made of letters, digits, and interior
hyphens.

Parse errors are reported with their position, all of them in one run.

## Reloading

`SIGHUP` makes the server re-read its configuration file:

```
systemctl reload am-server
kill -HUP $(pidof am-server)
```

A reload may add, remove, or retarget forwards, and add, remove, or restrict clients. Clients stay
connected and transfers already running are not interrupted, while the next thing a client opens is
checked against the new configuration. A file that fails to parse is reported and the running
configuration stays in place. The server identity is read only at startup.

## Release

Install the `x86_64-unknown-linux-musl` Rust target and a musl linker, then build the same archive
produced by CI:

```
rustup target add x86_64-unknown-linux-musl
ci/build-release
```

The version defaults to the workspace package version. The archive and its `.sha256` checksum are
written to `dist/`. To verify a downloaded release, place both files in the same directory and run:

```
sha256sum --check am-tunnel-<version>-x86_64-unknown-linux-musl.tar.gz.sha256
```

Pushing a tag named either `v<version>` or `<version>` runs this build and attaches both files to a
GitHub Release. The tag version must match the workspace package version.


## Running as a service

`contrib/am-server.service` is a hardened systemd unit for the server:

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

The unit maps `systemctl reload` onto `SIGHUP` and gives active forwards up to 10 seconds to drain
on stop. It runs read-only, so a log file has to go in `/var/log/am-server/`, which the unit
creates.
