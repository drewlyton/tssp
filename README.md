# tssp

`tssp` exposes a local HTTP address to a Tailscale network as its own node,
using [`tailscale.com/tsnet`](https://pkg.go.dev/tailscale.com/tsnet). It is a
reverse proxy and nothing else: it never starts, supervises, or reconfigures
the application behind it.

```text
browser ──▶ <name>.<tailnet>.ts.net ──▶ tssp (tsnet node) ──▶ 127.0.0.1:<port>

client ──▶ <ip>:5432 on the node ──────▶ tssp ──────────────▶ 127.0.0.1:5432
```

One invocation is one tailnet node. `tssp` binds the tailnet listeners first,
then reports the real address. Until the HTTP service answers, requests receive
`502 Bad Gateway`; that is the readiness signal.

The node is also a Go library. The CLI and the stdin contract are front ends
over `github.com/drewlyton/tssp`, which runs one node and serves whatever
handler the caller gives it. See [Use as a library](#use-as-a-library).

There are two front ends over one core:

- **CLI** (`tssp --serve 3000`) for a person.
- **stdin contract** (no arguments) for a supervisor. It is unchanged, so
  existing supervisors keep working byte for byte.

## Requirements

- A Tailscale tailnet, and a way to authorize a node: an auth key, or a browser
  for interactive login.
- **HTTPS Certificates** enabled on the tailnet (admin console → DNS page) for
  an `https://` URL. Without it, tssp serves plain HTTP on `:80`.
- Tailnet ACL access for the clients that should reach the node, matched against
  the tag it joins with. That tag comes from the auth key, or from `--tag` when
  a login authorizes a tag the user owns; a tagged key is the usual setup.
- Outbound network access to the Tailscale control plane and DERP relays.
- Linux or macOS, amd64 or arm64. No root, no `/dev/net/tun`, no `NET_ADMIN`,
  and no published ports: the node runs on tsnet's userspace network stack.

## Install

### One-line install

```sh
curl -fsSL https://github.com/drewlyton/tssp/releases/latest/download/install.sh | sh
```

Pin a version or choose a directory:

```sh
curl -fsSL https://github.com/drewlyton/tssp/releases/latest/download/install.sh \
  | sh -s -- --version 0.3.2 --dir "$HOME/.local/bin"
```

The script detects the OS and architecture, downloads the matching archive,
verifies it against the release `SHA256SUMS`, and installs to `/usr/local/bin`
when that is writable, otherwise `~/.local/bin`. It needs `curl` (or `wget`),
`tar`, and `sha256sum` or `shasum`. Use `--dir`, `TSSP_INSTALL_DIR`, or
`INSTALL_DIR` to choose another directory, and `--help` for the rest. The
script is [`install.sh`](install.sh) in this repository.

### Release archive (manual)

If you would rather not pipe a script, download and verify the archive
yourself. This detects the platform and version, checks it against the
published `SHA256SUMS`, and installs the binary.

```sh
version=$(curl -fsSLI -o /dev/null -w '%{url_effective}' \
  https://github.com/drewlyton/tssp/releases/latest | sed 's#.*/tag/v##')

os=$(uname -s | tr '[:upper:]' '[:lower:]')
arch=$(uname -m)
case "$arch" in
  x86_64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
esac

base="https://github.com/drewlyton/tssp/releases/download/v${version}"
curl -fsSLO "$base/tssp_${version}_${os}_${arch}.tar.gz"
curl -fsSLO "$base/SHA256SUMS"

# Linux
grep "tssp_${version}_${os}_${arch}.tar.gz$" SHA256SUMS | sha256sum -c -
# macOS uses shasum instead:
# grep "tssp_${version}_${os}_${arch}.tar.gz$" SHA256SUMS | shasum -a 256 -c -

tar xzf "tssp_${version}_${os}_${arch}.tar.gz"
sudo install -m 0755 "tssp_${version}_${os}_${arch}/tssp" /usr/local/bin/tssp
tssp --version
```

Without sudo, install to a directory on `PATH`:

```sh
mkdir -p ~/.local/bin
install -m 0755 "tssp_${version}_${os}_${arch}/tssp" ~/.local/bin/tssp
```

| Platform | Archive |
|---|---|
| Linux x86-64 | `tssp_<version>_linux_amd64.tar.gz` |
| Linux arm64 | `tssp_<version>_linux_arm64.tar.gz` |
| macOS Intel | `tssp_<version>_darwin_amd64.tar.gz` |
| macOS Apple Silicon | `tssp_<version>_darwin_arm64.tar.gz` |

Each archive contains the binary, this README, and the LICENSE. Release
binaries are built with `CGO_ENABLED=0` and `-tags ts_omit_logtail`, so an
embedded node does not upload its logs to Tailscale.

> A Linux binary runs on Linux only. Use the `darwin` archive on macOS.

**macOS Gatekeeper.** A downloaded binary is not notarized. If macOS refuses to
run it, clear the quarantine flag once:

```sh
xattr -d com.apple.quarantine /usr/local/bin/tssp
```

To embed the node in a Go program instead of installing the binary, see
[Use as a library](#use-as-a-library).

### go install

```sh
go install github.com/drewlyton/tssp/cmd/tssp@latest
```

Pinning works too, as long as the tag ships `cmd/`: the v0.3.x tags predate the
package split and have no such package. `go install` cannot pass build tags, so
this build does not include `ts_omit_logtail`; use a release archive when the
node must not upload logs. Requires Go 1.27.4 or newer, and `$(go env GOPATH)/bin`
on `PATH`.

### Build from source

```sh
git clone https://github.com/drewlyton/tssp
cd tssp
CGO_ENABLED=0 go build -trimpath -tags ts_omit_logtail \
  -ldflags="-s -w -X main.version=$(git describe --tags --always)" -o tssp ./cmd/tssp
```

### Upgrade and remove

Replace the binary; node state and the remembered name stay in the state
directory, so the URL survives an upgrade. tssp installs no service and no
files outside its state directory.

```sh
# remove
sudo rm /usr/local/bin/tssp
rm -rf <the state directory you used>
```

The default state directory is `os.UserConfigDir()/tssp`:
`~/.config/tssp` on Linux and `~/Library/Application Support/tssp` on macOS.

### Containers

tssp is a single static binary. In a container it needs no privileges, no
`/dev/net/tun`, and no published ports; it only needs CA certificates so it can
reach the control plane.

Point `--serve` at an address reachable from inside the container, and give it a
writable `--state-dir` on a volume so the node survives a restart. An official
image is not published yet; copy the binary into a base image, or build it in a
multi-stage Dockerfile with the source build above.

## Use as a library

The module root is `package tssp`: one Tailscale node and its listeners, with no
supervision, no application configuration, and no proxy of its own. Put
`github.com/drewlyton/tssp/proxy` in front of an ordinary HTTP backend, or pass
any `http.Handler` you like.

```sh
go get github.com/drewlyton/tssp
```

```go
node, err := tssp.New(tssp.Config{
	StateDir: "/var/lib/tssp",
	Hostname: "preview",
	AuthKey:  os.Getenv("TS_AUTHKEY"),
})
if err != nil {
	log.Fatal(err)
}
defer node.Close()

ctx, cancel := context.WithCancel(context.Background())
defer cancel()

// Up enrolls the node and resolves its name; Serve binds afterwards.
if err := node.Up(ctx); err != nil {
	log.Fatal(err)
}

handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "hello from %s\n", node.DNSName())
})

log.Printf("serving on %s", node.DNSName())
if err := node.Serve(ctx, handler); err != nil {
	log.Fatal(err)
}
```

`Up` is separate from `Serve` so a caller can read the DNS name before binding,
and can hand that name to the thing it is about to serve. `Close` drains the
listeners, releases the node directory, and does not log out, so a restart
reuses the name and URL. `Serve` and `ServeTCP` are single-shot. The rest of the
contract is on [pkg.go.dev](https://pkg.go.dev/github.com/drewlyton/tssp).

Ephemerality defaults differently at each layer, on purpose:

| Layer | Default | Why |
|---|---|---|
| `tssp.Config` | `false` (durable) | A library node should survive its host process restarting. |
| Wire contract (`ephemeral` omitted) | `true` | Unchanged and pinned: existing supervisors keep the behaviour they had. |
| CLI flags | `true` | A CLI process *is* the node, so reaping it after it dies is correct. |

The layers disagree because they disagree about who owns the node's lifetime: an
importing program outlives the node's listeners, while a CLI process ends with
them.

Compatibility notes for an importer:

- The Go version in `go.mod` is a compatibility surface, not a suggestion. An
  import that raises it raises it for everyone downstream.
- `ts_omit_logtail` and `CGO_ENABLED=0` are the importing binary's build
  decision, not the library's.
- One `Node` per state directory per machine. A second one on the same directory
  fails with `ErrLocked` instead of corrupting `tailscaled.state`; many nodes in
  one process are fine when each has its own directory.
- There is no major version tag yet, so `Config` fields and the wire contract can
  still change. Pin a commit or a `v0.x` tag.

## Quick start

```sh
tssp --serve 3000
```

On first run tssp prints a login URL. Open it in a browser and authorize the
node. tssp then prints the URL to share:

```text
ready: https://quiet-lantern-42.tailnet.ts.net
```

Open that from another device on the tailnet. Requests return `502 Bad Gateway`
until the application on port 3000 answers; that is the readiness signal, not an
error. `Ctrl-C` stops the node.

To register without the browser prompt, use an auth key. A key can carry a tag:

```sh
TS_AUTHKEY=tskey-auth-... tssp --serve 3000
# or keep it out of the environment and argv:
tssp --serve 3000 --authkey-file ~/.config/tssp/authkey
```

To request a tag without a key, pass `--tag` and authorize in the browser:

```sh
tssp --serve 3000 --tag tag:dev-preview
```

Control applies a requested tag only when `tagOwners` lets the requester own it.
For a keyed node the requester is the key, so the key must already carry the
tag. **For an interactive login the requester is you**, the user who authorizes
the node, so a tag you own needs no key at all. A tag control refuses is dropped
without failing the registration, and tssp warns when the applied set does not
include what it asked for:

```text
tssp: control did not apply tag:dev-preview; the node joined as an untagged node.
Check tagOwners for this login, and that the auth key carries the tag.
```

The node name is a memorable random one (`quiet-lantern-42`) unless you pass
`--hostname`. It is remembered per app, so restarting keeps the same URL and
certificate.

## CLI

```sh
# expose a local web app on the tailnet
tssp --serve 3000

# name it explicitly; otherwise a memorable random name is chosen
tssp --serve 127.0.0.1:8080 --hostname myapp

# raw TCP: publish Postgres, relayed byte-for-byte
tssp --tcp 5432 --hostname mydb

# both, with a different tailnet port
tssp --serve 3000 --tcp 5433=127.0.0.1:5432
```

`tssp --help` lists every flag. The flags produce exactly the same `Config` the
stdin contract builds, so both front ends share one node implementation.

Running `tssp` with no arguments and a terminal prints this usage instead of
waiting for a config line. The stdin contract is taken whenever stdin is a pipe,
which is how a supervisor drives it.

Without `--hostname`, the node name is a memorable random one
(`quiet-lantern-42`). It is written to `<state-dir>/names/<app>` and reused, so
a restart keeps the same URL and certificate. Changing the listen port is a
different app and gets a new name; changing where a forward points does not.

A tagged node also prints the tags it joined with, so you can confirm what
control applied from this output rather than from another device:

```text
ready: https://pale-pebble-40.tailnet.ts.net
tags:  tag:dev-preview
```

| Flag | Meaning |
|---|---|
| `--serve host:port` | Local HTTP service to publish: a web app, API, or anything speaking HTTP. A bare port means `127.0.0.1:<port>`. |
| `--tcp [port=]host:port` | Publish a raw TCP port, repeatable. A bare port forwards the same port from `127.0.0.1`. |
| `--hostname name` | Node name, i.e. the app name. Defaults to `adjective-noun-NN`, remembered per app so a restart keeps the same URL. |
| `--https auto\|on\|off` | Tailscale HTTPS certificates. |
| `--state-dir path` | Node state; defaults to the per-user config directory. |
| `--ephemeral` | Reap the node when it goes offline. Default `true`. |
| `--tag tag:name` | Request an ACL tag; repeatable. `tag:` is added when omitted. Applied by control only if `tagOwners` allows the requester to own it, so an interactive login can tag a node without a key. |
| `--identity` | Inject `Tailscale-User-*` headers from `WhoIs`. |
| `--authkey-file path` | Read the key from a file, keeping it out of argv. |
| `--control-url url` | Non-default coordination server. |

`TSSP_VERBOSE=1` brings back the per-connection TLS handshake diagnostics tssp
drops by default. A port scanner or a client that gives up mid-handshake
produces them on a healthy node, so they are not a failure signal.

With no auth key, the CLI prints a login URL and waits. With a key it registers
silently. `Ctrl-C` or closing stdin shuts down cleanly.

### Raw TCP forwarding

Each `--tcp` bind is relayed byte-for-byte with no protocol parsing, so any TCP
protocol works: databases, SSH, message queues, game servers. `tssp` does not
terminate TLS on a raw forward and does not inject identity headers there.

- `:80` and `:443` stay reserved for the HTTP listener when `--serve` is set.
  Without `--serve`, they are ordinary TCP ports, which is a useful escape
  hatch: a tailnet whose ACL only grants 80/443 can still reach a raw service.

  ```sh
  # reach Postgres on a tailnet whose ACL only allows :80
  tssp --tcp 80=127.0.0.1:5432 --hostname mydb
  ```

  Any client-side tool then connects to port 80 on the node.
- A target that is not listening drops the connection; the process keeps
  running, because the application is someone else's responsibility.
- Half-close is preserved, so protocols that shut down one direction still
  finish the other.

### One node, one process

A node directory is locked. A second `tssp` pointed at the same hostname and
state directory fails cleanly instead of corrupting `tailscaled.state`.

Deployments that need many services can run one `tssp` per service, each with
its own hostname and state directory. Multiple HTTP services or path routing
are deliberately out of scope; use `tailscale serve` for that.

## Subprocess contract

This is the compatibility surface used by supervisors. `stdout` carries only
newline-delimited JSON. Human-readable diagnostics go to `stderr`.

### Startup: one JSON line on stdin

```json
{
  "state_dir": "/var/lib/tssp",
  "hostname": "preview-abc",
  "auth_key": "tskey-auth-...",
  "control_url": "",
  "https": "auto",
  "qr": true,
  "tcp": [{"listen_port": 5432, "target": "127.0.0.1:5432"}],
  "backend_addr": "127.0.0.1:31544",
  "ephemeral": true,
  "identity": {
    "login_header": "Tailscale-User-Login",
    "name_header": "Tailscale-User-Name",
    "user_id_header": "X-Ebb-Tailscale-User-Id",
    "secret_header": "X-Ebb-Tailscale-Secret",
    "secret": "...",
    "strip_prefixes": ["tailscale-", "x-ebb-tailscale-"],
    "strip_headers": ["x-ebb-actor-id"]
  }
}
```

After that line the supervisor **holds stdin open** for the process lifetime.
Closing stdin, `SIGTERM`, or `SIGINT` requests shutdown.

| Field | Default | Notes |
|---|---|---|
| `state_dir` | required | Node state lives in `<state_dir>/<sanitized-hostname>/tailscaled.state`. |
| `hostname` | `tssp` | Sanitized to a DNS label. Control may suffix a collision. The CLI generates a memorable random name instead. |
| `tags` | none | ACL tags to request, generic and repeatable. `tag:` is added when omitted. Control applies only what `tagOwners` permits the requester to own. |
| `auth_key` | `TS_AUTHKEY`, then `TS_AUTH_KEY`, then interactive login | Optional. Never read from argv. Empty starts interactive authorization. |
| `control_url` | upstream default | For a non-default control plane (for example Headscale). |
| `https` | `auto` | `auto`, `on`, or `off`. See below. |
| `backend_addr` | required unless `tcp` is set | Local HTTP service as `host:port`. Numeric port 1–65535; tssp prepends `http://`. Despite the contract name this is any HTTP service, frontend included. |
| `tcp` | none | Raw TCP forwards: `[{"listen_port": 5432, "target": "127.0.0.1:5432"}]`. |
| `qr` | `false` | Emit a `qr` event with printable lines alongside `login`. Ebb sets this by default. |
| `ephemeral` | `true` | An explicit `false` registers a non-ephemeral node. |
| `identity` | disabled | Optional. Injection is enabled only when `login_header` is set. |

Unknown fields are ignored for forward compatibility. Invalid values are fatal.

### Events: compact NDJSON on stdout

```json
{"event":"login","url":"https://login.tailscale.com/a/..."}
{"event":"qr","url":"https://login.tailscale.com/a/...","lines":["...","..."]}
{"event":"running","url":"https://preview-abc.tailnet.ts.net","dns_name":"preview-abc.tailnet.ts.net","ips":["100.x.y.z"],"tls":true,"tags":["tag:dev-preview"],"key_expiry":"2026-...","tcp":[{"listen":5432,"target":"127.0.0.1:5432"}]}
{"event":"error","message":"..."}
```

- `login` appears when the node needs interactive authorization, and is
  deduplicated by URL. With no `auth_key`, this is the normal first-run path:
  the user opens the URL and authorizes the node. With a key, it is a
  misconfiguration signal (a bad, expired, or rejected key); a working keyed
  deploy never emits it.
- `qr` is emitted with the same URL when `qr` is true. `lines` are half-block QR
  rows with no ANSI escapes, meant to be printed raw by the supervisor.
- `running` is emitted **only after the listeners are bound**, so a supervisor
  never advertises a URL that cannot accept a connection. `url` is the URL to
  hand to the application. `dns_name` has no trailing dot. `key_expiry` is
  omitted for tagged nodes.
- `error` is terminal for this process.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean shutdown. |
| `1` | Retryable: a listener died after binding, or local setup failed transiently. A merely unreachable control server is retried in-process and does not exit by itself. |
| `78` | `EX_CONFIG`: fatal, restarting repeats it. |
| `64` | `EX_USAGE`: a human CLI invocation was wrong. Never used by the contract path. |

`78` is deliberately not `2`, because the Go runtime exits `2` on a panic and a
crash must stay retryable.

### Interactive login

Omit `auth_key` (and leave `TS_AUTHKEY`/`TS_AUTH_KEY` unset) to let tsnet use
interactive authorization. tssp emits `login` with the authorization URL, plus
`qr` when configured, and waits. Once the user authorizes the node, it reaches
`running` and starts proxying. The node state is kept under `state_dir`, so a
restart before the node is reaped reuses the same identity and URL.

An interactive login produces an untagged node unless tags are requested. Pass
`--tag` (or `tags` in the contract) and control applies them if `tagOwners`
allows the authorizing user to own them; that is the way to get a tagged node
without creating an auth key. An untagged node has a key expiry, which
`running.key_expiry` reports; a tagged one does not.

## HTTPS planning

MagicDNS gives the node a name; HTTPS Certificates is a separate opt-in toggle
on the tailnet DNS page. A browser needs a publicly trusted certificate, which
requires that second toggle, so HTTPS cannot ride along with MagicDNS alone.

| `https` | Behavior |
|---|---|
| `auto` (default) | TLS on `:443` when `MagicDNSEnabled` and `CertDomains` are both present; otherwise plain HTTP on `:80` with a one-line warning naming the admin-console toggles. |
| `on` | Require TLS. If unavailable, exit `78` with the same message. |
| `off` | Plain HTTP on `:80`. |

With TLS enabled, `:80` answers with a `308 Permanent Redirect` to the HTTPS
URL, preserving method and body. Certificates are fetched per handshake and
renewed by tsnet. Public device names appear in Certificate Transparency logs;
that is the admin's opt-in decision.

The netmap can report the node as Running a moment before it carries the DNS
toggles. For `https: on`, tssp waits up to 10 seconds for `MagicDNSEnabled` and
`CertDomains` before treating their absence as a fatal configuration error.

## Proxy behavior

The handler uses `httputil.ReverseProxy` with:

- `FlushInterval = -1`, so every upstream write reaches the client (SSE).
- `Rewrite` + `SetURL` + `SetXForwarded`, which discards client-supplied
  `Forwarded`/`X-Forwarded-*` and re-adds `X-Forwarded-For/-Host/-Proto`.
  Behind `ListenTLS`, `X-Forwarded-Proto` is `https`.
- The inbound tailnet `Host` restored on the outbound request, so a service that
  cares sees the name the client used.
- `ReadHeaderTimeout` 10s and `IdleTimeout` 2m. No `WriteTimeout`, so long SSE
  and websocket streams are never cut.
- Websocket upgrades are proxied by the standard library; `Connection` and
  `Upgrade` are restored and the connection is hijacked.
- A failed round trip before response headers returns `502 Bad Gateway`.

## Identity injection

Identity injection is opt-in. When `identity.login_header` is set, tssp:

1. strips client-supplied copies of the four configured identity headers, every
   configured `strip_headers` name, and every header matching a configured
   `strip_prefixes` prefix (all comparisons are case-insensitive);
2. resolves the peer with `LocalClient().WhoIs(r.RemoteAddr)`;
3. injects the configured headers:
   - `login_header` ← `UserProfile.LoginName`
   - `name_header` ← `DisplayName`, when non-empty
   - `user_id_header` ← decimal `UserProfile.ID`, when non-zero
   - `secret_header` ← `secret`, when both are configured.

A peer with no `UserProfile`, a `WhoIs` failure, or a failed lookup is rejected
with `502 Bad Gateway`; the reason is logged to stderr. Some control versions
synthesize a profile for tagged clients (for example `tagged-devices`), and
tssp injects whatever `WhoIs` returns. tssp uses `502` rather than `403` so a
client treats it as a gateway problem to retry, not an authorization decision
to cache.

When `identity` is absent, or has no `login_header`, tssp skips `WhoIs`
entirely and forwards the request unchanged, including any client-supplied
identity headers.

## Node lifecycle

- Auth precedence is `auth_key` from config, then the environment. If the state
  directory already holds an enrolled node, the key is ignored unless
  `TSNET_FORCE_LOGIN=1`.
- Tags are requested, not set. `--tag` / `tags` becomes
  `Hostinfo.RequestTags`, and control applies a tag only when `tagOwners` lets
  the requester own it: the auth key for a keyed node, the authorizing user for
  an interactive login. A refused tag is dropped silently, so tssp compares the
  request against `running.tags` and warns when they disagree. `running` always
  reports what control applied, which is authoritative.
- Tags are fixed at first join for a *keyed* node: the key is what control
  checks. Retagging an existing node means a new state directory, or the
  admin console. A re-login of the same state directory reuses its identity.
- Ephemeral is the default. Control reaps an offline ephemeral node after
  30–60 minutes. A restart with the same state directory and name before then
  reuses the node and URL.
- On shutdown tssp closes listeners and the tsnet server but does **not** log
  out, so a quick restart keeps the name.
- The actual FQDN is always read from `status.Self.DNSName` after the node is up,
  because control may suffix a name collision (`preview`, `preview-4`).

## Example invocation

`tsnet` needs stdin for the duration of the process, so keep the pipe open:

```sh
CGO_ENABLED=0 go build -o tssp ./cmd/tssp

{
  cat <<'JSON'
{
  "state_dir": "/var/lib/tssp",
  "hostname": "preview-abc",
  "auth_key": "tskey-auth-REPLACE_ME",
  "https": "auto",
  "backend_addr": "127.0.0.1:31544",
  "identity": {
    "login_header": "Tailscale-User-Login",
    "name_header": "Tailscale-User-Name",
    "user_id_header": "X-Ebb-Tailscale-User-Id",
    "secret_header": "X-Ebb-Tailscale-Secret",
    "secret": "REPLACE_ME",
    "strip_prefixes": ["tailscale-", "x-ebb-tailscale-"],
    "strip_headers": ["x-ebb-actor-id"]
  }
}
JSON
  sleep infinity
} | ./tssp
```

For interactive login, remove `auth_key` and leave `TS_AUTHKEY`/`TS_AUTH_KEY`
unset. Add `"qr": true` if the supervisor prints a QR. stdout then starts with:

```json
{"event":"login","url":"https://login.tailscale.com/a/..."}
{"event":"qr","url":"https://login.tailscale.com/a/...","lines":["...","..."]}
```

After the user authorizes the node, the normal `running` event follows.

Once the listeners are bound, stdout carries:

```json
{"event":"running","url":"https://preview-abc.tailnet.ts.net","dns_name":"preview-abc.tailnet.ts.net","ips":["100.x.y.z"],"tls":true,"tags":["tag:dev-preview"]}
```

Stop with `SIGTERM` or by closing stdin.

## Tests

```sh
go test ./...
go test -race ./...
go test -tags tailscale -run '^$' ./...   # compile the tagged smoke test
```

Each library package has its tests beside it: config validation and hostname
sanitization in `tssp`, the node lifecycle, listener bind order, `running` only
after both binds, listener-death reporting, raw TCP forwarding (byte relay,
unreachable target, half-close), and the state-directory lock in `tssp`, the
proxy behaviour (identity injection and stripping, SSE flushing, websocket
upgrades, `Host` preservation, `X-Forwarded-Proto` in both TLS and plain modes)
in `tssp/proxy`, and CLI flags, event rendering, and the frozen NDJSON contract
in `cmd/tssp`. The external `tssp_test` package holds the documented-API
assertions and the compiled examples. Proxy tests use loopback `httptest`
servers with an injected fake `WhoIs`; listener tests use in-process loopback
listeners.

The real-tailnet smoke test is behind a build tag because it needs a tagged auth
key and creates an externally visible node. It drives `serve` (plan, bind, emit
`running`), requests through the node, and checks the `:80` redirect when TLS is
available:

```sh
TSSP_TEST_AUTHKEY=tskey-auth-... \
go test -tags tailscale -run TestRealTailnet -v
```

Optional variables: `TSSP_TEST_HOSTNAME`, `TSSP_TEST_HTTPS` (`auto`, `on`,
`off`), and `TSSP_TEST_VERBOSE=1` for tsnet debug logs. On a cold HTTPS node the
first handshake performs the ACME DNS-01 challenge and may be aborted by the
client; the test retries once the certificate is cached.

## Scope

The library becomes one node and serves one handler or one set of TCP forwards;
the CLI is one process over that node.

- No supervision of the target application; it is someone else's process.
- One Node per state directory and per machine.
- One HTTP service and one set of TCP forwards per node.
- HTTP/HTTPS plus raw TCP. No UDP.
- No path routing or multiple HTTP services; use `tailscale serve` for that.
- No logout, no management API, no persisted application config.
- linux and macOS (amd64/arm64). Release binaries are built with
  `CGO_ENABLED=0`.
- No Funnel, so nothing is ever exposed to the public internet.

## License

MIT. See [LICENSE](LICENSE).
