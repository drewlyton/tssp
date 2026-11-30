# tssp

`tssp` exposes a local HTTP address to a Tailscale network as its own node,
using [`tailscale.com/tsnet`](https://pkg.go.dev/tailscale.com/tsnet). It is a
reverse proxy and nothing else: it never starts, supervises, or reconfigures
the application behind it.

```text
browser ──▶ <name>.<tailnet>.ts.net ──▶ tssp (tsnet node) ──▶ 127.0.0.1:<port>
```

One invocation is one tailnet node. `tssp` binds the tailnet listeners first,
then reports the real `*.ts.net` URL on stdout. Until the local application
answers, requests receive `502 Bad Gateway`; that is the readiness signal.

## Build

```sh
CGO_ENABLED=0 go build -trimpath -o tssp .
```

Targets `linux/amd64`. No flags, subcommands, config files, or management API.

## Install

```sh
go install github.com/drewlyton/tssp@latest
```

Or download a static `linux/amd64`/`linux/arm64` archive and its checksum from
the [releases page](https://github.com/drewlyton/tssp/releases). Release
binaries are built with `CGO_ENABLED=0` and `-tags ts_omit_logtail`, so an
embedded node does not upload its logs to Tailscale.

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
  "tags": ["tag:dev-preview"],
  "https": "auto",
  "qr": true,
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
| `hostname` | `tssp` | Sanitized to a DNS label. Control may suffix a collision. |
| `auth_key` | `TS_AUTHKEY`, then `TS_AUTH_KEY`, then interactive login | Optional. Never read from argv. Empty starts interactive authorization. |
| `control_url` | upstream default | For a non-default control plane (for example Headscale). |
| `tags` | none | Generic, repeatable. The key must be allowed to advertise them. |
| `https` | `auto` | `auto`, `on`, or `off`. See below. |
| `backend_addr` | required | `host:port` only, numeric port 1–65535; tssp prepends `http://`. |
| `qr` | `false` | Emit a `qr` event with printable lines alongside `login`. Ebb sets this by default. |
| `ephemeral` | `true` | An explicit `false` registers a non-ephemeral node. |
| `identity` | disabled | Optional. Injection is enabled only when `login_header` is set. |

Unknown fields are ignored for forward compatibility. Invalid values are fatal.

### Events: compact NDJSON on stdout

```json
{"event":"login","url":"https://login.tailscale.com/a/..."}
{"event":"qr","url":"https://login.tailscale.com/a/...","lines":["...","..."]}
{"event":"running","url":"https://preview-abc.tailnet.ts.net","dns_name":"preview-abc.tailnet.ts.net","ips":["100.x.y.z"],"tls":true,"tags":["tag:dev-preview"],"key_expiry":"2026-..."}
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

`78` is deliberately not `2`, because the Go runtime exits `2` on a panic and a
crash must stay retryable.

### Interactive login

Omit `auth_key` (and leave `TS_AUTHKEY`/`TS_AUTH_KEY` unset) to let tsnet use
interactive authorization. tssp emits `login` with the authorization URL, plus
`qr` when configured, and waits. Once the user authorizes the node, it reaches
`running` and starts proxying. The node state is kept under `state_dir`, so a
restart before the node is reaped reuses the same identity and URL.

Tags are fixed when a node first joins. An interactive login normally produces
an untagged node; use a tagged auth key when the node must carry a tag. An
untagged node also has a key expiry, which `running.key_expiry` reports.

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
- The inbound tailnet `Host` restored on the outbound request, so a backend that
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
- Tags are advertised from config. Control may accept or reject them; the key
  must carry exactly those tags or own them. Interactive login normally
  produces an untagged node, and tags are fixed at first login.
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
CGO_ENABLED=0 go build -o tssp .

{
  cat <<'JSON'
{
  "state_dir": "/var/lib/tssp",
  "hostname": "preview-abc",
  "auth_key": "tskey-auth-REPLACE_ME",
  "tags": ["tag:dev-preview"],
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
```

The hermetic suite covers config parsing and validation, hostname
sanitization, HTTPS planning, login/QR event deduplication, identity injection
and stripping, SSE flushing, websocket upgrades, `Host` preservation,
`X-Forwarded-Proto` in both TLS and plain modes, listener bind order, `running`
only after both binds, and listener-death reporting. Proxy tests use loopback
`httptest` backends with an injected fake `WhoIs`; listener tests use in-process
loopback listeners.

The real-tailnet smoke test is behind a build tag because it needs a tagged auth
key and creates an externally visible node. It drives `serve` (plan, bind, emit
`running`), requests through the node, and checks the `:80` redirect when TLS is
available:

```sh
TSSP_TEST_AUTHKEY=tskey-auth-... \
TSSP_TEST_TAGS=tag:dev-preview \
go test -tags tailscale -run TestRealTailnet -v
```

Optional variables: `TSSP_TEST_HOSTNAME`, `TSSP_TEST_HTTPS` (`auto`, `on`,
`off`), and `TSSP_TEST_VERBOSE=1` for tsnet debug logs. On a cold HTTPS node the
first handshake performs the ACME DNS-01 challenge and may be aborted by the
client; the test retries once the certificate is cached.

## Scope

- Proxy only; the target application is someone else's process.
- One node per process.
- HTTP/HTTPS only. Raw TCP forwarding is future work.
- No logout, no management API, no persisted application config.
- `linux/amd64`, `CGO_ENABLED=0`.

## License

MIT. See [LICENSE](LICENSE).
