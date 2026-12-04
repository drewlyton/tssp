# Turning tssp into a library

Status: stages 0-3 landed; the package split, the docs, and the external tests
are in the tree. Stage 4 (review) remains.
Consumers: the `tssp` CLI (this repo), `taildeploy` (in-process), `ebb_server`
(subprocess, unchanged wire contract).

## Goal

`tssp` becomes an importable Go module that runs one Tailscale node and serves
whatever the caller gives it. The CLI becomes a wrapper: flags or the stdin
contract in, NDJSON or human lines out. Everything that assumes "one process is
one gateway" — flag globals, environment reads, signal handlers, exit codes,
QR rendering, node-name generation — is CLI policy and stays out of the library.

The NDJSON subprocess contract does not change. It is ebb's compatibility
surface and is pinned by golden tests before any code moves.

## Package layout

```
github.com/drewlyton/tssp             package tssp   — library core
github.com/drewlyton/tssp/proxy       package proxy  — reverse proxy handler
github.com/drewlyton/tssp/cmd/tssp    package main   — CLI: flags, stdin contract, NDJSON, QR
```

`go install` moves to `github.com/drewlyton/tssp/cmd/tssp@latest`. Release
archives and `install.sh` are unaffected (they build `./cmd/tssp`).
`-X main.version` still resolves because the release symbol path for a `main`
package is `main.version`.

## Library interface

```go
type Config struct {
    StateDir   string // required; nodes live in <StateDir>/<hostname>
    Hostname   string // required; sanitized to a DNS label
    AuthKey    string // empty means interactive login
    ControlURL string
    HTTPS      HTTPSMode // HTTPSAuto (zero), HTTPSOn, HTTPSOff
    Tags       []string
    TCP        []TCPForward
    Identity   *IdentityConfig
    Ephemeral  bool // zero value is a durable node
    Verbose    bool
    Logf       func(format string, args ...any)
    OnLoginURL func(url string) // deduplicated by URL; nil disables
    OnServing  func(Running)    // once per Serve/ServeTCP, after every bind
}

func New(cfg Config) (*Node, error) // pure: normalize + validate, no I/O

func (n *Node) Up(ctx context.Context) error                      // lock, enroll, wait Running
func (n *Node) Serve(ctx context.Context, h http.Handler) error    // HTTP listener + TCP forwards
func (n *Node) ServeTCP(ctx context.Context) error                 // TCP forwards only

func (n *Node) StateDir() string
func (n *Node) Hostname() string   // sanitized
func (n *Node) URL() string        // empty for a TCP-only node
func (n *Node) DNSName() string
func (n *Node) IPs() []string
func (n *Node) Tags() []string     // tags control applied
func (n *Node) TagMismatch() []string
func (n *Node) KeyExpiry() time.Time // zero when the node has none
func (n *Node) WhoIs(ctx context.Context, remoteAddr string) (UserIdentity, error)
func (n *Node) Close() error
```

Errors are values, not exit codes: `ErrConfig`, `ErrLocked`,
`ErrHTTPSUnavailable`, `ErrAuthRejected`, `ErrNotUp`, `ErrNoTCPForwards`,
`ErrAlreadyServing`, `ErrClosed`. Every one is `errors.Is`-matchable through
wrapping.

### Why `Up` is separate from `Serve`

taildeploy needs the DNS name *before* it starts the child (devcontrol takes
`--url` at startup). Today tssp couples "node up" to "listeners bound" and only
then reports a URL, which is the right policy for a supervisor the CLI owns, and
the wrong one for a caller that is itself the supervisor. So `Up` does
enrollment, resolves the HTTPS plan, and snapshots identity; `Serve` binds and
reports. The CLI still emits `running` only from `OnServing`, so its contract is
unchanged.

### Why `Serve` binds everything, and `ServeTCP` is the HTTP-less variant

The bound-before-advertised invariant needs a single "all binds succeeded"
moment. Two independent surface methods that may each be called would give no
such moment, so:

- `Serve(ctx, h)` binds the HTTP listener (per the plan `Up` decided) **and**
  every configured TCP forward, then calls `OnServing`, then blocks.
- `ServeTCP(ctx)` binds every configured TCP forward only, then does the same.
  It is the whole surface for a node with no HTTP front door.

Call exactly one. A nil handler is an error (`ErrConfig`), not a request for
TCP-only. `ErrAlreadyServing` covers the second call.

### `proxy.Handler` is a sibling package, not a method on `Node`

```go
package proxy

func Handler(cfg proxy.Config) http.Handler // Config{Target, Identity, WhoIs, Logf}
```

Both the CLI and taildeploy need a reverse proxy; `Node` should not carry one.
The value is the tests: `Host` preservation, `SetXForwarded` instead of trusting
client-supplied `X-Forwarded-*`, `FlushInterval = -1` for SSE, websocket upgrade
passthrough, and identity strip-before-inject. That last one is the reason the
strip/inject ordering lives inside `proxy` as one code path: a caller who
composes it can strip after injecting and hand an app a spoofable login header.

`proxy` takes an explicit identity config and invents no defaults. ebb sends its
own header names over the wire (`X-Ebb-Tailscale-User-Id`, plus `x-ebb-*` strip
rules) and must keep controlling them; the CLI's `--identity` default is the
upstream `Tailscale-User-Id` set.

`proxy` imports `tssp` for `IdentityConfig`; `tssp` never imports `proxy`. The
`WhoIs` function comes from `Node.WhoIs`, which is the only method on `Node` that
exists for the proxy.

### No `Events`, no failure watcher

taildeploy declined an event seam: `Serve` blocking and returning its error *is*
the exit-1 condition ("a listener died after binding"), and its reconciler
restarts the node. ebb reaches the same conclusion from the other side — its
GenServer already restarts a non-78 exit with backoff in a 1-2-4s window, and it
owns the expiry warning and tag verdicts itself.

So the library has two optional callbacks, both of which exist for the CLI's
contract and are safe for another caller to leave nil:

- `OnLoginURL` — a login URL appeared or changed (deduplicated). Drain-immune,
  so it works while `Serve` is blocking.
- `OnServing` — every requested listener is bound.

A terminal backend failure after `Up` is returned by `Serve`/`ServeTCP`.

### Lifecycle

- `New` does no I/O: normalize, validate, derive the node directory.
- `Up` creates the state dir, takes the `flock`, starts tsnet, waits for
  `Running` (logging a once-a-minute "still connecting" warning after 30s),
  resolves the HTTPS plan, and starts the status watcher that re-reports login
  URLs.
- `Serve`/`ServeTCP` require a successful `Up`; otherwise `ErrNotUp`.
- `Close` drains listeners (3s), releases the lock, closes tsnet, and does not
  log out. Idempotent.
- One `Node` per state directory per machine: `flock` is per open file
  description, so two `Node`s (same or different process) collide on
  `ErrLocked` instead of corrupting `tailscaled.state`.

### Ephemeral defaults by layer

| Layer | Default | Why |
|---|---|---|
| `tssp.Config` | `false` (durable) | A library node should survive its host process restarting. |
| Wire contract (`ephemeral` omitted) | `true` | Unchanged; ebb sends explicit `false` and pins it. |
| CLI flags | `true` | A CLI process *is* the node; reaping after it dies is correct. |

This is why the wire struct is separate from `Config` (below): the three
defaults disagree on purpose.

## CLI layer

Everything below moves to `cmd/tssp` and is not part of the library:

- `wireConfig` + `Config` mapping (the wire struct keeps its `json` tags; the
  library `Config` has none). A reflection test asserts every wire field maps to
  a non-zero library field, so a new wire field cannot silently no-op.
- `parseFlags`, `usageText`, `defaultStateDir`, `expandHome`, `readAuthKeyFile`,
  `applyAuthKey` (env precedence), `defaultIdentityConfig`, `tagList`,
  `forwardList`, `normalizeBackendAddr`.
- Node name generation and `stableHostname` (the random-name registry).
- NDJSON emitter, QR rendering, `humanLine`, `TSSP_VERBOSE`, exit codes,
  `signal.NotifyContext`, and the terminal-on-stdin check.
- `backend_addr`, `qr`, and `print_url` are wire/CLI concepts only.

Validation splits three ways: `New` (state dir, hostname, https mode, tags,
duplicate TCP ports, identity header names), the CLI (backend address shape,
"backend or tcp required" so an empty wire config still exits 78, auth-key
resolution), and `Serve` (TCP ports colliding with 80/443, which is only knowable
once a handler is supplied).

Exit-code mapping is by error type, not by call site: `ErrConfig`, `ErrLocked`,
`ErrHTTPSUnavailable`, `ErrAuthRejected` → 78; everything else → 1. `exitUsage`
(64) covers only the no-config-on-a-terminal case; a bad flag is a config error
and exits 78, which is unchanged from before the split.

The library never reads the environment, never inspects `os.Args`, never
installs a signal handler, and never calls `os.Exit`. A test enforces this by
scanning the library packages.

Two wire-path rules stay in the CLI because they are only knowable before a node
exists: "backend_addr or at least one tcp forward is required", and the
reservation of ports 80/443 when an HTTP backend is configured. Both are checked
in `ParseWireConfig`, because `Up` creates the state directory, takes the flock,
and enrolls — a configuration error found in `Serve` has already spent a
single-use auth key. `Serve` re-checks the port collision for a library caller,
which never passes through the wire path.

A config with several independent mistakes may now report a different one first
than the old single `parseConfig` did, because validation is split between the
wire form and `tssp.Normalize`. Single-error messages and every exit status are
unchanged.

## Implementation stages

Each stage is one commit series, green at the end, with all earlier tests still
passing.

0. **Lock the contract.** Golden byte tests for `login`, `qr`, `running` (TLS,
   plain, TCP-only, tagged), `error`, human mode, and the four exit codes. Plus
   the library-purity guard test. No production change.
1. **Reshape in place** (`package main`): `Node`/`New`/`Up`/`Serve`/`ServeTCP`/
   `Close`/accessors/`OnLoginURL`/`OnServing`; move the HTTPS plan, tag verdict,
   and status watcher into `Up`; move the state lock into `Up`; move the proxy
   behind `proxy.Handler`; rewire `main.go` and `cli.go` onto the handle.
   Golden tests must pass untouched.
2. **Split packages**: `tssp`, `tssp/proxy`, `cmd/tssp`; wire struct + mapping;
   CI, release workflow, and README install paths updated.
3. **Tighten**: `doc.go`, `example_test.go` mirroring taildeploy (`New` → `Up` →
   `DNSName()` → `Serve`), error taxonomy finalised, README "use as a library",
   compatibility note.
4. **Review**: independent pass over the whole branch.

### Stage 2 notes: where the implementation deviated

The split landed as described above: `tssp` (module root), `tssp/proxy`, and
`cmd/tssp`, with `contract_test.go` moved unchanged and the purity guard now
walking the two library directories. Three identifiers had to be exported that
the "Library interface" listing above did not name. Each one is a value the CLI
cannot recompute without duplicating library rules, and a duplicate would drift:

- `Normalize(Config) (Config, error)` — `New` calls it. The CLI logs the
  sanitized hostname, validates `--tcp` collisions early, and hands the resolved
  `IdentityConfig` to `proxy.Handler`; all three need the same canonical form
  the library would have used internally.
- `ValidateTCPForwards([]TCPForward, bool) error` — `Serve` keeps the 80/443
  reservation check, and the CLI reports the same collision before it creates a
  node rather than after enrollment.
- `RunningFromStatus(*ipnstate.Status, bool, []TCPForward) (Running, error)` —
  exported at first, then reverted to the unexported `runningFromStatus`: the
  CLI renders from the `OnServing` snapshot rather than from a status view, so
  nothing outside the package called it, and the listing above never named it.
  The snapshot is taken once, in `Up`; the CLI's `runningEventFor` is the wire
  rendering of the `Running` value it is handed.

`realtailnet_test.go` stays in `package tssp` rather than `tssp_test`, because
the planned surface has no dialer and the test's round trip has to reach the
node's userspace netstack (`node.server.Dial`); a `tssp_test` version would need
an exported `Dial`, which this plan does not list. If a dialer is added in a
later stage, the test should move to the external test package.

### Stage 3 notes: where the implementation deviated

`docs` work found one stale statement, fixed here rather than in code: the
Stage 2 notes listed `RunningFromStatus` as exported, and `cc7f1c1` had already
kept it unexported, because the CLI renders the `OnServing` snapshot and never
needs the status-to-`Running` conversion. The note above now says so.

Two README statements were invalidated by the split and are corrected there:
"Scope" claimed one node per process (the library allows one per state
directory, many per process) and a `CGO_ENABLED=0` package requirement (it is
the shipping binary's build decision), and the `go install` pin named v0.3.2,
a tag that predates `cmd/` and therefore has no installable command.

Nothing was missing from the error taxonomy: the eight sentinels in this plan
are the eight the package exports. `api_test.go` keeps that true with a table
over all of them plus a source scan, so a ninth cannot be added without a
wrapping assertion.

## Follow-ups outside this repo

- **ebb** ([ebbjs/ebbjs#1035](https://github.com/ebbjs/ebbjs/issues/1035)):
  `scripts/build-tssp.sh` installs `github.com/drewlyton/tssp@v0.1.0` and must
  switch to `.../cmd/tssp@<the first release that ships cmd/>`; the version
  literal appears in three places (the script default, its usage example, and
  `ebb_server/Dockerfile`) and must move in one commit.

  The bump also surfaces two pre-existing problems, neither caused by this
  change. First, ebb pins **v0.1.0**, which predates `c6c66ee`: against v0.1.0
  the smoke test's `control server unreachable or node not authorized` grep
  matches with a 5s grace, but `v0.3.3` and later emit `still connecting to the
  Tailscale control plane (backend state: %s); retrying` after 30s. The smoke
  test sleeps 15s and its control URL is a dead port, so neither alternative can
  match — the check breaks on the bump, not today. Second, `node.ex` restarts
  every exit status except 78, so a clean stdin-close exit 0 is classified as a
  retry; that is unreachable through current code because the only `stop_child`
  call queues its `:exit_status` behind `terminate/2`, so the issue frames it as
  an observation rather than a bug.
- **taildeploy**: adopt `New`/`Up`/`Serve` and drop its loopback-hop proxy.

## Stage 4 notes: the concurrency contract

`Close` is documented as not overlapping `Up`/`Serve`/`ServeTCP`. That is a
deliberate narrowing rather than a limitation discovered late.

The first attempt at making `Close` concurrent-safe published the tsnet server
before `Start` returned, so a `Close` landing inside `Up` called tsnet's
`Close` mid-`Start` — which tsnet forbids. It produced 14–19 data races per run
and an occasional panic inside the importing process. Guarding every overlap
(a lifecycle mutex, shutdown refusals in `httpServers` and `tcpRelay`, a
close-during-bind path) cost ~125 lines and still left the invariant "no
listener is bound after teardown" true only by construction.

No consumer needs the overlap: ebb is a subprocess, and taildeploy is a
reconciler that tears the process down. A caller that cancels its context and
waits for `Serve` to return gets the same shutdown with none of the guards. So
the race is removed by removing the requirement, and `doc.go` states the rule
plus the three-line idiom that satisfies it.

What remains from that work are the four bugs that are independent of
concurrency, each pinned by a test in `lifecycle_test.go`: a failed `Up`
released its `flock`, `tcpRelay.shutdown` panicked when reached twice, a partial
bind left earlier listeners accepting traffic, and `httpServers.shutdown` never
closed a listener socket at all. The server is also published only after
`Start` returns, so ignoring the documented rule cannot reach a half-started
backend.
