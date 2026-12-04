// Package tssp runs one Tailscale node and the listeners bound to it, and
// reports the identity that node joined with.
//
// It is the core of the tssp gateway: a Node owns one tsnet node — its state
// directory, hostname, authorization, tags, and HTTPS decision — plus the HTTP
// or raw TCP listeners published on the tailnet. Nothing above that is here.
// The package does not supervise the application behind a listener, does not
// hold application configuration, and does not proxy: a caller that wants the
// reverse proxy imports github.com/drewlyton/tssp/proxy, and a caller with its
// own routing writes its own http.Handler.
//
// # Lifecycle
//
// A node moves through four calls, in this order:
//
//	node, err := tssp.New(cfg)     // normalize and validate; no I/O
//	err = node.Up(ctx)             // lock, enroll, snapshot
//	err = node.Serve(ctx, handler) // bind, report, block
//	defer node.Close()             // drain, release, no logout
//
// New is pure: it normalizes and validates the Config and derives the node
// directory, and it fails rather than starting anything a later call has to
// unwind. Up creates the node directory, takes the per-node lock, starts tsnet,
// waits for the node to be Running, resolves the HTTPS plan, and snapshots the
// identity the accessors report. Serve then binds the HTTP listener plus every
// configured TCP forward, calls OnServing, and blocks until the caller's
// context ends or a listener fails. Close drains the listeners, releases the
// lock, and closes tsnet without logging out, so a restart with the same
// directory reuses its name and URL.
//
// Up is separate from Serve because a caller may need the DNS name before it
// can start the thing it is going to serve. A supervisor that passes the URL to
// a child process at startup needs Up's snapshot before it has a handler to
// bind, and a caller that reports the name to an operator needs it before the
// listeners exist. Serve deliberately does not enroll, and Up deliberately does
// not bind.
//
// # Invariants
//
// One Node per state directory per machine. The node directory holds
// tailscaled.state, so a second Node on the same directory would race the first
// and corrupt the registration; Up takes an exclusive flock and reports
// ErrLocked instead. flock is held per open file description, so the collision
// is caught whether the second Node is in the same process or another one. Many
// nodes per process are fine as long as each has its own state directory.
//
// Up returns ctx.Err() when its context ends. Cancellation is not a clean stop:
// the node may be half enrolled and is not usable, so reporting nil would send
// the caller into Serve with a node that answers ErrNotUp for a reason it
// cannot see. A cancelled Up is followed by Close like any other.
//
// Serve and ServeTCP are single-shot. The second call on a Node returns
// ErrAlreadyServing, and a bind failure leaves that Node unservable because
// some listeners may already be bound and the node no longer has a single
// "everything is bound" moment to report. A caller that fails to bind closes
// the Node and creates a new one.
//
// Calls on one Node are sequential, not concurrent. Up, Serve, and ServeTCP
// may each be in flight only one at a time, and Close must not overlap any of
// them: cancel the context, wait for Serve to return, and then Close. This is
// the same lifetime a process has, so it costs a CLI nothing, and it removes a
// race the terminal case cannot avoid — tsnet requires that its Close never run
// before or concurrently with its Start, so a Close landing inside Up could
// tear down a backend that is still initializing. The three-line idiom is
//
//	ctx, cancel := context.WithCancel(context.Background())
//	go func() { <-signals; cancel() }()
//	defer node.Close()
//
// The accessors and WhoIs are safe to call from any goroutine while the node
// runs, which is what a request handler needs. After Close they report the
// closed node rather than the last snapshot: empty identity, ErrClosed.
//
// Close is idempotent and safe after a failed Up: it releases whatever Up had
// acquired before returning its error and reports nil for a second call. Call
// it once, deferred, right after New, and every path is covered.
//
// OnLoginURL and OnServing run on the node's own goroutine — the status poll
// that Up drives, the watcher that keeps the login URL current, or the Serve
// call that has just bound. They must not block, because a blocked callback
// stops the node's progress, and they must not call back into the Node to
// change its state, because they run inside the node's own control flow. Report
// what the callback was handed and return.
//
// Config.Ephemeral is false by default: a library node should outlive the host
// process that created it. The CLI and the supervisor contract default the
// other way on purpose — a CLI process is the node, so reaping it after it dies
// is correct there. The three defaults disagree because the three layers
// disagree about who owns the node's lifetime.
//
// # Process state
//
// The package is a guest in the importing program. It never reads the
// environment, never inspects process arguments, never installs a signal
// handler, and never exits the process: the environment, the flags, shutdown,
// and exit status belong to the caller. A test in the package scans it for
// those calls, so the rule survives edits instead of living only here.
//
// # Errors
//
// Failures are sentinel values meant for errors.Is, because the caller decides
// what to do with them and a message is not an interface. ErrConfig,
// ErrHTTPSUnavailable, ErrLocked, and ErrAuthRejected mark conditions a restart
// repeats; ErrNotUp, ErrNoTCPForwards, ErrAlreadyServing, and ErrClosed mark a
// caller using the Node out of order. Every one of them is matchable through
// the wrapping that adds context, and a terminal backend failure after Up is
// returned by Serve or ServeTCP rather than reported somewhere else.
package tssp
