package tssp

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

const (
	statusPollInterval = time.Second

	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 2 * time.Minute

	// Below the usual supervisor drain deadline, so a gateway that is
	// draining by itself finishes before the supervisor escalates.
	shutdownTimeout = 3 * time.Second

	// A node that cannot reach control has no auth URL and never reaches
	// Running, so one diagnosable line beats tsnet's per-retry debug output.
	//
	// The grace is generous on purpose: a cold first registration spends time
	// fetching a netmap that can hold hundreds of peers, and 5s made a healthy
	// keyed start print a warning that reads exactly like a rejected key.
	controlWarningGrace    = 30 * time.Second
	controlWarningInterval = 60 * time.Second

	// The netmap can reach Running before it carries the DNS/HTTPS toggles,
	// so `https: on` waits briefly for them instead of declaring a one-off
	// stale snapshot a permanent configuration error.
	httpsOnGrace = 10 * time.Second

	listenAddrHTTP  = ":80"
	listenAddrHTTPS = ":443"
)

type logger = func(format string, args ...any)

var (
	// ErrNotUp means Serve ran before Up succeeded.
	ErrNotUp = errors.New("node is not up; call Up first")

	// ErrNoTCPForwards means ServeTCP had nothing to bind. It is a caller
	// mistake, not a node failure.
	ErrNoTCPForwards = errors.New("no TCP forwards configured")

	// ErrAlreadyServing is returned by a second Serve or ServeTCP call on the
	// same Node; close it and create a new one to serve again.
	ErrAlreadyServing = errors.New("node is already serving")

	// ErrClosed means the node has been closed and cannot be used again.
	ErrClosed = errors.New("node is closed")

	// ErrAuthRejected marks a terminal control failure: a rejected or expired
	// key, or a policy that forbids the node. Retrying repeats it.
	ErrAuthRejected = errors.New("auth rejected")

	errNoUserProfile = errors.New("tailscale peer has no user profile")
)

// Running is the node identity and listen surface, snapshotted once the node
// is Running. It carries what a caller needs to advertise the node without
// holding a tailscale status view.
type Running struct {
	// URL is the HTTP URL to advertise, empty for a TCP-only node.
	URL string

	// DNSName is the joined name without its trailing dot. It is empty only
	// when the tailnet gives the node no MagicDNS name.
	DNSName string

	// IPs are the node's tailnet addresses, in status order. Use one of these
	// to reach a node that has no DNS name.
	IPs []string

	// TLS reports whether the HTTP listener serves HTTPS.
	TLS bool

	// Tags are the tags control applied, which can differ from Config.Tags.
	Tags []string

	// KeyExpiry is when the node's key expires, in UTC. It is zero for a
	// tagged node, which has no expiry.
	KeyExpiry time.Time

	// TCP is the forwards this node publishes.
	TCP []TCPForward
}

// UserIdentity is the tailnet peer behind a request, reduced to the fields a
// backend needs. It is the only identity value that crosses the proxy seam.
type UserIdentity struct {
	// LoginName is the peer's tailnet login, for example an email address.
	LoginName string

	// DisplayName is the profile name, which the peer may not have set.
	DisplayName string

	// UserID is the numeric tailnet user id, zero when control supplied none.
	UserID int64
}

// Node is one Tailscale node and the listeners bound to it. Create it with
// New, bring it up with Up, then call exactly one of Serve or ServeTCP.
type Node struct {
	cfg  Config
	logf logger

	// Set by Up and read by the accessors and Serve.
	server       *tsnet.Server
	client       *local.Client
	listen       tailnetListener
	lock         *stateLock
	running      Running
	plan         listenerPlan
	tagsMismatch []string
	servers      *httpServers
	relay        *tcpRelay

	// The watcher owns connectErr once Up returns. A terminal error after the
	// node is up is recorded for Serve to return.
	watchCancel   context.CancelFunc
	watchDone     chan struct{}
	connectErr    chan error
	backendErr    error
	backendFailed chan struct{}
	loginURLs     map[string]struct{}

	mu     sync.Mutex
	up     bool
	served bool
	closed bool
	done   chan struct{}
}

// New normalizes and validates a Config without touching the disk, the
// network, or the environment. No node directory is created here; Up does
// that after validation has passed.
func New(cfg Config) (*Node, error) {
	normalized, err := Normalize(cfg)
	if err != nil {
		return nil, err
	}

	logf := normalized.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}

	return &Node{
		cfg:           normalized,
		logf:          logf,
		done:          make(chan struct{}),
		backendFailed: make(chan struct{}),
		loginURLs:     make(map[string]struct{}),
	}, nil
}

func newTailscaleServer(cfg Config, logf logger) *tsnet.Server {
	server := &tsnet.Server{
		Dir:        nodeDir(cfg),
		Hostname:   cfg.Hostname,
		AuthKey:    cfg.AuthKey,
		ControlURL: cfg.ControlURL,
		// A requested tag reaches control as Hostinfo.RequestTags. Control
		// applies it only if tagOwners lets the requester own it: the auth
		// key's tag for a keyed node, the authorizing user for an interactive
		// login. A refusal is silent, so warnUnappliedTags reports it once the
		// netmap says what was actually applied.
		AdvertiseTags: cfg.Tags,
		Ephemeral:     cfg.Ephemeral,
		// UserLogf carries the interactive auth URL and status updates. Logf
		// is tsnet's verbose backend debug and would drown the supervisor log.
		UserLogf: logf,
	}
	return server
}

// Up creates the state directory, takes the per-node lock, starts tsnet, waits
// for the node to reach Running, resolves the HTTPS plan, and snapshots the
// identity the accessors report. It returns once the node is usable; Serve
// binds afterwards so a caller can read the DNS name before advertising it.
//
// If ctx ends first, Up returns ctx.Err(): the node is not usable, and a caller
// that treated that as success would only find out later from Serve. Call Close
// afterwards either way.
func (n *Node) Up(ctx context.Context) error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return ErrClosed
	}
	if n.up {
		n.mu.Unlock()
		return nil
	}
	n.mu.Unlock()

	lock, err := acquireStateLock(nodeDir(n.cfg))
	if err != nil {
		if errors.Is(err, ErrLocked) {
			return err
		}
		// A state directory that cannot be created is an environment problem
		// a restart repeats, so it keeps the configuration exit status.
		return classify(ErrConfig, err)
	}

	// Everything Up acquires past this point is unwound by the defer until Up
	// succeeds. A failed Up that kept the lock would make the caller's next
	// attempt report ErrLocked, which names the wrong problem, and the lock
	// outlives the process that leaked it.
	started := false
	defer func() {
		if started {
			return
		}
		n.teardown()
	}()

	n.mu.Lock()
	n.lock = lock
	n.mu.Unlock()

	// tsnet requires that its Close never runs before or concurrently with its
	// Start, so the server becomes closable only once Start has returned. That
	// is why Close is documented as not overlapping Up: an overlap here would
	// hand teardown a backend that is still initializing.
	server := newTailscaleServer(n.cfg, n.logf)
	if err := server.Start(); err != nil {
		// A start failure is local setup: an unusable state directory, a
		// missing log policy, or a backend initialization failure. Restarting
		// repeats most of these until the environment is fixed, so report a
		// configuration error instead of hot-looping.
		return classify(ErrConfig, fmt.Errorf("start tsnet: %w", err))
	}
	n.mu.Lock()
	n.server = server
	n.mu.Unlock()

	client, err := server.LocalClient()
	if err != nil {
		return fmt.Errorf("tsnet local client: %w", err)
	}

	connectErr := make(chan error, 1)
	n.mu.Lock()
	closed := n.done
	n.client = client
	n.listen = server
	n.servers = &httpServers{
		logf:    n.logf,
		verbose: n.cfg.Verbose,
		errs:    make(chan error, 1),
	}
	n.relay = newTCPRelay(n.logf)
	n.connectErr = connectErr
	n.mu.Unlock()

	// The enrol loop is cancelled by whichever comes first, the caller's
	// context or Close, so a closed node stops polling immediately.
	upCtx, upCancel := context.WithCancel(ctx)
	defer upCancel()
	go func() {
		select {
		case <-closed:
			upCancel()
		case <-upCtx.Done():
		}
	}()

	// Up blocks until the node is authorized; a terminal backend error is only
	// visible here, so the status poll alone is not enough. The goroutine
	// writes to its own channel and never through the Node, so it cannot race
	// a Close that has already cleared the field.
	go func() {
		_, err := server.Up(upCtx)
		connectErr <- err
	}()

	startedAt := time.Now()
	lastState := ""
	var lastWarn time.Time
	var httpsUnavailableSince time.Time
	poll := time.NewTimer(0)
	defer poll.Stop()

	for {
		select {
		case <-ctx.Done():
			// Not a clean stop: the node never became usable, and a caller that
			// treated nil as success would go on to fail in Serve with ErrNotUp
			// for a reason it cannot see.
			return ctx.Err()

		case <-closed:
			// Close is the caller saying it is done with this node, so an Up
			// still enrolling has to stop instead of polling forever.
			return ErrClosed

		case err := <-connectErr:
			if upCtx.Err() != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return ErrClosed
			}
			if err != nil && ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				// Up only returns once the backend gives up: a rejected or
				// expired auth key, a control server that refuses the node, or
				// a tailnet policy that forbids it. None of those fix
				// themselves, so stop rather than restart-loop.
				return connectError(n.cfg, err)
			}

		case <-poll.C:
			poll.Reset(statusPollInterval)

			status, err := client.StatusWithoutPeers(upCtx)
			if err != nil {
				if ctx.Err() != nil {
					// The poll failed because the caller gave up, not because the
					// node is ready: report the reason Up did not finish.
					return ctx.Err()
				}
				if errors.Is(err, context.Canceled) || upCtx.Err() != nil {
					return ErrClosed
				}
				n.logf("tssp: status: %v", err)
				continue
			}

			n.publishAuthURL(status.AuthURL)

			if msg, warn := controlWarning(status, startedAt, lastState, lastWarn, time.Now()); warn {
				n.logf("%s", msg)
				lastState = status.BackendState
				lastWarn = time.Now()
			}

			if status.BackendState != ipn.Running.String() {
				continue
			}

			// Report a refusal before deciding anything else, so it reaches the
			// operator alongside the URL rather than after they have shared it.
			missing := unappliedTags(n.cfg.Tags, status)
			n.mu.Lock()
			n.tagsMismatch = missing
			n.mu.Unlock()
			if msg := tagMismatchWarning(missing, status); msg != "" {
				n.logf("%s", msg)
			}

			// A missing HTTPS toggle can be a netmap snapshot that is still
			// catching up. Keep polling for a short grace period before
			// treating `https: on` as an unfixable configuration error.
			plan, err := planHTTPS(n.cfg.HTTPS, status)
			if err != nil {
				if errors.Is(err, ErrHTTPSUnavailable) {
					if httpsUnavailableSince.IsZero() {
						httpsUnavailableSince = time.Now()
						n.logf("tssp: %v; waiting up to %s for the netmap", err, httpsOnGrace)
					}
					if time.Since(httpsUnavailableSince) < httpsOnGrace {
						continue
					}
				}
				return err
			}

			running, err := runningFromStatus(status, plan.TLS, n.cfg.TCP)
			if err != nil {
				return err
			}
			if plan.Warning != "" {
				n.logf("%s", plan.Warning)
			}

			n.mu.Lock()
			n.plan = plan
			n.running = running
			n.up = true
			n.mu.Unlock()
			started = true
			n.startWatcher()
			return nil
		}
	}
}

func (n *Node) startWatcher() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	n.mu.Lock()
	// Close may already have run while Up was still enrolling. Starting a
	// watcher now would leak a goroutine and a status poll for the life of the
	// importing process, so the watcher is only started for a node that is
	// still open, and it is registered before it runs.
	if n.closed {
		n.mu.Unlock()
		cancel()
		close(done)
		return
	}
	n.watchCancel = cancel
	n.watchDone = done
	n.mu.Unlock()

	go n.watch(ctx, done)
}

// watch keeps the login URL current and turns a terminal backend error after
// Up into one Serve can return. It outlives Up's context on purpose: Up may be
// called with a short setup context, while the node keeps running.
func (n *Node) watch(ctx context.Context, done chan struct{}) {
	defer close(done)

	ticker := time.NewTicker(statusPollInterval)
	defer ticker.Stop()

	n.mu.Lock()
	connectErr := n.connectErr
	client := n.client
	n.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			return

		case err, ok := <-connectErr:
			connectErr = nil
			if !ok || err == nil || ctx.Err() != nil || errors.Is(err, context.Canceled) {
				continue
			}
			n.failBackend(connectError(n.cfg, err))
			return

		case <-ticker.C:
			status, err := client.StatusWithoutPeers(ctx)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, context.Canceled) {
					return
				}
				n.logf("tssp: status: %v", err)
				continue
			}
			n.publishAuthURL(status.AuthURL)
		}
	}
}

// failBackend records a terminal backend error and wakes anything waiting in
// wait. It closes backendFailed exactly once, because Up and the watcher can
// each be the one to observe the failure.
func (n *Node) failBackend(err error) {
	n.mu.Lock()
	if n.backendErr != nil {
		n.mu.Unlock()
		return
	}
	n.backendErr = err
	close(n.backendFailed)
	n.mu.Unlock()
}

// publishAuthURL deduplicates at the node, so a callback sees one call per
// distinct URL even though control re-reports it while a login is pending.
func (n *Node) publishAuthURL(url string) {
	if url == "" {
		return
	}

	n.mu.Lock()
	if n.loginURLs == nil {
		n.loginURLs = make(map[string]struct{})
	}
	if _, seen := n.loginURLs[url]; seen {
		n.mu.Unlock()
		return
	}
	n.loginURLs[url] = struct{}{}
	onLoginURL := n.cfg.OnLoginURL
	n.mu.Unlock()

	if onLoginURL != nil {
		onLoginURL(url)
	}
}

// Serve binds the HTTP listener described by the plan Up resolved, plus every
// configured TCP forward, then reports Running and blocks. A nil handler is a
// configuration error rather than a request for ServeTCP.
//
// Serve is single-shot: a second call returns ErrAlreadyServing. A bind failure
// leaves the node unservable, because listeners may already be bound and there
// is no longer a single moment at which everything is bound, so the caller
// closes this Node and creates a new one.
func (n *Node) Serve(ctx context.Context, handler http.Handler) error {
	if handler == nil {
		return fmt.Errorf("%w: a nil handler requests no HTTP listener; use ServeTCP", ErrConfig)
	}
	if err := n.requireUp(); err != nil {
		return err
	}
	// The HTTP listener owns 80 and 443. Up deliberately does not check this:
	// a TCP-only node may publish them, and only Serve knows a handler exists.
	if err := ValidateTCPForwards(n.cfg.TCP, true); err != nil {
		return err
	}
	if err := n.beginServing(); err != nil {
		return err
	}
	if err := n.bindHTTP(n.listenSeam(), handler); err != nil {
		return err
	}
	return n.wait(ctx)
}

// ServeTCP is the HTTP-less variant. It binds every configured forward and
// blocks, and is the whole surface for a node with no HTTP front door. It is
// single-shot in the same way as Serve.
func (n *Node) ServeTCP(ctx context.Context) error {
	if len(n.cfg.TCP) == 0 {
		return ErrNoTCPForwards
	}
	if err := n.requireUp(); err != nil {
		return err
	}
	if err := n.beginServing(); err != nil {
		return err
	}
	if err := n.bindTCP(n.listenSeam()); err != nil {
		return err
	}
	return n.wait(ctx)
}

// listenSeam returns the tailnet listener Up created, for a caller that has
// already passed requireUp. It is read under the mutex because a concurrent
// Close clears it.
func (n *Node) listenSeam() tailnetListener {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.listen
}

func (n *Node) requireUp() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return ErrClosed
	}
	if !n.up {
		return ErrNotUp
	}
	return nil
}

func (n *Node) beginServing() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.served {
		return ErrAlreadyServing
	}
	n.served = true
	return nil
}

// bindHTTP binds every listener in the plan before reporting, so a caller
// never advertises a URL or port that cannot accept a connection.
func (n *Node) bindHTTP(tn tailnetListener, handler http.Handler) error {
	if tn == nil {
		return ErrClosed
	}

	n.mu.Lock()
	plan, servers, relay := n.plan, n.servers, n.relay
	n.mu.Unlock()

	if servers == nil || relay == nil {
		return ErrClosed
	}

	if plan.TLS {
		tlsListener, err := tn.ListenTLS("tcp", listenAddrHTTPS)
		if err != nil {
			return fmt.Errorf("listen tls: %w", err)
		}
		servers.start(tlsListener, handler)

		redirectListener, err := tn.Listen("tcp", listenAddrHTTP)
		if err != nil {
			// The TLS listener is already accepting; leaving it up would serve
			// https for a node the caller was told failed, so the partial bind
			// is closed before the error is reported.
			servers.shutdown()
			return fmt.Errorf("listen redirect: %w", err)
		}
		servers.start(redirectListener, redirectHandler(n.URL()))
	} else {
		listener, err := tn.Listen("tcp", listenAddrHTTP)
		if err != nil {
			return fmt.Errorf("listen: %w", err)
		}
		servers.start(listener, handler)
	}

	if err := relay.serve(tn, n.cfg.TCP); err != nil {
		// Same reasoning as above: a forward that failed to bind must not
		// leave the HTTP listeners up for a node reported as failed.
		servers.shutdown()
		return err
	}
	n.reportServing()
	return nil
}

func (n *Node) bindTCP(tn tailnetListener) error {
	if tn == nil {
		return ErrClosed
	}

	n.mu.Lock()
	relay := n.relay
	n.mu.Unlock()

	if relay == nil {
		return ErrClosed
	}

	if err := relay.serve(tn, n.cfg.TCP); err != nil {
		return err
	}
	n.reportServing()
	return nil
}

func (n *Node) reportServing() {
	if n.cfg.OnServing != nil {
		n.cfg.OnServing(n.snapshot())
	}
}

// wait blocks until the caller's context ends or a bound listener fails. A
// clean shutdown returns nil; a listener that dies after binding is the
// error a supervisor retries.
func (n *Node) wait(ctx context.Context) error {
	n.mu.Lock()
	servers, relay, backendFailed, done := n.servers, n.relay, n.backendFailed, n.done
	n.mu.Unlock()

	if servers == nil || relay == nil {
		// Only Close clears these, so reaching here means the caller asked the
		// node to stop, which is a clean exit rather than a missing Up.
		return nil
	}

	select {
	case <-ctx.Done():
		return nil
	case <-done:
		return nil
	case err := <-servers.errs:
		return err
	case err := <-relay.errs:
		return err
	case <-backendFailed:
		n.mu.Lock()
		err := n.backendErr
		n.mu.Unlock()
		return err
	}
}

// Close drains listeners, releases the state lock, and closes tsnet without
// logging out, so a quick restart with the same directory reuses its name and
// URL. It is idempotent and safe after a failed Up.
func (n *Node) Close() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil
	}
	n.closed = true
	// A Node built by a helper may have no done channel; closing a nil channel
	// panics, and Close is the one call a caller is told to always make.
	if n.done != nil {
		close(n.done)
	}
	n.mu.Unlock()

	n.teardown()
	return nil
}

// teardown releases everything a node may be holding. Close calls it, and so
// does a failed Up, so both paths release the same things and an overlapping
// pair releases them once: every step is either idempotent or takes the field
// under the mutex before acting on it.
func (n *Node) teardown() {
	n.mu.Lock()
	watchCancel, watchDone := n.watchCancel, n.watchDone
	servers, relay := n.servers, n.relay
	lock, server := n.lock, n.server
	n.watchCancel, n.watchDone = nil, nil
	n.servers, n.relay = nil, nil
	n.lock, n.server = nil, nil
	// The client, the listener seam, and the snapshot go with the server.
	// Leaving the client behind makes WhoIs return a raw tsnet error that a
	// caller cannot classify, and leaving the snapshot behind makes URL and
	// DNSName describe a node that is gone.
	n.client, n.listen = nil, nil
	n.running = Running{}
	n.mu.Unlock()

	// The watcher stops before the server it polls, so it cannot observe a
	// closed client. A node closed while Up was still enrolling never had one.
	if watchCancel != nil {
		watchCancel()
	}
	if watchDone != nil {
		<-watchDone
	}
	if servers != nil {
		servers.shutdown()
	}
	if relay != nil {
		relay.shutdown(shutdownTimeout)
	}
	if lock != nil {
		lock.release()
	}
	if server != nil {
		// No logout: closing the listeners and the server lets an ephemeral
		// node be reaped by control while a quick restart with the same
		// directory reuses the name and URL.
		server.Close()
	}
}

// WhoIs resolves the tailnet peer behind remoteAddr. It is the only Node
// method the proxy needs.
func (n *Node) WhoIs(ctx context.Context, remoteAddr string) (UserIdentity, error) {
	n.mu.Lock()
	client, closed := n.client, n.closed
	n.mu.Unlock()
	if client == nil {
		if closed {
			return UserIdentity{}, ErrClosed
		}
		return UserIdentity{}, ErrNotUp
	}
	response, err := client.WhoIs(ctx, remoteAddr)
	if err != nil {
		return UserIdentity{}, err
	}
	if response == nil || response.UserProfile == nil || response.UserProfile.LoginName == "" {
		return UserIdentity{}, errNoUserProfile
	}
	profile := response.UserProfile
	return UserIdentity{
		LoginName:   profile.LoginName,
		DisplayName: profile.DisplayName,
		UserID:      int64(profile.ID),
	}, nil
}

// StateDir is the base directory the node was configured with. The node's own
// files live in <StateDir>/<Hostname>.
func (n *Node) StateDir() string { return n.cfg.StateDir }

// Hostname is the sanitized name requested at New, which is not necessarily the
// name the node joined with: control may suffix a collision. DNSName has the
// authoritative value once Up has returned.
func (n *Node) Hostname() string { return n.cfg.Hostname }

// URL is the advertised HTTP URL, empty for a TCP-only node and before Up.
func (n *Node) URL() string { return n.snapshot().URL }

// DNSName is the joined name without its trailing dot, for example
// preview.tailnet.ts.net. It is empty before Up and when the tailnet gives the
// node no MagicDNS name.
func (n *Node) DNSName() string { return n.snapshot().DNSName }

// IPs is a copy of the node's tailnet addresses, empty before Up. They are
// usable even when the node has no DNS name.
func (n *Node) IPs() []string { return append([]string(nil), n.snapshot().IPs...) }

// Tags returns the tags control actually applied, which can differ from the
// requested set.
func (n *Node) Tags() []string { return append([]string(nil), n.snapshot().Tags...) }

// TagMismatch returns requested tags control did not apply.
func (n *Node) TagMismatch() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.tagsMismatch...)
}

// KeyExpiry is zero when the node has none.
func (n *Node) KeyExpiry() time.Time { return n.snapshot().KeyExpiry }

// snapshot is the identity Up recorded, read under the mutex so an accessor
// called while Up is finishing or Close is tearing down sees one whole value
// rather than a partly written one.
func (n *Node) snapshot() Running {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.running
}

// tailnetListener is the subset of *tsnet.Server that Serve needs. Tests
// substitute loopback listeners so the bind-then-report path is hermetic.
type tailnetListener interface {
	Listen(network, addr string) (net.Listener, error)
	ListenTLS(network, addr string) (net.Listener, error)
}

type httpServers struct {
	logf    logger
	verbose bool
	// A listener that stops serving usually means the node needs to reconnect,
	// so Serve takes the error and a fresh process tries again.
	errs chan error

	// mu guards the two slices so shutdown's copy cannot tear against a bind
	// failure unwinding through it in the same call. The documented order makes
	// the two sequential; the lock keeps that true if it ever is not.
	mu      sync.Mutex
	servers []*http.Server
	// listeners are kept so shutdown closes the socket itself. A server that
	// is only Shutdown can keep accepting for the length of the drain, and a
	// listener bound before a later bind failed would otherwise never close.
	listeners []net.Listener
}

func (h *httpServers) start(listener net.Listener, handler http.Handler) {
	httpServer := &http.Server{
		Handler: handler,
		// No WriteTimeout: it would cut long SSE and websocket streams.
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          serverErrorLog(h.logf, h.verbose),
	}
	h.mu.Lock()
	h.servers = append(h.servers, httpServer)
	h.listeners = append(h.listeners, listener)
	h.mu.Unlock()

	go func() {
		if err := httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			h.logf("tssp: serve: %v", err)
			select {
			case h.errs <- fmt.Errorf("serve: %w", err):
			default:
			}
		}
	}()
}

// tlsHandshakeErrorPrefix is the standard library's per-connection TLS
// diagnostic. Without an ErrorLog, http.Server writes it to the process's
// default logger, which is stderr, where an operator reads it as a failure.
const tlsHandshakeErrorPrefix = "http: TLS handshake error"

// serverErrorLog routes the standard library's connection diagnostics through
// logf, dropping TLS handshake noise unless the caller asked for it. A port
// scanner, or a client that gives up mid-handshake, produces that line on a
// perfectly healthy node.
func serverErrorLog(logf logger, verbose bool) *log.Logger {
	return log.New(serverErrorWriter{logf: logf, verbose: verbose}, "", 0)
}

type serverErrorWriter struct {
	logf    logger
	verbose bool
}

func (w serverErrorWriter) Write(p []byte) (int, error) {
	line := strings.TrimRight(string(p), "\n")
	if !w.verbose && strings.HasPrefix(line, tlsHandshakeErrorPrefix) {
		return len(p), nil
	}
	w.logf("tssp: %s", line)
	return len(p), nil
}

// shutdown drains every server and then closes its listener. The close is not
// redundant: Shutdown only closes listeners a Serve goroutine has already
// registered, so a listener handed over before that goroutine ran would keep
// accepting after the node reported it had stopped.
func (h *httpServers) shutdown() {
	h.mu.Lock()
	servers, listeners := h.servers, h.listeners
	h.servers, h.listeners = nil, nil
	h.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	for _, httpServer := range servers {
		_ = httpServer.Shutdown(ctx)
	}
	for _, listener := range listeners {
		_ = listener.Close()
	}
}

// redirectHandler moves plain-HTTP tailnet requests to the TLS listener. 308
// keeps the method and body so a write is not silently downgraded.
func redirectHandler(baseURL string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, baseURL+r.URL.RequestURI(), http.StatusPermanentRedirect)
	})
}

// runningFromStatus snapshots what a caller needs to advertise the node from a
// status view: Up takes the snapshot it later reports, and a caller that
// already holds a status can resolve the same values. The status view is only
// valid for this call, so everything is copied.
func runningFromStatus(status *ipnstate.Status, tls bool, forwards []TCPForward) (Running, error) {
	if status == nil || status.Self == nil {
		return Running{}, errors.New("tailscale status has no self node")
	}

	dnsName := strings.TrimSuffix(status.Self.DNSName, ".")
	if tls && dnsName == "" {
		// A TLS certificate only matches a DNS name. Falling back to the
		// tailnet IP would advertise (and redirect to) an https URL that no
		// certificate covers.
		return Running{}, errors.New("tailscale status has no DNS name for a TLS listener")
	}
	ips := make([]string, 0, len(status.TailscaleIPs))
	for _, ip := range status.TailscaleIPs {
		ips = append(ips, ip.String())
	}

	host := dnsName
	if host == "" && len(ips) > 0 {
		host = ips[0]
	}
	if host == "" && len(forwards) == 0 {
		return Running{}, errors.New("tailscale status has no DNS name or tailnet IP")
	}

	tags := []string{}
	if status.Self.Tags != nil {
		// The status view may be an empty slice, but a nil list would
		// serialize as JSON null instead of the empty applied-tags list.
		tags = append(tags, status.Self.Tags.AsSlice()...)
	}

	running := Running{
		DNSName: dnsName,
		IPs:     ips,
		TLS:     tls,
		Tags:    tags,
		TCP:     forwards,
	}
	// A TCP-only node has no HTTP URL to report; callers print the ports from
	// TCP instead.
	if host != "" && (tls || len(forwards) == 0) {
		running.URL = scheme(tls) + "://" + host
	}
	if status.Self.KeyExpiry != nil {
		running.KeyExpiry = status.Self.KeyExpiry.UTC()
	}
	return running, nil
}

func scheme(tls bool) string {
	if tls {
		return "https"
	}
	return "http"
}

// unappliedTags returns requested tags control did not apply. Control drops a
// tag the requester cannot own without failing the registration, so a node
// joins untagged while the ACL grant the operator expected to match points at
// a tag nothing carries.
func unappliedTags(requested []string, status *ipnstate.Status) []string {
	if len(requested) == 0 || status == nil || status.Self == nil {
		return nil
	}
	applied := make(map[string]struct{}, status.Self.Tags.Len())
	for _, tag := range status.Self.Tags.All() {
		applied[tag] = struct{}{}
	}

	missing := make([]string, 0, len(requested))
	for _, tag := range requested {
		if _, ok := applied[tag]; !ok {
			missing = append(missing, tag)
		}
	}
	return missing
}

// warnUnappliedTags names the tags control refused, or "" when every requested
// tag was applied. Extra tags are not reported: a key that carries its own tag
// applies it whether or not it was requested here.
func warnUnappliedTags(requested []string, status *ipnstate.Status) string {
	return tagMismatchWarning(unappliedTags(requested, status), status)
}

func tagMismatchWarning(missing []string, status *ipnstate.Status) string {
	if len(missing) == 0 {
		return ""
	}

	applied := make(map[string]struct{})
	if status != nil && status.Self != nil {
		for _, tag := range status.Self.Tags.All() {
			applied[tag] = struct{}{}
		}
	}
	return fmt.Sprintf(
		"tssp: control did not apply %s; the node joined as %s. "+
			"Check tagOwners for this login, and that the auth key carries the tag.",
		strings.Join(missing, ", "),
		describeTags(applied),
	)
}

// describeTags renders the applied set for a diagnostic, naming the untagged
// case explicitly so the message cannot read as a formatting glitch.
func describeTags(applied map[string]struct{}) string {
	if len(applied) == 0 {
		return "an untagged node"
	}
	tags := make([]string, 0, len(applied))
	for tag := range applied {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	return strings.Join(tags, ", ")
}

// connectError turns a terminal backend error into the error the process exits
// with. Control reports every unusable key as "invalid key: API key ... not
// valid" and never says why, so when a key was supplied the message names the
// likely cause. The most common one for a second node is a single-use key that
// the first registration already spent.
func connectError(cfg Config, err error) error {
	hint := ""
	if cfg.AuthKey != "" {
		hint = authKeyRejectedHint(err)
	}
	if hint == "" {
		return classify(ErrAuthRejected, fmt.Errorf("connect: %w", err))
	}
	return classify(ErrAuthRejected, fmt.Errorf("connect: %w (%s)", err, hint))
}

// authKeyRejectedHint reports the next thing to check when control refused the
// key, or "" when the error is about something else entirely.
func authKeyRejectedHint(err error) string {
	if err == nil {
		return ""
	}
	message := strings.ToLower(err.Error())
	if !strings.Contains(message, "invalid key") &&
		!strings.Contains(message, "not valid") {
		return ""
	}
	return "the auth key was rejected: it may be single-use and already consumed, " +
		"expired, or revoked; create a reusable key to register more than one node"
}

// controlWarning names a node that is neither running nor waiting on an
// interactive login, after a grace period and then at most once a minute (or
// immediately on a state change), so a slow or failing control connection is
// visible in the supervisor log without forwarding every tsnet retry. It
// deliberately does not claim a cause: `Starting` means a registration or
// netmap fetch is still in progress, which is the normal path for a keyed node.
func controlWarning(
	status *ipnstate.Status,
	startedAt time.Time,
	lastState string,
	lastWarn time.Time,
	now time.Time,
) (string, bool) {
	if status == nil || status.AuthURL != "" || status.BackendState == ipn.Running.String() {
		return "", false
	}
	if now.Sub(startedAt) < controlWarningGrace {
		return "", false
	}
	if status.BackendState == lastState && now.Sub(lastWarn) < controlWarningInterval {
		return "", false
	}

	return fmt.Sprintf(
		"tssp: still connecting to the Tailscale control plane "+
			"(backend state: %s); retrying",
		status.BackendState,
	), true
}
