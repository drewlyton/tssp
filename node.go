package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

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

func newTailscaleServer(cfg Config, logf logger) *tsnet.Server {
	server := &tsnet.Server{
		Dir:        cfg.NodeDir(),
		Hostname:   cfg.Hostname,
		AuthKey:    cfg.AuthKey,
		ControlURL: cfg.ControlURL,
		// A requested tag reaches control as Hostinfo.RequestTags. Control
		// applies it only if tagOwners lets the requester own it: the auth
		// key's tag for a keyed node, the authorizing user for an interactive
		// login. A refusal is silent, so warnUnappliedTags reports it once the
		// netmap says what was actually applied.
		AdvertiseTags: cfg.Tags,
		Ephemeral:     cfg.EphemeralNode(),
		// UserLogf carries the interactive auth URL and status updates. Logf
		// is tsnet's verbose backend debug and would drown the supervisor log.
		UserLogf: logf,
	}
	return server
}

// run owns the single node for the process lifetime: it publishes auth URLs,
// starts the listeners once the node is running, and keeps watching status so
// a node removed from the tailnet prints a fresh login URL.
func run(ctx context.Context, cfg Config, out *emitter, logf logger) error {
	lock, err := acquireStateLock(cfg.NodeDir())
	if err != nil {
		// A second process on one node directory would corrupt
		// tailscaled.state, so this stops instead of racing.
		return fatal(err)
	}
	defer lock.release()

	server := newTailscaleServer(cfg, logf)
	if err := server.Start(); err != nil {
		// A start failure is local setup: an unusable state directory, a
		// missing log policy, or a backend initialization failure. Restarting
		// repeats most of these until the environment is fixed, so report a
		// configuration error instead of hot-looping.
		return fatal(fmt.Errorf("start tsnet: %w", err))
	}

	client, err := server.LocalClient()
	if err != nil {
		server.Close()
		return fmt.Errorf("tsnet local client: %w", err)
	}

	var backend *url.URL
	if cfg.HTTPEnabled() {
		backend, err = url.Parse("http://" + cfg.BackendAddr)
		if err != nil {
			server.Close()
			return fatal(fmt.Errorf("backend address: %w", err))
		}
	}

	relay := newTCPRelay(logf)
	servers := &httpServers{logf: logf, errs: make(chan error, 1)}
	defer func() {
		servers.shutdown()
		relay.shutdown(shutdownTimeout)
		// No logout: closing the listeners and the server lets an ephemeral
		// node be reaped by control, and a quick restart with the same Dir
		// reuses its name and URL.
		server.Close()
	}()

	var handler http.Handler
	if backend != nil {
		handler = newProxyHandler(proxyConfig{
			Backend:  backend,
			Identity: cfg.Identity,
			WhoIs:    client.WhoIs,
			Logf:     logf,
		})
	}

	// Up blocks until the node is authorized; a terminal backend error is only
	// visible here, so the status poll alone is not enough.
	connectErr := make(chan error, 1)
	go func() {
		_, err := server.Up(ctx)
		connectErr <- err
	}()

	started := false
	startedAt := time.Now()
	lastState := ""
	var lastWarn time.Time
	var httpsUnavailableSince time.Time
	poll := time.NewTimer(0)
	defer poll.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil

		case err := <-connectErr:
			connectErr = nil
			if err != nil && ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				// Up only returns once the backend gives up: a rejected or
				// expired auth key, a control server that refuses the node, or
				// a tailnet policy that forbids it. None of those fix
				// themselves, so stop rather than restart-loop.
				return connectError(cfg, err)
			}

		case err := <-servers.errs:
			return err

		case err := <-relay.errs:
			return err

		case <-poll.C:
			poll.Reset(statusPollInterval)

			status, err := client.StatusWithoutPeers(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				logf("tssp: status: %v", err)
				continue
			}

			out.notifyAuthURL(status.AuthURL)

			if !started {
				if msg, warn := controlWarning(status, startedAt, lastState, lastWarn, time.Now()); warn {
					logf("%s", msg)
					lastState = status.BackendState
					lastWarn = time.Now()
				}
			}

			if started || status.BackendState != ipn.Running.String() {
				continue
			}
			// Report a refusal before binding, so it reaches the operator
			// alongside the URL rather than after they have shared it.
			if msg := warnUnappliedTags(cfg.Tags, status); msg != "" {
				logf("%s", msg)
			}
			if err := bindAndReport(server, servers, relay, cfg, status, handler, out); err != nil {
				// A missing HTTPS toggle can be a netmap snapshot that is still
				// catching up. Keep polling for a short grace period before
				// treating `https: on` as an unfixable configuration error.
				if errors.Is(err, errHTTPSUnavailable) {
					if httpsUnavailableSince.IsZero() {
						httpsUnavailableSince = time.Now()
						logf("tssp: %v; waiting up to %s for the netmap", err, httpsOnGrace)
					}
					if time.Since(httpsUnavailableSince) < httpsOnGrace {
						continue
					}
				}
				return err
			}
			started = true
		}
	}
}

// tailnetListener is the subset of *tsnet.Server that serve needs. Tests
// substitute loopback listeners so the bind-then-report path is hermetic.
type tailnetListener interface {
	Listen(network, addr string) (net.Listener, error)
	ListenTLS(network, addr string) (net.Listener, error)
}

type httpServers struct {
	logf    logger
	servers []*http.Server
	// A listener that stops serving usually means the node needs to reconnect,
	// so run takes the error and a fresh process tries again.
	errs chan error
}

// bindAndReport binds every configured listener and only then publishes
// `running`, so a supervisor never advertises a URL or port that cannot accept
// a connection.
func bindAndReport(
	server tailnetListener,
	servers *httpServers,
	relay *tcpRelay,
	cfg Config,
	status *ipnstate.Status,
	handler http.Handler,
	out *emitter,
) error {
	// HTTPS availability and the status shape are read from a netmap that can
	// still be catching up (an admin-console toggle propagates through it), so
	// both stay retryable rather than stopping the gateway for good.
	plan, err := planHTTPS(cfg.HTTPS, status)
	if err != nil {
		return fatal(err)
	}
	running, err := runningEventFor(status, plan.TLS, cfg.TCP)
	if err != nil {
		return err
	}
	if plan.Warning != "" {
		servers.logf("%s", plan.Warning)
	}

	if plan.TLS {
		tlsListener, err := server.ListenTLS("tcp", listenAddrHTTPS)
		if err != nil {
			return fmt.Errorf("listen tls: %w", err)
		}
		servers.start(tlsListener, handler)

		redirectListener, err := server.Listen("tcp", listenAddrHTTP)
		if err != nil {
			return fmt.Errorf("listen redirect: %w", err)
		}
		servers.start(redirectListener, redirectHandler(running.URL))
	} else if cfg.HTTPEnabled() {
		listener, err := server.Listen("tcp", listenAddrHTTP)
		if err != nil {
			return fmt.Errorf("listen: %w", err)
		}
		servers.start(listener, handler)
	}

	if err := relay.serve(server, cfg.TCP); err != nil {
		return err
	}

	out.write(running)
	return nil
}

func (h *httpServers) start(listener net.Listener, handler http.Handler) {
	httpServer := &http.Server{
		Handler: handler,
		// No WriteTimeout: it would cut long SSE and websocket streams.
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          serverErrorLog(h.logf),
	}
	h.servers = append(h.servers, httpServer)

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
// logf, dropping TLS handshake noise. A port scanner, or a client that gives up
// mid-handshake, produces that line on a perfectly healthy node.
func serverErrorLog(logf logger) *log.Logger {
	return log.New(serverErrorWriter{logf: logf}, "", 0)
}

type serverErrorWriter struct{ logf logger }

func (w serverErrorWriter) Write(p []byte) (int, error) {
	line := strings.TrimRight(string(p), "\n")
	if !verboseLogs() && strings.HasPrefix(line, tlsHandshakeErrorPrefix) {
		return len(p), nil
	}
	w.logf("tssp: %s", line)
	return len(p), nil
}

// verboseLogs reports whether TSSP_VERBOSE asks for the diagnostics tssp keeps
// out of the way by default. tsnet's own debug logging has its own knob.
func verboseLogs() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("TSSP_VERBOSE"))) {
	case "1", "true", "yes":
		return true
	}
	return false
}

func (h *httpServers) shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	for _, httpServer := range h.servers {
		_ = httpServer.Shutdown(ctx)
	}
}

// redirectHandler moves plain-HTTP tailnet requests to the TLS listener. 308
// keeps the method and body so a write is not silently downgraded.
func redirectHandler(baseURL string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, baseURL+r.URL.RequestURI(), http.StatusPermanentRedirect)
	})
}

func runningEventFor(status *ipnstate.Status, tls bool, forwards []TCPForward) (runningEvent, error) {
	if status == nil || status.Self == nil {
		return runningEvent{}, errors.New("tailscale status has no self node")
	}

	dnsName := strings.TrimSuffix(status.Self.DNSName, ".")
	if tls && dnsName == "" {
		// A TLS certificate only matches a DNS name. Falling back to the
		// tailnet IP would advertise (and redirect to) an https URL that no
		// certificate covers.
		return runningEvent{}, errors.New("tailscale status has no DNS name for a TLS listener")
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
		return runningEvent{}, errors.New("tailscale status has no DNS name or tailnet IP")
	}

	tags := []string{}
	if status.Self.Tags != nil {
		// The status view may be an empty slice, but a nil list would
		// serialize as JSON null instead of the empty applied-tags list.
		tags = append(tags, status.Self.Tags.AsSlice()...)
	}

	event := runningEvent{
		Event:   "running",
		DNSName: dnsName,
		IPs:     ips,
		TLS:     tls,
		Tags:    tags,
		TCP:     tcpEvents(forwards),
	}
	// A TCP-only node has no HTTP URL to report; supervisors print the ports
	// from `TCP` instead.
	if host != "" && (tls || len(forwards) == 0) {
		event.URL = scheme(tls) + "://" + host
	}
	if status.Self.KeyExpiry != nil {
		event.KeyExpiry = status.Self.KeyExpiry.UTC().Format(time.RFC3339)
	}
	return event, nil
}

func scheme(tls bool) string {
	if tls {
		return "https"
	}
	return "http"
}

// warnUnappliedTags reports tags the operator asked for that control did not
// apply. Control drops a tag the requester cannot own without failing the
// registration, so a node joins untagged while the ACL grant the operator
// expected to match points at a tag nothing carries. Naming it is the
// difference between a diagnosable 30 seconds and a silent misconfiguration.
//
// It returns "" when every requested tag was applied. Extra tags are not
// reported: a key that carries its own tag applies it whether or not it was
// requested here.
func warnUnappliedTags(requested []string, status *ipnstate.Status) string {
	if len(requested) == 0 || status == nil || status.Self == nil {
		return ""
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
	if len(missing) == 0 {
		return ""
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

// connectError turns a terminal backend error into the fatal error the process
// exits with. Control reports every unusable key as "invalid key: API key ...
// not valid" and never says why, so when a key was supplied the message names
// the likely cause. The most common one for a second node is a single-use key
// that the first registration already spent.
func connectError(cfg Config, err error) error {
	hint := ""
	if cfg.AuthKey != "" {
		hint = authKeyRejectedHint(err)
	}
	if hint == "" {
		return fatal(fmt.Errorf("connect: %w", err))
	}
	return fatal(fmt.Errorf("connect: %w (%s)", err, hint))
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
