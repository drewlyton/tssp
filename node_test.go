package tssp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/views"
)

func tagSlice(tags ...string) *views.Slice[string] {
	slice := views.SliceOf(tags)
	return &slice
}

func TestRedirectHandlerMovesToTLSWith308(t *testing.T) {
	handler := redirectHandler("https://preview.tailnet.ts.net")

	request := httptest.NewRequest(http.MethodPost, "http://preview.tailnet.ts.net/sync/write?x=1", strings.NewReader("body"))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusPermanentRedirect {
		t.Fatalf("status = %d, want 308", recorder.Code)
	}
	if got, want := recorder.Header().Get("Location"), "https://preview.tailnet.ts.net/sync/write?x=1"; got != want {
		t.Errorf("Location = %q, want %q", got, want)
	}
}

func TestRunningFromStatusTaggedNode(t *testing.T) {
	status := &ipnstate.Status{
		TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.7")},
		Self: &ipnstate.PeerStatus{
			DNSName:   "preview.tailnet.ts.net.",
			Tags:      tagSlice("tag:dev-preview"),
			KeyExpiry: nil,
		},
	}

	running, err := runningFromStatus(status, true, nil)
	if err != nil {
		t.Fatalf("runningFromStatus: %v", err)
	}
	if running.URL != "https://preview.tailnet.ts.net" {
		t.Errorf("URL = %q", running.URL)
	}
	if running.DNSName != "preview.tailnet.ts.net" {
		t.Errorf("DNSName = %q, want no trailing dot", running.DNSName)
	}
	if len(running.IPs) != 1 || running.IPs[0] != "100.64.0.7" {
		t.Errorf("IPs = %v", running.IPs)
	}
	if len(running.Tags) != 1 || running.Tags[0] != "tag:dev-preview" {
		t.Errorf("Tags = %v", running.Tags)
	}
	if !running.TLS {
		t.Error("TLS = false, want true")
	}
	if !running.KeyExpiry.IsZero() {
		t.Errorf("KeyExpiry = %v, want the zero time for a tagged node", running.KeyExpiry)
	}
}

func TestRunningFromStatusUntaggedNodeCarriesExpiry(t *testing.T) {
	expiry := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	status := &ipnstate.Status{
		TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.8")},
		Self: &ipnstate.PeerStatus{
			DNSName:   "preview.tailnet.ts.net.",
			Tags:      tagSlice(),
			KeyExpiry: &expiry,
		},
	}

	running, err := runningFromStatus(status, false, nil)
	if err != nil {
		t.Fatalf("runningFromStatus: %v", err)
	}
	if running.URL != "http://preview.tailnet.ts.net" {
		t.Errorf("URL = %q", running.URL)
	}
	if !running.KeyExpiry.Equal(expiry) {
		t.Errorf("KeyExpiry = %v, want %v", running.KeyExpiry, expiry)
	}
	// An applied-tags list must stay empty rather than nil so the CLI's event
	// serializes it as [] and not null.
	if len(running.Tags) != 0 || running.Tags == nil {
		t.Errorf("Tags = %#v, want an empty list", running.Tags)
	}
}

func TestRunningFromStatusFallsBackToTailnetIP(t *testing.T) {
	status := &ipnstate.Status{
		TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.9")},
		Self:         &ipnstate.PeerStatus{},
	}

	running, err := runningFromStatus(status, false, nil)
	if err != nil {
		t.Fatalf("runningFromStatus: %v", err)
	}
	if running.URL != "http://100.64.0.9" {
		t.Errorf("URL = %q, want the IP fallback", running.URL)
	}
	if running.DNSName != "" {
		t.Errorf("DNSName = %q, want empty", running.DNSName)
	}
}

func TestRunningFromStatusRejectsTLSWithoutDNSName(t *testing.T) {
	status := &ipnstate.Status{
		TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.9")},
		Self:         &ipnstate.PeerStatus{},
	}

	if _, err := runningFromStatus(status, true, nil); err == nil {
		t.Fatal("runningFromStatus with TLS and no DNS name succeeded, want error")
	}
}

func TestRunningFromStatusRequiresSelfNode(t *testing.T) {
	if _, err := runningFromStatus(nil, true, nil); err == nil {
		t.Fatal("runningFromStatus(nil) succeeded, want error")
	}
	if _, err := runningFromStatus(&ipnstate.Status{}, true, nil); err == nil {
		t.Fatal("runningFromStatus without Self succeeded, want error")
	}
	if _, err := runningFromStatus(&ipnstate.Status{Self: &ipnstate.PeerStatus{}}, true, nil); err == nil {
		t.Fatal("runningFromStatus without a name or IP succeeded, want error")
	}
}

func TestRunningFromStatusCarriesTCPForwards(t *testing.T) {
	status := &ipnstate.Status{
		TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
		Self:         &ipnstate.PeerStatus{DNSName: "db.tailnet.ts.net."},
	}
	forwards := []TCPForward{{ListenPort: 5432, Target: "127.0.0.1:5432"}}

	running, err := runningFromStatus(status, false, forwards)
	if err != nil {
		t.Fatalf("runningFromStatus: %v", err)
	}
	// A TCP-only node has no HTTP URL to advertise; the CLI prints the ports.
	if running.URL != "" {
		t.Errorf("URL = %q, want empty for a TCP-only node", running.URL)
	}
	if len(running.TCP) != 1 || running.TCP[0].ListenPort != 5432 {
		t.Fatalf("TCP = %+v", running.TCP)
	}
}

func TestControlWarningIsQuietDuringGraceAndDeduped(t *testing.T) {
	start := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	status := &ipnstate.Status{BackendState: "NeedsLogin"}

	if _, warn := controlWarning(status, start, "", time.Time{}, start.Add(time.Second)); warn {
		t.Fatal("warned inside the startup grace period")
	}
	// A cold registration fetches a netmap that can hold hundreds of peers. A
	// healthy keyed start spends longer than a few seconds in Starting, and
	// warning then reads as a rejected key.
	if _, warn := controlWarning(status, start, "", time.Time{}, start.Add(20*time.Second)); warn {
		t.Fatal("warned while a cold registration could still be in progress")
	}

	message, warn := controlWarning(status, start, "", time.Time{}, start.Add(controlWarningGrace+time.Second))
	if !warn {
		t.Fatal("did not warn after the grace period")
	}
	if !strings.Contains(message, "still connecting") ||
		!strings.Contains(message, "NeedsLogin") {
		t.Errorf("message = %q", message)
	}
	// The old wording claimed a cause it cannot know, and a successful keyed
	// start printed it.
	if strings.Contains(message, "not authorized") ||
		strings.Contains(message, "control server unreachable") {
		t.Errorf("message = %q, want no asserted cause", message)
	}

	warnedAt := start.Add(controlWarningGrace + time.Second)
	if _, warn := controlWarning(status, start, "NeedsLogin", warnedAt, warnedAt.Add(20*time.Second)); warn {
		t.Fatal("repeated the warning inside the interval")
	}
	if _, warn := controlWarning(status, start, "NeedsLogin", warnedAt, warnedAt.Add(70*time.Second)); !warn {
		t.Fatal("did not repeat the warning after the interval")
	}

	auth := &ipnstate.Status{BackendState: "NeedsLogin", AuthURL: "https://login.tailscale.com/a/x"}
	if _, warn := controlWarning(auth, start, "", time.Time{}, start.Add(time.Minute)); warn {
		t.Fatal("warned while an interactive login URL is available")
	}

	// Running is the poll that immediately precedes serve/bind; warning about
	// it is a false positive, not a control-plane problem.
	running := &ipnstate.Status{BackendState: ipn.Running.String()}
	if _, warn := controlWarning(running, start, "", time.Time{}, start.Add(time.Minute)); warn {
		t.Fatal("warned while the node was already running")
	}
}

type fakeTailnet struct {
	mu       sync.Mutex
	calls    []string
	failNext bool
	// failAt fails the Nth bind, so a partial bind can be reproduced.
	failAt int
	// bound records the listeners that were handed out, so a test can ask
	// whether one is still accepting after the caller saw a failure.
	bound []net.Listener
}

func (f *fakeTailnet) listen(network, addr string) (net.Listener, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, addr)
	if f.failNext || (f.failAt > 0 && len(f.calls) == f.failAt) {
		f.failNext = false
		return nil, errors.New("bind failed")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	f.bound = append(f.bound, listener)
	return listener, nil
}

// boundListeners is what a test asks when it needs to know whether a listener
// survived a failure.
func (f *fakeTailnet) boundListeners() []net.Listener {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]net.Listener(nil), f.bound...)
}

func (f *fakeTailnet) Listen(network, addr string) (net.Listener, error) {
	return f.listen(network, addr)
}

func (f *fakeTailnet) ListenTLS(network, addr string) (net.Listener, error) {
	return f.listen(network, addr)
}

func (f *fakeTailnet) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// testServingNode wires the bind path to a fake tailnet, with the plan and
// identity snapshot Up would have produced.
func testServingNode(t *testing.T, cfg Config, tn tailnetListener, status *ipnstate.Status) (*Node, *[]Running) {
	t.Helper()

	plan, err := planHTTPS(cfg.HTTPS, status)
	if err != nil {
		t.Fatalf("planHTTPS: %v", err)
	}
	running, err := runningFromStatus(status, plan.TLS, cfg.TCP)
	if err != nil {
		t.Fatalf("runningFromStatus: %v", err)
	}

	var served []Running
	cfg.OnServing = func(running Running) {
		served = append(served, running)
	}

	node := &Node{
		cfg:           cfg,
		logf:          t.Logf,
		listen:        tn,
		plan:          plan,
		running:       running,
		servers:       &httpServers{logf: t.Logf, errs: make(chan error, 1)},
		relay:         newTCPRelay(t.Logf),
		done:          make(chan struct{}),
		backendFailed: make(chan struct{}),
		loginURLs:     make(map[string]struct{}),
	}
	// Capture the two objects now: a test that closes the node nils the
	// fields, and cleanup must not dereference them through the Node.
	servers, relay := node.servers, node.relay
	t.Cleanup(func() {
		servers.shutdown()
		relay.shutdown(time.Second)
	})
	return node, &served
}

func TestServeBindsHTTPSAndRedirectBeforeRunning(t *testing.T) {
	fake := &fakeTailnet{}
	status := syntheticStatus(true, []string{"preview.tailnet.ts.net"})
	status.Self = &ipnstate.PeerStatus{DNSName: "preview.tailnet.ts.net."}

	node, served := testServingNode(t, Config{HTTPS: HTTPSAuto}, fake, status)
	if err := node.bindHTTP(fake, http.NotFoundHandler()); err != nil {
		t.Fatalf("serve: %v", err)
	}

	if len(*served) != 1 {
		t.Fatalf("OnServing calls = %d, want 1", len(*served))
	}
	event := (*served)[0]
	if !event.TLS || event.URL != "https://preview.tailnet.ts.net" {
		t.Errorf("running = %+v, want TLS on the MagicDNS name", event)
	}

	calls := fake.Calls()
	if len(calls) != 2 || calls[0] != listenAddrHTTPS || calls[1] != listenAddrHTTP {
		t.Errorf("listen calls = %v, want [%s %s]", calls, listenAddrHTTPS, listenAddrHTTP)
	}
}

func TestServeUsesPlainHTTPWhenTLSIsOff(t *testing.T) {
	fake := &fakeTailnet{}
	status := syntheticStatus(true, []string{"preview.tailnet.ts.net"})
	status.Self = &ipnstate.PeerStatus{DNSName: "preview.tailnet.ts.net."}

	node, served := testServingNode(t, Config{HTTPS: HTTPSOff}, fake, status)
	if err := node.bindHTTP(fake, http.NotFoundHandler()); err != nil {
		t.Fatalf("serve: %v", err)
	}

	if len(*served) != 1 {
		t.Fatalf("OnServing calls = %d, want 1", len(*served))
	}
	event := (*served)[0]
	if event.TLS || event.URL != "http://preview.tailnet.ts.net" {
		t.Errorf("running = %+v, want plain HTTP", event)
	}
	if calls := fake.Calls(); len(calls) != 1 || calls[0] != listenAddrHTTP {
		t.Errorf("listen calls = %v, want only %s", calls, listenAddrHTTP)
	}
}

func TestServeHTTPSOnWithoutTLSIsFatalAndBindsNothing(t *testing.T) {
	fake := &fakeTailnet{}
	status := syntheticStatus(false, nil)
	status.Self = &ipnstate.PeerStatus{DNSName: "preview.tailnet.ts.net."}

	// Up resolves the plan before Serve binds, so the failure happens without
	// touching a listener at all.
	_, err := planHTTPS(HTTPSOn, status)
	if err == nil {
		t.Fatal("planHTTPS succeeded, want a fatal HTTPS error")
	}
	if !errors.Is(err, ErrHTTPSUnavailable) {
		t.Errorf("error = %v, want ErrHTTPSUnavailable", err)
	}
	if calls := fake.Calls(); len(calls) != 0 {
		t.Errorf("listen calls = %v, want none before the HTTPS check", calls)
	}
}

func TestServeBindFailureIsRetryableAndReportsNoRunning(t *testing.T) {
	fake := &fakeTailnet{failNext: true}
	status := syntheticStatus(true, []string{"preview.tailnet.ts.net"})
	status.Self = &ipnstate.PeerStatus{DNSName: "preview.tailnet.ts.net."}

	node, served := testServingNode(t, Config{HTTPS: HTTPSAuto}, fake, status)
	err := node.bindHTTP(fake, http.NotFoundHandler())
	if err == nil {
		t.Fatal("serve succeeded, want a bind error")
	}
	// A bind failure is a retryable environment problem, so it must not carry
	// the configuration category the CLI maps onto exit 78.
	if errors.Is(err, ErrConfig) {
		t.Errorf("error = %v, want a retryable failure", err)
	}
	if len(*served) != 0 {
		t.Errorf("OnServing ran %d times, want none after a bind failure", len(*served))
	}
}

type failingListener struct{}

func (failingListener) Accept() (net.Conn, error) { return nil, errors.New("accept failed") }
func (failingListener) Close() error              { return nil }
func (failingListener) Addr() net.Addr            { return fakeAddr("failing") }

type fakeAddr string

func (a fakeAddr) Network() string { return "fake" }
func (a fakeAddr) String() string  { return string(a) }

func TestListenerDeathIsReportedAsRetryable(t *testing.T) {
	servers := &httpServers{logf: t.Logf, errs: make(chan error, 1)}
	servers.start(failingListener{}, http.NotFoundHandler())

	select {
	case err := <-servers.errs:
		if err == nil || !strings.Contains(err.Error(), "serve:") {
			t.Errorf("error = %v, want a serve error", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("listener death was not reported")
	}
}

func TestConnectErrorExplainsARejectedKey(t *testing.T) {
	keyed := Config{AuthKey: "tskey-auth-example"}
	// Verbatim shape of what control returns for a consumed single-use key.
	rejected := errors.New("tsnet.Up: backend: invalid key: API key tskey-auth-exampleCNTRL not valid")

	err := connectError(keyed, rejected)
	// A rejected key never fixes itself, so it is terminal rather than
	// retryable; the CLI maps this category onto exit 78.
	if !errors.Is(err, ErrAuthRejected) {
		t.Fatalf("error = %v, want ErrAuthRejected", err)
	}
	if !errors.Is(err, rejected) {
		t.Error("the control error is no longer wrapped; a log reader loses it")
	}
	for _, want := range []string{"connect: ", "single-use", "reusable"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want %q", err, want)
		}
	}

	// Without a key there is nothing to have rejected, so do not speculate.
	plain := connectError(Config{}, rejected)
	if strings.Contains(plain.Error(), "single-use") {
		t.Errorf("error = %q, want no auth-key hint for an interactive node", plain)
	}

	// A terminal error that is not about the key keeps its own message.
	other := connectError(keyed, errors.New("backend: tailnet policy forbids this node"))
	if strings.Contains(other.Error(), "single-use") {
		t.Errorf("error = %q, want no auth-key hint for an unrelated failure", other)
	}
	if !strings.Contains(other.Error(), "tailnet policy forbids") {
		t.Errorf("error = %q, want the original message", other)
	}
}

func TestServerErrorLogDropsTLSHandshakeNoise(t *testing.T) {
	var lines []string
	logf := func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	}

	// Unset: a scanner or an aborted handshake must not look like a failure.
	serverErrorLog(logf, false).Printf("http: TLS handshake error from 1.2.3.4:5678: i/o timeout")
	if len(lines) != 0 {
		t.Fatalf("logged %q, want handshake noise dropped", lines)
	}

	// Anything else from the standard library is a real signal and stays.
	serverErrorLog(logf, false).Printf("http: panic serving 100.64.0.2: accept: too many open files")
	if len(lines) != 1 || !strings.Contains(lines[0], "too many open files") {
		t.Fatalf("lines = %q, want the non-handshake diagnostic", lines)
	}

	// Config.Verbose keeps them for debugging a real handshake problem.
	serverErrorLog(logf, true).Printf("http: TLS handshake error from 1.2.3.4:5678: i/o timeout")
	if len(lines) != 2 || !strings.Contains(lines[1], "TLS handshake error") {
		t.Fatalf("lines = %q, want the handshake line when verbose", lines)
	}
	if !strings.HasPrefix(lines[1], "tssp: ") {
		t.Errorf("line = %q, want the stderr prefix", lines[1])
	}
}

func TestWarnUnappliedTags(t *testing.T) {
	statusWith := func(tags ...string) *ipnstate.Status {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{Tags: tagSlice(tags...)}}
	}

	// Every requested tag applied: nothing to say.
	if msg := warnUnappliedTags([]string{"tag:dev-preview"}, statusWith("tag:dev-preview")); msg != "" {
		t.Errorf("message = %q, want silence when every tag was applied", msg)
	}

	// The failure this guards: control dropped the tag, so the node joined
	// untagged and the ACL grant nothing matches looks like a tssp bug.
	msg := warnUnappliedTags([]string{"tag:dev-preview"}, statusWith())
	if !strings.Contains(msg, "tag:dev-preview") {
		t.Errorf("message = %q, want the tag that was dropped", msg)
	}
	if !strings.Contains(msg, "untagged node") {
		t.Errorf("message = %q, want the applied state named", msg)
	}
	if !strings.Contains(msg, "tagOwners") {
		t.Errorf("message = %q, want the thing to check", msg)
	}

	// Partially applied is still worth reporting, and must name only the gap.
	partial := warnUnappliedTags([]string{"tag:a", "tag:b"}, statusWith("tag:a"))
	if !strings.Contains(partial, "tag:b") || strings.Contains(partial, "tag:a,") {
		t.Errorf("message = %q, want only the unapplied tag", partial)
	}

	// A key that carries its own tag applies it unrequested; that is not a
	// problem, so nothing is reported.
	if msg := warnUnappliedTags([]string{"tag:a"}, statusWith("tag:a", "tag:from-key")); msg != "" {
		t.Errorf("message = %q, want silence for extra applied tags", msg)
	}

	// No tags requested, or no self node yet: nothing to compare against.
	if msg := warnUnappliedTags(nil, statusWith()); msg != "" {
		t.Errorf("message = %q, want silence with no request", msg)
	}
	if msg := warnUnappliedTags([]string{"tag:a"}, &ipnstate.Status{}); msg != "" {
		t.Errorf("message = %q, want silence without a self node", msg)
	}
}

func TestNodeRequestsConfiguredTags(t *testing.T) {
	cfg, err := Normalize(Config{
		StateDir: "/tmp/tssp",
		Hostname: "dev-preview",
		Tags:     []string{"dev-preview"},
	})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	server := newTailscaleServer(cfg, func(string, ...any) {})
	// AdvertiseTags becomes Hostinfo.RequestTags, which is how control learns
	// what the node is asking for; dropping it here is how --tag silently
	// stops working.
	if len(server.AdvertiseTags) != 1 || server.AdvertiseTags[0] != "tag:dev-preview" {
		t.Errorf("AdvertiseTags = %#v, want [tag:dev-preview]", server.AdvertiseTags)
	}
	// The unkeyed case is the reason this exists: no key, still tagged.
	if server.AuthKey != "" {
		t.Errorf("AuthKey = %q, want the interactive-login path", server.AuthKey)
	}
}

func TestNewValidatesWithoutTouchingTheDisk(t *testing.T) {
	if _, err := New(Config{}); !errors.Is(err, ErrConfig) {
		t.Fatalf("New without a state dir error = %v, want ErrConfig", err)
	}

	stateDir := t.TempDir()
	port := 5432
	if _, err := New(Config{
		StateDir: stateDir,
		TCP: []TCPForward{
			{ListenPort: port, Target: "127.0.0.1:5432"},
			{ListenPort: port, Target: "127.0.0.1:6000"},
		},
	}); !errors.Is(err, ErrConfig) {
		t.Fatalf("New with duplicate TCP ports error = %v, want ErrConfig", err)
	}

	node, err := New(Config{StateDir: stateDir, Hostname: "My App"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if node.Hostname() != "my-app" {
		t.Errorf("Hostname = %q, want sanitized my-app", node.Hostname())
	}
	if node.StateDir() != stateDir {
		t.Errorf("StateDir = %q, want %q", node.StateDir(), stateDir)
	}
	// New is pure: deriving the node directory is not the same as creating it.
	if _, err := os.Stat(filepath.Join(stateDir, "my-app")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("New created the node directory: %v", err)
	}
}

func TestServeRequiresUpAndOneHandler(t *testing.T) {
	node, err := New(Config{StateDir: t.TempDir(), Hostname: "preview"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer node.Close()

	if err := node.Serve(context.Background(), nil); !errors.Is(err, ErrConfig) {
		t.Errorf("Serve(nil) error = %v, want ErrConfig", err)
	}
	if err := node.Serve(context.Background(), http.NotFoundHandler()); !errors.Is(err, ErrNotUp) {
		t.Errorf("Serve before Up error = %v, want ErrNotUp", err)
	}
	if err := node.ServeTCP(context.Background()); !errors.Is(err, ErrNoTCPForwards) {
		t.Errorf("ServeTCP without forwards error = %v, want ErrNoTCPForwards", err)
	}
}

func TestCloseIsIdempotentAndEndsTheNode(t *testing.T) {
	node, err := New(Config{StateDir: t.TempDir(), Hostname: "preview"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if err := node.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := node.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := node.Up(context.Background()); !errors.Is(err, ErrClosed) {
		t.Errorf("Up after Close error = %v, want ErrClosed", err)
	}
}

func TestOnLoginURLFiresOncePerDistinctURL(t *testing.T) {
	var got []string
	node, err := New(Config{
		StateDir: t.TempDir(),
		Hostname: "preview",
		OnLoginURL: func(url string) {
			got = append(got, url)
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	node.publishAuthURL("https://login.tailscale.com/a/one")
	node.publishAuthURL("https://login.tailscale.com/a/one")
	node.publishAuthURL("")
	node.publishAuthURL("https://login.tailscale.com/a/two")
	// A URL that reappears after another one is still the same distinct URL.
	node.publishAuthURL("https://login.tailscale.com/a/one")

	if len(got) != 2 || got[0] != "https://login.tailscale.com/a/one" || got[1] != "https://login.tailscale.com/a/two" {
		t.Errorf("callback urls = %v, want one call per distinct URL", got)
	}
}

func TestServeTCPBindsForwardsAndReportsOnce(t *testing.T) {
	fake := &fakeTailnet{}
	status := syntheticStatus(true, []string{"db.tailnet.ts.net"})
	status.Self = &ipnstate.PeerStatus{DNSName: "db.tailnet.ts.net."}

	forwards := []TCPForward{{ListenPort: 5432, Target: "127.0.0.1:5432"}}
	var served Running
	cfg := Config{
		StateDir: t.TempDir(),
		Hostname: "db",
		TCP:      forwards,
		OnServing: func(running Running) {
			served = running
		},
	}
	plan, err := planHTTPS(HTTPSAuto, status)
	if err != nil {
		t.Fatalf("planHTTPS: %v", err)
	}
	running, err := runningFromStatus(status, plan.TLS, forwards)
	if err != nil {
		t.Fatalf("runningFromStatus: %v", err)
	}

	node := &Node{
		cfg:     cfg,
		logf:    t.Logf,
		listen:  fake,
		plan:    plan,
		running: running,
		up:      true,
		servers: &httpServers{logf: t.Logf, errs: make(chan error, 1)},
		relay:   newTCPRelay(t.Logf),
	}
	defer node.servers.shutdown()
	defer node.relay.shutdown(time.Second)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := node.ServeTCP(ctx); err != nil {
		t.Fatalf("ServeTCP: %v", err)
	}

	if len(served.TCP) != 1 || served.TCP[0].ListenPort != 5432 {
		t.Errorf("OnServing running = %+v, want the TCP forward", served)
	}
	if calls := fake.Calls(); len(calls) != 1 || calls[0] != ":5432" {
		t.Errorf("listen calls = %v, want [:5432]", calls)
	}
	if err := node.beginServing(); !errors.Is(err, ErrAlreadyServing) {
		t.Errorf("second serve error = %v, want ErrAlreadyServing", err)
	}
}

// A cancelled Up must report the cancellation, not success. A caller that read
// nil as "the node is up" would call Serve and get ErrNotUp, which names the
// wrong problem and hides the shutdown it actually asked for.
func TestUpReportsContextCancellationInsteadOfSuccess(t *testing.T) {
	cfg, err := Normalize(Config{StateDir: t.TempDir(), Hostname: "cancel-test"})
	if err != nil {
		t.Fatalf("normalizeConfig: %v", err)
	}

	node, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer node.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := node.Up(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Up on a cancelled context = %v, want context.Canceled", err)
	}
	if err := node.Serve(context.Background(), http.NotFoundHandler()); !errors.Is(err, ErrNotUp) {
		t.Errorf("Serve after a cancelled Up = %v, want ErrNotUp", err)
	}
}
