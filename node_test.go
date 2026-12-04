package main

import (
	"bytes"
	"context"
	"encoding/json"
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

func TestRunningEventForTaggedNode(t *testing.T) {
	status := &ipnstate.Status{
		TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.7")},
		Self: &ipnstate.PeerStatus{
			DNSName:   "preview.tailnet.ts.net.",
			Tags:      tagSlice("tag:dev-preview"),
			KeyExpiry: nil,
		},
	}

	event, err := runningEventFor(status, true, nil)
	if err != nil {
		t.Fatalf("runningEventFor: %v", err)
	}
	if event.URL != "https://preview.tailnet.ts.net" {
		t.Errorf("URL = %q", event.URL)
	}
	if event.DNSName != "preview.tailnet.ts.net" {
		t.Errorf("DNSName = %q, want no trailing dot", event.DNSName)
	}
	if len(event.IPs) != 1 || event.IPs[0] != "100.64.0.7" {
		t.Errorf("IPs = %v", event.IPs)
	}
	if len(event.Tags) != 1 || event.Tags[0] != "tag:dev-preview" {
		t.Errorf("Tags = %v", event.Tags)
	}
	if event.KeyExpiry != "" {
		t.Errorf("KeyExpiry = %q, want empty for a tagged node", event.KeyExpiry)
	}

	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(encoded), "key_expiry") {
		t.Errorf("encoded event %s contains key_expiry for a tagged node", encoded)
	}
	if !strings.Contains(string(encoded), `"tls":true`) {
		t.Errorf("encoded event %s does not carry tls", encoded)
	}
}

func TestRunningEventForUntaggedNodeCarriesExpiry(t *testing.T) {
	expiry := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	status := &ipnstate.Status{
		TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.8")},
		Self: &ipnstate.PeerStatus{
			DNSName:   "preview.tailnet.ts.net.",
			Tags:      tagSlice(),
			KeyExpiry: &expiry,
		},
	}

	event, err := runningEventFor(status, false, nil)
	if err != nil {
		t.Fatalf("runningEventFor: %v", err)
	}
	if event.URL != "http://preview.tailnet.ts.net" {
		t.Errorf("URL = %q", event.URL)
	}
	if event.KeyExpiry != "2027-01-02T03:04:05Z" {
		t.Errorf("KeyExpiry = %q", event.KeyExpiry)
	}
	if len(event.Tags) != 0 || event.Tags == nil {
		t.Errorf("Tags = %#v, want an empty JSON list", event.Tags)
	}
}

func TestRunningEventFallsBackToTailnetIP(t *testing.T) {
	status := &ipnstate.Status{
		TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.9")},
		Self:         &ipnstate.PeerStatus{},
	}

	event, err := runningEventFor(status, false, nil)
	if err != nil {
		t.Fatalf("runningEventFor: %v", err)
	}
	if event.URL != "http://100.64.0.9" {
		t.Errorf("URL = %q, want the IP fallback", event.URL)
	}
	if event.DNSName != "" {
		t.Errorf("DNSName = %q, want empty", event.DNSName)
	}
}

func TestRunningEventRejectsTLSWithoutDNSName(t *testing.T) {
	status := &ipnstate.Status{
		TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.9")},
		Self:         &ipnstate.PeerStatus{},
	}

	if _, err := runningEventFor(status, true, nil); err == nil {
		t.Fatal("runningEventFor with TLS and no DNS name succeeded, want error")
	}
}

func TestRunningEventRequiresSelfNode(t *testing.T) {
	if _, err := runningEventFor(nil, true, nil); err == nil {
		t.Fatal("runningEventFor(nil) succeeded, want error")
	}
	if _, err := runningEventFor(&ipnstate.Status{}, true, nil); err == nil {
		t.Fatal("runningEventFor without Self succeeded, want error")
	}
	if _, err := runningEventFor(&ipnstate.Status{Self: &ipnstate.PeerStatus{}}, true, nil); err == nil {
		t.Fatal("runningEventFor without a name or IP succeeded, want error")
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
}

func (f *fakeTailnet) listen(network, addr string) (net.Listener, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, addr)
	if f.failNext {
		f.failNext = false
		return nil, errors.New("bind failed")
	}
	return net.Listen("tcp", "127.0.0.1:0")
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

func decodeRunningEvent(t *testing.T, buf *bytes.Buffer) runningEvent {
	t.Helper()
	line, err := buf.ReadString('\n')
	if err != nil {
		t.Fatalf("read running event: %v (buffer %q)", err, buf.String())
	}
	var event runningEvent
	if err := json.Unmarshal([]byte(line), &event); err != nil {
		t.Fatalf("decode running event %q: %v", line, err)
	}
	if event.Event != "running" {
		t.Fatalf("event = %q, want running", event.Event)
	}
	return event
}

// testServingNode wires the bind path to a fake tailnet, with the plan and
// identity snapshot Up would have produced.
func testServingNode(t *testing.T, cfg Config, tn tailnetListener, status *ipnstate.Status) (*Node, *bytes.Buffer) {
	t.Helper()

	plan, err := planHTTPS(cfg.HTTPS, status)
	if err != nil {
		t.Fatalf("planHTTPS: %v", err)
	}
	running, err := runningFromStatus(status, plan.TLS, cfg.TCP)
	if err != nil {
		t.Fatalf("runningFromStatus: %v", err)
	}

	var out bytes.Buffer
	cfg.OnServing = func(running Running) {
		newEmitter(&out, false).write(runningEventFrom(running))
	}

	node := &Node{
		cfg:     cfg,
		logf:    t.Logf,
		listen:  tn,
		plan:    plan,
		running: running,
		servers: &httpServers{logf: t.Logf, errs: make(chan error, 1)},
		relay:   newTCPRelay(t.Logf),
	}
	t.Cleanup(func() {
		node.servers.shutdown()
		node.relay.shutdown(time.Second)
	})
	return node, &out
}

func TestServeBindsHTTPSAndRedirectBeforeRunning(t *testing.T) {
	fake := &fakeTailnet{}
	status := syntheticStatus(true, []string{"preview.tailnet.ts.net"})
	status.Self = &ipnstate.PeerStatus{DNSName: "preview.tailnet.ts.net."}

	node, out := testServingNode(t, Config{HTTPS: HTTPSAuto}, fake, status)
	if err := node.bindHTTP(fake, http.NotFoundHandler()); err != nil {
		t.Fatalf("serve: %v", err)
	}

	event := decodeRunningEvent(t, out)
	if !event.TLS || event.URL != "https://preview.tailnet.ts.net" {
		t.Errorf("event = %+v, want TLS on the MagicDNS name", event)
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

	node, out := testServingNode(t, Config{HTTPS: HTTPSOff}, fake, status)
	if err := node.bindHTTP(fake, http.NotFoundHandler()); err != nil {
		t.Fatalf("serve: %v", err)
	}

	event := decodeRunningEvent(t, out)
	if event.TLS || event.URL != "http://preview.tailnet.ts.net" {
		t.Errorf("event = %+v, want plain HTTP", event)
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
	if !isFatal(err) || !errors.Is(err, ErrHTTPSUnavailable) {
		t.Errorf("error = %v, want fatal ErrHTTPSUnavailable", err)
	}
	if calls := fake.Calls(); len(calls) != 0 {
		t.Errorf("listen calls = %v, want none before the HTTPS check", calls)
	}
}

func TestServeBindFailureIsRetryableAndReportsNoRunning(t *testing.T) {
	fake := &fakeTailnet{failNext: true}
	status := syntheticStatus(true, []string{"preview.tailnet.ts.net"})
	status.Self = &ipnstate.PeerStatus{DNSName: "preview.tailnet.ts.net."}

	node, out := testServingNode(t, Config{HTTPS: HTTPSAuto}, fake, status)
	err := node.bindHTTP(fake, http.NotFoundHandler())
	if err == nil {
		t.Fatal("serve succeeded, want a bind error")
	}
	if isFatal(err) {
		t.Errorf("error = %v, want retryable", err)
	}
	if out.Len() != 0 {
		t.Errorf("stdout = %q, want no running event after a bind failure", out.String())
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
	if !isFatal(err) || exitStatusFor(err) != exitFatal {
		t.Fatalf("exit status = %d, want %d (a rejected key never fixes itself)",
			exitStatusFor(err), exitFatal)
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
	cfg := mustParseConfig(t, `{
		"state_dir":"/tmp/tssp",
		"hostname":"dev-preview",
		"tags":["dev-preview"],
		"backend_addr":"127.0.0.1:3000"
	}`)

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

func TestExitStatusMapsErrorValues(t *testing.T) {
	for _, err := range []error{ErrConfig, ErrLocked, ErrHTTPSUnavailable, ErrAuthRejected} {
		if got := exitStatusFor(err); got != exitFatal {
			t.Errorf("exitStatusFor(%v) = %d, want %d", err, got, exitFatal)
		}
	}
	for _, err := range []error{ErrNotUp, ErrNoTCPForwards, ErrAlreadyServing, ErrClosed, errors.New("listener died")} {
		if got := exitStatusFor(err); got != exitRetry {
			t.Errorf("exitStatusFor(%v) = %d, want %d", err, got, exitRetry)
		}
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
	cfg, err := normalizeConfig(Config{StateDir: t.TempDir(), Hostname: "cancel-test"})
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
