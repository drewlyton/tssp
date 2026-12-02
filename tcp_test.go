package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
)

// fakeTailnetForTCP binds real loopback listeners so a raw TCP relay can be
// exercised without a tailnet.
type fakeTailnetForTCP struct{ addrs map[string]net.Listener }

func (f *fakeTailnetForTCP) listen(network, addr string) (net.Listener, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	f.addrs[addr] = listener
	return listener, nil
}

func (f *fakeTailnetForTCP) Listen(network, addr string) (net.Listener, error) {
	return f.listen(network, addr)
}

func (f *fakeTailnetForTCP) ListenTLS(network, addr string) (net.Listener, error) {
	return f.listen(network, addr)
}

func TestTCPRelayForwardsBytesBothWays(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echo.Close()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()

	fake := &fakeTailnetForTCP{addrs: map[string]net.Listener{}}
	relay := newTCPRelay(t.Logf)
	forward := TCPForward{ListenPort: 5432, Backend: echo.Addr().String()}
	if err := relay.serve(fake, []TCPForward{forward}); err != nil {
		t.Fatalf("serve: %v", err)
	}
	defer relay.shutdown(time.Second)

	listener := fake.addrs[":5432"]
	if listener == nil {
		t.Fatal("relay did not bind :5432")
	}

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	if _, err := conn.Write([]byte("ping\n")); err != nil {
		t.Fatalf("write: %v", err)
	}

	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "ping\n" {
		t.Fatalf("read = %q, want ping\\n", buf)
	}
}

// A backend that is not listening yet must drop the connection, not kill the
// process: the app is someone else's responsibility and may still be starting.
func TestTCPRelaySurvivesUnreachableBackend(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	backend := closed.Addr().String()
	_ = closed.Close()

	fake := &fakeTailnetForTCP{addrs: map[string]net.Listener{}}
	relay := newTCPRelay(t.Logf)
	defer relay.shutdown(time.Second)

	if err := relay.serve(fake, []TCPForward{{ListenPort: 6000, Backend: backend}}); err != nil {
		t.Fatalf("serve: %v", err)
	}

	for attempt := 0; attempt < 2; attempt++ {
		conn, err := net.Dial("tcp", fake.addrs[":6000"].Addr().String())
		if err != nil {
			t.Fatalf("dial relay: %v", err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 1)
		if _, err := conn.Read(buf); err == nil {
			t.Fatal("read succeeded, want the relay to close a failed connection")
		}
		_ = conn.Close()
	}

	select {
	case err := <-relay.errs:
		t.Fatalf("relay reported a fatal error for an unreachable backend: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestTCPRelayBindsEveryForwardBeforeReporting(t *testing.T) {
	fake := &fakeTailnetForTCP{addrs: map[string]net.Listener{}}
	relay := newTCPRelay(t.Logf)
	defer relay.shutdown(time.Second)

	forwards := []TCPForward{
		{ListenPort: 5432, Backend: "127.0.0.1:5432"},
		{ListenPort: 6379, Backend: "127.0.0.1:6379"},
	}
	if err := relay.serve(fake, forwards); err != nil {
		t.Fatalf("serve: %v", err)
	}
	for _, forward := range forwards {
		if fake.addrs[":"+strconv.Itoa(forward.ListenPort)] == nil {
			t.Errorf("no listener bound for %d", forward.ListenPort)
		}
	}
}

func TestParseTCPForward(t *testing.T) {
	cases := map[string]string{
		"5432":                "5432=127.0.0.1:5432",
		"5432=127.0.0.1:5432": "5432=127.0.0.1:5432",
		"5433=127.0.0.1:5432": "5433=127.0.0.1:5432",
		" 5432 ":              "5432=127.0.0.1:5432",
		"5432=[::1]:5432":     "5432=[::1]:5432",
	}
	for raw, want := range cases {
		forward, err := parseTCPForward(raw)
		if err != nil {
			t.Errorf("parseTCPForward(%q): %v", raw, err)
			continue
		}
		if got := forward.String(); got != want {
			t.Errorf("parseTCPForward(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestParseTCPForwardRejectsBadInput(t *testing.T) {
	for _, raw := range []string{
		"", "0", "70000", "abc", "5432=", "5432=nothost", "=127.0.0.1:5432",
		"5432=127.0.0.1", "5432=user@127.0.0.1:5432",
	} {
		if _, err := parseTCPForward(raw); err == nil {
			t.Errorf("parseTCPForward(%q) succeeded, want error", raw)
		}
	}
}

func TestValidateTCPForwardsReservesHTTPPorts(t *testing.T) {
	forwards := []TCPForward{{ListenPort: 80, Backend: "127.0.0.1:8080"}}
	if err := validateTCPForwards(forwards, true); err == nil {
		t.Fatal("validateTCPForwards accepted port 80 alongside an HTTP backend")
	}
	// Without HTTP the same forward is fine: a TCP-only node owns every port.
	if err := validateTCPForwards(forwards, false); err != nil {
		t.Fatalf("validateTCPForwards: %v", err)
	}
}

func TestRunningEventCarriesTCPForwards(t *testing.T) {
	status := syntheticStatus(true, []string{"db.tailnet.ts.net"})
	status.Self = &ipnstate.PeerStatus{DNSName: "db.tailnet.ts.net."}

	event, err := runningEventFor(status, false, []TCPForward{
		{ListenPort: 5432, Backend: "127.0.0.1:5432"},
	})
	if err != nil {
		t.Fatalf("runningEventFor: %v", err)
	}
	if event.URL != "" {
		t.Errorf("URL = %q, want empty for a TCP-only node", event.URL)
	}
	if len(event.TCP) != 1 || event.TCP[0].Listen != 5432 {
		t.Fatalf("TCP = %+v", event.TCP)
	}

	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !bytes.Contains(encoded, []byte(`"tcp":[{"listen":5432,"backend":"127.0.0.1:5432"}]`)) {
		t.Errorf("encoded event = %s, want the tcp list", encoded)
	}
	// A TCP-only node must not carry an empty url key, which a supervisor
	// would print as a broken link.
	if bytes.Contains(encoded, []byte(`"url":""`)) {
		t.Errorf("encoded event = %s, want url omitted", encoded)
	}
}

func TestHTTPProxyStillWorksAlongsideTCP(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()

	backendURL := mustParseURL(t, backend.URL)
	handler := newProxyHandler(proxyConfig{Backend: backendURL, Logf: t.Logf})
	proxy := httptest.NewServer(handler)
	defer proxy.Close()

	response, err := proxy.Client().Get(proxy.URL + "/mixed")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if string(body) != "ok" {
		t.Errorf("body = %q", body)
	}
}

func TestLockExcludesASecondProcess(t *testing.T) {
	dir := t.TempDir()

	first, err := acquireStateLock(dir)
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}

	if _, err := acquireStateLock(dir); !errors.Is(err, errNodeDirLocked) {
		t.Fatalf("second acquire error = %v, want errNodeDirLocked", err)
	}

	first.release()

	second, err := acquireStateLock(dir)
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	second.release()
}

func TestStateLockCreatesTheNodeDirectory(t *testing.T) {
	base := t.TempDir()
	dir := base + "/nested/node"

	lock, err := acquireStateLock(dir)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer lock.release()

	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		t.Fatalf("node directory was not created: %v", err)
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return parsed
}
