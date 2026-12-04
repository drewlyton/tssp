package proxy

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drewlyton/tssp"
)

type recordedRequest struct {
	Host    string      `json:"host"`
	Path    string      `json:"path"`
	Headers http.Header `json:"headers"`
}

func echoBackend(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(recordedRequest{
			Host:    r.Host,
			Path:    r.URL.Path,
			Headers: r.Header.Clone(),
		})
	}))
	t.Cleanup(server.Close)
	return server
}

// whoisResolver is the WhoIs callback Config takes: production passes
// tssp.Node.WhoIs, and the tests inject a fake so the proxy needs no tailnet.
type whoisResolver = func(context.Context, string) (tssp.UserIdentity, error)

func whoisReturning(user tssp.UserIdentity) whoisResolver {
	return func(context.Context, string) (tssp.UserIdentity, error) {
		return user, nil
	}
}

func testIdentity() *tssp.IdentityConfig {
	return &tssp.IdentityConfig{
		LoginHeader:   "Tailscale-User-Login",
		NameHeader:    "Tailscale-User-Name",
		UserIDHeader:  "X-Ebb-Tailscale-User-Id",
		SecretHeader:  "X-Ebb-Tailscale-Secret",
		Secret:        "s3cret",
		StripPrefixes: []string{"tailscale-", "x-ebb-tailscale-"},
		StripHeaders:  []string{"x-ebb-actor-id"},
	}
}

// newTestProxy uses TLS so the proxy sees the inbound TLS state and therefore
// writes X-Forwarded-Proto: https, which is what a real tsnet ListenTLS peer
// looks like.
func newTestProxy(t *testing.T, backendURL string, identity *tssp.IdentityConfig, whois whoisResolver) *httptest.Server {
	t.Helper()
	backend, err := url.Parse(backendURL)
	if err != nil {
		t.Fatalf("parse backend URL: %v", err)
	}
	server := httptest.NewTLSServer(Handler(Config{
		Target:   backend,
		Identity: identity,
		WhoIs:    whois,
		Logf:     t.Logf,
	}))
	t.Cleanup(server.Close)
	return server
}

func newPlainTestProxy(t *testing.T, backendURL string, identity *tssp.IdentityConfig, whois whoisResolver) *httptest.Server {
	t.Helper()
	backend, err := url.Parse(backendURL)
	if err != nil {
		t.Fatalf("parse backend URL: %v", err)
	}
	server := httptest.NewServer(Handler(Config{
		Target:   backend,
		Identity: identity,
		WhoIs:    whois,
		Logf:     t.Logf,
	}))
	t.Cleanup(server.Close)
	return server
}

func getThroughProxy(t *testing.T, proxy *httptest.Server, path string, mutate func(*http.Request)) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, proxy.URL+path, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if mutate != nil {
		mutate(request)
	}
	client := proxy.Client()
	client.Timeout = 10 * time.Second
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	t.Cleanup(func() { _ = response.Body.Close() })
	return response
}

func TestProxyInjectsIdentityAndStripsSpoofedHeaders(t *testing.T) {
	backend := echoBackend(t)
	proxy := newTestProxy(t, backend.URL, testIdentity(), whoisReturning(tssp.UserIdentity{
		UserID:      42,
		LoginName:   "alice@example.com",
		DisplayName: "Alice",
	}))

	response := getThroughProxy(t, proxy, "/sync/identity", func(r *http.Request) {
		r.Host = "preview.tailnet.ts.net"
		r.Header.Set("Tailscale-User-Login", "mallory@example.com")
		r.Header.Set("tailscale-user-name", "Mallory")
		r.Header.Set("X-Ebb-Tailscale-Secret", "guessed")
		r.Header.Set("X-Ebb-Tailscale-User-Id", "999")
		r.Header.Set("X-Ebb-Actor-Id", "mallory")
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
		r.Header.Set("X-Forwarded-Host", "spoofed.example")
		r.Header.Set("X-Forwarded-Proto", "http")
		r.Header.Set("X-Keep", "kept")
	})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}

	var recorded recordedRequest
	if err := json.NewDecoder(response.Body).Decode(&recorded); err != nil {
		t.Fatalf("decode backend request: %v", err)
	}

	if recorded.Path != "/sync/identity" {
		t.Errorf("path = %q, want /sync/identity", recorded.Path)
	}
	if recorded.Host != "preview.tailnet.ts.net" {
		t.Errorf("host = %q, want the inbound host", recorded.Host)
	}

	headers := recorded.Headers
	for name, want := range map[string]string{
		"Tailscale-User-Login":    "alice@example.com",
		"Tailscale-User-Name":     "Alice",
		"X-Ebb-Tailscale-User-Id": "42",
		"X-Ebb-Tailscale-Secret":  "s3cret",
		"X-Forwarded-Proto":       "https",
		"X-Forwarded-Host":        "preview.tailnet.ts.net",
		"X-Keep":                  "kept",
	} {
		if got := headers.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
		if values := headers.Values(name); len(values) > 1 {
			t.Errorf("%s sent %d values (%v), want one", name, len(values), values)
		}
	}

	if got := headers.Get("X-Ebb-Actor-Id"); got != "" {
		t.Errorf("X-Ebb-Actor-Id = %q, want it stripped", got)
	}
	// The peer's own forwarding headers are dropped, not appended to: the
	// backend has to see the address this gateway accepted.
	if got := headers.Values("X-Forwarded-For"); len(got) != 1 || strings.Contains(got[0], "203.0.113.9") {
		t.Errorf("X-Forwarded-For = %v, want only the proxied client address", got)
	}
}

func TestProxySetsHTTPForwardedProtoWhenInboundIsPlain(t *testing.T) {
	backend := echoBackend(t)
	proxy := newPlainTestProxy(t, backend.URL, nil, nil)

	response := getThroughProxy(t, proxy, "/plain", func(r *http.Request) {
		r.Host = "preview.tailnet.ts.net"
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Forwarded-Host", "spoofed.example")
	})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}

	var recorded recordedRequest
	if err := json.NewDecoder(response.Body).Decode(&recorded); err != nil {
		t.Fatalf("decode backend request: %v", err)
	}
	if recorded.Host != "preview.tailnet.ts.net" {
		t.Errorf("host = %q, want the inbound host", recorded.Host)
	}
	if got := recorded.Headers.Get("X-Forwarded-Proto"); got != "http" {
		t.Errorf("X-Forwarded-Proto = %q, want http for a plain inbound request", got)
	}
	if got := recorded.Headers.Get("X-Forwarded-Host"); got != "preview.tailnet.ts.net" {
		t.Errorf("X-Forwarded-Host = %q", got)
	}
}

func TestProxyOmitsAbsentProfileFieldsAndStripsTheirSpoofs(t *testing.T) {
	backend := echoBackend(t)
	identity := testIdentity()
	identity.Secret = "" // so the secret header is stripped but not re-injected
	proxy := newTestProxy(t, backend.URL, identity, whoisReturning(tssp.UserIdentity{
		LoginName: "bob@example.com",
	}))

	response := getThroughProxy(t, proxy, "/sync", func(r *http.Request) {
		r.Header.Set("Tailscale-User-Name", "Mallory")
		r.Header.Set("X-Ebb-Tailscale-User-Id", "999")
		r.Header.Set("X-Ebb-Tailscale-Secret", "guessed")
	})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}

	var recorded recordedRequest
	if err := json.NewDecoder(response.Body).Decode(&recorded); err != nil {
		t.Fatalf("decode backend request: %v", err)
	}

	if got := recorded.Headers.Get("Tailscale-User-Login"); got != "bob@example.com" {
		t.Errorf("Tailscale-User-Login = %q", got)
	}
	for _, name := range []string{"Tailscale-User-Name", "X-Ebb-Tailscale-User-Id", "X-Ebb-Tailscale-Secret"} {
		if got := recorded.Headers.Get(name); got != "" {
			t.Errorf("%s = %q, want omitted and stripped", name, got)
		}
	}
}

func TestProxyForbidsPeersWithoutIdentity(t *testing.T) {
	cases := map[string]whoisResolver{
		"nil identity": func(context.Context, string) (tssp.UserIdentity, error) {
			return tssp.UserIdentity{}, nil
		},
		"tagged peer": func(context.Context, string) (tssp.UserIdentity, error) {
			return tssp.UserIdentity{}, nil
		},
		"empty login": whoisReturning(tssp.UserIdentity{DisplayName: "Tagged"}),
	}

	for name, whois := range cases {
		t.Run(name, func(t *testing.T) {
			proxy := newTestProxy(t, echoBackend(t).URL, testIdentity(), whois)

			response := getThroughProxy(t, proxy, "/sync", nil)
			if response.StatusCode != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502", response.StatusCode)
			}
		})
	}
}

func TestProxyTreatsWhoIsFailureAsBadGateway(t *testing.T) {
	proxy := newTestProxy(t, echoBackend(t).URL, testIdentity(), func(context.Context, string) (tssp.UserIdentity, error) {
		return tssp.UserIdentity{}, errors.New("peer not found")
	})

	response := getThroughProxy(t, proxy, "/sync", nil)
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", response.StatusCode)
	}
}

func TestProxyWithoutIdentityForwardsUnchangedAndSkipsWhoIs(t *testing.T) {
	backend := echoBackend(t)
	proxy := newTestProxy(t, backend.URL, nil, func(context.Context, string) (tssp.UserIdentity, error) {
		t.Error("WhoIs was called although identity injection is disabled")
		return tssp.UserIdentity{}, errors.New("unexpected")
	})

	response := getThroughProxy(t, proxy, "/plain", func(r *http.Request) {
		r.Header.Set("Tailscale-User-Login", "mallory@example.com")
		r.Header.Set("X-Ebb-Actor-Id", "mallory")
	})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}

	var recorded recordedRequest
	if err := json.NewDecoder(response.Body).Decode(&recorded); err != nil {
		t.Fatalf("decode backend request: %v", err)
	}
	if got := recorded.Headers.Get("Tailscale-User-Login"); got != "mallory@example.com" {
		t.Errorf("Tailscale-User-Login = %q, want the client value unchanged", got)
	}
	if got := recorded.Headers.Get("X-Ebb-Actor-Id"); got != "mallory" {
		t.Errorf("X-Ebb-Actor-Id = %q, want the client value unchanged", got)
	}
}

func TestProxyReturnsBadGatewayWhenBackendIsUnreachable(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	unreachable := "http://" + listener.Addr().String()
	_ = listener.Close()

	proxy := newTestProxy(t, unreachable, testIdentity(), whoisReturning(tssp.UserIdentity{
		LoginName: "alice@example.com",
	}))

	response := getThroughProxy(t, proxy, "/sync", nil)
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", response.StatusCode)
	}
}

func TestProxyStreamsSSEIncrementally(t *testing.T) {
	var releaseOnce sync.Once
	release := make(chan struct{})
	releaseChunks := func() { releaseOnce.Do(func() { close(release) }) }

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("backend response writer cannot flush")
			return
		}
		fmt.Fprint(w, "data: chunk-a\n\n")
		flusher.Flush()
		<-release
		fmt.Fprint(w, "data: chunk-b\n\n")
		flusher.Flush()
	}))
	t.Cleanup(backend.Close)
	t.Cleanup(releaseChunks)

	proxy := newTestProxy(t, backend.URL, nil, nil)
	client := proxy.Client()
	client.Timeout = 15 * time.Second

	response, err := client.Get(proxy.URL + "/events")
	if err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}

	reader := bufio.NewReader(response.Body)
	firstChunk := make(chan string, 1)
	go func() {
		line, _ := reader.ReadString('\n')
		firstChunk <- line
	}()

	select {
	case line := <-firstChunk:
		if !strings.Contains(line, "chunk-a") {
			t.Fatalf("first line = %q, want chunk-a", line)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("chunk-a did not arrive before the backend wrote chunk-b")
	}

	releaseChunks()

	rest, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read remainder: %v", err)
	}
	if !strings.Contains(string(rest), "chunk-b") {
		t.Fatalf("remainder = %q, want chunk-b", rest)
	}
}

func TestProxyUpgradesWebsocketAndKeepsIdentity(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "not an upgrade", http.StatusBadRequest)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "cannot hijack", http.StatusInternalServerError)
			return
		}
		conn, buf, err := hijacker.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()

		fmt.Fprintf(buf, "HTTP/1.1 101 Switching Protocols\r\n"+
			"Connection: Upgrade\r\n"+
			"Upgrade: websocket\r\n"+
			"Sec-WebSocket-Accept: %s\r\n"+
			"X-Seen-Login: %s\r\n"+
			"X-Seen-Host: %s\r\n\r\n",
			websocketAccept(r.Header.Get("Sec-WebSocket-Key")),
			r.Header.Get("Tailscale-User-Login"),
			r.Host)
		if err := buf.Flush(); err != nil {
			return
		}

		line, err := buf.ReadString('\n')
		if err != nil {
			return
		}
		fmt.Fprintf(buf, "echo:%s", line)
		_ = buf.Flush()
	}))
	t.Cleanup(backend.Close)

	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("parse backend URL: %v", err)
	}
	proxy := httptest.NewServer(Handler(Config{
		Target:   backendURL,
		Identity: testIdentity(),
		WhoIs: whoisReturning(tssp.UserIdentity{
			UserID:      42,
			LoginName:   "alice@example.com",
			DisplayName: "Alice",
		}),
		Logf: t.Logf,
	}))
	t.Cleanup(proxy.Close)

	conn, err := net.Dial("tcp", strings.TrimPrefix(proxy.URL, "http://"))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	fmt.Fprint(conn, "GET /socket HTTP/1.1\r\n"+
		"Host: preview.tailnet.ts.net\r\n"+
		"Connection: Upgrade\r\n"+
		"Upgrade: websocket\r\n"+
		"Sec-WebSocket-Version: 13\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")

	reader := bufio.NewReader(conn)
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	if !strings.Contains(statusLine, "101 Switching Protocols") {
		t.Fatalf("status line = %q, want 101", statusLine)
	}

	headers := http.Header{}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read response headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
		name, value, found := strings.Cut(strings.TrimRight(line, "\r\n"), ":")
		if found {
			headers.Add(strings.TrimSpace(name), strings.TrimSpace(value))
		}
	}
	if got := headers.Get("X-Seen-Login"); got != "alice@example.com" {
		t.Errorf("X-Seen-Login = %q, want the injected identity", got)
	}
	if got := headers.Get("X-Seen-Host"); got != "preview.tailnet.ts.net" {
		t.Errorf("X-Seen-Host = %q, want the inbound host preserved", got)
	}

	if _, err := fmt.Fprint(conn, "ping\n"); err != nil {
		t.Fatalf("write after upgrade: %v", err)
	}
	echo, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if echo != "echo:ping\n" {
		t.Fatalf("echo = %q, want echo:ping", echo)
	}
}

func websocketAccept(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func TestStripIdentityHeadersHandlesCaseAndPrefixes(t *testing.T) {
	identity := testIdentity()
	header := http.Header{
		"tailscale-user-login":   {"spoofed"},
		"TAILSCALE-USER-NAME":    {"spoofed"},
		"X-EBB-TAILSCALE-SECRET": {"spoofed"},
		"X-Ebb-Tailscale-Other":  {"spoofed"},
		"Tailscale-Node-Name":    {"spoofed"},
		"X-Ebb-Actor-Id":         {"spoofed"},
		"x-ebb-actor-id":         {"spoofed"},
		"X-Keep":                 {"kept"},
		"X-Forwarded-Proto":      {"https"},
	}

	stripIdentityHeaders(header, identity)

	if len(header) != 2 {
		t.Fatalf("headers = %v, want only X-Keep and X-Forwarded-Proto", header)
	}
	if got := header.Get("X-Keep"); got != "kept" {
		t.Errorf("X-Keep = %q", got)
	}
	if got := header.Get("X-Forwarded-Proto"); got != "https" {
		t.Errorf("X-Forwarded-Proto = %q", got)
	}
}

func TestInjectIdentityFormatsUserIDAndSkipsEmptyFields(t *testing.T) {
	identity := testIdentity()
	header := http.Header{}

	injectIdentity(header, identity, tssp.UserIdentity{
		UserID:      123456789,
		LoginName:   "alice@example.com",
		DisplayName: "",
	})

	if got := header.Get("Tailscale-User-Login"); got != "alice@example.com" {
		t.Errorf("login = %q", got)
	}
	if got := header.Get("X-Ebb-Tailscale-User-Id"); got != "123456789" {
		t.Errorf("user id = %q", got)
	}
	if got := header.Get("X-Ebb-Tailscale-Secret"); got != "s3cret" {
		t.Errorf("secret = %q", got)
	}
	if _, ok := header["Tailscale-User-Name"]; ok {
		t.Error("name header present for an empty display name")
	}
}

// TestHTTPProxyStillWorksAlongsideTCP keeps the mixed-surface case covered: a
// node that publishes raw TCP forwards still serves HTTP through the same
// handler, and neither path depends on the other.
func TestHTTPProxyStillWorksAlongsideTCP(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()

	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("parse backend URL: %v", err)
	}
	proxyServer := httptest.NewServer(Handler(Config{Target: backendURL, Logf: t.Logf}))
	defer proxyServer.Close()

	response, err := proxyServer.Client().Get(proxyServer.URL + "/mixed")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if string(body) != "ok" {
		t.Errorf("body = %q", body)
	}
}
