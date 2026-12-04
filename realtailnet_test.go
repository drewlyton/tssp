//go:build tailscale

// This test talks to a real Tailscale control plane. It is excluded from the
// default build because CI has no auth key and creating a node is a real,
// externally visible action. Run it by hand:
//
//	TSSP_TEST_AUTHKEY=tskey-auth-... go test -tags tailscale -run TestRealTailnet -v
//
// Optional:
//
//	TSSP_TEST_HOSTNAME=tssp-e2e-<unique>   (defaults to a timestamped name)
//	TSSP_TEST_TAGS=tag:dev-preview         (comma separated)
//	TSSP_TEST_HTTPS=auto                   (auto, on, or off; default auto)
package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRealTailnet(t *testing.T) {
	authKey := os.Getenv("TSSP_TEST_AUTHKEY")
	if authKey == "" {
		t.Skip("set TSSP_TEST_AUTHKEY to run the real-tailnet test")
	}

	hostname := os.Getenv("TSSP_TEST_HOSTNAME")
	if hostname == "" {
		hostname = fmt.Sprintf("tssp-e2e-%d", time.Now().UnixNano()%1_000_000_000)
	}
	httpsMode := os.Getenv("TSSP_TEST_HTTPS")
	if httpsMode == "" {
		httpsMode = HTTPSAuto.String()
	}

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend-Host", r.Host)
		w.Header().Set("X-Backend-Proto", r.Header.Get("X-Forwarded-Proto"))
		fmt.Fprint(w, "ok-from-backend")
	}))
	defer backend.Close()

	served := make(chan Running, 1)
	cfg := WireConfig{
		StateDir:    t.TempDir(),
		Hostname:    hostname,
		AuthKey:     authKey,
		HTTPS:       httpsMode,
		BackendAddr: strings.TrimPrefix(backend.URL, "http://"),
	}.Config()
	cfg.OnServing = func(running Running) {
		served <- running
	}

	node, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer node.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	if err := node.Up(ctx); err != nil {
		t.Fatalf("connect to tailnet: %v", err)
	}
	dnsName := node.DNSName()
	if dnsName == "" {
		t.Fatalf("node came up without a DNS name: %+v", node.IPs())
	}
	t.Logf("node came up as %s (%v), https=%s", dnsName, node.IPs(), cfg.HTTPS)

	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("parse backend URL: %v", err)
	}
	handler := proxyHandler(proxyConfig{Target: backendURL, Logf: t.Logf})

	// Exercise the real Up -> Serve -> OnServing path, not a hand-built
	// listener that bypasses it.
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- node.Serve(ctx, handler)
	}()

	var running Running
	select {
	case running = <-served:
	case err := <-serveErr:
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(running.URL, dnsName) {
		t.Fatalf("running = %+v, want URL for %s", running, dnsName)
	}
	t.Logf("emitted: %+v", running)

	port := "80"
	scheme := "http"
	if running.TLS {
		port = "443"
		scheme = "https"
	}

	if len(node.IPs()) == 0 {
		t.Fatal("status has no tailnet IP to dial")
	}
	ip := node.IPs()[0]
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return node.server.Dial(ctx, network, net.JoinHostPort(ip, port))
		},
		// The transport default is 10s. The first TLS handshake can include
		// ACME issuance, which is slower than a normal handshake.
		TLSHandshakeTimeout: 2 * time.Minute,
	}
	if running.TLS {
		transport.TLSClientConfig = &tls.Config{ServerName: dnsName}
	}
	// The first HTTPS request can block while tsnet performs the DNS-01
	// challenge and fetches the certificate. Give it room beyond one handshake.
	client := &http.Client{Transport: transport, Timeout: 2 * time.Minute}

	var response *http.Response
	for attempt := 1; attempt <= 3; attempt++ {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+dnsName+"/health", nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		response, err = client.Do(request)
		if err == nil {
			break
		}
		t.Logf("request attempt %d failed: %v", attempt, err)
		if attempt < 3 {
			time.Sleep(2 * time.Second)
		}
	}
	if response == nil {
		t.Fatal("request through node failed after 3 attempts")
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK || string(body) != "ok-from-backend" {
		t.Fatalf("response = %d %q, want 200 ok-from-backend", response.StatusCode, body)
	}
	if got := response.Header.Get("X-Backend-Host"); got != dnsName {
		t.Errorf("backend Host = %q, want %q", got, dnsName)
	}
	if got := response.Header.Get("X-Backend-Proto"); got != scheme {
		t.Errorf("X-Forwarded-Proto = %q, want %q", got, scheme)
	}

	if running.TLS {
		redirectTransport := &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return node.server.Dial(ctx, network, net.JoinHostPort(ip, "80"))
			},
		}
		redirectClient := &http.Client{
			Transport: redirectTransport,
			Timeout:   30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		redirectRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+dnsName+"/health?redirect=1", nil)
		if err != nil {
			t.Fatalf("new redirect request: %v", err)
		}
		redirectResponse, err := redirectClient.Do(redirectRequest)
		if err != nil {
			t.Fatalf("redirect request through :80: %v", err)
		}
		defer redirectResponse.Body.Close()
		if redirectResponse.StatusCode != http.StatusPermanentRedirect {
			t.Errorf(":80 status = %d, want 308", redirectResponse.StatusCode)
		}
		if want := "https://" + dnsName + "/health?redirect=1"; redirectResponse.Header.Get("Location") != want {
			t.Errorf("Location = %q, want %q", redirectResponse.Header.Get("Location"), want)
		}
	}

	cancel()
	if err := <-serveErr; err != nil {
		t.Errorf("serve: %v", err)
	}
}
