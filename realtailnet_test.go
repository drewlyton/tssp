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
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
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
		httpsMode = httpsAuto
	}

	rawConfig, err := json.Marshal(map[string]any{
		"state_dir":    t.TempDir(),
		"hostname":     hostname,
		"auth_key":     authKey,
		"tags":         splitTags(os.Getenv("TSSP_TEST_TAGS")),
		"https":        httpsMode,
		"backend_addr": "127.0.0.1:1", // replaced below once the backend is up
	})
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend-Host", r.Host)
		w.Header().Set("X-Backend-Proto", r.Header.Get("X-Forwarded-Proto"))
		fmt.Fprint(w, "ok-from-backend")
	}))
	defer backend.Close()

	var config map[string]any
	if err := json.Unmarshal(rawConfig, &config); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	config["backend_addr"] = strings.TrimPrefix(backend.URL, "http://")
	rawConfig, _ = json.Marshal(config)

	cfg, err := parseConfig(rawConfig)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	t.Logf("node %q in %s, https=%s, tags=%v", cfg.Hostname, cfg.NodeDir(), cfg.HTTPS, cfg.Tags)

	server := newTailscaleServer(cfg, t.Logf)
	if os.Getenv("TSSP_TEST_VERBOSE") != "" {
		server.Logf = t.Logf
	}
	defer server.Close()
	if err := server.Start(); err != nil {
		t.Fatalf("start tsnet: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	status, err := server.Up(ctx)
	if err != nil {
		t.Fatalf("connect to tailnet: %v", err)
	}
	if status.Self == nil || status.Self.DNSName == "" {
		t.Fatalf("status has no self DNS name: %+v", status.Self)
	}
	dnsName := strings.TrimSuffix(status.Self.DNSName, ".")
	t.Logf("node came up as %s (%v)", dnsName, status.TailscaleIPs)

	backendURL, err := parseBackend(backend.URL)
	if err != nil {
		t.Fatalf("parse backend URL: %v", err)
	}
	handler := newProxyHandler(proxyConfig{Backend: backendURL, Logf: t.Logf})

	// Exercise the real plan -> bind -> running path, not a hand-built
	// listener that bypasses it.
	var out bytes.Buffer
	servers := &httpServers{logf: t.Logf, errs: make(chan error, 1)}
	defer servers.shutdown()
	relay := newTCPRelay(t.Logf)
	defer relay.shutdown(time.Second)
	if err := bindAndReport(server, servers, relay, cfg, status, handler, newEmitter(&out, false)); err != nil {
		t.Fatalf("serve: %v", err)
	}

	event := decodeRunningEvent(t, &out)
	if !strings.Contains(event.URL, dnsName) {
		t.Fatalf("running event = %+v, want URL for %s", event, dnsName)
	}
	t.Logf("emitted: %+v", event)

	port := "80"
	scheme := "http"
	if event.TLS {
		port = "443"
		scheme = "https"
	}

	if len(status.TailscaleIPs) == 0 {
		t.Fatal("status has no tailnet IP to dial")
	}
	ip := status.TailscaleIPs[0]
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return server.Dial(ctx, network, net.JoinHostPort(ip.String(), port))
		},
		// The transport default is 10s. The first TLS handshake can include
		// ACME issuance, which is slower than a normal handshake.
		TLSHandshakeTimeout: 2 * time.Minute,
	}
	if event.TLS {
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

	if event.TLS {
		redirectTransport := &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return server.Dial(ctx, network, net.JoinHostPort(ip.String(), "80"))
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
}

func splitTags(raw string) []string {
	var tags []string
	for _, tag := range strings.Split(raw, ",") {
		if tag = strings.TrimSpace(tag); tag != "" {
			tags = append(tags, tag)
		}
	}
	return tags
}

func parseBackend(raw string) (*url.URL, error) {
	return url.Parse(raw)
}
