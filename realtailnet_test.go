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

	plan, err := planHTTPS(cfg.HTTPS, status)
	if err != nil {
		t.Fatalf("planHTTPS: %v", err)
	}
	event, err := runningEventFor(status, plan.TLS)
	if err != nil {
		t.Fatalf("runningEventFor: %v", err)
	}
	if event.Event != "running" || !strings.Contains(event.URL, dnsName) {
		t.Fatalf("running event = %+v, want URL for %s", event, dnsName)
	}
	t.Logf("would emit: %+v", event)

	backendURL, err := parseBackend(backend.URL)
	if err != nil {
		t.Fatalf("parse backend URL: %v", err)
	}
	handler := newProxyHandler(proxyConfig{Backend: backendURL, Logf: t.Logf})

	var listener net.Listener
	port := "80"
	scheme := "http"
	if plan.TLS {
		port = "443"
		scheme = "https"
		listener, err = server.ListenTLS("tcp", ":"+port)
	} else {
		listener, err = server.Listen("tcp", ":"+port)
	}
	if err != nil {
		t.Fatalf("listen on :%s: %v", port, err)
	}
	defer listener.Close()

	httpServer := &http.Server{Handler: handler}
	go httpServer.Serve(listener)
	defer httpServer.Close()

	if len(status.TailscaleIPs) == 0 {
		t.Fatal("status has no tailnet IP to dial")
	}
	ip := status.TailscaleIPs[0]
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return server.Dial(ctx, network, net.JoinHostPort(ip.String(), port))
		},
	}
	if plan.TLS {
		transport.TLSClientConfig = &tls.Config{ServerName: dnsName}
	}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+dnsName+"/health", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("request through node: %v", err)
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
