package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestEmitterWritesCompactNDJSON(t *testing.T) {
	var buf bytes.Buffer
	out := newEmitter(&buf)

	out.write(runningEvent{
		Event:   "running",
		URL:     "https://preview.tailnet.ts.net",
		DNSName: "preview.tailnet.ts.net",
		IPs:     []string{"100.64.0.7"},
		TLS:     true,
		Tags:    []string{"tag:dev-preview"},
	})
	out.error("upstream <offline> & unreachable")

	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2: %q", len(lines), buf.String())
	}
	if strings.Contains(lines[0], "\n") {
		t.Error("first event contains an embedded newline")
	}
	if !strings.Contains(lines[0], `"event":"running"`) {
		t.Errorf("first line = %q", lines[0])
	}
	// SetEscapeHTML(false) keeps a diagnostic readable instead of turning it
	// into \u003c and \u0026.
	if !strings.Contains(lines[1], "upstream <offline> & unreachable") {
		t.Errorf("second line = %q", lines[1])
	}
}

func TestEmitterDeduplicatesLoginURLs(t *testing.T) {
	var buf bytes.Buffer
	out := newEmitter(&buf)

	out.notifyAuthURL("https://login.tailscale.com/a/one")
	out.notifyAuthURL("https://login.tailscale.com/a/one")
	out.notifyAuthURL("")
	out.notifyAuthURL("https://login.tailscale.com/a/two")

	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2: %q", len(lines), buf.String())
	}
	if !strings.Contains(lines[0], `"event":"login"`) ||
		!strings.Contains(lines[0], `"url":"https://login.tailscale.com/a/one"`) {
		t.Errorf("first line = %q", lines[0])
	}
	if !strings.Contains(lines[1], `/a/two`) {
		t.Errorf("second line = %q", lines[1])
	}
}
