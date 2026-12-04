package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/drewlyton/tssp"
	"tailscale.com/ipn/ipnstate"
)

func TestEmitterWritesCompactNDJSON(t *testing.T) {
	var buf bytes.Buffer
	out := newEmitter(&buf, false)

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
	out := newEmitter(&buf, false)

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

func TestEmitterEmitsQRWithLoginWhenEnabled(t *testing.T) {
	var buf bytes.Buffer
	out := newEmitter(&buf, true)

	first := "https://login.tailscale.com/a/one"
	out.notifyAuthURL(first)
	out.notifyAuthURL(first) // duplicate URL must not duplicate the QR
	out.notifyAuthURL("https://login.tailscale.com/a/two")

	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("lines = %d, want 4: %q", len(lines), buf.String())
	}

	var event qrEvent
	if err := json.Unmarshal([]byte(lines[1]), &event); err != nil {
		t.Fatalf("decode qr event: %v", err)
	}
	if event.Event != "qr" || event.URL != first {
		t.Errorf("event = %+v, want qr for %s", event, first)
	}
	if len(event.Lines) == 0 {
		t.Fatal("qr event has no lines")
	}
	if strings.Contains(strings.Join(event.Lines, ""), "\x1b") {
		t.Error("qr lines contain ANSI escapes; supervisors print them raw")
	}
	if !strings.Contains(lines[0], `"event":"login"`) {
		t.Errorf("first line = %q, want login", lines[0])
	}
	if !strings.Contains(lines[3], `"event":"qr"`) {
		t.Errorf("fourth line = %q, want qr", lines[3])
	}
}

func TestEmitterSkipsQRWhenDisabled(t *testing.T) {
	var buf bytes.Buffer
	out := newEmitter(&buf, false)

	out.notifyAuthURL("https://login.tailscale.com/a/one")

	if strings.Contains(buf.String(), `"event":"qr"`) {
		t.Errorf("stdout = %q, want no qr event", buf.String())
	}
}

// runningEventFor renders a status view into the wire event. Production renders
// only the Running snapshot OnServing hands over, so the status-side path exists
// for the frozen contract test, which pins that a status naming no self node
// cannot become an event.
func runningEventFor(status *ipnstate.Status, tls bool, forwards []tssp.TCPForward) (runningEvent, error) {
	running, err := tssp.RunningFromStatus(status, tls, forwards)
	if err != nil {
		return runningEvent{}, err
	}
	return runningEventFrom(running), nil
}
