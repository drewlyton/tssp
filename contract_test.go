package main

// This file pins the NDJSON subprocess contract and the human CLI output that
// supervisors and operators depend on. It exists to make the library extraction
// provable: every later stage moves code between packages and must leave every
// byte below unchanged.
//
// Nothing here exercises the library. These are assertions about what leaves
// stdout and what leaves the process, which is what ebb pins in
// `test/support/gateway_contract.json` and `test/support/gateway_events.ndjson`.

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
)

// eventLines decodes a newline-delimited stream into raw JSON objects, so a
// golden test compares key order and compactness as well as content.
func eventLines(t *testing.T, out string) []map[string]json.RawMessage {
	t.Helper()

	var lines []map[string]json.RawMessage
	for _, line := range bytes.Split([]byte(out), []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var decoded map[string]json.RawMessage
		if err := json.Unmarshal(line, &decoded); err != nil {
			t.Fatalf("stdout line %q is not a JSON object: %v", line, err)
		}
		lines = append(lines, decoded)
	}
	return lines
}

// goldenLine is one expected NDJSON line, written as the exact bytes tssp
// emits. Keeping them as strings rather than structs is the point: a renamed
// JSON key or an added field fails the test.
func assertGolden(t *testing.T, name, got string, want []string) {
	t.Helper()

	lines := bytes.Split([]byte(got), []byte("\n"))
	if len(lines) > 0 && len(bytes.TrimSpace(lines[len(lines)-1])) == 0 {
		lines = lines[:len(lines)-1]
	}
	if len(lines) != len(want) {
		t.Fatalf("%s: %d lines, want %d:\n%s", name, len(lines), len(want), got)
	}
	for i, expected := range want {
		if string(lines[i]) != expected {
			t.Errorf("%s line %d:\n got: %s\nwant: %s", name, i, lines[i], expected)
		}
	}
}

// TestContractLoginEvent pins the deduplicated login line: control re-reports
// the same URL while a node waits, and ebb logs each distinct URL once.
func TestContractLoginEvent(t *testing.T) {
	var buf bytes.Buffer
	out := newEmitter(&buf, false)

	out.notifyAuthURL("https://login.tailscale.com/a/abc123")
	out.notifyAuthURL("https://login.tailscale.com/a/abc123")
	out.notifyAuthURL("https://login.tailscale.com/a/def456")

	assertGolden(t, "login", buf.String(), []string{
		`{"event":"login","url":"https://login.tailscale.com/a/abc123"}`,
		`{"event":"login","url":"https://login.tailscale.com/a/def456"}`,
	})
}

// TestContractQREvent pins that the QR payload is a JSON array of printable
// rows with no ANSI escapes, emitted once per URL alongside login.
func TestContractQREvent(t *testing.T) {
	var buf bytes.Buffer
	out := newEmitter(&buf, true)

	out.notifyAuthURL("https://login.tailscale.com/a/abc123")

	lines := eventLines(t, buf.String())
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want login then qr:\n%s", len(lines), buf.String())
	}
	if string(lines[0]["event"]) != `"login"` {
		t.Errorf("first event = %s, want login", lines[0]["event"])
	}
	if string(lines[1]["event"]) != `"qr"` {
		t.Fatalf("second event = %s, want qr", lines[1]["event"])
	}
	if string(lines[1]["url"]) != `"https://login.tailscale.com/a/abc123"` {
		t.Errorf("qr url = %s", lines[1]["url"])
	}

	var rows []string
	if err := json.Unmarshal(lines[1]["lines"], &rows); err != nil {
		t.Fatalf("qr lines is not a string array: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("qr lines is empty")
	}
	for _, row := range rows {
		if bytes.ContainsRune([]byte(row), 0x1b) {
			t.Errorf("qr row has an ANSI escape: %q", row)
		}
	}
}

// TestContractRunningEvent pins the running object's exact key order and
// representation for the shapes ebb decodes.
func TestContractRunningEvent(t *testing.T) {
	expiry := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)

	cases := []struct {
		name  string
		event runningEvent
		want  string
	}{
		{
			name: "tls with tags and ports",
			event: runningEvent{
				Event:     "running",
				URL:       "https://ebb.example.ts.net",
				DNSName:   "ebb.example.ts.net",
				IPs:       []string{"100.64.0.1", "fd7a:115c:a1e0::1"},
				TLS:       true,
				Tags:      []string{"tag:ebb"},
				KeyExpiry: expiry.Format(time.RFC3339),
				TCP:       []tcpForwardEvent{{Listen: 5432, Target: "127.0.0.1:5432"}},
			},
			want: `{"event":"running","url":"https://ebb.example.ts.net","dns_name":"ebb.example.ts.net","ips":["100.64.0.1","fd7a:115c:a1e0::1"],"tls":true,"tags":["tag:ebb"],"key_expiry":"2027-01-02T03:04:05Z","tcp":[{"listen":5432,"target":"127.0.0.1:5432"}]}`,
		},
		{
			name: "plain http untagged",
			event: runningEvent{
				Event:   "running",
				URL:     "http://ebb.example.ts.net",
				DNSName: "ebb.example.ts.net",
				IPs:     []string{"100.64.0.1"},
				Tags:    []string{},
			},
			want: `{"event":"running","url":"http://ebb.example.ts.net","dns_name":"ebb.example.ts.net","ips":["100.64.0.1"],"tls":false,"tags":[]}`,
		},
		{
			name: "tcp only has no url",
			event: runningEvent{
				Event:   "running",
				DNSName: "mydb.example.ts.net",
				IPs:     []string{"100.64.0.2"},
				Tags:    []string{"tag:db"},
				TCP:     []tcpForwardEvent{{Listen: 5432, Target: "127.0.0.1:5432"}},
			},
			want: `{"event":"running","dns_name":"mydb.example.ts.net","ips":["100.64.0.2"],"tls":false,"tags":["tag:db"],"tcp":[{"listen":5432,"target":"127.0.0.1:5432"}]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			newEmitter(&buf, false).write(tc.event)
			assertGolden(t, tc.name, buf.String(), []string{tc.want})
		})
	}
}

// TestContractErrorEvent pins the terminal error line.
func TestContractErrorEvent(t *testing.T) {
	var buf bytes.Buffer
	newEmitter(&buf, false).error("control server unreachable")

	assertGolden(t, "error", buf.String(), []string{
		`{"event":"error","message":"control server unreachable"}`,
	})
}

// TestContractStderrIsNotStdout pins the split: a person's diagnostics go to
// stderr, and stdout carries only NDJSON, so a supervisor can decode every line.
func TestContractStderrIsNotStdout(t *testing.T) {
	var stdout, stderr bytes.Buffer

	if got := runMain(bytes.NewReader([]byte("not json\n")), &stdout, &stderr); got != exitFatal {
		t.Fatalf("exit status = %d, want %d", got, exitFatal)
	}
	if stderr.Len() == 0 {
		t.Error("stderr is empty, want the reason on stderr")
	}
	for _, line := range eventLines(t, stdout.String()) {
		if _, ok := line["event"]; !ok {
			t.Errorf("stdout line has no event key: %s", line)
		}
	}
}

// TestContractHumanOutput pins the lines a person sees at a terminal. It is the
// only stdout shape that is not NDJSON, and ebb never sees it.
func TestContractHumanOutput(t *testing.T) {
	cases := []struct {
		name  string
		event any
		want  string
	}{
		{
			name:  "running",
			event: runningEvent{Event: "running", URL: "https://pale-pebble-40.tailnet.ts.net", DNSName: "pale-pebble-40.tailnet.ts.net", Tags: []string{"tag:ebb"}},
			want:  "ready: https://pale-pebble-40.tailnet.ts.net\ntags:  tag:ebb",
		},
		{
			name:  "login",
			event: loginEvent{Event: "login", URL: "https://login.tailscale.com/a/abc123"},
			want:  "Open this URL to authorize the node:\n\n  https://login.tailscale.com/a/abc123\n",
		},
		{
			name:  "error",
			event: errorEvent{Event: "error", Message: "boom"},
			want:  "error: boom",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := humanLine(tc.event)
			if !ok {
				t.Fatalf("humanLine(%T) did not render", tc.event)
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// TestContractExitCodes pins the four statuses ebb and supervisors branch on.
// It duplicates a little of TestExitCodes on purpose: that test covers the
// classifier, this one covers the contract.
func TestContractExitCodes(t *testing.T) {
	// exitStatusFor classifies failures only; the clean exit is the caller's
	// "err == nil" branch, so 0 is asserted through the front ends below.
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"retryable listener death", errors.New("serve: listener failed"), exitRetry},
		{"fatal config", fatal(errors.New("config: bad")), exitFatal},
		{"wrapped fatal", fatal(errors.Join(errors.New("listen tls"), errors.New("no cert"))), exitFatal},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := exitStatusFor(tc.err); got != tc.want {
				t.Errorf("exitStatusFor(%v) = %d, want %d", tc.err, got, tc.want)
			}
		})
	}

	// A clean shutdown is exit 0 from the front end, not from the classifier.
	var stdout, stderr bytes.Buffer
	if got := runCLI([]string{"--version"}, bytes.NewReader(nil), &stdout, &stderr); got != 0 {
		t.Errorf("runCLI(--version) = %d, want 0", got)
	}
	if got := runCLI([]string{"--help"}, bytes.NewReader(nil), &stdout, &stderr); got != 0 {
		t.Errorf("runCLI(--help) = %d, want 0", got)
	}

	// 78 must never be 2: the Go runtime exits 2 on an unrecovered panic, and a
	// crash has to stay retryable.
	if exitFatal == 2 {
		t.Fatal("exitFatal is 2, which collides with the Go runtime's panic status")
	}
	if exitUsage == 0 || exitRetry == 0 {
		t.Fatal("a non-clean exit status is 0")
	}
}

// TestContractRunningRequiresSelf pins that a status without a self node is an
// error rather than a half-filled event.
func TestContractRunningRequiresSelf(t *testing.T) {
	if _, err := runningEventFor(&ipnstate.Status{}, false, nil); err == nil {
		t.Fatal("runningEventFor accepted a status with no self node")
	}
	if _, err := runningEventFor(nil, false, nil); err == nil {
		t.Fatal("runningEventFor accepted a nil status")
	}
}
