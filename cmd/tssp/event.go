package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/drewlyton/tssp"
	"github.com/mdp/qrterminal/v3"
)

type loginEvent struct {
	Event string `json:"event"`
	URL   string `json:"url"`
}

// qrEvent mirrors the event ebb's existing gateway emits: the same URL plus
// half-block lines the supervisor can print raw without a logger prefix.
type qrEvent struct {
	Event string   `json:"event"`
	URL   string   `json:"url"`
	Lines []string `json:"lines"`
}

type runningEvent struct {
	Event string `json:"event"`
	// URL is the HTTP URL, empty for a TCP-only node.
	URL       string   `json:"url,omitempty"`
	DNSName   string   `json:"dns_name"`
	IPs       []string `json:"ips"`
	TLS       bool     `json:"tls"`
	Tags      []string `json:"tags"`
	KeyExpiry string   `json:"key_expiry,omitempty"`
	// TCP lists the published raw TCP forwards, omitted when there are none.
	TCP []tcpForwardEvent `json:"tcp,omitempty"`
}

type errorEvent struct {
	Event   string `json:"event"`
	Message string `json:"message"`
}

// tcpForwardEvent is the wire form of a forward in the running event.
type tcpForwardEvent struct {
	Listen int    `json:"listen"`
	Target string `json:"target"`
}

func tcpEvents(forwards []tssp.TCPForward) []tcpForwardEvent {
	if len(forwards) == 0 {
		return nil
	}
	events := make([]tcpForwardEvent, 0, len(forwards))
	for _, forward := range forwards {
		events = append(events, tcpForwardEvent{Listen: forward.ListenPort, Target: forward.Target})
	}
	return events
}

// emitter publishes the only thing tssp is allowed to put on stdout: one
// compact JSON object per line. Human-readable logging goes to stderr.
//
// Control re-reports the same auth URL while a node waits for authorization,
// so login lines (and their QR rendering) are deduplicated by URL here as well
// as on the Node. The Node's callback only fires once per distinct URL, but
// direct callers and the contract tests hand the same URL to notifyAuthURL
// more than once, and the wire contract requires one line per distinct URL.
type emitter struct {
	mu     sync.Mutex
	enc    *json.Encoder
	out    io.Writer
	qr     bool
	logins map[string]struct{}
	qrs    map[string]struct{}
	// human switches the output from NDJSON to short lines for a person at a
	// terminal. The supervisor contract always gets NDJSON.
	human bool
}

func newEmitter(w io.Writer, qr bool) *emitter {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return &emitter{
		enc:    enc,
		out:    w,
		qr:     qr,
		logins: make(map[string]struct{}),
		qrs:    make(map[string]struct{}),
	}
}

// write drops its error: a failed stdout write means the supervisor is gone,
// and the stdin EOF that follows is what shuts this process down.
func (e *emitter) write(event any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.human {
		if line, ok := humanLine(event); ok {
			_, _ = io.WriteString(e.out, line+"\n")
			return
		}
	}
	_ = e.enc.Encode(event)
}

func (e *emitter) notifyAuthURL(url string) {
	if url == "" {
		return
	}

	e.mu.Lock()
	_, loginSeen := e.logins[url]
	if !loginSeen {
		e.logins[url] = struct{}{}
	}
	_, qrSeen := e.qrs[url]
	emitQR := e.qr && !qrSeen
	if emitQR {
		e.qrs[url] = struct{}{}
	}
	e.mu.Unlock()

	if !loginSeen {
		e.write(loginEvent{Event: "login", URL: url})
	}
	if emitQR {
		e.write(qrEvent{Event: "qr", URL: url, Lines: qrLines(url)})
	}
}

func (e *emitter) error(message string) {
	e.write(errorEvent{Event: "error", Message: message})
}

// runningEventFrom renders the snapshot the Node took in Up, which is what
// OnServing hands over. The CLI never builds an event from a status view, so
// this is the only path that produces a `running` line.
func runningEventFrom(running tssp.Running) runningEvent {
	event := runningEvent{
		Event:   "running",
		URL:     running.URL,
		DNSName: running.DNSName,
		IPs:     running.IPs,
		TLS:     running.TLS,
		Tags:    running.Tags,
		TCP:     tcpEvents(running.TCP),
	}
	if !running.KeyExpiry.IsZero() {
		event.KeyExpiry = running.KeyExpiry.UTC().Format(time.RFC3339)
	}
	return event
}

// qrLines renders a half-block QR without ANSI colour, so a supervisor can
// print the lines raw instead of through a line-prefixing logger.
func qrLines(url string) []string {
	var buf strings.Builder
	qrterminal.GenerateHalfBlock(url, qrterminal.L, &buf)
	rendered := strings.TrimRight(buf.String(), "\n")
	if rendered == "" {
		return []string{}
	}
	return strings.Split(rendered, "\n")
}

// humanLine renders the events a person cares about. It returns false for
// anything unexpected so the caller falls back to the JSON form rather than
// printing nothing.
func humanLine(event any) (string, bool) {
	switch e := event.(type) {
	case loginEvent:
		return "Open this URL to authorize the node:\n\n  " + e.URL + "\n", true
	case qrEvent:
		return strings.Join(e.Lines, "\n"), true
	case runningEvent:
		return humanRunning(e), true
	case errorEvent:
		return "error: " + e.Message, true
	}
	return "", false
}

// humanRunning is the one line a person wants: where to reach the service, and
// what the node joined as. The tags matter here because they come from the auth
// key, so printing them makes the node's identity self-verifying instead of
// sending the operator to a second device to look it up.
func humanRunning(event runningEvent) string {
	var b strings.Builder
	if event.URL != "" {
		b.WriteString("ready: " + event.URL + "\n")
	}
	if event.URL == "" && len(event.TCP) == 0 {
		b.WriteString("ready: " + strings.Join(event.IPs, ", ") + "\n")
	}
	if len(event.Tags) > 0 {
		b.WriteString("tags:  " + strings.Join(event.Tags, ", ") + "\n")
	}
	if event.DNSName != "" && len(event.TCP) > 0 {
		for _, forward := range event.TCP {
			fmt.Fprintf(&b, "tcp:   %s:%d -> %s\n", event.DNSName, forward.Listen, forward.Target)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}
