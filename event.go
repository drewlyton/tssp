package main

import (
	"encoding/json"
	"io"
	"sync"
)

type loginEvent struct {
	Event string `json:"event"`
	URL   string `json:"url"`
}

type runningEvent struct {
	Event     string   `json:"event"`
	URL       string   `json:"url"`
	DNSName   string   `json:"dns_name"`
	IPs       []string `json:"ips"`
	TLS       bool     `json:"tls"`
	Tags      []string `json:"tags"`
	KeyExpiry string   `json:"key_expiry,omitempty"`
}

type errorEvent struct {
	Event   string `json:"event"`
	Message string `json:"message"`
}

// emitter publishes the only thing tssp is allowed to put on stdout: one
// compact JSON object per line. Human-readable logging goes to stderr.
//
// Control re-reports the same auth URL while a node waits for authorization,
// so login lines are deduplicated by URL.
type emitter struct {
	mu     sync.Mutex
	enc    *json.Encoder
	logins map[string]struct{}
}

func newEmitter(w io.Writer) *emitter {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return &emitter{
		enc:    enc,
		logins: make(map[string]struct{}),
	}
}

// write drops its error: a failed stdout write means the supervisor is gone,
// and the stdin EOF that follows is what shuts this process down.
func (e *emitter) write(event any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.enc.Encode(event)
}

func (e *emitter) notifyAuthURL(url string) {
	if url == "" {
		return
	}

	e.mu.Lock()
	_, seen := e.logins[url]
	if !seen {
		e.logins[url] = struct{}{}
	}
	e.mu.Unlock()

	if !seen {
		e.write(loginEvent{Event: "login", URL: url})
	}
}

func (e *emitter) error(message string) {
	e.write(errorEvent{Event: "error", Message: message})
}
