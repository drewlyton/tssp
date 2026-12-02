package main

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// TCPForward is a raw TCP port published on the tailnet and relayed to a
// backend. It is deliberately protocol-agnostic: tssp does not terminate TLS,
// parse frames, or inject anything, so any TCP protocol works.
type TCPForward struct {
	// ListenPort is the port on the tailnet node.
	ListenPort int `json:"listen_port"`
	// Backend is the host:port tssp dials over the host network, which is
	// where a local application listens.
	Backend string `json:"backend"`
}

// String renders the forward in the same grammar parseTCPForward accepts.
func (f TCPForward) String() string {
	return fmt.Sprintf("%d=%s", f.ListenPort, f.Backend)
}

// tcpForwardEvent is the wire form of a forward in the running event.
type tcpForwardEvent struct {
	Listen  int    `json:"listen"`
	Backend string `json:"backend"`
}

func tcpEvents(forwards []TCPForward) []tcpForwardEvent {
	if len(forwards) == 0 {
		return nil
	}
	events := make([]tcpForwardEvent, 0, len(forwards))
	for _, forward := range forwards {
		events = append(events, tcpForwardEvent{Listen: forward.ListenPort, Backend: forward.Backend})
	}
	return events
}

// parseTCPForward accepts:
//
//	5432                     listen 5432, backend 127.0.0.1:5432
//	5432=127.0.0.1:5432      explicit backend
//	5433=127.0.0.1:5432      different local port
//	5432=[::1]:5432          IPv6 backend
//
// The `=` form is the only separator: `port:host:port` is ambiguous with IPv6
// literals, and guessing there would produce a silently wrong backend.
func parseTCPForward(raw string) (TCPForward, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return TCPForward{}, errors.New("tcp forward: empty value")
	}

	spec := raw
	if !strings.Contains(raw, "=") {
		// A bare port forwards to the same port on loopback, which is the
		// common "expose my local service" case.
		spec = raw + "=127.0.0.1:" + raw
	}

	listenText, backend, found := strings.Cut(spec, "=")
	if !found {
		return TCPForward{}, fmt.Errorf("tcp forward %q: expected [listen_port=]host:port", raw)
	}

	listenPort, err := parsePort(strings.TrimSpace(listenText))
	if err != nil {
		return TCPForward{}, fmt.Errorf("tcp forward %q: listen port: %w", raw, err)
	}

	backend = strings.TrimSpace(backend)
	if err := validateBackendAddr(backend); err != nil {
		return TCPForward{}, fmt.Errorf("tcp forward %q: %w", raw, err)
	}

	return TCPForward{ListenPort: listenPort, Backend: backend}, nil
}

func parsePort(raw string) (int, error) {
	port, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%q is not a number", raw)
	}
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("%d is not a port from 1 to 65535", port)
	}
	return port, nil
}

// validateTCPForwards rejects duplicates and ports the HTTP listeners need.
// Ports 80 and 443 are reserved whenever HTTP proxying is enabled, including
// `https: auto`, because the resolved mode is only known after the node is up
// and a forward that loses on port 80 at that point would surface as a
// retryable listener error instead of a configuration mistake.
func validateTCPForwards(forwards []TCPForward, httpEnabled bool) error {
	seen := make(map[int]struct{}, len(forwards))
	for _, forward := range forwards {
		if _, ok := seen[forward.ListenPort]; ok {
			return fmt.Errorf("config: tcp forward: port %d is listed twice", forward.ListenPort)
		}
		seen[forward.ListenPort] = struct{}{}

		if !httpEnabled {
			continue
		}
		switch forward.ListenPort {
		case 80, 443:
			return fmt.Errorf(
				"config: tcp forward: port %d is used by the HTTP listener; "+
					"remove --tcp %d or drop the HTTP backend",
				forward.ListenPort, forward.ListenPort,
			)
		}
	}
	return nil
}

// normalizeBackendAddr lets a CLI caller write a bare port, which is what
// "expose my local server" usually means.
func normalizeBackendAddr(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if _, err := strconv.Atoi(raw); err == nil {
		return net.JoinHostPort("127.0.0.1", raw)
	}
	return raw
}
