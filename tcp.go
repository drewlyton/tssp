package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// TCPForward is a raw TCP port published on the tailnet and relayed to a
// backend. It is deliberately protocol-agnostic: tssp does not terminate TLS,
// parse frames, or inject anything, so any TCP protocol works.
type TCPForward struct {
	// ListenPort is the port on the tailnet node.
	ListenPort int
	// Target is the host:port tssp dials over the host network, which is
	// where the local service listens.
	Target string
}

// String renders the forward in the same grammar parseTCPForward accepts.
func (f TCPForward) String() string {
	return fmt.Sprintf("%d=%s", f.ListenPort, f.Target)
}

// tcpForwardEvent is the wire form of a forward in the running event.
type tcpForwardEvent struct {
	Listen int    `json:"listen"`
	Target string `json:"target"`
}

func tcpEvents(forwards []TCPForward) []tcpForwardEvent {
	if len(forwards) == 0 {
		return nil
	}
	events := make([]tcpForwardEvent, 0, len(forwards))
	for _, forward := range forwards {
		events = append(events, tcpForwardEvent{Listen: forward.ListenPort, Target: forward.Target})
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

	listenText, target, found := strings.Cut(spec, "=")
	if !found {
		return TCPForward{}, fmt.Errorf("tcp forward %q: expected [listen_port=]host:port", raw)
	}

	listenPort, err := parsePort(strings.TrimSpace(listenText))
	if err != nil {
		return TCPForward{}, fmt.Errorf("tcp forward %q: listen port: %w", raw, err)
	}

	target = strings.TrimSpace(target)
	if err := validateBackendAddr(target); err != nil {
		return TCPForward{}, fmt.Errorf("tcp forward %q: %w", raw, err)
	}

	return TCPForward{ListenPort: listenPort, Target: target}, nil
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

// validateTCPForwards rejects duplicates and, when an HTTP listener will be
// bound, the ports it needs. The HTTP check lives here rather than in
// normalizeConfig because only Serve knows whether a handler was supplied.
func validateTCPForwards(forwards []TCPForward, httpEnabled bool) error {
	seen := make(map[int]struct{}, len(forwards))
	for _, forward := range forwards {
		if _, ok := seen[forward.ListenPort]; ok {
			return fmt.Errorf("%w: tcp forward: port %d is listed twice", ErrConfig, forward.ListenPort)
		}
		seen[forward.ListenPort] = struct{}{}

		if !httpEnabled {
			continue
		}
		switch forward.ListenPort {
		case 80, 443:
			return fmt.Errorf(
				"%w: tcp forward: port %d is used by the HTTP listener; "+
					"remove --tcp %d or drop the HTTP backend",
				ErrConfig, forward.ListenPort, forward.ListenPort,
			)
		}
	}
	return nil
}
