package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/drewlyton/tssp"
)

// parseTCPForward accepts:
//
//	5432                     listen 5432, backend 127.0.0.1:5432
//	5432=127.0.0.1:5432      explicit backend
//	5433=127.0.0.1:5432      different local port
//	5432=[::1]:5432          IPv6 backend
//
// The `=` form is the only separator: `port:host:port` is ambiguous with IPv6
// literals, and guessing there would produce a silently wrong backend.
func parseTCPForward(raw string) (tssp.TCPForward, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return tssp.TCPForward{}, errors.New("tcp forward: empty value")
	}

	spec := raw
	if !strings.Contains(raw, "=") {
		// A bare port forwards to the same port on loopback, which is the
		// common "expose my local service" case.
		spec = raw + "=127.0.0.1:" + raw
	}

	listenText, target, found := strings.Cut(spec, "=")
	if !found {
		return tssp.TCPForward{}, fmt.Errorf("tcp forward %q: expected [listen_port=]host:port", raw)
	}

	listenPort, err := parsePort(strings.TrimSpace(listenText))
	if err != nil {
		return tssp.TCPForward{}, fmt.Errorf("tcp forward %q: listen port: %w", raw, err)
	}

	target = strings.TrimSpace(target)
	if err := validateBackendAddr(target); err != nil {
		return tssp.TCPForward{}, fmt.Errorf("tcp forward %q: %w", raw, err)
	}

	return tssp.TCPForward{ListenPort: listenPort, Target: target}, nil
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
