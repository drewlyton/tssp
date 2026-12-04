package tssp

import "fmt"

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

// String renders the forward in the grammar the CLI's --tcp flag accepts.
func (f TCPForward) String() string {
	return fmt.Sprintf("%d=%s", f.ListenPort, f.Target)
}

// ValidateTCPForwards rejects duplicates and, when an HTTP listener will be
// bound, the ports it needs. The HTTP check lives here rather than in Normalize
// because only Serve knows whether a handler was supplied; the CLI asks for the
// same check early, once it knows it will serve a backend.
func ValidateTCPForwards(forwards []TCPForward, httpEnabled bool) error {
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
