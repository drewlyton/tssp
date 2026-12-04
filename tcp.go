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

// String renders the forward in the port=target grammar the CLI's --tcp flag
// accepts, so a caller can log a forward and get back something it can pass in.
func (f TCPForward) String() string {
	return fmt.Sprintf("%d=%s", f.ListenPort, f.Target)
}

// ValidateTCPForwards rejects a forward list that cannot be bound: two entries
// on the same port, or, when httpEnabled, a port the HTTP listener needs.
// httpEnabled is the caller's statement that it will serve a handler, because
// only the caller knows whether one exists; Normalize runs the same check with
// false, so a TCP-only node may publish 80 and 443.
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
