package main

import (
	"errors"

	"tailscale.com/ipn/ipnstate"
)

// ErrHTTPSUnavailable means `https: on` was requested but the tailnet cannot
// serve a certificate. It is a configuration error: waiting longer will not
// enable MagicDNS or HTTPS.
var ErrHTTPSUnavailable = errors.New(
	"https is required but this tailnet does not serve MagicDNS and HTTPS certificates; " +
		"enable MagicDNS and HTTPS in the Tailscale admin console (DNS page) to proceed",
)

const httpsFallbackWarning = "tssp: MagicDNS or HTTPS is not enabled for this tailnet, " +
	"serving plain http on :80; enable MagicDNS and HTTPS in the Tailscale admin console " +
	"(DNS page) to serve https"

// listenerPlan is the HTTPS decision for a node that is already running.
type listenerPlan struct {
	TLS     bool
	Warning string
}

// planHTTPS decides between TLS on :443 (with an :80 redirect) and plain :80.
// `on` fails instead of degrading; `auto` degrades but says which admin-console
// toggle is missing.
func planHTTPS(mode HTTPSMode, status *ipnstate.Status) (listenerPlan, error) {
	available := tlsAvailable(status)

	switch mode {
	case HTTPSOff:
		return listenerPlan{}, nil
	case HTTPSOn:
		if !available {
			return listenerPlan{}, ErrHTTPSUnavailable
		}
		return listenerPlan{TLS: true}, nil
	default:
		if available {
			return listenerPlan{TLS: true}, nil
		}
		return listenerPlan{Warning: httpsFallbackWarning}, nil
	}
}

// tlsAvailable mirrors the two checks tsnet.ListenTLS makes: the tailnet must
// have MagicDNS and must expose at least one certificate domain. Both arrive
// through the netmap, so this is only meaningful after the node is Running.
func tlsAvailable(status *ipnstate.Status) bool {
	return status != nil &&
		status.CurrentTailnet != nil &&
		status.CurrentTailnet.MagicDNSEnabled &&
		len(status.CertDomains) > 0
}
