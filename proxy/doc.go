// Package proxy is the reverse proxy tssp puts in front of a local backend on a
// tailnet node, published here so a library caller can use the same one.
//
// Use it when the backend is an ordinary HTTP service that should see the
// request as the tailnet client sent it: the same Host, a trustworthy client
// address, and streamed responses that are not held in a buffer. Write your own
// handler instead when the mapping is not a reverse proxy — path routing,
// protocol translation, or a response assembled in the node process. The
// package never touches node state; it imports tssp only for IdentityConfig and
// UserIdentity, and tssp never imports it, so either can be used alone.
//
// # Guarantees
//
// The handler preserves the Host the client used rather than the backend's
// address, because a service that builds absolute links or checks its own name
// would otherwise see 127.0.0.1.
//
// It replaces X-Forwarded-For, X-Forwarded-Host, and X-Forwarded-Proto instead
// of trusting them. A tailnet peer can send those headers itself, so the values
// a backend reads are always the ones this gateway observed.
//
// It sets FlushInterval to -1, so every upstream write reaches the client as it
// happens. Server-sent events and any other incremental response would
// otherwise sit in the standard library's buffer until it filled.
//
// Websocket and other upgrade requests pass through: the standard library
// hijacks the connection and copies bytes both ways, and the proxy does not
// inspect the protocol.
//
// When identity injection is configured, headers the gateway owns are stripped
// from the incoming request before the identity is resolved and injected. The
// ordering is the point, and it is why the two steps share this package: a
// caller who composed strip and inject could strip after injecting, or forget
// to strip at all, and hand the backend a login header a client chose. A peer
// the resolver cannot name is rejected before the request is forwarded, with
// 502 Bad Gateway: the client sees a gateway problem it can retry, not an
// authorization decision it should cache.
//
// # No identity defaults
//
// The package invents no identity scheme. The caller supplies the header names,
// the secret, the strip rules, and the WhoIs resolver, because downstream
// conventions differ: the tssp CLI injects Tailscale-User-* names, while a
// supervisor sending its own wire header names must keep controlling them. A
// Config whose Identity is nil, or whose Identity has no LoginHeader, forwards
// requests unchanged and skips the resolver entirely.
package proxy
