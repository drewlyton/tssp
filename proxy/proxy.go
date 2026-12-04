package proxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"

	"github.com/drewlyton/tssp"
)

var errNoUserIdentity = errors.New("peer has no tailnet user identity")

// Config describes one reverse proxy. Target is required. Identity, WhoIs, and
// Logf are optional; see the field documentation for what each one changes.
type Config struct {
	// Target is the backend the request is forwarded to.
	Target *url.URL

	// Identity turns the tailnet peer into headers for the backend. Nil
	// forwards the request unchanged, identity headers and all.
	Identity *tssp.IdentityConfig

	// WhoIs resolves the peer behind a connection's remote address. It is
	// required when injection is enabled, because a peer that cannot be named
	// is rejected rather than forwarded anonymously; Node.WhoIs is the
	// resolver for a node in this process.
	WhoIs func(context.Context, string) (tssp.UserIdentity, error)

	// Logf receives per-request diagnostics, including why a request was
	// rejected. Nil discards them.
	Logf func(format string, args ...any)
}

// Handler builds the reverse proxy. It is self-contained: it references no
// node state, so the node package never depends on it, and one handler can be
// built per backend without coordinating with a Node.
func Handler(cfg Config) http.Handler {
	reverseProxy := httputil.NewSingleHostReverseProxy(cfg.Target)
	// SSE must reach the browser on each upstream write, not on a buffer flush.
	reverseProxy.FlushInterval = -1
	// Errors here are reached before the response headers: a failed round trip
	// or protocol switch. A body copy that fails mid-stream makes the standard
	// library abort the connection itself, so nothing is appended to a stream
	// the client is already reading.
	reverseProxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		cfg.logf("proxy %s %s: %v", r.Method, r.URL.Path, err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
	}

	// Rewrite replaces Director so the standard library drops the client's own
	// Forwarded/X-Forwarded-* before SetXForwarded writes the address this
	// gateway accepted.
	reverseProxy.Director = nil
	reverseProxy.Rewrite = func(request *httputil.ProxyRequest) {
		host := request.In.Host
		request.SetURL(cfg.Target)
		request.SetXForwarded()
		// The backend binds on loopback, so the tailnet host the client used
		// must survive the rewrite to the backend address.
		request.Out.Host = host
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.Identity != nil && cfg.Identity.LoginHeader != "" {
			// Strip before resolving so only the identity this gateway found
			// reaches the backend, then reject a peer we cannot name rather
			// than forwarding an anonymous request as if it were authorized.
			stripIdentityHeaders(r.Header, cfg.Identity)

			identity, err := resolveIdentity(r.Context(), cfg.WhoIs, r.RemoteAddr)
			if err != nil {
				cfg.logf("proxy %s: %v", r.RemoteAddr, err)
				http.Error(w, "bad gateway", http.StatusBadGateway)
				return
			}
			injectIdentity(r.Header, cfg.Identity, identity)
		}

		reverseProxy.ServeHTTP(w, r)
	})
}

func (cfg Config) logf(format string, args ...any) {
	if cfg.Logf != nil {
		cfg.Logf(format, args...)
	}
}

// resolveIdentity rejects a peer the gateway cannot name. A tagged client has
// no UserProfile, and an empty login is not an actor. tssp answers 502 for
// both this and a WhoIs failure: the client sees a gateway problem it can
// retry, not an authorization decision it should cache. The reason is logged
// to stderr.
func resolveIdentity(
	ctx context.Context,
	whois func(context.Context, string) (tssp.UserIdentity, error),
	remoteAddr string,
) (tssp.UserIdentity, error) {
	if whois == nil {
		return tssp.UserIdentity{}, errors.New("no WhoIs resolver configured")
	}
	identity, err := whois(ctx, remoteAddr)
	if err != nil {
		return tssp.UserIdentity{}, err
	}
	if identity.LoginName == "" {
		return tssp.UserIdentity{}, errNoUserIdentity
	}
	return identity, nil
}

// stripIdentityHeaders removes client-supplied copies of every header this
// gateway owns, plus the configured prefixes and names. The owned names are
// always stripped: a peer must not keep a spoofed value when the resolved
// profile has no display name, user id, or secret to overwrite it with.
func stripIdentityHeaders(header http.Header, identity *tssp.IdentityConfig) {
	owned := make(map[string]struct{}, 4+len(identity.StripHeaders))
	for _, name := range []string{
		identity.LoginHeader,
		identity.NameHeader,
		identity.UserIDHeader,
		identity.SecretHeader,
	} {
		if name != "" {
			owned[strings.ToLower(name)] = struct{}{}
		}
	}
	for _, name := range identity.StripHeaders {
		owned[strings.ToLower(name)] = struct{}{}
	}

	for name := range header {
		lower := strings.ToLower(name)
		if _, ok := owned[lower]; ok {
			delete(header, name)
			continue
		}
		if hasAnyPrefix(lower, identity.StripPrefixes) {
			delete(header, name)
		}
	}
}

func hasAnyPrefix(value string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if prefix != "" && strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

func injectIdentity(header http.Header, identity *tssp.IdentityConfig, user tssp.UserIdentity) {
	header.Set(identity.LoginHeader, user.LoginName)
	if identity.NameHeader != "" && user.DisplayName != "" {
		header.Set(identity.NameHeader, user.DisplayName)
	}
	if identity.UserIDHeader != "" && user.UserID != 0 {
		header.Set(identity.UserIDHeader, strconv.FormatInt(user.UserID, 10))
	}
	if identity.SecretHeader != "" && identity.Secret != "" {
		header.Set(identity.SecretHeader, identity.Secret)
	}
}
