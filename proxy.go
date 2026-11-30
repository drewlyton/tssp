package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

// whoisFunc resolves the tailnet peer behind remoteAddr. Production wraps
// LocalClient().WhoIs; tests inject a fake so the proxy needs no tailnet.
type whoisFunc func(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error)

var errNoUserIdentity = errors.New("peer has no tailnet user identity")

type proxyConfig struct {
	Backend  *url.URL
	Identity *IdentityConfig
	WhoIs    whoisFunc
	Logf     logger
}

func newProxyHandler(cfg proxyConfig) http.Handler {
	reverseProxy := httputil.NewSingleHostReverseProxy(cfg.Backend)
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
		request.SetURL(cfg.Backend)
		request.SetXForwarded()
		// The backend binds on loopback, so the tailnet host the client used
		// must survive the rewrite to the backend address.
		request.Out.Host = host
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.Identity.enabled() {
			// Strip before resolving so only the identity this gateway found
			// reaches the backend, then reject a peer we cannot name rather
			// than forwarding an anonymous request as if it were authorized.
			stripIdentityHeaders(r.Header, cfg.Identity)

			profile, err := resolveIdentity(r.Context(), cfg.WhoIs, r.RemoteAddr)
			if err != nil {
				cfg.logf("proxy %s: %v", r.RemoteAddr, err)
				http.Error(w, "bad gateway", http.StatusBadGateway)
				return
			}
			injectIdentity(r.Header, cfg.Identity, profile)
		}

		reverseProxy.ServeHTTP(w, r)
	})
}

func (cfg proxyConfig) logf(format string, args ...any) {
	if cfg.Logf != nil {
		cfg.Logf(format, args...)
	}
}

// resolveIdentity rejects a peer the gateway cannot name. A tagged client has
// no UserProfile, and an empty login is not an actor. tssp answers 502 for
// both this and a WhoIs failure: the client sees a gateway problem it can
// retry, not an authorization decision it should cache. The reason is logged
// to stderr.
func resolveIdentity(ctx context.Context, whois whoisFunc, remoteAddr string) (*tailcfg.UserProfile, error) {
	if whois == nil {
		return nil, errors.New("no WhoIs resolver configured")
	}
	response, err := whois(ctx, remoteAddr)
	if err != nil {
		return nil, err
	}
	if response == nil || response.UserProfile == nil || response.UserProfile.LoginName == "" {
		return nil, errNoUserIdentity
	}
	return response.UserProfile, nil
}

// stripIdentityHeaders removes client-supplied copies of every header this
// gateway owns, plus the configured prefixes and names. The owned names are
// always stripped: a peer must not keep a spoofed value when the resolved
// profile has no display name, user id, or secret to overwrite it with.
func stripIdentityHeaders(header http.Header, identity *IdentityConfig) {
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

func injectIdentity(header http.Header, identity *IdentityConfig, profile *tailcfg.UserProfile) {
	header.Set(identity.LoginHeader, profile.LoginName)
	if identity.NameHeader != "" && profile.DisplayName != "" {
		header.Set(identity.NameHeader, profile.DisplayName)
	}
	if identity.UserIDHeader != "" && profile.ID != 0 {
		header.Set(identity.UserIDHeader, strconv.FormatInt(int64(profile.ID), 10))
	}
	if identity.SecretHeader != "" && identity.Secret != "" {
		header.Set(identity.SecretHeader, identity.Secret)
	}
}
