package tssp

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"tailscale.com/tailcfg"
)

const (
	// defaultHostname is used when the caller does not supply one. tsnet
	// otherwise falls back to the OS hostname, which is a random id in most
	// containers.
	defaultHostname = "tssp"

	maxDNSLabelLen = 63
)

// ErrConfig marks a failure that no restart will fix: the configuration is
// wrong, or it asks for a tailnet feature that is missing.
var ErrConfig = errors.New("config")

// HTTPSMode is the requested certificate policy. The zero value is HTTPSAuto,
// so a caller that does not care about TLS gets the adaptive behaviour.
type HTTPSMode int

const (
	HTTPSAuto HTTPSMode = iota
	HTTPSOn
	HTTPSOff
)

func (m HTTPSMode) String() string {
	switch m {
	case HTTPSOn:
		return "on"
	case HTTPSOff:
		return "off"
	default:
		return "auto"
	}
}

// Config is the library's description of one node. It has no JSON tags: the
// supervisor's wire form lives in the CLI, because the supervisor contract and
// a library caller deliberately disagree about defaults such as ephemerality.
type Config struct {
	// StateDir is required. Nodes live in <StateDir>/<hostname>.
	StateDir   string
	Hostname   string
	AuthKey    string
	ControlURL string
	HTTPS      HTTPSMode
	Tags       []string
	TCP        []TCPForward
	Identity   *IdentityConfig

	// Ephemeral is false by default: a library node should survive its host
	// process restarting.
	Ephemeral bool

	// Verbose keeps per-connection diagnostics that are otherwise dropped.
	Verbose bool

	// Logf receives human diagnostics. Nil discards them.
	Logf func(format string, args ...any)

	// OnLoginURL is called once per distinct auth URL. Nil disables it.
	OnLoginURL func(url string)

	// OnServing is called once per Serve/ServeTCP after every bind succeeded.
	OnServing func(Running)
}

// IdentityConfig controls how tssp turns a tailnet peer into headers for the
// backend. Names and prefixes are configurable because tssp replaces gateways
// with different downstream conventions.
type IdentityConfig struct {
	LoginHeader   string
	NameHeader    string
	UserIDHeader  string
	SecretHeader  string
	Secret        string
	StripPrefixes []string
	StripHeaders  []string
}

// Normalize validates and normalizes a Config without touching the disk, the
// network, or the environment. New calls it, and so does the CLI before it
// logs the resolved node or hands the identity to the proxy, so the front ends
// cannot drift from what the library would have used.
func Normalize(cfg Config) (Config, error) {
	cfg.StateDir = strings.TrimSpace(cfg.StateDir)
	if cfg.StateDir == "" {
		return Config{}, fmt.Errorf("%w: state_dir is required", ErrConfig)
	}

	cfg.Hostname = sanitizeHostname(cfg.Hostname)
	cfg.AuthKey = strings.TrimSpace(cfg.AuthKey)
	cfg.ControlURL = strings.TrimSpace(cfg.ControlURL)

	switch cfg.HTTPS {
	case HTTPSAuto, HTTPSOn, HTTPSOff:
	default:
		return Config{}, fmt.Errorf("%w: https must be auto, on, or off", ErrConfig)
	}

	tags, err := normalizeTags(cfg.Tags)
	if err != nil {
		return Config{}, err
	}
	cfg.Tags = tags

	if err := ValidateTCPForwards(cfg.TCP, false); err != nil {
		return Config{}, err
	}

	identity, err := normalizeIdentity(cfg.Identity)
	if err != nil {
		return Config{}, err
	}
	cfg.Identity = identity

	return cfg, nil
}

// nodeDir is the per-node state directory. tsnet keeps tailscaled.state here,
// so one hostname gets one node directory.
func nodeDir(cfg Config) string {
	return filepath.Join(cfg.StateDir, cfg.Hostname)
}

// normalizeTags trims, dedups, and adds the "tag:" prefix that `tailscale up
// --advertise-tags` also adds, then rejects anything control would reject. A
// bad tag is then a config error the operator sees immediately, rather than a
// node that joins without it.
func normalizeTags(tags []string) ([]string, error) {
	normalized := make([]string, 0, len(tags))
	seen := make(map[string]struct{}, len(tags))
	for _, raw := range tags {
		tag := strings.TrimSpace(raw)
		if tag == "" {
			continue
		}
		if !strings.HasPrefix(tag, "tag:") {
			tag = "tag:" + tag
		}
		if err := tailcfg.CheckTag(tag); err != nil {
			return nil, fmt.Errorf("%w: tag %q: %w", ErrConfig, raw, err)
		}
		if _, ok := seen[tag]; ok {
			continue
		}
		seen[tag] = struct{}{}
		normalized = append(normalized, tag)
	}
	return normalized, nil
}

func normalizeIdentity(raw *IdentityConfig) (*IdentityConfig, error) {
	if raw == nil {
		return nil, nil
	}

	identity := &IdentityConfig{
		LoginHeader:   strings.TrimSpace(raw.LoginHeader),
		NameHeader:    strings.TrimSpace(raw.NameHeader),
		UserIDHeader:  strings.TrimSpace(raw.UserIDHeader),
		SecretHeader:  strings.TrimSpace(raw.SecretHeader),
		Secret:        raw.Secret,
		StripPrefixes: normalizeLower(raw.StripPrefixes),
		StripHeaders:  normalizeLower(raw.StripHeaders),
	}

	// An identity object without a login header is the documented way to turn
	// injection off, so there is nothing to validate or call WhoIs for.
	if identity.LoginHeader == "" {
		return nil, nil
	}

	for field, name := range map[string]string{
		"identity.login_header":   identity.LoginHeader,
		"identity.name_header":    identity.NameHeader,
		"identity.user_id_header": identity.UserIDHeader,
		"identity.secret_header":  identity.SecretHeader,
	} {
		if name != "" && !validHeaderName(name) {
			return nil, fmt.Errorf("%w: %s %q is not a valid HTTP header name", ErrConfig, field, name)
		}
	}
	for _, name := range identity.StripHeaders {
		if !validHeaderName(name) {
			return nil, fmt.Errorf("%w: identity.strip_headers entry %q is not a valid HTTP header name", ErrConfig, name)
		}
	}

	return identity, nil
}

func normalizeLower(values []string) []string {
	normalized := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" {
			continue
		}
		normalized = append(normalized, value)
	}
	return normalized
}

// validHeaderName accepts the RFC 7230 token characters used for header
// names. net/http would reject most invalid names at request-build time; a
// configured name is validated here so a typo is a fatal config error rather
// than a silently missing identity header.
func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	const tokenChars = "!#$%&'*+-.^_`|~"
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte(tokenChars, c) >= 0:
		default:
			return false
		}
	}
	return true
}

// sanitizeHostname reduces arbitrary input to a DNS label: lowercase ASCII
// letters, digits, and inner hyphens. Invalid and non-ASCII characters become
// hyphens, runs collapse, and the result never starts or ends with a hyphen.
// Control may still suffix a collision (preview, preview-4); the real name is
// always read back from status.
func sanitizeHostname(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))

	var b strings.Builder
	lastHyphen := false
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastHyphen = false
		default:
			if b.Len() > 0 && !lastHyphen {
				b.WriteByte('-')
				lastHyphen = true
			}
		}
	}

	label := strings.Trim(b.String(), "-")
	if len(label) > maxDNSLabelLen {
		label = strings.TrimRight(label[:maxDNSLabelLen], "-")
	}
	if label == "" {
		return defaultHostname
	}
	return label
}

// classified attaches a category to an error without changing its message, so
// a caller can branch on the category while a log reader still sees the cause.
type classified struct {
	class error
	err   error
}

func (e *classified) Error() string { return e.err.Error() }

func (e *classified) Unwrap() error { return e.err }

func (e *classified) Is(target error) bool {
	return target == e.class || errors.Is(e.err, target)
}

func classify(class, err error) error {
	if err == nil {
		return nil
	}
	return &classified{class: class, err: err}
}
