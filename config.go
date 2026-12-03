package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"tailscale.com/tailcfg"
)

const (
	httpsAuto = "auto"
	httpsOn   = "on"
	httpsOff  = "off"

	// defaultHostname is used when the caller does not supply one. tsnet
	// otherwise falls back to the OS hostname, which is a random id in most
	// containers.
	defaultHostname = "tssp"

	maxDNSLabelLen = 63
)

// Config is the single JSON line the supervisor writes to stdin at startup.
// Unknown fields are ignored so a newer supervisor can add fields without
// breaking an older binary.
type Config struct {
	StateDir    string `json:"state_dir"`
	Hostname    string `json:"hostname"`
	AuthKey     string `json:"auth_key"`
	ControlURL  string `json:"control_url"`
	HTTPS       string `json:"https"`
	BackendAddr string `json:"backend_addr"`

	// Tags are ACL tags the node requests. Control applies them only when
	// tagOwners permits the requester to own them: the auth key's tag for a
	// keyed node, or the authorizing user for an interactive login. Anything
	// control refuses is dropped silently, so the node joins untagged;
	// warnUnappliedTags turns that into a warning.
	Tags []string `json:"tags"`

	// QR asks tssp to emit a `qr` event alongside `login`, matching ebb's
	// existing gateway contract. It has no effect without an auth URL.
	QR bool `json:"qr"`

	// PrintURL let the CLI print the node URL to stdout for a human. It is
	// unused by the stdin contract, which always gets NDJSON on stdout.
	PrintURL bool `json:"print_url"`

	// TCP publishes raw TCP ports on the node. Each is relayed byte-for-byte to
	// a backend, so any TCP protocol works, not just HTTP.
	TCP []TCPForward `json:"tcp"`

	// Ephemeral is a pointer so an omitted field can default to true while an
	// explicit false still means false.
	Ephemeral *bool `json:"ephemeral"`

	// Identity is optional. When present but without a login_header, identity
	// injection is disabled and the request is forwarded unchanged.
	Identity *IdentityConfig `json:"identity"`
}

// IdentityConfig controls how tssp turns a tailnet peer into headers for the
// backend. Names and prefixes are configurable because tssp replaces gateways
// with different downstream conventions.
type IdentityConfig struct {
	LoginHeader   string   `json:"login_header"`
	NameHeader    string   `json:"name_header"`
	UserIDHeader  string   `json:"user_id_header"`
	SecretHeader  string   `json:"secret_header"`
	Secret        string   `json:"secret"`
	StripPrefixes []string `json:"strip_prefixes"`
	StripHeaders  []string `json:"strip_headers"`
}

// enabled reports whether WhoIs should run for each request.
func (i *IdentityConfig) enabled() bool {
	return i != nil && i.LoginHeader != ""
}

// HTTPEnabled reports whether a tailnet HTTP listener should be created. A
// TCP-only node is valid: it is how tssp fronts a database or any other
// non-HTTP service.
func (c Config) HTTPEnabled() bool {
	return c.BackendAddr != ""
}

// EphemeralNode reports whether the node should register as ephemeral.
func (c Config) EphemeralNode() bool {
	if c.Ephemeral == nil {
		return true
	}
	return *c.Ephemeral
}

// NodeDir is the per-node state directory. tsnet keeps tailscaled.state here,
// so one hostname gets one node directory.
func (c Config) NodeDir() string {
	return filepath.Join(c.StateDir, c.Hostname)
}

func parseConfig(data []byte) (Config, error) {
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}

	cfg.StateDir = strings.TrimSpace(cfg.StateDir)
	if cfg.StateDir == "" {
		return Config{}, errors.New("config: state_dir is required")
	}

	cfg.Hostname = sanitizeHostname(cfg.Hostname)

	cfg.AuthKey = strings.TrimSpace(cfg.AuthKey)
	cfg.ControlURL = strings.TrimSpace(cfg.ControlURL)

	tags, err := normalizeTags(cfg.Tags)
	if err != nil {
		return Config{}, err
	}
	cfg.Tags = tags

	cfg.BackendAddr = strings.TrimSpace(cfg.BackendAddr)
	if cfg.BackendAddr != "" {
		if err := validateBackendAddr(cfg.BackendAddr); err != nil {
			return Config{}, err
		}
	}

	if len(cfg.TCP) == 0 && cfg.BackendAddr == "" {
		return Config{}, errors.New("config: backend_addr or at least one tcp forward is required")
	}
	if err := validateTCPForwards(cfg.TCP, cfg.BackendAddr != ""); err != nil {
		return Config{}, err
	}

	mode, err := parseHTTPSMode(cfg.HTTPS)
	if err != nil {
		return Config{}, err
	}
	cfg.HTTPS = mode

	identity, err := parseIdentity(cfg.Identity)
	if err != nil {
		return Config{}, err
	}
	cfg.Identity = identity

	return cfg, nil
}

// validateBackendAddr requires a bare host:port that can be dialed as an HTTP
// backend. It runs before tsnet starts, so a typo is a pure config error and
// never creates a state directory or enrolls a node first.
func validateBackendAddr(addr string) error {
	if addr == "" {
		return errors.New("config: backend_addr is required")
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("config: backend_addr %q: %w", addr, err)
	}
	if host == "" {
		return fmt.Errorf("config: backend_addr %q: host is required", addr)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return fmt.Errorf("config: backend_addr %q: port must be a number from 1 to 65535", addr)
	}

	// url.Parse is the same parser run uses. Requiring the parsed host to be
	// the entire input rejects credentials, paths, and queries so the contract
	// stays a plain host:port.
	parsed, err := url.Parse("http://" + addr)
	if err != nil {
		return fmt.Errorf("config: backend_addr %q: %w", addr, err)
	}
	if parsed.Host != addr || parsed.User != nil || parsed.Path != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("config: backend_addr %q: must be host:port only", addr)
	}

	return nil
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
			return nil, fmt.Errorf("config: tag %q: %w", raw, err)
		}
		if _, ok := seen[tag]; ok {
			continue
		}
		seen[tag] = struct{}{}
		normalized = append(normalized, tag)
	}
	return normalized, nil
}

func parseHTTPSMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", httpsAuto:
		return httpsAuto, nil
	case httpsOn:
		return httpsOn, nil
	case httpsOff:
		return httpsOff, nil
	default:
		return "", fmt.Errorf("config: https must be auto, on, or off, got %q", raw)
	}
}

func parseIdentity(raw *IdentityConfig) (*IdentityConfig, error) {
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
			return nil, fmt.Errorf("config: %s %q is not a valid HTTP header name", field, name)
		}
	}
	for _, name := range identity.StripHeaders {
		if !validHeaderName(name) {
			return nil, fmt.Errorf("config: identity.strip_headers entry %q is not a valid HTTP header name", name)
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

// applyAuthKey applies the documented precedence for the key tssp passes to
// tsnet: config first, then TS_AUTHKEY, then TS_AUTH_KEY. An empty key is
// valid: tsnet then uses its remaining credential sources, including the
// interactive login URL tssp publishes as a `login` event.
func applyAuthKey(cfg *Config, getenv func(string) string) {
	if cfg.AuthKey != "" {
		return
	}
	for _, name := range []string{"TS_AUTHKEY", "TS_AUTH_KEY"} {
		if key := strings.TrimSpace(getenv(name)); key != "" {
			cfg.AuthKey = key
			return
		}
	}
}
