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
// wire form is WireConfig, because the supervisor contract and a library
// caller deliberately disagree about defaults such as ephemerality.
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

// WireConfig is the single JSON line the supervisor writes to stdin at
// startup. Unknown fields are ignored so a newer supervisor can add fields
// without breaking an older binary.
type WireConfig struct {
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
	TCP []wireTCPForward `json:"tcp"`

	// Ephemeral is a pointer so an omitted field can default to true while an
	// explicit false still means false.
	Ephemeral *bool `json:"ephemeral"`

	// Identity is optional. When present but without a login_header, identity
	// injection is disabled and the request is forwarded unchanged.
	Identity *wireIdentity `json:"identity"`
}

type wireTCPForward struct {
	ListenPort int    `json:"listen_port"`
	Target     string `json:"target"`
}

type wireIdentity struct {
	LoginHeader   string   `json:"login_header"`
	NameHeader    string   `json:"name_header"`
	UserIDHeader  string   `json:"user_id_header"`
	SecretHeader  string   `json:"secret_header"`
	Secret        string   `json:"secret"`
	StripPrefixes []string `json:"strip_prefixes"`
	StripHeaders  []string `json:"strip_headers"`
}

// ParseWireConfig decodes the supervisor line. It validates only what the
// wire form itself can know: the backend address shape and the requirement
// that there be something to serve. Everything else is normalizeConfig's job,
// so an empty line still fails here with the message ebb pins.
func ParseWireConfig(data []byte) (WireConfig, error) {
	var cfg WireConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return WireConfig{}, fmt.Errorf("%w: %w", ErrConfig, err)
	}

	cfg.StateDir = strings.TrimSpace(cfg.StateDir)
	if cfg.StateDir == "" {
		return WireConfig{}, fmt.Errorf("%w: state_dir is required", ErrConfig)
	}

	cfg.Hostname = strings.TrimSpace(cfg.Hostname)
	cfg.AuthKey = strings.TrimSpace(cfg.AuthKey)
	cfg.ControlURL = strings.TrimSpace(cfg.ControlURL)

	if _, err := parseHTTPSMode(cfg.HTTPS); err != nil {
		return WireConfig{}, err
	}

	cfg.BackendAddr = strings.TrimSpace(cfg.BackendAddr)
	if cfg.BackendAddr != "" {
		if err := validateBackendAddr(cfg.BackendAddr); err != nil {
			return WireConfig{}, err
		}
	}

	if len(cfg.TCP) == 0 && cfg.BackendAddr == "" {
		return WireConfig{}, fmt.Errorf("%w: backend_addr or at least one tcp forward is required", ErrConfig)
	}

	return cfg, nil
}

// Config maps the wire form onto the library form. An omitted ephemeral field
// means true here, which is the opposite of Config's zero value on purpose:
// the supervisor contract predates the library and ebb pins it.
func (w WireConfig) Config() Config {
	cfg := Config{
		StateDir:   w.StateDir,
		Hostname:   w.Hostname,
		AuthKey:    w.AuthKey,
		ControlURL: w.ControlURL,
		HTTPS:      httpsModeFrom(w.HTTPS),
		Tags:       append([]string(nil), w.Tags...),
		Ephemeral:  w.Ephemeral == nil || *w.Ephemeral,
		Identity:   w.Identity.config(),
	}
	if len(w.TCP) > 0 {
		cfg.TCP = make([]TCPForward, 0, len(w.TCP))
		for _, forward := range w.TCP {
			cfg.TCP = append(cfg.TCP, TCPForward{
				ListenPort: forward.ListenPort,
				Target:     forward.Target,
			})
		}
	}
	return cfg
}

func (w *wireIdentity) config() *IdentityConfig {
	if w == nil {
		return nil
	}
	return &IdentityConfig{
		LoginHeader:   w.LoginHeader,
		NameHeader:    w.NameHeader,
		UserIDHeader:  w.UserIDHeader,
		SecretHeader:  w.SecretHeader,
		Secret:        w.Secret,
		StripPrefixes: append([]string(nil), w.StripPrefixes...),
		StripHeaders:  append([]string(nil), w.StripHeaders...),
	}
}

// normalizeConfig validates and normalizes a library Config without touching
// the disk, the network, or the environment. New and the CLI both use it, so
// the two front ends cannot drift.
func normalizeConfig(cfg Config) (Config, error) {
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

	if err := validateTCPForwards(cfg.TCP, false); err != nil {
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

// validateBackendAddr requires a bare host:port that can be dialed as an HTTP
// backend. It runs before tsnet starts, so a typo is a pure config error and
// never creates a state directory or enrolls a node first.
func validateBackendAddr(addr string) error {
	if addr == "" {
		return fmt.Errorf("%w: backend_addr is required", ErrConfig)
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: backend_addr %q: %w", ErrConfig, addr, err)
	}
	if host == "" {
		return fmt.Errorf("%w: backend_addr %q: host is required", ErrConfig, addr)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return fmt.Errorf("%w: backend_addr %q: port must be a number from 1 to 65535", ErrConfig, addr)
	}

	// url.Parse is the same parser run uses. Requiring the parsed host to be
	// the entire input rejects credentials, paths, and queries so the contract
	// stays a plain host:port.
	parsed, err := url.Parse("http://" + addr)
	if err != nil {
		return fmt.Errorf("%w: backend_addr %q: %w", ErrConfig, addr, err)
	}
	if parsed.Host != addr || parsed.User != nil || parsed.Path != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("%w: backend_addr %q: must be host:port only", ErrConfig, addr)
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

func parseHTTPSMode(raw string) (HTTPSMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", HTTPSAuto.String():
		return HTTPSAuto, nil
	case HTTPSOn.String():
		return HTTPSOn, nil
	case HTTPSOff.String():
		return HTTPSOff, nil
	default:
		return HTTPSAuto, fmt.Errorf("%w: https must be auto, on, or off, got %q", ErrConfig, raw)
	}
}

// httpsModeFrom maps a wire value without reporting an error, because
// ParseWireConfig has already rejected an unknown mode before Config runs.
func httpsModeFrom(raw string) HTTPSMode {
	mode, err := parseHTTPSMode(raw)
	if err != nil {
		return HTTPSAuto
	}
	return mode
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
