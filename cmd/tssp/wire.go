package main

// The wire form is the supervisor contract: one JSON line on stdin, with the
// defaults ebb pins. It stays in the CLI because the library Config has no JSON
// tags and deliberately disagrees about defaults such as ephemerality.

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/drewlyton/tssp"
)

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
	// tssp warns when the netmap does not list a tag it asked for.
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
// that there be something to serve. Everything else is tssp.Normalize's job,
// so an empty line still fails here with the message ebb pins.
func ParseWireConfig(data []byte) (WireConfig, error) {
	var cfg WireConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return WireConfig{}, fmt.Errorf("%w: %w", tssp.ErrConfig, err)
	}

	cfg.StateDir = strings.TrimSpace(cfg.StateDir)
	if cfg.StateDir == "" {
		return WireConfig{}, fmt.Errorf("%w: state_dir is required", tssp.ErrConfig)
	}

	cfg.Hostname = strings.TrimSpace(cfg.Hostname)
	cfg.AuthKey = strings.TrimSpace(cfg.AuthKey)
	cfg.ControlURL = strings.TrimSpace(cfg.ControlURL)

	cfg.BackendAddr = strings.TrimSpace(cfg.BackendAddr)
	if cfg.BackendAddr != "" {
		if err := validateBackendAddr(cfg.BackendAddr); err != nil {
			return WireConfig{}, err
		}
	}

	if _, err := parseHTTPSMode(cfg.HTTPS); err != nil {
		return WireConfig{}, err
	}

	if len(cfg.TCP) == 0 && cfg.BackendAddr == "" {
		return WireConfig{}, fmt.Errorf("%w: backend_addr or at least one tcp forward is required", tssp.ErrConfig)
	}

	// This is the last moment the collision can be caught before anything is
	// created: Up makes the state directory, takes the flock, and enrolls, and
	// an auth key spent on a config error is spent for good. Serve checks the
	// same thing again for a library caller, which never passes through here.
	forwards := cfg.Config().TCP
	if err := tssp.ValidateTCPForwards(forwards, cfg.BackendAddr != ""); err != nil {
		return WireConfig{}, err
	}

	return cfg, nil
}

// Config maps the wire form onto the library form. An omitted ephemeral field
// means true here, which is the opposite of Config's zero value on purpose:
// the supervisor contract predates the library and ebb pins it.
func (w WireConfig) Config() tssp.Config {
	cfg := tssp.Config{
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
		cfg.TCP = make([]tssp.TCPForward, 0, len(w.TCP))
		for _, forward := range w.TCP {
			cfg.TCP = append(cfg.TCP, tssp.TCPForward{
				ListenPort: forward.ListenPort,
				Target:     forward.Target,
			})
		}
	}
	return cfg
}

func (w *wireIdentity) config() *tssp.IdentityConfig {
	if w == nil {
		return nil
	}
	return &tssp.IdentityConfig{
		LoginHeader:   w.LoginHeader,
		NameHeader:    w.NameHeader,
		UserIDHeader:  w.UserIDHeader,
		SecretHeader:  w.SecretHeader,
		Secret:        w.Secret,
		StripPrefixes: append([]string(nil), w.StripPrefixes...),
		StripHeaders:  append([]string(nil), w.StripHeaders...),
	}
}

// validateBackendAddr requires a bare host:port that can be dialed as an HTTP
// backend. It runs before tsnet starts, so a typo is a pure config error and
// never creates a state directory or enrolls a node first.
func validateBackendAddr(addr string) error {
	if addr == "" {
		return fmt.Errorf("%w: backend_addr is required", tssp.ErrConfig)
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: backend_addr %q: %w", tssp.ErrConfig, addr, err)
	}
	if host == "" {
		return fmt.Errorf("%w: backend_addr %q: host is required", tssp.ErrConfig, addr)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return fmt.Errorf("%w: backend_addr %q: port must be a number from 1 to 65535", tssp.ErrConfig, addr)
	}

	// url.Parse is the same parser run uses. Requiring the parsed host to be
	// the entire input rejects credentials, paths, and queries so the contract
	// stays a plain host:port.
	parsed, err := url.Parse("http://" + addr)
	if err != nil {
		return fmt.Errorf("%w: backend_addr %q: %w", tssp.ErrConfig, addr, err)
	}
	if parsed.Host != addr || parsed.User != nil || parsed.Path != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("%w: backend_addr %q: must be host:port only", tssp.ErrConfig, addr)
	}

	return nil
}

func parseHTTPSMode(raw string) (tssp.HTTPSMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", tssp.HTTPSAuto.String():
		return tssp.HTTPSAuto, nil
	case tssp.HTTPSOn.String():
		return tssp.HTTPSOn, nil
	case tssp.HTTPSOff.String():
		return tssp.HTTPSOff, nil
	default:
		return tssp.HTTPSAuto, fmt.Errorf("%w: https must be auto, on, or off, got %q", tssp.ErrConfig, raw)
	}
}

// httpsModeFrom maps a wire value without reporting an error, because
// ParseWireConfig has already rejected an unknown mode before Config runs.
func httpsModeFrom(raw string) tssp.HTTPSMode {
	mode, err := parseHTTPSMode(raw)
	if err != nil {
		return tssp.HTTPSAuto
	}
	return mode
}
