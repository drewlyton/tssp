package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// cliConfig is the resolved result of flag parsing: a library Config plus the
// few things that only matter to the interactive front end.
type cliConfig struct {
	Config
	BackendAddr string
	PrintURL    bool
	// stateDirExplicit records whether the user named a state directory, so a
	// default can live under the per-user config dir without surprising anyone.
	stateDirExplicit bool
}

// HTTPEnabled reports whether the CLI will pass a handler to Serve.
func (c *cliConfig) HTTPEnabled() bool {
	return c.BackendAddr != ""
}

// EphemeralNode reports the CLI's ephemeral decision. The flag defaults to
// true because a CLI process is the node: when it dies, reaping is correct.
func (c *cliConfig) EphemeralNode() bool {
	return c.Ephemeral
}

// defaultStateDir is the per-user location for CLI nodes. The supervisor
// contract always supplies its own, so this only affects the CLI path.
func defaultStateDir() string {
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "tssp")
	}
	return filepath.Join(os.TempDir(), "tssp")
}

// parseFlags turns the human-facing flags into the same Config the stdin
// contract builds. The CLI is additive: every supervisor field has a flag, and
// the flags produce a config the rest of the program cannot distinguish from a
// contract one.
func parseFlags(args []string, getenv func(string) string) (*cliConfig, error) {
	var (
		serve                                      string
		hostname                                   string
		https                                      string
		stateDir                                   string
		tags                                       tagList
		forwards                                   forwardList
		identity, ephemeral, printURL, showVersion bool
		controlURL, authKeyFile                    string
	)

	flags := flag.NewFlagSet("tssp", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&serve, "serve", "",
		"local `host:port` (or bare port) to serve over HTTP")
	flags.StringVar(&hostname, "hostname", "",
		"node name on the tailnet; defaults to `tssp-<serve port>`")
	flags.StringVar(&https, "https", HTTPSAuto.String(), "`auto`, `on`, or `off`")
	flags.StringVar(&stateDir, "state-dir", "",
		"node state directory; defaults to a per-user directory")
	flags.Var(&tags, "tag", "request an ACL tag, e.g. `tag:myapp` (repeatable)")
	flags.Var(&forwards, "tcp", "forward `[port=]host:port` over raw TCP (repeatable)")
	flags.BoolVar(&identity, "identity", false,
		"inject Tailscale-User-* identity headers from WhoIs")
	flags.BoolVar(&ephemeral, "ephemeral", true,
		"let control reap the node after it goes offline")
	flags.StringVar(&controlURL, "control-url", "",
		"non-default coordination server (for example Headscale)")
	flags.StringVar(&authKeyFile, "authkey-file", "",
		"read the auth key from this file instead of TS_AUTHKEY")
	flags.BoolVar(&printURL, "print-url", true,
		"print the node URL and published ports to stdout")
	flags.BoolVar(&showVersion, "version", false, "print the version and exit")

	// flag calls Usage itself on -h, and comments that the caller should not
	// both print and set this, so the sentinel is the only signal that reaches
	// runCLI.
	flags.Usage = func() {}

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, errHelp
		}
		return nil, fatal(fmt.Errorf("%w\n\n%s", err, usageText()))
	}
	if showVersion {
		return nil, errVersion
	}
	if flags.NArg() > 0 {
		return nil, fatal(fmt.Errorf("unexpected argument %q\n\n%s", flags.Arg(0), usageText()))
	}

	mode, err := parseHTTPSMode(https)
	if err != nil {
		return nil, err
	}

	backendAddr := normalizeBackendAddr(serve)
	cfg := Config{
		StateDir:   strings.TrimSpace(stateDir),
		HTTPS:      mode,
		ControlURL: controlURL,
		Tags:       tags,
		TCP:        forwards,
		Ephemeral:  ephemeral,
	}
	if cfg.StateDir == "" {
		cfg.StateDir = defaultStateDir()
	} else {
		cfg.StateDir = expandHome(cfg.StateDir, getenv)
	}

	name, err := stableHostname(cfg.StateDir, hostname, appKey(backendAddr, forwards))
	if err != nil {
		return nil, fatal(err)
	}
	cfg.Hostname = name

	if identity {
		cfg.Identity = defaultIdentityConfig()
	}

	if authKeyFile != "" {
		key, err := readAuthKeyFile(authKeyFile)
		if err != nil {
			return nil, fatal(err)
		}
		cfg.AuthKey = key
	}
	cfg.AuthKey = resolveAuthKey(cfg.AuthKey, getenv)

	if backendAddr == "" && len(cfg.TCP) == 0 {
		return nil, fmt.Errorf("%w: backend_addr or at least one tcp forward is required", ErrConfig)
	}
	if backendAddr != "" {
		if err := validateBackendAddr(backendAddr); err != nil {
			return nil, err
		}
		// The CLI knows it will bind an HTTP listener, so the port collision
		// is reported before a node is created. Serve repeats the check for
		// library callers, where only the handler reveals it.
		if err := validateTCPForwards(cfg.TCP, true); err != nil {
			return nil, err
		}
	}

	normalized, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}

	return &cliConfig{
		Config:           normalized,
		BackendAddr:      backendAddr,
		PrintURL:         printURL,
		stateDirExplicit: stateDir != "",
	}, nil
}

// normalizeBackendAddr lets a CLI caller write a bare port, which is what
// "serve my local server" usually means.
func normalizeBackendAddr(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if _, err := strconv.Atoi(raw); err == nil {
		return net.JoinHostPort("127.0.0.1", raw)
	}
	return raw
}

// expandHome accepts `~/...` in a path flag, which is what a person types.
func expandHome(path string, getenv func(string) string) string {
	if !strings.HasPrefix(path, "~/") {
		return path
	}
	home := getenv("HOME")
	if home == "" {
		return path
	}
	return filepath.Join(home, path[2:])
}

// readAuthKeyFile keeps the key out of argv, where `ps` would expose it. An
// auth key is required for a tagged node, which is the durable deployment.
func readAuthKeyFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read auth key file: %w", err)
	}
	key := strings.TrimSpace(string(data))
	if key == "" {
		return "", fmt.Errorf("read auth key file: %s is empty", path)
	}
	return key, nil
}

// defaultIdentityConfig is the generic Tailscale header set. It is the names
// the upstream tsnet-proxy uses, so a service built for that works unchanged.
func defaultIdentityConfig() *IdentityConfig {
	return &IdentityConfig{
		LoginHeader:   "Tailscale-User-Login",
		NameHeader:    "Tailscale-User-Name",
		UserIDHeader:  "Tailscale-User-Id",
		StripPrefixes: []string{"tailscale-"},
	}
}

// resolveAuthKey applies the documented precedence for the key tssp passes to
// tsnet: explicit first, then TS_AUTHKEY, then TS_AUTH_KEY. An empty key is
// valid: tsnet then uses its remaining credential sources, including the
// interactive login URL tssp publishes as a `login` event.
func resolveAuthKey(explicit string, getenv func(string) string) string {
	if explicit != "" {
		return explicit
	}
	for _, name := range []string{"TS_AUTHKEY", "TS_AUTH_KEY"} {
		if key := strings.TrimSpace(getenv(name)); key != "" {
			return key
		}
	}
	return ""
}

// applyAuthKey resolves the wire config's key in place before it is mapped to
// the library Config.
func applyAuthKey(cfg *WireConfig, getenv func(string) string) {
	cfg.AuthKey = resolveAuthKey(cfg.AuthKey, getenv)
}

// tagList and forwardList exist so a repeated flag appends rather than
// overwrites. flag.Var has no built-in slice support.
type tagList []string

func (t *tagList) String() string { return strings.Join(*t, ",") }

func (t *tagList) Set(value string) error {
	*t = append(*t, value)
	return nil
}

type forwardList []TCPForward

func (f *forwardList) String() string {
	rendered := make([]string, 0, len(*f))
	for _, forward := range *f {
		rendered = append(rendered, forward.String())
	}
	return strings.Join(rendered, ",")
}

func (f *forwardList) Set(value string) error {
	forward, err := parseTCPForward(value)
	if err != nil {
		return err
	}
	*f = append(*f, forward)
	return nil
}

func usageText() string {
	return `tssp exposes a local service on a Tailscale network as its own node.

With no arguments tssp reads one JSON config line from stdin instead, which is
the supervisor contract; see README.md and pipe a config in.

Usage:
  tssp [flags]

Examples:
  tssp --serve 3000
  tssp --serve 127.0.0.1:8080 --hostname myapp --authkey-file ~/.config/tssp/authkey
  tssp --tcp 5432 --hostname mydb
  tssp --serve 3000 --tag tag:dev-preview   # tag by logging in, no key
  tssp --serve 3000 --tcp 5432=127.0.0.1:5432

Flags:
  --serve host:port     local HTTP service to serve on the tailnet: a web app,
                        API, or anything speaking HTTP (a bare port means
                        127.0.0.1:<port>)
  --tcp [port=]host:port
                        publish a raw TCP port, relayed byte-for-byte;
                        repeatable. A bare port forwards the same port from
                        127.0.0.1
  --hostname name       node name on the tailnet (the app name); defaults to
                        random words plus a number, reused across restarts
  --tag tag:name        request an ACL tag; repeatable. Needs tagOwners to
                        allow it: an auth key's tag, or your user for an
                        interactive login
  --https auto|on|off   Tailscale HTTPS certificates (default auto)
  --state-dir path      node state directory
  --ephemeral           reap the node when it goes offline (default true)
  --identity            inject Tailscale-User-* headers from WhoIs
  --authkey-file path   read the auth key from a file (or set TS_AUTHKEY)
  --control-url url     non-default coordination server
  --print-url           print the node URL and ports (default true)
  --version             print the version and exit

Environment:
  TS_AUTHKEY            auth key, preferred over TS_AUTH_KEY
  TS_AUTH_KEY           legacy auth key variable
  TSSP_VERBOSE          log per-connection TLS handshake diagnostics

With no auth key tssp prints a login URL and waits for authorization; the
user who authorizes is who must be allowed to own any --tag, per tagOwners.
A tag control refuses is dropped silently and the node joins untagged, so
tssp warns when the netmap does not list a tag it asked for.
`
}

// errHelp and errVersion are sentinel results of parseFlags: they are requests
// to print something, not failures.
var (
	errHelp    = errors.New("help requested")
	errVersion = errors.New("version requested")
)
