package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/drewlyton/tssp"
)

func parseFlagsForTest(t *testing.T, env map[string]string, args ...string) (*cliConfig, error) {
	t.Helper()
	return parseFlags(args, func(name string) string { return env[name] })
}

func mustParseFlags(t *testing.T, args ...string) *cliConfig {
	t.Helper()
	cfg, err := parseFlagsForTest(t, map[string]string{"HOME": "/home/ebb"}, args...)
	if err != nil {
		t.Fatalf("parseFlags(%v): %v", args, err)
	}
	return cfg
}

func TestCLIBarePortBackendExpandsToLoopback(t *testing.T) {
	cfg := mustParseFlags(t, "--serve", "3000")

	if cfg.BackendAddr != "127.0.0.1:3000" {
		t.Errorf("BackendAddr = %q, want 127.0.0.1:3000", cfg.BackendAddr)
	}
	if !randomNamePattern.MatchString(cfg.Hostname) {
		t.Errorf("Hostname = %q, want a generated adjective-noun-NN", cfg.Hostname)
	}
	if cfg.BackendAddr == "" {
		t.Error("BackendAddr is empty, want an HTTP backend")
	}
	if cfg.HTTPS != tssp.HTTPSAuto {
		t.Errorf("HTTPS = %q, want auto", cfg.HTTPS)
	}
	if !cfg.Ephemeral {
		t.Error("Ephemeral = false, want the CLI default of true")
	}
	if !cfg.PrintURL {
		t.Error("PrintURL = false, want true by default")
	}
}

func TestCLIExplicitHostnameWins(t *testing.T) {
	cfg := mustParseFlags(t,
		"--serve", "127.0.0.1:8080",
		"--hostname", "My App",
		"--https", "on",
		"--ephemeral=false",
	)

	if cfg.Hostname != "my-app" {
		t.Errorf("Hostname = %q, want a sanitized label", cfg.Hostname)
	}
	if cfg.HTTPS != tssp.HTTPSOn {
		t.Errorf("HTTPS = %q, want on", cfg.HTTPS)
	}
	if cfg.Ephemeral {
		t.Error("Ephemeral = true, want false")
	}
}

func TestCLITCPForwards(t *testing.T) {
	cfg := mustParseFlags(t, "--tcp", "5432", "--tcp", "5433=127.0.0.1:5432")

	if len(cfg.TCP) != 2 {
		t.Fatalf("TCP = %v, want two forwards", cfg.TCP)
	}
	if got := cfg.TCP[0].String(); got != "5432=127.0.0.1:5432" {
		t.Errorf("first forward = %q", got)
	}
	if got := cfg.TCP[1].String(); got != "5433=127.0.0.1:5432" {
		t.Errorf("second forward = %q", got)
	}
	if cfg.BackendAddr != "" {
		t.Error("BackendAddr is set for a TCP-only config")
	}
}

func TestCLIStateDirDefaultsAndExpandsHome(t *testing.T) {
	cfg := mustParseFlags(t, "--serve", "3000")
	// os.UserConfigDir reads the real environment, so assert only that a
	// default was chosen rather than that it is a specific absolute path.
	if cfg.StateDir == "" || !strings.HasSuffix(cfg.StateDir, "tssp") {
		t.Errorf("StateDir = %q, want a per-user tssp directory", cfg.StateDir)
	}

	home := t.TempDir()
	expanded, err := parseFlagsForTest(t, map[string]string{"HOME": home}, "--serve", "3000", "--state-dir", "~/nodes")
	if err != nil {
		t.Fatalf("parseFlags: %v", err)
	}
	if want := filepath.Join(home, "nodes"); expanded.StateDir != want {
		t.Errorf("StateDir = %q, want %q", expanded.StateDir, want)
	}

	explicit := t.TempDir()
	cfg = mustParseFlags(t, "--serve", "3000", "--state-dir", explicit)
	if cfg.StateDir != explicit {
		t.Errorf("StateDir = %q, want %q", cfg.StateDir, explicit)
	}
}

func TestCLIReadsAuthKeyFileAndEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	if err := os.WriteFile(path, []byte("tskey-auth-file\n"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	cfg := mustParseFlags(t, "--serve", "3000", "--authkey-file", path)
	if cfg.AuthKey != "tskey-auth-file" {
		t.Errorf("AuthKey = %q, want the file contents trimmed", cfg.AuthKey)
	}

	fromEnv, err := parseFlagsForTest(t,
		map[string]string{"HOME": "/home/ebb", "TS_AUTHKEY": "tskey-auth-env"},
		"--serve", "3000")
	if err != nil {
		t.Fatalf("parseFlags: %v", err)
	}
	if fromEnv.AuthKey != "tskey-auth-env" {
		t.Errorf("AuthKey = %q, want TS_AUTHKEY", fromEnv.AuthKey)
	}

	// The file wins over the environment, so an explicit flag is not silently
	// overridden by an ambient variable.
	both, err := parseFlagsForTest(t,
		map[string]string{"HOME": "/home/ebb", "TS_AUTHKEY": "tskey-auth-env"},
		"--serve", "3000", "--authkey-file", path)
	if err != nil {
		t.Fatalf("parseFlags: %v", err)
	}
	if both.AuthKey != "tskey-auth-file" {
		t.Errorf("AuthKey = %q, want the file to win", both.AuthKey)
	}
}

func TestCLIRandomHostnameIsStablePerApp(t *testing.T) {
	stateDir := t.TempDir()

	first := mustParseFlags(t, "--serve", "3000", "--state-dir", stateDir)
	if !randomNamePattern.MatchString(first.Hostname) {
		t.Fatalf("Hostname = %q, want adjective-noun-NN", first.Hostname)
	}

	// A restart of the same app reuses the node name, so the URL and cert do
	// not churn.
	again := mustParseFlags(t, "--serve", "3000", "--state-dir", stateDir)
	if again.Hostname != first.Hostname {
		t.Errorf("Hostname changed across restarts: %q then %q", first.Hostname, again.Hostname)
	}

	// A different app is a different node, even in the same state directory.
	other := mustParseFlags(t, "--serve", "3001", "--state-dir", stateDir)
	if other.Hostname == first.Hostname {
		t.Errorf("two apps share the name %q", other.Hostname)
	}

	// The name is remembered, not regenerated from a hash.
	if _, err := os.Stat(filepath.Join(stateDir, "names", "serve-3000")); err != nil {
		t.Errorf("name file missing: %v", err)
	}
}

func TestCLIExplicitHostnameSkipsTheNameFile(t *testing.T) {
	stateDir := t.TempDir()
	cfg := mustParseFlags(t, "--serve", "3000", "--state-dir", stateDir, "--hostname", "picked")
	if cfg.Hostname != "picked" {
		t.Errorf("Hostname = %q, want picked", cfg.Hostname)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "names")); !os.IsNotExist(err) {
		t.Errorf("name directory created for an explicit hostname: %v", err)
	}
}

func TestCLIRejectsBadInput(t *testing.T) {
	cases := map[string]struct {
		args []string
		want string
	}{
		"no listeners":        {args: nil, want: "backend_addr or at least one tcp forward is required"},
		"unknown flag":        {args: []string{"--nope"}, want: "flag provided but not defined"},
		"extra argument":      {args: []string{"--serve", "3000", "extra"}, want: "unexpected argument"},
		"bad backend port":    {args: []string{"--serve", "notaport"}, want: "backend_addr"},
		"bad https":           {args: []string{"--serve", "3000", "--https", "sometimes"}, want: "https must be"},
		"bad tcp":             {args: []string{"--tcp", "0"}, want: "tcp forward"},
		"http port clobbered": {args: []string{"--serve", "3000", "--tcp", "80"}, want: "used by the HTTP listener"},
		"duplicate tcp":       {args: []string{"--tcp", "5432", "--tcp", "5432=127.0.0.1:6000"}, want: "listed twice"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := parseFlagsForTest(t, map[string]string{"HOME": "/home/ebb"}, tc.args...)
			if err == nil {
				t.Fatalf("parseFlags(%v) succeeded, want error", tc.args)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestCLIHelpAndVersionAreNotErrors(t *testing.T) {
	if _, err := parseFlagsForTest(t, nil, "--help"); !errors.Is(err, errHelp) {
		t.Errorf("--help error = %v, want errHelp", err)
	}
	if _, err := parseFlagsForTest(t, nil, "--version"); !errors.Is(err, errVersion) {
		t.Errorf("--version error = %v, want errVersion", err)
	}
}

// The CLI and the supervisor contract must produce the same Config shape, or
// the two front ends drift and only one of them gets a feature.
func TestCLIConfigSurvivesContractRoundTrip(t *testing.T) {
	cfg := mustParseFlags(t,
		"--serve", "3000",
		"--hostname", "demo",
		"--tcp", "5432",
		"--identity",
		"--https", "off",
		"--ephemeral=false",
		"--print-url=false",
	)
	if cfg.Identity == nil {
		t.Fatal("--identity did not enable identity injection")
	}

	// The CLI resolves into the library Config; the wire form is how the
	// supervisor sends the same values, so round-tripping through it proves
	// the two front ends still agree.
	wire := WireConfig{
		StateDir:    cfg.StateDir,
		Hostname:    cfg.Hostname,
		AuthKey:     cfg.AuthKey,
		ControlURL:  cfg.ControlURL,
		HTTPS:       cfg.HTTPS.String(),
		BackendAddr: cfg.BackendAddr,
		Tags:        cfg.Tags,
		Ephemeral:   &cfg.Ephemeral,
		PrintURL:    cfg.PrintURL,
	}
	for _, forward := range cfg.TCP {
		wire.TCP = append(wire.TCP, wireTCPForward{ListenPort: forward.ListenPort, Target: forward.Target})
	}
	if cfg.Identity != nil {
		wire.Identity = &wireIdentity{
			LoginHeader:   cfg.Identity.LoginHeader,
			NameHeader:    cfg.Identity.NameHeader,
			UserIDHeader:  cfg.Identity.UserIDHeader,
			SecretHeader:  cfg.Identity.SecretHeader,
			Secret:        cfg.Identity.Secret,
			StripPrefixes: cfg.Identity.StripPrefixes,
			StripHeaders:  cfg.Identity.StripHeaders,
		}
	}

	encoded, err := json.Marshal(wire)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	decoded, err := ParseWireConfig(encoded)
	if err != nil {
		t.Fatalf("ParseWireConfig: %v", err)
	}
	roundTripped, err := tssp.Normalize(decoded.Config())
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	if decoded.BackendAddr != cfg.BackendAddr ||
		roundTripped.Hostname != cfg.Hostname ||
		roundTripped.HTTPS != cfg.HTTPS ||
		roundTripped.Ephemeral != cfg.Ephemeral ||
		decoded.PrintURL != cfg.PrintURL ||
		len(roundTripped.TCP) != len(cfg.TCP) ||
		roundTripped.Identity == nil {
		t.Errorf("round trip lost config: %#v -> %#v", cfg.Config, roundTripped)
	}
}

func TestHumanOutputNamesTheService(t *testing.T) {
	var buf bytes.Buffer
	out := newEmitter(&buf, false)
	out.human = true

	out.write(loginEvent{Event: "login", URL: "https://login.tailscale.com/a/x"})
	out.write(runningEvent{
		Event:   "running",
		URL:     "https://demo.tailnet.ts.net",
		DNSName: "demo.tailnet.ts.net",
		TCP:     []tcpForwardEvent{{Listen: 5432, Target: "127.0.0.1:5432"}},
	})

	text := buf.String()
	if !strings.Contains(text, "https://login.tailscale.com/a/x") {
		t.Errorf("stdout = %q, want the login URL", text)
	}
	if !strings.Contains(text, "ready: https://demo.tailnet.ts.net") {
		t.Errorf("stdout = %q, want the ready URL", text)
	}
	if !strings.Contains(text, "demo.tailnet.ts.net:5432 -> 127.0.0.1:5432") {
		t.Errorf("stdout = %q, want the forwarded port", text)
	}
	if strings.Contains(text, `"event"`) {
		t.Errorf("stdout = %q, want human lines rather than NDJSON", text)
	}
}

func TestHumanTCPOnlyRunningHasNoEmptyURL(t *testing.T) {
	var buf bytes.Buffer
	out := newEmitter(&buf, false)
	out.human = true

	out.write(runningEvent{
		Event:   "running",
		DNSName: "db.tailnet.ts.net",
		TCP:     []tcpForwardEvent{{Listen: 5432, Target: "127.0.0.1:5432"}},
	})

	text := buf.String()
	if strings.Contains(text, "ready: ") {
		t.Errorf("stdout = %q, want no HTTP URL for a TCP-only node", text)
	}
	if !strings.Contains(text, "db.tailnet.ts.net:5432") {
		t.Errorf("stdout = %q, want the forwarded port", text)
	}
}

var randomNamePattern = regexp.MustCompile(`^[a-z]+-[a-z]+-[0-9]{2}$`)

// TestUsageExamplesNameOnlyListedFlags guards the help text itself. An example
// that names a flag parseFlags rejects sends the reader straight into a usage
// error, which is exactly how `--tag tag:myapp` outlived the move to
// auth-key-supplied tags.
func TestUsageExamplesNameOnlyListedFlags(t *testing.T) {
	text := usageText()

	listed := map[string]bool{}
	for _, match := range regexp.MustCompile(`(?m)^  (--[a-z-]+)`).FindAllStringSubmatch(text, -1) {
		listed[match[1]] = true
	}
	if !listed["--serve"] || !listed["--tcp"] {
		t.Fatalf("parsed the flag list wrong, got %v", listed)
	}

	flagToken := regexp.MustCompile(`--[a-z-]+`)
	examples := regexp.MustCompile(`(?m)^  tssp .*$`).FindAllString(text, -1)
	if len(examples) == 0 {
		t.Fatal("no usage examples found to check")
	}
	for _, example := range examples {
		for _, flag := range flagToken.FindAllString(example, -1) {
			if !listed[flag] {
				t.Errorf("usage example %q names %s, which is not a listed flag", example, flag)
			}
		}
	}
}

func TestHumanOutputShowsAppliedTags(t *testing.T) {
	var buf bytes.Buffer
	out := newEmitter(&buf, false)
	out.human = true

	out.write(runningEvent{
		Event:   "running",
		URL:     "https://pale-pebble-40.tailnet.ts.net",
		DNSName: "pale-pebble-40.tailnet.ts.net",
		IPs:     []string{"100.64.0.9"},
		TLS:     true,
		Tags:    []string{"tag:dev-preview"},
	})

	text := buf.String()
	if !strings.Contains(text, "tags:  tag:dev-preview") {
		t.Errorf("stdout = %q, want the applied tags", text)
	}
	if !strings.Contains(text, "ready: https://pale-pebble-40.tailnet.ts.net") {
		t.Errorf("stdout = %q, want the ready URL", text)
	}
}

func TestHumanOutputOmitsTagsWhenUntagged(t *testing.T) {
	var buf bytes.Buffer
	out := newEmitter(&buf, false)
	out.human = true

	// An interactive login produces an untagged node; an empty "tags:" line
	// would suggest a tagging failure where there is none.
	out.write(runningEvent{
		Event:   "running",
		URL:     "https://quiet-lantern-42.tailnet.ts.net",
		DNSName: "quiet-lantern-42.tailnet.ts.net",
		Tags:    []string{},
	})

	if strings.Contains(buf.String(), "tags:") {
		t.Errorf("stdout = %q, want no tags line for an untagged node", buf.String())
	}
}

func TestCLITagFlagIsRepeatableWithoutAKey(t *testing.T) {
	cfg := mustParseFlags(t, "--serve", "3000", "--tag", "dev-preview", "--tag", "tag:other")

	if cfg.AuthKey != "" {
		t.Errorf("AuthKey = %q, want the interactive-login path", cfg.AuthKey)
	}
	want := []string{"tag:dev-preview", "tag:other"}
	if len(cfg.Tags) != len(want) {
		t.Fatalf("Tags = %#v, want %#v", cfg.Tags, want)
	}
	for i := range want {
		if cfg.Tags[i] != want[i] {
			t.Errorf("Tags[%d] = %q, want %q", i, cfg.Tags[i], want[i])
		}
	}
}

func TestCLIRejectsAnInvalidTagBeforeStartingANode(t *testing.T) {
	// A tag control refuses costs a registration and a login before failing,
	// so it has to be a flag error instead.
	if _, err := parseFlagsForTest(t, map[string]string{"HOME": "/home/ebb"},
		"--serve", "3000", "--tag", "tag:not a tag"); err == nil {
		t.Fatal("parseFlags accepted an invalid tag")
	}
}
