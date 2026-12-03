package main

import (
	"io"
	"strings"
	"testing"
)

func mustParseConfig(t *testing.T, line string) Config {
	t.Helper()
	cfg, err := parseConfig([]byte(line))
	if err != nil {
		t.Fatalf("parseConfig(%s): %v", line, err)
	}
	return cfg
}

func TestParseConfigMinimalDefaults(t *testing.T) {
	cfg := mustParseConfig(t, `{"state_dir":"/state","backend_addr":"127.0.0.1:4000"}`)

	if cfg.Hostname != defaultHostname {
		t.Errorf("Hostname = %q, want %q", cfg.Hostname, defaultHostname)
	}
	if cfg.HTTPS != httpsAuto {
		t.Errorf("HTTPS = %q, want %q", cfg.HTTPS, httpsAuto)
	}
	if cfg.AuthKey != "" || cfg.ControlURL != "" {
		t.Errorf("AuthKey/ControlURL = %q/%q, want empty", cfg.AuthKey, cfg.ControlURL)
	}
	if !cfg.EphemeralNode() {
		t.Error("EphemeralNode() = false, want true by default")
	}
	if cfg.Identity != nil {
		t.Errorf("Identity = %#v, want nil", cfg.Identity)
	}
	if cfg.QR {
		t.Error("QR = true, want false by default")
	}
	if got, want := cfg.NodeDir(), "/state/"+defaultHostname; got != want {
		t.Errorf("NodeDir() = %q, want %q", got, want)
	}
}

func TestParseConfigFull(t *testing.T) {
	cfg := mustParseConfig(t, `{
		"state_dir":"/app/data/tailscale",
		"hostname":"Preview App",
		"auth_key":"tskey-abc",
		"control_url":"https://headscale.example.com",
		"https":"on",
		"backend_addr":"127.0.0.1:4000",
		"ephemeral":false,
		"qr":true,
		"identity":{
			"login_header":"Tailscale-User-Login",
			"name_header":"Tailscale-User-Name",
			"user_id_header":"X-Ebb-Tailscale-User-Id",
			"secret_header":"X-Ebb-Tailscale-Secret",
			"secret":"s3cret",
			"strip_prefixes":["Tailscale-"," X-Ebb-Tailscale- ",""],
			"strip_headers":["X-Ebb-Actor-Id","X-Other"]
		}
	}`)

	if cfg.StateDir != "/app/data/tailscale" {
		t.Errorf("StateDir = %q", cfg.StateDir)
	}
	if cfg.Hostname != "preview-app" {
		t.Errorf("Hostname = %q, want sanitized preview-app", cfg.Hostname)
	}
	if cfg.AuthKey != "tskey-abc" {
		t.Errorf("AuthKey = %q", cfg.AuthKey)
	}
	if cfg.ControlURL != "https://headscale.example.com" {
		t.Errorf("ControlURL = %q", cfg.ControlURL)
	}
	if cfg.HTTPS != httpsOn {
		t.Errorf("HTTPS = %q, want %q", cfg.HTTPS, httpsOn)
	}
	if cfg.BackendAddr != "127.0.0.1:4000" {
		t.Errorf("BackendAddr = %q", cfg.BackendAddr)
	}
	if cfg.EphemeralNode() {
		t.Error("EphemeralNode() = true, want false")
	}
	if !cfg.QR {
		t.Error("QR = false, want true")
	}
	if got, want := cfg.NodeDir(), "/app/data/tailscale/preview-app"; got != want {
		t.Errorf("NodeDir() = %q, want %q", got, want)
	}

	identity := cfg.Identity
	if identity == nil {
		t.Fatal("Identity = nil, want parsed identity")
	}
	if identity.LoginHeader != "Tailscale-User-Login" ||
		identity.NameHeader != "Tailscale-User-Name" ||
		identity.UserIDHeader != "X-Ebb-Tailscale-User-Id" ||
		identity.SecretHeader != "X-Ebb-Tailscale-Secret" ||
		identity.Secret != "s3cret" {
		t.Errorf("Identity = %#v", identity)
	}
	if got := strings.Join(identity.StripPrefixes, ","); got != "tailscale-,x-ebb-tailscale-" {
		t.Errorf("StripPrefixes = %q", got)
	}
	if got := strings.Join(identity.StripHeaders, ","); got != "x-ebb-actor-id,x-other" {
		t.Errorf("StripHeaders = %q", got)
	}
}

func TestParseConfigHTTPSModes(t *testing.T) {
	for raw, want := range map[string]string{
		"":       httpsAuto,
		"auto":   httpsAuto,
		" AUTO ": httpsAuto,
		"on":     httpsOn,
		"off":    httpsOff,
		"OFF":    httpsOff,
	} {
		got, err := parseHTTPSMode(raw)
		if err != nil {
			t.Errorf("parseHTTPSMode(%q): %v", raw, err)
			continue
		}
		if got != want {
			t.Errorf("parseHTTPSMode(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestParseConfigRejectsInvalidInput(t *testing.T) {
	cases := map[string]struct {
		line string
		want string
	}{
		"invalid https": {
			line: `{"state_dir":"/state","backend_addr":"127.0.0.1:4000","https":"sometimes"}`,
			want: "https must be auto, on, or off",
		},
		"missing state dir": {
			line: `{"backend_addr":"127.0.0.1:4000"}`,
			want: "state_dir is required",
		},
		"missing backend": {
			line: `{"state_dir":"/state"}`,
			want: "backend_addr or at least one tcp forward is required",
		},
		"backend without port": {
			line: `{"state_dir":"/state","backend_addr":"127.0.0.1"}`,
			want: "backend_addr",
		},
		"backend with scheme": {
			line: `{"state_dir":"/state","backend_addr":"http://127.0.0.1:4000"}`,
			want: "backend_addr",
		},
		"backend with non-numeric port": {
			line: `{"state_dir":"/state","backend_addr":"127.0.0.1:notaport"}`,
			want: "port must be a number",
		},
		"backend with out-of-range port": {
			line: `{"state_dir":"/state","backend_addr":"127.0.0.1:70000"}`,
			want: "port must be a number",
		},
		"backend without host": {
			line: `{"state_dir":"/state","backend_addr":":4000"}`,
			want: "host is required",
		},
		"backend with credentials": {
			line: `{"state_dir":"/state","backend_addr":"user@127.0.0.1:4000"}`,
			want: "host:port only",
		},
		"backend with path": {
			line: `{"state_dir":"/state","backend_addr":"127.0.0.1:4000/path"}`,
			want: "backend_addr",
		},
		"invalid login header": {
			line: `{"state_dir":"/state","backend_addr":"127.0.0.1:4000","identity":{"login_header":"Bad Header"}}`,
			want: "identity.login_header",
		},
		"invalid strip header": {
			line: `{"state_dir":"/state","backend_addr":"127.0.0.1:4000","identity":{"login_header":"X-Login","strip_headers":["bad header"]}}`,
			want: "identity.strip_headers",
		},
		"not json": {
			line: `not json`,
			want: "config:",
		},
		"json null": {
			line: `null`,
			want: "state_dir is required",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := parseConfig([]byte(tc.line))
			if err == nil {
				t.Fatalf("parseConfig(%s) succeeded, want error", tc.line)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestParseConfigAcceptsIPv6Backend(t *testing.T) {
	cfg := mustParseConfig(t, `{"state_dir":"/state","backend_addr":"[::1]:4000"}`)
	if cfg.BackendAddr != "[::1]:4000" {
		t.Errorf("BackendAddr = %q", cfg.BackendAddr)
	}
}

func TestParseConfigIgnoresUnknownFields(t *testing.T) {
	cfg := mustParseConfig(t, `{"state_dir":"/state","backend_addr":"127.0.0.1:4000","future_field":true}`)
	if cfg.StateDir != "/state" {
		t.Errorf("StateDir = %q", cfg.StateDir)
	}
}

func TestSanitizeHostname(t *testing.T) {
	cases := map[string]string{
		"preview-abc":            "preview-abc",
		"Preview-ABC":            "preview-abc",
		"  preview-abc  ":        "preview-abc",
		"preview.abc":            "preview-abc",
		"preview_abc":            "preview-abc",
		"---preview---":          "preview",
		"preview---abc":          "preview-abc",
		"!!!":                    defaultHostname,
		"":                       defaultHostname,
		"café":                   "caf",
		"日本語":                    defaultHostname,
		"node-1.example.ts.net.": "node-1-example-ts-net",
	}
	for raw, want := range cases {
		if got := sanitizeHostname(raw); got != want {
			t.Errorf("sanitizeHostname(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestSanitizeHostnameLimitsLabelLength(t *testing.T) {
	long := strings.Repeat("a", 70)
	if got := sanitizeHostname(long); got != strings.Repeat("a", maxDNSLabelLen) {
		t.Errorf("len = %d, want %d", len(got), maxDNSLabelLen)
	}

	// Truncation must not leave a trailing hyphen, which is not a valid label.
	trailing := strings.Repeat("a", maxDNSLabelLen-1) + "-b"
	got := sanitizeHostname(trailing)
	if strings.HasSuffix(got, "-") {
		t.Errorf("sanitizeHostname(%q) = %q, ends with a hyphen", trailing, got)
	}
	if len(got) > maxDNSLabelLen {
		t.Errorf("len = %d, want <= %d", len(got), maxDNSLabelLen)
	}
}

func TestApplyAuthKeyPrecedence(t *testing.T) {
	env := func(values map[string]string) func(string) string {
		return func(name string) string { return values[name] }
	}

	cfg := Config{AuthKey: "from-config"}
	applyAuthKey(&cfg, env(map[string]string{"TS_AUTHKEY": "from-env"}))
	if cfg.AuthKey != "from-config" {
		t.Errorf("AuthKey = %q, want the config value", cfg.AuthKey)
	}

	cfg = Config{}
	applyAuthKey(&cfg, env(map[string]string{"TS_AUTHKEY": "from-env"}))
	if cfg.AuthKey != "from-env" {
		t.Errorf("AuthKey = %q, want TS_AUTHKEY", cfg.AuthKey)
	}

	cfg = Config{}
	applyAuthKey(&cfg, env(map[string]string{"TS_AUTH_KEY": "from-legacy-env"}))
	if cfg.AuthKey != "from-legacy-env" {
		t.Errorf("AuthKey = %q, want TS_AUTH_KEY", cfg.AuthKey)
	}

	// No key is not an error: tsnet falls through to interactive login and
	// tssp publishes the URL as a `login` event.
	cfg = Config{}
	applyAuthKey(&cfg, env(nil))
	if cfg.AuthKey != "" {
		t.Errorf("AuthKey = %q, want empty for interactive login", cfg.AuthKey)
	}
}

func TestIdentityWithoutLoginHeaderIsDisabled(t *testing.T) {
	cfg := mustParseConfig(t, `{"state_dir":"/state","backend_addr":"127.0.0.1:4000","identity":{"name_header":"X-Name"}}`)
	if cfg.Identity != nil {
		t.Errorf("Identity = %#v, want nil when login_header is absent", cfg.Identity)
	}
}

func TestReadConfigConsumesOneLine(t *testing.T) {
	stdin := strings.NewReader(`{"state_dir":"/state","backend_addr":"127.0.0.1:4000"}` + "\nignored\n")

	cfg, rest, err := readConfig(stdin)
	if err != nil {
		t.Fatalf("readConfig: %v", err)
	}
	if cfg.StateDir != "/state" {
		t.Errorf("StateDir = %q", cfg.StateDir)
	}

	buffered, err := io.ReadAll(rest)
	if err != nil {
		t.Fatalf("read rest: %v", err)
	}
	if string(buffered) != "ignored\n" {
		t.Errorf("rest = %q, want %q", buffered, "ignored\n")
	}
}

func TestReadConfigAcceptsLineWithoutTrailingNewline(t *testing.T) {
	cfg, _, err := readConfig(strings.NewReader(`{"state_dir":"/state","backend_addr":"127.0.0.1:4000"}`))
	if err != nil {
		t.Fatalf("readConfig: %v", err)
	}
	if cfg.StateDir != "/state" {
		t.Errorf("StateDir = %q", cfg.StateDir)
	}
}

func TestReadConfigRejectsEmptyStdin(t *testing.T) {
	if _, _, err := readConfig(strings.NewReader("")); err == nil {
		t.Fatal("readConfig() succeeded on empty stdin, want error")
	}
}

func TestParseConfigAcceptsTagsWithoutAnAuthKey(t *testing.T) {
	// The point of the flag: a tagged node with no key, authorized in a
	// browser. Nothing in config validation may require a key for a tag.
	cfg, err := parseConfig([]byte(`{
		"state_dir":"/tmp/tssp",
		"hostname":"dev-preview",
		"tags":[" tag:dev-preview "],
		"backend_addr":"127.0.0.1:3000"
	}`))
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.AuthKey != "" {
		t.Errorf("AuthKey = %q, want an unkeyed node", cfg.AuthKey)
	}
	if len(cfg.Tags) != 1 || cfg.Tags[0] != "tag:dev-preview" {
		t.Errorf("Tags = %#v, want [tag:dev-preview]", cfg.Tags)
	}
}

func TestNormalizeTagsAddsPrefixDedupsAndSortsNothing(t *testing.T) {
	got, err := normalizeTags([]string{"dev-preview", "tag:dev-preview", " tag:other ", ""})
	if err != nil {
		t.Fatalf("normalizeTags: %v", err)
	}
	want := []string{"tag:dev-preview", "tag:other"}
	if len(got) != len(want) {
		t.Fatalf("Tags = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("Tags[%d] = %q, want %q (order must follow the request)", i, got[i], want[i])
		}
	}
}

func TestNormalizeTagsRejectsWhatControlWould(t *testing.T) {
	// A tag that reaches control invalid fails the whole registration, so it
	// must fail here, where the operator is still looking at the command.
	for _, bad := range []string{"tag:", "tag:1nope", "tag:has space", "tag:under_score"} {
		if _, err := normalizeTags([]string{bad}); err == nil {
			t.Errorf("normalizeTags(%q) succeeded, want an error", bad)
		}
	}
	if _, err := normalizeTags([]string{"tag:ok-tag-2"}); err != nil {
		t.Errorf("normalizeTags rejected a valid tag: %v", err)
	}
}
