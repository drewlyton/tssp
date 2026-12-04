package main

import (
	"io"
	"reflect"
	"strings"
	"testing"
)

func mustParseWire(t *testing.T, line string) WireConfig {
	t.Helper()
	wire, err := ParseWireConfig([]byte(line))
	if err != nil {
		t.Fatalf("ParseWireConfig(%s): %v", line, err)
	}
	return wire
}

func mustParseConfig(t *testing.T, line string) Config {
	t.Helper()
	cfg, err := parseAll(line)
	if err != nil {
		t.Fatalf("parse config %s: %v", line, err)
	}
	return cfg
}

// parseAll is the wire path's first two steps: decode the line, then let the
// library validate and normalize the mapped Config.
func parseAll(line string) (Config, error) {
	wire, err := ParseWireConfig([]byte(line))
	if err != nil {
		return Config{}, err
	}
	return normalizeConfig(wire.Config())
}

func TestParseConfigMinimalDefaults(t *testing.T) {
	wire := mustParseWire(t, `{"state_dir":"/state","backend_addr":"127.0.0.1:4000"}`)
	cfg := mustParseConfig(t, `{"state_dir":"/state","backend_addr":"127.0.0.1:4000"}`)

	if cfg.Hostname != defaultHostname {
		t.Errorf("Hostname = %q, want %q", cfg.Hostname, defaultHostname)
	}
	if cfg.HTTPS != HTTPSAuto {
		t.Errorf("HTTPS = %q, want %q", cfg.HTTPS, HTTPSAuto)
	}
	if cfg.AuthKey != "" || cfg.ControlURL != "" {
		t.Errorf("AuthKey/ControlURL = %q/%q, want empty", cfg.AuthKey, cfg.ControlURL)
	}
	// An omitted ephemeral field is the wire contract's true, not the library
	// Config zero value.
	if wire.Ephemeral != nil {
		t.Errorf("Ephemeral = %v, want nil when omitted", *wire.Ephemeral)
	}
	if !cfg.Ephemeral {
		t.Error("Ephemeral = false, want the wire default of true")
	}
	if cfg.Identity != nil {
		t.Errorf("Identity = %#v, want nil", cfg.Identity)
	}
	if wire.QR {
		t.Error("QR = true, want false by default")
	}
	if got, want := nodeDir(cfg), "/state/"+defaultHostname; got != want {
		t.Errorf("nodeDir() = %q, want %q", got, want)
	}

	// The library default is the opposite on purpose: a node a caller did not
	// ask to be ephemeral must survive its host process restarting.
	durable, err := normalizeConfig(Config{StateDir: "/state"})
	if err != nil {
		t.Fatalf("normalizeConfig: %v", err)
	}
	if durable.Ephemeral {
		t.Error("Config zero value is ephemeral, want a durable node")
	}
}

func TestParseConfigFull(t *testing.T) {
	line := `{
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
	}`

	wire := mustParseWire(t, line)
	cfg := mustParseConfig(t, line)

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
	if cfg.HTTPS != HTTPSOn {
		t.Errorf("HTTPS = %q, want %q", cfg.HTTPS, HTTPSOn)
	}
	if wire.BackendAddr != "127.0.0.1:4000" {
		t.Errorf("BackendAddr = %q", wire.BackendAddr)
	}
	if cfg.Ephemeral {
		t.Error("Ephemeral = true, want false")
	}
	if !wire.QR {
		t.Error("QR = false, want true")
	}
	if got, want := nodeDir(cfg), "/app/data/tailscale/preview-app"; got != want {
		t.Errorf("nodeDir() = %q, want %q", got, want)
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
	for raw, want := range map[string]HTTPSMode{
		"":       HTTPSAuto,
		"auto":   HTTPSAuto,
		" AUTO ": HTTPSAuto,
		"on":     HTTPSOn,
		"off":    HTTPSOff,
		"OFF":    HTTPSOff,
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
		"duplicate tcp": {
			line: `{"state_dir":"/state","tcp":[{"listen_port":5432,"target":"127.0.0.1:5432"},{"listen_port":5432,"target":"127.0.0.1:6000"}]}`,
			want: "listed twice",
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
			_, err := parseAll(tc.line)
			if err == nil {
				t.Fatalf("parse %s succeeded, want error", tc.line)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestParseConfigAcceptsIPv6Backend(t *testing.T) {
	wire := mustParseWire(t, `{"state_dir":"/state","backend_addr":"[::1]:4000"}`)
	if wire.BackendAddr != "[::1]:4000" {
		t.Errorf("BackendAddr = %q", wire.BackendAddr)
	}
}

func TestParseConfigIgnoresUnknownFields(t *testing.T) {
	cfg := mustParseConfig(t, `{"state_dir":"/state","backend_addr":"127.0.0.1:4000","future_field":true}`)
	if cfg.StateDir != "/state" {
		t.Errorf("StateDir = %q", cfg.StateDir)
	}
}

// TestWireConfigFieldsMapToConfig fails when a json-tagged wire field is added
// without a mapping, which would otherwise be a silent no-op: the supervisor
// sends it, the library ignores it, and nothing reports the gap.
func TestWireConfigFieldsMapToConfig(t *testing.T) {
	// An empty Config field marks a wire-only concept that the library form
	// deliberately does not carry.
	targets := map[string]string{
		"state_dir":    "StateDir",
		"hostname":     "Hostname",
		"auth_key":     "AuthKey",
		"control_url":  "ControlURL",
		"https":        "HTTPS",
		"backend_addr": "",
		"tags":         "Tags",
		"qr":           "",
		"print_url":    "",
		"tcp":          "TCP",
		"ephemeral":    "Ephemeral",
		"identity":     "Identity",
	}

	wireType := reflect.TypeOf(WireConfig{})
	for i := 0; i < wireType.NumField(); i++ {
		field := wireType.Field(i)
		tag, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if tag == "" {
			t.Errorf("WireConfig.%s has no json tag", field.Name)
			continue
		}
		if _, ok := targets[tag]; !ok {
			t.Errorf("WireConfig.%s (%q) has no mapping entry; add one so a new wire field cannot silently no-op", field.Name, tag)
		}
	}

	for tag, configField := range targets {
		t.Run(tag, func(t *testing.T) {
			wireValue := reflect.ValueOf(&WireConfig{}).Elem()
			wireField := fieldByJSONTag(t, wireValue, tag)
			if tag == "https" {
				// The wire field is a string and the library field is an enum, so
				// the sample has to be a real mode rather than any string.
				wireField.SetString(HTTPSOn.String())
			} else {
				wireField.Set(nonZeroValue(t, wireField.Type()))
			}

			cfg := wireValue.Addr().Interface().(*WireConfig).Config()
			if configField == "" {
				return
			}
			target := reflect.ValueOf(cfg).FieldByName(configField)
			if !target.IsValid() {
				t.Fatalf("Config has no field %s", configField)
			}
			if target.IsZero() {
				t.Errorf("%q did not reach Config.%s", tag, configField)
			}
		})
	}
}

func fieldByJSONTag(t *testing.T, value reflect.Value, tag string) reflect.Value {
	t.Helper()
	typ := value.Type()
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		jsonTag, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if jsonTag == tag {
			return value.Field(i)
		}
	}
	t.Fatalf("no WireConfig field with json tag %q", tag)
	return reflect.Value{}
}

func nonZeroValue(t *testing.T, typ reflect.Type) reflect.Value {
	t.Helper()
	switch typ.Kind() {
	case reflect.String:
		return reflect.ValueOf("x").Convert(typ)
	case reflect.Bool:
		return reflect.ValueOf(true).Convert(typ)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return reflect.ValueOf(1).Convert(typ)
	case reflect.Pointer:
		value := reflect.New(typ.Elem())
		if typ.Elem().Kind() == reflect.Bool {
			value.Elem().SetBool(true)
		}
		return value
	case reflect.Slice:
		return reflect.MakeSlice(typ, 1, 1)
	default:
		t.Fatalf("no non-zero sample for %s", typ)
		return reflect.Value{}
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

	cfg := WireConfig{AuthKey: "from-config"}
	applyAuthKey(&cfg, env(map[string]string{"TS_AUTHKEY": "from-env"}))
	if cfg.AuthKey != "from-config" {
		t.Errorf("AuthKey = %q, want the config value", cfg.AuthKey)
	}

	cfg = WireConfig{}
	applyAuthKey(&cfg, env(map[string]string{"TS_AUTHKEY": "from-env"}))
	if cfg.AuthKey != "from-env" {
		t.Errorf("AuthKey = %q, want TS_AUTHKEY", cfg.AuthKey)
	}

	cfg = WireConfig{}
	applyAuthKey(&cfg, env(map[string]string{"TS_AUTH_KEY": "from-legacy-env"}))
	if cfg.AuthKey != "from-legacy-env" {
		t.Errorf("AuthKey = %q, want TS_AUTH_KEY", cfg.AuthKey)
	}

	// No key is not an error: tsnet falls through to interactive login and
	// tssp publishes the URL as a `login` event.
	cfg = WireConfig{}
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

	wire, rest, err := readWireConfig(stdin)
	if err != nil {
		t.Fatalf("readWireConfig: %v", err)
	}
	if wire.StateDir != "/state" {
		t.Errorf("StateDir = %q", wire.StateDir)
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
	wire, _, err := readWireConfig(strings.NewReader(`{"state_dir":"/state","backend_addr":"127.0.0.1:4000"}`))
	if err != nil {
		t.Fatalf("readWireConfig: %v", err)
	}
	if wire.StateDir != "/state" {
		t.Errorf("StateDir = %q", wire.StateDir)
	}
}

func TestReadConfigRejectsEmptyStdin(t *testing.T) {
	if _, _, err := readWireConfig(strings.NewReader("")); err == nil {
		t.Fatal("readWireConfig() succeeded on empty stdin, want error")
	}
}

func TestParseConfigAcceptsTagsWithoutAnAuthKey(t *testing.T) {
	// The point of the flag: a tagged node with no key, authorized in a
	// browser. Nothing in config validation may require a key for a tag.
	cfg := mustParseConfig(t, `{
		"state_dir":"/tmp/tssp",
		"hostname":"dev-preview",
		"tags":[" tag:dev-preview "],
		"backend_addr":"127.0.0.1:3000"
	}`)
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

func TestLibraryTypesHaveNoJSONTags(t *testing.T) {
	// JSON is the wire contract's concern. A tag on a library type would make
	// an accidental json.Marshal look like the supervisor format.
	for _, typ := range []reflect.Type{
		reflect.TypeOf(Config{}),
		reflect.TypeOf(IdentityConfig{}),
		reflect.TypeOf(TCPForward{}),
	} {
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			if tag, ok := field.Tag.Lookup("json"); ok {
				t.Errorf("%s.%s has a json tag %q, want none", typ.Name(), field.Name, tag)
			}
		}
	}
}
