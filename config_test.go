package tssp

import (
	"reflect"
	"strings"
	"testing"
)

// TestNormalizeKeepsTheDurableDefault pins the library half of the three-way
// ephemeral default: a Config the caller did not mark ephemeral describes a
// durable node, even though the wire and CLI defaults are the opposite.
func TestNormalizeKeepsTheDurableDefault(t *testing.T) {
	durable, err := Normalize(Config{StateDir: "/state"})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if durable.Ephemeral {
		t.Error("Config zero value is ephemeral, want a durable node")
	}
	if durable.Hostname != defaultHostname {
		t.Errorf("Hostname = %q, want %q", durable.Hostname, defaultHostname)
	}
	if durable.HTTPS != HTTPSAuto {
		t.Errorf("HTTPS = %q, want %q", durable.HTTPS, HTTPSAuto)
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

func TestIdentityWithoutLoginHeaderIsDisabled(t *testing.T) {
	cfg, err := Normalize(Config{
		StateDir: "/state",
		Identity: &IdentityConfig{NameHeader: "X-Name"},
	})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if cfg.Identity != nil {
		t.Errorf("Identity = %#v, want nil when login_header is absent", cfg.Identity)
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
