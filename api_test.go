package tssp_test

// api_test.go pins the documented surface from outside the package, which is
// where an importer stands. Everything here is deterministic and needs no
// tailnet: the point is the contract, not the node.

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/drewlyton/tssp"
)

// TestNewAcceptsTheMinimumConfig pins the two fields a caller must supply, and
// the defaults the zero Config is left with. Node has no accessor for the
// defaults, so the same input is also read back through Normalize, which is
// what New ran.
func TestNewAcceptsTheMinimumConfig(t *testing.T) {
	cfg := tssp.Config{StateDir: "/state", Hostname: "Preview-App"}

	node, err := tssp.New(cfg)
	if err != nil {
		t.Fatalf("New with only StateDir and Hostname: %v", err)
	}
	// Close is documented as safe before Up, and again after: a caller defers
	// it immediately after New so no path leaks the lock.
	if err := node.Close(); err != nil {
		t.Fatalf("Close before Up: %v", err)
	}
	if err := node.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	if got := node.StateDir(); got != "/state" {
		t.Errorf("StateDir = %q, want /state", got)
	}
	if got := node.Hostname(); got != "preview-app" {
		t.Errorf("Hostname = %q, want the sanitized preview-app", got)
	}

	normalized, err := tssp.Normalize(cfg)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if normalized.Ephemeral {
		t.Error("Ephemeral = true, want the durable library default")
	}
	if normalized.HTTPS != tssp.HTTPSAuto {
		t.Errorf("HTTPS = %v, want HTTPSAuto", normalized.HTTPS)
	}
}

// TestNewRejectsAMissingStateDir pins that a configuration mistake is reported
// at New, before anything on disk or the network is touched.
func TestNewRejectsAMissingStateDir(t *testing.T) {
	_, err := tssp.New(tssp.Config{Hostname: "preview"})
	if !errors.Is(err, tssp.ErrConfig) {
		t.Fatalf("New without a state directory = %v, want ErrConfig", err)
	}
}

// TestNormalizeIsIdempotent pins the property the CLI depends on: it normalizes
// a Config, logs the result, and relies on the library seeing the same values
// rather than a differently normalized copy.
func TestNormalizeIsIdempotent(t *testing.T) {
	raw := tssp.Config{
		StateDir: "  /state  ",
		Hostname: "Preview_App",
		AuthKey:  "  tskey-auth-example  ",
		HTTPS:    tssp.HTTPSOn,
		Tags:     []string{" dev-preview ", "tag:dev-preview", ""},
		TCP:      []tssp.TCPForward{{ListenPort: 5432, Target: "127.0.0.1:5432"}},
		Identity: &tssp.IdentityConfig{
			LoginHeader:   " Tailscale-User-Login ",
			StripPrefixes: []string{"Tailscale-"},
		},
	}

	once, err := tssp.Normalize(raw)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	twice, err := tssp.Normalize(once)
	if err != nil {
		t.Fatalf("Normalize of a normalized config: %v", err)
	}
	if !reflect.DeepEqual(once, twice) {
		t.Errorf("Normalize is not idempotent:\n once: %#v\ntwice: %#v", once, twice)
	}
}

// TestValidateTCPForwards covers the two rules Serve relies on. Port 80 and 443
// are a collision only when an HTTP listener will be bound, which is why the
// caller states that rather than the function guessing.
func TestValidateTCPForwards(t *testing.T) {
	duplicate := []tssp.TCPForward{
		{ListenPort: 5432, Target: "127.0.0.1:5432"},
		{ListenPort: 5432, Target: "127.0.0.1:5433"},
	}
	if err := tssp.ValidateTCPForwards(duplicate, false); !errors.Is(err, tssp.ErrConfig) {
		t.Errorf("duplicate ports = %v, want ErrConfig", err)
	}

	for _, port := range []int{80, 443} {
		forwards := []tssp.TCPForward{{ListenPort: port, Target: "127.0.0.1:8080"}}
		if err := tssp.ValidateTCPForwards(forwards, true); !errors.Is(err, tssp.ErrConfig) {
			t.Errorf("port %d with HTTP = %v, want ErrConfig", port, err)
		}
		if err := tssp.ValidateTCPForwards(forwards, false); err != nil {
			t.Errorf("port %d without HTTP = %v, want nil", port, err)
		}
	}
}

// exportedErrors is the taxonomy a caller branches on: the first group is a
// condition no restart fixes, the second is a Node used out of order. Every
// value is wrapped by the library before it is returned, so each one has to
// survive errors.Is.
var exportedErrors = []struct {
	name string
	err  error
}{
	{"ErrConfig", tssp.ErrConfig},
	{"ErrHTTPSUnavailable", tssp.ErrHTTPSUnavailable},
	{"ErrLocked", tssp.ErrLocked},
	{"ErrAuthRejected", tssp.ErrAuthRejected},
	{"ErrNotUp", tssp.ErrNotUp},
	{"ErrNoTCPForwards", tssp.ErrNoTCPForwards},
	{"ErrAlreadyServing", tssp.ErrAlreadyServing},
	{"ErrClosed", tssp.ErrClosed},
}

// TestExportedErrorsSurviveWrapping is the reason the sentinels exist: a caller
// classifies a failure with errors.Is after the library has added context to it,
// and never by reading the message.
func TestExportedErrorsSurviveWrapping(t *testing.T) {
	for _, tc := range exportedErrors {
		t.Run(tc.name, func(t *testing.T) {
			wrapped := fmt.Errorf("library: %w", tc.err)
			if !errors.Is(wrapped, tc.err) {
				t.Fatalf("errors.Is(%v, %s) = false", wrapped, tc.name)
			}
			// A sentinel that matches a different category would make the
			// caller's branch ambiguous, so the values have to stay distinct.
			for _, other := range exportedErrors {
				if other.name != tc.name && errors.Is(wrapped, other.err) {
					t.Errorf("%s also matches %s", tc.name, other.name)
				}
			}
		})
	}
}

// TestErrorTaxonomyIsComplete keeps the table above honest. The sentinels are
// ordinary package vars, so no reflection over imports can enumerate them; the
// declarations are scanned instead, which fails the moment a new exported error
// is added without a row and therefore without a wrapping assertion.
func TestErrorTaxonomyIsComplete(t *testing.T) {
	declared := declaredExportedErrors(t)

	listed := make([]string, 0, len(exportedErrors))
	for _, tc := range exportedErrors {
		listed = append(listed, tc.name)
	}
	slices.Sort(listed)

	if !slices.Equal(declared, listed) {
		t.Errorf("exported error values = %v, table has %v; add the missing sentinel to exportedErrors", declared, listed)
	}
}

// declaredExportedErrors returns every package-level `ErrXxx = errors.New(...)`
// declaration in the library source, sorted.
func declaredExportedErrors(t *testing.T) []string {
	t.Helper()

	declaration := regexp.MustCompile(`(?m)^\s*(?:var\s+)?(Err[A-Z]\w*)\s*=\s*errors\.New`)

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package directory: %v", err)
	}

	found := make(map[string]struct{})
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, match := range declaration.FindAllStringSubmatch(string(src), -1) {
			found[match[1]] = struct{}{}
		}
	}

	names := make([]string, 0, len(found))
	for name := range found {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}
