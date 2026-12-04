package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drewlyton/tssp"
)

func TestRandomHostnameShape(t *testing.T) {
	// Fixed bytes make the pick deterministic without exposing the RNG.
	name, err := randomHostname(bytes.NewReader([]byte{0, 0, 0, 0, 0, 0}))
	if err != nil {
		t.Fatalf("randomHostname: %v", err)
	}
	if name != "amber-otter-01" {
		t.Errorf("name = %q, want amber-otter-01", name)
	}
	// A DNS label stops at 63 bytes, and the generated name must fit.
	if len(name) > 63 {
		t.Errorf("name %q is longer than a DNS label", name)
	}
	if !randomNamePattern.MatchString(name) {
		t.Errorf("name = %q, does not match adjective-noun-NN", name)
	}
}

func TestRandomHostnameRejectsShortEntropy(t *testing.T) {
	if _, err := randomHostname(bytes.NewReader([]byte{0})); err == nil {
		t.Fatal("randomHostname accepted a truncated reader")
	}
}

func TestAppKeyIsTheListenSurface(t *testing.T) {
	cases := []struct {
		serve    string
		forwards []tssp.TCPForward
		want     string
	}{
		{"127.0.0.1:3000", nil, "serve-3000"},
		{"127.0.0.1:3000", []tssp.TCPForward{{ListenPort: 5432}}, "serve-3000"},
		{"", []tssp.TCPForward{{ListenPort: 5432}}, "tcp-5432"},
		{"", []tssp.TCPForward{{ListenPort: 6379}, {ListenPort: 5432}}, "tcp-5432"},
		{"", nil, "default"},
	}
	for _, tc := range cases {
		if got := appKey(tc.serve, tc.forwards); got != tc.want {
			t.Errorf("appKey(%q, %v) = %q, want %q", tc.serve, tc.forwards, got, tc.want)
		}
	}
}

func TestStableHostnameIsRemembered(t *testing.T) {
	dir := t.TempDir()

	first, err := stableHostname(dir, "", "serve-3000")
	if err != nil {
		t.Fatalf("stableHostname: %v", err)
	}
	second, err := stableHostname(dir, "", "serve-3000")
	if err != nil {
		t.Fatalf("stableHostname: %v", err)
	}
	if first != second {
		t.Errorf("name changed: %q then %q", first, second)
	}
}

func TestStableHostnameKeepsExplicitName(t *testing.T) {
	dir := t.TempDir()
	name, err := stableHostname(dir, "  Chosen Name  ", "serve-3000")
	if err != nil {
		t.Fatalf("stableHostname: %v", err)
	}
	if name != "Chosen Name" {
		t.Errorf("name = %q, want the explicit name, trimmed", name)
	}
	if _, err := os.Stat(filepath.Join(dir, "names")); !os.IsNotExist(err) {
		t.Errorf("name directory created for an explicit name: %v", err)
	}
}

func TestStableHostnameWritesPrivateFiles(t *testing.T) {
	dir := t.TempDir()
	name, err := stableHostname(dir, "", "serve-3000")
	if err != nil {
		t.Fatalf("stableHostname: %v", err)
	}

	info, err := os.Stat(filepath.Join(dir, "names", "serve-3000"))
	if err != nil {
		t.Fatalf("stat name file: %v", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Errorf("name file mode = %o, want no group/other access", info.Mode().Perm())
	}

	data, err := os.ReadFile(filepath.Join(dir, "names", "serve-3000"))
	if err != nil {
		t.Fatalf("read name file: %v", err)
	}
	if strings.TrimSpace(string(data)) != name {
		t.Errorf("stored name = %q, want %q", data, name)
	}
}

func TestStableHostnameRejectsEmptyNameFile(t *testing.T) {
	dir := t.TempDir()
	nameDir := filepath.Join(dir, "names")
	if err := os.MkdirAll(nameDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nameDir, "serve-3000"), nil, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	// An empty file is a corrupted name, not "generate a new one": silently
	// changing the node identity would be worse than failing.
	if _, err := stableHostname(dir, "", "serve-3000"); err == nil {
		t.Fatal("stableHostname accepted an empty name file")
	}
}
