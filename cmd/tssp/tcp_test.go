package main

import "testing"

func TestParseTCPForward(t *testing.T) {
	cases := map[string]string{
		"5432":                "5432=127.0.0.1:5432",
		"5432=127.0.0.1:5432": "5432=127.0.0.1:5432",
		"5433=127.0.0.1:5432": "5433=127.0.0.1:5432",
		" 5432 ":              "5432=127.0.0.1:5432",
		"5432=[::1]:5432":     "5432=[::1]:5432",
	}
	for raw, want := range cases {
		forward, err := parseTCPForward(raw)
		if err != nil {
			t.Errorf("parseTCPForward(%q): %v", raw, err)
			continue
		}
		if got := forward.String(); got != want {
			t.Errorf("parseTCPForward(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestParseTCPForwardRejectsBadInput(t *testing.T) {
	for _, raw := range []string{
		"", "0", "70000", "abc", "5432=", "5432=nothost", "=127.0.0.1:5432",
		"5432=127.0.0.1", "5432=user@127.0.0.1:5432",
	} {
		if _, err := parseTCPForward(raw); err == nil {
			t.Errorf("parseTCPForward(%q) succeeded, want error", raw)
		}
	}
}
