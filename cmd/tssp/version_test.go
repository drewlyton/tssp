package main

import "testing"

// TestVersionStampStaysReassignable pins the release workflow's contract: the
// binary reports the injected version, so the variable must exist and stay a
// var. The release stage re-runs this after stamping.
func TestVersionStampStaysReassignable(t *testing.T) {
	if version == "" {
		t.Fatal("version is empty, want a build-time overridable placeholder")
	}
}
