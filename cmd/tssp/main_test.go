package main

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/drewlyton/tssp"
)

func TestRunMainReportsUnusableConfigAsFatal(t *testing.T) {
	cases := map[string]string{
		"empty stdin":        "",
		"not json":           "not json\n",
		"missing backend":    `{"state_dir":"/tmp/tssp"}` + "\n",
		"unknown https mode": `{"state_dir":"/tmp/tssp","backend_addr":"127.0.0.1:4000","https":"maybe"}` + "\n",
	}

	for name, stdin := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv("TS_AUTHKEY", "")
			t.Setenv("TS_AUTH_KEY", "")

			var stdout, stderr bytes.Buffer

			if got := runMain(strings.NewReader(stdin), &stdout, &stderr); got != exitFatal {
				t.Fatalf("exit status = %d, want %d", got, exitFatal)
			}
			if !strings.Contains(stdout.String(), `"event":"error"`) {
				t.Errorf("stdout = %q, want an error event", stdout.String())
			}
			if stderr.Len() == 0 {
				t.Error("stderr is empty, want the reason for the exit")
			}
		})
	}
}

// A fatal failure has to stay distinguishable from a retryable one through the
// wrapping that names what failed.
func TestFatalErrorsKeepTheirCause(t *testing.T) {
	cause := errors.New("https is required")
	wrapped := fatal(errors.Join(errors.New("listen tls"), cause))

	if !isFatal(wrapped) {
		t.Fatal("wrapped fatal error is not reported as fatal")
	}
	if !errors.Is(wrapped, cause) {
		t.Error("wrapped fatal error lost its cause")
	}
	if exitStatusFor(wrapped) != exitFatal {
		t.Errorf("exit status = %d, want %d", exitStatusFor(wrapped), exitFatal)
	}
	if isFatal(errors.New("connect")) || exitStatusFor(errors.New("connect")) != exitRetry {
		t.Error("an ordinary error is treated as fatal")
	}
	if got := exitStatusFor(fatal(nil)); got != exitRetry {
		t.Errorf("fatal(nil) exit status = %d, want the retry status", got)
	}
}

// TestExitStatusMapsErrorValues pins the by-error-type mapping: a failure is
// classified by the category it carries, not by the call site that raised it.
func TestExitStatusMapsErrorValues(t *testing.T) {
	for _, err := range []error{
		tssp.ErrConfig, tssp.ErrLocked, tssp.ErrHTTPSUnavailable, tssp.ErrAuthRejected,
	} {
		if got := exitStatusFor(err); got != exitFatal {
			t.Errorf("exitStatusFor(%v) = %d, want %d", err, got, exitFatal)
		}
	}
	for _, err := range []error{
		tssp.ErrNotUp, tssp.ErrNoTCPForwards, tssp.ErrAlreadyServing, tssp.ErrClosed,
		errors.New("listener died"),
	} {
		if got := exitStatusFor(err); got != exitRetry {
			t.Errorf("exitStatusFor(%v) = %d, want %d", err, got, exitRetry)
		}
	}
}

func TestExitCodes(t *testing.T) {
	if exitRetry != 1 {
		t.Errorf("exitRetry = %d, want 1", exitRetry)
	}
	if exitFatal != 78 {
		t.Errorf("exitFatal = %d, want 78", exitFatal)
	}
	// The Go runtime exits 2 on an unrecovered panic, and a crash must be
	// retried, not treated as a bad configuration.
	if exitFatal == 2 {
		t.Fatal("fatal exit status is 2, which is the status of an unrecovered panic")
	}
}

func TestStdinIsTerminalIsFalseForAPipe(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer reader.Close()
	defer writer.Close()

	if stdinIsTerminal(reader) {
		t.Error("stdinIsTerminal(pipe) = true, want false")
	}
}

func TestStdinIsTerminalIsFalseForDevNull(t *testing.T) {
	file, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	defer file.Close()

	// /dev/null is a character device but not a terminal; a bare tssp with
	// stdin closed this way must still take the supervisor contract path.
	if stdinIsTerminal(file) {
		t.Error("stdinIsTerminal(/dev/null) = true, want false")
	}
}

func TestVerboseLogsReadsTSSPVerbose(t *testing.T) {
	for value, want := range map[string]bool{
		"":      false,
		"0":     false,
		"no":    false,
		"1":     true,
		"true":  true,
		" YES ": true,
	} {
		t.Setenv("TSSP_VERBOSE", value)
		if got := verboseLogs(); got != want {
			t.Errorf("verboseLogs() with TSSP_VERBOSE=%q = %v, want %v", value, got, want)
		}
	}
}
