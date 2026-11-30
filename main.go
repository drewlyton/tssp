package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

const (
	// exitRetry is a failure the supervisor should retry: control is
	// unreachable, or a listener died after it was bound.
	exitRetry = 1

	// exitFatal is EX_CONFIG: the next attempt cannot fix it. It is
	// deliberately not 2, because the Go runtime exits 2 on an unrecovered
	// panic and a crash must stay retryable.
	exitFatal = 78
)

// fatalError marks a failure no restart can fix: the configuration is wrong,
// or the HTTPS mode requires a tailnet feature that is missing.
type fatalError struct{ err error }

func (e *fatalError) Error() string { return e.err.Error() }

func (e *fatalError) Unwrap() error { return e.err }

func fatal(err error) error {
	if err == nil {
		return nil
	}
	return &fatalError{err: err}
}

func isFatal(err error) bool {
	var target *fatalError
	return errors.As(err, &target)
}

func exitStatusFor(err error) int {
	if isFatal(err) {
		return exitFatal
	}
	return exitRetry
}

func main() {
	os.Exit(runMain(os.Stdin, os.Stdout, os.Stderr))
}

func runMain(stdin io.Reader, stdout, stderr io.Writer) int {
	logf := func(format string, args ...any) {
		fmt.Fprintf(stderr, format+"\n", args...)
	}

	cfg, rest, err := readConfig(stdin)
	if err != nil {
		logf("tssp: %v", err)
		newEmitter(stdout, false).error(err.Error())
		return exitFatal
	}
	applyAuthKey(&cfg, os.Getenv)

	out := newEmitter(stdout, cfg.QR)
	logf("tssp: starting hostname=%s backend=%s https=%s auth=%s",
		cfg.Hostname, cfg.BackendAddr, cfg.HTTPS, authMode(cfg.AuthKey))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	signals, stopSignals := signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
	defer stopSignals()

	// The supervisor holds stdin open for the process lifetime and closes it
	// to ask for shutdown, so EOF is a clean exit rather than a config error.
	go func() {
		_, _ = io.Copy(io.Discard, rest)
		cancel()
	}()

	if err := run(signals, cfg, out, logf); err != nil {
		out.error(err.Error())
		logf("tssp: %v", err)
		return exitStatusFor(err)
	}
	return 0
}

// authMode keeps the startup log useful without ever printing the key.
func authMode(key string) string {
	if key == "" {
		return "interactive"
	}
	return "key"
}

// readConfig consumes the single startup line and returns the reader for the
// rest of stdin, whose EOF the caller treats as a shutdown request.
func readConfig(r io.Reader) (Config, io.Reader, error) {
	buffered := bufio.NewReader(r)
	line, err := buffered.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return Config{}, nil, fmt.Errorf("read config: %w", err)
	}
	if strings.TrimSpace(line) == "" {
		return Config{}, nil, errors.New("read config: expected one JSON line on stdin")
	}

	cfg, err := parseConfig([]byte(line))
	if err != nil {
		return Config{}, nil, err
	}
	return cfg, buffered, nil
}
