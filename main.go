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

	"golang.org/x/term"
)

const (
	// exitRetry is a failure the supervisor should retry: control is
	// unreachable, or a listener died after it was bound.
	exitRetry = 1

	// exitFatal is EX_CONFIG: the next attempt cannot fix it. It is
	// deliberately not 2, because the Go runtime exits 2 on an unrecovered
	// panic and a crash must stay retryable.
	exitFatal = 78

	// exitUsage is EX_USAGE, for a CLI invocation a person got wrong. The
	// supervisor contract never takes this path: it always has flags or a
	// piped config.
	exitUsage = 64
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
	// Two front ends, one core: a flag-driven CLI for a person, and the stdin
	// contract for a supervisor. The flag path is only taken when an argument
	// is present, so a supervisor that passes nothing keeps the stdin contract.
	if len(os.Args) > 1 {
		os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}

	// No arguments and a terminal is a person, not a supervisor. Blocking on a
	// JSON line they cannot see would look like a hang; show the flags instead.
	// A pipe still gets the contract, which is how a supervisor drives tssp.
	if stdinIsTerminal(os.Stdin) {
		fmt.Fprint(os.Stderr, usageText())
		fmt.Fprintln(os.Stderr, "\ntssp: no config on stdin; pass flags to serve an app, or pipe the supervisor contract.")
		os.Exit(exitUsage)
	}

	os.Exit(runMain(os.Stdin, os.Stdout, os.Stderr))
}

func stdinIsTerminal(file *os.File) bool {
	return term.IsTerminal(int(file.Fd()))
}

// runCLI is the human path. It resolves flags into the same Config the
// supervisor contract builds, then runs the identical node code.
func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	logf := func(format string, args ...any) {
		fmt.Fprintf(stderr, format+"\n", args...)
	}

	cfg, err := parseFlags(args, os.Getenv)
	if err != nil {
		switch {
		case errors.Is(err, errHelp):
			fmt.Fprint(stdout, usageText())
			return 0
		case errors.Is(err, errVersion):
			fmt.Fprintf(stdout, "tssp %s\n", version)
			return 0
		}
		fmt.Fprintf(stderr, "tssp: %v\n", err)
		return exitFatal
	}

	if !cfg.PrintURL {
		return runForeground(cfg.Config, stdout, stderr, logf)
	}

	out := newEmitter(stdout, false)
	out.human = true
	return runForeground(cfg.Config, stdout, stderr, logf, out)
}

// runForeground is the lifecycle for the CLI path. Signals are the shutdown
// request here, not stdin: a CLI is routinely started with stdin closed or
// redirected from /dev/null (a systemd unit, nohup, a container), and treating
// that EOF as "shut down now" would make it exit immediately.
func runForeground(cfg Config, stdout, stderr io.Writer, logf logger, emitter ...*emitter) int {
	out := newEmitter(stdout, false)
	if len(emitter) > 0 {
		out = emitter[0]
	}

	logf("tssp: starting hostname=%s serve=%s tcp=%d https=%s auth=%s version=%s",
		cfg.Hostname, orNone(cfg.BackendAddr), len(cfg.TCP), cfg.HTTPS, authMode(cfg.AuthKey), version)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	signals, stopSignals := signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
	defer stopSignals()

	if err := run(signals, cfg, out, logf); err != nil {
		out.error(err.Error())
		logf("tssp: %v", err)
		return exitStatusFor(err)
	}
	return 0
}

// orNone keeps a TCP-only start line readable.
func orNone(value string) string {
	if value == "" {
		return "none"
	}
	return value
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
	logf("tssp: starting hostname=%s serve=%s https=%s auth=%s",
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
