package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/drewlyton/tssp"
	"github.com/drewlyton/tssp/proxy"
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

// logger is the diagnostic sink the CLI and its lifecycle helpers take. The
// library keeps its own unexported alias so neither package's callers depend on
// the other's spelling.
type logger = func(format string, args ...any)

// configError tags a CLI-side failure with tssp.ErrConfig without changing its
// message: exitStatusFor branches on the category, while the operator reads the
// original text. The library keeps the same wrapper unexported, because a
// classifier is not part of its surface.
type configError struct {
	err error
}

func (e *configError) Error() string { return e.err.Error() }

func (e *configError) Unwrap() error { return e.err }

func (e *configError) Is(target error) bool {
	return target == tssp.ErrConfig || errors.Is(e.err, target)
}

// fatal marks a failure no restart can fix. The category, not the call site,
// is what exitStatusFor branches on.
func fatal(err error) error {
	if err == nil {
		return nil
	}
	return &configError{err: err}
}

func isFatal(err error) bool {
	return errors.Is(err, tssp.ErrConfig) ||
		errors.Is(err, tssp.ErrLocked) ||
		errors.Is(err, tssp.ErrHTTPSUnavailable) ||
		errors.Is(err, tssp.ErrAuthRejected)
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
		return exitStatusFor(err)
	}

	return runForeground(cfg, stdout, stderr, logf)
}

// runForeground is the lifecycle for the CLI path. Signals are the shutdown
// request here, not stdin: a CLI is routinely started with stdin closed or
// redirected from /dev/null (a systemd unit, nohup, a container), and treating
// that EOF as "shut down now" would make it exit immediately.
func runForeground(cli *cliConfig, stdout, stderr io.Writer, logf logger) int {
	out := newEmitter(stdout, false)
	out.human = cli.PrintURL

	logf("tssp: starting hostname=%s serve=%s tcp=%d https=%s auth=%s version=%s",
		cli.Hostname, orNone(cli.BackendAddr), len(cli.TCP), cli.HTTPS, authMode(cli.AuthKey), version)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	signals, stopSignals := signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
	defer stopSignals()

	if err := runNode(signals, cli.Config, cli.BackendAddr, out, logf); err != nil {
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

	wire, rest, err := readWireConfig(stdin)
	if err != nil {
		logf("tssp: %v", err)
		newEmitter(stdout, false).error(err.Error())
		return exitStatusFor(err)
	}
	applyAuthKey(&wire, os.Getenv)

	// Normalize before logging so the start line names the sanitized hostname
	// and the resolved HTTPS mode, not the raw wire spelling.
	cfg, err := tssp.Normalize(wire.Config())
	if err != nil {
		logf("tssp: %v", err)
		newEmitter(stdout, false).error(err.Error())
		return exitStatusFor(err)
	}

	out := newEmitter(stdout, wire.QR)
	logf("tssp: starting hostname=%s serve=%s https=%s auth=%s",
		cfg.Hostname, wire.BackendAddr, cfg.HTTPS, authMode(cfg.AuthKey))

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

	if err := runNode(signals, cfg, wire.BackendAddr, out, logf); err != nil {
		out.error(err.Error())
		logf("tssp: %v", err)
		return exitStatusFor(err)
	}
	return 0
}

// runNode is the one lifecycle both front ends share. The callbacks are the
// only output seam: the library never writes to stdout.
func runNode(ctx context.Context, cfg tssp.Config, backendAddr string, out *emitter, logf logger) error {
	// The CLI owns these: they are output policy, not node behaviour.
	cfg.Verbose = verboseLogs()
	cfg.Logf = logf
	cfg.OnLoginURL = func(url string) {
		out.notifyAuthURL(url)
	}
	cfg.OnServing = func(running tssp.Running) {
		out.write(runningEventFrom(running))
	}

	node, err := tssp.New(cfg)
	if err != nil {
		return err
	}
	defer node.Close()

	if err := node.Up(ctx); err != nil {
		// A shutdown that arrives while the node is still enrolling is a clean
		// exit, not a failure to report and retry.
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}

	var handler http.Handler
	if backendAddr != "" {
		backend, err := url.Parse("http://" + backendAddr)
		if err != nil {
			return fatal(fmt.Errorf("backend address: %w", err))
		}
		handler = proxy.Handler(proxy.Config{
			Target:   backend,
			Identity: cfg.Identity,
			WhoIs:    node.WhoIs,
			Logf:     logf,
		})
	}

	if handler != nil {
		return node.Serve(ctx, handler)
	}
	return node.ServeTCP(ctx)
}

// verboseLogs reports whether TSSP_VERBOSE asks for the diagnostics tssp keeps
// out of the way by default. It lives on the CLI side because the library takes
// the decision in Config.Verbose.
func verboseLogs() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("TSSP_VERBOSE"))) {
	case "1", "true", "yes":
		return true
	}
	return false
}

// authMode keeps the startup log useful without ever printing the key.
func authMode(key string) string {
	if key == "" {
		return "interactive"
	}
	return "key"
}

// readWireConfig consumes the single startup line and returns the reader for
// the rest of stdin, whose EOF the caller treats as a shutdown request.
func readWireConfig(r io.Reader) (WireConfig, io.Reader, error) {
	buffered := bufio.NewReader(r)
	line, err := buffered.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return WireConfig{}, nil, fatal(fmt.Errorf("read config: %w", err))
	}
	if strings.TrimSpace(line) == "" {
		return WireConfig{}, nil, fatal(errors.New("read config: expected one JSON line on stdin"))
	}

	cfg, err := ParseWireConfig([]byte(line))
	if err != nil {
		return WireConfig{}, nil, err
	}
	return cfg, buffered, nil
}
