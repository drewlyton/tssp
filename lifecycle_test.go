package tssp

// lifecycle_test.go pins the failure paths of the node lifecycle. Each test
// here reproduces a way an embedded node could hurt its host: a lock that
// outlived a failed Up, a panic inside the library, and listeners left
// accepting traffic for a node the caller was told had failed.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
)

// A failed Up must release the lock it took. Otherwise the caller's next
// attempt reports ErrLocked, which blames the machine for a shutdown the caller
// itself asked for, and the lock stays held for the life of the process.
func TestFailedUpReleasesTheLock(t *testing.T) {
	dir := t.TempDir()
	node, err := New(Config{StateDir: dir, Hostname: "leak"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer node.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := node.Up(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Up on a cancelled context = %v, want context.Canceled", err)
	}

	// A restart in the same process is the case that used to fail: the previous
	// attempt must not still own the directory.
	lock, err := acquireStateLock(filepath.Join(dir, "leak"))
	if err != nil {
		t.Fatalf("acquire after a failed Up: %v", err)
	}
	lock.release()
}

// Close after a cancelled Up must be safe and must not panic, and a failed Up
// must leave the node closable rather than half-torn-down. Doc comments forbid
// running Close concurrently with Up, so this exercises the ordered path the
// contract does support: Up ends, then Close.
func TestCloseAfterCancelledUpIsSafe(t *testing.T) {
	for i := 0; i < 5; i++ {
		node, err := New(Config{
			StateDir: t.TempDir(), Hostname: "ordered",
			ControlURL: "http://127.0.0.1:1",
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if err := node.Up(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("Up on a cancelled context = %v, want context.Canceled", err)
		}
		if err := node.Close(); err != nil {
			t.Fatalf("Close after a failed Up: %v", err)
		}
		if err := node.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
		if got := node.URL(); got != "" {
			t.Errorf("URL after Close = %q, want empty", got)
		}
	}
}

// Close is documented as always callable, so it must not panic on a node whose
// shutdown channel was never set up: a helper-built node, or a future caller
// that fails before New finishes.
func TestCloseOnAPartiallyBuiltNodeDoesNotPanic(t *testing.T) {
	node := &Node{}
	if err := node.Close(); err != nil {
		t.Fatalf("Close on an empty Node: %v", err)
	}
}

// A bind that fails partway must not leave earlier listeners accepting. A port
// that answers for a node the caller was told had failed is worse than the
// failure: nothing is relaying, and the caller has no way to tell.
func TestPartialBindFailureClosesWhatItBound(t *testing.T) {
	fake := &fakeTailnet{failNext: false, failAt: 2} // TLS binds, the :80 redirect fails
	status := &ipnstate.Status{
		TailscaleIPs:   []netip.Addr{netip.MustParseAddr("100.64.0.9")},
		CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSEnabled: true},
		CertDomains:    []string{"preview.tailnet.ts.net"},
		BackendState:   "Running",
		Self:           &ipnstate.PeerStatus{DNSName: "preview.tailnet.ts.net."},
		AuthURL:        "",
	}

	node, served := testServingNode(t, Config{HTTPS: HTTPSOn}, fake, status)
	node.up = true

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := node.Serve(ctx, http.NotFoundHandler()); err == nil {
		t.Fatal("Serve succeeded with a failing bind, want an error")
	}
	if len(*served) != 0 {
		t.Errorf("OnServing fired %d times after a failed bind, want 0", len(*served))
	}

	for _, listener := range fake.boundListeners() {
		if _, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second); err == nil {
			t.Errorf("listener %s still accepts connections after the bind failed", listener.Addr())
		}
	}
}

// shutdown is reached from Close and from a failed bind, so it has to tolerate
// being run twice: closing a channel twice would panic in the host process.
func TestRelayShutdownIsIdempotent(t *testing.T) {
	relay := newTCPRelay(t.Logf)
	relay.shutdown(time.Second)
	relay.shutdown(time.Second)
}

// A closed node must say so. Leaving the client behind made WhoIs return a raw
// tsnet error like "use of closed network connection", which a caller cannot
// classify as a shutdown.
func TestWhoIsReportsClosedAndNotUp(t *testing.T) {
	node, err := New(Config{StateDir: t.TempDir(), Hostname: "whois"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if _, err := node.WhoIs(context.Background(), "127.0.0.1:1"); !errors.Is(err, ErrNotUp) {
		t.Errorf("WhoIs before Up = %v, want ErrNotUp", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := node.Up(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Up on a cancelled context = %v", err)
	}

	// A failed Up leaves the node usable only for Close, so this is still the
	// "never came up" case rather than a closed one.
	if _, err := node.WhoIs(context.Background(), "127.0.0.1:1"); !errors.Is(err, ErrNotUp) {
		t.Errorf("WhoIs after a failed Up = %v, want ErrNotUp", err)
	}

	if err := node.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := node.WhoIs(context.Background(), "127.0.0.1:1"); !errors.Is(err, ErrClosed) {
		t.Errorf("WhoIs after Close = %v, want ErrClosed", err)
	}
}
