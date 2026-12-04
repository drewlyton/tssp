package tssp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	// A half-closed side keeps the relay alive until the other side finishes,
	// so an HTTP request body is not truncated when a client shuts down its
	// write side early.
	relayDialTimeout = 10 * time.Second
)

// tcpRelay owns the raw TCP listeners for the process lifetime.
type tcpRelay struct {
	logf logger
	errs chan error
	// wg tracks in-flight connections so shutdown can wait for them.
	wg sync.WaitGroup
	// cancel stops every in-flight relay when the process shuts down.
	cancel  context.CancelFunc
	ctx     context.Context
	closing chan struct{}

	// shutdownOnce makes shutdown idempotent. It is defence in depth for a
	// caller that breaks the sequential rule, because the failure mode is a
	// panic inside the importing program rather than an error it can handle.
	shutdownOnce sync.Once
	// mu guards listeners, because serve appends under it and shutdown copies
	// under it. The two are ordered by the caller's own lifecycle, but a bind
	// failure unwinds through shutdown from a different frame than serve
	// appended in, so the slice is not trusted to be single-threaded.
	mu        sync.Mutex
	listeners []net.Listener
}

func newTCPRelay(logf logger) *tcpRelay {
	ctx, cancel := context.WithCancel(context.Background())
	return &tcpRelay{
		logf:    logf,
		errs:    make(chan error, 1),
		cancel:  cancel,
		ctx:     ctx,
		closing: make(chan struct{}),
	}
}

// serve binds one listener per forward and only then returns, so the caller can
// publish `running` knowing every published port accepts a connection.
func (r *tcpRelay) serve(server tailnetListener, forwards []TCPForward) error {
	bound := make([]net.Listener, 0, len(forwards))
	for _, forward := range forwards {
		listener, err := server.Listen("tcp", fmt.Sprintf(":%d", forward.ListenPort))
		if err != nil {
			closeAll(bound)
			return fmt.Errorf("listen tcp :%d: %w", forward.ListenPort, err)
		}
		bound = append(bound, listener)
	}

	r.mu.Lock()
	r.listeners = append(r.listeners, bound...)
	r.mu.Unlock()

	for i, forward := range forwards {
		r.logf("tssp: forwarding tcp :%d to %s", forward.ListenPort, forward.Target)
		go r.acceptLoop(bound[i], forward)
	}
	return nil
}

// closeAll closes whatever a partial bind already opened. A listener left
// accepting after the caller was told the bind failed is worse than the
// failure itself: the port looks published and nothing is relaying.
func closeAll(listeners []net.Listener) {
	for _, listener := range listeners {
		_ = listener.Close()
	}
}

func (r *tcpRelay) acceptLoop(listener net.Listener, forward TCPForward) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-r.closing:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			r.logf("tssp: accept tcp :%d: %v", forward.ListenPort, err)
			r.report(fmt.Errorf("accept tcp :%d: %w", forward.ListenPort, err))
			return
		}

		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			r.handle(conn, forward)
		}()
	}
}

// handle connects the accepted tailnet connection to the target and relays
// both directions until they finish. A target that is not listening yet is a
// dropped connection rather than a process failure: the service may still be
// starting, and tssp is not its supervisor.
func (r *tcpRelay) handle(client net.Conn, forward TCPForward) {
	defer client.Close()

	dialer := &net.Dialer{Timeout: relayDialTimeout}
	target, err := dialer.DialContext(r.ctx, "tcp", forward.Target)
	if err != nil {
		r.logf("tssp: dial %s for :%d: %v", forward.Target, forward.ListenPort, err)
		return
	}
	defer target.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyAndCloseWrite(target, client)
	}()
	go func() {
		defer wg.Done()
		copyAndCloseWrite(client, target)
	}()
	wg.Wait()
}

// copyAndCloseWrite relays one direction, then half-closes the destination so
// the other direction can finish. It never closes the connections itself; the
// caller owns their lifetime.
func copyAndCloseWrite(dst, src net.Conn) {
	_, _ = io.Copy(dst, src)
	if closer, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = closer.CloseWrite()
		return
	}
	// Not every connection supports a half-close. Closing the whole
	// destination would cut the other direction, so a write deadline is the
	// least destructive nudge to unblock it.
	_ = dst.SetWriteDeadline(time.Now())
}

func (r *tcpRelay) report(err error) {
	select {
	case r.errs <- err:
	default:
	}
}

// shutdown stops new connections, waits briefly for in-flight relays, then
// aborts whatever is left. It tolerates a second call because a panic is not
// something an embedding program can recover from gracefully.
func (r *tcpRelay) shutdown(timeout time.Duration) {
	r.shutdownOnce.Do(func() {
		close(r.closing)
		r.cancel()

		r.mu.Lock()
		listeners := r.listeners
		r.listeners = nil
		r.mu.Unlock()
		closeAll(listeners)

		done := make(chan struct{})
		go func() {
			r.wg.Wait()
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(timeout):
		}
	})
}
