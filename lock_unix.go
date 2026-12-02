//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// stateLock holds an exclusive advisory lock on the node directory. Two tssp
// processes sharing a node directory would race on tailscaled.state, which
// corrupts the registration instead of failing cleanly.
type stateLock struct {
	file *os.File
}

// errNodeDirLocked reports a directory another process already owns. It is
// retryable: the usual cause is a restart overlapping the previous drain.
var errNodeDirLocked = errors.New("node directory is locked by another tssp process")

func acquireStateLock(dir string) (*stateLock, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create node directory: %w", err)
	}

	path := filepath.Join(dir, ".lock")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}

	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errNodeDirLocked
		}
		return nil, fmt.Errorf("lock node directory: %w", err)
	}

	return &stateLock{file: file}, nil
}

func (l *stateLock) release() {
	if l == nil || l.file == nil {
		return
	}
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	_ = l.file.Close()
	l.file = nil
}
