//go:build !unix

package main

import "errors"

// errNodeDirLocked reports a directory another process already owns.
var errNodeDirLocked = errors.New("node directory is locked by another tssp process")

// stateLock is a no-op on platforms without flock. tssp ships linux and macOS
// binaries; this file exists so the package still builds everywhere.
type stateLock struct{}

func acquireStateLock(string) (*stateLock, error) { return &stateLock{}, nil }

func (l *stateLock) release() {}
