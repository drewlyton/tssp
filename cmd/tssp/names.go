package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/drewlyton/tssp"
)

// A readable default name is better than a hostname collision: two people
// serving the same port would both be "tssp-3000", and control would suffix one
// into "tssp-3000-1" with no clue which is which. Random words are easier to
// recognise, to say out loud, and to paste into a chat.
var (
	nameAdjectives = []string{
		"amber", "brave", "calm", "crisp", "dusty", "eager", "faint", "gentle",
		"happy", "humble", "icy", "jolly", "keen", "light", "mellow", "nimble",
		"olive", "pale", "quiet", "rapid", "silver", "tidy", "umber", "vivid",
		"warm", "young", "zesty", "bold", "cozy", "dapper", "fresh", "golden",
	}
	nameNouns = []string{
		"otter", "river", "cedar", "falcon", "meadow", "lantern", "harbor", "summit",
		"willow", "badger", "canyon", "delta", "ember", "forest", "glacier", "heron",
		"island", "juniper", "kettle", "lagoon", "marble", "nectar", "orchard", "pebble",
		"quartz", "raven", "sparrow", "thistle", "valley", "walnut", "yarrow", "zephyr",
	}
)

// randomHostname returns "<adjective>-<noun>-<NN>", for example
// "quiet-lantern-42". The number keeps the space wide enough that a collision
// inside one tailnet is unlikely without making the name hard to read.
func randomHostname(r io.Reader) (string, error) {
	adjective, err := pickWord(r, nameAdjectives)
	if err != nil {
		return "", err
	}
	noun, err := pickWord(r, nameNouns)
	if err != nil {
		return "", err
	}
	number, err := pickNumber(r, 1, 99)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s-%s-%02d", adjective, noun, number), nil
}

func pickWord(r io.Reader, words []string) (string, error) {
	index, err := pickNumber(r, 0, len(words)-1)
	if err != nil {
		return "", err
	}
	return words[index], nil
}

func pickNumber(r io.Reader, low, high int) (int, error) {
	var buf [2]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, err
	}
	span := high - low + 1
	return low + int(binary.BigEndian.Uint16(buf[:]))%span, nil
}

// appKey names the identity of one invocation: the listen surface, not the
// target. Changing where a forward points keeps the node name; changing which
// port it listens on is a different app and gets a different name.
func appKey(serve string, forwards []tssp.TCPForward) string {
	if serve != "" {
		if _, port, err := net.SplitHostPort(serve); err == nil {
			return "serve-" + port
		}
		return "serve"
	}
	if len(forwards) > 0 {
		lowest := forwards[0].ListenPort
		for _, forward := range forwards[1:] {
			if forward.ListenPort < lowest {
				lowest = forward.ListenPort
			}
		}
		return fmt.Sprintf("tcp-%d", lowest)
	}
	return "default"
}

// stableHostname returns the explicit name, or a generated one remembered on
// disk. Remembering matters: a fresh random name on every start would register
// a new tailnet node on every restart, with a new URL and a new certificate.
func stableHostname(stateDir, explicit, key string) (string, error) {
	explicit = strings.TrimSpace(explicit)
	if explicit != "" {
		return explicit, nil
	}

	nameDir := filepath.Join(stateDir, "names")
	path := filepath.Join(nameDir, key)

	if name, err := readName(path); err == nil {
		return name, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("read node name: %w", err)
	}

	name, err := randomHostname(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate node name: %w", err)
	}
	if err := os.MkdirAll(nameDir, 0o700); err != nil {
		return "", fmt.Errorf("create node name directory: %w", err)
	}

	// O_EXCL makes the first writer win, so two simultaneous starts of the same
	// app agree on one name instead of overwriting each other.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return readName(path)
	}
	if err != nil {
		return "", fmt.Errorf("save node name: %w", err)
	}
	if _, err := io.WriteString(file, name+"\n"); err != nil {
		file.Close()
		return "", fmt.Errorf("save node name: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", fmt.Errorf("save node name: %w", err)
	}
	return name, nil
}

func readName(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	name := strings.TrimSpace(string(data))
	if name == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return name, nil
}
