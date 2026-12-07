//go:build !windows

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func validPrivateEndpoint(endpoint string) bool {
	return len(endpoint) < 104 && filepath.IsAbs(endpoint) && filepath.Clean(endpoint) == endpoint &&
		!strings.ContainsRune(endpoint, 0) && filepath.Base(endpoint) == "relay" && strings.HasPrefix(filepath.Base(filepath.Dir(endpoint)), "nito-ipc-")
}

func listenPrivateEndpoint() (net.Listener, string, func(), error) {
	directory, e := os.MkdirTemp("", "nito-ipc-")
	if e != nil {
		return nil, "", nil, e
	}
	endpoint := filepath.Join(directory, "relay")
	if !validPrivateEndpoint(endpoint) {
		os.Remove(directory)
		directory, e = os.MkdirTemp("/tmp", "nito-ipc-")
		if e != nil {
			return nil, "", nil, e
		}
		endpoint = filepath.Join(directory, "relay")
	}
	if e = os.Chmod(directory, 0700); e != nil {
		os.Remove(directory)
		return nil, "", nil, e
	}
	listener, e := net.Listen("unix", endpoint)
	if e != nil {
		os.Remove(directory)
		return nil, "", nil, e
	}
	cleanup := func() { listener.Close(); os.Remove(endpoint); os.Remove(directory) }
	if e = os.Chmod(endpoint, 0600); e != nil {
		cleanup()
		return nil, "", nil, e
	}
	return listener, endpoint, cleanup, nil
}

func dialPrivateEndpoint(ctx context.Context, endpoint string) (net.Conn, error) {
	if !validPrivateEndpoint(endpoint) {
		return nil, errors.New("Invalid private network endpoint.")
	}
	for _, check := range []struct {
		path string
		mode os.FileMode
		kind os.FileMode
	}{{filepath.Dir(endpoint), 0700, os.ModeDir}, {endpoint, 0600, os.ModeSocket}} {
		info, e := os.Lstat(check.path)
		if e != nil {
			return nil, e
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != uint32(os.Geteuid()) || info.Mode().Perm() != check.mode || info.Mode()&os.ModeType != check.kind {
			return nil, errors.New("Invalid private network endpoint owner or permissions.")
		}
	}
	return (&net.Dialer{}).DialContext(ctx, "unix", endpoint)
}
