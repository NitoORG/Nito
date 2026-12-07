package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func windowsPrivatePair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	listener, endpoint, cleanup, e := listenPrivateEndpoint()
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(cleanup)
	type result struct {
		connection net.Conn
		err        error
	}
	accepted := make(chan result, 1)
	go func() {
		connection, e := listener.Accept()
		accepted <- result{connection, e}
	}()
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	client, e := dialPrivateEndpoint(ctx, endpoint)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { client.Close() })
	select {
	case server := <-accepted:
		if server.err != nil {
			t.Fatal(server.err)
		}
		t.Cleanup(func() { server.connection.Close() })
		return client, server.connection
	case <-ctx.Done():
		t.Fatal(ctx.Err())
		return nil, nil
	}
}

func TestWindowsPrivatePipeIdentity(t *testing.T) {
	client, _ := windowsPrivatePair(t)
	owner, e := privateOwner()
	if e != nil {
		t.Fatal(e)
	}
	if e := privatePipeOwner(client, owner); e != nil {
		t.Fatal(e)
	}
	other, e := windows.CreateWellKnownSid(windows.WinWorldSid)
	if e != nil {
		t.Fatal(e)
	}
	if e := privatePipeOwner(client, other); !errors.Is(e, windows.ERROR_ACCESS_DENIED) {
		t.Fatal("Different pipe owner accepted", e)
	}
	handle := client.(interface{ Fd() uintptr })
	security, e := windows.GetSecurityInfo(windows.Handle(handle.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		t.Fatal(e)
	}
	control, _, e := security.Control()
	if e != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("Pipe permissions can be inherited", e)
	}
	acl, _, e := security.DACL()
	if e != nil || acl == nil || acl.AceCount != 1 {
		t.Fatal("Unexpected pipe access rules", e)
	}
}

func TestWindowsPrivatePipeCancellationAndDeadline(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if connection, e := dialPrivateEndpoint(ctx, `\\.\pipe\nito-network-00000000000000000000000000000000`); e == nil {
		connection.Close()
		t.Fatal("Cancelled pipe connection accepted")
	} else if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	client, server := windowsPrivatePair(t)
	if e := client.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); e != nil {
		t.Fatal(e)
	}
	var value [1]byte
	if _, e := client.Read(value[:]); !errors.Is(e, os.ErrDeadlineExceeded) {
		t.Fatal("Pipe read did not time out", e)
	}
	if e := client.SetReadDeadline(time.Time{}); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { _, e := server.Write([]byte{7}); done <- e }()
	if _, e := io.ReadFull(client, value[:]); e != nil || value[0] != 7 {
		t.Fatal("Pipe did not recover after deadline", e)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	read := make(chan error, 1)
	go func() { _, e := client.Read(value[:]); read <- e }()
	if e := client.Close(); e != nil {
		t.Fatal(e)
	}
	select {
	case e := <-read:
		if e == nil {
			t.Fatal("Closing the pipe left its read active")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Closing the pipe did not cancel its read")
	}
}
