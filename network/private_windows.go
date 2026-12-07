package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"strings"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func validPrivateEndpoint(endpoint string) bool {
	const prefix = `\\.\pipe\nito-network-`
	if !strings.HasPrefix(endpoint, prefix) || len(endpoint) != len(prefix)+32 {
		return false
	}
	decoded, e := hex.DecodeString(strings.TrimPrefix(endpoint, prefix))
	return e == nil && len(decoded) == 16 && hex.EncodeToString(decoded) == strings.TrimPrefix(endpoint, prefix)
}

func hardenPrivateProcess() error {
	windows.SetErrorMode(windows.SEM_FAILCRITICALERRORS | windows.SEM_NOGPFAULTERRORBOX | windows.SEM_NOOPENFILEERRORBOX)
	return nil
}

func privateOwner() (*windows.SID, error) {
	token := windows.GetCurrentProcessToken()
	owner, e := token.GetTokenUser()
	if e != nil {
		return nil, e
	}
	return owner.User.Sid.Copy()
}

func listenPrivateEndpoint() (net.Listener, string, func(), error) {
	owner, e := privateOwner()
	if e != nil {
		return nil, "", nil, e
	}
	security := "O:" + owner.String() + "D:P(A;;GA;;;" + owner.String() + ")"
	var random [16]byte
	if _, e = rand.Read(random[:]); e != nil {
		return nil, "", nil, e
	}
	endpoint := `\\.\pipe\nito-network-` + hex.EncodeToString(random[:])
	listener, e := winio.ListenPipe(endpoint, &winio.PipeConfig{SecurityDescriptor: security, MessageMode: true, InputBufferSize: 65536, OutputBufferSize: 65536})
	if e != nil {
		return nil, "", nil, e
	}
	return listener, endpoint, func() { listener.Close() }, nil
}

func dialPrivateEndpoint(ctx context.Context, endpoint string) (net.Conn, error) {
	if !validPrivateEndpoint(endpoint) {
		return nil, errors.New("Invalid private network endpoint.")
	}
	owner, e := privateOwner()
	if e != nil {
		return nil, e
	}
	connection, e := winio.DialPipeAccess(ctx, endpoint, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL)
	if e != nil {
		return nil, e
	}
	if e = privatePipeOwner(connection, owner); e == nil {
		e = ctx.Err()
	}
	if e != nil {
		connection.Close()
		return nil, e
	}
	return connection, nil
}

func privatePipeOwner(connection net.Conn, owner *windows.SID) error {
	handle, ok := connection.(interface{ Fd() uintptr })
	if !ok || owner == nil {
		return windows.ERROR_ACCESS_DENIED
	}
	security, e := windows.GetSecurityInfo(windows.Handle(handle.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if e != nil {
		return e
	}
	actual, _, e := security.Owner()
	if e != nil {
		return e
	}
	if actual == nil || !actual.Equals(owner) {
		return windows.ERROR_ACCESS_DENIED
	}
	return nil
}
