package main

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

const testToken = "6a4d645ad6064b0d8d2381c94786efe5d168592e73297ec37baaa26c47b60836"
const testHost = "nito-network-test.invalid"

func relayTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(3 * time.Second))
	client, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	server, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return client, server
}

func TestRelayHalfClosePreservesProgressAndExpires(t *testing.T) {
	client, left := relayTCPPair(t)
	peer, right := relayTCPPair(t)
	client.SetDeadline(time.Now().Add(4 * time.Second))
	peer.SetDeadline(time.Now().Add(4 * time.Second))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const idle = 300 * time.Millisecond
	done := make(chan struct{})
	go func() {
		defer close(done)
		relay(ctx, left, right, idle)
	}()
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var value [1]byte
	if n, err := peer.Read(value[:]); n != 0 || err != io.EOF {
		t.Fatalf("Peer did not receive a half-close: %d %v", n, err)
	}
	for i := 0; i < 8; i++ {
		if _, err := peer.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(client, value[:]); err != nil || value[0] != byte(i) {
			t.Fatalf("Response interrupted after half-close: %v", err)
		}
		time.Sleep(idle / 5)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Half-closed relay retained its idle connection")
	}
}

func TestRelayCancellationUnblocksWrite(t *testing.T) {
	left, client := net.Pipe()
	right, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		relay(ctx, left, right, time.Minute)
	}()
	peer.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := peer.Write([]byte("blocked response")); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Cancelled relay retained a blocked write")
	}
}

func TestHostCharacters(t *testing.T) {
	for _, host := range []string{"server_one", "server_one.example", "_server.example", "server_.example", "SERVER_ONE", "a_b.c_d"} {
		if !cleanHost(host) {
			t.Fatalf("Valid underscore host rejected: %q", host)
		}
	}
	for _, host := range []string{"bad host", "bad\nhost", "bad\x00host", "bad/host", "bad\\host", "bad@host", "bad;host", "bad$host", "-bad_host", "bad_host-", "a..b", strings.Repeat("_", 64) + ".example"} {
		if cleanHost(host) {
			t.Fatalf("Unsafe host accepted: %q", host)
		}
	}
}

func TestConfigBoundaries(t *testing.T) {
	for _, host := range []string{"", "bad host", "evil;command", "$(command)", "\"quote", "x\nname", "-bad", "bad-", "a..b", "x%20", "[::1]"} {
		if cleanHost(host) {
			t.Fatal("Unsafe host accepted")
		}
	}
	for _, host := range []string{"127.0.0.1", "::1", "proxy.example", "private-host", "192.0.2.1", "server_one", "server_one.example", "_server.example", "server_.example"} {
		if !cleanHost(host) {
			t.Fatal("Valid host rejected", host)
		}
	}
	for _, c := range []config{{Mode: "unsupported"}, {Mode: "direct"}, {Mode: "socks5", Host: "proxy", Port: 0}, {Mode: "socks5", Host: "proxy", Port: 1080, User: "u"}, {Mode: "socks5", Host: "proxy", Port: 1080, Password: "password"}} {
		if validate(c) == nil {
			t.Fatal("Invalid proxy configuration accepted")
		}
	}
}

func TestSocksAuthenticationAndRemoteDNS(t *testing.T) {
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	observed := make(chan string, 1)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() {
		for {
			c, e := listener.Accept()
			if e != nil {
				return
			}
			go serveSocks(ctx, c, testToken, func(ctx context.Context, kind, target string) (net.Conn, error) {
				observed <- target
				a, b := net.Pipe()
				go func() { defer b.Close(); io.Copy(b, b) }()
				return a, nil
			})
		}
	}()
	route := config{Mode: "socks5", Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, User: "nito", Password: testToken}
	dial := upstream(route)
	c, e := dial(ctx, "tcp", testHost+":2200")
	if e != nil {
		t.Fatal(e)
	}
	payload := []byte(strings.Repeat("safe payload ", 4096))
	c.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() { done <- writeBytes(c, payload) }()
	body, e := readBytes(c, len(payload))
	c.Close()
	if e != nil || string(body) != string(payload) {
		t.Fatal("Relay changed payload", e)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if got := <-observed; got != testHost+":2200" {
		t.Fatal("Hostname was resolved locally", got)
	}
	for _, host := range []string{"server_one.invalid", "_server.invalid"} {
		connection, err := dial(ctx, "tcp", host+":2200")
		if err != nil {
			t.Fatal("Underscore hostname refused by SOCKS5 relay", err)
		}
		connection.Close()
		if got := <-observed; got != host+":2200" {
			t.Fatal("Underscore hostname changed or resolved locally", got)
		}
	}
	route.Password = "wrong"
	if c, e := upstream(route)(ctx, "tcp", testHost+":2200"); e == nil {
		c.Close()
		t.Fatal("Invalid credentials accepted")
	}
	route.Port = 1
	if c, e := upstream(route)(ctx, "tcp", testHost+":2200"); e == nil {
		c.Close()
		t.Fatal("Proxy failure fell back to Direct")
	}
}
