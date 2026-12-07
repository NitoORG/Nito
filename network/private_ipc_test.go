package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testPrivatePair(t *testing.T, dial dialFunc) (net.Conn, *tls.Config, string, <-chan struct{}) {
	t.Helper()
	configuration, pin, wipe, e := privateIdentity()
	if e != nil {
		t.Fatal(e)
	}
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer wipe()
		servePrivateConnection(context.Background(), server, configuration, dial)
	}()
	t.Cleanup(func() {
		client.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("Private relay worker did not stop")
		}
	})
	return client, configuration, pin, done
}

func testPrivateClient(t *testing.T, raw net.Conn, pin string) *tls.Conn {
	t.Helper()
	configuration, e := privateClientConfiguration(pin)
	if e != nil {
		t.Fatal(e)
	}
	raw.SetDeadline(time.Now().Add(3 * time.Second))
	client := tls.Client(raw, configuration)
	if e = client.HandshakeContext(context.Background()); e != nil {
		t.Fatal(e)
	}
	if state := client.ConnectionState(); state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != privateProtocol || state.DidResume || state.CurveID != tls.SecP384r1MLKEM1024 {
		t.Fatalf("Unprotected private session: %#v", state)
	}
	return client
}

func TestPrivateTLSStream(t *testing.T) {
	observed := make(chan string, 1)
	raw, _, pin, _ := testPrivatePair(t, func(ctx context.Context, kind, target string) (net.Conn, error) {
		observed <- kind + " " + target
		local, remote := net.Pipe()
		go func() { defer remote.Close(); io.Copy(remote, remote) }()
		return local, nil
	})
	client := testPrivateClient(t, raw, pin)
	payload := bytes.Repeat([]byte("Nito private stream\x00\xff\n"), 16384)
	request := []byte("{\"host\":\"remote.invalid\",\"port\":2200}\n")
	done := make(chan error, 1)
	go func() { done <- writeBytes(client, append(request, payload...)) }()
	var accepted [1]byte
	if _, e := io.ReadFull(client, accepted[:]); e != nil || accepted[0] != 0 {
		t.Fatal("Private target rejected", e)
	}
	got := make([]byte, len(payload))
	if _, e := io.ReadFull(client, got); e != nil || !bytes.Equal(got, payload) {
		t.Fatal("TLS relay changed or lost data", e)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if got := <-observed; got != "tcp remote.invalid:2200" {
		t.Fatal("Destination changed or resolved outside the selected route", got)
	}
}

func TestPrivateTLSIdentityFailures(t *testing.T) {
	noDial := func(context.Context, string, string) (net.Conn, error) {
		t.Error("Unauthenticated request reached upstream")
		return nil, errors.New("blocked")
	}
	for _, mode := range []string{"wrong-pin", "TLS1.2", "no-ALPN", "plaintext", "classical-group"} {
		t.Run(mode, func(t *testing.T) {
			raw, _, pin, _ := testPrivatePair(t, noDial)
			raw.SetDeadline(time.Now().Add(2 * time.Second))
			if mode == "plaintext" {
				writeBytes(raw, []byte("{\"host\":\"remote.invalid\",\"port\":22}\n"))
				var response [1]byte
				if _, e := raw.Read(response[:]); e == nil && response[0] == 0 {
					t.Fatal("Plaintext accepted")
				}
				return
			}
			configuration, e := privateClientConfiguration(pin)
			if e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "wrong-pin":
				decoded, _ := hex.DecodeString(pin)
				decoded[0] ^= 1
				configuration, _ = privateClientConfiguration(hex.EncodeToString(decoded))
			case "TLS1.2":
				configuration.MinVersion = tls.VersionTLS12
				configuration.MaxVersion = tls.VersionTLS12
			case "no-ALPN":
				configuration.NextProtos = nil
			case "classical-group":
				configuration.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			client := tls.Client(raw, configuration)
			if e = client.HandshakeContext(context.Background()); e == nil {
				t.Fatal("Invalid TLS identity or protocol accepted", mode)
			}
		})
	}
}

func TestPrivateStrongIdentity(t *testing.T) {
	configuration, firstPin, release, e := privateIdentity()
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	certificate, e := x509.ParseCertificate(configuration.Certificates[0].Certificate[0])
	if e != nil {
		t.Fatal(e)
	}
	key, valid := certificate.PublicKey.(*mldsa.PublicKey)
	if !valid || key.Parameters() != mldsa.MLDSA87() || certificate.SignatureAlgorithm != x509.MLDSA87 {
		t.Fatal("Private identity was not ML-DSA-87")
	}
	if len(configuration.CurvePreferences) != 1 || configuration.CurvePreferences[0] != tls.SecP384r1MLKEM1024 {
		t.Fatal("Private key exchange was not fixed to ML-KEM-1024 hybrid")
	}
	_, secondPin, secondRelease, e := privateIdentity()
	if e != nil {
		t.Fatal(e)
	}
	defer secondRelease()
	if firstPin == secondPin {
		t.Fatal("Private identities were reused")
	}
	release()
	if len(configuration.Certificates) != 0 {
		t.Fatal("Private identity reference retained after release")
	}
}

func TestPrivateRequestBoundsAndNoFallback(t *testing.T) {
	requests := []string{"{}\n", "[]\n", "null\n", "{\"host\":\"remote.invalid\",\"port\":0}\n", "{\"host\":\"remote.invalid\",\"port\":65536}\n",
		"{\"host\":\"remote.invalid\",\"port\":22,\"extra\":true}\n", "{\"host\":\"first.invalid\",\"host\":\"remote.invalid\",\"port\":22}\n",
		"{\"host\":\"remote.invalid\",\"port\":22}{}\n", "{\"host\":\"bad host\",\"port\":22}\n", strings.Repeat("a", 2049) + "\n"}
	for _, request := range requests {
		t.Run(request[:min(len(request), 65)], func(t *testing.T) {
			var called atomic.Int32
			raw, _, pin, _ := testPrivatePair(t, func(context.Context, string, string) (net.Conn, error) {
				called.Add(1)
				return nil, errors.New("blocked")
			})
			client := testPrivateClient(t, raw, pin)
			writeBytes(client, []byte(request))
			var response [1]byte
			if _, e := io.ReadFull(client, response[:]); e == nil && response[0] == 0 {
				t.Fatal("Malformed private request accepted")
			}
			if called.Load() != 0 {
				t.Fatal("Malformed target reached upstream")
			}
		})
	}
	var called atomic.Int32
	raw, _, pin, _ := testPrivatePair(t, func(context.Context, string, string) (net.Conn, error) {
		called.Add(1)
		return nil, errors.New("selected proxy unavailable")
	})
	client := testPrivateClient(t, raw, pin)
	writeBytes(client, []byte("{\"host\":\"remote.invalid\",\"port\":22}\n"))
	var response [1]byte
	if _, e := io.ReadFull(client, response[:]); e != nil || response[0] != 1 || called.Load() != 1 {
		t.Fatal("Proxy failure did not block the stream", e, response, called.Load())
	}
}

func TestPrivateRouteRejectsLegacySecrets(t *testing.T) {
	for _, value := range []string{"{}", "[]", "null", strings.Repeat("x", 2049),
		"{\"port\":1080,\"token\":\"" + testToken + "\",\"host\":\"remote.invalid\",\"remotePort\":22}"} {
		var route privateRoute
		if decodePrivateRoute([]byte(value), &route) == nil {
			t.Fatal("Unprotected route accepted", value)
		}
	}
	for _, pin := range []string{"", "wrong", strings.Repeat("a", 63), strings.Repeat("A", 64)} {
		if _, e := privateClientConfiguration(pin); e == nil {
			t.Fatal("Invalid pin accepted", pin)
		}
	}
}

func TestPrivateEndpointPermissionsAndPin(t *testing.T) {
	listener, endpoint, cleanup, e := listenPrivateEndpoint()
	if e != nil {
		if errors.Is(e, os.ErrPermission) {
			t.Skip("OS endpoint creation is denied in this test environment")
		}
		t.Fatal(e)
	}
	defer cleanup()
	if !validPrivateEndpoint(endpoint) {
		t.Fatal("Invalid private endpoint", endpoint)
	}
	if runtime.GOOS != "windows" {
		for path, mode := range map[string]os.FileMode{endpoint: 0600, filepath.Dir(endpoint): 0700} {
			info, e := os.Lstat(path)
			if e != nil || info.Mode().Perm() != mode {
				t.Fatal("Unsafe endpoint permissions", path, e)
			}
		}
		if e := os.Chmod(endpoint, 0666); e != nil {
			t.Fatal(e)
		}
		if conn, e := dialPrivateEndpoint(context.Background(), endpoint); e == nil {
			conn.Close()
			t.Fatal("World-accessible endpoint accepted")
		}
		if e := os.Chmod(endpoint, 0600); e != nil {
			t.Fatal(e)
		}
	}
	configuration, pin, wipe, e := privateIdentity()
	if e != nil {
		t.Fatal(e)
	}
	defer wipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		connection, e := listener.Accept()
		if e != nil {
			return
		}
		servePrivateConnection(context.Background(), connection, configuration, func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("blocked") })
	}()
	request := privateRoute{Endpoint: endpoint, Pin: pin, Host: "remote.invalid", RemotePort: 22}
	encoded, _ := json.Marshal(request)
	var decoded privateRoute
	if e := decodePrivateRoute(encoded, &decoded); e != nil || decoded != request {
		t.Fatal("Public private route did not round-trip", e)
	}
	if connection, e := connectPrivate(context.Background(), request); e == nil {
		connection.Close()
		t.Fatal("Unavailable selected route accepted")
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Endpoint worker did not stop")
	}
}
