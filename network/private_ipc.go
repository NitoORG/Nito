package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

const privateProtocol = "nito-ipc/2"

type privateRoute struct {
	Endpoint   string `json:"endpoint"`
	Pin        string `json:"pin"`
	Host       string `json:"host"`
	RemotePort int    `json:"remotePort"`
}

type privateRequest struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type bufferedConnection struct {
	net.Conn
	reader *bufio.Reader
}

func (c bufferedConnection) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (c bufferedConnection) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return c.Conn.Close()
}

func privateJSON(data []byte, value any) error {
	if len(data) == 0 || len(data) > 2048 {
		return errors.New("Invalid private network request.")
	}
	fields := json.NewDecoder(bytes.NewReader(data))
	start, e := fields.Token()
	if e != nil || start != json.Delim('{') {
		return errors.New("Invalid private network request.")
	}
	seen := map[string]bool{}
	for fields.More() {
		key, e := fields.Token()
		name, ok := key.(string)
		if e != nil || !ok || seen[name] {
			return errors.New("Invalid private network request.")
		}
		seen[name] = true
		var raw json.RawMessage
		if fields.Decode(&raw) != nil {
			return errors.New("Invalid private network request.")
		}
	}
	if end, e := fields.Token(); e != nil || end != json.Delim('}') || fields.Decode(new(any)) != io.EOF {
		return errors.New("Invalid private network request.")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if e := decoder.Decode(value); e != nil {
		return errors.New("Invalid private network request.")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("Invalid private network request.")
	}
	return nil
}

func decodePrivateRoute(data []byte, route *privateRoute) error {
	if e := privateJSON(data, route); e != nil {
		return e
	}
	pin, e := hex.DecodeString(route.Pin)
	if e != nil || len(pin) != sha256.Size || hex.EncodeToString(pin) != route.Pin || !validPrivateEndpoint(route.Endpoint) || !cleanHost(route.Host) || route.RemotePort < 1 || route.RemotePort > 65535 {
		return errors.New("Invalid private network route.")
	}
	return nil
}

func privateIdentity() (*tls.Config, string, func(), error) {
	key, e := mldsa.GenerateKey(mldsa.MLDSA87())
	if e != nil {
		return nil, "", nil, e
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return nil, "", nil, e
	}
	now := time.Now()
	certificate := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Nito private network"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(20, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, e := x509.CreateCertificate(rand.Reader, certificate, certificate, key.Public(), key)
	if e != nil {
		return nil, "", nil, e
	}
	digest := sha256.Sum256(der)
	configuration := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, SupportedSignatureAlgorithms: []tls.SignatureScheme{tls.MLDSA87}}},
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}, NextProtos: []string{privateProtocol}, SessionTicketsDisabled: true}
	release := func() {
		for i := range configuration.Certificates {
			configuration.Certificates[i].PrivateKey = nil
		}
		configuration.Certificates = nil
	}
	return configuration, hex.EncodeToString(digest[:]), release, nil
}

func privateClientConfiguration(pin string) (*tls.Config, error) {
	expected, e := hex.DecodeString(pin)
	if e != nil || len(expected) != sha256.Size || hex.EncodeToString(expected) != pin {
		return nil, errors.New("Invalid private network identity.")
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ServerName: "localhost",
		CurvePreferences:   []tls.CurveID{tls.SecP384r1MLKEM1024},
		InsecureSkipVerify: true, NextProtos: []string{privateProtocol}, SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != privateProtocol || state.CurveID != tls.SecP384r1MLKEM1024 || len(state.PeerCertificates) != 1 {
				return errors.New("Invalid private network identity.")
			}
			key, valid := state.PeerCertificates[0].PublicKey.(*mldsa.PublicKey)
			if !valid || key.Parameters() != mldsa.MLDSA87() || state.PeerCertificates[0].SignatureAlgorithm != x509.MLDSA87 {
				return errors.New("Invalid private network identity.")
			}
			digest := sha256.Sum256(state.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(expected, digest[:]) != 1 {
				return errors.New("Private network identity did not match.")
			}
			return nil
		}}, nil
}

func connectPrivate(ctx context.Context, route privateRoute) (net.Conn, error) {
	encoded, e := json.Marshal(route)
	if e != nil || decodePrivateRoute(encoded, &route) != nil {
		return nil, errors.New("Invalid private network route.")
	}
	configuration, e := privateClientConfiguration(route.Pin)
	if e != nil {
		return nil, e
	}
	connect, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, e := dialPrivateEndpoint(connect, route.Endpoint)
	if e != nil {
		return nil, errors.New("Network relay is unavailable. Direct connections are blocked.")
	}
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	connection := tls.Client(raw, configuration)
	if e = connection.HandshakeContext(connect); e != nil {
		raw.Close()
		return nil, errors.New("Private network authentication failed. Direct connections are blocked.")
	}
	connection.SetDeadline(time.Now().Add(20 * time.Second))
	request, e := json.Marshal(privateRequest{route.Host, route.RemotePort})
	if e != nil || writeBytes(connection, append(request, '\n')) != nil {
		connection.Close()
		return nil, errors.New("Private network connection failed. Direct connections are blocked.")
	}
	var response [1]byte
	if _, e = io.ReadFull(connection, response[:]); e != nil || response[0] != 0 {
		connection.Close()
		return nil, errors.New("The selected network connection failed. Direct connections are blocked.")
	}
	connection.SetDeadline(time.Time{})
	return connection, nil
}

func servePrivateConnection(ctx context.Context, connection net.Conn, configuration *tls.Config, dial dialFunc) {
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(5 * time.Second))
	secure := tls.Server(connection, configuration)
	defer secure.Close()
	handshake, stop := context.WithTimeout(ctx, 5*time.Second)
	e := secure.HandshakeContext(handshake)
	stop()
	if e != nil || secure.ConnectionState().NegotiatedProtocol != privateProtocol {
		return
	}
	secure.SetDeadline(time.Now().Add(20 * time.Second))
	reader := bufio.NewReaderSize(secure, 2049)
	line, e := reader.ReadSlice('\n')
	if e != nil {
		return
	}
	var request privateRequest
	e = privateJSON(line, &request)
	clear(line)
	if e != nil || !cleanHost(request.Host) || request.Port < 1 || request.Port > 65535 {
		writeBytes(secure, []byte{1})
		return
	}
	connect, cancel := context.WithTimeout(ctx, 20*time.Second)
	remote, e := dial(connect, "tcp", net.JoinHostPort(request.Host, strconv.Itoa(request.Port)))
	cancel()
	if e != nil {
		writeBytes(secure, []byte{1})
		return
	}
	defer remote.Close()
	if writeBytes(secure, []byte{0}) != nil {
		return
	}
	secure.SetDeadline(time.Time{})
	relay(ctx, bufferedConnection{secure, reader}, remote, relayDrainTimeout)
}

func servePrivate(parent context.Context, mode string, dial dialFunc) error {
	ctx, stop := context.WithCancel(parent)
	defer stop()
	configuration, pin, wipe, e := privateIdentity()
	if e != nil {
		return errors.New("Could not protect the private network relay.")
	}
	defer wipe()
	listener, endpoint, cleanup, e := listenPrivateEndpoint()
	if e != nil {
		return errors.New("Could not start the private network relay.")
	}
	defer cleanup()
	var mu sync.Mutex
	var workers sync.WaitGroup
	connections := map[net.Conn]bool{}
	shutdown := func() {
		listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for connection := range connections {
			connection.Close()
		}
	}
	defer func() { stop(); shutdown(); workers.Wait() }()
	go func() { <-ctx.Done(); shutdown() }()
	output := json.NewEncoder(os.Stdout)
	if e := output.Encode(map[string]any{"event": "ready", "endpoint": endpoint, "pin": pin, "mode": mode, "protocol": 2}); e != nil {
		return e
	}

	limit := make(chan struct{}, 128)
	for {
		client, e := listener.Accept()
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("Network relay stopped.")
		}
		select {
		case limit <- struct{}{}:
		default:
			client.Close()
			continue
		}
		mu.Lock()
		connections[client] = true
		mu.Unlock()
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-limit; mu.Lock(); delete(connections, client); mu.Unlock() }()
			servePrivateConnection(ctx, client, configuration, dial)
		}()
	}
}
