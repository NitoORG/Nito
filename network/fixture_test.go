package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func fixtureHTTP(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"object":"list","data":[{"object":"model","id":"gpt-4.1"}]}`)
		case "/api/tags":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"models":[]}`)
		case "/hold":
			<-r.Context().Done()
		default:
			io.WriteString(w, body)
		}
	})
}

func fixtureTLS() (tls.Certificate, string, error) {
	ca, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return tls.Certificate{}, "", e
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Nito isolated network test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, IsCA: true, BasicConstraintsValid: true}
	rootDER, e := x509.CreateCertificate(rand.Reader, root, root, &ca.PublicKey, ca)
	if e != nil {
		return tls.Certificate{}, "", e
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return tls.Certificate{}, "", e
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "api.openai.com"}, DNSNames: []string{"api.openai.com", testHost}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	cert, e := x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, ca)
	if e != nil {
		return tls.Certificate{}, "", e
	}
	return tls.Certificate{Certificate: [][]byte{cert, rootDER}, PrivateKey: key}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})), nil
}

func fixtureSSH(listener net.Listener, signer ssh.Signer) {
	server := &ssh.ServerConfig{NoClientAuth: true}
	server.AddHostKey(signer)
	for {
		c, e := listener.Accept()
		if e != nil {
			return
		}
		go func() {
			defer c.Close()
			connection, channels, requests, e := ssh.NewServerConn(c, server)
			if e != nil {
				return
			}
			defer connection.Close()
			go ssh.DiscardRequests(requests)
			for ch := range channels {
				if ch.ChannelType() != "session" {
					ch.Reject(ssh.UnknownChannelType, "session only")
					continue
				}
				session, requests, e := ch.Accept()
				if e != nil {
					continue
				}
				go func() {
					defer session.Close()
					for r := range requests {
						var command struct{ Command string }
						if r.Type == "exec" && ssh.Unmarshal(r.Payload, &command) == nil && command.Command == "probe" {
							r.Reply(true, nil)
							io.WriteString(session, "nito-ssh")
							session.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
							return
						}
						r.Reply(false, nil)
					}
				}()
			}
		}()
	}
}

func runFixture() error {
	certificate, ca, e := fixtureTLS()
	if e != nil {
		return e
	}
	_, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	signer, e := ssh.NewSignerFromKey(private)
	if e != nil {
		return e
	}
	plain, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return e
	}
	defer plain.Close()
	plainServer := &http.Server{Handler: fixtureHTTP("nito-proxy")}
	defer plainServer.Close()
	go plainServer.Serve(plain)
	secure, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return e
	}
	defer secure.Close()
	tlsOptions := &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
	secureServer := &http.Server{Handler: fixtureHTTP("nito-proxy")}
	defer secureServer.Close()
	go secureServer.Serve(tls.NewListener(secure, tlsOptions))
	sshListener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return e
	}
	defer sshListener.Close()
	go fixtureSSH(sshListener, signer)
	proxy, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return e
	}
	defer proxy.Close()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() {
		for {
			c, e := proxy.Accept()
			if e != nil {
				return
			}
			go serveSocks(ctx, c, testToken, func(ctx context.Context, kind, target string) (net.Conn, error) {
				host, p, e := net.SplitHostPort(target)
				if e != nil {
					return nil, e
				}
				number, _ := strconv.Atoi(p)
				if host != testHost && host != "api.openai.com" && host != "10.73.0.1" && host != "fd73::1" {
					return nil, net.ErrClosed
				}
				destination := plain.Addr().String()
				if number == 443 {
					destination = secure.Addr().String()
				} else if number == 22 {
					destination = sshListener.Addr().String()
				}
				return (&net.Dialer{}).DialContext(ctx, "tcp", destination)
			})
		}
	}()
	if e = json.NewEncoder(os.Stdout).Encode(map[string]any{"proxyPort": proxy.Addr().(*net.TCPAddr).Port, "plainPort": plain.Addr().(*net.TCPAddr).Port, "token": testToken, "ca": ca, "knownHost": "nito-network-fixture " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + "\n"}); e != nil {
		return e
	}
	io.Copy(io.Discard, os.Stdin)
	return nil
}

func TestMain(m *testing.M) {
	if os.Getenv("NITO_NETWORK_TEST_FIXTURE") == "1" {
		if e := runFixture(); e != nil {
			io.WriteString(os.Stderr, e.Error())
			os.Exit(2)
		}
		return
	}
	os.Exit(m.Run())
}
