package main

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

type dialFunc func(context.Context, string, string) (net.Conn, error)

func readBytes(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	_, e := io.ReadFull(r, b)
	return b, e
}
func writeBytes(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, e := w.Write(b)
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func address(r io.Reader, kind byte) (string, error) {
	n := 0
	switch kind {
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		b, e := readBytes(r, 1)
		if e != nil {
			return "", e
		}
		n = int(b[0])
		if n == 0 {
			return "", errors.New("Invalid SOCKS5 target.")
		}
	default:
		return "", errors.New("Invalid SOCKS5 target.")
	}
	b, e := readBytes(r, n)
	if e != nil {
		return "", e
	}
	if kind == 3 {
		if !cleanHost(string(b)) {
			return "", errors.New("Invalid SOCKS5 host.")
		}
		return string(b), nil
	}
	return net.IP(b).String(), nil
}

func socksConnect(c net.Conn, user, password, target string, port int) error {
	method := byte(0)
	if user != "" {
		method = 2
	}
	if e := writeBytes(c, []byte{5, 1, method}); e != nil {
		return e
	}
	b, e := readBytes(c, 2)
	if e != nil || b[0] != 5 || b[1] != method {
		return errors.New("SOCKS5 authentication failed.")
	}
	if method == 2 {
		request := append([]byte{1, byte(len(user))}, []byte(user)...)
		request = append(request, byte(len(password)))
		request = append(request, []byte(password)...)
		e := writeBytes(c, request)
		clear(request)
		if e != nil {
			return e
		}
		b, e = readBytes(c, 2)
		if e != nil || b[0] != 1 || b[1] != 0 {
			return errors.New("SOCKS5 authentication failed.")
		}
	}
	request := []byte{5, 1, 0}
	if ip := net.ParseIP(target); ip != nil {
		if v := ip.To4(); v != nil {
			request = append(request, 1)
			request = append(request, v...)
		} else {
			request = append(request, 4)
			request = append(request, ip.To16()...)
		}
	} else {
		request = append(request, 3, byte(len(target)))
		request = append(request, []byte(target)...)
	}
	request = append(request, byte(port>>8), byte(port))
	if e := writeBytes(c, request); e != nil {
		return e
	}
	b, e = readBytes(c, 4)
	if e != nil || b[0] != 5 || b[1] != 0 || b[2] != 0 {
		return errors.New("SOCKS5 connection failed.")
	}
	if _, e = address(c, b[3]); e != nil {
		return e
	}
	_, e = readBytes(c, 2)
	return e
}

func upstream(c config) dialFunc {
	proxyHost, proxyPort, user, password := c.Host, c.Port, c.User, c.Password
	return func(ctx context.Context, network, target string) (net.Conn, error) {
		host, p, e := net.SplitHostPort(target)
		if e != nil || !cleanHost(host) {
			return nil, errors.New("Invalid target.")
		}
		port, e := strconv.Atoi(p)
		if e != nil || port < 1 || port > 65535 {
			return nil, errors.New("Invalid target.")
		}
		conn, e := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(proxyHost, strconv.Itoa(proxyPort)))
		if e != nil {
			return nil, errors.New("Could not reach the SOCKS5 proxy.")
		}
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		if e = socksConnect(conn, user, password, host, port); e != nil {
			conn.Close()
			return nil, e
		}
		conn.SetDeadline(time.Time{})
		return conn, nil
	}
}

const relayDrainTimeout = 30 * time.Second

type relayWriter struct {
	io.Writer
	progress chan<- struct{}
}

func (w relayWriter) Write(data []byte) (int, error) {
	n, err := w.Writer.Write(data)
	if n > 0 {
		select {
		case w.progress <- struct{}{}:
		default:
		}
	}
	return n, err
}

func relay(ctx context.Context, a, b net.Conn, drainTimeout time.Duration) {
	done := make(chan error, 2)
	progress := make(chan struct{}, 1)
	var workers sync.WaitGroup
	defer func() {
		now := time.Now()
		a.SetDeadline(now)
		b.SetDeadline(now)
		a.Close()
		b.Close()
		workers.Wait()
	}()
	pump := func(dst, src net.Conn) {
		defer workers.Done()
		_, err := io.Copy(relayWriter{dst, progress}, src)
		if err == nil {
			if half, ok := dst.(interface{ CloseWrite() error }); ok {
				err = half.CloseWrite()
			} else {
				err = dst.Close()
			}
		}
		done <- err
	}
	workers.Add(2)
	go pump(a, b)
	go pump(b, a)
	select {
	case <-ctx.Done():
		return
	case err := <-done:
		if err != nil {
			return
		}
	}
	timer := time.NewTimer(drainTimeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-progress:
			timer.Reset(drainTimeout)
		case <-timer.C:
			select {
			case <-progress:
				timer.Reset(drainTimeout)
			default:
				return
			}
		}
	}
}

func serveSocks(ctx context.Context, c net.Conn, token string, dial dialFunc) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	header, e := readBytes(c, 2)
	if e != nil || header[0] != 5 || header[1] == 0 {
		return
	}
	methods, e := readBytes(c, int(header[1]))
	if e != nil {
		return
	}
	auth := false
	for _, m := range methods {
		auth = auth || m == 2
	}
	if !auth {
		writeBytes(c, []byte{5, 255})
		return
	}
	if writeBytes(c, []byte{5, 2}) != nil {
		return
	}
	header, e = readBytes(c, 2)
	if e != nil || header[0] != 1 {
		return
	}
	user, e := readBytes(c, int(header[1]))
	if e != nil {
		return
	}
	n, e := readBytes(c, 1)
	if e != nil {
		return
	}
	password, e := readBytes(c, int(n[0]))
	if e != nil {
		return
	}
	valid := subtle.ConstantTimeCompare(user, []byte("nito")) == 1 && subtle.ConstantTimeCompare(password, []byte(token)) == 1
	clear(password)
	if !valid {
		writeBytes(c, []byte{1, 1})
		return
	}
	if writeBytes(c, []byte{1, 0}) != nil {
		return
	}
	header, e = readBytes(c, 4)
	if e != nil || header[0] != 5 || header[2] != 0 {
		return
	}
	if header[1] != 1 {
		writeBytes(c, []byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	host, e := address(c, header[3])
	if e != nil {
		return
	}
	p, e := readBytes(c, 2)
	if e != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(p))
	if port == 0 {
		return
	}
	request, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	remote, e := dial(request, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if e != nil {
		writeBytes(c, []byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if writeBytes(c, []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}) != nil {
		remote.Close()
		return
	}
	c.SetDeadline(time.Time{})
	relay(ctx, c, remote, relayDrainTimeout)
}
