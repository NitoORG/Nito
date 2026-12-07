package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"time"
)

func decode(line []byte, c *config) error {
	if len(line) > 131072 {
		return errors.New("Network configuration is too large.")
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if e := d.Decode(c); e != nil {
		return errors.New("Invalid network configuration.")
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("Invalid network configuration.")
	}
	return validate(*c)
}

func serve(reader *bufio.Reader, c config) error {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() { reader.ReadByte(); stop() }()
	dial := upstream(c)
	probe, e := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(c.Host, strconv.Itoa(c.Port)))
	if e != nil {
		return errors.New("Could not reach the SOCKS5 proxy.")
	}
	probe.SetDeadline(time.Now().Add(10 * time.Second))
	method := byte(0)
	if c.User != "" {
		method = 2
	}
	e = writeBytes(probe, []byte{5, 1, method})
	if e == nil {
		b, readErr := readBytes(probe, 2)
		if readErr != nil || b[0] != 5 || b[1] != method {
			e = errors.New("SOCKS5 authentication failed.")
		}
	}
	if e == nil && method == 2 {
		b := append([]byte{1, byte(len(c.User))}, []byte(c.User)...)
		b = append(b, byte(len(c.Password)))
		b = append(b, []byte(c.Password)...)
		e = writeBytes(probe, b)
		clear(b)
		if e == nil {
			b, readErr := readBytes(probe, 2)
			if readErr != nil || b[0] != 1 || b[1] != 0 {
				e = errors.New("SOCKS5 authentication failed.")
			}
		}
	}
	probe.Close()
	if e != nil {
		return errors.New("SOCKS5 authentication failed.")
	}
	mode := c.Mode
	c.User = ""
	c.Password = ""
	return servePrivate(ctx, mode, dial)
}

func stream() error {
	var route privateRoute
	raw := os.Getenv("NITO_NETWORK_ROUTE")
	os.Unsetenv("NITO_NETWORK_ROUTE")
	if decodePrivateRoute([]byte(raw), &route) != nil {
		return errors.New("Network is locked or disconnected. Open Settings > Network.")
	}
	c, e := connectPrivate(context.Background(), route)
	if e != nil {
		return errors.New("Network relay is unavailable. Direct connections are blocked.")
	}
	defer c.Close()
	return streamRelay(c, os.Stdin, os.Stdout)
}

func streamRelay(c net.Conn, input io.Reader, output io.Writer) error {
	failed := errors.New("The selected network connection failed. Direct connections are blocked.")
	sent := make(chan error, 1)
	var closed atomic.Bool
	go func() {
		_, e := io.Copy(c, input)
		if e != nil {
			c.Close()
		} else if half, ok := c.(interface{ CloseWrite() error }); ok {
			e = half.CloseWrite()
		} else {
			closed.Store(true)
			c.Close()
		}
		sent <- e
	}()
	_, e := io.Copy(output, c)
	if e != nil && !closed.Load() {
		c.Close()
		return failed
	}
	select {
	case e = <-sent:
		if e != nil {
			return failed
		}
	default:
	}
	return nil
}

func main() {
	var e error
	if hardenPrivateProcess() != nil {
		e = errors.New("Could not protect the private network relay.")
	} else if len(os.Args) == 2 && os.Args[1] == "stream" {
		e = stream()
	} else if len(os.Args) == 2 && (os.Args[1] == "serve" || os.Args[1] == "validate") {
		reader := bufio.NewReaderSize(os.Stdin, 131074)
		line, readErr := reader.ReadSlice('\n')
		if readErr != nil {
			clear(line)
			e = errors.New("Invalid network configuration.")
		} else {
			var c config
			e = decode(line, &c)
			clear(line)
			if e == nil {
				if os.Args[1] == "validate" {
					fmt.Println("{\"valid\":true}")
				} else {
					e = serve(reader, c)
				}
			}
		}
	} else {
		e = errors.New("Invalid network helper command.")
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
