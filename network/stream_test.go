package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

func answering(t *testing.T, answer string, abrupt bool) net.Conn {
	t.Helper()
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	go func() {
		defer listener.Close()
		peer, e := listener.Accept()
		if e != nil {
			return
		}
		defer peer.Close()
		if abrupt {
			peer.(*net.TCPConn).SetLinger(0)
			return
		}
		io.Copy(io.Discard, peer)
		io.WriteString(peer, answer)
	}()
	c, e := net.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	return c
}

func TestStreamRelayReportsWhatHappened(t *testing.T) {
	var out bytes.Buffer
	c := answering(t, "answer", false)
	if e := streamRelay(c, strings.NewReader("question"), &out); e != nil || out.String() != "answer" {
		t.Fatalf("a finished stream must succeed: %v %q", e, out.String())
	}
	c.Close()
	c = answering(t, strings.Repeat("x", 1<<16), false)
	if e := streamRelay(c, strings.NewReader("question"), failingWriter{}); e == nil {
		t.Fatal("a failed write of the output must be an error")
	}
	c.Close()
	c = answering(t, "", true)
	time.Sleep(100 * time.Millisecond)
	if e := streamRelay(c, strings.NewReader(strings.Repeat("y", 1<<20)), io.Discard); e == nil {
		t.Fatal("a dropped connection must be an error")
	}
	c.Close()
}

func TestStreamRelayDoesNotWaitForInputThatNeverEnds(t *testing.T) {
	reader, writer := io.Pipe()
	defer writer.Close()
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	go func() {
		if peer, e := listener.Accept(); e == nil {
			io.WriteString(peer, "done")
			peer.Close()
		}
	}()
	c, e := net.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	finished := make(chan error, 1)
	var out bytes.Buffer
	go func() { finished <- streamRelay(c, reader, &out) }()
	select {
	case e := <-finished:
		if e != nil || out.String() != "done" {
			t.Fatalf("the answer ended normally: %v %q", e, out.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the relay kept waiting for input after the answer ended")
	}
}
