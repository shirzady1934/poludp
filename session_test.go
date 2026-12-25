// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a.(*net.TCPConn), b.(*net.TCPConn)
}

// tunnel is two sessions, each with the application's end of its connection.
type tunnel struct {
	appA, appB *net.TCPConn
	a, b       *session
}

func newTunnel(t *testing.T) *tunnel {
	t.Helper()
	appA, sideA := tcpPair(t)
	appB, sideB := tcpPair(t)
	tun := &tunnel{appA: appA, appB: appB, a: newSession(sideA), b: newSession(sideB)}
	t.Cleanup(func() { tun.a.close(); tun.b.close() })
	return tun
}

// connect attaches both sessions to a new carrier and returns their results.
func (tun *tunnel) connect(t *testing.T) (carrier *net.TCPConn, a, b chan error) {
	t.Helper()
	ca, cb := tcpPair(t)
	a, b = make(chan error, 1), make(chan error, 1)
	ackA, ackB := tun.b.resumeOffset(), tun.a.resumeOffset()
	go func() { a <- tun.a.attach(context.Background(), ca, ackA, true) }()
	go func() { b <- tun.b.attach(context.Background(), cb, ackB, false) }()
	return ca, a, b
}

func result(t *testing.T, name string, c chan error) error {
	t.Helper()
	select {
	case err := <-c:
		return err
	case <-time.After(20 * time.Second):
		t.Fatalf("%s did not end", name)
		return nil
	}
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i>>8 + i>>16)
	}
	return b
}

func TestSessionCompletes(t *testing.T) {
	t.Parallel()
	tun := newTunnel(t)
	_, a, b := tun.connect(t)
	up, down := pattern(5<<20), pattern(3<<20)
	go func() { _, _ = tun.appA.Write(up); _ = tun.appA.CloseWrite() }()
	go func() { _, _ = tun.appB.Write(down); _ = tun.appB.CloseWrite() }()
	gotDown := make(chan []byte, 1)
	go func() { data, _ := io.ReadAll(tun.appA); gotDown <- data }()
	if got, err := io.ReadAll(tun.appB); err != nil || !bytes.Equal(got, up) {
		t.Fatalf("upload: %d bytes, %v", len(got), err)
	}
	if got := <-gotDown; !bytes.Equal(got, down) {
		t.Fatalf("download: %d bytes", len(got))
	}
	if errA, errB := result(t, "a", a), result(t, "b", b); errA != nil || errB != nil {
		t.Fatalf("clean end reported as %v and %v", errA, errB)
	}
}

// The application closes, a late reply draws a reset, and then the peer finishes.
func TestSessionEndsWhenApplicationIsGone(t *testing.T) {
	t.Parallel()
	tun := newTunnel(t)
	_, a, b := tun.connect(t)
	tun.appA.Close()
	time.Sleep(100 * time.Millisecond)
	if _, err := tun.appB.Write([]byte("late reply")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	_ = tun.appB.CloseWrite()
	for name, c := range map[string]chan error{"a": a, "b": b} {
		if err := result(t, name, c); err != nil && !errors.Is(err, errSessionClosed) {
			t.Fatalf("session %s would reconnect: %v", name, err)
		}
	}
}

func TestApplicationResetReachesPeer(t *testing.T) {
	t.Parallel()
	tun := newTunnel(t)
	_, a, b := tun.connect(t)
	_ = tun.appA.SetLinger(0)
	tun.appA.Close()
	if errA, errB := result(t, "a", a), result(t, "b", b); !errors.Is(errA, errSessionClosed) || !errors.Is(errB, errSessionClosed) {
		t.Fatalf("got %v and %v, want both sessions closed", errA, errB)
	}
	_ = tun.appB.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := tun.appB.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("the other application read %v, want a reset", err)
	}
}

func TestLostSessionIsNotCleanEOF(t *testing.T) {
	t.Parallel()
	tun := newTunnel(t)
	carrier, _, b := tun.connect(t)
	if _, err := tun.appA.Write([]byte("partial")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(tun.appB, make([]byte, 7)); err != nil {
		t.Fatal(err)
	}
	carrier.Close()
	result(t, "b", b)
	tun.b.close() // what the server does when retention runs out
	if _, err := tun.appB.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("a truncated stream ended with %v, want a reset", err)
	}
}

// A reader that pauses for longer than carrierTimeout keeps its connection.
func TestPausedReader(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for longer than carrierTimeout")
	}
	t.Parallel()
	tun := newTunnel(t)
	_, a, b := tun.connect(t)
	data := pattern(24 << 20)
	go func() { _, _ = tun.appB.Write(data); _ = tun.appB.CloseWrite() }()
	select {
	case err := <-a:
		t.Fatalf("carrier failed during the pause: %v", err)
	case err := <-b:
		t.Fatalf("carrier failed during the pause: %v", err)
	case <-time.After(carrierTimeout + 4*time.Second):
	}
	tun.a.mu.Lock()
	queued := len(tun.a.queue)
	tun.a.mu.Unlock()
	if queued == 0 || queued > replayLimit {
		t.Fatalf("%d bytes queued, want at most %d", queued, replayLimit)
	}
	got, err := io.ReadAll(tun.appA)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("got %d of %d bytes: %v", len(got), len(data), err)
	}
}

// Carriers that fail while data is queued make the peer send some bytes twice.
func TestResumeWithQueuedData(t *testing.T) {
	t.Parallel()
	tun := newTunnel(t)
	up, down := pattern(24<<20), pattern(24<<20)
	go func() { _, _ = tun.appA.Write(up); _ = tun.appA.CloseWrite() }()
	go func() { _, _ = tun.appB.Write(down); _ = tun.appB.CloseWrite() }()
	type outcome struct {
		data []byte
		err  error
	}
	read := func(c net.Conn) chan outcome {
		done := make(chan outcome, 1)
		go func() {
			var o outcome
			buf := make([]byte, 64<<10)
			for o.err == nil {
				var n int
				n, o.err = c.Read(buf)
				o.data = append(o.data, buf[:n]...)
				time.Sleep(200 * time.Microsecond)
			}
			done <- o
		}()
		return done
	}
	gotUp, gotDown := read(tun.appB), read(tun.appA)
	for i := 0; ; i++ {
		carrier, a, b := tun.connect(t)
		if i < 12 {
			time.Sleep(20 * time.Millisecond)
			carrier.Close()
		}
		errA, errB := <-a, <-b
		if errors.Is(errA, errSessionClosed) || errors.Is(errB, errSessionClosed) {
			t.Fatalf("carrier %d ended the session: %v, %v", i, errA, errB)
		}
		if errA == nil || errB == nil {
			break
		}
		if i > 20 {
			t.Fatalf("the session never finished: %v, %v", errA, errB)
		}
	}
	if o := <-gotUp; o.err != io.EOF || !bytes.Equal(o.data, up) {
		t.Fatalf("upload: %d of %d bytes, %v", len(o.data), len(up), o.err)
	}
	if o := <-gotDown; o.err != io.EOF || !bytes.Equal(o.data, down) {
		t.Fatalf("download: %d of %d bytes, %v", len(o.data), len(down), o.err)
	}
}

func TestProtocolErrorsEndTheSession(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		kind    byte
		offset  uint64
		payload []byte
	}{
		"gap in data":         {frameData, 5, []byte("x")},
		"offset overflow":     {frameData, ^uint64(0), []byte("xy")},
		"early FIN":           {frameFin, 5, nil},
		"acknowledges unsent": {frameAck, 5, nil},
		"unexpected FIN ack":  {frameFinAck, 0, nil},
		"unknown frame":       {99, 0, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, side := tcpPair(t)
			local, peer := tcpPair(t)
			s := newSession(side)
			defer s.close()
			done := make(chan error, 1)
			go func() { done <- s.attach(context.Background(), local, 0, false) }()
			frame := append(make([]byte, frameHeaderSize), test.payload...)
			if err := writeFrame(peer, test.kind, test.offset, frame); err != nil {
				t.Fatal(err)
			}
			if err := result(t, "session", done); !errors.Is(err, errSessionClosed) {
				t.Fatalf("got %v, want a closed session", err)
			}
			sent, _ := io.ReadAll(peer)
			if len(sent) < frameHeaderSize || sent[len(sent)-frameHeaderSize] != frameAbort {
				t.Fatal("the peer was not told")
			}
		})
	}
}

func TestOutdatedResumeKeepsTheSession(t *testing.T) {
	t.Parallel()
	app, side := tcpPair(t)
	s := newSession(side)
	defer s.close()
	if _, err := app.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "buffered data", func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.pending) != 5 {
			return errors.New("not yet")
		}
		return s.acknowledge(5)
	})
	carrier, _ := tcpPair(t)
	if err := s.attach(context.Background(), carrier, 3, false); err == nil || errors.Is(err, errSessionClosed) {
		t.Fatalf("got %v, want an error that allows a new carrier", err)
	}
	if s.mu.Lock(); s.closed {
		t.Error("an outdated carrier closed the session")
	}
	s.mu.Unlock()
}

// An abort that gets no answer must be reported, so that the client sends it again.
func TestLostAbortIsReported(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for clientTimeout")
	}
	t.Parallel()
	app, side := tcpPair(t)
	s := newSession(side)
	carrier, silent := tcpPair(t)
	done := make(chan error, 1)
	go func() { done <- s.attach(context.Background(), carrier, 0, true) }()
	_ = app.SetLinger(0)
	app.Close()
	if err := result(t, "session", done); !errors.Is(err, errUnconfirmed) {
		t.Fatalf("got %v, want errUnconfirmed", err)
	}
	_ = silent.Close()
}

// The server must learn that a session finished, even if the last frames are lost.
func TestLostEndIsReported(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for clientTimeout")
	}
	t.Parallel()
	app, side := tcpPair(t)
	s := newSession(side)
	carrier, server := tcpPair(t)
	done := make(chan error, 1)
	go func() { done <- s.attach(context.Background(), carrier, 0, true) }()
	_ = app.CloseWrite()
	for _, kind := range []byte{frameFin, frameFinAck} {
		time.Sleep(50 * time.Millisecond)
		if err := writeFrame(server, kind, 0, make([]byte, frameHeaderSize)); err != nil {
			t.Fatal(err)
		}
	}
	_ = app.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := app.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("the application got %v while the server was silent, want EOF", err)
	}
	if err := result(t, "session", done); !errors.Is(err, errUnconfirmed) {
		t.Fatalf("got %v, want errUnconfirmed", err)
	}
}

// Spare registrations must leave room for streams and for the first one of other names.
func TestIdleRegistrationLimit(t *testing.T) {
	r := &sessions{limit: 16}
	busy, other := &reverseListener{}, &reverseListener{}
	for i := range 4 {
		if !r.reserveIdle(busy) {
			t.Fatalf("refused registration %d of 4", i+1)
		}
	}
	if r.reserveIdle(busy) {
		t.Fatal("spare registrations took more than a quarter of the limit")
	}
	if !r.reserveIdle(other) {
		t.Fatal("refused the first registration of another name")
	}
	// A caller turns one registration of each name into a stream.
	r.endIdle(busy)
	r.endIdle(other)
	if !r.reserveIdle(busy) {
		t.Fatal("did not replace a registration that was used")
	}
	for r.reserve() {
	}
	if r.reserveIdle(other) {
		t.Fatal("exceeded the limit")
	}
}
