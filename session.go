// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const (
	frameData byte = iota + 1
	frameAck
	frameFin
	frameFinAck
	framePing
	openSession
	resumeSession
	openReverseSession

	chunkSize      = 32 * 1024
	replayLimit    = 2 * 1024 * 1024
	heartbeat      = 3 * time.Second
	carrierTimeout = 12 * time.Second
	retention      = 90 * time.Second
)

var (
	errSessionGone   = errors.New("tunnel session expired")
	errSessionBusy   = errors.New("previous carrier is still attached")
	errSessionClosed = errors.New("application stream closed")
)

type sessionID [16]byte

type session struct {
	app                          net.Conn
	mu                           sync.Mutex
	changed                      chan struct{}
	pending                      []byte
	base, received               uint64
	fin, peerFin, finAck, closed bool
}

func newSession(app net.Conn) *session {
	s := &session{app: app, changed: make(chan struct{})}
	go s.buffer()
	return s
}

func (s *session) signal() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *session) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		s.signal()
		_ = s.app.Close()
	}
}

func (s *session) buffer() {
	buf := make([]byte, chunkSize)
	for {
		s.mu.Lock()
		for len(s.pending) == replayLimit && !s.closed {
			changed := s.changed
			s.mu.Unlock()
			<-changed
			s.mu.Lock()
		}
		if s.closed {
			s.mu.Unlock()
			return
		}
		room := min(len(buf), replayLimit-len(s.pending))
		s.mu.Unlock()
		n, err := s.app.Read(buf[:room])
		s.mu.Lock()
		s.pending = append(s.pending, buf[:n]...)
		if errors.Is(err, io.EOF) {
			s.fin = true
		}
		s.signal()
		s.mu.Unlock()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.close()
			}
			return
		}
	}
}

func (s *session) offset() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.received
}

func (s *session) acknowledge(offset uint64) error {
	if offset < s.base || offset > s.base+uint64(len(s.pending)) {
		return errors.New("invalid acknowledgment offset")
	}
	delta := int(offset - s.base)
	s.pending = s.pending[delta:]
	s.base = offset
	s.signal()
	return nil
}

func writeFrame(c net.Conn, kind byte, offset uint64, payload []byte) error {
	var header [13]byte
	header[0] = kind
	binary.BigEndian.PutUint64(header[1:9], offset)
	binary.BigEndian.PutUint32(header[9:], uint32(len(payload)))
	if err := c.SetWriteDeadline(time.Now().Add(carrierTimeout)); err != nil {
		return err
	}
	if _, err := c.Write(header[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := c.Write(payload)
		return err
	}
	return nil
}

func (s *session) send(ctx context.Context, carrier net.Conn, pos uint64) error {
	tick := time.NewTicker(heartbeat)
	defer tick.Stop()
	var ack uint64
	var ackSent, finSent, finAckSent bool
	var chunk [chunkSize]byte
	for {
		s.mu.Lock()
		observed := s.received
		changed := s.changed
		var kind byte
		offset := observed
		var data []byte
		switch {
		case s.closed:
			s.mu.Unlock()
			return errSessionClosed
		case !ackSent || ack != observed:
			kind, ack, ackSent = frameAck, observed, true
		case pos-s.base < uint64(len(s.pending)):
			n := copy(chunk[:], s.pending[pos-s.base:])
			kind, offset, data = frameData, pos, chunk[:n]
			pos += uint64(n)
		case s.fin && !finSent:
			kind, offset, finSent = frameFin, pos, true
		case s.peerFin && !finAckSent:
			kind, finAckSent = frameFinAck, true
		case s.finAck && finAckSent:
			s.mu.Unlock()
			return nil
		}
		s.mu.Unlock()
		if kind == 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-changed:
				continue
			case <-tick.C:
				kind = framePing
			}
		}
		if err := writeFrame(carrier, kind, offset, data); err != nil {
			return err
		}
	}
}

func (s *session) frame(kind byte, offset uint64, payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch kind {
	case frameAck:
		return s.acknowledge(offset)
	case frameFinAck:
		if !s.fin || offset != s.base || len(s.pending) != 0 {
			return errors.New("invalid FIN acknowledgment")
		}
		s.finAck = true
		s.signal()
	case frameFin:
		if offset != s.received {
			return errors.New("invalid FIN offset")
		}
		if !s.peerFin {
			if err := s.app.(halfCloser).CloseWrite(); err != nil {
				return err
			}
			s.peerFin = true
			s.signal()
		}
	case frameData:
		if offset != s.received || s.peerFin {
			return errors.New("invalid data offset")
		}
		// The application write can block independently of the sender.
		s.mu.Unlock()
		_ = s.app.SetWriteDeadline(time.Now().Add(2 * retention))
		_, err := s.app.Write(payload)
		_ = s.app.SetWriteDeadline(time.Time{})
		if err != nil {
			s.close()
		}
		s.mu.Lock()
		if err != nil {
			return err
		}
		s.received += uint64(len(payload))
		s.signal()
	case framePing:
	default:
		return errors.New("invalid frame type")
	}
	return nil
}

func (s *session) receive(c net.Conn) error {
	var header [13]byte
	var payload [chunkSize]byte
	for {
		if err := c.SetReadDeadline(time.Now().Add(carrierTimeout)); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, header[:]); err != nil {
			return err
		}
		kind := header[0]
		n := binary.BigEndian.Uint32(header[9:])
		if n > chunkSize || (kind == frameData) != (n != 0) {
			return errors.New("invalid frame size")
		}
		if _, err := io.ReadFull(c, payload[:n]); err != nil {
			return err
		}
		if err := s.frame(kind, binary.BigEndian.Uint64(header[1:9]), payload[:n]); err != nil {
			return err
		}
	}
}

func (s *session) attach(parent context.Context, c net.Conn, ack uint64) error {
	defer c.Close()
	s.mu.Lock()
	err := s.acknowledge(ack)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()

	sent, received := make(chan error, 1), make(chan error, 1)
	go func() { sent <- s.send(ctx, c, ack) }()
	go func() { received <- s.receive(c) }()
	select {
	case err = <-sent:
		cancel()
		c.Close()
		if err == nil {
			s.close()
		}
		<-received
	case err = <-received:
		cancel()
		c.Close()
		if sendErr := <-sent; sendErr == nil {
			return nil
		}
	}
	return err
}

type serverSession struct {
	stream *session
	owner  [32]byte
	active bool
	timer  *time.Timer
}

type sessions struct {
	mu      sync.Mutex
	streams map[sessionID]*serverSession
	reverse map[string]*reverseListener
	limit   int
}

func (r *sessions) release(id sessionID, entry *serverSession, permanent bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if permanent {
		delete(r.streams, id)
		entry.stream.close()
		return
	}
	entry.active = false
	var timer *time.Timer
	timer = time.AfterFunc(retention, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if current := r.streams[id]; current == entry && !entry.active && entry.timer == timer {
			delete(r.streams, id)
			entry.stream.close()
		}
	})
	entry.timer = timer
}

func (r *sessions) outside(root context.Context, c net.Conn, allowed map[string]bool) {
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	carrier := c.(interface {
		HandshakeContext(context.Context) error
		ConnectionState() tls.ConnectionState
	})
	if err := carrier.HandshakeContext(root); err != nil {
		return
	}
	identity := sha256.Sum256(carrier.ConnectionState().PeerCertificates[0].Raw)
	header, err := read(c, 25)
	if err != nil {
		return
	}
	id := sessionID(header[1:17])
	ack := binary.BigEndian.Uint64(header[17:])
	var entry *serverSession
	switch header[0] {
	case openSession:
		if ack != 0 {
			return
		}
		destination, code, err := request(c)
		if err != nil {
			_ = reply(c, code)
			return
		}
		r.mu.Lock()
		if len(r.streams) >= r.limit || r.streams[id] != nil {
			r.mu.Unlock()
			_ = reply(c, 1)
			return
		}
		entry = &serverSession{owner: identity, active: true}
		r.streams[id] = entry
		r.mu.Unlock()

		ctx, cancel := context.WithTimeout(root, handshakeTimeout)
		target, code := dialDestination(ctx, destination, allowed)
		cancel()
		if target == nil {
			r.mu.Lock()
			delete(r.streams, id)
			r.mu.Unlock()
			_ = reply(c, code)
			return
		}
		entry.stream = newSession(target)
		if err := reply(c, code); err != nil {
			r.release(id, entry, true)
			return
		}
	case openReverseSession:
		if ack != 0 {
			return
		}
		entry = r.openReverse(root, c, id, identity)
		if entry == nil {
			return
		}
	case resumeSession:
		r.mu.Lock()
		entry = r.streams[id]
		switch {
		case entry == nil || entry.owner != identity:
			r.mu.Unlock()
			_, _ = c.Write([]byte{1})
			return
		case entry.active:
			r.mu.Unlock()
			_, _ = c.Write([]byte{2})
			return
		}
		entry.active = true
		entry.timer.Stop()
		r.mu.Unlock()
		response := binary.BigEndian.AppendUint64([]byte{0}, entry.stream.offset())
		if _, err := c.Write(response); err != nil {
			r.release(id, entry, false)
			return
		}
	default:
		return
	}
	err = entry.stream.attach(root, c, ack)
	r.release(id, entry, err == nil || errors.Is(err, errSessionClosed) || root.Err() != nil)
}

func sessionHeader(kind byte, id sessionID, offset uint64) []byte {
	return binary.BigEndian.AppendUint64(append([]byte{kind}, id[:]...), offset)
}

func reconnect(ctx context.Context, cfg carrierSettings, peer string, id sessionID, s *session) (net.Conn, uint64, error) {
	c, err := dialCarrier(ctx, cfg, peer)
	if err != nil {
		return nil, 0, err
	}
	keep := false
	defer func() {
		if !keep {
			c.Close()
		}
	}()
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	if _, err := c.Write(sessionHeader(resumeSession, id, s.offset())); err != nil {
		return nil, 0, err
	}
	code, err := read(c, 1)
	if err != nil {
		return nil, 0, err
	}
	switch code[0] {
	case 1:
		return nil, 0, errSessionGone
	case 2:
		return nil, 0, errSessionBusy
	case 0:
	default:
		return nil, 0, errors.New("invalid resume response")
	}
	b, err := read(c, 8)
	if err != nil {
		return nil, 0, err
	}
	keep = true
	return c, binary.BigEndian.Uint64(b), nil
}

func resume(root context.Context, initial net.Conn, peer string, cfg carrierSettings, id sessionID, s *session) {
	defer s.close()
	carrier := initial
	var ack uint64
	for {
		if err := s.attach(root, carrier, ack); err == nil || errors.Is(err, errSessionClosed) || root.Err() != nil {
			return
		}
		ctx, cancel := context.WithTimeout(root, retention)
		for {
			var err error
			carrier, ack, err = reconnect(ctx, cfg, peer, id, s)
			if err == nil {
				break
			}
			if errors.Is(err, errSessionGone) {
				cancel()
				return
			}
			timer := time.NewTimer(300 * time.Millisecond)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				cancel()
				return
			}
		}
		cancel()
	}
}

func newID() sessionID {
	var id sessionID
	_, _ = rand.Read(id[:])
	return id
}
