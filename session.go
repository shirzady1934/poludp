// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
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
	// frameAbort ends a session early. v0.2.1 and older reject it as an unknown
	// frame and drop the carrier, which is what they did before it existed.
	frameAbort
)

// Replies to resumeSession. resumeAccepted is followed by the server's offset.
const (
	resumeAccepted byte = iota
	resumeGone
	resumeBusy
)

const (
	chunkSize         = 32 * 1024
	frameHeaderSize   = 13 // kind, 8-byte stream offset, 4-byte payload length
	sessionHeaderSize = 25 // kind, 16-byte session ID, 8-byte stream offset
	replayLimit       = 2 * 1024 * 1024
	carrierTimeout    = 12 * time.Second
	// clientTimeout is shorter, since only the client can replace a dead carrier.
	clientTimeout  = 8 * time.Second
	retention      = 90 * time.Second
	reconnectDelay = 300 * time.Millisecond
	detachTimeout  = 4 * time.Second
)

var (
	errSessionGone   = errors.New("tunnel session expired")
	errSessionBusy   = errors.New("previous carrier is still attached")
	errSessionClosed = errors.New("application stream closed")
	errProtocol      = errors.New("tunnel protocol error")
	// errUnconfirmed means that the server may still hold a session that is over.
	errUnconfirmed = errors.New("session end not confirmed")
)

type sessionID [16]byte

// heartbeat returns the time to the next heartbeat. It varies because an exact
// period is easy to recognise.
func heartbeat() time.Duration {
	return 2*time.Second + mathrand.N(2*time.Second)
}

// session is one application connection. It outlives the carriers it is
// attached to, one at a time.
type session struct {
	app net.Conn

	mu      sync.Mutex    // guards everything below
	changed chan struct{} // closed and replaced on every state change

	// Application to peer: pending holds the bytes from offset base onwards that
	// the peer has not acknowledged.
	pending []byte
	base    uint64
	fin     bool // the application finished sending
	finAck  bool // the peer delivered all of it, and the end of stream

	// Peer to application: received bytes were written to the application, and
	// queue holds the ones after them. The peer keeps at most replayLimit
	// unacknowledged bytes, which bounds the queue without a separate window.
	queue        []byte
	received     uint64
	carried      uint64 // end of the data that the current carrier has covered
	peerFin      bool   // the peer finished sending
	finDelivered bool   // the application has all of it, and the end of stream

	closed bool
}

// newSession takes over app and starts copying in both directions.
func newSession(app net.Conn) *session {
	s := &session{app: app, changed: make(chan struct{})}
	go s.buffer()
	go s.deliver()
	return s
}

// signal wakes every goroutine waiting on the session. The caller holds mu.
func (s *session) signal() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *session) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	s.signal()
	if s.finDelivered {
		_ = s.app.Close()
	} else {
		// A normal close would make a truncated stream look complete.
		resetConn(s.app)
	}
}

// resetConn closes c so that its peer sees an error, not an end of stream.
func resetConn(c net.Conn) {
	if tcp, ok := c.(interface{ SetLinger(int) error }); ok {
		_ = tcp.SetLinger(0)
	}
	_ = c.Close()
}

// buffer copies from the application to pending.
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

// deliver copies from queue to the application. It has its own goroutine so that
// an application that stops reading cannot stall the carrier.
func (s *session) deliver() {
	for {
		s.mu.Lock()
		for len(s.queue) == 0 && !s.peerFin && !s.closed {
			changed := s.changed
			s.mu.Unlock()
			<-changed
			s.mu.Lock()
		}
		if s.closed {
			s.mu.Unlock()
			return
		}
		chunk := s.queue[:min(chunkSize, len(s.queue))]
		s.mu.Unlock()

		if len(chunk) == 0 {
			// This fails when the application is already gone. It accepted every
			// byte, so the stream is still complete.
			if app, ok := s.app.(interface{ CloseWrite() error }); ok {
				_ = app.CloseWrite()
			}
			s.mu.Lock()
			s.finDelivered = true
			s.signal()
			s.mu.Unlock()
			return
		}
		if _, err := s.app.Write(chunk); err != nil {
			s.close()
			return
		}
		s.mu.Lock()
		s.received += uint64(len(chunk))
		s.queue = s.queue[len(chunk):]
		if len(s.queue) == 0 {
			s.queue = nil // let the memory go while the stream is idle
		}
		s.signal()
		s.mu.Unlock()
	}
}

// resumeOffset returns the offset from which a new carrier must continue.
func (s *session) resumeOffset() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.carried = s.received
	return s.received
}

// acknowledge drops the bytes that the peer has delivered. The caller holds mu.
func (s *session) acknowledge(offset uint64) error {
	if offset < s.base || offset > s.base+uint64(len(s.pending)) {
		return fmt.Errorf("%w: invalid acknowledgment offset", errProtocol)
	}
	s.pending = s.pending[offset-s.base:]
	if len(s.pending) == 0 {
		s.pending = nil
	}
	s.base = offset
	s.signal()
	return nil
}

// writeFrame sends the payload that follows the frameHeaderSize bytes reserved
// at the start of frame.
func writeFrame(c net.Conn, kind byte, offset uint64, frame []byte) error {
	frame[0] = kind
	binary.BigEndian.PutUint64(frame[1:9], offset)
	binary.BigEndian.PutUint32(frame[9:], uint32(len(frame)-frameHeaderSize))
	if err := c.SetWriteDeadline(time.Now().Add(carrierTimeout)); err != nil {
		return err
	}
	_, err := c.Write(frame)
	return err
}

func writeAbort(c net.Conn) error {
	return writeFrame(c, frameAbort, 0, make([]byte, frameHeaderSize))
}

// send writes frames until both directions are finished, starting at offset pos.
func (s *session) send(ctx context.Context, carrier net.Conn, pos uint64) error {
	tick := time.NewTimer(heartbeat())
	defer tick.Stop()
	var ack uint64
	var ackSent, finSent, finAckSent bool
	frame := make([]byte, frameHeaderSize+chunkSize)
	for {
		s.mu.Lock()
		// Bytes queued before a reconnect can be delivered before the peer sends
		// them again. Peers up to v0.2.1 stall on an acknowledgment that is ahead
		// of what they sent on this carrier.
		observed := min(s.received, s.carried)
		changed := s.changed
		var kind byte
		offset := observed
		size := 0
		pos = max(pos, s.base)
		switch {
		case s.closed:
			s.mu.Unlock()
			_ = writeAbort(carrier)
			return errSessionClosed
		case !ackSent || ack != observed:
			kind, ack, ackSent = frameAck, observed, true
		case pos-s.base < uint64(len(s.pending)):
			size = copy(frame[frameHeaderSize:], s.pending[pos-s.base:])
			kind, offset = frameData, pos
			pos += uint64(size)
		case s.fin && !finSent:
			kind, offset, finSent = frameFin, pos, true
		case s.finDelivered && observed == s.received && !finAckSent:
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
				tick.Reset(heartbeat())
			}
		}
		if err := writeFrame(carrier, kind, offset, frame[:frameHeaderSize+size]); err != nil {
			return err
		}
	}
}

func (s *session) handleFrame(kind byte, offset uint64, payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed && kind != frameAbort {
		return nil // only the end of the carrier matters now
	}
	queued := s.received + uint64(len(s.queue))
	switch kind {
	case frameAck:
		return s.acknowledge(offset)
	case frameFinAck:
		if !s.fin || offset != s.base || len(s.pending) != 0 {
			return fmt.Errorf("%w: invalid FIN acknowledgment", errProtocol)
		}
		s.finAck = true
	case frameFin:
		if offset != queued {
			return fmt.Errorf("%w: invalid FIN offset", errProtocol)
		}
		s.peerFin = true
	case frameData:
		end := offset + uint64(len(payload))
		if offset > queued || end < offset || end > queued && s.peerFin {
			return fmt.Errorf("%w: invalid data offset", errProtocol)
		}
		if end > queued {
			// Bytes that were still queued at a reconnect arrive twice.
			fresh := payload[queued-offset:]
			if len(s.queue)+len(fresh) > replayLimit {
				return fmt.Errorf("%w: too much unacknowledged data", errProtocol)
			}
			s.queue = append(s.queue, fresh...)
		}
		s.carried = max(s.carried, end)
	case framePing:
		return nil
	case frameAbort:
		return errSessionClosed
	default:
		return fmt.Errorf("%w: invalid frame type", errProtocol)
	}
	s.signal()
	return nil
}

func (s *session) receive(c net.Conn, timeout time.Duration) error {
	var header [frameHeaderSize]byte
	payload := make([]byte, chunkSize)
	for {
		if err := c.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, header[:]); err != nil {
			return err
		}
		kind := header[0]
		n := binary.BigEndian.Uint32(header[9:])
		if n > chunkSize || (kind == frameData) != (n != 0) {
			return fmt.Errorf("%w: invalid frame size", errProtocol)
		}
		if _, err := io.ReadFull(c, payload[:n]); err != nil {
			return err
		}
		if err := s.handleFrame(kind, binary.BigEndian.Uint64(header[1:9]), payload[:n]); err != nil {
			return err
		}
	}
}

// attach runs the session over c until the carrier fails or the session ends. It
// returns nil when both directions finished, errSessionClosed when the session ended
// early, and any other error when a new carrier can continue it.
//
// The server closes the carrier as soon as it knows that the session is over. The
// client waits for that, and returns errUnconfirmed when it does not happen.
// Otherwise a lost last packet would keep the session on the server.
func (s *session) attach(root context.Context, c net.Conn, ack uint64, client bool) error {
	defer c.Close()
	stop := context.AfterFunc(root, s.close)
	defer stop()
	s.mu.Lock()
	if ack < s.base {
		s.mu.Unlock()
		// A newer reconnect overtook this one. Only the carrier is useless.
		return errors.New("outdated resume offset")
	}
	err := s.acknowledge(ack)
	s.mu.Unlock()
	if err != nil {
		s.close()
		_ = writeAbort(c)
		return errSessionClosed
	}
	timeout := carrierTimeout
	if client {
		timeout = clientTimeout
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sent, received := make(chan error, 1), make(chan error, 1)
	go func() { sent <- s.send(ctx, c, ack) }()
	go func() { received <- s.receive(c, timeout) }()
	var receiveErr error
	select {
	case err = <-sent:
		if err == nil && client || errors.Is(err, errSessionClosed) {
			s.close() // the application need not wait for the peer
			receiveErr = <-received
			c.Close()
		} else {
			c.Close()
			receiveErr = <-received
		}
	case receiveErr = <-received:
		if errors.Is(receiveErr, errProtocol) {
			// Retrying cannot repair this. Closing makes send tell the peer.
			s.close()
			<-sent
			break
		}
		if errors.Is(receiveErr, errSessionClosed) {
			s.close()
		}
		err = receiveErr
		cancel()
		c.Close()
		<-sent
	}

	s.mu.Lock()
	complete, closed := s.finAck && s.finDelivered, s.closed
	s.mu.Unlock()
	if !complete && !closed {
		return err
	}
	s.close()
	confirmed := errors.Is(receiveErr, io.EOF) || errors.Is(receiveErr, errProtocol) || errors.Is(receiveErr, errSessionClosed)
	switch {
	case client && !confirmed:
		return errUnconfirmed
	case complete:
		return nil
	}
	return errSessionClosed
}

type serverSession struct {
	stream *session
	owner  [32]byte
	timer  *time.Timer

	// While active, carrier is the connection in use, and detached is closed when it
	// ends. Both are nil until the session is open.
	active   bool
	carrier  net.Conn
	detached chan struct{}
}

// sessions holds the server's side of every tunnelled connection.
type sessions struct {
	reverse map[string]*reverseListener
	limit   int

	mu       sync.Mutex
	streams  map[sessionID]*serverSession
	idle     int // reverse registrations without a caller, also counted in reserved
	reserved int // slots without a stream yet, mostly idle reverse registrations
}

// add registers entry unless the server is full or the ID is taken.
func (r *sessions) add(id sessionID, entry *serverSession) bool {
	return r.reserve() && r.addReserved(id, entry)
}

// reserve takes a slot. addReserved or unreserve must follow.
func (r *sessions) reserve() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.streams)+r.reserved >= r.limit {
		return false
	}
	r.reserved++
	return true
}

// reserveIdle takes a slot for a reverse registration. Every name can have one, but
// spare ones may use only a quarter of the limit.
func (r *sessions) reserveIdle(l *reverseListener) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.streams)+r.reserved >= r.limit || l.idle > 0 && r.idle >= max(2, r.limit/4) {
		return false
	}
	l.idle++
	r.idle++
	r.reserved++
	return true
}

// endIdle keeps the slot but no longer counts it as idle.
func (r *sessions) endIdle(l *reverseListener) {
	r.mu.Lock()
	defer r.mu.Unlock()
	l.idle--
	r.idle--
}

func (r *sessions) unreserve() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reserved--
}

// addReserved gives the reserved slot to entry, or frees it if the ID is taken.
func (r *sessions) addReserved(id sessionID, entry *serverSession) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reserved--
	if r.streams[id] != nil {
		return false
	}
	r.streams[id] = entry
	return true
}

// open starts the session of an entry that was added without one.
func (r *sessions) open(entry *serverSession, app, carrier net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry.stream = newSession(app)
	entry.carrier, entry.detached = carrier, make(chan struct{})
}

func (r *sessions) remove(id sessionID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.streams, id)
}

func (r *sessions) release(id sessionID, entry *serverSession, permanent bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if permanent {
		delete(r.streams, id)
		close(entry.detached)
		entry.stream.close()
		return
	}
	entry.active = false
	close(entry.detached)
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

// serveCarrier handles one tunnel connection on the server. It calls
// releaseHandshake once the peer has proved who it is.
func (r *sessions) serveCarrier(root context.Context, c net.Conn, releaseHandshake func(), allowed map[string]bool) {
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	carrier := c.(*tls.Conn)
	if err := carrier.HandshakeContext(root); err != nil {
		handshakeLog.printf("rejected tunnel connection from %s: %v", c.RemoteAddr(), err)
		return
	}
	releaseHandshake()
	identity := sha256.Sum256(carrier.ConnectionState().PeerCertificates[0].Raw)
	header, err := read(c, sessionHeaderSize)
	if err != nil {
		return
	}
	id := sessionID(header[1:17])
	ack := binary.BigEndian.Uint64(header[17:])
	if header[0] != resumeSession && ack != 0 {
		return
	}
	var entry *serverSession
	switch header[0] {
	case openSession:
		entry = r.openForward(root, c, id, identity, allowed)
	case openReverseSession:
		entry = r.openReverse(root, c, id, identity)
	case resumeSession:
		entry = r.resume(c, id, identity)
	}
	if entry == nil {
		return
	}
	err = entry.stream.attach(root, c, ack, false)
	r.release(id, entry, err == nil || errors.Is(err, errSessionClosed))
}

// openForward connects to the destination that the client asks for.
func (r *sessions) openForward(root context.Context, c net.Conn, id sessionID, owner [32]byte, allowed map[string]bool) *serverSession {
	destination, code, err := request(c)
	if err != nil {
		_ = reply(c, code)
		return nil
	}
	entry := &serverSession{owner: owner, active: true}
	if !r.add(id, entry) {
		limitLog.printf("connection_limit (%d) reached; refusing new connections", r.limit)
		_ = reply(c, socksFailure)
		return nil
	}
	ctx, cancel := context.WithTimeout(root, handshakeTimeout)
	target, code := dialDestination(ctx, destination, allowed)
	cancel()
	if target == nil {
		r.remove(id)
		_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
		_ = reply(c, code)
		return nil
	}
	r.open(entry, target, c)
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := reply(c, code); err != nil {
		r.release(id, entry, true)
		return nil
	}
	return entry
}

// resume moves a session to c. The client may notice a dead carrier first, so this
// drops one that is still attached.
func (r *sessions) resume(c net.Conn, id sessionID, owner [32]byte) *serverSession {
	r.mu.Lock()
	entry := r.streams[id]
	if entry != nil && entry.owner == owner && entry.active && entry.detached != nil {
		carrier, detached := entry.carrier, entry.detached
		r.mu.Unlock()
		carrier.Close()
		select {
		case <-detached:
		case <-time.After(detachTimeout):
		}
		r.mu.Lock()
		entry = r.streams[id]
	}
	if entry == nil || entry.owner != owner {
		r.mu.Unlock()
		_, _ = c.Write([]byte{resumeGone})
		return nil
	}
	if entry.active {
		r.mu.Unlock()
		_, _ = c.Write([]byte{resumeBusy})
		return nil
	}
	entry.active = true
	entry.carrier, entry.detached = c, make(chan struct{})
	entry.timer.Stop()
	r.mu.Unlock()
	response := binary.BigEndian.AppendUint64([]byte{resumeAccepted}, entry.stream.resumeOffset())
	if _, err := c.Write(response); err != nil {
		r.release(id, entry, false)
		return nil
	}
	return entry
}

func sessionHeader(kind byte, id sessionID, offset uint64) []byte {
	return binary.BigEndian.AppendUint64(append([]byte{kind}, id[:]...), offset)
}

// reconnect returns a carrier for the session and the offset that the server has reached.
func reconnect(ctx context.Context, cfg carrierSettings, peer *endpoint, id sessionID, s *session) (net.Conn, uint64, error) {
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
	if _, err := c.Write(sessionHeader(resumeSession, id, s.resumeOffset())); err != nil {
		return nil, 0, err
	}
	code, err := read(c, 1)
	if err != nil {
		return nil, 0, err
	}
	switch code[0] {
	case resumeGone:
		return nil, 0, errSessionGone
	case resumeBusy:
		return nil, 0, errSessionBusy
	case resumeAccepted:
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

// runClientSession replaces the carrier of a session when it fails. When the session
// ends early, it keeps trying until the server knows, so that the server can let go.
func runClientSession(root context.Context, carrier net.Conn, peer *endpoint, cfg carrierSettings, id sessionID, s *session) {
	defer s.close()
	var ack uint64
	for {
		started := time.Now()
		err := s.attach(root, carrier, ack, true)
		if err == nil || errors.Is(err, errSessionClosed) {
			return
		}
		if isTimeout(err) || errors.Is(err, errUnconfirmed) {
			// The path swallows this flow, so do not go back to the same port.
			peer.failed(carrier.RemoteAddr().(*net.UDPAddr))
		}
		if time.Since(started) < time.Second && !wait(root, reconnectDelay) {
			return
		}
		ctx, cancel := context.WithTimeout(root, retention)
		for {
			carrier, ack, err = reconnect(ctx, cfg, peer, id, s)
			if err == nil || errors.Is(err, errSessionGone) || !wait(ctx, reconnectDelay) {
				break
			}
		}
		cancel()
		if err != nil {
			return
		}
	}
}

func isTimeout(err error) bool {
	var timeout net.Error
	return errors.As(err, &timeout) && timeout.Timeout()
}

// wait reports whether d passed before ctx ended.
func wait(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func newID() sessionID {
	var id sessionID
	_, _ = rand.Read(id[:])
	return id
}
