// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"sync"
	"time"
)

const (
	reverseReady byte = iota
	reverseWaiting
	reverseRejected

	maxReverseName = 64

	// idleRegistrations is how many callers per name can connect at once without
	// waiting for a handshake.
	idleRegistrations   = 4
	reverseOfferTimeout = 15 * time.Second
	reversePingTimeout  = 3 * time.Second
	// spareRetry is how long a spare registration stays away when it was refused.
	spareRetry = 30 * time.Second
)

var errReverseRejected = errors.New("unavailable, not authorized, or the server is full")

// reverseCaller is an application waiting on the server until deadline.
type reverseCaller struct {
	net.Conn
	deadline time.Time
}

type reverseListener struct {
	connections chan reverseCaller
	offers      chan struct{} // one entry per caller that waits for a client
	fingerprint string
	idle        int // registrations waiting for a caller; guarded by sessions.mu
}

func (l *reverseListener) accept(root context.Context, listener net.Listener, active *sync.WaitGroup) error {
	for {
		app, err := accept(root, listener)
		if err != nil {
			return err
		}
		select {
		case l.offers <- struct{}{}:
			active.Go(func() {
				defer func() { <-l.offers }()
				l.offer(root, reverseCaller{app, time.Now().Add(reverseOfferTimeout)})
			})
		default:
			limitLog.printf("too many callers wait at %s; refusing new ones", listener.Addr())
			resetConn(app)
		}
	}
}

// offer hands app to a waiting client, or resets it when none turns up.
func (l *reverseListener) offer(root context.Context, app reverseCaller) {
	timer := time.NewTimer(time.Until(app.deadline))
	defer timer.Stop()
	select {
	case l.connections <- app:
	case <-timer.C:
		resetConn(app.Conn)
	case <-root.Done():
		resetConn(app.Conn)
	}
}

// ping checks that the idle client is still there.
func (l *reverseListener) ping(c net.Conn, timeout time.Duration) error {
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte{reverseWaiting}); err != nil {
		return err
	}
	status, err := read(c, 1)
	if err != nil {
		return err
	}
	if status[0] != reverseWaiting {
		return errors.New("invalid reverse heartbeat")
	}
	return nil
}

// awaitApp keeps the client's registration alive until an application connects.
func (l *reverseListener) awaitApp(root context.Context, c net.Conn) (net.Conn, error) {
	for {
		if err := l.ping(c, carrierTimeout); err != nil {
			return nil, err
		}
		answered := time.Now()
		select {
		case app := <-l.connections:
			if time.Since(answered) < time.Second {
				return app.Conn, nil
			}
			// The client may have gone since the last heartbeat. Another
			// registration can still take the connection, as nothing was read.
			if err := l.ping(c, reversePingTimeout); err != nil {
				go l.offer(root, app)
				return nil, err
			}
			return app.Conn, nil
		case <-time.After(heartbeat()):
		case <-root.Done():
			return nil, root.Err()
		}
	}
}

func (r *sessions) openReverse(root context.Context, c net.Conn, id sessionID, owner [32]byte) *serverSession {
	size, err := read(c, 1)
	if err != nil || size[0] == 0 || size[0] > maxReverseName {
		return nil
	}
	name, err := read(c, int(size[0]))
	if err != nil {
		return nil
	}
	listener := r.reverse[string(name)]
	if listener == nil || listener.fingerprint != "" && hex.EncodeToString(owner[:]) != listener.fingerprint {
		reverseLog.printf("refused reverse forward %q for %s: unknown name or other client certificate", name, c.RemoteAddr())
		_, _ = c.Write([]byte{reverseRejected})
		return nil
	}
	if !r.reserveIdle(listener) {
		limitLog.printf("connection_limit (%d) leaves no room for another idle reverse registration", r.limit)
		_, _ = c.Write([]byte{reverseRejected})
		return nil
	}
	app, err := listener.awaitApp(root, c)
	r.endIdle(listener)
	if err != nil {
		r.unreserve()
		return nil
	}

	entry := &serverSession{owner: owner, active: true}
	if !r.addReserved(id, entry) {
		resetConn(app)
		_, _ = c.Write([]byte{reverseRejected})
		return nil
	}
	// The client dials its target before it answers.
	_ = c.SetDeadline(time.Now().Add(openTimeout))
	_, err = c.Write([]byte{reverseReady})
	var status []byte
	if err == nil {
		status, err = read(c, 1)
	}
	if err != nil || status[0] != reverseReady {
		r.remove(id)
		resetConn(app)
		return nil
	}
	r.open(entry, app, c)
	return entry
}

// registerReverse offers to serve name and blocks until the server has a
// connection for it.
func registerReverse(root context.Context, cfg carrierSettings, peer *endpoint, name string) (net.Conn, sessionID, error) {
	id := newID()
	c, err := dialCarrier(root, cfg, peer)
	if err != nil {
		return nil, id, err
	}
	success := false
	defer func() {
		if !success {
			c.Close()
		}
	}()
	stop := context.AfterFunc(root, func() { c.Close() })
	defer stop()

	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	request := append(sessionHeader(openReverseSession, id, 0), byte(len(name)))
	if _, err := c.Write(append(request, name...)); err != nil {
		return nil, id, err
	}
	for {
		_ = c.SetDeadline(time.Now().Add(carrierTimeout))
		status, err := read(c, 1)
		if err != nil {
			return nil, id, err
		}
		switch status[0] {
		case reverseReady:
			_ = c.SetDeadline(time.Now().Add(openTimeout))
			success = true
			return c, id, nil
		case reverseWaiting:
			if _, err := c.Write([]byte{reverseWaiting}); err != nil {
				return nil, id, err
			}
		default:
			return nil, id, errReverseRejected
		}
	}
}

// serveReverseClient keeps one idle registration for mapping. A spare one is not
// needed for the forward to work. active tracks the connections it starts.
func serveReverseClient(root context.Context, cfg carrierSettings, peer *endpoint, mapping reverseTarget, spare bool, limit chan struct{}, active *sync.WaitGroup) {
	for root.Err() == nil {
		c, id, err := registerReverse(root, cfg, peer, mapping.Name)
		if err != nil {
			if spare && errors.Is(err, errReverseRejected) {
				wait(root, spareRetry)
				continue
			}
			if root.Err() == nil {
				reverseLog.printf("reverse forward %s: %v", mapping.Name, err)
			}
			wait(root, time.Second)
			continue
		}
		select {
		case limit <- struct{}{}:
			active.Go(func() {
				defer func() { <-limit }()
				defer c.Close()
				ctx, cancel := context.WithTimeout(root, handshakeTimeout)
				app, err := (&net.Dialer{}).DialContext(ctx, "tcp", mapping.Target)
				cancel()
				if err != nil {
					reverseLog.printf("reverse forward %s destination: %v", mapping.Name, err)
					_, _ = c.Write([]byte{reverseRejected})
					return
				}
				if _, err := c.Write([]byte{reverseReady}); err != nil {
					resetConn(app)
					return
				}
				runClientSession(root, c, peer, cfg, id, newSession(app))
			})
		default:
			limitLog.printf("connection_limit (%d) reached; refusing a reverse connection", cap(limit))
			_, _ = c.Write([]byte{reverseRejected})
			c.Close()
		}
	}
}
