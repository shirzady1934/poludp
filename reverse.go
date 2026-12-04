// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"time"
)

const (
	reverseReady byte = iota
	reverseWaiting
	reverseRejected

	maxReverseName = 64
)

type reverseListener struct {
	connections chan net.Conn
	fingerprint string
}

func (l *reverseListener) accept(root context.Context, listener net.Listener) error {
	for {
		app, err := listener.Accept()
		if err != nil {
			return err
		}
		timer := time.NewTimer(2 * time.Second)
		select {
		case l.connections <- app:
		case <-timer.C:
			app.Close()
		case <-root.Done():
			app.Close()
			timer.Stop()
			return root.Err()
		}
		timer.Stop()
	}
}

func (l *reverseListener) wait(root context.Context, c net.Conn) (net.Conn, error) {
	tick := time.NewTicker(heartbeat)
	defer tick.Stop()
	for {
		_ = c.SetDeadline(time.Now().Add(carrierTimeout))
		if _, err := c.Write([]byte{reverseWaiting}); err != nil {
			return nil, err
		}
		status, err := read(c, 1)
		if err != nil {
			return nil, err
		}
		if status[0] != reverseWaiting {
			return nil, fmt.Errorf("invalid reverse heartbeat")
		}
		select {
		case app := <-l.connections:
			return app, nil
		case <-tick.C:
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
	label, err := read(c, int(size[0]))
	if err != nil {
		return nil
	}
	listener := r.reverse[string(label)]
	if listener == nil || listener.fingerprint != "" && fmt.Sprintf("%x", owner) != listener.fingerprint {
		_, _ = c.Write([]byte{reverseRejected})
		return nil
	}
	app, err := listener.wait(root, c)
	if err != nil {
		return nil
	}

	r.mu.Lock()
	if len(r.streams) >= r.limit || r.streams[id] != nil {
		r.mu.Unlock()
		app.Close()
		_, _ = c.Write([]byte{reverseRejected})
		return nil
	}
	entry := &serverSession{stream: newSession(app), owner: owner, active: true}
	r.streams[id] = entry
	r.mu.Unlock()

	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	if _, err := c.Write([]byte{reverseReady}); err != nil {
		r.release(id, entry, true)
		return nil
	}
	status, err := read(c, 1)
	if err != nil || status[0] != reverseReady {
		r.release(id, entry, true)
		return nil
	}
	return entry
}

func registerReverse(root context.Context, cfg carrierSettings, peer, name string) (net.Conn, sessionID, error) {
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
			_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
			success = true
			return c, id, nil
		case reverseWaiting:
			if _, err := c.Write([]byte{reverseWaiting}); err != nil {
				return nil, id, err
			}
		default:
			return nil, id, fmt.Errorf("reverse forward %q is unavailable or not authorized", name)
		}
	}
}

func serveReverseClient(root context.Context, cfg carrierSettings, peer string, mapping reverseTarget, limit chan struct{}) {
	for root.Err() == nil {
		c, id, err := registerReverse(root, cfg, peer, mapping.Name)
		if err != nil {
			timer := time.NewTimer(time.Second)
			select {
			case <-timer.C:
			case <-root.Done():
				timer.Stop()
			}
			continue
		}
		select {
		case limit <- struct{}{}:
			go func() {
				defer func() { <-limit }()
				defer c.Close()
				ctx, cancel := context.WithTimeout(root, handshakeTimeout)
				app, err := (&net.Dialer{}).DialContext(ctx, "tcp", mapping.Target)
				cancel()
				if err != nil {
					log.Printf("reverse forward %s destination: %v", mapping.Name, err)
					_, _ = c.Write([]byte{reverseRejected})
					return
				}
				defer app.Close()
				if _, err := c.Write([]byte{reverseReady}); err != nil {
					return
				}
				resume(root, c, peer, cfg, id, newSession(app))
			}()
		default:
			_, _ = c.Write([]byte{reverseRejected})
			c.Close()
		}
	}
}
