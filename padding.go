// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	mathrand "math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	paddedMTU         = 1000
	maxPaddedDatagram = 1200
	minPaddedDatagram = 256
	timestampSize     = 8
)

type packetPadding struct {
	tx, rx cipher.AEAD
	guard  *replayGuard // server only
}

// replayWindow is how far apart the clocks of the peers may be.
const replayWindow = time.Hour

// replayGuard keeps the server silent when a captured datagram is sent again from
// another address. An answer would show a prober what this server is.
//
// KCP itself accepts any datagram from a new address. The guard lets only the
// first packet of a connection open a flow, and only once.
//
// A restart clears it, so packets from the last replayWindow are answered once more.
// Packets from v0.2.1 carry no time, so they are answered again once their nonce is
// forgotten.
type replayGuard struct {
	mu                sync.Mutex
	rotated           time.Time
	previous, current replayGeneration
}

type replayGeneration struct {
	openers map[uint64]struct{} // nonces of the datagrams that can open a flow
	flows   map[netip.AddrPort]struct{}
}

// accept reports whether the KCP packet in an authentic datagram may be processed.
// sent is zero for peers up to v0.2.1, which do not include the time.
func (g *replayGuard) accept(packet, nonce []byte, sent int64, from netip.AddrPort, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	// A datagram is valid from one window before its time to one after, so its
	// nonce must be remembered for at least two.
	if now.Sub(g.rotated) > 2*replayWindow {
		g.previous, g.rotated = g.current, now
		g.current = replayGeneration{openers: make(map[uint64]struct{}), flows: make(map[netip.AddrPort]struct{})}
	}
	_, known := g.current.flows[from]
	if !known {
		_, known = g.previous.flows[from]
	}
	if opensFlow(packet) {
		if sent != 0 {
			if skew := now.Sub(time.Unix(sent, 0)); skew.Abs() > replayWindow {
				replayLog.printf("ignored a connection from %s whose time is off by %v: a replay, or a wrong clock on either side", from, skew.Abs().Round(time.Minute))
				return false
			}
		}
		key := binary.BigEndian.Uint64(nonce)
		_, inPrevious := g.previous.openers[key]
		_, inCurrent := g.current.openers[key]
		if inPrevious || inCurrent {
			return false
		}
		g.current.openers[key] = struct{}{}
	} else if !known {
		return false
	}
	g.current.flows[from] = struct{}{}
	return true
}

// opensFlow reports whether a KCP packet starts with the first data segment of a
// connection, with or without the header for error correction before it.
func opensFlow(packet []byte) bool {
	const (
		fecHeader = 8
		fecData   = 0xf1
		kcpHeader = 24
		kcpPush   = 81
	)
	if len(packet) >= fecHeader && binary.LittleEndian.Uint16(packet[4:]) == fecData {
		packet = packet[fecHeader:]
	}
	return len(packet) >= kcpHeader && packet[4] == kcpPush && binary.LittleEndian.Uint32(packet[12:]) == 0
}

func newPacketPadding(key []byte, server bool) (*packetPadding, error) {
	// The label is part of the wire format: changing it cuts off existing peers.
	makeCipher := func(direction string) (cipher.AEAD, error) {
		derived, err := hkdf.Key(sha256.New, key, nil, "paqet-relay/udp-padding/v1/"+direction, chacha20poly1305.KeySize)
		if err != nil {
			return nil, err
		}
		return chacha20poly1305.NewX(derived)
	}
	up, err := makeCipher("client-to-server")
	if err != nil {
		return nil, err
	}
	down, err := makeCipher("server-to-client")
	if err != nil {
		return nil, err
	}
	if server {
		return &packetPadding{tx: down, rx: up, guard: &replayGuard{}}, nil
	}
	return &packetPadding{tx: up, rx: down}, nil
}

type paddedPackets struct {
	net.PacketConn
	padding *packetPadding
}

func (p paddedPackets) WriteTo(data []byte, addr net.Addr) (int, error) {
	if len(data) == 0 || len(data) > paddedMTU {
		return 0, errors.New("KCP datagram exceeds padded carrier size")
	}
	var packet [maxPaddedDatagram]byte
	var plain [maxPaddedDatagram]byte
	nonceSize := p.padding.tx.NonceSize()
	nonce := packet[:nonceSize]
	_, _ = rand.Read(nonce)
	overhead := nonceSize + p.padding.tx.Overhead()
	// Spread the sizes without gaps or steps, so that neither the real size nor a
	// fixed set of sizes shows. Prefer the small ones to save bandwidth.
	smallest := max(minPaddedDatagram, 2+len(data)+timestampSize+overhead)
	spread := min(256, maxPaddedDatagram-smallest+1)
	size := smallest + min(mathrand.IntN(spread), mathrand.IntN(spread))
	binary.BigEndian.PutUint16(plain[:2], uint16(len(data)))
	copy(plain[2:], data)
	// Peers up to v0.2.1 ignore everything after the data.
	binary.BigEndian.PutUint64(plain[2+len(data):], uint64(time.Now().Unix()))
	wire := p.padding.tx.Seal(nonce, nonce, plain[:size-overhead], nil)
	n, err := p.PacketConn.WriteTo(wire, addr)
	if err != nil {
		return 0, err
	}
	if n != len(wire) {
		return 0, io.ErrShortWrite
	}
	return len(data), nil
}

func (p paddedPackets) ReadFrom(dst []byte) (int, net.Addr, error) {
	var packet [maxPaddedDatagram + 1]byte
	var plain [maxPaddedDatagram]byte
	nonceSize := p.padding.rx.NonceSize()
	// Drop anything that does not authenticate without answering it.
	for {
		n, addr, err := p.PacketConn.ReadFrom(packet[:])
		if err != nil {
			return 0, nil, err
		}
		if n < minPaddedDatagram || n > maxPaddedDatagram {
			continue
		}
		opened, err := p.padding.rx.Open(plain[:0], packet[:nonceSize], packet[nonceSize:n], nil)
		if err != nil || len(opened) < 2 {
			continue
		}
		size := int(binary.BigEndian.Uint16(opened[:2]))
		if size == 0 || size > paddedMTU || size > len(opened)-2 {
			continue
		}
		if size > len(dst) {
			continue // an error here would stop the listener for everyone
		}
		if p.padding.guard != nil {
			var sent int64
			if rest := opened[2+size:]; len(rest) >= timestampSize {
				sent = int64(binary.BigEndian.Uint64(rest))
			}
			from, ok := addr.(*net.UDPAddr)
			if !ok || !p.padding.guard.accept(opened[2:2+size], packet[:nonceSize], sent, from.AddrPort(), time.Now()) {
				continue
			}
		}
		return copy(dst, opened[2:2+size]), addr, nil
	}
}
