// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	mathrand "math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

const (
	dialTimeout = 4 * time.Second
	closeLinger = 2 * time.Second
	dnsTimeout  = 10 * time.Second // nothing waits for this lookup
	// socketBuffer absorbs bursts of a full KCP window from several connections.
	// The kernel silently lowers it to its own limit.
	socketBuffer = 4 * 1024 * 1024
)

// fecDataPackets is how many packets each group of repair packets covers. It must
// match on both peers.
const fecDataPackets = 10

type carrierSettings struct {
	fecData, fecParity int // both zero turns error correction off
	tls                *tls.Config
	padding            *packetPadding
}

func dialCarrier(root context.Context, settings carrierSettings, peer *endpoint) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(root, dialTimeout)
	defer cancel()
	address, err := peer.pick(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := dialKCP(address, settings)
	if err != nil {
		return nil, err
	}
	configureKCP(stream)
	conn := tls.Client(&kcpStream{UDPSession: stream}, settings.tls)
	if err := conn.HandshakeContext(ctx); err != nil {
		stream.Close()
		peer.failed(address)
		return nil, err
	}
	peer.worked(address)
	return conn, nil
}

func dialKCP(peer *net.UDPAddr, settings carrierSettings) (*kcp.UDPSession, error) {
	network := "udp4"
	if peer.IP.To4() == nil {
		network = "udp6"
	}
	udp, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	_ = udp.SetReadBuffer(socketBuffer)
	var id [4]byte
	_, _ = rand.Read(id[:])
	stream, err := kcp.NewConn4(binary.LittleEndian.Uint32(id[:]), peer, nil, settings.fecData, settings.fecParity, true,
		paddedPackets{PacketConn: udp, padding: settings.padding})
	if err != nil {
		udp.Close()
	}
	return stream, err
}

// endpoint is the server's address. It may cover a range of UDP ports, so that
// blocking one port does not stop the tunnel.
type endpoint struct {
	host        string
	first, last int
	lookup      func(ctx context.Context, host string) (netip.Addr, error)

	mu         sync.Mutex
	port       int        // in use, until it fails
	proven     netip.Addr // completed the last handshake
	answer     netip.Addr // from the last DNS lookup
	useAnswer  bool       // try answer instead of proven
	refreshing bool       // a DNS lookup is running
}

func newEndpoint(address string) (*endpoint, error) {
	host, first, last, err := splitPorts(address)
	if err != nil {
		return nil, err
	}
	return &endpoint{host: host, first: first, last: last, lookup: lookupPeer, port: first + mathrand.IntN(last-first+1)}, nil
}

func (e *endpoint) String() string {
	return joinPorts(e.host, e.first, e.last)
}

// current returns the IP in use, if there is any. The caller holds mu.
func (e *endpoint) current() netip.Addr {
	if e.answer.IsValid() && (e.useAnswer || !e.proven.IsValid()) {
		return e.answer
	}
	return e.proven
}

// pick returns the address to dial next. Only the first call waits for DNS.
func (e *endpoint) pick(ctx context.Context) (*net.UDPAddr, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.current().IsValid() {
		e.mu.Unlock()
		ip, err := e.lookup(ctx, e.host)
		e.mu.Lock()
		if err != nil {
			return nil, err
		}
		e.answer = ip
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(e.current(), uint16(e.port))), nil
}

// worked records an address that completed a handshake.
func (e *endpoint) worked(address *net.UDPAddr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.proven, e.useAnswer = address.AddrPort().Addr().Unmap(), false
}

// failed moves on to another port, unless another connection already did, and asks
// DNS again. A filter can forge the answer, so the address that worked before stays
// in use and only takes turns with the new one.
func (e *endpoint) failed(address *net.UDPAddr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if address.Port == e.port && e.first != e.last {
		e.port = e.first + (e.port-e.first+1+mathrand.IntN(e.last-e.first))%(e.last-e.first+1)
	}
	if address.AddrPort().Addr().Unmap() == e.current() {
		e.useAnswer = !e.useAnswer
	}
	if e.refreshing {
		return
	}
	e.refreshing = true
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
		defer cancel()
		ip, err := e.lookup(ctx, e.host)
		e.mu.Lock()
		defer e.mu.Unlock()
		e.refreshing = false
		if err == nil {
			e.answer = ip
		}
	}()
}

// lookupPeer resolves host within ctx, preferring IPv4.
func lookupPeer(ctx context.Context, host string) (netip.Addr, error) {
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(addresses) == 0 {
		return netip.Addr{}, fmt.Errorf("no address found for %s", host)
	}
	for _, ip := range addresses {
		if ip.Unmap().Is4() {
			return ip.Unmap(), nil
		}
	}
	return addresses[0], nil
}

// configureKCP sets values measured on a lossy 165 ms path: a 512-packet window,
// and no-delay mode with a 25 ms tick, resending after two later packets were
// acknowledged, without congestion control.
func configureKCP(stream *kcp.UDPSession) {
	stream.SetStreamMode(true)
	stream.SetMtu(paddedMTU)
	stream.SetWindowSize(512, 512)
	stream.SetNoDelay(1, 25, 2, 1)
}

type kcpListener struct {
	*kcp.Listener
	config *tls.Config
}

func (l kcpListener) Accept() (net.Conn, error) {
	stream, err := l.AcceptKCP()
	if err != nil {
		return nil, err
	}
	configureKCP(stream)
	return tls.Server(&kcpStream{UDPSession: stream}, l.config), nil
}

type kcpStream struct {
	*kcp.UDPSession
	once sync.Once
}

// Close leaves the UDP socket open for a moment so that KCP can deliver what was
// already written, such as the final frames of a session.
func (s *kcpStream) Close() error {
	s.once.Do(func() {
		_ = s.SetDeadline(time.Now())
		time.AfterFunc(closeLinger, func() { _ = s.UDPSession.Close() })
	})
	return nil
}
