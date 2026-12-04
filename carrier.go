// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"net"
	"sync"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

type carrierSettings struct {
	fecData, fecParity int
	tls                *tls.Config
	padding            *packetPadding
}

func dialCarrier(root context.Context, settings carrierSettings, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(root, 3*time.Second)
	defer cancel()
	stream, err := dialKCP(address, settings)
	if err != nil {
		return nil, err
	}
	configureKCP(stream)
	conn := tls.Client(&kcpStream{UDPSession: stream}, settings.tls)
	if err := conn.HandshakeContext(ctx); err != nil {
		stream.Close()
		return nil, err
	}
	return conn, nil
}

func dialKCP(address string, settings carrierSettings) (*kcp.UDPSession, error) {
	peer, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, err
	}
	network := "udp4"
	if peer.IP.To4() == nil {
		network = "udp6"
	}
	udp, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	var id [4]byte
	if _, err := rand.Read(id[:]); err != nil {
		udp.Close()
		return nil, err
	}
	stream, err := kcp.NewConn4(binary.LittleEndian.Uint32(id[:]), peer, nil, settings.fecData, settings.fecParity, true,
		paddedPackets{PacketConn: udp, padding: settings.padding})
	if err != nil {
		udp.Close()
	}
	return stream, err
}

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

func (s *kcpStream) Close() error {
	s.once.Do(func() {
		_ = s.SetDeadline(time.Now())
		time.AfterFunc(2*time.Second, func() { _ = s.UDPSession.Close() })
	})
	return nil
}
