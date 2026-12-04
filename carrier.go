// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/xtaci/kcp-go/v5"
)

const carrierALPN = "go-relay/1"

type quicStream struct {
	*quic.Stream
	conn *quic.Conn
	once sync.Once
}

func (s *quicStream) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *quicStream) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

func (s *quicStream) Close() error {
	s.once.Do(func() {
		_ = s.Stream.Close()
		s.Stream.CancelRead(0)
		// Give queued frames and the stream FIN time to leave before closing
		// the carrier connection. Each carrier has exactly one stream.
		time.AfterFunc(2*time.Second, func() { _ = s.conn.CloseWithError(0, "") })
	})
	return nil
}

func (s *quicStream) HandshakeContext(context.Context) error { return nil }

func (s *quicStream) ConnectionState() tls.ConnectionState {
	return s.conn.ConnectionState().TLS
}

func quicTLS(cfg *tls.Config) *tls.Config {
	cfg = cfg.Clone()
	cfg.NextProtos = []string{carrierALPN}
	return cfg
}

func quicConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:  3 * time.Second,
		MaxIdleTimeout:        carrierTimeout,
		MaxIncomingStreams:    1,
		MaxIncomingUniStreams: -1,
	}
}

type carrierSettings struct {
	fecData, fecParity int
	webNoSNI           bool
	tls                *tls.Config
	kcp                kcp.BlockCrypt
	padding            *packetPadding
	webToken           string
}

func dialCarrier(root context.Context, settings carrierSettings, peer string) (net.Conn, error) {
	cfg := settings.tls
	ctx, cancel := context.WithTimeout(root, 3*time.Second)
	defer cancel()
	if strings.HasPrefix(peer, "wss://") {
		return dialWebSocket(ctx, settings, peer)
	}
	if addr, ok := strings.CutPrefix(peer, "kcp://"); ok {
		stream, err := dialKCP(addr, settings)
		if err != nil {
			return nil, err
		}
		configureKCP(stream, settings.padding != nil)
		conn := tls.Client(&kcpStream{UDPSession: stream}, cfg)
		if err := conn.HandshakeContext(ctx); err != nil {
			stream.Close()
			return nil, err
		}
		return conn, nil
	}
	if addr, ok := strings.CutPrefix(peer, "quic://"); ok {
		conn, err := quic.DialAddr(ctx, addr, quicTLS(cfg), quicConfig())
		if err != nil {
			return nil, err
		}
		stream, err := conn.OpenStreamSync(ctx)
		if err != nil {
			_ = conn.CloseWithError(0, "")
			return nil, err
		}
		return &quicStream{Stream: stream, conn: conn}, nil
	}
	dialer := tls.Dialer{Config: cfg}
	return dialer.DialContext(ctx, "tcp", strings.TrimPrefix(peer, "tls://"))
}

func acceptQUIC(root context.Context, l *quic.Listener, limit chan struct{}, handle func(net.Conn)) error {
	for {
		conn, err := l.Accept(root)
		if err != nil {
			return err
		}
		select {
		case limit <- struct{}{}:
			go func() {
				defer func() { <-limit }()
				ctx, cancel := context.WithTimeout(root, handshakeTimeout)
				stream, err := conn.AcceptStream(ctx)
				cancel()
				if err != nil {
					_ = conn.CloseWithError(0, "")
					return
				}
				carrier := &quicStream{Stream: stream, conn: conn}
				defer carrier.Close()
				stop := context.AfterFunc(root, func() { carrier.Close() })
				defer stop()
				handle(carrier)
			}()
		default:
			_ = conn.CloseWithError(0, "")
		}
	}
}

func dialKCP(address string, settings carrierSettings) (*kcp.UDPSession, error) {
	if settings.padding == nil {
		return kcp.DialWithOptions(address, settings.kcp, settings.fecData, settings.fecParity)
	}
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

func configureKCP(stream *kcp.UDPSession, padded bool) {
	stream.SetStreamMode(true)
	mtu := 1100
	if padded {
		mtu = paddedMTU
	}
	stream.SetMtu(mtu)
	stream.SetWindowSize(512, 512)
	stream.SetNoDelay(1, 25, 2, 1)
}

type kcpListener struct {
	*kcp.Listener
	config *tls.Config
	padded bool
}

func (l kcpListener) Accept() (net.Conn, error) {
	stream, err := l.AcceptKCP()
	if err != nil {
		return nil, err
	}
	configureKCP(stream, l.padded)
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
