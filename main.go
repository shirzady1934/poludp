// SPDX-License-Identifier: GPL-3.0-only

// poludp carries SOCKS5 CONNECT and fixed TCP forwards over mutual TLS.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/xtaci/kcp-go/v5"
)

const handshakeTimeout = 12 * time.Second

func (o options) tlsConfig() (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(o.cert, o.key)
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(o.ca)
	if err != nil {
		return nil, err
	}
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid CA file")
	}
	c := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	if o.mode == "server" {
		c.ClientAuth = tls.RequireAndVerifyClientCert
		c.ClientCAs = ca
	} else {
		c.RootCAs = ca
		c.ServerName = o.serverName
	}
	return c, nil
}

func read(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

func hello(c net.Conn) error {
	h, err := read(c, 2)
	if err != nil {
		return err
	}
	if h[0] != 5 {
		return errors.New("expected SOCKS5")
	}
	methods, err := read(c, int(h[1]))
	if err != nil {
		return err
	}
	for _, m := range methods {
		if m == 0 {
			_, err = c.Write([]byte{5, 0})
			return err
		}
	}
	_, _ = c.Write([]byte{5, 255})
	return errors.New("client does not support SOCKS5 no-auth")
}

func request(c net.Conn) (string, byte, error) {
	h, err := read(c, 4)
	if err != nil {
		return "", 1, err
	}
	if h[0] != 5 || h[1] != 1 || h[2] != 0 {
		return "", 7, errors.New("only SOCKS5 CONNECT is supported")
	}
	var host string
	switch h[3] {
	case 1, 4:
		size := 4
		if h[3] == 4 {
			size = 16
		}
		raw, err := read(c, size)
		if err != nil {
			return "", 1, err
		}
		host = net.IP(raw).String()
	case 3:
		n, err := read(c, 1)
		if err != nil || n[0] == 0 {
			return "", 8, errors.New("invalid domain length")
		}
		raw, err := read(c, int(n[0]))
		if err != nil {
			return "", 1, err
		}
		host = string(raw)
	default:
		return "", 8, errors.New("unsupported SOCKS5 address type")
	}
	p, err := read(c, 2)
	if err != nil {
		return "", 1, err
	}
	port := binary.BigEndian.Uint16(p)
	if port == 0 {
		return "", 1, errors.New("destination port is zero")
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), 0, nil
}

func encode(destination string) ([]byte, error) {
	host, portText, err := net.SplitHostPort(destination)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 || len(host) == 0 || len(host) > 255 {
		return nil, errors.New("invalid destination")
	}
	b := []byte{5, 1, 0}
	ip, err := netip.ParseAddr(host)
	switch {
	case err != nil:
		b = append(b, 3, byte(len(host)))
		b = append(b, host...)
	case ip.Zone() != "":
		return nil, errors.New("IPv6 zones are unsupported")
	case ip.Unmap().Is4():
		b = append(b, 1)
		b = append(b, ip.Unmap().AsSlice()...)
	default:
		b = append(b, 4)
		b = append(b, ip.AsSlice()...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(port)), nil
}

func reply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

func dialDestination(ctx context.Context, destination string, allowed map[string]bool) (net.Conn, byte) {
	host, port, _ := net.SplitHostPort(destination)
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, 4
	}
	code := byte(2)
	dialer := net.Dialer{Timeout: 4 * time.Second}
	for _, ip := range addresses {
		ip = ip.Unmap()
		if !allowed[destination] && (!ip.IsGlobalUnicast() || ip.IsPrivate() || carrierNAT.Contains(ip)) {
			continue
		}
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, 0
		}
		code = 4
	}
	return nil, code
}

type halfCloser interface {
	CloseWrite() error
}

func remote(root context.Context, peers []string, cfg carrierSettings, destination string, id sessionID) (net.Conn, byte) {
	wire, err := encode(destination)
	if err != nil {
		return nil, 8
	}
	for _, peer := range peers {
		c, err := dialCarrier(root, cfg, peer)
		if err != nil {
			continue
		}
		_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
		_, err = c.Write(append(sessionHeader(openSession, id, 0), wire...))
		if err == nil {
			b, err := read(c, 10)
			if err == nil && b[0] == 5 && b[3] == 1 {
				if b[1] != 0 {
					c.Close()
					return nil, b[1]
				}
				_ = c.SetDeadline(time.Time{})
				return c, 0
			}
		}
		c.Close()
	}
	return nil, 4
}

func inside(root context.Context, c net.Conn, peers []string, cfg carrierSettings, fixed string) {
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	destination := fixed
	if fixed == "" {
		if err := hello(c); err != nil {
			return
		}
		var code byte
		var err error
		destination, code, err = request(c)
		if err != nil {
			_ = reply(c, code)
			return
		}
	}
	id := newID()
	target, code := remote(root, peers, cfg, destination, id)
	if target != nil {
		defer target.Close()
	}
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	if fixed == "" {
		if err := reply(c, code); err != nil {
			return
		}
	}
	if target != nil {
		_ = c.SetDeadline(time.Time{})
		resume(root, target, peers, cfg, id, newSession(c))
	}
}

type listener struct {
	net.Listener
	handle func(net.Conn)
}

func serve(root context.Context, l listener, limit chan struct{}) error {
	go func() {
		<-root.Done()
		_ = l.Close()
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		select {
		case limit <- struct{}{}:
			go func() {
				defer func() { <-limit }()
				defer c.Close()
				stop := context.AfterFunc(root, func() { c.Close() })
				defer stop()
				l.handle(c)
			}()
		default:
			c.Close()
		}
	}
}

func (o options) loadSettings() (carrierSettings, error) {
	cfg, err := o.tlsConfig()
	if err != nil {
		return carrierSettings{}, err
	}
	if o.kcpParity < 0 || o.kcpParity > 3 {
		return carrierSettings{}, errors.New("KCP FEC parity must be between 0 and 3")
	}
	settings := carrierSettings{tls: cfg, webNoSNI: o.webNoSNI}
	if o.kcpParity > 0 {
		settings.fecData, settings.fecParity = 10, o.kcpParity
	}
	if o.webListen != "" || hasPeer(o.peers, "wss://") {
		token, err := os.ReadFile(o.webToken)
		if err != nil {
			return carrierSettings{}, err
		}
		settings.webToken = strings.TrimSpace(string(token))
		if len(settings.webToken) < 32 {
			return carrierSettings{}, errors.New("WebSocket token must contain at least 32 characters")
		}
	}
	if o.webListen != "" && (o.webDomain == "" || o.webCache == "") {
		return carrierSettings{}, errors.New("HTTPS listener requires websocket.domain and websocket.certificate_cache")
	}
	if o.kcpListen != "" || hasPeer(o.peers, "kcp://") {
		key, err := os.ReadFile(o.kcpKey)
		if err != nil {
			return carrierSettings{}, err
		}
		if len(key) != 32 {
			return carrierSettings{}, errors.New("KCP key must contain exactly 32 bytes")
		}
		if o.kcpPad {
			settings.padding, err = newPacketPadding(key, o.mode == "server")
		} else {
			settings.kcp, err = kcp.NewAESGCMCrypt(key)
		}
		if err != nil {
			return carrierSettings{}, err
		}
	}
	return settings, nil
}

func run(root context.Context, o options, settings carrierSettings) error {
	cfg := settings.tls
	limit := make(chan struct{}, o.limit)
	if o.mode == "server" {
		if o.listen == "" && o.quicListen == "" && o.kcpListen == "" && o.webListen == "" {
			return errors.New("server requires at least one carrier listener")
		}
		allowed := make(map[string]bool)
		for _, v := range o.allowed {
			allowed[v] = true
		}
		registry := sessions{streams: make(map[sessionID]*serverSession), limit: o.limit}
		handle := func(c net.Conn) { registry.outside(root, c, allowed) }
		results := make(chan error, 4)
		if o.listen != "" {
			l, err := tls.Listen("tcp", o.listen, cfg)
			if err != nil {
				return err
			}
			defer l.Close()
			log.Printf("direct TLS listener at %s", l.Addr())
			go func() { results <- serve(root, listener{l, handle}, limit) }()
		}
		if o.quicListen != "" {
			l, err := quic.ListenAddr(o.quicListen, quicTLS(cfg), quicConfig())
			if err != nil {
				return err
			}
			defer l.Close()
			log.Printf("direct QUIC listener at %s", l.Addr())
			go func() { results <- acceptQUIC(root, l, limit, handle) }()
		}
		if o.kcpListen != "" {
			var l *kcp.Listener
			var err error
			if settings.padding == nil {
				l, err = kcp.ListenWithOptions(o.kcpListen, settings.kcp, settings.fecData, settings.fecParity)
			} else {
				udp, listenErr := net.ListenPacket("udp", o.kcpListen)
				if listenErr != nil {
					return listenErr
				}
				defer udp.Close()
				l, err = kcp.ServeConn(nil, settings.fecData, settings.fecParity, paddedPackets{PacketConn: udp, padding: settings.padding})
			}
			if err != nil {
				return err
			}
			defer l.Close()
			log.Printf("direct KCP listener at %s", l.Addr())
			go func() { results <- serve(root, listener{kcpListener{l, cfg, settings.padding != nil}, handle}, limit) }()
		}
		if o.webListen != "" {
			go func() { results <- serveWeb(root, o.webListen, o.webDomain, o.webCache, settings, limit, handle) }()
		}
		select {
		case err := <-results:
			return err
		case <-root.Done():
			return root.Err()
		}
	}
	var listeners []listener
	for _, binding := range o.bindings {
		bind, target := binding.Listen, binding.Target
		l, err := net.Listen("tcp", bind)
		if err != nil {
			return err
		}
		defer l.Close()
		listeners = append(listeners, listener{l, func(c net.Conn) { inside(root, c, o.peers, settings, target) }})
		log.Printf("local listener at %s", l.Addr())
	}
	results := make(chan error, len(listeners))
	for _, l := range listeners {
		go func() { results <- serve(root, l, limit) }()
	}
	return <-results
}

func main() {
	path := flag.String("config", "poludp.yaml", "YAML configuration file")
	check := flag.Bool("check", false, "validate configuration and credential files, then exit")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("unexpected argument; use poludp -help")
	}
	o, err := loadConfig(*path)
	if err != nil {
		log.Fatal(err)
	}
	settings, err := o.loadSettings()
	if err != nil {
		log.Fatal(err)
	}
	if *check {
		fmt.Println("Configuration and credential files are valid")
		return
	}
	root, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(root, o, settings); err != nil && root.Err() == nil {
		log.Fatal(err)
	}
}
