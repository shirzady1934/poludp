// SPDX-License-Identifier: GPL-3.0-only

// poludp carries SOCKS5 CONNECT, fixed TCP forwards and reverse TCP forwards over
// mutual TLS on KCP/UDP.
package main

import (
	"bytes"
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
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

const (
	handshakeTimeout = 12 * time.Second
	// openTimeout covers the other side's own handshakeTimeout for dialing.
	openTimeout     = handshakeTimeout + 3*time.Second
	shutdownTimeout = 2 * time.Second
	// flushDelay lets KCP send the last frames before the sockets close.
	flushDelay = 200 * time.Millisecond
	// spareHandshakes keeps unauthenticated peers from using up the slots that
	// connection_limit promises to real clients.
	spareHandshakes = 128
)

// SOCKS5 reply codes from RFC 1928.
const (
	socksOK                 byte = 0
	socksFailure            byte = 1
	socksNotAllowed         byte = 2
	socksHostUnreachable    byte = 4
	socksCommandUnsupported byte = 7
	socksAddressUnsupported byte = 8
)

// throttledLog prints at most one message per interval, so that a broken link or a
// port scan cannot flood the log.
type throttledLog struct {
	mu   sync.Mutex
	next time.Time
}

const logInterval = 10 * time.Second

var acceptLog, dialLog, handshakeLog, limitLog, replayLog, reverseLog throttledLog

func (l *throttledLog) printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := time.Now(); now.After(l.next) {
		l.next = now.Add(logInterval)
		log.Printf(format, args...)
	}
}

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

// request reads a SOCKS5 CONNECT request and returns its destination, or the reply
// code for the error.
func request(c io.Reader) (string, byte, error) {
	h, err := read(c, 4)
	if err != nil {
		return "", socksFailure, err
	}
	if h[0] != 5 || h[1] != 1 || h[2] != 0 {
		return "", socksCommandUnsupported, errors.New("only SOCKS5 CONNECT is supported")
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
			return "", socksFailure, err
		}
		host = net.IP(raw).String()
	case 3:
		n, err := read(c, 1)
		if err != nil || n[0] == 0 {
			return "", socksAddressUnsupported, errors.New("invalid domain length")
		}
		raw, err := read(c, int(n[0]))
		if err != nil {
			return "", socksFailure, err
		}
		host = string(raw)
	default:
		return "", socksAddressUnsupported, errors.New("unsupported SOCKS5 address type")
	}
	p, err := read(c, 2)
	if err != nil {
		return "", socksFailure, err
	}
	port := binary.BigEndian.Uint16(p)
	if port == 0 {
		return "", socksFailure, errors.New("destination port is zero")
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), socksOK, nil
}

// encode is the reverse of request. It rejects destinations that request would.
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

// nonPublic lists the special-purpose ranges that IsGlobalUnicast and IsPrivate
// let through.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("fec0::/10"),
}

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// isPublic keeps clients away from the server's own and private networks.
func isPublic(ip netip.Addr) bool {
	ip = ip.Unmap()
	if nat64.Contains(ip) {
		raw := ip.As16()
		ip = netip.AddrFrom4([4]byte(raw[12:]))
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	return !slices.ContainsFunc(nonPublic, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// normalize spells a host:port the way request does, so that the two compare equal.
func normalize(destination string) (string, error) {
	wire, err := encode(destination)
	if err != nil {
		return "", err
	}
	normal, _, err := request(bytes.NewReader(wire))
	return strings.ToLower(normal), err
}

func dialDestination(ctx context.Context, destination string, allowed map[string]bool) (net.Conn, byte) {
	host, port, _ := net.SplitHostPort(destination)
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, socksHostUnreachable
	}
	code := socksNotAllowed
	dialer := net.Dialer{Timeout: 4 * time.Second}
	isAllowed := allowed[strings.ToLower(destination)]
	for _, ip := range addresses {
		ip = ip.Unmap()
		if !isAllowed && !isPublic(ip) {
			continue
		}
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, socksOK
		}
		code = socksHostUnreachable
	}
	return nil, code
}

// dialWithRetry repeats dials that time out, since a lossy path can lose a whole
// handshake. Nothing was opened on the server yet, so repeating is safe.
func dialWithRetry(root context.Context, cfg carrierSettings, peer *endpoint) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(root, handshakeTimeout)
	defer cancel()
	for {
		c, err := dialCarrier(ctx, cfg, peer)
		if err == nil || ctx.Err() != nil || !isTimeout(err) {
			return c, err
		}
	}
}

// openRemote asks the server to connect to destination. On failure it returns the
// SOCKS5 reply code.
func openRemote(root context.Context, peer *endpoint, cfg carrierSettings, destination string, id sessionID) (net.Conn, byte) {
	wire, err := encode(destination)
	if err != nil {
		return nil, socksAddressUnsupported
	}
	c, err := dialWithRetry(root, cfg, peer)
	if err != nil {
		if root.Err() == nil {
			dialLog.printf("cannot reach the server at %s: %v", peer, err)
		}
		return nil, socksHostUnreachable
	}
	_ = c.SetDeadline(time.Now().Add(openTimeout))
	if _, err := c.Write(append(sessionHeader(openSession, id, 0), wire...)); err != nil {
		c.Close()
		return nil, socksHostUnreachable
	}
	b, err := read(c, 10)
	if err != nil || b[0] != 5 || b[3] != 1 {
		_ = writeAbort(c) // the server may have connected already
		c.Close()
		return nil, socksHostUnreachable
	}
	if b[1] != socksOK {
		c.Close()
		return nil, b[1]
	}
	_ = c.SetDeadline(time.Time{})
	return c, socksOK
}

// serveLocal handles one application connection on the client. An empty fixed
// target means that the application speaks SOCKS5.
func serveLocal(root context.Context, c net.Conn, peer *endpoint, cfg carrierSettings, fixed string) {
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
	target, code := openRemote(root, peer, cfg, destination, id)
	// Opening the tunnel can use up the first deadline.
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	if fixed == "" {
		if err := reply(c, code); err != nil {
			if target != nil {
				_ = writeAbort(target)
				target.Close()
			}
			return
		}
	}
	if target == nil {
		if fixed != "" {
			resetConn(c)
		}
		return
	}
	_ = c.SetDeadline(time.Time{})
	runClientSession(root, target, peer, cfg, id, newSession(c))
}

type listener struct {
	net.Listener
	// handle serves one connection. It may call release early, once the
	// connection no longer needs its slot.
	handle func(c net.Conn, release func())
}

// accept retries errors that pass, such as running out of file descriptors.
func accept(root context.Context, l net.Listener) (net.Conn, error) {
	delay := 5 * time.Millisecond
	for {
		c, err := l.Accept()
		if err == nil {
			return c, nil
		}
		temporary := slices.ContainsFunc([]error{
			syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM, syscall.ECONNABORTED,
		}, func(target error) bool { return errors.Is(err, target) })
		if !temporary || root.Err() != nil {
			return nil, err
		}
		acceptLog.printf("accept: %v; retrying", err)
		wait(root, delay)
		delay = min(2*delay, time.Second)
	}
}

// serve runs l until it fails. active tracks the connections it starts.
func serve(root context.Context, l listener, limit chan struct{}, active *sync.WaitGroup) error {
	for {
		c, err := accept(root, l)
		if err != nil {
			return err
		}
		select {
		case limit <- struct{}{}:
			release := sync.OnceFunc(func() { <-limit })
			active.Go(func() {
				defer release()
				defer c.Close()
				l.handle(c, release)
			})
		default:
			limitLog.printf("too many connections at %s; refusing new ones", l.Addr())
			c.Close()
		}
	}
}

func (o options) loadSettings() (carrierSettings, error) {
	cfg, err := o.tlsConfig()
	if err != nil {
		return carrierSettings{}, err
	}
	settings := carrierSettings{tls: cfg}
	if o.kcpParity > 0 {
		settings.fecData, settings.fecParity = fecDataPackets, o.kcpParity
	}
	key, err := os.ReadFile(o.kcpKey)
	if err != nil {
		return carrierSettings{}, fmt.Errorf("kcp.key_file: %w", err)
	}
	if len(key) != 32 {
		return carrierSettings{}, errors.New("kcp.key_file must contain exactly 32 raw bytes")
	}
	settings.padding, err = newPacketPadding(key, o.mode == "server")
	if err != nil {
		return carrierSettings{}, err
	}

	return settings, nil
}

// checkCertificate reports whether this peer's certificate is valid at now, and
// warns when that ends soon.
func checkCertificate(cert *x509.Certificate, now time.Time) error {
	const layout = "2006-01-02 15:04 MST"
	switch {
	case now.Before(cert.NotBefore):
		return fmt.Errorf("tls.cert_file is not valid before %s; check the system clock", cert.NotBefore.Format(layout))
	case now.After(cert.NotAfter):
		return fmt.Errorf("tls.cert_file expired on %s", cert.NotAfter.Format(layout))
	case now.Add(30 * 24 * time.Hour).After(cert.NotAfter):
		log.Printf("tls.cert_file expires on %s", cert.NotAfter.Format(layout))
	}
	return nil
}

// run serves until root ends or a listener fails. It then gives open sessions a
// moment to tell the other side that they are over.
func run(root context.Context, o options, settings carrierSettings) error {
	root, cancel := context.WithCancel(root)
	defer cancel()
	var active sync.WaitGroup
	results := make(chan error, maxPorts+len(o.reverseBinds)+len(o.bindings))
	start := func(stop func(), loop func() error) func() {
		context.AfterFunc(root, stop)
		return func() { active.Go(func() { results <- loop() }) }
	}

	// Nothing starts before every listener is open, so a taken port fails cleanly.
	var starts []func()
	if o.mode == "server" {
		registry := &sessions{
			streams: make(map[sessionID]*serverSession), limit: o.limit,
			reverse: make(map[string]*reverseListener),
		}
		for _, binding := range o.reverseBinds {
			l, err := net.Listen("tcp", binding.Listen)
			if err != nil {
				return fmt.Errorf("reverse forward %s: %w", binding.Name, err)
			}
			defer l.Close()
			reverse := &reverseListener{connections: make(chan reverseCaller), offers: make(chan struct{}, o.limit), fingerprint: binding.Fingerprint}
			registry.reverse[binding.Name] = reverse
			log.Printf("reverse listener %s at %s", binding.Name, l.Addr())
			starts = append(starts, start(func() { _ = l.Close() }, func() error { return reverse.accept(root, l, &active) }))
		}
		allowed := make(map[string]bool)
		for _, target := range o.allowed {
			allowed[target] = true
		}
		// Authenticated carriers are counted by the registry instead.
		handshakes := make(chan struct{}, o.limit+spareHandshakes)
		handle := func(c net.Conn, release func()) { registry.serveCarrier(root, c, release, allowed) }
		host, first, last, err := splitPorts(o.kcpListen)
		if err != nil {
			return err
		}
		for port := first; port <= last; port++ {
			udp, err := net.ListenPacket("udp", joinPorts(host, port, port))
			if err != nil {
				return err
			}
			defer udp.Close()
			if socket, ok := udp.(*net.UDPConn); ok {
				_ = socket.SetReadBuffer(socketBuffer)
			}
			l, err := kcp.ServeConn(nil, settings.fecData, settings.fecParity, paddedPackets{PacketConn: udp, padding: settings.padding})
			if err != nil {
				return err
			}
			defer l.Close()
			log.Printf("KCP/UDP listener at %s", l.Addr())
			// Closing the KCP listener would cut the sessions off before they can tell
			// their clients, so only stop accepting.
			starts = append(starts, start(func() { _ = l.SetDeadline(time.Now()) }, func() error {
				return serve(root, listener{kcpListener{l, settings.tls}, handle}, handshakes, &active)
			}))
		}
	} else {
		peer, err := newEndpoint(o.peer)
		if err != nil {
			return err
		}
		limit := make(chan struct{}, o.limit)
		for _, forward := range o.bindings {
			l, err := net.Listen("tcp", forward.Listen)
			if err != nil {
				return err
			}
			defer l.Close()
			handle := func(c net.Conn, _ func()) { serveLocal(root, c, peer, settings, forward.Target) }
			log.Printf("local listener at %s", l.Addr())
			starts = append(starts, start(func() { _ = l.Close() }, func() error {
				return serve(root, listener{l, handle}, limit, &active)
			}))
		}
		for _, target := range o.reverseTargets {
			// All names together keep at most a sixteenth of the slots as spares.
			for i := range max(1, min(idleRegistrations, o.limit/16/len(o.reverseTargets))) {
				starts = append(starts, func() {
					active.Go(func() { serveReverseClient(root, settings, peer, target, i > 0, limit, &active) })
				})
			}
		}
	}
	for _, begin := range starts {
		begin()
	}

	var err error
	select {
	case err = <-results:
	case <-root.Done():
		err = root.Err()
	}
	cancel()
	finished := make(chan struct{})
	go func() {
		active.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(shutdownTimeout):
	}
	time.Sleep(flushDelay)
	return err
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
	certErr := checkCertificate(settings.tls.Certificates[0].Leaf, time.Now())
	if *check {
		if certErr != nil {
			log.Fatal(certErr)
		}
		fmt.Println("Configuration and credential files are valid")
		return
	}
	if certErr != nil {
		log.Printf("warning: %v", certErr) // the clock may still be corrected
	}
	root, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(root, o, settings); err != nil && root.Err() == nil {
		log.Fatal(err)
	}
}
