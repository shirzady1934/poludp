// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestIsPublic(t *testing.T) {
	for address, want := range map[string]bool{
		"1.1.1.1": true, "2606:4700:4700::1111": true, "::ffff:1.1.1.1": true, "64:ff9b::101:101": true,
		"127.0.0.1": false, "::1": false, "::ffff:127.0.0.1": false, "64:ff9b::7f00:1": false,
		"10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false, "64:ff9b::a00:1": false,
		"100.64.0.1": false, "169.254.169.254": false, "fe80::1": false, "fd00::1": false,
		"0.0.0.0": false, "0.1.2.3": false, "::": false, "224.0.0.1": false, "255.255.255.255": false,
		"240.0.0.1": false, "198.18.0.1": false, "192.0.0.1": false, "fec0::1": false,
	} {
		if got := isPublic(netip.MustParseAddr(address)); got != want {
			t.Errorf("isPublic(%s) = %v, want %v", address, got, want)
		}
	}
}

func TestNormalize(t *testing.T) {
	for destination, want := range map[string]string{
		"127.0.0.1:8080":                "127.0.0.1:8080",
		"127.0.0.1:08080":               "127.0.0.1:8080",
		"[0:0:0:0:0:0:0:1]:80":          "[::1]:80",
		"[::ffff:10.0.0.1]:80":          "10.0.0.1:80",
		"Example.COM:443":               "example.com:443",
		"example.com:0":                 "",
		":80":                           "",
		"[fe80::1%eth0]:80":             "",
		strings.Repeat("a", 256) + ":1": "",
	} {
		got, err := normalize(destination)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("normalize(%q) = %q, %v; want %q", destination, got, err, want)
		}
	}
}

func TestCheckCertificate(t *testing.T) {
	now := time.Now()
	cert := &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	if err := checkCertificate(cert, now); err != nil {
		t.Fatal(err)
	}
	if checkCertificate(cert, now.Add(-2*time.Hour)) == nil || checkCertificate(cert, now.Add(2*time.Hour)) == nil {
		t.Fatal("a certificate outside its dates was accepted")
	}
}

// flakyListener fails a few times before it accepts.
type flakyListener struct {
	net.Listener
	failures int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.failures > 0 {
		l.failures--
		return nil, &net.OpError{Op: "accept", Err: syscall.EMFILE}
	}
	return nil, net.ErrClosed
}

func TestAcceptRetriesTemporaryErrors(t *testing.T) {
	l := &flakyListener{failures: 3}
	if _, err := accept(context.Background(), l); !errors.Is(err, net.ErrClosed) || l.failures != 0 {
		t.Fatalf("got %v with %d failures left", err, l.failures)
	}
}

// testSettings creates credentials for both peers.
func testSettings(t *testing.T) (server, client carrierSettings) {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	caKey := newKey()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	pool := x509.NewCertPool()
	issue := func(template, parent *x509.Certificate, key *ecdsa.PrivateKey) tls.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	}
	pool.AddCert(issue(ca, ca, caKey).Leaf)
	settings := func(serial int64, usage x509.ExtKeyUsage, server bool) carrierSettings {
		cert := issue(&x509.Certificate{
			SerialNumber: big.NewInt(serial), DNSNames: []string{"relay.test"},
			NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}, ca, newKey())
		padding, err := newPacketPadding(make([]byte, 32), server)
		if err != nil {
			t.Fatal(err)
		}
		return carrierSettings{fecData: fecDataPackets, fecParity: 1, padding: padding, tls: &tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, RootCAs: pool, ServerName: "relay.test",
		}}
	}
	return settings(2, x509.ExtKeyUsageServerAuth, true), settings(3, x509.ExtKeyUsageClientAuth, false)
}

func freePort(t *testing.T, network string) string {
	t.Helper()
	if network == "udp" {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().String()
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// startPeers runs a server and a client with the given limit. Connections to
// forward reach target, and connections to reverse reach it from the client side.
func startPeers(t *testing.T, limit int, target string) (forward, reverse string) {
	t.Helper()
	serverSettings, clientSettings := testSettings(t)
	udp := freePort(t, "udp")
	forward, reverse = freePort(t, "tcp"), freePort(t, "tcp")
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	start := func(o options, s carrierSettings) {
		running.Go(func() {
			if err := run(ctx, o, s); !errors.Is(err, context.Canceled) {
				t.Errorf("%s: %v", o.mode, err)
			}
		})
	}
	start(options{mode: "server", limit: limit, kcpListen: udp, allowed: []string{target},
		reverseBinds: []reverseBind{{Name: "test", Listen: reverse}}}, serverSettings)
	start(options{mode: "client", limit: limit, peer: udp, bindings: []binding{{Listen: forward, Target: target}},
		reverseTargets: []reverseTarget{{Name: "test", Target: target}}}, clientSettings)
	t.Cleanup(func() { cancel(); running.Wait() })
	return forward, reverse
}

// startTarget runs handle for every connection to the returned address.
func startTarget(t *testing.T, handle func(*net.TCPConn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c.(*net.TCPConn)) }()
		}
	}()
	return l.Addr().String()
}

func echo(c *net.TCPConn) {
	_, _ = io.Copy(c, c)
	_ = c.CloseWrite()
}

func exchange(address string, data []byte) error {
	c, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	go func() { _, _ = c.Write(data); _ = c.(*net.TCPConn).CloseWrite() }()
	got, err := io.ReadAll(c)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, data) {
		return fmt.Errorf("got %d of %d bytes", len(got), len(data))
	}
	return nil
}

func eventually(t *testing.T, what string, try func() error) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		err := try()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %v", what, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Aborted connections must give their slots back at once, not after retention.
func TestAbortedConnectionsFreeTheirSlots(t *testing.T) {
	const limit = 4
	forward, _ := startPeers(t, limit, startTarget(t, echo))
	eventually(t, "first connection", func() error { return exchange(forward, []byte("hello")) })
	for round := range 5 {
		// The idle reverse registration takes one of the slots.
		for range limit - 1 {
			eventually(t, fmt.Sprintf("round %d", round), func() error {
				c, err := net.Dial("tcp", forward)
				if err != nil {
					return err
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := c.Write([]byte("x")); err != nil {
					return err
				}
				if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
					return err
				}
				return c.(*net.TCPConn).SetLinger(0)
			})
		}
	}
	started := time.Now()
	eventually(t, "connection after the aborts", func() error { return exchange(forward, []byte("hello")) })
	if waited := time.Since(started); waited > 10*time.Second {
		t.Fatalf("slots took %v to come back", waited)
	}
}

func TestManyConnections(t *testing.T) {
	idle := runtime.NumGoroutine()
	forward, reverse := startPeers(t, 128, startTarget(t, echo))
	eventually(t, "forward", func() error { return exchange(forward, []byte("hello")) })
	eventually(t, "reverse", func() error { return exchange(reverse, []byte("hello")) })
	// More callers at once than idle registrations.
	var burst sync.WaitGroup
	for i := range 40 {
		burst.Go(func() {
			if err := exchange(reverse, []byte("hello")); err != nil {
				t.Errorf("reverse caller %d: %v", i, err)
			}
		})
	}
	burst.Wait()
	data := pattern(100_000)
	round := func(connections int) {
		var wg sync.WaitGroup
		for i := range connections {
			wg.Go(func() {
				if err := exchange(forward, data[:len(data)-i]); err != nil {
					t.Errorf("connection %d: %v", i, err)
				}
			})
		}
		wg.Wait()
	}
	round(50)
	for range 4 {
		round(50)
	}
	// An idle pair of peers needs fewer than 60 goroutines. Sessions whose last
	// packets were lost need a reconnect before they end, so this can take a while.
	eventually(t, "goroutines after 250 connections", func() error {
		if now := runtime.NumGoroutine(); now > idle+60 {
			return fmt.Errorf("%d are still running, %d before the test", now, idle)
		}
		return nil
	})
}

// udpHop relays datagrams to target and can be told to drop them.
type udpHop struct {
	net.PacketConn
	mu    sync.Mutex
	drop  map[string]bool // client addresses, or "*"
	flows map[string]net.Conn
	// captured holds the first datagrams sent to target.
	captured [][]byte
}

func startHop(t *testing.T, listen, target string) *udpHop {
	t.Helper()
	c, err := net.ListenPacket("udp", listen)
	if err != nil {
		t.Fatal(err)
	}
	h := &udpHop{PacketConn: c, drop: make(map[string]bool), flows: make(map[string]net.Conn)}
	t.Cleanup(func() { c.Close() })
	dropped := func(client net.Addr) bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.drop["*"] || h.drop[client.String()]
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, client, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			if dropped(client) {
				continue
			}
			h.mu.Lock()
			if len(h.captured) < 400 {
				h.captured = append(h.captured, bytes.Clone(buf[:n]))
			}
			up := h.flows[client.String()]
			if up == nil {
				up, err = net.Dial("udp", target)
				if err != nil {
					h.mu.Unlock()
					return
				}
				h.flows[client.String()] = up
				go func() {
					defer up.Close()
					back := make([]byte, 2048)
					for {
						_ = up.SetReadDeadline(time.Now().Add(30 * time.Second))
						n, err := up.Read(back)
						if err != nil {
							return
						}
						if !dropped(client) {
							_, _ = c.WriteTo(back[:n], client)
						}
					}
				}()
			}
			h.mu.Unlock()
			_, _ = up.Write(buf[:n])
		}
	}()
	return h
}

// blockFlows drops every flow seen so far. New ones still pass.
func (h *udpHop) blockFlows() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for client := range h.flows {
		h.drop[client] = true
	}
}

// A firewall that blackholes a flow or a port must not end the connection.
func TestMovesOffBlockedFlowsAndPorts(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for clientTimeout")
	}
	t.Parallel()
	serverSettings, clientSettings := testSettings(t)
	target := startTarget(t, echo)
	server := freePort(t, "udp")

	// Two neighbouring ports in front of the server.
	var hops []*udpHop
	var ports string
	for base := 42000; hops == nil; base += 2 {
		if base > 43000 {
			t.Fatal("no two free ports")
		}
		a, errA := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", base))
		b, errB := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", base+1))
		if errA == nil {
			a.Close()
		}
		if errB == nil {
			b.Close()
		}
		if errA == nil && errB == nil {
			ports = fmt.Sprintf("127.0.0.1:%d-%d", base, base+1)
			hops = []*udpHop{
				startHop(t, fmt.Sprintf("127.0.0.1:%d", base), server),
				startHop(t, fmt.Sprintf("127.0.0.1:%d", base+1), server),
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	defer func() { cancel(); running.Wait() }()
	local := freePort(t, "tcp")
	running.Go(func() {
		_ = run(ctx, options{mode: "server", limit: 8, kcpListen: server, allowed: []string{target}}, serverSettings)
	})
	running.Go(func() {
		_ = run(ctx, options{mode: "client", limit: 8, peer: ports, bindings: []binding{{Listen: local, Target: target}}}, clientSettings)
	})
	eventually(t, "tunnel", func() error { return exchange(local, []byte("hello")) })

	c, err := net.Dial("tcp", local)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ping := func(limit time.Duration) time.Duration {
		t.Helper()
		started := time.Now()
		_ = c.SetDeadline(started.Add(limit))
		if _, err := c.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, make([]byte, 4)); err != nil {
			t.Fatalf("after %v: %v", time.Since(started), err)
		}
		return time.Since(started)
	}
	ping(10 * time.Second)
	for _, hop := range hops {
		hop.blockFlows()
	}
	t.Logf("recovered from a blocked flow in %v", ping(20*time.Second))

	// One of these is the port in use.
	for i, hop := range hops {
		block := func(drop bool) {
			hop.mu.Lock()
			defer hop.mu.Unlock()
			hop.drop["*"] = drop
		}
		block(true)
		t.Logf("recovered with port %d blocked in %v", i, ping(30*time.Second))
		block(false)
	}
}

// Callers that find no client wait side by side, not one after another.
func TestReverseCallersWaitTogether(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for reverseOfferTimeout")
	}
	t.Parallel()
	settings, _ := testSettings(t)
	listen := freePort(t, "tcp")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, options{mode: "server", limit: 8, kcpListen: freePort(t, "udp"),
			reverseBinds: []reverseBind{{Name: "test", Listen: listen}}}, settings)
	}()
	defer func() { cancel(); <-done }()
	eventually(t, "listener", func() error {
		c, err := net.Dial("tcp", listen)
		if err == nil {
			c.Close()
		}
		return err
	})
	started := time.Now()
	var callers sync.WaitGroup
	for range 10 {
		callers.Go(func() {
			if err := exchange(listen, []byte("hello")); !errors.Is(err, syscall.ECONNRESET) {
				t.Errorf("got %v, want a reset", err)
			}
		})
	}
	callers.Wait()
	if waited := time.Since(started); waited > reverseOfferTimeout+3*time.Second {
		t.Fatalf("the last caller waited %v", waited)
	}
}
