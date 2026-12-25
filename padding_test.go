// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"
)

func TestPaddedDatagrams(t *testing.T) {
	makeSocket := func() *net.UDPConn {
		t.Helper()
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { socket.Close() })
		if err := socket.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return socket
	}

	client, hop, server := makeSocket(), makeSocket(), makeSocket()
	key := make([]byte, 32)
	up, err := newPacketPadding(key, false)
	if err != nil {
		t.Fatal(err)
	}
	down, err := newPacketPadding(key, true)
	if err != nil {
		t.Fatal(err)
	}
	down.guard = nil // the payload below is not a KCP packet
	tx := paddedPackets{client, up}
	rx := paddedPackets{server, down}
	data := bytes.Repeat([]byte{0x42}, paddedMTU)
	var wire [maxPaddedDatagram + 1]byte
	clear := make([]byte, len(data))
	sizes := make(map[int]bool)
	for i := 0; i < 16; i++ {
		if _, err := tx.WriteTo(data, hop.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		n, _, err := hop.ReadFromUDP(wire[:])
		if err != nil || n <= len(data) || n > maxPaddedDatagram {
			t.Fatalf("unexpected wire size or read error: %d %v", n, err)
		}
		sizes[n] = true
		if i == 0 {
			wire[n-1] ^= 1
			if _, err := hop.WriteToUDP(wire[:n], server.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatal(err)
			}
			wire[n-1] ^= 1
			if err := server.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := rx.ReadFrom(clear); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("tampered datagram should have been discarded, got %v", err)
			}
			if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := hop.WriteToUDP(wire[:n], server.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		m, _, err := rx.ReadFrom(clear)
		if err != nil || !bytes.Equal(data, clear[:m]) {
			t.Fatalf("received %d bytes: %v", m, err)
		}
	}
	if len(sizes) < 2 {
		t.Fatal("identical payloads used one wire size")
	}
}

func TestReplayGuard(t *testing.T) {
	now := time.Now()
	client, prober := netip.MustParseAddrPort("192.0.2.1:1"), netip.MustParseAddrPort("192.0.2.2:2")
	nonce := func(i byte) []byte { return bytes.Repeat([]byte{i}, 24) }
	opener := make([]byte, 24)
	opener[4] = 81
	later := bytes.Clone(opener)
	later[12] = 1
	g := &replayGuard{}
	if g.accept(later, nonce(9), now.Unix(), client, now) {
		t.Fatal("a datagram from the middle of a connection opened a flow")
	}
	for name, ok := range map[string]bool{
		"opener":                g.accept(opener, nonce(1), now.Unix(), client, now),
		"retransmitted opener":  g.accept(opener, nonce(2), now.Unix(), client, now),
		"opener without a time": g.accept(opener, nonce(3), 0, client, now),
		"later datagram":        g.accept(later, nonce(4), now.Unix(), client, now),
	} {
		if !ok {
			t.Errorf("dropped: %s", name)
		}
	}
	// The age limit and the remembered nonces must leave no gap between them.
	for age := time.Duration(0); age < 6*replayWindow; age += 10 * time.Minute {
		at := now.Add(age)
		if g.accept(opener, nonce(1), now.Unix(), prober, at) || g.accept(later, nonce(4), now.Unix(), prober, at) {
			t.Fatalf("a replay was accepted after %v", age)
		}
		if !g.accept(later, nonce(5), at.Unix(), client, at) {
			t.Fatalf("a long connection was cut after %v", age)
		}
	}
	if g := (&replayGuard{}); g.accept(opener, nonce(1), now.Unix(), prober, now.Add(replayWindow+time.Minute)) {
		t.Fatal("a restart made an old datagram acceptable")
	}
}

// Captures a whole connection and sends every datagram again from new addresses.
func TestServerDoesNotAnswerReplays(t *testing.T) {
	serverSettings, clientSettings := testSettings(t)
	target := startTarget(t, echo)
	server, front, local := freePort(t, "udp"), freePort(t, "udp"), freePort(t, "tcp")
	hop := startHop(t, front, server)
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	defer func() { cancel(); running.Wait() }()
	running.Go(func() {
		_ = run(ctx, options{mode: "server", limit: 8, kcpListen: server, allowed: []string{target}}, serverSettings)
	})
	running.Go(func() {
		_ = run(ctx, options{mode: "client", limit: 8, peer: front, bindings: []binding{{Listen: local, Target: target}}}, clientSettings)
	})
	eventually(t, "tunnel", func() error { return exchange(local, pattern(60_000)) })

	hop.mu.Lock()
	captured := hop.captured
	hop.mu.Unlock()
	if len(captured) < 50 {
		t.Fatalf("captured only %d datagrams", len(captured))
	}
	var probes sync.WaitGroup
	for i, datagram := range captured {
		probes.Go(func() {
			c, err := net.Dial("udp", server)
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			_, _ = c.Write(datagram)
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			if n, err := c.Read(make([]byte, 2048)); err == nil {
				t.Errorf("replayed datagram %d of %d got an answer of %d bytes", i, len(captured), n)
			}
		})
	}
	probes.Wait()
}

func TestDatagramSizesHaveNoGaps(t *testing.T) {
	_, settings := testSettings(t)
	a, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	tx := paddedPackets{a, settings.padding}
	buf := make([]byte, 2048)
	for _, size := range []int{1, 80, 400, 700, paddedMTU} {
		counts := make(map[int]int)
		for range 400 {
			if _, err := tx.WriteTo(make([]byte, size), a.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			n, _, err := a.ReadFromUDP(buf)
			if err != nil {
				t.Fatal(err)
			}
			if n < minPaddedDatagram || n > maxPaddedDatagram {
				t.Fatalf("%d bytes became a datagram of %d", size, n)
			}
			counts[n]++
		}
		if len(counts) < 60 {
			t.Fatalf("%d bytes gave only %d sizes", size, len(counts))
		}
	}
}
