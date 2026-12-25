// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestEndpointTriesEveryPort(t *testing.T) {
	e, err := newEndpoint("127.0.0.1:8444-8447")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]bool{}
	for range 200 {
		port := e.port
		address := &net.UDPAddr{Port: port}
		if port < 8444 || port > 8447 {
			t.Fatalf("port %d is outside the range", port)
		}
		seen[port] = true
		e.failed(address)
		if e.port == port {
			t.Fatal("kept a port that failed")
		}
	}
	if len(seen) != 4 {
		t.Fatalf("tried %d of 4 ports", len(seen))
	}
}

// refreshed waits for the lookup that failed starts.
func refreshed(t *testing.T, e *endpoint) {
	t.Helper()
	eventually(t, "DNS refresh", func() error {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.refreshing {
			return errors.New("still running")
		}
		return nil
	})
}

// Blocked DNS must not cost the client an address that worked, or any time.
func TestEndpointSurvivesBlockedDNS(t *testing.T) {
	e, err := newEndpoint("relay.example.net:8444")
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	e.lookup = func(context.Context, string) (netip.Addr, error) {
		<-release
		return netip.Addr{}, errors.New("blocked")
	}
	server := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 8444}
	e.worked(server)
	for range 3 {
		started := time.Now()
		address, err := e.pick(context.Background())
		if err != nil || !address.IP.Equal(server.IP) {
			t.Fatalf("got %v, %v", address, err)
		}
		if waited := time.Since(started); waited > 100*time.Millisecond {
			t.Fatalf("waited %v for DNS", waited)
		}
		e.failed(address)
	}
	close(release)
	refreshed(t, e)
}

// Forged answers may be tried, but the address that worked must get its turn.
func TestEndpointSurvivesForgedDNS(t *testing.T) {
	e, err := newEndpoint("relay.example.net:8444")
	if err != nil {
		t.Fatal(err)
	}
	server := netip.MustParseAddr("192.0.2.1")
	e.worked(net.UDPAddrFromAddrPort(netip.AddrPortFrom(server, 8444)))
	lies := byte(0)
	e.lookup = func(context.Context, string) (netip.Addr, error) {
		lies++ // only one lookup runs at a time
		return netip.AddrFrom4([4]byte{198, 51, 100, lies}), nil
	}
	for i := range 6 {
		address, err := e.pick(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if isServer := address.AddrPort().Addr().Unmap() == server; isServer != (i%2 == 0) {
			t.Fatalf("try %d used %v", i, address)
		}
		e.failed(address)
		refreshed(t, e)
	}
}
