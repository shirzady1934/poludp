// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"net"
	"os"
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
