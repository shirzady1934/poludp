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
	"net"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	paddedMTU         = 1000
	maxPaddedDatagram = 1200
	minPaddedDatagram = 256
)

type packetPadding struct {
	tx, rx cipher.AEAD
}

func newPacketPadding(key []byte, server bool) (*packetPadding, error) {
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
		return &packetPadding{tx: down, rx: up}, nil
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
	if _, err := rand.Read(packet[:nonceSize+1]); err != nil {
		return 0, err
	}
	// The size-selection byte is overwritten by ciphertext and never sent.
	variation := int(packet[nonceSize] & 63)
	overhead := nonceSize + p.padding.tx.Overhead()
	minimum := 2 + len(data) + overhead
	bucket := minPaddedDatagram
	for bucket < minimum && bucket < 1024 {
		bucket += 256
	}
	if bucket < minimum {
		bucket = maxPaddedDatagram - 63
	}
	size := bucket + variation
	binary.BigEndian.PutUint16(plain[:2], uint16(len(data)))
	copy(plain[2:], data)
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
	for {
		n, addr, err := p.PacketConn.ReadFrom(packet[:])
		if err != nil {
			return 0, nil, err
		}
		if n < minPaddedDatagram || n > maxPaddedDatagram {
			continue
		}
		clear, err := p.padding.rx.Open(plain[:0], packet[:nonceSize], packet[nonceSize:n], nil)
		if err != nil || len(clear) < 2 {
			continue
		}
		size := int(binary.BigEndian.Uint16(clear[:2]))
		if size == 0 || size > paddedMTU || size > len(clear)-2 {
			continue
		}
		if size > len(dst) {
			return 0, addr, io.ErrShortBuffer
		}
		return copy(dst, clear[2:2+size]), addr, nil
	}
}
