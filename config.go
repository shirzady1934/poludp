// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/goccy/go-yaml"
)

type config struct {
	Mode  string `yaml:"mode"`
	Limit int    `yaml:"connection_limit"`
	TLS   struct {
		CAFile     string `yaml:"ca_file"`
		CertFile   string `yaml:"cert_file"`
		KeyFile    string `yaml:"key_file"`
		ServerName string `yaml:"server_name"`
	} `yaml:"tls"`
	KCP struct {
		KeyFile       string `yaml:"key_file"`
		Padding       *bool  `yaml:"padding"`
		RepairPackets int    `yaml:"repair_packets"`
	} `yaml:"kcp"`
	Server *serverConfig `yaml:"server"`
	Client *clientConfig `yaml:"client"`
}

type serverConfig struct {
	KCPListen       string        `yaml:"kcp_listen"`
	AllowPrivate    []string      `yaml:"allow_private"`
	ReverseForwards []reverseBind `yaml:"reverse_forwards"`
}

type clientConfig struct {
	SOCKSListen     string          `yaml:"socks_listen"`
	Peer            string          `yaml:"peer"`
	Peers           []string        `yaml:"peers"`
	Forwards        []binding       `yaml:"forwards"`
	ReverseForwards []reverseTarget `yaml:"reverse_forwards"`
}

type binding struct {
	Listen string `yaml:"listen"`
	Target string `yaml:"target"`
}

type reverseBind struct {
	Name        string `yaml:"name"`
	Listen      string `yaml:"listen"`
	AllowPublic bool   `yaml:"allow_public"`
	Fingerprint string `yaml:"client_cert_sha256"`
}

type reverseTarget struct {
	Name   string `yaml:"name"`
	Target string `yaml:"target"`
}

type options struct {
	mode, kcpListen, serverName, peer string
	cert, key, ca, kcpKey             string
	allowed                           []string
	bindings                          []binding
	reverseBinds                      []reverseBind
	reverseTargets                    []reverseTarget
	limit, kcpParity                  int
}

func loadConfig(path string) (options, error) {
	file, err := os.Open(path)
	if err != nil {
		return options{}, err
	}
	defer file.Close()

	c := config{Limit: 128}
	c.KCP.RepairPackets = 1
	decoder := yaml.NewDecoder(file, yaml.Strict())
	if err := decoder.Decode(&c); err != nil {
		return options{}, fmt.Errorf("%s: %w", path, err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return options{}, fmt.Errorf("%s: expected exactly one YAML document", path)
	}
	out, err := c.options(filepath.Dir(path))
	if err != nil {
		return options{}, fmt.Errorf("%s: %w", path, err)
	}
	return out, nil
}

func (c config) options(base string) (options, error) {
	relative := func(path string) string {
		if path == "" || filepath.IsAbs(path) {
			return path
		}
		return filepath.Join(base, path)
	}
	o := options{
		mode: c.Mode, limit: c.Limit,
		ca: relative(c.TLS.CAFile), cert: relative(c.TLS.CertFile), key: relative(c.TLS.KeyFile),
		serverName: c.TLS.ServerName, kcpKey: relative(c.KCP.KeyFile),
		kcpParity: c.KCP.RepairPackets,
	}
	if o.limit < 1 {
		return o, errors.New("connection_limit must be positive")
	}
	if o.kcpParity < 0 || o.kcpParity > 3 {
		return o, errors.New("kcp.repair_packets must be between 0 and 3")
	}
	if o.ca == "" || o.cert == "" || o.key == "" {
		return o, errors.New("tls.ca_file, tls.cert_file and tls.key_file are required")
	}
	switch o.mode {
	case "server":
		if c.Server == nil || c.Client != nil {
			return o, errors.New("mode server requires a server section and no client section")
		}
		o.kcpListen = c.Server.KCPListen
		if _, _, _, err := splitPorts(o.kcpListen); err != nil {
			return o, fmt.Errorf("server.kcp_listen: %w", err)
		}
		for _, target := range c.Server.AllowPrivate {
			normal, err := normalize(target)
			if err != nil {
				return o, fmt.Errorf("server.allow_private %q: %w", target, err)
			}
			o.allowed = append(o.allowed, normal)
		}
		seen, listeners := map[string]bool{}, map[string]bool{}
		for _, forward := range c.Server.ReverseForwards {
			if err := validateReverseName(seen, forward.Name); err != nil {
				return o, fmt.Errorf("server.reverse_forwards: %w", err)
			}
			host, err := splitAddress(forward.Listen, true)
			ip := net.ParseIP(host)
			if err != nil || ip == nil || (!ip.IsLoopback() && !forward.AllowPublic) {
				return o, fmt.Errorf("reverse listener %q requires an explicit IP and port; non-loopback binds require allow_public: true", forward.Listen)
			}
			if listeners[forward.Listen] {
				return o, fmt.Errorf("duplicate reverse listener %q", forward.Listen)
			}
			listeners[forward.Listen] = true
			if forward.Fingerprint != "" {
				digest, err := hex.DecodeString(strings.ReplaceAll(forward.Fingerprint, ":", ""))
				if err != nil || len(digest) != 32 {
					return o, fmt.Errorf("reverse forward %q client_cert_sha256 must be 64 hexadecimal characters", forward.Name)
				}
				forward.Fingerprint = hex.EncodeToString(digest)
			}
			o.reverseBinds = append(o.reverseBinds, forward)
		}
	case "client":
		if c.Client == nil || c.Server != nil {
			return o, errors.New("mode client requires a client section and no server section")
		}
		peer := c.Client.Peer
		if len(c.Client.Peers) > 0 {
			if peer != "" || len(c.Client.Peers) != 1 {
				return o, errors.New("use exactly one KCP endpoint in client.peer")
			}
			peer = c.Client.Peers[0]
		}
		if o.serverName == "" {
			return o, errors.New("tls.server_name is required on the client")
		}
		address, err := parsePeer(peer)
		if err != nil {
			return o, fmt.Errorf("client.peer: %w", err)
		}
		o.peer = address
		names := map[string]bool{}
		for _, forward := range c.Client.ReverseForwards {
			if err := validateReverseName(names, forward.Name); err != nil {
				return o, fmt.Errorf("client.reverse_forwards: %w", err)
			}
			if _, err := splitAddress(forward.Target, false); err != nil {
				return o, fmt.Errorf("reverse target %q: %w", forward.Target, err)
			}
			o.reverseTargets = append(o.reverseTargets, forward)
		}
		if c.Client.SOCKSListen != "" {
			o.bindings = append(o.bindings, binding{Listen: c.Client.SOCKSListen})
		}
		for _, forward := range c.Client.Forwards {
			if _, err := encode(forward.Target); err != nil {
				return o, fmt.Errorf("client.forwards target %q: %w", forward.Target, err)
			}
			o.bindings = append(o.bindings, forward)
		}
		if len(o.bindings) == 0 && len(o.reverseTargets) == 0 {
			o.bindings = append(o.bindings, binding{Listen: "127.0.0.1:1080"})
		}
		seen := make(map[string]bool)
		for _, b := range o.bindings {
			host, err := splitAddress(b.Listen, true)
			ip := net.ParseIP(host)
			if err != nil || !ip.IsLoopback() {
				return o, fmt.Errorf("client listener %q must be an explicit loopback IP and port", b.Listen)
			}
			if seen[b.Listen] {
				return o, fmt.Errorf("duplicate client listener %q", b.Listen)
			}
			seen[b.Listen] = true
		}
	default:
		return o, errors.New("mode must be client or server")
	}
	if o.kcpKey == "" {
		return o, errors.New("kcp.key_file is required")
	}
	if c.KCP.Padding != nil && !*c.KCP.Padding {
		return o, errors.New("kcp.padding cannot be disabled")
	}
	return o, nil
}

func validateReverseName(seen map[string]bool, name string) error {
	if len(name) == 0 || len(name) > maxReverseName || strings.IndexFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	}) >= 0 {
		return fmt.Errorf("name %q must use 1–64 letters, digits, hyphens or underscores", name)
	}
	if seen[name] {
		return fmt.Errorf("duplicate name %q", name)
	}
	seen[name] = true
	return nil
}

func splitAddress(address string, listener bool) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || !listener && (n == 0 || host == "") {
		return "", fmt.Errorf("invalid address %q", address)
	}
	return host, nil
}

// maxPorts bounds the sockets that one server opens.
const maxPorts = 64

// splitPorts splits HOST:PORT or HOST:FIRST-LAST.
func splitPorts(address string) (host string, first, last int, err error) {
	host, ports, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, 0, err
	}
	firstText, lastText, isRange := strings.Cut(ports, "-")
	if !isRange {
		lastText = firstText
	}
	low, lowErr := strconv.ParseUint(firstText, 10, 16)
	high, highErr := strconv.ParseUint(lastText, 10, 16)
	if lowErr != nil || highErr != nil || high < low || isRange && low == 0 || high-low >= maxPorts {
		return "", 0, 0, fmt.Errorf("invalid address %q: expected HOST:PORT or HOST:FIRST-LAST with at most %d ports", address, maxPorts)
	}
	return host, int(low), int(high), nil
}

func joinPorts(host string, first, last int) string {
	ports := strconv.Itoa(first)
	if last != first {
		ports += "-" + strconv.Itoa(last)
	}
	return net.JoinHostPort(host, ports)
}

// parsePeer returns the address in a kcp:// URL. A URL cannot hold a port range, so
// this does not use net/url.
func parsePeer(peer string) (string, error) {
	address, ok := strings.CutPrefix(peer, "kcp://")
	if !ok || strings.ContainsAny(address, "/?#@ ") {
		return "", errors.New("expected a single kcp://HOST:PORT or kcp://HOST:FIRST-LAST endpoint")
	}
	host, first, _, err := splitPorts(address)
	if err != nil {
		return "", err
	}
	if host == "" || first == 0 {
		return "", fmt.Errorf("invalid address %q", address)
	}
	return address, nil
}
