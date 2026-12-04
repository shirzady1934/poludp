// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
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
		Padding       bool   `yaml:"padding"`
		RepairPackets int    `yaml:"repair_packets"`
	} `yaml:"kcp"`
	Server    *serverConfig `yaml:"server"`
	Client    *clientConfig `yaml:"client"`
	WebSocket struct {
		TokenFile string `yaml:"token_file"`
		Domain    string `yaml:"domain"`
		CertCache string `yaml:"certificate_cache"`
		OmitSNI   bool   `yaml:"omit_sni"`
	} `yaml:"websocket"`
}

type serverConfig struct {
	KCPListen    string   `yaml:"kcp_listen"`
	TLSListen    string   `yaml:"tls_listen"`
	QUICListen   string   `yaml:"quic_listen"`
	HTTPSListen  string   `yaml:"https_listen"`
	AllowPrivate []string `yaml:"allow_private"`
}

type clientConfig struct {
	SOCKSListen string    `yaml:"socks_listen"`
	Peers       []string  `yaml:"peers"`
	Forwards    []binding `yaml:"forwards"`
}

type binding struct {
	Listen string `yaml:"listen"`
	Target string `yaml:"target"`
}

type options struct {
	mode, listen, quicListen, kcpListen, serverName string
	webListen, webDomain, webCache, webToken        string
	cert, key, ca, kcpKey                           string
	peers, allowed                                  []string
	bindings                                        []binding
	kcpPad, webNoSNI                                bool
	limit, kcpParity                                int
}

func loadConfig(path string) (options, error) {
	file, err := os.Open(path)
	if err != nil {
		return options{}, err
	}
	defer file.Close()

	c := config{Limit: 32}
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
		kcpPad: c.KCP.Padding, kcpParity: c.KCP.RepairPackets,
		webToken: relative(c.WebSocket.TokenFile), webDomain: c.WebSocket.Domain,
		webCache: relative(c.WebSocket.CertCache), webNoSNI: c.WebSocket.OmitSNI,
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
			return o, errors.New("mode server requires a server section")
		}
		o.listen, o.kcpListen = c.Server.TLSListen, c.Server.KCPListen
		o.quicListen, o.webListen = c.Server.QUICListen, c.Server.HTTPSListen
		if o.listen == "" && o.kcpListen == "" && o.quicListen == "" && o.webListen == "" {
			return o, errors.New("server requires at least one listener")
		}
		for _, field := range []struct{ name, address string }{
			{"tls_listen", o.listen}, {"kcp_listen", o.kcpListen},
			{"quic_listen", o.quicListen}, {"https_listen", o.webListen},
		} {
			if field.address != "" {
				if _, err := splitAddress(field.address, true); err != nil {
					return o, fmt.Errorf("server.%s: %w", field.name, err)
				}
			}
		}
		for _, target := range c.Server.AllowPrivate {
			if _, err := encode(target); err != nil {
				return o, fmt.Errorf("server.allow_private %q: %w", target, err)
			}
		}
		o.allowed = c.Server.AllowPrivate
	case "client":
		if c.Client == nil || c.Server != nil {
			return o, errors.New("mode client requires a client section")
		}
		if o.serverName == "" || len(c.Client.Peers) == 0 {
			return o, errors.New("client.peers and tls.server_name are required")
		}
		for _, peer := range c.Client.Peers {
			if err := validatePeer(peer); err != nil {
				return o, fmt.Errorf("client.peers: %w", err)
			}
		}
		o.peers = c.Client.Peers
		if c.Client.SOCKSListen != "" {
			o.bindings = append(o.bindings, binding{Listen: c.Client.SOCKSListen})
		}
		for _, forward := range c.Client.Forwards {
			if _, err := encode(forward.Target); err != nil {
				return o, fmt.Errorf("client.forwards target %q: %w", forward.Target, err)
			}
			o.bindings = append(o.bindings, forward)
		}
		if len(o.bindings) == 0 {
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
	if (o.kcpListen != "" || hasPeer(o.peers, "kcp://")) && o.kcpKey == "" {
		return o, errors.New("kcp.key_file is required for KCP")
	}
	if (o.webListen != "" || hasPeer(o.peers, "wss://")) && o.webToken == "" {
		return o, errors.New("websocket.token_file is required for WebSocket")
	}
	if o.webListen != "" && (o.webDomain == "" || o.webCache == "") {
		return o, errors.New("websocket.domain and websocket.certificate_cache are required for an HTTPS listener")
	}
	return o, nil
}

func hasPeer(peers []string, prefix string) bool {
	for _, peer := range peers {
		if strings.HasPrefix(peer, prefix) {
			return true
		}
	}
	return false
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

func validatePeer(peer string) error {
	u, err := url.Parse(peer)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("peer must be a URL with a host and without credentials, query or fragment")
	}
	switch u.Scheme {
	case "kcp", "quic", "tls":
		if u.Path != "" {
			return fmt.Errorf("%s peer cannot include a path", u.Scheme)
		}
		_, err = splitAddress(u.Host, false)
		return err
	case "wss":
		if u.Path != websocketPath {
			return fmt.Errorf("wss peer must end in %s", websocketPath)
		}
		if u.Port() != "" {
			_, err = splitAddress(u.Host, false)
			return err
		}
		return nil
	default:
		return fmt.Errorf("unsupported peer scheme %q (use kcp, quic, tls or wss)", u.Scheme)
	}
}
