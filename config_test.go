// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const clientYAML = `mode: client
tls:
  ca_file: ca.pem
  cert_file: client.pem
  key_file: client.key
  server_name: relay.example.net
kcp:
  key_file: kcp.key
  padding: true
  repair_packets: 1
client:
  peer: "kcp://relay.example.net:8444"
`

func TestLoadClientConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.yaml")
	if err := os.WriteFile(path, []byte(clientYAML), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ca != filepath.Join(dir, "ca.pem") || cfg.kcpKey != filepath.Join(dir, "kcp.key") {
		t.Fatalf("credential paths did not resolve from the YAML directory: %+v", cfg)
	}
	if cfg.limit != 128 || cfg.kcpParity != 1 ||
		len(cfg.bindings) != 1 || cfg.bindings[0].Listen != "127.0.0.1:1080" {
		t.Fatalf("unexpected client settings: %+v", cfg)
	}
}

func TestRejectInvalidConfig(t *testing.T) {
	for name, content := range map[string]string{
		"unknown key":       clientYAML + "  typo: true\n",
		"second document":   clientYAML + "---\nmode: server\n",
		"duplicate key":     clientYAML + "mode: server\n",
		"nonlocal SOCKS":    clientYAML + "  socks_listen: \"0.0.0.0:1080\"\n",
		"multiple peers":    clientYAML + "  peers: [kcp://relay.example.net:8445]\n",
		"alternate carrier": strings.ReplaceAll(clientYAML, "kcp://", "tls://"),
		"padding disabled":  strings.ReplaceAll(clientYAML, "padding: true", "padding: false"),
		"peer missing port": strings.ReplaceAll(clientYAML, ":8444", ""),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "invalid.yaml")
			if err := os.WriteFile(path, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfig(path); err == nil {
				t.Fatal("invalid configuration was accepted")
			}
		})
	}
}

func TestPeerAddresses(t *testing.T) {
	for peer, want := range map[string]string{
		"kcp://relay.example.net:8444":      "relay.example.net:8444",
		"kcp://192.0.2.1:8444-8450":         "192.0.2.1:8444-8450",
		"kcp://[2001:db8::1]:8444-8450":     "[2001:db8::1]:8444-8450",
		"kcp://relay.example.net":           "",
		"kcp://:8444":                       "",
		"kcp://relay.example.net:0":         "",
		"kcp://relay.example.net:8450-8444": "",
		"kcp://relay.example.net:8444-9444": "",
		"kcp://relay.example.net:0-3":       "",
		"kcp://user@relay.example.net:8444": "",
		"kcp://relay.example.net:8444/path": "",
		"tls://relay.example.net:8444":      "",
	} {
		got, err := parsePeer(peer)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("parsePeer(%q) = %q, %v; want %q", peer, got, err, want)
		}
	}
}

func TestServerConfig(t *testing.T) {
	const valid = `mode: server
tls: {ca_file: ca.pem, cert_file: server.pem, key_file: server.key}
kcp: {key_file: kcp.key}
server:
  kcp_listen: "0.0.0.0:8444-8447"
  allow_private: ["[0:0:0:0:0:0:0:1]:080"]
  reverse_forwards:
    - {name: one, listen: "127.0.0.1:18080", client_cert_sha256: "FINGERPRINT"}
    - {name: two, listen: "0.0.0.0:18081", allow_public: true}
`
	fingerprint := strings.TrimSuffix(strings.Repeat("AB:", 32), ":")
	load := func(replacements ...string) (options, error) {
		content := strings.NewReplacer(append(replacements, "FINGERPRINT", fingerprint)...).Replace(valid)
		path := filepath.Join(t.TempDir(), "server.yaml")
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return loadConfig(path)
	}
	o, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if o.kcpListen != "0.0.0.0:8444-8447" || o.allowed[0] != "[::1]:80" ||
		o.reverseBinds[0].Fingerprint != strings.Repeat("ab", 32) {
		t.Fatalf("unexpected server settings: %+v", o)
	}
	for name, change := range map[string][2]string{
		"public listener not allowed": {", allow_public: true", ""},
		"wildcard host":               {"127.0.0.1:18080", ":18080"},
		"duplicate name":              {"name: two", "name: one"},
		"duplicate listener":          {"0.0.0.0:18081", "127.0.0.1:18080"},
		"bad fingerprint":             {"FINGERPRINT", "abcd"},
		"reversed port range":         {"8444-8447", "8447-8444"},
		"huge port range":             {"8444-8447", "1024-65535"},
		"private target without port": {"]:080", "]"},
		"client section":              {"server:\n", "client: {peer: \"kcp://a:1\"}\nserver:\n"},
	} {
		if _, err := load(change[0], change[1]); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}
