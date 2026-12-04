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
	if cfg.limit != 32 || cfg.kcpParity != 1 ||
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
