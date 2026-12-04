// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/websocket"
)

const websocketPath = "/connect"

func dialWebSocket(ctx context.Context, settings carrierSettings, peer string) (net.Conn, error) {
	config, err := websocket.NewConfig(peer, "https://"+websocketHost(peer))
	if err != nil {
		return nil, err
	}
	config.Header.Set("Authorization", "Bearer "+settings.webToken)
	address := config.Location.Host
	if config.Location.Port() == "" {
		address = net.JoinHostPort(config.Location.Hostname(), "443")
	}
	hostname := config.Location.Hostname()
	tlsConfig := &tls.Config{
		ServerName: hostname,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	}
	if settings.webNoSNI {
		// TLS normally uses ServerName both to send SNI and to verify the
		// certificate. In this mode verify explicitly against the URL name.
		tlsConfig.ServerName = ""
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("HTTPS endpoint did not send a certificate")
			}
			intermediates := x509.NewCertPool()
			for _, cert := range state.PeerCertificates[1:] {
				intermediates.AddCert(cert)
			}
			_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
				DNSName: hostname, Intermediates: intermediates,
			})
			return err
		}
	}
	dialer := net.Dialer{}
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	outer := tls.Client(raw, tlsConfig)
	if deadline, ok := ctx.Deadline(); ok {
		_ = outer.SetDeadline(deadline)
	}
	if err := outer.HandshakeContext(ctx); err != nil {
		outer.Close()
		return nil, err
	}
	ws, err := websocket.NewClient(config, outer)
	if err != nil {
		outer.Close()
		return nil, err
	}
	ws.PayloadType = websocket.BinaryFrame
	ws.MaxPayloadBytes = 64 * 1024
	inner := tls.Client(ws, settings.tls)
	if err := inner.HandshakeContext(ctx); err != nil {
		ws.Close()
		return nil, err
	}
	_ = outer.SetDeadline(time.Time{})
	return inner, nil
}

func websocketHost(peer string) string {
	u, err := url.Parse(peer)
	if err != nil {
		return ""
	}
	return u.Host
}

func serveWeb(root context.Context, address, domain, cache string, settings carrierSettings, limit chan struct{}, handle func(net.Conn)) error {
	manager := autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(domain),
		Cache:      autocert.DirCache(cache),
	}
	config := manager.TLSConfig()
	config.MinVersion = tls.VersionTLS12
	config.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello.ServerName == "" {
			copy := *hello
			copy.ServerName = domain
			hello = &copy
		}
		return manager.GetCertificate(hello)
	}
	config.NextProtos = []string{"http/1.1", acme.ALPNProto}

	expected := []byte("Bearer " + settings.webToken)
	socket := websocket.Server{
		Handshake: func(_ *websocket.Config, _ *http.Request) error { return nil },
		Handler: func(ws *websocket.Conn) {
			ws.PayloadType = websocket.BinaryFrame
			ws.MaxPayloadBytes = 64 * 1024
			inner := tls.Server(ws, settings.tls)
			defer inner.Close()
			stop := context.AfterFunc(root, func() {
				_ = ws.SetDeadline(time.Now())
				_ = ws.Close()
			})
			defer stop()
			handle(inner)
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+websocketPath, func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), expected) != 1 ||
			!strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.NotFound(w, r)
			return
		}
		select {
		case limit <- struct{}{}:
			defer func() { <-limit }()
			socket.ServeHTTP(w, r)
		default:
			http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		}
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<!doctype html><html lang=en><meta charset=utf-8>"+
			"<meta name=viewport content=\"width=device-width, initial-scale=1\">"+
			"<title>Service status</title><main><h1>Service status</h1><p>HTTPS is available.</p></main></html>")
	})
	server := &http.Server{
		Addr: address, Handler: mux, TLSConfig: config,
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 16 * 1024,
	}
	stop := context.AfterFunc(root, func() { _ = server.Close() })
	defer stop()
	err := server.ListenAndServeTLS("", "")
	if errors.Is(err, http.ErrServerClosed) {
		return root.Err()
	}
	return err
}
